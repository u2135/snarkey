//! Command-line front end: revoker key generation, encryption with a proof, proof
//! verification, and decryption by the revoker.
//!
//! Field elements in files are 32-byte little-endian canonical encodings in hex; points
//! are 32-byte compressed Pallas encodings in hex.

use std::{
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Args, Parser, Subcommand};
use group::{ff::PrimeField, GroupEncoding};
use halo2_proofs::pasta::{pallas, Fp};
use snarkey_core::os_rng;
use snarkey_core::{
    circuit::revocable::EncryptionCircuit,
    encoding::{decode_bytes, encode_bytes, BYTES_PER_ELEMENT},
    encryption::{decrypt_as, encrypt_to, Ciphertext, RevokerSecretKey},
};

/// Largest supported message length in field elements (the circuit is sized per
/// length): 32 elements, or 961 bytes of text.
const MAX_ELEMENTS: usize = 32;
/// Longest text `--text` and `--text-file` accept: one length element plus 31 chunks of
/// 31 bytes.
const MAX_TEXT_BYTES: usize = (MAX_ELEMENTS - 1) * BYTES_PER_ELEMENT;
/// v2: duplex-sponge ciphertext with a tag (v1 was the counter mode, without one).
const HEADER: &str = "snarkey-ciphertext-v2";
/// Most bytes `--message-file` reads: far more than 32 elements need, and small enough
/// that a wrong path (`/dev/urandom`) fails at once rather than filling memory.
const MAX_MESSAGE_FILE_BYTES: usize = 64 * 1024;
/// Most bytes `--sk-file` reads: a secret key file is 64 hex digits and a newline.
const MAX_SK_FILE_BYTES: usize = 1024;

#[derive(Parser)]
#[command(name = "snarkey-cli", version, about = "Encryption to a revoker with a halo2 proof")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a revoker key pair: the secret key goes to a new file (mode 0600 on
    /// Unix), the public key to stdout.
    Keygen {
        /// File to create for the secret key (must not exist).
        #[arg(long)]
        secret_out: PathBuf,
    },
    /// Encrypt field elements to a revoker and prove it.
    Encrypt {
        /// Revoker public key (hex).
        #[arg(long)]
        pk: String,
        /// Output file (default: stdout).
        #[arg(long)]
        out: Option<PathBuf>,
        #[command(flatten)]
        input: MessageInput,
    },
    /// Verify that a ciphertext file is decryptable by the given revoker.
    Verify {
        /// Revoker public key (hex) the ciphertext must be addressed to.
        #[arg(long)]
        pk: String,
        file: PathBuf,
    },
    /// Verify, then decrypt a ciphertext file with the revoker's secret key.
    Decrypt {
        /// File holding the revoker secret key (hex), as written by `keygen`; `-` reads
        /// it from stdin.
        #[arg(long, value_name = "FILE")]
        sk_file: PathBuf,
        /// Decode the message as text (for messages encrypted with `--text`). Succeeds
        /// on any message that decodes as UTF-8, which does not show the sender used
        /// `--text`. Control characters are printed escaped.
        #[arg(long)]
        text: bool,
        file: PathBuf,
    },
}

/// Where `encrypt` takes its message from: exactly one of these. The file forms keep
/// the plaintext out of the command line, which other local users can read (`ps`) and
/// the shell may save to its history.
#[derive(Args)]
#[group(required = true, multiple = false)]
struct MessageInput {
    /// Encrypt this text (UTF-8, encoded as a length element and 31-byte chunks)
    /// instead of field elements.
    #[arg(long, allow_hyphen_values = true)]
    text: Option<String>,
    /// Encrypt the contents of FILE as text, as `--text` does; `-` reads stdin. The
    /// bytes are taken exactly, including any trailing newline, and must be UTF-8.
    /// Empty or whitespace-only input is refused (use `--text` for such a text).
    #[arg(long, value_name = "FILE")]
    text_file: Option<PathBuf>,
    /// Read the message elements from FILE, separated by whitespace; `-` reads stdin.
    #[arg(long, value_name = "FILE")]
    message_file: Option<PathBuf>,
    /// Message elements: decimal, or big-endian hex with a 0x prefix.
    message: Vec<String>,
}

/// A ciphertext with its proof, as stored in a file.
struct Bundle {
    revoker_pk: pallas::Affine,
    ciphertext: Ciphertext,
    proof: Vec<u8>,
}

fn decode32(s: &str, what: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(s.trim()).map_err(|e| format!("{what}: {e}"))?;
    bytes.try_into().map_err(|_| format!("{what}: expected 32 bytes"))
}

fn parse_point(s: &str, what: &str) -> Result<pallas::Affine, String> {
    Option::from(pallas::Affine::from_bytes(&decode32(s, what)?)).ok_or(format!("{what}: not a valid point"))
}

fn parse_fp(s: &str, what: &str) -> Result<Fp, String> {
    Option::from(Fp::from_repr(decode32(s, what)?)).ok_or(format!("{what}: not a canonical field element"))
}

/// Parses a message element: decimal, or big-endian hex with a `0x` prefix. Values at or
/// above the field modulus are rejected, never reduced. The error does not repeat the
/// input, which may be plaintext read from a file; the caller says which element failed.
fn parse_message_element(s: &str) -> Result<Fp, &'static str> {
    let mut repr = [0u8; 32]; // little-endian
    if let Some(hex_be) = s.strip_prefix("0x") {
        if hex_be.is_empty() || hex_be.len() > 64 {
            return Err("expected 1 to 64 hex digits");
        }
        repr = hex::decode(format!("{hex_be:0>64}"))
            .ok()
            .and_then(|be| be.try_into().ok())
            .ok_or("not a hexadecimal number")?;
        repr.reverse();
    } else {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err("not a decimal number");
        }
        for digit in s.bytes().map(|b| u16::from(b - b'0')) {
            // repr = repr * 10 + digit, failing on overflow past 256 bits.
            let mut carry = digit;
            for byte in repr.iter_mut() {
                let v = u16::from(*byte) * 10 + carry;
                *byte = v as u8;
                carry = v >> 8;
            }
            if carry != 0 {
                return Err("does not fit in 256 bits");
            }
        }
    }
    Option::from(Fp::from_repr(repr)).ok_or("not below the field modulus")
}

/// The first characters of a line, for error messages.
fn excerpt(line: &str) -> String {
    let short: String = line.chars().take(24).collect();
    if short.len() < line.len() {
        format!("{short}...")
    } else {
        short
    }
}

/// Escapes control and bidirectional-formatting characters (except newline and tab), so
/// text chosen by the prover cannot drive the revoker's terminal or disguise itself.
fn escape_controls(text: &str) -> String {
    text.chars()
        .map(|c| {
            // Bidirectional controls and invisible formatting characters.
            let bidi = matches!(
                c,
                '\u{00ad}'
                    | '\u{061c}'
                    | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2060}'..='\u{206f}'
                    | '\u{feff}'
                    | '\u{e0001}'
                    | '\u{e0020}'..='\u{e007f}'
            );
            if (c.is_control() && c != '\n' && c != '\t') || bidi {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn show_element(x: &Fp) -> String {
    let repr = x.to_repr();
    if repr[8..].iter().all(|b| *b == 0) {
        u64::from_le_bytes(repr[..8].try_into().unwrap()).to_string()
    } else {
        format!("{x:?}")
    }
}

impl Bundle {
    fn to_text(&self) -> String {
        let mut out = format!("{HEADER}\n");
        out += &format!("revoker-pk {}\n", hex::encode(self.revoker_pk.to_bytes()));
        out += &format!("ephemeral {}\n", hex::encode(self.ciphertext.ephemeral.to_bytes()));
        out += &format!("nonce {}\n", hex::encode(self.ciphertext.nonce.to_repr()));
        for c in &self.ciphertext.body {
            out += &format!("c {}\n", hex::encode(c.to_repr()));
        }
        out += &format!("tag {}\n", hex::encode(self.ciphertext.tag.to_repr()));
        out += &format!("proof {}\n", hex::encode(&self.proof));
        out
    }

    fn from_text(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err(format!("not a {HEADER} file"));
        }
        let mut field = |name: &str| -> Result<String, String> {
            let line = lines.next().ok_or(format!("missing {name}"))?;
            line.strip_prefix(&format!("{name} "))
                .map(str::to_owned)
                .ok_or(format!("expected {name}, got {:?}", excerpt(line)))
        };
        let revoker_pk = parse_point(&field("revoker-pk")?, "revoker-pk")?;
        let ephemeral = parse_point(&field("ephemeral")?, "ephemeral")?;
        let nonce = parse_fp(&field("nonce")?, "nonce")?;
        let rest: Vec<&str> = lines.collect();
        let (proof_line, rest) = rest.split_last().ok_or("missing proof")?;
        let (tag_line, body_lines) = rest.split_last().ok_or("missing tag")?;
        let tag = parse_fp(
            tag_line.strip_prefix("tag ").ok_or(format!("expected tag, got {:?}", excerpt(tag_line)))?,
            "tag",
        )?;
        let body = body_lines
            .iter()
            .map(|l| {
                l.strip_prefix("c ")
                    .ok_or(format!("expected c, got {:?}", excerpt(l)))
                    .and_then(|h| parse_fp(h, "c"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let proof = hex::decode(proof_line.strip_prefix("proof ").ok_or("expected proof")?)
            .map_err(|e| format!("proof: {e}"))?;
        Ok(Self {
            revoker_pk,
            ciphertext: Ciphertext {
                ephemeral,
                nonce,
                body,
                tag,
            },
            proof,
        })
    }
}

fn encrypt_n<const N: usize>(revoker_pk: pallas::Affine, message: &[Fp]) -> Result<Bundle, String> {
    let message: [Fp; N] = message.try_into().map_err(|_| "length mismatch")?;
    let (ciphertext, r) = encrypt_to(revoker_pk, &message, os_rng()).ok_or("the public key is the identity")?;
    let instance = EncryptionCircuit::<N>::instance(revoker_pk, &ciphertext)
        .ok_or("the revoker key or the ephemeral key R is the identity")?;
    let keys = EncryptionCircuit::<N>::prover_keys().map_err(|e| format!("keygen: {e}"))?;
    let proof = EncryptionCircuit::new(revoker_pk, r, message)
        .prove(&keys, &instance, os_rng())
        .map_err(|e| format!("prove: {e}"))?;
    Ok(Bundle { revoker_pk, ciphertext, proof })
}

fn verify_n<const N: usize>(bundle: &Bundle) -> Result<(), String> {
    let instance = EncryptionCircuit::<N>::instance(bundle.revoker_pk, &bundle.ciphertext)
        .ok_or("the revoker key or the ephemeral key R is the identity")?;
    let keys = EncryptionCircuit::<N>::verifier_keys().map_err(|e| format!("keygen: {e}"))?;
    EncryptionCircuit::<N>::verify(&keys, &instance, &bundle.proof).map_err(|e| e.to_string())
}

/// Calls `$f::<N>($args)` with `N` the runtime length `$n`, for `N` in `1..=MAX_ELEMENTS`.
macro_rules! dispatch {
    ($n:expr, $f:ident, $($args:expr),*) => {
        match $n {
            1 => $f::<1>($($args),*), 2 => $f::<2>($($args),*), 3 => $f::<3>($($args),*),
            4 => $f::<4>($($args),*), 5 => $f::<5>($($args),*), 6 => $f::<6>($($args),*),
            7 => $f::<7>($($args),*), 8 => $f::<8>($($args),*), 9 => $f::<9>($($args),*),
            10 => $f::<10>($($args),*), 11 => $f::<11>($($args),*), 12 => $f::<12>($($args),*),
            13 => $f::<13>($($args),*), 14 => $f::<14>($($args),*), 15 => $f::<15>($($args),*),
            16 => $f::<16>($($args),*), 17 => $f::<17>($($args),*), 18 => $f::<18>($($args),*),
            19 => $f::<19>($($args),*), 20 => $f::<20>($($args),*), 21 => $f::<21>($($args),*),
            22 => $f::<22>($($args),*), 23 => $f::<23>($($args),*), 24 => $f::<24>($($args),*),
            25 => $f::<25>($($args),*), 26 => $f::<26>($($args),*), 27 => $f::<27>($($args),*),
            28 => $f::<28>($($args),*), 29 => $f::<29>($($args),*), 30 => $f::<30>($($args),*),
            31 => $f::<31>($($args),*), 32 => $f::<32>($($args),*),
            n => Err(format!("{n} elements: supported lengths are 1 to {MAX_ELEMENTS}")),
        }
    };
}

fn load_verified(file: &PathBuf, expected_pk: pallas::Affine) -> Result<Bundle, String> {
    let text = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let bundle = Bundle::from_text(&text)?;
    if bundle.revoker_pk != expected_pk {
        return Err("the ciphertext is addressed to a different revoker key".into());
    }
    dispatch!(bundle.ciphertext.body.len(), verify_n, &bundle)?;
    Ok(bundle)
}

/// An input file as errors name it: `stdin` for `-`.
fn source_name(path: &Path) -> String {
    if path.as_os_str() == "-" {
        "stdin".to_owned()
    } else {
        path.display().to_string()
    }
}

/// Reads `path`, or stdin if it is `-`, failing on more than `max` bytes. `what` names the
/// input in errors.
fn read_input(path: &Path, what: &str, max: usize) -> Result<Vec<u8>, String> {
    let fail = |e: io::Error| format!("{what} {}: {e}", source_name(path));
    let reader: Box<dyn Read> = if path.as_os_str() == "-" {
        Box::new(io::stdin().lock())
    } else {
        Box::new(fs::File::open(path).map_err(fail)?)
    };
    // One byte past the bound tells an input at the bound from a longer one, without
    // reading the rest of a longer one.
    let mut bytes = Vec::new();
    reader.take(max as u64 + 1).read_to_end(&mut bytes).map_err(fail)?;
    if bytes.len() > max {
        return Err(format!("{what} {}: more than {max} bytes", source_name(path)));
    }
    Ok(bytes)
}

impl MessageInput {
    /// The message as field elements, from whichever input was given.
    fn elements(&self) -> Result<Vec<Fp>, String> {
        if let Some(text) = &self.text {
            if text.len() > MAX_TEXT_BYTES {
                return Err(format!("the text is {} bytes, at most {MAX_TEXT_BYTES}", text.len()));
            }
            return Ok(encode_bytes(text.as_bytes()));
        }
        if let Some(file) = &self.text_file {
            let source = source_name(file);
            let bytes = read_input(file, "--text-file", MAX_TEXT_BYTES)?;
            // Empty input, or the lone newline of `echo "$(...)"`, is more often a failed
            // command earlier in a pipe than a message.
            if bytes.trim_ascii().is_empty() {
                return Err(format!(
                    "--text-file {source}: empty or only whitespace (to encrypt such a text, use --text)"
                ));
            }
            std::str::from_utf8(&bytes).map_err(|_| format!("--text-file {source}: not UTF-8"))?;
            return Ok(encode_bytes(&bytes));
        }
        if let Some(file) = &self.message_file {
            let source = source_name(file);
            let bytes = read_input(file, "--message-file", MAX_MESSAGE_FILE_BYTES)?;
            let text = String::from_utf8(bytes).map_err(|_| format!("--message-file {source}: not UTF-8"))?;
            if text.trim().is_empty() {
                return Err(format!("--message-file {source}: no message elements"));
            }
            // By position, not by value: a mistyped element is still plaintext.
            return text
                .split_whitespace()
                .enumerate()
                .map(|(i, m)| {
                    parse_message_element(m).map_err(|e| format!("--message-file {source}: element {}: {e}", i + 1))
                })
                .collect();
        }
        // Elements on the command line are public already, so errors show them.
        self.message
            .iter()
            .map(|m| parse_message_element(m).map_err(|e| format!("{m}: {e}")))
            .collect()
    }
}

/// Creates `path` (failing if it exists) readable only by the owner, and writes `contents`.
fn write_secret(path: &PathBuf, contents: &str) -> Result<(), String> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(contents.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Keygen { secret_out } => {
            let sk = RevokerSecretKey::random(os_rng());
            write_secret(&secret_out, &format!("{}\n", hex::encode(sk.to_bytes())))?;
            println!("public-key {}", hex::encode(sk.public_key().to_bytes()));
        }
        Command::Encrypt { pk, out, input } => {
            let revoker_pk = parse_point(&pk, "--pk")?;
            let message = input.elements()?;
            let bundle = dispatch!(message.len(), encrypt_n, revoker_pk, &message)?;
            match out {
                Some(path) => fs::write(&path, bundle.to_text()).map_err(|e| format!("{}: {e}", path.display()))?,
                None => print!("{}", bundle.to_text()),
            }
        }
        Command::Verify { pk, file } => {
            load_verified(&file, parse_point(&pk, "--pk")?)?;
            println!("valid");
        }
        Command::Decrypt { sk_file, text, file } => {
            let source = source_name(&sk_file);
            let sk_hex = read_input(&sk_file, "--sk-file", MAX_SK_FILE_BYTES)?;
            // A fixed message: the hex decoder's own errors quote a character of the
            // input, which may be some other secret piped in by mistake.
            let sk_bytes: [u8; 32] = hex::decode(sk_hex.trim_ascii())
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(format!("--sk-file {source}: expected 64 hex digits"))?;
            let sk = RevokerSecretKey::from_bytes(sk_bytes)
                .ok_or(format!("--sk-file {source}: not a valid secret key"))?;
            let bundle = load_verified(&file, sk.public_key())?;
            let message = decrypt_as(&sk, &bundle.ciphertext).ok_or("the authentication tag does not match")?;
            if text {
                let bytes = decode_bytes(&message).map_err(|e| format!("not an encoded text: {e}"))?;
                let text = String::from_utf8(bytes).map_err(|_| "the decoded bytes are not UTF-8")?;
                println!("{}", escape_controls(&text));
                return Ok(());
            }
            for m in message {
                println!("{}", show_element(&m));
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::arithmetic::Field;

    #[test]
    fn message_elements_parse_without_reduction() {
        assert_eq!(parse_message_element("42"), Ok(Fp::from(42)));
        assert_eq!(parse_message_element("0x2a"), Ok(Fp::from(42)));
        assert_eq!(parse_message_element("0"), Ok(Fp::zero()));
        let p_minus_1 = -Fp::one();
        let p_minus_1_dec = "28948022309329048855892746252171976963363056481941560715954676764349967630336";
        let p_dec = "28948022309329048855892746252171976963363056481941560715954676764349967630337";
        assert_eq!(parse_message_element(p_minus_1_dec), Ok(p_minus_1));
        assert!(parse_message_element(p_dec).is_err(), "p must not reduce to 0");
        assert!(parse_message_element(&"9".repeat(92)).is_err());
        assert!(parse_message_element(&format!("0x{}", "f".repeat(64))).is_err());
        for bad in ["", "0x", "-1", "1.5", "0x1g", "abc"] {
            assert!(parse_message_element(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn bundle_round_trips_through_text() {
        let sk = RevokerSecretKey::random(os_rng());
        let message = [Fp::from(1), Fp::random(&mut os_rng())];
        let (ciphertext, _) = encrypt_to(sk.public_key(), &message, os_rng()).unwrap();
        let bundle = Bundle {
            revoker_pk: sk.public_key(),
            ciphertext,
            proof: vec![1, 2, 3, 255],
        };
        let parsed = Bundle::from_text(&bundle.to_text()).unwrap();
        assert_eq!(parsed.revoker_pk, bundle.revoker_pk);
        assert_eq!(parsed.ciphertext, bundle.ciphertext);
        assert_eq!(parsed.proof, bundle.proof);

        let text = bundle.to_text();
        assert!(Bundle::from_text(&text.replacen(HEADER, "other", 1)).is_err());
        let without_proof: String = text.lines().filter(|l| !l.starts_with("proof")).map(|l| format!("{l}\n")).collect();
        assert!(Bundle::from_text(&without_proof).is_err());
    }

    #[test]
    fn dispatch_covers_every_supported_length() {
        fn length<const N: usize>() -> Result<usize, String> {
            Ok(N)
        }
        for n in 1..=MAX_ELEMENTS {
            assert_eq!(dispatch!(n, length,), Ok(n));
        }
        assert!(dispatch!(MAX_ELEMENTS + 1, length,).is_err());
        assert!(dispatch!(0, length,).is_err());
        assert_eq!(MAX_TEXT_BYTES, 961);
    }

    #[test]
    fn controls_are_escaped() {
        assert_eq!(escape_controls("a\u{1b}[31mb"), "a\\u{1b}[31mb");
        assert_eq!(escape_controls("line\n\tok \u{fc}"), "line\n\tok \u{fc}");
        assert_eq!(escape_controls("x\u{202e}y"), "x\\u{202e}y");
        for c in ['\u{00ad}', '\u{061c}', '\u{2028}', '\u{2029}', '\u{2060}', '\u{206f}', '\u{feff}', '\u{e0041}'] {
            assert_eq!(escape_controls(&c.to_string()), c.escape_unicode().to_string());
        }
    }

    #[test]
    fn secret_key_is_not_printed_by_debug() {
        let sk = RevokerSecretKey::random(os_rng());
        assert_eq!(format!("{sk:?}"), "RevokerSecretKey(..)");
    }
}

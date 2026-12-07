//! Command-line front end: revoker key generation, encryption with a proof, proof
//! verification, and decryption by the revoker.
//!
//! Field elements in files are 32-byte little-endian canonical encodings in hex; points
//! are 32-byte compressed Pallas encodings in hex.

use std::{fs, path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
use group::{ff::PrimeField, GroupEncoding};
use halo2_proofs::pasta::{pallas, Fp};
use rand::rngs::OsRng;
use snarkey_core::{
    circuit::{demo::EncryptionCircuit, proving},
    encryption::{decrypt_as, encrypt_to, Ciphertext, RevokerSecretKey},
};

/// Largest supported message length (the circuit is sized per length).
const MAX_ELEMENTS: usize = 16;
/// v2: duplex-sponge ciphertext with a tag (v1 was the counter mode, without one).
const HEADER: &str = "snarkey-ciphertext-v2";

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
        /// Message elements: decimal, or big-endian hex with a 0x prefix.
        #[arg(required = true)]
        message: Vec<String>,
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
        /// File holding the revoker secret key (hex), as written by `keygen`.
        #[arg(long)]
        sk_file: PathBuf,
        file: PathBuf,
    },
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
/// above the field modulus are rejected, never reduced.
fn parse_message_element(s: &str) -> Result<Fp, String> {
    let mut repr = [0u8; 32]; // little-endian
    if let Some(hex_be) = s.strip_prefix("0x") {
        if hex_be.is_empty() || hex_be.len() > 64 {
            return Err(format!("{s}: expected 1 to 64 hex digits"));
        }
        let be = decode32(&format!("{hex_be:0>64}"), "message element")?;
        repr = be;
        repr.reverse();
    } else {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{s}: not a decimal number"));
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
                return Err(format!("{s}: does not fit in 256 bits"));
            }
        }
    }
    Option::from(Fp::from_repr(repr)).ok_or(format!("{s}: not below the field modulus"))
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
    let (ciphertext, r) = encrypt_to(revoker_pk, &message, OsRng).ok_or("the public key is the identity")?;
    let instance = EncryptionCircuit::<N>::instance(revoker_pk, &ciphertext)
        .ok_or("the revoker key or the ephemeral key R is the identity")?;
    let (params, pk) = proving::setup(EncryptionCircuit::<N>::k(), &EncryptionCircuit::<N>::default())
        .map_err(|e| format!("keygen: {e:?}"))?;
    let proof = proving::prove(&params, &pk, EncryptionCircuit::new(revoker_pk, r, message), &instance, OsRng)
        .map_err(|e| format!("prove: {e:?}"))?;
    Ok(Bundle { revoker_pk, ciphertext, proof })
}

fn verify_n<const N: usize>(bundle: &Bundle) -> Result<(), String> {
    let instance = EncryptionCircuit::<N>::instance(bundle.revoker_pk, &bundle.ciphertext)
        .ok_or("the revoker key or the ephemeral key R is the identity")?;
    let k = EncryptionCircuit::<N>::k();
    let params = proving::params(k);
    let vk = proving::keygen_vk(&params, &EncryptionCircuit::<N>::default()).map_err(|e| format!("keygen: {e:?}"))?;
    EncryptionCircuit::<N>::verify(&params, &vk, &instance, &bundle.proof).map_err(|e| e.to_string())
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
            16 => $f::<16>($($args),*),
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
            let sk = RevokerSecretKey::random(OsRng);
            write_secret(&secret_out, &format!("{}\n", hex::encode(sk.to_bytes())))?;
            println!("public-key {}", hex::encode(sk.public_key().to_bytes()));
        }
        Command::Encrypt { pk, out, message } => {
            let revoker_pk = parse_point(&pk, "--pk")?;
            let message = message.iter().map(|m| parse_message_element(m)).collect::<Result<Vec<_>, _>>()?;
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
        Command::Decrypt { sk_file, file } => {
            let text = fs::read_to_string(&sk_file).map_err(|e| format!("{}: {e}", sk_file.display()))?;
            let sk = RevokerSecretKey::from_bytes(decode32(&text, "--sk-file")?)
                .ok_or("--sk-file: not a valid secret key")?;
            let bundle = load_verified(&file, sk.public_key())?;
            let message = decrypt_as(&sk, &bundle.ciphertext).ok_or("the authentication tag does not match")?;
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
        let sk = RevokerSecretKey::random(OsRng);
        let message = [Fp::from(1), Fp::random(OsRng)];
        let (ciphertext, _) = encrypt_to(sk.public_key(), &message, OsRng).unwrap();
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
    fn secret_key_is_not_printed_by_debug() {
        let sk = RevokerSecretKey::random(OsRng);
        assert_eq!(format!("{sk:?}"), "RevokerSecretKey(..)");
    }
}

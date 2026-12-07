//! End-to-end tests of the built `snarkey-cli` binary: every command, the README
//! examples, a stored fixture, and modified ciphertext files.
//!
//! Runtime errors exit with status 1 and usage errors with 2; each failure is checked
//! for its status and its message, so a panic (101) or a parse error cannot pass for
//! the intended rejection.

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

const FIXTURE_PK: &str = "d10e70fdf461fb465db10c602adbd7b3fd9fdb0d492d1ecd4cbdffedecaa0ab3";

/// A fresh empty directory per test under cargo's per-target temporary directory.
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "cli-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_snarkey-cli")).args(args).output().unwrap()
}

fn ok(args: &[&str]) -> String {
    let output = run(args);
    assert!(
        output.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

/// Asserts a runtime rejection (exit status 1) whose message contains `expected`.
fn rejects(args: &[&str], expected: &str) {
    let output = run(args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
    assert!(stderr.contains(expected), "{args:?}: expected {expected:?}, got {stderr}");
}

/// Asserts a usage error from the argument parser (exit status 2).
fn usage_error(args: &[&str]) {
    let output = run(args);
    assert_eq!(
        output.status.code(),
        Some(2),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

/// A revoker key pair in `dir`: returns (public key hex, secret key file).
fn keygen(dir: &TempDir, name: &str) -> (String, PathBuf) {
    let key = dir.join(name);
    let out = ok(&["keygen", "--secret-out", path(&key)]);
    let pk = out.strip_prefix("public-key ").unwrap().trim().to_owned();
    (pk, key)
}

/// Writes a copy of `file` with the first line starting with `prefix` replaced by `f`.
fn edit_line(file: &Path, prefix: &str, f: impl Fn(&str) -> String) -> PathBuf {
    let text = fs::read_to_string(file).unwrap();
    let mut done = false;
    let edited: Vec<String> = text
        .lines()
        .map(|line| {
            if !done && line.starts_with(prefix) {
                done = true;
                f(line)
            } else {
                line.to_owned()
            }
        })
        .collect();
    assert!(done, "no line starting with {prefix:?}");
    let out = file.with_extension(format!("edited-{}", prefix.trim()));
    fs::write(&out, edited.join("\n") + "\n").unwrap();
    out
}

/// Changes one hex digit of a field-element or proof line, keeping it canonical: the
/// first digit is the high nibble of the least significant byte.
fn flip_first_digit(line: &str) -> String {
    let (name, hex) = line.split_once(' ').unwrap();
    let first = hex.chars().next().unwrap();
    let flipped = if first == '0' { '1' } else { '0' };
    format!("{name} {flipped}{}", &hex[1..])
}

/// The compressed point with its sign bit flipped: `-R`, still a valid point.
fn negate_point(line: &str) -> String {
    let (name, hex) = line.split_once(' ').unwrap();
    let last = u8::from_str_radix(&hex[62..], 16).unwrap() ^ 0x80;
    format!("{name} {}{last:02x}", &hex[..62])
}

#[test]
fn readme_example_round_trips() {
    let dir = TempDir::new();
    let (pk, sk) = keygen(&dir, "revoker.key");
    let ct = dir.join("ct.txt");
    ok(&["encrypt", "--pk", &pk, "--out", path(&ct), "42", "7", "0x1234abcd"]);
    assert_eq!(ok(&["verify", "--pk", &pk, path(&ct)]), "valid\n");
    assert_eq!(ok(&["decrypt", "--sk-file", path(&sk), path(&ct)]), "42\n7\n305441741\n");

    // Without --out, the file goes to stdout.
    let stdout = ok(&["encrypt", "--pk", &pk, "5"]);
    assert!(stdout.starts_with("snarkey-ciphertext-v2\n"), "{stdout}");
}

/// A ciphertext and proof made by an earlier build must keep verifying: this catches a
/// change to the circuit or the verifying key that breaks existing proofs.
///
/// If this fails after an intended circuit change, existing proofs are invalid: bump the
/// file format version (the header) along with regenerating the fixture, rather than
/// only regenerating it.
#[test]
fn stored_fixture_still_verifies_and_decrypts() {
    let ct = fixture("ciphertext-v2.txt");
    assert_eq!(ok(&["verify", "--pk", FIXTURE_PK, path(&ct)]), "valid\n");
    assert_eq!(
        ok(&["decrypt", "--sk-file", path(&fixture("revoker-sk5.key")), path(&ct)]),
        "42\n7\n305441741\n"
    );
}

#[test]
fn text_round_trips_and_is_escaped() {
    let dir = TempDir::new();
    let (pk, sk) = keygen(&dir, "revoker.key");
    let ct = dir.join("ct.txt");
    ok(&["encrypt", "--pk", &pk, "--out", path(&ct), "--text", "-hello, rev\u{f6}ker"]);
    assert_eq!(ok(&["decrypt", "--sk-file", path(&sk), "--text", path(&ct)]), "-hello, rev\u{f6}ker\n");

    // A prover-chosen escape sequence is printed escaped, not executed.
    let hostile = dir.join("hostile.txt");
    ok(&["encrypt", "--pk", &pk, "--out", path(&hostile), "--text", "\u{1b}[31mred"]);
    assert_eq!(
        ok(&["decrypt", "--sk-file", path(&sk), "--text", path(&hostile)]),
        "\\u{1b}[31mred\n"
    );

    // Element messages that are not an encoded text, or not UTF-8.
    let elements = dir.join("elements.txt");
    ok(&["encrypt", "--pk", &pk, "--out", path(&elements), "42", "7"]);
    rejects(&["decrypt", "--sk-file", path(&sk), "--text", path(&elements)], "not an encoded text");
    let not_utf8 = dir.join("not-utf8.txt");
    ok(&["encrypt", "--pk", &pk, "--out", path(&not_utf8), "1", "255"]);
    rejects(&["decrypt", "--sk-file", path(&sk), "--text", path(&not_utf8)], "not UTF-8");
}

#[test]
fn largest_messages_work() {
    let dir = TempDir::new();
    let (pk, sk) = keygen(&dir, "revoker.key");
    let elements: Vec<String> = (1..=32).map(|i| i.to_string()).collect();
    let ct = dir.join("ct32.txt");
    let mut args = vec!["encrypt", "--pk", &pk, "--out", path(&ct)];
    args.extend(elements.iter().map(String::as_str));
    ok(&args);
    let expected: String = elements.iter().map(|e| format!("{e}\n")).collect();
    assert_eq!(ok(&["decrypt", "--sk-file", path(&sk), path(&ct)]), expected);

    let text = "a".repeat(961);
    let ct_text = dir.join("ct-text.txt");
    ok(&["encrypt", "--pk", &pk, "--out", path(&ct_text), "--text", &text]);
    assert_eq!(ok(&["decrypt", "--sk-file", path(&sk), "--text", path(&ct_text)]), format!("{text}\n"));
}

#[test]
fn modified_files_are_rejected() {
    let dir = TempDir::new();
    let (pk, sk) = keygen(&dir, "revoker.key");
    let (other_pk, other_sk) = keygen(&dir, "other.key");
    let ct = dir.join("ct.txt");
    ok(&["encrypt", "--pk", &pk, "--out", path(&ct), "1", "2", "3"]);
    let addressed_elsewhere = "addressed to a different revoker key";

    // Addressed to another revoker.
    rejects(&["verify", "--pk", &other_pk, path(&ct)], addressed_elsewhere);
    rejects(&["decrypt", "--sk-file", path(&other_sk), path(&ct)], addressed_elsewhere);

    // Each field changed to another valid value: only the proof can reject these. -R is
    // the one change the tag does not catch.
    type Change<'a> = (&'a str, Box<dyn Fn(&str) -> String + 'a>);
    let changes: [Change; 7] = [
        ("revoker-pk ", Box::new(|_: &str| format!("revoker-pk {other_pk}"))),
        ("ephemeral ", Box::new(negate_point)),
        ("ephemeral ", Box::new(|_: &str| format!("ephemeral {other_pk}"))),
        ("nonce ", Box::new(flip_first_digit)),
        ("c ", Box::new(flip_first_digit)),
        ("tag ", Box::new(flip_first_digit)),
        ("proof ", Box::new(flip_first_digit)),
    ];
    for (prefix, change) in &changes {
        let modified = edit_line(&ct, prefix, change);
        let claimed_pk = if *prefix == "revoker-pk " { &other_pk } else { &pk };
        rejects(&["verify", "--pk", claimed_pk, path(&modified)], "invalid proof");
    }
    // decrypt verifies before decrypting.
    let modified = edit_line(&ct, "c ", flip_first_digit);
    rejects(&["decrypt", "--sk-file", path(&sk), path(&modified)], "invalid proof");

    // Structural damage: a dropped element, an old-format header, trailing junk, a
    // missing tag line, a non-point.
    let text = fs::read_to_string(&ct).unwrap();
    let first_c = text.lines().position(|l| l.starts_with("c ")).unwrap();
    let dropped: String = text
        .lines()
        .enumerate()
        .filter(|(i, _)| *i != first_c)
        .map(|(_, l)| format!("{l}\n"))
        .collect();
    let dropped_file = dir.join("dropped.txt");
    fs::write(&dropped_file, dropped).unwrap();
    rejects(&["verify", "--pk", &pk, path(&dropped_file)], "invalid proof");
    let v1 = dir.join("v1.txt");
    fs::write(&v1, text.replacen("snarkey-ciphertext-v2", "snarkey-ciphertext-v1", 1)).unwrap();
    rejects(&["verify", "--pk", &pk, path(&v1)], "not a snarkey-ciphertext-v2 file");
    let junk = dir.join("junk.txt");
    fs::write(&junk, text.clone() + "junk\n").unwrap();
    rejects(&["verify", "--pk", &pk, path(&junk)], "expected tag");
    let no_tag: String = text.lines().filter(|l| !l.starts_with("tag ")).map(|l| format!("{l}\n")).collect();
    let no_tag_file = dir.join("no-tag.txt");
    fs::write(&no_tag_file, no_tag).unwrap();
    rejects(&["verify", "--pk", &pk, path(&no_tag_file)], "expected tag");
    let not_a_point = edit_line(&ct, "ephemeral ", |_| format!("ephemeral {}", "ff".repeat(32)));
    rejects(&["verify", "--pk", &pk, path(&not_a_point)], "not a valid point");
}

#[test]
fn inputs_are_validated() {
    let dir = TempDir::new();
    let (pk, sk) = keygen(&dir, "revoker.key");
    let p = "28948022309329048855892746252171976963363056481941560715954676764349967630337";
    rejects(&["encrypt", "--pk", &pk, p], "not below the field modulus");
    let too_many: Vec<String> = (0..33).map(|i| i.to_string()).collect();
    let mut args = vec!["encrypt", "--pk", &pk];
    args.extend(too_many.iter().map(String::as_str));
    rejects(&args, "supported lengths are 1 to 32");
    rejects(&["encrypt", "--pk", &pk, "--text", &"a".repeat(962)], "at most 961");
    rejects(&["encrypt", "--pk", "00", "1"], "expected 32 bytes");
    usage_error(&["encrypt", "--pk", &pk, "--text", "x", "1"]);
    usage_error(&["encrypt", "--pk", &pk]);

    // Secret key files: keygen refuses to overwrite, keeps them private, and decrypt
    // rejects a malformed one.
    rejects(&["keygen", "--secret-out", path(&sk)], "revoker.key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&sk).unwrap().permissions().mode() & 0o777, 0o600);
    }
    let bad_key = dir.join("bad.key");
    fs::write(&bad_key, "not hex\n").unwrap();
    rejects(&["decrypt", "--sk-file", path(&bad_key), path(&fixture("ciphertext-v2.txt"))], "--sk-file");
}

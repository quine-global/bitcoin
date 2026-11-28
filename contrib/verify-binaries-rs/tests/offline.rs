//! End-to-end checks against real guix.sigs data (tests/fixtures: the 32.1
//! attestations and keys of achow101 and fanquake), offline.
//!
//! The release files are too big to keep here, so a stand-in file is checked
//! under a release file's name: its hash can't match, but MISMATCH is only
//! reported once a builder's signature has been verified, which is what these
//! tests rely on.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SETUP: &str = "bitcoin-32.1-win64-setup.exe";
const ACHOW: &str = "152812300785C96444D3334D17565732E08E5E41";
const FANQUAKE: &str = "E777299FC265DD04793070EB944D35F9AC3DB76A";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/guix.sigs")
}

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new(name: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("bitcoin-verify-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Env { dir }
    }

    fn run(&self, sigs: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_bitcoin-verify"))
            .arg("--trust-dir")
            .arg(self.dir.join("trust"))
            .arg("--sigs-dir")
            .arg(sigs)
            .args(args)
            .output()
            .unwrap()
    }

    fn trust_both(&self, sigs: &Path) {
        for (n, f) in [("achow101", ACHOW), ("fanquake", FANQUAKE)] {
            let o = self.run(sigs, &["trust", "add", n, "--fingerprint", f, "--yes"]);
            assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        }
        assert!(
            self.run(sigs, &["trust", "threshold", "2"])
                .status
                .success()
        );
    }

    fn standin(&self) -> PathBuf {
        let p = self.dir.join("standin.exe");
        std::fs::write(&p, b"not bitcoin").unwrap();
        p
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn line<'a>(out: &'a str, builder: &str) -> &'a str {
    out.lines()
        .find(|l| l.trim_start().starts_with(builder))
        .unwrap_or_else(|| panic!("no line for {builder} in:\n{out}"))
}

#[test]
fn genuine_signatures_verify_and_wrong_file_fails() {
    let env = Env::new("genuine");
    env.trust_both(&fixtures());
    let o = env.run(
        &fixtures(),
        &["check", "--as", SETUP, env.standin().to_str().unwrap()],
    );
    let out = stdout(&o);
    assert_eq!(o.status.code(), Some(1), "{out}");
    // Both signatures verified (else it'd be BAD SIGNATURE), and both signed the real hash.
    for b in ["achow101", "fanquake"] {
        assert!(line(&out, b).contains("MISMATCH"), "{out}");
        assert!(
            line(&out, b)
                .contains("d4cc64d500fa7713b5e2f3b9d46a215def3c4ed91aa46bf13e4de1a042bf9aa2"),
            "{out}"
        );
    }
    assert!(
        out.contains("FAIL: 2 trusted builder(s) signed a DIFFERENT hash"),
        "{out}"
    );
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dest);
        } else {
            std::fs::copy(e.path(), dest).unwrap();
        }
    }
}

#[test]
fn edited_sums_are_bad_signatures_not_matches() {
    let env = Env::new("forged");
    let sigs = env.dir.join("sigs");
    copy_dir(&fixtures(), &sigs);
    env.trust_both(&sigs);
    let standin = env.standin();
    // Put the stand-in's hash into achow101's attestation, as an attacker would.
    let hash = {
        use std::fmt::Write;
        let digest = <sha2::Sha256 as sha2::Digest>::digest(std::fs::read(&standin).unwrap());
        digest.iter().fold(String::new(), |mut s, b| {
            write!(s, "{b:02x}").unwrap();
            s
        })
    };
    let p = sigs.join("32.1/achow101/all.SHA256SUMS");
    let forged = std::fs::read_to_string(&p).unwrap().replace(
        "d4cc64d500fa7713b5e2f3b9d46a215def3c4ed91aa46bf13e4de1a042bf9aa2",
        &hash,
    );
    std::fs::write(&p, forged).unwrap();

    let o = env.run(&sigs, &["check", "--as", SETUP, standin.to_str().unwrap()]);
    let out = stdout(&o);
    assert_eq!(o.status.code(), Some(1), "{out}");
    assert!(line(&out, "achow101").contains("BAD SIGNATURE"), "{out}");
    assert!(line(&out, "fanquake").contains("MISMATCH"), "{out}");
}

#[test]
fn a_signature_by_someone_else_doesnt_count() {
    let env = Env::new("swapped");
    let sigs = env.dir.join("sigs");
    copy_dir(&fixtures(), &sigs);
    env.trust_both(&sigs);
    // fanquake's genuinely signed attestation, presented as achow101's.
    for f in ["all.SHA256SUMS", "all.SHA256SUMS.asc"] {
        std::fs::copy(
            sigs.join("32.1/fanquake").join(f),
            sigs.join("32.1/achow101").join(f),
        )
        .unwrap();
    }
    let o = env.run(
        &sigs,
        &["check", "--as", SETUP, env.standin().to_str().unwrap()],
    );
    let out = stdout(&o);
    assert!(line(&out, "achow101").contains("BAD SIGNATURE"), "{out}");
    assert!(
        line(&out, "achow101").contains("fanquake's key"),
        "names the real signer: {out}"
    );
}

#[test]
fn pinning_refuses_an_unexpected_fingerprint() {
    let env = Env::new("pin");
    let o = env.run(
        &fixtures(),
        &[
            "trust",
            "add",
            "achow101",
            "--fingerprint",
            FANQUAKE,
            "--yes",
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("none of these keys has fingerprint"));
    let list = stdout(&env.run(&fixtures(), &["trust", "list"]));
    assert!(list.contains("No trusted builders yet"), "{list}");
}

#[test]
fn unlisted_files_and_missing_attestations_dont_count() {
    let env = Env::new("unlisted");
    env.trust_both(&fixtures());
    let standin = env.standin();
    let o = env.run(
        &fixtures(),
        &[
            "check",
            "--as",
            "bitcoin-32.1-win64-evil.exe",
            standin.to_str().unwrap(),
        ],
    );
    assert!(line(&stdout(&o), "achow101").contains("NOT LISTED"));
    let o = env.run(
        &fixtures(),
        &[
            "check",
            "--as",
            "bitcoin-99.0-win64-setup.exe",
            standin.to_str().unwrap(),
        ],
    );
    assert!(line(&stdout(&o), "achow101").contains("NO ATTESTATION"));
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn a_key_counts_only_once() {
    let env = Env::new("once");
    let sigs = env.dir.join("sigs");
    copy_dir(&fixtures(), &sigs);
    std::fs::copy(
        sigs.join("builder-keys/achow101.gpg"),
        sigs.join("builder-keys/achow-again.gpg"),
    )
    .unwrap();
    env.trust_both(&sigs);
    let o = env.run(&sigs, &["trust", "add", "achow-again", "--yes"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("already trusted as achow101"));
}

//! bitcoin-verify: checks Bitcoin Core release files against the guix.sigs
//! attestations of builders *you* chose to trust, with no GnuPG or Python.
//!
//! Each builder in guix.sigs rebuilds a release with Guix and signs the
//! hashes they got (`<version>/<builder>/all.SHA256SUMS{,.asc}`). A file
//! passes when at least `threshold` trusted builders signed its exact hash
//! and none signed a different one.

mod keys;
mod source;
mod sums;
mod trust;

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use keys::{Cert, SigStatus};
use source::Source;
use trust::{Builder, Store};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Trust store directory [default: %APPDATA%\bitcoin-verify, or $BITCOIN_VERIFY_HOME]
    #[arg(long, global = true)]
    trust_dir: Option<PathBuf>,
    /// A local clone of guix.sigs, instead of fetching it
    #[arg(long, global = true)]
    sigs_dir: Option<PathBuf>,
    /// Base URL of guix.sigs' raw files
    #[arg(long, global = true, default_value = source::DEFAULT_URL)]
    sigs_url: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check release files against your trusted builders' attestations
    Check {
        /// Downloaded release files, e.g. bitcoin-32.1-win64-setup.exe
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Release version [default: from the file name]
        #[arg(long)]
        release: Option<String>,
        /// Check the file under this name [default: its file name]
        #[arg(long = "as")]
        as_name: Option<String>,
        /// Count signatures from keys that have expired since (still not revoked ones)
        #[arg(long)]
        allow_expired: bool,
    },
    /// Manage which builders you trust
    Trust {
        #[command(subcommand)]
        cmd: TrustCmd,
    },
}

#[derive(Subcommand)]
enum TrustCmd {
    /// Show trusted builders and the threshold
    List,
    /// Trust a builder: fetch their key from guix.sigs/builder-keys and pin its fingerprint
    Add {
        name: String,
        /// The fingerprint you expect (from a source other than guix.sigs); refuses a mismatch
        #[arg(long)]
        fingerprint: Option<String>,
        /// Pin without asking (only sensible together with --fingerprint)
        #[arg(long)]
        yes: bool,
    },
    /// Stop trusting a builder
    Remove { name: String },
    /// Set how many trusted builders must agree on a file
    Threshold { n: usize },
    /// Re-fetch trusted builders' keys (new expiry dates, subkeys, revocations); fingerprints must not change
    Refresh,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<bool> {
    let dir = match cli.trust_dir {
        Some(d) => d,
        None => trust::default_dir()?,
    };
    let mut store = Store::open(&dir)?;
    let src = match cli.sigs_dir {
        Some(d) => Source::Dir(d),
        None => Source::Http(cli.sigs_url),
    };
    match cli.cmd {
        Cmd::Check {
            files,
            release,
            as_name,
            allow_expired,
        } => {
            if as_name.is_some() && files.len() > 1 {
                bail!("--as needs a single file");
            }
            let mut all_ok = true;
            for f in &files {
                all_ok &= check(
                    &store,
                    &src,
                    f,
                    release.as_deref(),
                    as_name.as_deref(),
                    allow_expired,
                )?;
            }
            Ok(all_ok)
        }
        Cmd::Trust { cmd } => {
            trust_cmd(&mut store, &src, cmd)?;
            Ok(true)
        }
    }
}

fn normalize_fpr(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase()
}

fn short(t: SystemTime) -> String {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => civil_date(d.as_secs() / 86400),
        Err(_) => "?".into(),
    }
}

/// Days since 1970-01-01 → YYYY-MM-DD (Howard Hinnant's algorithm), to avoid a date crate.
fn civil_date(days: u64) -> String {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn trust_cmd(store: &mut Store, src: &Source, cmd: TrustCmd) -> Result<()> {
    match cmd {
        TrustCmd::List => {
            println!("Trust store: {}", store.dir.display());
            println!(
                "Threshold:   {} trusted builder(s) must agree",
                store.threshold()
            );
            if store.file.builders.is_empty() {
                println!("No trusted builders yet: `bitcoin-verify trust add <name>`.");
            }
            for b in &store.file.builders {
                let note = match store.read_key(&b.name).and_then(|k| keys::parse_certs(&k)) {
                    Ok(certs) => describe_certs(&certs, &b.fingerprints),
                    Err(e) => format!("key unreadable: {e:#}"),
                };
                println!("  {:<20} {}  {}", b.name, b.fingerprints.join(","), note);
            }
        }
        TrustCmd::Add {
            name,
            fingerprint,
            yes,
        } => {
            trust::check_name(&name)?;
            if store.builder(&name).is_some() {
                bail!("{name} is already trusted (`trust refresh` updates keys)");
            }
            let data = src
                .get(&format!("builder-keys/{name}.gpg"))?
                .with_context(|| format!("no builder-keys/{name}.gpg in {}", src.describe()))?;
            let certs = keys::parse_certs(&data)?;
            println!("builder-keys/{name}.gpg from {}:", src.describe());
            for c in &certs {
                println!(
                    "  {}  {}",
                    c.fingerprint,
                    c.user_ids
                        .first()
                        .map(String::as_str)
                        .unwrap_or("(no valid user ID)")
                );
            }
            let pinned: Vec<String> = match fingerprint.as_deref().map(normalize_fpr) {
                Some(want) => {
                    if !certs.iter().any(|c| c.fingerprint == want) {
                        bail!("none of these keys has fingerprint {want}; not trusting {name}");
                    }
                    vec![want]
                }
                None => certs.iter().map(|c| c.fingerprint.clone()).collect(),
            };
            // One key, one vote: the threshold counts people, not directory names.
            for other in &store.file.builders {
                if let Some(f) = pinned.iter().find(|f| other.fingerprints.contains(f)) {
                    bail!(
                        "{f} is already trusted as {}; a key can only count once",
                        other.name
                    );
                }
            }
            if !yes {
                println!(
                    "Check the fingerprint(s) against a source other than guix.sigs (the builder, their\n\
                     website or a key you already hold): pinning means trusting whatever they sign."
                );
                if !confirm(&format!("Trust {name} with {}?", pinned.join(", ")))? {
                    bail!("not trusted");
                }
            }
            store.write_key(&name, &data)?;
            store.file.builders.push(Builder {
                name: name.clone(),
                fingerprints: pinned,
            });
            store.save()?;
            println!(
                "Trusted {name}. {} builder(s), threshold {}.",
                store.file.builders.len(),
                store.threshold()
            );
        }
        TrustCmd::Remove { name } => {
            let before = store.file.builders.len();
            store.file.builders.retain(|b| b.name != name);
            if store.file.builders.len() == before {
                bail!("{name} isn't trusted");
            }
            store.save()?;
            let _ = std::fs::remove_file(store.key_path(&name));
            println!("Removed {name}.");
        }
        TrustCmd::Threshold { n } => {
            if n == 0 {
                bail!("the threshold must be at least 1");
            }
            store.file.threshold = Some(n);
            store.save()?;
            println!("Threshold set to {n}.");
            if n > store.file.builders.len() {
                println!(
                    "Note: only {} builder(s) are trusted, so nothing can pass yet.",
                    store.file.builders.len()
                );
            }
        }
        TrustCmd::Refresh => {
            let mut failed = false;
            for b in store.file.builders.clone() {
                let res = (|| -> Result<String> {
                    let data = src
                        .get(&format!("builder-keys/{}.gpg", b.name))?
                        .context("no longer in builder-keys")?;
                    let certs = keys::parse_certs(&data)?;
                    let fresh: Vec<&String> = certs.iter().map(|c| &c.fingerprint).collect();
                    // Every pinned key must still be there; unpinned extra keys never count.
                    if let Some(missing) = b.fingerprints.iter().find(|f| !fresh.contains(f)) {
                        bail!("pinned key {missing} is gone; kept the cached key");
                    }
                    store.write_key(&b.name, &data)?;
                    Ok(describe_certs(&certs, &b.fingerprints))
                })();
                match res {
                    Ok(note) => println!("  {:<20} updated  {note}", b.name),
                    Err(e) => {
                        failed = true;
                        println!("  {:<20} NOT updated: {e:#}", b.name)
                    }
                }
            }
            if failed {
                bail!("some keys weren't refreshed");
            }
        }
    }
    Ok(())
}

fn describe_certs(certs: &[Cert], pinned: &[String]) -> String {
    let now = SystemTime::now();
    certs
        .iter()
        .filter(|c| pinned.contains(&c.fingerprint))
        .map(|c| {
            if c.revoked {
                "REVOKED".to_string()
            } else {
                match c.expires {
                    Some(e) if e <= now => format!("expired {}", short(e)),
                    Some(e) => format!("expires {}", short(e)),
                    None => "no expiry".to_string(),
                }
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn confirm(question: &str) -> Result<bool> {
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

enum Verdict {
    Match(SigStatus),
    Mismatch(String),
    NotListed,
    NoAttestation,
    /// With the key(s) the signature claims to be from.
    BadSignature(Vec<String>),
    Error(String),
}

fn check(
    store: &Store,
    src: &Source,
    file: &std::path::Path,
    release: Option<&str>,
    as_name: Option<&str>,
    allow_expired: bool,
) -> Result<bool> {
    let name = match as_name {
        Some(n) => n.to_string(),
        None => file
            .file_name()
            .context("not a file")?
            .to_string_lossy()
            .into_owned(),
    };
    let version = match release {
        Some(v) => v.to_string(),
        None => sums::version_from_name(&name)
            .with_context(|| format!("can't tell the release from {name:?}; pass --release"))?,
    };
    trust::check_name(&version).context("invalid --release")?;
    let threshold = store.threshold();
    if store.file.builders.is_empty() {
        bail!("no trusted builders: add some with `bitcoin-verify trust add <name>`");
    }
    if threshold > store.file.builders.len() {
        bail!(
            "threshold {threshold} but only {} trusted builder(s): add more, or lower it with `trust threshold`",
            store.file.builders.len()
        );
    }

    let hash = sums::sha256_file(file)?;
    println!("{name}");
    println!("  sha256  {hash}");
    println!("  release {version}, attestations from {}", src.describe());

    let now = SystemTime::now();
    // Every key (and subkey) of every trusted builder, to say whose a stray signature is.
    let owners: Vec<(String, String)> = store
        .file
        .builders
        .iter()
        .flat_map(|b| {
            let certs = store
                .read_key(&b.name)
                .and_then(|k| keys::parse_certs(&k))
                .unwrap_or_default();
            certs
                .into_iter()
                .filter(|c| b.fingerprints.contains(&c.fingerprint))
                .flat_map(|c| c.all_fingerprints())
                .map(|f| (f, b.name.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    let mut counted = 0usize;
    let mut conflicts = 0usize;
    for b in &store.file.builders {
        let verdict = judge(store, src, b, &version, &name, &hash, now);
        let signed = |c: &Option<SystemTime>| {
            c.map(|c| format!("signed {}", short(c)))
                .unwrap_or_default()
        };
        let (label, detail, counts) = match &verdict {
            Verdict::Match(SigStatus::Good { created }) => ("OK", signed(created), true),
            Verdict::Match(SigStatus::Expired {
                created,
                made_while_valid,
            }) => {
                let counts = allow_expired && *made_while_valid;
                let why = if !made_while_valid {
                    ", after the key expired: never counts"
                } else if !allow_expired {
                    ", key expired since: not counted without --allow-expired"
                } else {
                    ", key expired since"
                };
                (
                    if counts { "OK" } else { "EXPIRED KEY" },
                    format!("{}{why}", signed(created)),
                    counts,
                )
            }
            Verdict::Match(SigStatus::Revoked) => ("REVOKED KEY", "never counts".into(), false),
            Verdict::Match(SigStatus::Bad) => (
                "BAD SIGNATURE",
                "not signed by the pinned key".into(),
                false,
            ),
            Verdict::BadSignature(claimed) if claimed.is_empty() => (
                "BAD SIGNATURE",
                "not signed by the pinned key".into(),
                false,
            ),
            Verdict::BadSignature(claimed) => {
                let named: Vec<String> = claimed
                    .iter()
                    .map(
                        |id| match owners.iter().find(|(fpr, _)| fpr.ends_with(id.as_str())) {
                            Some((_, owner)) => format!("{id}, {owner}'s key"),
                            None => id.clone(),
                        },
                    )
                    .collect();
                (
                    "BAD SIGNATURE",
                    format!("not by the pinned key (made by {})", named.join("; ")),
                    false,
                )
            }
            Verdict::Mismatch(theirs) => ("MISMATCH", format!("they signed {theirs}"), false),
            Verdict::NotListed => (
                "NOT LISTED",
                "their attestation doesn't include this file".into(),
                false,
            ),
            Verdict::NoAttestation => (
                "NO ATTESTATION",
                format!("nothing in {version}/{}/", b.name),
                false,
            ),
            Verdict::Error(e) => ("ERROR", e.clone(), false),
        };
        conflicts += usize::from(matches!(verdict, Verdict::Mismatch(_)));
        counted += usize::from(counts);
        println!("  {:<20} {:<15} {}", b.name, label, detail);
    }

    let ok = counted >= threshold && conflicts == 0;
    if ok {
        println!(
            "PASS: {counted} trusted builder(s) reproduced this exact file (threshold {threshold})."
        );
    } else if conflicts > 0 {
        println!(
            "FAIL: {conflicts} trusted builder(s) signed a DIFFERENT hash for {name}. Don't run it: \
             your download doesn't match what they built."
        );
    } else {
        println!(
            "FAIL: only {counted} trusted builder(s) vouch for this file; the threshold is {threshold}."
        );
    }
    Ok(ok)
}

fn judge(
    store: &Store,
    src: &Source,
    b: &Builder,
    version: &str,
    name: &str,
    hash: &str,
    now: SystemTime,
) -> Verdict {
    let res = (|| -> Result<Verdict> {
        // all.SHA256SUMS covers the codesigned files too (the -setup.exe
        // people download); some older releases only have noncodesigned.
        let mut found = None;
        for kind in ["all", "noncodesigned"] {
            let path = format!("{version}/{}/{kind}.SHA256SUMS", b.name);
            if let Some(sums) = src.get(&path)? {
                let sig = src
                    .get(&format!("{path}.asc"))?
                    .context("SHA256SUMS without its .asc")?;
                let listed = sums::parse(&sums).iter().any(|(_, n)| n == name);
                found = Some((sums, sig));
                if listed {
                    break;
                }
            }
        }
        let Some((sums_data, sig)) = found else {
            return Ok(Verdict::NoAttestation);
        };
        let certs = keys::parse_certs(&store.read_key(&b.name)?)?;
        let mut status = SigStatus::Bad;
        for c in certs
            .iter()
            .filter(|c| b.fingerprints.contains(&c.fingerprint))
        {
            let s = c.check(&sig, &sums_data, now)?;
            if rank(&s) > rank(&status) {
                status = s;
            }
        }
        match status {
            SigStatus::Bad => return Ok(Verdict::BadSignature(keys::claimed_issuers(&sig))),
            // A revoked key's word doesn't count, for or against.
            SigStatus::Revoked => return Ok(Verdict::Match(SigStatus::Revoked)),
            _ => {}
        }
        // Only now, with the signature checked, read what it says.
        let theirs: Vec<String> = sums::parse(&sums_data)
            .into_iter()
            .filter(|(_, n)| n == name)
            .map(|(h, _)| h)
            .collect();
        Ok(match theirs.iter().find(|h| h.as_str() != hash) {
            _ if theirs.is_empty() => Verdict::NotListed,
            Some(other) => Verdict::Mismatch(other.clone()),
            None => Verdict::Match(status),
        })
    })();
    res.unwrap_or_else(|e| Verdict::Error(format!("{e:#}")))
}

fn rank(s: &SigStatus) -> u8 {
    match s {
        SigStatus::Bad => 0,
        SigStatus::Revoked => 1,
        SigStatus::Expired {
            made_while_valid: false,
            ..
        } => 2,
        SigStatus::Expired { .. } => 3,
        SigStatus::Good { .. } => 4,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        assert_eq!(super::civil_date(0), "1970-01-01");
        assert_eq!(super::civil_date(20_000), "2024-10-04");
    }
}

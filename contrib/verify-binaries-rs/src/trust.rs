//! The user's own trust store: which builders count, by pinned fingerprint,
//! and how many of them must agree.
//!
//! Layout (default `%APPDATA%\bitcoin-verify` on Windows, `~/.config/bitcoin-verify`
//! on Linux, `~/Library/Application Support/bitcoin-verify` on macOS):
//!
//!   trust.toml          threshold and pinned builders
//!   keys/<name>.asc     each builder's certificate, as fetched when pinned
//!
//! The cached certificate is what gets used, never whatever guix.sigs serves
//! later, so a change to guix.sigs' builder-keys can't add or swap a key you
//! trust. `trust refresh` updates a cached certificate (new expiry, new
//! subkeys) only when its primary fingerprint is still the pinned one.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

pub const DEFAULT_THRESHOLD: usize = 3;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct TrustFile {
    pub threshold: Option<usize>,
    #[serde(default, rename = "builder")]
    pub builders: Vec<Builder>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Builder {
    /// The builder's directory name in guix.sigs.
    pub name: String,
    /// Primary key fingerprints (uppercase hex) that speak for this builder.
    pub fingerprints: Vec<String>,
}

pub struct Store {
    pub dir: PathBuf,
    pub file: TrustFile,
}

pub fn default_dir() -> Result<PathBuf> {
    if let Some(d) = std::env::var_os("BITCOIN_VERIFY_HOME") {
        return Ok(PathBuf::from(d));
    }
    Ok(dirs::config_dir()
        .context("no configuration directory on this system; pass --trust-dir")?
        .join("bitcoin-verify"))
}

/// Builder names become file names and URL path segments: keep them plain.
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        && !name.starts_with('.');
    if !ok {
        bail!("invalid builder name {name:?}");
    }
    Ok(())
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join("trust.toml");
        let file = match fs::read_to_string(&path) {
            Ok(s) => toml::from_str(&s).with_context(|| format!("reading {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => TrustFile::default(),
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
        };
        for b in &file.builders {
            check_name(&b.name)?;
        }
        Ok(Store {
            dir: dir.to_path_buf(),
            file,
        })
    }

    pub fn save(&self) -> Result<()> {
        fs::create_dir_all(self.dir.join("keys"))?;
        let path = self.dir.join("trust.toml");
        let tmp = self.dir.join("trust.toml.tmp");
        fs::write(&tmp, toml::to_string_pretty(&self.file)?)?;
        fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))?;
        Ok(())
    }

    pub fn threshold(&self) -> usize {
        self.file.threshold.unwrap_or(DEFAULT_THRESHOLD)
    }

    pub fn key_path(&self, name: &str) -> PathBuf {
        self.dir.join("keys").join(format!("{name}.asc"))
    }

    pub fn read_key(&self, name: &str) -> Result<Vec<u8>> {
        let p = self.key_path(name);
        fs::read(&p).with_context(|| format!("reading {}", p.display()))
    }

    pub fn write_key(&self, name: &str, data: &[u8]) -> Result<()> {
        fs::create_dir_all(self.dir.join("keys"))?;
        fs::write(self.key_path(name), data)?;
        Ok(())
    }

    pub fn builder(&self, name: &str) -> Option<&Builder> {
        self.file.builders.iter().find(|b| b.name == name)
    }
}

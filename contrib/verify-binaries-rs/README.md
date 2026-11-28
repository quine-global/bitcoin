# bitcoin-verify

Checks a downloaded Bitcoin Core release file, such as
`bitcoin-32.1-win64-setup.exe`, against the
[guix.sigs](https://github.com/bitcoin-core/guix.sigs) attestations of
builders **you** chose to trust. It's a single executable with no GnuPG or
Python, so it runs on a stock Windows machine (as well as Linux and macOS).

Each guix.sigs builder rebuilds the release from source with Guix and signs
the hashes they got (`<version>/<builder>/all.SHA256SUMS{,.asc}`). A file
passes when at least *threshold* trusted builders signed its exact hash and
none of them signed a different one. Windows' Authenticode signature and
SmartScreen reputation play no part in this: the file is trusted because
people you picked reproduced it.

`contrib/verify-binaries/verify.py` does a similar job with GnuPG, against
the combined `SHA256SUMS.asc` on bitcoincore.org. This tool differs in that:

- it reads each builder's own attestation in guix.sigs, so it can tell
  "nobody vouched for this" apart from "a trusted builder signed a
  *different* hash", and it fails loudly on the latter;
- it keeps its own trust store: fingerprints you pin, the certificates
  cached as they were when you pinned them, and your threshold, separate
  from any GnuPG keyring;
- it checks the codesigned Windows installer itself. Bitcoin Core attaches
  its Authenticode signature reproducibly, so the signed `-setup.exe` is in
  every builder's `all.SHA256SUMS`.

## Usage

```
bitcoin-verify trust add achow101       # shows the key's fingerprint and asks
bitcoin-verify trust add fanquake --fingerprint E777299FC265DD04793070EB944D35F9AC3DB76A --yes
bitcoin-verify trust threshold 3
bitcoin-verify trust list

bitcoin-verify check bitcoin-32.1-win64-setup.exe
```

```
bitcoin-32.1-win64-setup.exe
  sha256  d4cc64d500fa7713b5e2f3b9d46a215def3c4ed91aa46bf13e4de1a042bf9aa2
  release 32.1, attestations from https://raw.githubusercontent.com/bitcoin-core/guix.sigs/main
  achow101             OK              signed 2026-10-27
  fanquake             OK              signed 2026-10-27
  hebasto              OK              signed 2026-10-27
  Sjors                OK              signed 2026-10-27
PASS: 4 trusted builder(s) reproduced this exact file (threshold 3).
```

Exit codes: 0 pass, 1 fail, 2 error (as `verify.py`).

Per builder, the result is one of:

| Result | Meaning | Counts |
|---|---|---|
| `OK` | Their signed attestation has this file's hash | yes |
| `MISMATCH` | They signed a **different** hash for this file name | fails the check |
| `BAD SIGNATURE` | The attestation isn't signed by the key you pinned (the message names the key that did sign it) | no |
| `EXPIRED KEY` | Signed by your pinned key, which has expired since | only with `--allow-expired`, and only if signed before the expiry |
| `REVOKED KEY` | The pinned key has been revoked | never |
| `NOT LISTED` | Their attestation doesn't include this file name | no |
| `NO ATTESTATION` | They didn't attest this release | no |

### Choosing whom to trust

`trust add <name>` fetches `builder-keys/<name>.gpg` from guix.sigs and
prints the fingerprint. Check it somewhere other than guix.sigs (the
builder's website, a talk, a key you already hold), or pass the fingerprint
you expect with `--fingerprint`, which refuses anything else. From then on
the certificate cached in the trust store is used, never what guix.sigs
serves later, so a change to `builder-keys/` can't add or swap a key you
trust. `trust refresh` takes in new expiry dates, subkeys and revocations,
and only if every pinned fingerprint is still there.

Pick builders who are independent of each other; agreement among them is
what makes a file trustworthy.

### Options

- `--sigs-dir <clone>`: read a local clone of guix.sigs instead of fetching it
  (offline use, or a mirror you trust)
- `--sigs-url <url>`: fetch from another raw-files base URL
- `--trust-dir <dir>` or `BITCOIN_VERIFY_HOME`: where the trust store lives
  (default `%APPDATA%\bitcoin-verify`, `~/.config/bitcoin-verify`, or
  `~/Library/Application Support/bitcoin-verify`)
- `check --release <v>`: the release, when the file name doesn't say;
  `check --as <name>`: check a renamed file under its release name

## Building

```
cargo build --release
cargo test
```

Windows from macOS or Linux, with [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild):

```
rustup target add x86_64-pc-windows-gnu
cargo zigbuild --release --target x86_64-pc-windows-gnu
```

On Windows, HTTPS goes through SChannel and the Windows certificate store, so
no C crypto library is built in. TLS only protects the download; trust comes
from the builders' signatures, which are checked with
[rPGP](https://github.com/rpgp/rpgp).

## Limits, for now

- Revocations and expiry are read from the cached certificates only; run
  `trust refresh` to pick up new ones. Revocation by a designated revoker
  key isn't supported.
- A key can be pinned for only one builder, but nothing stops one person
  from having two keys under two names. Pin people you know are distinct.
- This binary isn't built reproducibly yet. Building it with Guix like Bitcoin
  Core itself is the natural next step, so the verifier can be verified too.

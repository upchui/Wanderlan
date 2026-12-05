//! The file of `wanderlan backup`: the files of the networks of a box,
//! encrypted with a passphrase.
//!
//! `WLBACKUP1` and a newline, a header (one line of JSON: what is in it and
//! how the key is made), a newline, then the contents (JSON) encrypted with
//! XChaCha20-Poly1305 under a key that Argon2id makes from the passphrase.
//! The magic and the header are its associated data: a changed header does
//! not open either. Only the header can be read without the passphrase.

use anyhow::{Context as _, Result, anyhow, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use wanderlan_core::api::NetworkFiles;
use wanderlan_core::join::{from_hex, to_hex};

/// The start of every backup file.
const MAGIC: &[u8] = b"WLBACKUP1\n";
/// The form of the header and of the contents.
const FORMAT: u32 = 1;
const CIPHER: &str = "xchacha20poly1305";
const KDF_NAME: &str = "argon2id";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
/// The most memory a header may ask the key derivation for (1 GiB).
const MAX_MEMORY_KIB: u32 = 1024 * 1024;

/// How the key is made from the passphrase (Argon2id).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kdf {
    /// `argon2id`.
    pub name: String,
    /// Memory in KiB.
    pub memory_kib: u32,
    /// Passes over it.
    pub iterations: u32,
    /// Lanes.
    pub parallelism: u32,
}

impl Kdf {
    /// What `wanderlan backup` takes: 64 MiB, 3 passes (a second or two on
    /// a small board, for every guess too).
    pub fn standard() -> Self {
        Self::argon2id(64 * 1024, 3)
    }

    fn argon2id(memory_kib: u32, iterations: u32) -> Self {
        Self {
            name: KDF_NAME.into(),
            memory_kib,
            iterations,
            parallelism: 1,
        }
    }
}

/// One network in a backup, as its header names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// The network on the box.
    pub name: String,
    /// The box's site in it.
    pub site: String,
    /// Its revision.
    pub revision: u64,
}

/// The header of a backup, in clear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    /// [`FORMAT`].
    pub format: u32,
    /// When it was made (Unix time).
    pub created_secs: u64,
    /// The version of wanderlan that made it.
    pub version: String,
    /// What it holds.
    pub networks: Vec<Summary>,
    /// [`CIPHER`].
    pub cipher: String,
    /// How the key is made.
    pub kdf: Kdf,
    /// Of the key derivation (hex).
    pub salt: String,
    /// Of the cipher (hex).
    pub nonce: String,
}

/// The contents of a backup: the files of each network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contents {
    /// One entry per network.
    pub networks: Vec<Saved>,
}

/// The files of one network in a backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    /// The network on the box.
    pub name: String,
    /// Its files.
    #[serde(flatten)]
    pub files: NetworkFiles,
}

impl Header {
    /// A header for `networks`, made now, with a new salt and nonce.
    pub fn new(networks: Vec<Summary>, kdf: Kdf, created_secs: u64) -> Result<Self> {
        let random = random_bytes::<{ SALT_LEN + NONCE_LEN }>()?;
        Ok(Self {
            format: FORMAT,
            created_secs,
            version: wanderlan_core::version_line().into(),
            networks,
            cipher: CIPHER.into(),
            kdf,
            salt: to_hex(&random[..SALT_LEN]),
            nonce: to_hex(&random[SALT_LEN..]),
        })
    }

    /// The key from `passphrase` and the nonce, as the header says.
    fn cipher(&self, passphrase: &str) -> Result<(XChaCha20Poly1305, XNonce)> {
        let k = &self.kdf;
        if self.cipher != CIPHER || k.name != KDF_NAME {
            bail!(
                "the backup is encrypted with {} and {}, which this version of wanderlan does not know",
                self.cipher,
                k.name
            );
        }
        if !(8..=MAX_MEMORY_KIB).contains(&k.memory_kib)
            || !(1..=16).contains(&k.iterations)
            || !(1..=16).contains(&k.parallelism)
        {
            bail!("the header of the backup asks for a key derivation this version does not make");
        }
        let salt = from_hex(&self.salt)
            .filter(|s| s.len() == SALT_LEN)
            .context("the header of the backup has no valid salt")?;
        let nonce: [u8; NONCE_LEN] = from_hex(&self.nonce)
            .and_then(|n| n.try_into().ok())
            .context("the header of the backup has no valid nonce")?;
        let params = Params::new(k.memory_kib, k.iterations, k.parallelism, Some(KEY_LEN))
            .map_err(|e| anyhow!("the key derivation of the backup: {e}"))?;
        let mut key = [0u8; KEY_LEN];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
            .map_err(|e| anyhow!("cannot make the key from the passphrase: {e}"))?;
        let cipher = XChaCha20Poly1305::new(&Key::from(key));
        Ok((cipher, XNonce::from(nonce)))
    }
}

/// The backup file: `contents` encrypted with `passphrase` as `header` says.
pub fn seal(header: &Header, contents: &Contents, passphrase: &str) -> Result<Vec<u8>> {
    let mut file = MAGIC.to_vec();
    file.extend(serde_json::to_vec(header)?);
    file.push(b'\n');
    let (cipher, nonce) = header.cipher(passphrase)?;
    let plain = serde_json::to_vec(contents)?;
    let sealed = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plain,
                aad: &file,
            },
        )
        .map_err(|_| anyhow!("cannot encrypt the backup"))?;
    file.extend(sealed);
    Ok(file)
}

/// The header of a backup file (in clear) and where its contents start.
pub fn header(file: &[u8]) -> Result<(Header, usize)> {
    let rest = file
        .strip_prefix(MAGIC)
        .context("this is no backup of wanderlan")?;
    let end = rest
        .iter()
        .position(|b| *b == b'\n')
        .context("the backup is cut short")?;
    let header: Header =
        serde_json::from_slice(&rest[..end]).context("the header of the backup cannot be read")?;
    if header.format != FORMAT {
        bail!(
            "the backup has format {}; this version of wanderlan reads format {FORMAT}",
            header.format
        );
    }
    Ok((header, MAGIC.len() + end + 1))
}

/// Opens a backup file with `passphrase`.
pub fn open(file: &[u8], passphrase: &str) -> Result<(Header, Contents)> {
    let (header, start) = header(file)?;
    let (cipher, nonce) = header.cipher(passphrase)?;
    let plain = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &file[start..],
                aad: &file[..start],
            },
        )
        .map_err(|_| anyhow!("wrong passphrase, or the file was changed"))?;
    let contents =
        serde_json::from_slice(&plain).context("the contents of the backup cannot be read")?;
    Ok((header, contents))
}

/// `N` random bytes from the kernel.
fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    use std::io::Read as _;
    let mut out = [0u8; N];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut out))
        .context("cannot read random bytes from /dev/urandom")?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed() -> (Contents, Vec<u8>) {
        let contents = Contents {
            networks: vec![Saved {
                name: "default".into(),
                files: NetworkFiles {
                    identity: "c2VjcmV0\n".into(),
                    network: "[network]\nrevision = 12\n".into(),
                    local: "self = \"office\"\n".into(),
                    invites: "[]\n".into(),
                    ..NetworkFiles::default()
                },
            }],
        };
        let summary = Summary {
            name: "default".into(),
            site: "office".into(),
            revision: 12,
        };
        // A cheap key derivation: the tests build without optimisation.
        let header = Header::new(vec![summary], Kdf::argon2id(64, 1), 1_764_000_000).unwrap();
        let file = seal(&header, &contents, "correct horse").unwrap();
        (contents, file)
    }

    #[test]
    fn a_backup_opens_with_its_passphrase_only() {
        let (contents, file) = sealed();
        let (header, opened) = open(&file, "correct horse").unwrap();
        assert_eq!(opened, contents);
        assert_eq!(header.networks[0].revision, 12);
        // Nothing of the contents in clear.
        let text = String::from_utf8_lossy(&file);
        assert!(
            !text.contains("c2VjcmV0") && !text.contains("self ="),
            "{text}"
        );
        let e = open(&file, "correct horse!").unwrap_err();
        assert_eq!(e.to_string(), "wrong passphrase, or the file was changed");
    }

    #[test]
    fn a_changed_header_or_body_does_not_open() {
        let (_, file) = sealed();
        let text = String::from_utf8_lossy(&file).into_owned();
        // The revision in the header (read without the passphrase), the
        // same length.
        let at = text.find("\"revision\":12").unwrap() + "\"revision\":1".len();
        let mut changed = file.clone();
        changed[at] = b'3';
        assert_eq!(header(&changed).unwrap().0.networks[0].revision, 13);
        let e = open(&changed, "correct horse").unwrap_err();
        assert_eq!(e.to_string(), "wrong passphrase, or the file was changed");
        let mut changed = file.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(open(&changed, "correct horse").is_err());
        assert!(header(b"WLBACKUP2\n{}\n").is_err());
        assert!(open(&file[..file.len() / 2], "correct horse").is_err());
    }
}

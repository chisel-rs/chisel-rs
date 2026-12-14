//! The fleet CA's key revocation list (decision 0015 §14.3, §14.5): OpenSSH's KRL format
//! (`PROTOCOL.krl`), as `ssh-keygen -k` writes it, read strictly and within [`MAX_KRL_BYTES`].
//!
//! A certificate is revoked by its serial or key id under its CA (or, for a key id, under any CA
//! when the section names none), or by its certified key or its CA's key, given in full or by
//! its SHA-1 or SHA-256 fingerprint. Serial 0 is never revoked by serial, as in OpenSSH. A KRL
//! with a signature section is refused rather than read with its signature unchecked, and so is
//! any section this reader does not know: the caller fails closed on every error.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;

use russh::keys::ssh_key::Certificate;
use russh::keys::{HashAlg, PublicKey};

/// The largest KRL read.
pub const MAX_KRL_BYTES: usize = 1 << 20;
const MAGIC: &[u8; 8] = b"SSHKRL\n\0";
const FORMAT_VERSION: u32 = 1;

const SECTION_CERTIFICATES: u8 = 1;
const SECTION_EXPLICIT_KEY: u8 = 2;
const SECTION_FINGERPRINT_SHA1: u8 = 3;
const SECTION_SIGNATURE: u8 = 4;
const SECTION_FINGERPRINT_SHA256: u8 = 5;

const CERT_SERIAL_LIST: u8 = 0x20;
const CERT_SERIAL_RANGE: u8 = 0x21;
const CERT_SERIAL_BITMAP: u8 = 0x22;
const CERT_KEY_ID: u8 = 0x23;

/// What one certificates section revokes, under one CA or any.
#[derive(Debug, Default)]
struct ByCa {
    /// The CA's public key blob; empty: any CA.
    ca: Vec<u8>,
    /// Inclusive serial ranges (a list entry is a range of one).
    serials: Vec<(u64, u64)>,
    /// Serial bitmaps: bit `i` of the big-endian bytes revokes serial `offset + i`.
    bitmaps: Vec<(u64, Vec<u8>)>,
    key_ids: BTreeSet<String>,
}

/// A parsed KRL.
#[derive(Debug, Default)]
pub struct Krl {
    certificates: Vec<ByCa>,
    /// Public key blobs.
    keys: BTreeSet<Vec<u8>>,
    sha1: BTreeSet<Vec<u8>>,
    sha256: BTreeSet<Vec<u8>>,
}

/// A cursor over KRL bytes; every read is bounded by what is left.
struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if n > self.bytes.len() {
            return Err("the KRL is truncated".into());
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }

    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("8 bytes"),
        ))
    }

    fn string(&mut self) -> Result<&'a [u8], String> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// The reader of one section's body, which must be read to its end.
    fn section(&mut self) -> Result<Reader<'a>, String> {
        Ok(Reader {
            bytes: self.string()?,
        })
    }

    fn done(&self, what: &str) -> Result<(), String> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(format!("the KRL has spare bytes in {what}"))
        }
    }
}

/// Why [`Krl::check_file`] refuses a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revoked {
    /// The file cannot be read, or is not a KRL this reads: every certificate is refused.
    Unreadable(String),
    /// The list revokes the certificate.
    Listed,
}

impl std::fmt::Display for Revoked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Revoked::Unreadable(e) => write!(f, "the KRL cannot be read: {e}"),
            Revoked::Listed => f.write_str("the certificate is revoked by the KRL"),
        }
    }
}

impl Krl {
    /// Reads a KRL strictly: the magic and format version, each section by its type, every
    /// length within the data and nothing left over.
    pub fn parse(bytes: &[u8]) -> Result<Krl, String> {
        if bytes.len() > MAX_KRL_BYTES {
            return Err(format!("a KRL is at most {MAX_KRL_BYTES} bytes"));
        }
        let mut r = Reader { bytes };
        if r.take(MAGIC.len()).ok() != Some(MAGIC.as_slice()) {
            return Err("not an OpenSSH KRL".into());
        }
        if r.u32()? != FORMAT_VERSION {
            return Err("the KRL's format version is not 1".into());
        }
        let _krl_version = r.u64()?;
        let _generated = r.u64()?;
        let _flags = r.u64()?;
        let _reserved = r.string()?;
        let _comment = r.string()?;
        let mut krl = Krl::default();
        while !r.is_empty() {
            let kind = r.u8()?;
            let mut body = r.section()?;
            match kind {
                SECTION_CERTIFICATES => krl.certificates.push(certificates(&mut body)?),
                SECTION_EXPLICIT_KEY => blobs(&mut body, &mut krl.keys, None)?,
                SECTION_FINGERPRINT_SHA1 => blobs(&mut body, &mut krl.sha1, Some(20))?,
                SECTION_FINGERPRINT_SHA256 => blobs(&mut body, &mut krl.sha256, Some(32))?,
                SECTION_SIGNATURE => {
                    return Err("the KRL is signed, and its signature is not checked here: \
                                write it unsigned"
                        .into());
                }
                other => return Err(format!("the KRL has an unknown section {other}")),
            }
            body.done("a section")?;
        }
        Ok(krl)
    }

    /// Reads the KRL file at `path` within [`MAX_KRL_BYTES`].
    pub fn load(path: &Path) -> Result<Krl, String> {
        let shown = path.display();
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(MAX_KRL_BYTES as u64 + 1).read_to_end(&mut bytes))
            .map_err(|e| format!("KRL {shown}: {e}"))?;
        Krl::parse(&bytes).map_err(|e| format!("KRL {shown}: {e}"))
    }

    /// Whether `cert` may be used under the KRL file at `path`, read now, so that a change is
    /// live and a file that cannot be read refuses every certificate (fail closed).
    pub fn check_file(path: &Path, cert: &Certificate) -> Result<(), Revoked> {
        match Krl::load(path) {
            Err(e) => Err(Revoked::Unreadable(e)),
            Ok(krl) if krl.revokes(cert) => Err(Revoked::Listed),
            Ok(_) => Ok(()),
        }
    }

    /// Whether the list revokes `cert`: by serial or key id under its CA, or by its key or its
    /// CA's key.
    pub fn revokes(&self, cert: &Certificate) -> bool {
        let ca = cert.signature_key();
        let ca_blob = PublicKey::from(ca.clone()).to_bytes().unwrap_or_default();
        let by_section = self.certificates.iter().any(|section| {
            let ours = section.ca.is_empty() || section.ca == ca_blob;
            let serial = cert.serial();
            ours && (section.key_ids.contains(cert.key_id())
                || (serial != 0 && section.revokes_serial(serial)))
        });
        let subject = PublicKey::from(cert.public_key().clone());
        by_section || self.revokes_key(&subject) || self.revokes_key(&PublicKey::from(ca.clone()))
    }

    fn revokes_key(&self, key: &PublicKey) -> bool {
        let Ok(blob) = key.to_bytes() else {
            return false;
        };
        let sha1 = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &blob);
        self.keys.contains(&blob)
            || self.sha1.contains(sha1.as_ref())
            || self
                .sha256
                .contains(key.fingerprint(HashAlg::Sha256).as_bytes())
    }
}

impl ByCa {
    fn revokes_serial(&self, serial: u64) -> bool {
        self.serials
            .iter()
            .any(|&(low, high)| low <= serial && serial <= high)
            || self.bitmaps.iter().any(|(offset, bits)| {
                let Some(i) = serial.checked_sub(*offset) else {
                    return false;
                };
                let byte = usize::try_from(i / 8)
                    .ok()
                    .and_then(|from_end| bits.len().checked_sub(from_end + 1));
                byte.is_some_and(|b| bits[b] >> (i % 8) & 1 == 1)
            })
    }
}

/// One certificates section: the CA, a reserved string, then its subsections.
fn certificates(r: &mut Reader<'_>) -> Result<ByCa, String> {
    let mut section = ByCa {
        ca: r.string()?.to_vec(),
        ..ByCa::default()
    };
    if !section.ca.is_empty() {
        PublicKey::from_bytes(&section.ca).map_err(|_| "the KRL names a CA that is not a key")?;
    }
    let _reserved = r.string()?;
    while !r.is_empty() {
        let kind = r.u8()?;
        let mut body = r.section()?;
        match kind {
            CERT_SERIAL_LIST => {
                if body.bytes.len() % 8 != 0 {
                    return Err("the KRL's serial list is not whole serials".into());
                }
                while !body.is_empty() {
                    let serial = body.u64()?;
                    section.serials.push((serial, serial));
                }
            }
            CERT_SERIAL_RANGE => {
                let (low, high) = (body.u64()?, body.u64()?);
                if low > high {
                    return Err("the KRL has a serial range that ends before it starts".into());
                }
                section.serials.push((low, high));
            }
            CERT_SERIAL_BITMAP => {
                let offset = body.u64()?;
                let bits = bitmap(body.string()?)?;
                section.bitmaps.push((offset, bits.to_vec()));
            }
            CERT_KEY_ID => {
                while !body.is_empty() {
                    let id = std::str::from_utf8(body.string()?)
                        .map_err(|_| "the KRL has a key id that is not UTF-8")?;
                    section.key_ids.insert(id.to_owned());
                }
            }
            other => {
                return Err(format!(
                    "the KRL has an unknown certificate section {other}"
                ));
            }
        }
        body.done("a certificate section")?;
    }
    Ok(section)
}

/// A serial bitmap: an SSH `mpint`, non-negative and minimally encoded.
fn bitmap(mpint: &[u8]) -> Result<&[u8], String> {
    match mpint {
        [first, ..] if first & 0x80 != 0 => Err("the KRL's serial bitmap is negative".into()),
        [0] | [0, 0..=0x7f, ..] => Err("the KRL's serial bitmap is not minimally encoded".into()),
        _ => Ok(mpint),
    }
}

/// A section of strings: key blobs (checked to be keys) or fingerprints of `len` bytes.
fn blobs(
    r: &mut Reader<'_>,
    into: &mut BTreeSet<Vec<u8>>,
    len: Option<usize>,
) -> Result<(), String> {
    while !r.is_empty() {
        let blob = r.string()?;
        match len {
            Some(len) if blob.len() != len => {
                return Err(format!("the KRL has a fingerprint that is not {len} bytes"));
            }
            Some(_) => {}
            None => {
                PublicKey::from_bytes(blob).map_err(|_| "the KRL revokes a key that is not one")?;
            }
        }
        into.insert(blob.to_vec());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;

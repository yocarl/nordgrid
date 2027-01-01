//! Backup file format: tar.gz, encrypted in 1 MiB chunks with AES-256-GCM (STREAM construction),
//! so truncated, reordered or altered files are rejected.

use aes_gcm::aead::generic_array::GenericArray;
use aes_gcm::aead::stream::{DecryptorBE32, EncryptorBE32};
use aes_gcm::{Aes256Gcm, KeyInit};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use md5::Md5;
use nordgrid_core::fleet::hmac_sha256;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const MAGIC: &[u8; 6] = b"NGBK1\n";
const CHUNK: usize = 1024 * 1024;
const TAG: usize = 16;

pub struct Sealed {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub md5_base64: String,
}

fn cipher(recovery_key: &str) -> Result<Aes256Gcm> {
    if recovery_key.trim().len() < 32 {
        bail!("the recovery key must be at least 32 characters");
    }
    let key = hmac_sha256(recovery_key.trim().as_bytes(), b"nordgrid-backup-v1");
    Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("backup key: {e}"))
}

struct HashWriter<W> {
    inner: W,
    sha: Sha256,
    md5: Md5,
    size: u64,
}

impl<W: Write> Write for HashWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.sha.update(&buf[..n]);
        self.md5.update(&buf[..n]);
        self.size += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct EncryptWriter<W: Write> {
    out: W,
    enc: EncryptorBE32<Aes256Gcm>,
    buf: Vec<u8>,
}

impl<W: Write> EncryptWriter<W> {
    fn new(mut out: W, key: &str) -> Result<Self> {
        let mut nonce = [0u8; 7];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        out.write_all(MAGIC)?;
        out.write_all(&nonce)?;
        let enc = EncryptorBE32::from_aead(cipher(key)?, GenericArray::from_slice(&nonce));
        Ok(Self { out, enc, buf: Vec::with_capacity(CHUNK) })
    }

    fn finish(self) -> Result<W> {
        let Self { mut out, enc, buf } = self;
        out.write_all(&enc.encrypt_last(buf.as_slice()).map_err(|_| anyhow!("encrypt backup"))?)?;
        out.flush()?;
        Ok(out)
    }
}

impl<W: Write> Write for EncryptWriter<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // Emit a full chunk only once more data arrives, so the final chunk is always sealed as "last".
        if self.buf.len() == CHUNK {
            let ct = self.enc.encrypt_next(self.buf.as_slice()).map_err(|_| io::Error::other("encrypt backup"))?;
            self.out.write_all(&ct)?;
            self.buf.clear();
        }
        let n = data.len().min(CHUNK - self.buf.len());
        self.buf.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct DecryptReader<R: Read> {
    src: R,
    dec: Option<DecryptorBE32<Aes256Gcm>>,
    next: Vec<u8>,
    plain: Vec<u8>,
    pos: usize,
}

fn read_chunk(src: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(CHUNK + TAG);
    src.take((CHUNK + TAG) as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

impl<R: Read> DecryptReader<R> {
    fn new(mut src: R, key: &str) -> Result<Self> {
        let mut head = [0u8; 13];
        src.read_exact(&mut head).context("backup file is too short")?;
        if &head[..6] != MAGIC {
            bail!("this is not a NORDGRID backup file");
        }
        let dec = DecryptorBE32::from_aead(cipher(key)?, GenericArray::from_slice(&head[6..]));
        let next = read_chunk(&mut src)?;
        Ok(Self { src, dec: Some(dec), next, plain: Vec::new(), pos: 0 })
    }
}

impl<R: Read> Read for DecryptReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.pos == self.plain.len() {
            let Some(mut dec) = self.dec.take() else { return Ok(0) };
            let bad = |_| io::Error::other("backup cannot be decrypted: wrong recovery key or damaged file");
            let cur = std::mem::take(&mut self.next);
            self.next = read_chunk(&mut self.src)?;
            self.pos = 0;
            if self.next.is_empty() {
                self.plain = dec.decrypt_last(cur.as_slice()).map_err(bad)?;
            } else {
                self.plain = dec.decrypt_next(cur.as_slice()).map_err(bad)?;
                self.dec = Some(dec);
            }
        }
        let n = out.len().min(self.plain.len() - self.pos);
        out[..n].copy_from_slice(&self.plain[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn seal(dest: &Path, key: &str, fill: impl FnOnce(&mut tar::Builder<GzEncoder<EncryptWriter<HashWriter<BufWriter<File>>>>>) -> Result<()>) -> Result<Sealed> {
    let res = pack(dest, key, fill);
    if res.is_err() {
        // On a full disk the half-made file would keep the gateway from writing.
        let _ = fs::remove_file(dest);
    }
    res
}

fn pack(dest: &Path, key: &str, fill: impl FnOnce(&mut tar::Builder<GzEncoder<EncryptWriter<HashWriter<BufWriter<File>>>>>) -> Result<()>) -> Result<Sealed> {
    let file = BufWriter::new(File::create(dest).with_context(|| format!("create {}", dest.display()))?);
    let hw = HashWriter { inner: file, sha: Sha256::new(), md5: Md5::new(), size: 0 };
    let mut tar = tar::Builder::new(GzEncoder::new(EncryptWriter::new(hw, key)?, Compression::fast()));
    tar.follow_symlinks(false);
    // Files with holes would be stored as a special kind that `open_into` refuses. Large databases have them.
    tar.sparse(false);
    fill(&mut tar)?;
    let hw = tar.into_inner()?.finish()?.finish()?;
    hw.inner.into_inner().map_err(|e| anyhow!("write backup: {e}"))?.sync_all()?;
    Ok(Sealed {
        path: dest.to_path_buf(),
        size: hw.size,
        sha256: hex::encode(hw.sha.finalize()),
        md5_base64: base64::engine::general_purpose::STANDARD.encode(hw.md5.finalize()),
    })
}

/// Adds one file. This runs as root on folders owned by the gateway's user, so it checks that the opened file
/// is the one it asked for: a folder swapped for a link must not make root read something else.
fn add(tar: &mut tar::Builder<impl Write>, root: &Path, rel: &Path, name: &Path) -> Result<()> {
    let path = root.join(rel);
    let mut f = File::open(&path)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if fs::read_link(format!("/proc/self/fd/{}", f.as_raw_fd()))? != path {
            bail!("the path leads somewhere else");
        }
    }
    if !f.metadata()?.is_file() {
        bail!("not a regular file");
    }
    Ok(tar.append_file(name, &mut f)?)
}

/// The folder's own name is kept as given, so a link in its place is noticed by `add`.
fn real_root(dir: &Path) -> Result<PathBuf> {
    let parent = dir.parent().context("folder has no parent")?;
    Ok(fs::canonicalize(parent)?.join(dir.file_name().context("folder has no name")?))
}

/// Seals a snapshot directory.
pub fn seal_dir(dir: &Path, dest: &Path, key: &str) -> Result<Sealed> {
    fn walk(root: &Path, dir: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
        for e in fs::read_dir(dir)? {
            let e = e?;
            let kind = e.file_type()?;
            if kind.is_dir() {
                walk(root, &e.path(), files)?;
            } else if kind.is_file() {
                files.push(e.path().strip_prefix(root)?.to_path_buf());
            }
        }
        Ok(())
    }
    let root = real_root(dir)?;
    let mut files = Vec::new();
    walk(&root, &root, &mut files)?;
    seal(dest, key, |tar| files.iter().try_for_each(|rel| add(tar, &root, rel, rel).with_context(|| format!("back up {}", rel.display()))))
}

/// Seals individual vault files under `vault/<relative path>`.
pub fn seal_vault(root: &Path, files: &[PathBuf], dest: &Path, key: &str) -> Result<Sealed> {
    let root = real_root(root)?;
    seal(dest, key, |tar| {
        files.iter().filter(|rel| root.join(rel).exists()).try_for_each(|rel| add(tar, &root, rel, &Path::new("vault").join(rel)).with_context(|| format!("archive {}", rel.display())))
    })
}

/// Decrypts and unpacks into `into`. Only plain files and folders inside it are accepted.
pub fn open_into(file: &Path, into: &Path, key: &str) -> Result<()> {
    fs::create_dir_all(into)?;
    let src = BufReader::new(File::open(file)?);
    let mut dec = DecryptReader::new(src, key)?;
    let mut tar = tar::Archive::new(GzDecoder::new(&mut dec));
    tar.set_preserve_mtime(true);
    for e in tar.entries()? {
        let mut e = e?;
        let plain = matches!(e.header().entry_type(), tar::EntryType::Regular | tar::EntryType::Directory);
        if !plain || !e.unpack_in(into).with_context(|| format!("unpack {}", file.display()))? {
            bail!("the backup contains '{}', which is not a plain file inside it", e.path()?.display());
        }
    }
    drop(tar);
    // Read to the end so a truncated file fails even if the tar part looked complete.
    io::copy(&mut dec, &mut io::sink())?;
    Ok(())
}

pub struct VaultBatch {
    pub files: Vec<PathBuf>,
    pub cursor: SystemTime,
    /// There was more than `cap`, so the rest needs another batch.
    pub more: bool,
}

/// Lists vault files written since `cursor`, oldest first, up to `cap` bytes.
/// Re-sending a file is harmless; missing one is not, so the cursor always lags slightly.
pub fn collect_vault(root: &Path, cursor: SystemTime, cap: u64) -> Result<VaultBatch> {
    let scan_start = SystemTime::now();
    let mut found: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
    for year in subdirs(root)? {
        for month in subdirs(&year)? {
            // A closed month can only change if one of its capsules did, which touches the capsule directory.
            for capsule in subdirs(&month)? {
                // Its time can be a moment older than that of the file just moved into it.
                // The gateway moves old capsules to storage while this runs, so one that is gone is fine.
                let Some(meta) = present(fs::metadata(&capsule))? else { continue };
                if changed(&meta)? + Duration::from_secs(2) < cursor {
                    continue;
                }
                for f in present(fs::read_dir(&capsule))?.into_iter().flatten() {
                    let f = f?;
                    let Some(meta) = present(f.metadata())? else { continue };
                    let m = changed(&meta)?;
                    if !meta.is_file() || m < cursor || f.file_name().to_string_lossy().ends_with(".tmp") {
                        continue;
                    }
                    found.push((m, meta.len(), f.path().strip_prefix(root)?.to_path_buf()));
                }
            }
        }
    }
    found.sort();
    let (mut total, mut files, mut last, mut next) = (0u64, Vec::new(), None, None);
    for (m, len, path) in found {
        // Files from the same moment stay together, or the cursor could not get past them.
        if total + len > cap && last.is_some_and(|l| m > l) {
            next = Some(m);
            break;
        }
        last = Some(m);
        total += len;
        files.push(path);
    }
    let more = next.is_some();
    // Never past the start of this scan: a capsule can arrive in a folder that was already read.
    let safe = scan_start - Duration::from_secs(2);
    let cursor = next.map_or(safe, |n| n.min(safe)).max(cursor);
    Ok(VaultBatch { files, cursor, more })
}

fn present<T>(r: io::Result<T>) -> io::Result<Option<T>> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        r => r.map(Some),
    }
}

/// When the file was written or moved into place. A slow disk can put a long time between the two.
fn changed(m: &fs::Metadata) -> Result<SystemTime> {
    let moved = SystemTime::UNIX_EPOCH + Duration::new(m.ctime().max(0) as u64, m.ctime_nsec() as u32);
    Ok(m.modified()?.max(moved))
}

fn subdirs(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut v = Vec::new();
    for e in present(fs::read_dir(dir))?.into_iter().flatten() {
        let e = e?;
        if e.file_type()?.is_dir() && !e.file_name().to_string_lossy().starts_with('.') {
            v.push(e.path());
        }
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp() -> PathBuf {
        let mut b = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut b);
        let p = std::env::temp_dir().join(format!("ng-arc-{}", hex::encode(b)));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn roundtrip_multi_chunk_and_rejects_damage() {
        let t = tmp();
        let key = "k".repeat(64);
        let src = t.join("src");
        fs::create_dir_all(src.join("sub")).unwrap();
        // Random data does not compress, so this spans several encrypted chunks.
        let mut big = vec![0u8; 3 * CHUNK + 17];
        rand::rngs::OsRng.fill_bytes(&mut big);
        fs::write(src.join("sub/big.bin"), &big).unwrap();
        fs::write(src.join("a.txt"), b"hej").unwrap();
        let sealed = seal_dir(&src, &t.join("b.ngbk"), &key).unwrap();
        assert_eq!(sealed.size, fs::metadata(&sealed.path).unwrap().len());
        open_into(&sealed.path, &t.join("out"), &key).unwrap();
        assert_eq!(fs::read(t.join("out/sub/big.bin")).unwrap(), big);
        assert_eq!(fs::read(t.join("out/a.txt")).unwrap(), b"hej");

        assert!(open_into(&sealed.path, &t.join("o2"), &"x".repeat(64)).is_err(), "wrong key");
        let mut bytes = fs::read(&sealed.path).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        fs::write(t.join("flip"), &bytes).unwrap();
        assert!(open_into(&t.join("flip"), &t.join("o3"), &key).is_err(), "bit flip");
        bytes[mid] ^= 1;
        // Cut exactly at a chunk border: every remaining chunk is authentic, but the end is missing.
        fs::write(t.join("cut"), &bytes[..13 + 2 * (CHUNK + TAG)]).unwrap();
        assert!(open_into(&t.join("cut"), &t.join("o4"), &key).is_err(), "truncation");
        fs::remove_dir_all(t).unwrap();
    }

    #[test]
    fn a_failed_backup_leaves_no_file() {
        let t = tmp();
        let made = t.join("b.ngbk");
        assert!(seal(&made, &"k".repeat(64), |_| bail!("disk full")).is_err() && !made.exists());
        fs::remove_dir_all(t).unwrap();
    }

    #[test]
    fn a_file_with_a_hole_can_be_restored() {
        let t = tmp();
        let key = "k".repeat(64);
        let src = t.join("src");
        fs::create_dir_all(&src).unwrap();
        let mut f = File::create(src.join("db")).unwrap();
        f.write_all(b"start").unwrap();
        f.set_len(8 * CHUNK as u64).unwrap();
        io::Seek::seek(&mut f, io::SeekFrom::End(0)).unwrap();
        f.write_all(b"end").unwrap();
        f.sync_all().unwrap();
        #[cfg(target_os = "linux")]
        assert!(f.metadata().unwrap().blocks() * 512 < CHUNK as u64, "this file system stores no holes, so the test proves nothing");
        let sealed = seal_dir(&src, &t.join("b.ngbk"), &key).unwrap();
        open_into(&sealed.path, &t.join("out"), &key).unwrap();
        assert!(fs::read(src.join("db")).unwrap() == fs::read(t.join("out/db")).unwrap());
        fs::remove_dir_all(t).unwrap();
    }

    #[test]
    fn links_are_neither_backed_up_nor_restored() {
        let t = tmp();
        let key = "k".repeat(64);
        let src = t.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hej").unwrap();
        std::os::unix::fs::symlink("/etc/hosts", src.join("link")).unwrap();
        let sealed = seal_dir(&src, &t.join("b.ngbk"), &key).unwrap();
        open_into(&sealed.path, &t.join("out"), &key).unwrap();
        assert!(t.join("out/a.txt").exists() && fs::symlink_metadata(t.join("out/link")).is_err());

        let evil = seal(&t.join("evil.ngbk"), &key, |tar| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            Ok(tar.append_link(&mut h, "db", "/etc")?)
        })
        .unwrap();
        assert!(open_into(&evil.path, &t.join("o2"), &key).is_err());
        assert!(fs::symlink_metadata(t.join("o2/db")).is_err());
        fs::remove_dir_all(t).unwrap();
    }

    #[test]
    fn a_file_moved_into_place_late_is_still_picked_up() {
        let t = tmp();
        let dir = t.join("2026/12/aaaa");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("x.tmp"), b"evidence").unwrap();
        // Written long before the last scan, moved into place after it.
        let f = File::options().write(true).open(dir.join("x.tmp")).unwrap();
        f.set_modified(SystemTime::now() - Duration::from_secs(60)).unwrap();
        let cursor = collect_vault(&t, SystemTime::UNIX_EPOCH, 1000).unwrap().cursor;
        fs::rename(dir.join("x.tmp"), dir.join("payload.bin")).unwrap();
        assert_eq!(collect_vault(&t, cursor, 1000).unwrap().files.len(), 1);
        fs::remove_dir_all(t).unwrap();
    }

    #[test]
    fn vault_batches_pick_up_only_new_files_and_respect_the_cap() {
        let t = tmp();
        let cap_dir = t.join("2026/12/aaaa");
        fs::create_dir_all(&cap_dir).unwrap();
        fs::write(cap_dir.join("payload.bin"), vec![1u8; 100]).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(cap_dir.join("manifest.json"), vec![1u8; 100]).unwrap();
        fs::write(cap_dir.join("x.tmp"), b"partial").unwrap();
        let busy = collect_vault(&t, SystemTime::UNIX_EPOCH, 150).unwrap();
        assert!(busy.more && busy.cursor < SystemTime::now() - Duration::from_millis(1900), "what arrives during a scan is found by the next one");
        std::thread::sleep(Duration::from_millis(2100));
        let first = collect_vault(&t, SystemTime::UNIX_EPOCH, 150).unwrap();
        assert_eq!(first.files, vec![PathBuf::from("2026/12/aaaa/payload.bin")]);
        assert!(first.more, "the final backup before a move must go on until everything is in it");
        let second = collect_vault(&t, first.cursor, 150).unwrap();
        assert_eq!(second.files, vec![PathBuf::from("2026/12/aaaa/manifest.json")]);
        assert!(!second.more);
        // The time a file was moved counts too, so equal times are made slightly ahead of now.
        let same = SystemTime::now() + Duration::from_secs(1);
        fs::write(cap_dir.join("y.tmp"), b"touches the folder").unwrap();
        for name in ["payload.bin", "manifest.json"] {
            File::options().write(true).open(cap_dir.join(name)).unwrap().set_modified(same).unwrap();
        }
        let all = collect_vault(&t, same, 150).unwrap();
        assert!(all.files.len() == 2 && !all.more, "files from the same moment must not hold up the backup forever");
        let later = SystemTime::now() + std::time::Duration::from_secs(5);
        assert!(collect_vault(&t, later, 150).unwrap().files.is_empty());
        fs::remove_dir_all(t).unwrap();
    }
}

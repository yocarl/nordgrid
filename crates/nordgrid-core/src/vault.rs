use crate::secrets::SecretCipher;
use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::SystemTime;

/// Content-addressed WORM-style Legal Evidence Capsule Vault.
/// Never interpolates partner headers (Message-ID / Filename) into filesystem paths —
/// completely immune to OpenAS2's BaseStorageModule path-traversal RCE!
#[derive(Clone)]
pub struct WormVault {
    root: PathBuf,
    legal_note: String,
    /// One capsule always gets the same lock, so that receipts for others do not wait for its flushes.
    locks: Arc<[Mutex<()>; 64]>,
    store: Option<Arc<Store>>,
}

/// Where documents are fetched from once they have left this server.
pub trait DocumentStore: Send + Sync {
    /// None means the store answered and does not have it.
    fn get<'a>(&'a self, name: &'a str) -> FromStore<'a>;
}

/// Storage can take long to answer, so everything that may read from it is async and holds no thread meanwhile.
pub type FromStore<'a> = Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>>> + Send + 'a>>;

type Files = BTreeMap<String, Vec<u8>>;

struct Store {
    source: Box<dyn DocumentStore>,
    cipher: SecretCipher,
    /// The capsule read last. Opening one document reads several of its files.
    last: Mutex<Option<(String, Arc<Files>)>>,
}

/// Larger capsules are fetched again instead of being kept in memory.
const KEEP_IN_MEMORY: usize = if cfg!(test) { 1 << 20 } else { 16 << 20 };
const CAPSULE_FILES: [&str; 4] = ["payload.bin", "raw_wire.bin", "signed_receipt.bin", "manifest.json"];
const CAPSULE_MAGIC: &[u8] = b"NGDOC1";

/// One encrypted capsule, ready to be stored.
pub struct SealedCapsule {
    pub data: Vec<u8>,
    /// What was read, to notice a change before the local files are deleted.
    seen: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceManifest {
    pub envelope_id: String,
    pub protocol: String,
    pub direction: String,
    pub message_id: String,
    pub created_at: DateTime<Utc>,
    pub raw_wire_sha256: Option<String>,
    pub raw_wire_bytes: Option<usize>,
    pub payload_sha256: String,
    pub payload_bytes: usize,
    pub receipt_sha256: Option<String>,
    pub receipt_bytes: Option<usize>,
    pub manifest_merkle_sha256: String,
    pub legal_note: String,
}

impl WormVault {
    pub fn new(root: PathBuf) -> Result<Self> {
        fs::create_dir_all(&root).context("create vault root")?;
        Ok(Self {
            root,
            legal_note: "NORDGRID transfer record".into(),
            locks: Arc::new([const { Mutex::new(()) }; 64]),
            store: None,
        })
    }

    /// Documents that are no longer here are read from `source`.
    pub fn with_store(mut self, source: Box<dyn DocumentStore>, cipher: SecretCipher) -> Self {
        self.store = Some(Arc::new(Store { source, cipher, last: Default::default() }));
        self
    }

    pub fn has_store(&self) -> bool {
        self.store.is_some()
    }

    /// Sandbox vault with identical Merkle manifest & evidence format, but watermarked TEST ONLY with short TTL.
    pub fn new_sandbox(root: PathBuf, ttl_days: u32) -> Result<Self> {
        fs::create_dir_all(&root).context("create sandbox vault root")?;
        Ok(Self {
            root,
            legal_note: format!(
                "SANDBOX TEST ONLY Evidence Capsule ({}-day ephemeral TTL — not for production)",
                ttl_days
            ),
            locks: Arc::new([const { Mutex::new(()) }; 64]),
            store: None,
        })
    }

    /// Removes all stored capsules inside this vault root (used for sandbox reset).
    pub fn clear_all(&self) -> Result<()> {
        if self.root.exists() {
            for entry in fs::read_dir(&self.root)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() {
                    let _ = fs::remove_dir_all(&path);
                } else {
                    let _ = fs::remove_file(&path);
                }
            }
        }
        Ok(())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Verifies the vault root directory is present and writable (for `/readyz`).
    /// Always cleans up the temporary probe file even if writing fails (e.g. ENOSPC).
    pub fn health_check(&self) -> Result<()> {
        let probe = self.root.join(format!(".readyz-{}.tmp", uuid::Uuid::new_v4().simple()));
        let write_res = (|| -> Result<()> {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&probe)?;
            f.write_all(b"ok")?;
            Ok(())
        })();
        let rm_res = fs::remove_file(&probe);
        write_res?;
        if let Err(e) = rm_res {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e.into());
            }
        }
        Ok(())
    }

    /// Held while the files of a capsule change.
    fn lock(&self, rel_dir: &str) -> MutexGuard<'_, ()> {
        let sum: usize = rel_dir.bytes().map(usize::from).sum();
        self.locks[sum % self.locks.len()].lock().unwrap_or_else(|e| e.into_inner())
    }

    fn capsule_dir(&self, envelope_id: &str, now: DateTime<Utc>) -> Result<PathBuf> {
        // Strict allowlist validation on envelope_id (UUID hex + hyphens only)
        if !envelope_id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') || envelope_id.is_empty() {
            bail!("invalid envelope_id for vault path");
        }
        let rel = PathBuf::from(now.format("%Y").to_string())
            .join(now.format("%m").to_string())
            .join(envelope_id);
        let full = self.root.join(&rel);
        fs::create_dir_all(&full)?;
        Ok(full)
    }

    /// Writes files into a capsule under temporary names and flushes them, all at the same time, so that several take
    /// about as long as one. Nothing is left behind if one fails.
    fn write_tmp(dir: &Path, files: &[(&str, &[u8])]) -> Result<Vec<PathBuf>> {
        let uniq = uuid::Uuid::new_v4().simple().to_string();
        let tmp: Vec<PathBuf> = files.iter().map(|(name, _)| dir.join(format!("{name}.{}.tmp", &uniq[..12]))).collect();
        let write = |i: usize| -> Result<()> {
            let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp[i])?;
            f.write_all(files[i].1)?;
            Ok(f.sync_all()?)
        };
        let write = &write;
        let written: Vec<Result<()>> = std::thread::scope(|s| {
            let others: Vec<_> = (1..files.len()).map(|i| (i, std::thread::Builder::new().spawn_scoped(s, move || write(i)))).collect();
            let mut written: Vec<_> = (0..files.len().min(1)).map(write).collect();
            written.extend(others.into_iter().map(|(i, thread)| match thread {
                Ok(t) => t.join().unwrap_or_else(|_| Err(anyhow!("writing to the vault panicked"))),
                // No more threads to be had.
                Err(_) => write(i),
            }));
            written
        });
        if let Err(e) = written.into_iter().collect::<Result<()>>() {
            tmp.iter().for_each(|t| drop(fs::remove_file(t)));
            return Err(e);
        }
        Ok(tmp)
    }

    fn flush_folder(dir: &Path) {
        if let Ok(dir) = File::open(dir) {
            let _ = dir.sync_all(); // Some file systems cannot do this
        }
    }

    /// Puts files into a capsule so that they survive a power cut. They appear in the order given.
    fn write_durable(dir: &Path, files: &[(&str, &[u8])]) -> Result<()> {
        for (tmp, (name, _)) in Self::write_tmp(dir, files)?.iter().zip(files) {
            fs::rename(tmp, dir.join(name))?;
        }
        Self::flush_folder(dir);
        Ok(())
    }

    pub fn store_capsule(
        &self,
        envelope_id: &str,
        protocol: &str,
        direction: &str,
        message_id: &str,
        raw_wire: Option<&[u8]>,
        payload: &[u8],
        signed_receipt: Option<&[u8]>,
    ) -> Result<(String, EvidenceManifest)> {
        let now = Utc::now();
        let dir = self.capsule_dir(envelope_id, now)?;
        let payload_path = dir.join("payload.bin");
        if payload_path.exists() {
            bail!("document vault conflict: capsule '{}' already exists", envelope_id);
        }

        let payload_sha256 = sha256_hex(payload);
        let raw_wire_sha256 = raw_wire.map(sha256_hex);
        let receipt_sha256 = signed_receipt.map(sha256_hex);

        let merkle_input = format!(
            "{}|{}|{}|{}|{}|{}",
            envelope_id,
            protocol,
            message_id,
            raw_wire_sha256.as_deref().unwrap_or("-"),
            payload_sha256,
            receipt_sha256.as_deref().unwrap_or("-")
        );
        let manifest_merkle_sha256 = sha256_hex(merkle_input.as_bytes());

        let manifest = EvidenceManifest {
            envelope_id: envelope_id.to_string(),
            protocol: protocol.to_string(),
            direction: direction.to_string(),
            message_id: message_id.to_string(),
            created_at: now,
            raw_wire_sha256,
            raw_wire_bytes: raw_wire.map(<[u8]>::len),
            payload_sha256,
            payload_bytes: payload.len(),
            receipt_sha256,
            receipt_bytes: signed_receipt.map(<[u8]>::len),
            manifest_merkle_sha256,
            legal_note: self.legal_note.clone(),
        };

        let manifest_json = serde_json::to_vec_pretty(&manifest)?;
        let mut files = vec![("payload.bin", payload)];
        files.extend(raw_wire.map(|b| ("raw_wire.bin", b)));
        files.extend(signed_receipt.map(|b| ("signed_receipt.bin", b)));
        // Last, because a capsule with a manifest counts as finished.
        files.push(("manifest.json", &manifest_json));
        Self::write_durable(&dir, &files)?;

        let rel_str = dir
            .strip_prefix(&self.root)
            .unwrap_or(&dir)
            .to_string_lossy()
            .replace('\\', "/");

        Ok((rel_str, manifest))
    }

    /// Atomically installs `signed_receipt.bin` using no-replace `hard_link` + serialized manifest update.
    /// Idempotent when identical receipt bytes already exist (recovering partial manifest writes), while
    /// strictly rejecting any attempt to overwrite an existing receipt with different bytes.
    pub async fn update_receipt(&self, rel_dir: &str, signed_receipt: &[u8]) -> Result<()> {
        // A receipt can arrive after the document has left. It comes back for this and is moved again later.
        // Fetched before the lock is taken, so a slow storage does not hold up other receipts.
        let mut stored = None;
        let _guard = loop {
            let away = self.store.is_some() && self.missing(rel_dir)?;
            if away {
                stored = self.fetch(rel_dir).await?;
            }
            let guard = self.lock(rel_dir);
            // Once more if it left while this waited for the lock.
            if away || self.store.is_none() || !self.missing(rel_dir)? {
                break guard;
            }
        };
        if let Some(files) = stored {
            self.bring_back(rel_dir, &files)?;
        }
        let dir = self.safe_resolve(rel_dir)?;
        let receipt_path = dir.join("signed_receipt.bin");
        let incoming_hash = sha256_hex(signed_receipt);
        let sealed = receipt_path.exists();
        if sealed && sha256_hex(&fs::read(&receipt_path)?) != incoming_hash {
            bail!("document vault conflict: different signed_receipt.bin already sealed for '{}'", rel_dir);
        }

        let manifest_path = dir.join("manifest.json");
        let mut manifest = None;
        if manifest_path.exists() {
            let mut m: EvidenceManifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
            if m.receipt_sha256.as_deref() != Some(incoming_hash.as_str())
                || m.receipt_bytes != Some(signed_receipt.len())
            {
                m.receipt_sha256 = Some(incoming_hash);
                m.receipt_bytes = Some(signed_receipt.len());
                let merkle_input = format!(
                    "{}|{}|{}|{}|{}|{}",
                    m.envelope_id,
                    m.protocol,
                    m.message_id,
                    m.raw_wire_sha256.as_deref().unwrap_or("-"),
                    m.payload_sha256,
                    m.receipt_sha256.as_deref().unwrap_or("-")
                );
                m.manifest_merkle_sha256 = sha256_hex(merkle_input.as_bytes());
                manifest = Some(serde_json::to_vec_pretty(&m)?);
            }
        }

        let mut files: Vec<(&str, &[u8])> = Vec::new();
        if !sealed {
            files.push(("signed_receipt.bin", signed_receipt));
        }
        files.extend(manifest.as_deref().map(|m| ("manifest.json", m)));
        let tmp = Self::write_tmp(&dir, &files)?;
        let installed = files.iter().zip(&tmp).try_for_each(|((name, _), tmp)| match *name {
            // The receipt first, and never over another one.
            "signed_receipt.bin" => fs::hard_link(tmp, &receipt_path),
            _ => fs::rename(tmp, &manifest_path),
        });
        tmp.iter().for_each(|t| drop(fs::remove_file(t)));
        installed?;
        Self::flush_folder(&dir);
        Ok(())
    }

    pub async fn read_file(&self, rel_dir: &str, name: &str) -> Result<Option<Vec<u8>>> {
        self.read_files(rel_dir, [name]).await.map(|[file]| file)
    }

    /// Several files of one document. One that has been moved is fetched once for all of them.
    pub async fn read_files<const N: usize>(&self, rel_dir: &str, names: [&str; N]) -> Result<[Option<Vec<u8>>; N]> {
        let mut fetched = None;
        let mut out = [const { None }; N];
        for (file, name) in out.iter_mut().zip(names) {
            *file = match self.read_here(rel_dir, name)? {
                Some(file) => file,
                None => {
                    if fetched.is_none() {
                        fetched = self.fetch(rel_dir).await?;
                    }
                    fetched.as_ref().and_then(|f| f.get(name).cloned())
                }
            };
        }
        Ok(out)
    }

    /// Like `read_files`, but gives None instead of waiting if one of them has to come from storage.
    pub fn read_files_here<const N: usize>(&self, rel_dir: &str, names: [&str; N]) -> Result<Option<[Option<Vec<u8>>; N]>> {
        let mut out = [const { None }; N];
        for (file, name) in out.iter_mut().zip(names) {
            match self.read_here(rel_dir, name)? {
                Some(f) => *file = f,
                None => return Ok(None),
            }
        }
        Ok(Some(out))
    }

    /// The outer None means that the file has to come from storage, the inner one that there is no such file.
    fn read_here(&self, rel_dir: &str, name: &str) -> Result<Option<Option<Vec<u8>>>> {
        if !CAPSULE_FILES.contains(&name) {
            bail!("disallowed vault artifact name");
        }
        if self.store.is_none() {
            let p = match self.safe_resolve(rel_dir) {
                // A sandbox deletes its test documents after a while.
                Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) => bail!("the document is not on this server"),
                p => p?.join(name),
            };
            return Ok(Some(if p.exists() { Some(fs::read(p)?) } else { None }));
        }
        if let Some(b) = self.read_local(rel_dir, name)? {
            return Ok(Some(Some(b)));
        }
        // Most documents without a receipt simply have none yet, and the manifest says so.
        if let Some(m) = self.read_local(rel_dir, "manifest.json")? {
            if !expected(&serde_json::from_slice(&m).context("corrupt manifest.json")?).iter().any(|(n, _)| *n == name) {
                return Ok(Some(None));
            }
        }
        Ok(None)
    }

    // ---- Moving old documents to storage ----

    /// Capsules created before `cutoff` that are still on this server, oldest month first.
    pub fn older_than(&self, cutoff: DateTime<Utc>) -> Result<Vec<String>> {
        // Left behind if the server stopped in the middle of a deletion.
        for e in fs::read_dir(&self.root)? {
            let e = e?;
            if e.file_name().to_string_lossy().starts_with(REMOVING) {
                fs::remove_dir_all(e.path())?;
            }
        }
        let last = cutoff.format("%Y/%m").to_string();
        let mut out = Vec::new();
        for year in folders(&self.root)? {
            for month in folders(&self.root.join(&year))? {
                let month = format!("{year}/{month}");
                if month > last {
                    continue;
                }
                for id in folders(&self.root.join(&month))? {
                    let rel = format!("{month}/{id}");
                    let old = match self.read_local(&rel, "manifest.json")? {
                        // One that cannot be read is listed too, so that `seal` reports it.
                        Some(m) => serde_json::from_slice::<EvidenceManifest>(&m).map_or(true, |m| m.created_at < cutoff),
                        // Not finished within a day means that the server stopped in the middle of it.
                        None => !self.changed_since(&rel, SystemTime::now() - std::time::Duration::from_secs(86400))?,
                    };
                    if old {
                        out.push(rel);
                    }
                }
            }
        }
        out.sort();
        Ok(out)
    }

    /// The size of a capsule, or None if its manifest cannot be read. Files that are only in storage count too.
    pub fn size(&self, rel_dir: &str) -> Option<u64> {
        let m: EvidenceManifest = serde_json::from_slice(&self.read_local(rel_dir, "manifest.json").ok()??).ok()?;
        let listed = [m.payload_bytes, m.raw_wire_bytes.unwrap_or(0), m.receipt_bytes.unwrap_or(0)].into_iter().fold(0, |sum: u64, n| sum.saturating_add(n as u64));
        let here = CAPSULE_FILES.iter().filter_map(|f| fs::metadata(self.root.join(rel_dir).join(f)).ok()).map(|m| m.len()).sum();
        Some(listed.max(here))
    }

    /// Deletes a capsule that a stopped server left without a manifest. Only for one that no message refers to.
    pub fn remove_unfinished(&self, rel_dir: &str) -> Result<bool> {
        check_name(rel_dir)?;
        let _guard = self.lock(rel_dir);
        let dir = self.root.join(rel_dir);
        if dir.join("manifest.json").exists() {
            return Ok(false);
        }
        fs::remove_dir_all(dir)?;
        Ok(true)
    }

    /// Whether a file was added to a capsule, or the capsule was put here, after `t`.
    fn changed_since(&self, rel_dir: &str, t: SystemTime) -> Result<bool> {
        check_name(rel_dir)?;
        Ok(fs::metadata(self.root.join(rel_dir))?.modified()? > t)
    }

    /// Deletes capsules created before `cutoff` for good. Only for sandboxes.
    pub fn expire(&self, cutoff: DateTime<Utc>) -> Result<usize> {
        let old = self.older_than(cutoff)?;
        for rel in &old {
            let _guard = self.lock(rel);
            fs::remove_dir_all(self.root.join(rel))?;
        }
        Ok(old.len())
    }

    /// Checks a capsule against its manifest and encrypts it. A damaged one is an error and stays where it is.
    /// One that changed after `settled` is left for later and gives `None`.
    pub async fn seal(&self, rel_dir: &str, settled: SystemTime) -> Result<Option<SealedCapsule>> {
        let store = self.store.as_ref().context("no document storage is configured")?;
        let mut files = {
            let _guard = self.lock(rel_dir);
            if self.changed_since(rel_dir, settled)? {
                return Ok(None);
            }
            self.local_files(rel_dir)?
        };
        let seen = hashes(&files);
        if check(&files).is_err() {
            // After a restore only the files that were written last may be here. The rest is in storage.
            for (name, data) in self.fetch(rel_dir).await?.iter().flat_map(|f| f.iter()) {
                files.entry(name.clone()).or_insert_with(|| data.clone());
            }
            check(&files)?;
        }
        // A restore can put back a copy from before the receipt arrived. A receipt in storage is never replaced.
        match self.fetch(rel_dir).await {
            Ok(Some(f)) if f.contains_key("signed_receipt.bin") => {
                if files.get("signed_receipt.bin").is_some_and(|r| *r != f["signed_receipt.bin"]) {
                    bail!("document vault conflict: storage has a different receipt for this document. Both are kept");
                }
                files = (*f).clone();
            }
            Err(e) if e.to_string() == STORAGE_DOWN => return Err(e),
            // Not stored yet, or without a receipt, or damaged there. The copy here replaces it.
            _ => {}
        }
        Ok(Some(SealedCapsule { data: store.cipher.seal_bytes(&aad(rel_dir), pack(files)?)?, seen }))
    }

    /// Deletes the local files of a stored capsule and returns their size. If something was added while it was
    /// being stored, everything stays and it is stored again next time.
    pub fn remove_stored(&self, rel_dir: &str, sealed: &SealedCapsule) -> Result<Option<u64>> {
        let _guard = self.lock(rel_dir);
        let files = self.local_files(rel_dir)?;
        if hashes(&files) != sealed.seen {
            return Ok(None);
        }
        if let Some(s) = &self.store {
            *s.last.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        // Renamed first, so a capsule is always here as a whole or not at all.
        let dir = self.safe_resolve(rel_dir)?;
        let gone = self.root.join(format!("{REMOVING}{}", uuid::Uuid::new_v4().simple()));
        fs::rename(&dir, &gone)?;
        fs::remove_dir_all(&gone)?;
        for up in dir.ancestors().skip(1).take(2) {
            // Fails, as it should, while other documents are left in there.
            let _ = fs::remove_dir(up);
        }
        Ok(Some(files.values().map(|f| f.len() as u64).sum()))
    }

    fn read_local(&self, rel_dir: &str, name: &str) -> Result<Option<Vec<u8>>> {
        check_name(rel_dir)?;
        match fs::read(self.root.join(rel_dir).join(name)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn local_files(&self, rel_dir: &str) -> Result<Files> {
        let mut files = Files::new();
        for name in CAPSULE_FILES {
            if let Some(b) = self.read_local(rel_dir, name)? {
                files.insert(name.into(), b);
            }
        }
        Ok(files)
    }

    /// True when the manifest, or a file it lists, is not on this server.
    fn missing(&self, rel_dir: &str) -> Result<bool> {
        let Some(m) = self.read_local(rel_dir, "manifest.json")? else { return Ok(true) };
        let dir = self.root.join(rel_dir);
        Ok(expected(&serde_json::from_slice(&m)?).iter().any(|(n, _)| !dir.join(n).exists()))
    }

    fn bring_back(&self, rel_dir: &str, files: &Files) -> Result<()> {
        let dir = self.root.join(rel_dir);
        fs::create_dir_all(&dir)?;
        // The manifest goes last: until it is there, the capsule still counts as being in storage.
        let missing: Vec<(&str, &[u8])> = CAPSULE_FILES
            .into_iter()
            .filter(|name| !dir.join(name).exists())
            .filter_map(|name| Some((name, files.get(name)?.as_slice())))
            .collect();
        Self::write_durable(&dir, &missing)
    }

    async fn fetch(&self, rel_dir: &str) -> Result<Option<Arc<Files>>> {
        let Some(store) = &self.store else { return Ok(None) };
        check_name(rel_dir)?;
        if let Some((name, files)) = &*store.last.lock().unwrap_or_else(|e| e.into_inner()) {
            if name == rel_dir {
                return Ok(Some(files.clone()));
            }
        }
        let Some(data) = store.source.get(rel_dir).await.context(STORAGE_DOWN)? else { return Ok(None) };
        let files = Arc::new(unpack(&store.cipher.open_bytes(&aad(rel_dir), data)?)?);
        check(&files)?;
        if files.values().map(Vec::len).sum::<usize>() <= KEEP_IN_MEMORY {
            *store.last.lock().unwrap_or_else(|e| e.into_inner()) = Some((rel_dir.to_string(), files.clone()));
        }
        Ok(Some(files))
    }

    /// Reads and cryptographically verifies `manifest.json`, `payload.bin`, and `raw_wire.bin`
    /// against their stored SHA-256 digests and Merkle root before exact-wire retry replay.
    /// Fails closed if the manifest or either blob is missing, corrupt, or tampered with!
    pub async fn read_verified_wire_evidence(
        &self,
        rel_dir: &str,
    ) -> Result<(Vec<u8>, Vec<u8>, EvidenceManifest)> {
        let manifest_bytes = self
            .read_file(rel_dir, "manifest.json").await?
            .ok_or_else(|| {
                anyhow!(
                    "vault evidence integrity failure: manifest.json missing in '{}'",
                    rel_dir
                )
            })?;
        let manifest: EvidenceManifest = serde_json::from_slice(&manifest_bytes)
            .context("vault evidence integrity failure: corrupt manifest.json")?;

        let expected_merkle = sha256_hex(
            format!(
                "{}|{}|{}|{}|{}|{}",
                manifest.envelope_id,
                manifest.protocol,
                manifest.message_id,
                manifest.raw_wire_sha256.as_deref().unwrap_or("-"),
                manifest.payload_sha256,
                manifest.receipt_sha256.as_deref().unwrap_or("-")
            )
            .as_bytes(),
        );
        if manifest.manifest_merkle_sha256 != expected_merkle {
            bail!(
                "vault evidence integrity failure: manifest Merkle hash mismatch in '{}'",
                rel_dir
            );
        }

        let payload = self
            .read_file(rel_dir, "payload.bin").await?
            .ok_or_else(|| {
                anyhow!(
                    "vault evidence integrity failure: payload.bin missing in '{}'",
                    rel_dir
                )
            })?;
        if payload.len() != manifest.payload_bytes || sha256_hex(&payload) != manifest.payload_sha256
        {
            bail!(
                "vault evidence integrity failure: payload.bin hash mismatch in '{}'",
                rel_dir
            );
        }

        let Some(ref expected_wire_sha) = manifest.raw_wire_sha256 else {
            bail!(
                "vault evidence integrity failure: manifest has no raw_wire_sha256 in '{}'",
                rel_dir
            );
        };
        let raw_wire = self
            .read_file(rel_dir, "raw_wire.bin").await?
            .ok_or_else(|| {
                anyhow!(
                    "vault evidence integrity failure: raw_wire.bin missing in '{}'",
                    rel_dir
                )
            })?;
        if manifest.raw_wire_bytes.map_or(false, |b| b != raw_wire.len())
            || sha256_hex(&raw_wire) != *expected_wire_sha
        {
            bail!(
                "vault evidence integrity failure: raw_wire.bin hash mismatch in '{}'",
                rel_dir
            );
        }

        Ok((payload, raw_wire, manifest))
    }

    /// Reads and cryptographically verifies `manifest.json` Merkle root and `payload.bin`
    /// length + SHA-256 against `expected_payload_sha256` (used for SFTP retries & manual `/replay`).
    /// Fails closed on any missing or tampered evidence artifact!
    pub async fn read_verified_payload(
        &self,
        rel_dir: &str,
        expected_payload_sha256: &str,
    ) -> Result<Vec<u8>> {
        let manifest_bytes = self
            .read_file(rel_dir, "manifest.json").await?
            .ok_or_else(|| {
                anyhow!(
                    "vault evidence integrity failure: manifest.json missing in '{}'",
                    rel_dir
                )
            })?;
        let manifest: EvidenceManifest = serde_json::from_slice(&manifest_bytes)
            .context("vault evidence integrity failure: corrupt manifest.json")?;

        let expected_merkle = sha256_hex(
            format!(
                "{}|{}|{}|{}|{}|{}",
                manifest.envelope_id,
                manifest.protocol,
                manifest.message_id,
                manifest.raw_wire_sha256.as_deref().unwrap_or("-"),
                manifest.payload_sha256,
                manifest.receipt_sha256.as_deref().unwrap_or("-")
            )
            .as_bytes(),
        );
        if manifest.manifest_merkle_sha256 != expected_merkle {
            bail!(
                "vault evidence integrity failure: manifest Merkle hash mismatch in '{}'",
                rel_dir
            );
        }
        if manifest.payload_sha256 != expected_payload_sha256 {
            bail!(
                "vault evidence integrity failure: manifest payload_sha256 mismatch in '{}'",
                rel_dir
            );
        }

        let payload = self
            .read_file(rel_dir, "payload.bin").await?
            .ok_or_else(|| {
                anyhow!(
                    "vault evidence integrity failure: payload.bin missing in '{}'",
                    rel_dir
                )
            })?;
        if payload.len() != manifest.payload_bytes || sha256_hex(&payload) != expected_payload_sha256
        {
            bail!(
                "vault evidence integrity failure: payload.bin hash mismatch in '{}'",
                rel_dir
            );
        }
        Ok(payload)
    }

    fn safe_resolve(&self, rel_dir: &str) -> Result<PathBuf> {
        if rel_dir.contains("..") || rel_dir.starts_with('/') || rel_dir.starts_with('\\') {
            bail!("path traversal rejected");
        }
        let joined = self.root.join(rel_dir);
        let canon_root = fs::canonicalize(&self.root)?;
        let canon_target = fs::canonicalize(&joined)?;
        if !canon_target.starts_with(&canon_root) {
            bail!("canonical path escapes vault root");
        }
        Ok(canon_target)
    }
}

const REMOVING: &str = ".removing-";
/// Part of every error that only means "try again later".
pub const STORAGE_DOWN: &str = "the document is in storage, which cannot be read right now";

/// "YYYY/MM/<id>", the only kind of folder `store_capsule` makes. Also the document's name in storage.
pub fn check_name(rel_dir: &str) -> Result<()> {
    let parts: Vec<&str> = rel_dir.split('/').collect();
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    let ok = matches!(parts[..], [y, m, id] if digits(y, 4) && digits(m, 2) && (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'));
    if ok { Ok(()) } else { bail!("invalid vault folder") }
}

/// Ties the contents to their name, so stored documents cannot be swapped for each other.
fn aad(rel_dir: &str) -> String {
    format!("document:{rel_dir}")
}

fn folders(dir: &Path) -> Result<Vec<String>> {
    let mut v = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if e.file_type()?.is_dir() && !name.starts_with('.') {
            v.push(name);
        }
    }
    Ok(v)
}

/// The files a manifest vouches for, with their SHA-256.
fn expected(m: &EvidenceManifest) -> Vec<(&'static str, &str)> {
    let mut v = vec![("payload.bin", m.payload_sha256.as_str())];
    v.extend(m.raw_wire_sha256.as_deref().map(|h| ("raw_wire.bin", h)));
    v.extend(m.receipt_sha256.as_deref().map(|h| ("signed_receipt.bin", h)));
    v
}

fn hashes(files: &Files) -> BTreeMap<String, String> {
    files.iter().map(|(n, b)| (n.clone(), sha256_hex(b))).collect()
}

fn check(files: &Files) -> Result<()> {
    let m = files.get("manifest.json").context("vault evidence integrity failure: manifest.json is missing")?;
    let m: EvidenceManifest = serde_json::from_slice(m).context("vault evidence integrity failure: corrupt manifest.json")?;
    for (name, hash) in expected(&m) {
        let Some(b) = files.get(name) else { bail!("vault evidence integrity failure: {name} is missing") };
        if sha256_hex(b) != hash {
            bail!("vault evidence integrity failure: {name} has changed");
        }
    }
    Ok(())
}

/// Magic, length of the list, the list of names and sizes as JSON, then the files after each other.
fn pack(files: Files) -> Result<Vec<u8>> {
    let list = serde_json::to_vec(&files.iter().map(|(n, b)| (n, b.len())).collect::<Vec<_>>())?;
    // Room for the nonce and tag too, so encrypting a large document does not need a second copy of it.
    let mut out = Vec::with_capacity(64 + list.len() + files.values().map(Vec::len).sum::<usize>());
    out.extend_from_slice(CAPSULE_MAGIC);
    out.extend_from_slice(&(list.len() as u32).to_be_bytes());
    out.extend_from_slice(&list);
    for b in files.into_values() {
        out.extend_from_slice(&b);
    }
    Ok(out)
}

fn unpack(data: &[u8]) -> Result<Files> {
    fn take<'a>(rest: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
        let (a, b) = rest.split_at_checked(n).context("the stored document is cut off")?;
        *rest = b;
        Ok(a)
    }
    let mut rest = data;
    if take(&mut rest, CAPSULE_MAGIC.len())? != CAPSULE_MAGIC {
        bail!("this is not a stored NORDGRID document");
    }
    let n = u32::from_be_bytes(take(&mut rest, 4)?.try_into()?) as usize;
    let list: Vec<(String, usize)> = serde_json::from_slice(take(&mut rest, n)?)?;
    let mut files = Files::new();
    for (name, size) in list {
        if !CAPSULE_FILES.contains(&name.as_str()) {
            bail!("the stored document contains an unknown file");
        }
        files.insert(name, take(&mut rest, size)?.to_vec());
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Default)]
    struct Memory(Arc<Mutex<BTreeMap<String, Vec<u8>>>>, Arc<std::sync::atomic::AtomicBool>, Arc<std::sync::atomic::AtomicUsize>);
    impl DocumentStore for Memory {
        fn get<'a>(&'a self, name: &'a str) -> FromStore<'a> {
            Box::pin(async move {
                if self.1.load(std::sync::atomic::Ordering::Relaxed) {
                    bail!("unreachable");
                }
                self.2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(self.0.lock().unwrap().get(name).cloned())
            })
        }
    }

    fn stored_vault() -> (PathBuf, Memory, WormVault) {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-vault-move-{}", uuid::Uuid::new_v4().simple()));
        let mem = Memory::default();
        let vault = WormVault::new(dir.clone()).unwrap().with_store(Box::new(mem.clone()), SecretCipher::from_raw_key(&"k".repeat(40)).unwrap());
        (dir, mem, vault)
    }

    fn add(v: &WormVault, receipt: Option<&[u8]>) -> String {
        v.store_capsule(&uuid::Uuid::now_v7().to_string(), "AS2", "OUTBOUND", "<m@t>", Some(b"WIRE"), b"PAYLOAD", receipt).unwrap().0
    }

    async fn seal(v: &WormVault, rel: &str) -> Result<SealedCapsule> {
        Ok(v.seal(rel, SystemTime::now() + std::time::Duration::from_secs(60)).await?.unwrap())
    }

    async fn move_out(v: &WormVault, mem: &Memory, rel: &str) {
        let s = seal(v, rel).await.unwrap();
        mem.0.lock().unwrap().insert(rel.into(), s.data.clone());
        assert!(v.remove_stored(rel, &s).unwrap().is_some());
    }

    #[tokio::test]
    async fn a_moved_document_is_gone_here_and_still_opens() {
        let (dir, mem, v) = stored_vault();
        let rel = add(&v, None);
        assert!(v.older_than(Utc::now() - chrono::Duration::days(30)).unwrap().is_empty(), "new documents stay");
        assert_eq!(v.older_than(Utc::now() + chrono::Duration::seconds(5)).unwrap(), [rel.clone()]);
        move_out(&v, &mem, &rel).await;
        assert!(fs::read_dir(&dir).unwrap().next().is_none(), "nothing is left on the disk, empty folders included");
        assert!(!mem.0.lock().unwrap()[&rel].windows(7).any(|w| w == b"PAYLOAD"), "stored encrypted");

        assert_eq!(v.read_verified_payload(&rel, &sha256_hex(b"PAYLOAD")).await.unwrap(), b"PAYLOAD");
        assert_eq!(v.read_verified_wire_evidence(&rel).await.unwrap().1, b"WIRE");
        assert!(v.read_file(&rel, "signed_receipt.bin").await.unwrap().is_none());
        assert!(v.read_file("../../etc", "payload.bin").await.is_err() && v.read_file("/etc", "payload.bin").await.is_err());
        assert!(v.read_file("2020/01/aaaa", "payload.bin").await.unwrap().is_none(), "the storage does not have it");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn opening_a_large_moved_document_fetches_it_once() {
        let (dir, mem, v) = stored_vault();
        let payload = vec![7; KEEP_IN_MEMORY + 1];
        let rel = v.store_capsule(&uuid::Uuid::now_v7().to_string(), "AS2", "OUTBOUND", "<m@t>", Some(b"WIRE"), &payload, None).unwrap().0;
        let names = ["manifest.json", "payload.bin", "raw_wire.bin", "signed_receipt.bin"];
        let here = v.read_files(&rel, names).await.unwrap();
        move_out(&v, &mem, &rel).await;
        mem.2.store(0, std::sync::atomic::Ordering::Relaxed);
        let away = v.read_files(&rel, names).await.unwrap();
        assert!(away == here && away[1].as_ref() == Some(&payload) && away[3].is_none());
        assert_eq!(mem.2.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(v.store.as_ref().unwrap().last.lock().unwrap().is_none(), "too large to stay in memory");
        assert!(v.read_files(&rel, ["payload.bin", "../x"]).await.is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_late_receipt_brings_the_document_back() {
        let (dir, mem, v) = stored_vault();
        let rel = add(&v, None);
        move_out(&v, &mem, &rel).await;
        v.update_receipt(&rel, b"MDN").await.unwrap();
        assert_eq!(v.read_file(&rel, "signed_receipt.bin").await.unwrap().unwrap(), b"MDN");
        assert!(dir.join(&rel).join("raw_wire.bin").exists());
        assert!(v.seal(&rel, SystemTime::now() - std::time::Duration::from_secs(60)).await.unwrap().is_none(), "the backup takes it first");
        move_out(&v, &mem, &rel).await;
        assert_eq!(v.read_file(&rel, "signed_receipt.bin").await.unwrap().unwrap(), b"MDN");
        assert!(v.update_receipt(&rel, b"OTHER").await.is_err(), "a stored receipt cannot be replaced");
        assert!(v.update_receipt("2020/01/aaaa", b"MDN").await.is_err(), "a document that is nowhere");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_receipt_that_meets_the_deletion_still_gets_in() {
        let (dir, mem, v) = stored_vault();
        for _ in 0..200 {
            let rel = add(&v, None);
            let s = seal(&v, &rel).await.unwrap();
            mem.0.lock().unwrap().insert(rel.clone(), s.data.clone());
            let rt = tokio::runtime::Handle::current();
            std::thread::scope(|t| {
                t.spawn(|| v.remove_stored(&rel, &s).unwrap());
                t.spawn(|| rt.block_on(v.update_receipt(&rel, b"MDN")).unwrap());
            });
            assert_eq!(v.read_file(&rel, "signed_receipt.bin").await.unwrap().unwrap(), b"MDN");
            assert_eq!(v.read_verified_wire_evidence(&rel).await.unwrap().0, b"PAYLOAD");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn leftovers_of_an_interrupted_write_are_listed_when_old() {
        let (dir, _, v) = stored_vault();
        let rel = add(&v, None);
        fs::remove_file(dir.join(&rel).join("manifest.json")).unwrap();
        assert!(v.older_than(Utc::now() + chrono::Duration::seconds(5)).unwrap().is_empty(), "it can still be on its way in");
        File::open(dir.join(&rel)).unwrap().set_modified(SystemTime::now() - std::time::Duration::from_secs(2 * 86400)).unwrap();
        assert_eq!(v.older_than(Utc::now() + chrono::Duration::seconds(5)).unwrap(), [rel.clone()]);
        assert!(v.remove_unfinished(&rel).unwrap() && !dir.join(&rel).exists());
        let whole = add(&v, None);
        assert!(!v.remove_unfinished(&whole).unwrap() && dir.join(&whole).exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_receipt_that_arrives_during_the_move_is_kept() {
        let (dir, _, v) = stored_vault();
        let rel = add(&v, None);
        let s = seal(&v, &rel).await.unwrap();
        v.update_receipt(&rel, b"MDN").await.unwrap();
        assert!(v.remove_stored(&rel, &s).unwrap().is_none());
        assert_eq!(v.read_file(&rel, "signed_receipt.bin").await.unwrap().unwrap(), b"MDN");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn a_half_restored_document_never_replaces_the_whole_one() {
        let (dir, mem, v) = stored_vault();
        let rel = add(&v, None);
        v.update_receipt(&rel, b"MDN").await.unwrap();
        let manifest = v.read_file(&rel, "manifest.json").await.unwrap().unwrap();
        move_out(&v, &mem, &rel).await;
        // A restore puts back only the receipt and manifest, because they were written later than the rest.
        fs::create_dir_all(dir.join(&rel)).unwrap();
        fs::write(dir.join(&rel).join("manifest.json"), manifest).unwrap();
        fs::write(dir.join(&rel).join("signed_receipt.bin"), b"MDN").unwrap();
        assert_eq!(v.read_file(&rel, "payload.bin").await.unwrap().unwrap(), b"PAYLOAD");
        move_out(&v, &mem, &rel).await;
        assert_eq!(v.read_verified_wire_evidence(&rel).await.unwrap().0, b"PAYLOAD");

        // Nor does a whole one from before the receipt arrived.
        let before = add(&v, None);
        let copy: Vec<_> = ["manifest.json", "payload.bin", "raw_wire.bin"].map(|n| (n, fs::read(dir.join(&before).join(n)).unwrap())).into();
        v.update_receipt(&before, b"MDN").await.unwrap();
        move_out(&v, &mem, &before).await;
        fs::create_dir_all(dir.join(&before)).unwrap();
        for (n, b) in copy {
            fs::write(dir.join(&before).join(n), b).unwrap();
        }
        move_out(&v, &mem, &before).await;
        assert_eq!(v.read_file(&before, "signed_receipt.bin").await.unwrap().unwrap(), b"MDN");

        // Two different receipts are for a person to look at. Neither is lost.
        let twice = add(&v, None);
        let manifest = fs::read(dir.join(&twice).join("manifest.json")).unwrap();
        v.update_receipt(&twice, b"MDN").await.unwrap();
        let stored = seal(&v, &twice).await.unwrap().data;
        mem.0.lock().unwrap().insert(twice.clone(), stored);
        fs::remove_file(dir.join(&twice).join("signed_receipt.bin")).unwrap();
        fs::write(dir.join(&twice).join("manifest.json"), manifest).unwrap();
        v.update_receipt(&twice, b"ANOTHER").await.unwrap();
        assert!(seal(&v, &twice).await.is_err_and(|e| e.to_string().contains("different receipt")));
        assert_eq!(v.read_file(&twice, "signed_receipt.bin").await.unwrap().unwrap(), b"ANOTHER");

        // If the storage does not have the rest, nothing is moved.
        let other = add(&v, None);
        fs::remove_file(dir.join(&other).join("payload.bin")).unwrap();
        assert!(seal(&v, &other).await.is_err());
        assert!(dir.join(&other).join("raw_wire.bin").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn damaged_or_swapped_documents_are_refused() {
        let (dir, mem, v) = stored_vault();
        let (a, b) = (add(&v, None), add(&v, None));
        fs::write(dir.join(&a).join("payload.bin"), b"CHANGED").unwrap();
        assert!(seal(&v, &a).await.is_err(), "a changed document is not moved");
        fs::write(dir.join(&a).join("payload.bin"), b"PAYLOAD").unwrap();
        move_out(&v, &mem, &a).await;
        move_out(&v, &mem, &b).await;
        let other = mem.0.lock().unwrap()[&b].clone();
        mem.0.lock().unwrap().insert(a.clone(), other);
        assert!(v.read_file(&a, "payload.bin").await.is_err(), "swapped");
        mem.1.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(v.read_file(&b, "payload.bin").await.is_err(), "an unreachable store is an error, not a missing document");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_cannot_be_written_leaves_nothing_behind() {
        let (dir, _, v) = stored_vault();
        let d = v.capsule_dir("aaaa", Utc::now()).unwrap();
        assert!(WormVault::write_durable(&d, &[("payload.bin", b"P"), ("no/such/folder", b"X"), ("manifest.json", b"M")]).is_err());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        WormVault::write_durable(&d, &[("payload.bin", b"P"), ("manifest.json", b"M")]).unwrap();
        assert_eq!(fs::read(d.join("payload.bin")).unwrap(), b"P");
        assert_eq!(fs::read_dir(&d).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn worm_update_receipt_is_crash_idempotent_and_blocks_tampering() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-vault-rcpt-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let vault = WormVault::new(dir.clone()).unwrap();
        let env_id = uuid::Uuid::now_v7().to_string();
        let (rel, manifest1) = vault
            .store_capsule(&env_id, "AS2", "OUTBOUND", "<msg@test>", Some(b"WIRE"), b"PAYLOAD", None)
            .unwrap();
        assert!(manifest1.receipt_sha256.is_none());

        // First seal succeeds
        vault.update_receipt(&rel, b"SIGNED-MDN-BYTES").await.unwrap();
        // Identical retry (simulating crash recovery between receipt write and manifest update) succeeds idempotently!
        vault.update_receipt(&rel, b"SIGNED-MDN-BYTES").await.unwrap();
        // Tampered / differing receipt MUST still be rejected as a WORM violation!
        assert!(vault.update_receipt(&rel, b"DIFFERENT-MDN-BYTES").await.is_err());

        let m_bytes = vault.read_file(&rel, "manifest.json").await.unwrap().unwrap();
        let m2: EvidenceManifest = serde_json::from_slice(&m_bytes).unwrap();
        assert_eq!(m2.receipt_sha256.as_deref(), Some(sha256_hex(b"SIGNED-MDN-BYTES").as_str()));

        // Verified wire evidence succeeds when intact and fails closed if raw_wire.bin or payload.bin is tampered!
        let (p, w, _) = vault.read_verified_wire_evidence(&rel).await.unwrap();
        assert_eq!(p, b"PAYLOAD");
        assert_eq!(w, b"WIRE");
        assert_eq!(vault.read_verified_payload(&rel, &sha256_hex(b"PAYLOAD")).await.unwrap(), b"PAYLOAD");
        std::fs::write(dir.join(&rel).join("raw_wire.bin"), b"WRONG").unwrap();
        assert!(vault.read_verified_wire_evidence(&rel).await.is_err());
        std::fs::write(dir.join(&rel).join("payload.bin"), b"TAMPERED").unwrap();
        assert!(vault.read_verified_payload(&rel, &sha256_hex(b"PAYLOAD")).await.is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

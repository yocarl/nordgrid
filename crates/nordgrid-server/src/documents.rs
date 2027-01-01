//! Moves old documents from this server to S3 storage and reads them back when someone opens one.
//! Either with S3 keys of its own (NORDGRID_S3_*), or through links from the control plane, so that a
//! hosted gateway never holds storage keys (NORDGRID_DOCUMENTS_URL and _TOKEN, set by the agent).
//! Copies of the same age in the SFTP folders are removed too.

use anyhow::{Context, Result, bail};
use base64::Engine;
use chrono::{DateTime, Utc};
use futures::StreamExt;
use futures::stream::FuturesUnordered;
use md5::Md5;
use nordgrid_core::db::Database;
use nordgrid_core::fleet::{DocumentGrant, DocumentRequest};
use nordgrid_core::logs::LogHub;
use nordgrid_core::s3::Signer;
use nordgrid_core::secrets::SecretCipher;
use nordgrid_core::vault::{DocumentStore, FromStore, STORAGE_DOWN, WormVault};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use tokio::runtime::Handle;

/// Settings in the database: how far the move has come, how much was moved, and why it last failed.
pub const MOVED_UNTIL: &str = "documents_moved_until";
pub const MOVED_BYTES: &str = "documents_moved_bytes";
pub const ERROR: &str = "documents_error";

const DEFAULT_DAYS: i64 = 30;
/// Not right after a start, so an upgrade that has to be rolled back has not moved anything yet.
const FIRST_PASS: Duration = Duration::from_secs(600);
/// A document that got a receipt, or was restored, stays this long, so that the backup has it before it leaves.
const SETTLED: Duration = Duration::from_secs(3600);
const BETWEEN_PASSES: Duration = Duration::from_secs(6 * 3600);
const AFTER_ERROR: Duration = Duration::from_secs(1800);
/// Documents that are moved at the same time. The time goes to waiting for the storage's answers.
const AT_ONCE: usize = 16;
/// Bytes of documents that are moved at the same time. A larger document goes alone.
const IN_MEMORY: u64 = if cfg!(test) { 1 << 20 } else { 16 << 20 };
/// How often a move writes down how much it has moved. Once for each document would hold up the database.
const SAVE_COUNT: Duration = Duration::from_secs(1);
/// Wait when the storage or the control plane is busy. Ten times longer for each further refusal in a row, at most
/// a minute, so that a limit counted per minute is over before the move gives up.
const WHEN_BUSY: Duration = Duration::from_micros(if cfg!(test) { 200 } else { 100_000 });
const BUSY_AT_MOST: Duration = Duration::from_secs(60);

#[derive(Clone)]
enum Access {
    Keys { signer: Signer, bucket: String },
    ControlPlane { url: String, token: String },
}

/// The answers 429 and 503, which ask for fewer requests.
#[derive(Debug)]
struct Busy(String);

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Busy {}

fn refusal(status: reqwest::StatusCode, text: String) -> anyhow::Error {
    if matches!(status.as_u16(), 429 | 503) { Busy(text).into() } else { anyhow::Error::msg(text) }
}

/// What became of one document.
enum Step {
    Moved(u64),
    /// Stored, but a receipt arrived meanwhile. The next pass takes it.
    Changed,
    /// Changed too recently to be moved.
    Recent,
    /// An unfinished one that no message refers to was deleted.
    Cleared,
    Failed(anyhow::Error),
    /// Failed because of the storage.
    Refused(anyhow::Error),
}

#[derive(Clone)]
pub struct Documents {
    access: Access,
    http: reqwest::Client,
    /// With a read timeout. For uploads that one would also count the time spent sending.
    reads: reqwest::Client,
    pub days: i64,
}

impl Documents {
    pub fn from_env() -> Result<Option<Self>> {
        Self::from_settings(|k| std::env::var(k).ok())
    }

    fn from_settings(var: impl Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        let get = |k: &str| var(k).map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        const KEYS: [&str; 4] = ["NORDGRID_S3_ENDPOINT", "NORDGRID_S3_BUCKET", "NORDGRID_S3_ACCESS_KEY_ID", "NORDGRID_S3_SECRET_ACCESS_KEY"];
        let access = match (KEYS.map(get), get("NORDGRID_DOCUMENTS_URL"), get("NORDGRID_DOCUMENTS_TOKEN")) {
            ([Some(endpoint), Some(bucket), Some(id), Some(secret)], ..) => {
                let region = get("NORDGRID_S3_REGION").unwrap_or_else(|| "auto".into());
                Access::Keys { signer: Signer::new(&endpoint, &region, &id, &secret)?, bucket }
            }
            ([None, None, None, None], Some(url), Some(token)) => Access::ControlPlane { url, token },
            ([None, None, None, None], None, None) => return Ok(None),
            ([None, None, None, None], ..) => bail!("NORDGRID_DOCUMENTS_URL and NORDGRID_DOCUMENTS_TOKEN belong together"),
            _ => bail!("document storage needs {} together", KEYS.join(", ")),
        };
        let days = match get("NORDGRID_DOCUMENT_DAYS") {
            None => DEFAULT_DAYS,
            Some(d) => d.parse().ok().filter(|d| (1..=36500).contains(d)).context("NORDGRID_DOCUMENT_DAYS must be a number of days, at least 1")?,
        };
        // A redirect could carry the token or a document somewhere else.
        let client = || reqwest::Client::builder().connect_timeout(Duration::from_secs(10)).redirect(reqwest::redirect::Policy::none());
        Ok(Some(Self { access, http: client().build()?, reads: client().read_timeout(Duration::from_secs(30)).build()?, days }))
    }

    /// Lets the vault read documents that have been moved.
    pub fn attach(&self, vault: WormVault, cipher: Option<SecretCipher>) -> Result<WormVault> {
        let cipher = cipher.context("moving documents to storage needs NORDGRID_MASTER_KEY, which encrypts them")?;
        Ok(vault.with_store(Box::new(self.clone()), cipher))
    }

    /// `md5` is set to store a document. It lets the storage refuse a damaged upload, and buckets with Object
    /// Lock demand it.
    async fn grant(&self, name: &str, md5_base64: Option<String>) -> Result<DocumentGrant> {
        match &self.access {
            Access::Keys { signer, bucket } => {
                let method = if md5_base64.is_some() { "PUT" } else { "GET" };
                let headers: BTreeMap<_, _> = md5_base64.map(|m| ("content-md5".to_string(), m)).into_iter().collect();
                let url = signer.url(method, bucket, &format!("documents/{name}.ngdoc"), &[], &headers, 3600, Utc::now());
                Ok(DocumentGrant { url, headers })
            }
            Access::ControlPlane { url, token } => {
                let req = DocumentRequest { name: name.into(), md5_base64 };
                let r = self.http.post(url).bearer_auth(token).timeout(Duration::from_secs(20)).json(&req).send().await.context("contact the control plane")?;
                if !r.status().is_success() {
                    return Err(refusal(r.status(), format!("the control plane answered {}", r.status())));
                }
                Ok(serde_json::from_slice(&r.bytes().await?)?)
            }
        }
    }

    async fn put(&self, name: &str, data: Vec<u8>) -> Result<()> {
        let md5 = base64::engine::general_purpose::STANDARD.encode(Md5::digest(&data));
        let grant = self.grant(name, Some(md5)).await?;
        // Enough for a line that sends 2 Mbit/s, shared with the others that are on their way.
        let limit = Duration::from_secs(60 + IN_MEMORY.max(data.len() as u64) / 250_000);
        let mut req = self.http.put(&grant.url).timeout(limit).body(data);
        for (k, v) in &grant.headers {
            req = req.header(k, v);
        }
        check(sent(req.send().await)?).await.map(|_| ())
    }

    async fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let grant = self.grant(name, None).await?;
        let r = sent(self.reads.get(&grant.url).send().await)?;
        if r.status() == 404 {
            let text = sent(r.text().await)?;
            // A wrong bucket name also answers 404, but says nothing about the document.
            return if text.contains("NoSuchKey") { Ok(None) } else { bail!("the storage answered 404: {}", short(&text)) };
        }
        Ok(Some(sent(check(r).await?.bytes().await)?.into()))
    }

    /// Moves everything that is old enough, several documents at a time. Returns the number of documents and what
    /// went wrong with the rest.
    async fn pass(&self, vault: &WormVault, db: &Database) -> Result<(usize, Vec<String>)> {
        let cutoff = Utc::now() - chrono::Duration::days(self.days);
        let v = vault.clone();
        let mut old = tokio::task::spawn_blocking(move || v.older_than(cutoff)).await??.into_iter();
        let (mut moved, mut left, mut refused, mut failed, mut broken) = (0, 0, 0, Vec::new(), None);
        let (mut unsaved, mut saved) = (0, Instant::now());
        let (mut running, mut in_memory, mut next) = (FuturesUnordered::new(), 0, None);
        // How many at a time, and how many were stored since that changed.
        let (mut at_once, mut stored) = (AT_ONCE, 0);
        // After a refusal nothing starts until the others are done, so that together they count as one.
        let (mut hold, mut busy) = (false, false);
        loop {
            while !hold && broken.is_none() && running.len() < at_once {
                if next.is_none() {
                    let Some(name) = old.next() else { break };
                    let (v, n) = (vault.clone(), name.clone());
                    // One whose size is not known goes alone too.
                    let size = tokio::task::spawn_blocking(move || v.size(&n)).await?.unwrap_or(IN_MEMORY).min(IN_MEMORY);
                    next = Some((name, size));
                }
                let Some((name, size)) = next.take_if(|(_, size)| in_memory + *size <= IN_MEMORY) else { break };
                in_memory += size;
                running.push(async move {
                    let step = self.move_one(vault, db, &name).await;
                    (name, size, step)
                });
            }
            let Some((name, size, step)) = running.next().await else {
                // At the fifth refusal in a row the storage is down or full. Trying all the others would only take time.
                if !hold || refused == 5 || broken.is_some() || (next.is_none() && old.len() == 0) {
                    break;
                }
                if busy {
                    tokio::time::sleep(BUSY_AT_MOST.min(WHEN_BUSY * 10u32.pow(refused - 1))).await;
                }
                (hold, busy) = (false, false);
                continue;
            };
            in_memory -= size;
            match step {
                Ok(step) => {
                    if let Step::Refused(e) = &step {
                        busy |= e.downcast_ref::<Busy>().is_some();
                    }
                    match step {
                        Step::Refused(_) if !hold => {
                            refused += 1;
                            (at_once, stored, hold) = ((at_once / 2).max(1), 0, true);
                        }
                        Step::Moved(_) | Step::Changed if !hold => {
                            (refused, stored) = (0, stored + 1);
                            if stored >= at_once {
                                (at_once, stored) = (AT_ONCE.min(at_once + 1), 0);
                            }
                        }
                        _ => {}
                    }
                    match step {
                        Step::Moved(bytes) => {
                            moved += 1;
                            unsaved += bytes;
                        }
                        Step::Changed | Step::Recent => left += 1,
                        Step::Cleared => {}
                        Step::Failed(e) | Step::Refused(e) => failed.push(format!("{name}: {e:#}")),
                    }
                }
                Err(e) => broken = Some(e),
            }
            if unsaved > 0 && (running.is_empty() || saved.elapsed() >= SAVE_COUNT) {
                let total = db.get_setting(MOVED_BYTES)?.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
                db.set_setting(MOVED_BYTES, &(total + unsaved).to_string())?;
                (unsaved, saved) = (0, Instant::now());
            }
        }
        if let Some(e) = broken {
            return Err(e);
        }
        if failed.is_empty() && left == 0 {
            db.set_setting(MOVED_UNTIL, &cutoff.to_rfc3339())?;
        }
        Ok((moved, failed))
    }

    /// An error means that the whole pass cannot go on.
    async fn move_one(&self, vault: &WormVault, db: &Database, name: &str) -> Result<Step> {
        let (v, n) = (vault.clone(), name.to_string());
        let mut sealed = match tokio::task::spawn_blocking(move || Handle::current().block_on(v.seal(&n, SystemTime::now() - SETTLED))).await? {
            Ok(Some(s)) => s,
            Ok(None) => return Ok(Step::Recent),
            Err(e) => {
                if !db.has_vault_dir(name)? && vault.remove_unfinished(name)? {
                    return Ok(Step::Cleared);
                }
                return Ok(if e.to_string() == STORAGE_DOWN { Step::Refused(e) } else { Step::Failed(e) });
            }
        };
        if let Err(e) = self.store(name, std::mem::take(&mut sealed.data)).await {
            return Ok(Step::Refused(e));
        }
        let (v, n) = (vault.clone(), name.to_string());
        Ok(tokio::task::spawn_blocking(move || v.remove_stored(&n, &sealed)).await??.map_or(Step::Changed, Step::Moved))
    }

    /// Stores a document and reads it back. Only what the storage can return unharmed may be deleted here.
    async fn store(&self, name: &str, data: Vec<u8>) -> Result<()> {
        let hash = Sha256::digest(&data);
        self.put(name, data).await.context("store")?;
        let back = self.get(name).await.context("read back")?.context("the storage did not keep the document")?;
        if Sha256::digest(&back) != hash {
            bail!("the storage gave back something else than was stored");
        }
        Ok(())
    }

    pub async fn run(self, vault: WormVault, db: Database, logs: LogHub, sftp_root: PathBuf) {
        let mut wait = FIRST_PASS;
        loop {
            tokio::time::sleep(wait).await;
            let failed = match self.pass(&vault, &db).await {
                Ok((moved, failed)) => {
                    if moved > 0 {
                        logs.info("SYSTEM", "nordgrid::documents", None, format!("Moved {moved} document(s) older than {} days to storage", self.days));
                    }
                    failed
                }
                Err(e) => vec![format!("{e:#}")],
            };
            if let Err(e) = db.clear_previews(Utc::now() - chrono::Duration::days(self.days)) {
                tracing::error!("clear old previews: {e:#}");
            }
            let cutoff = SystemTime::now() - Duration::from_secs(self.days as u64 * 86400);
            match clear_sftp(&sftp_root, &db, &vault, cutoff).await {
                Ok(0) => {}
                Ok(n) => logs.info("SFTP", "nordgrid::documents", None, format!("Removed {n} file(s) older than {} days from the SFTP folders. The documents are in the archive", self.days)),
                Err(e) => logs.error("SFTP", "nordgrid::documents", None, format!("Old files in the SFTP folders could not be removed: {e:#}")),
            }
            let error = failed.first().map(|f| if failed.len() > 1 { format!("{f} (and {} more)", failed.len() - 1) } else { f.clone() }).unwrap_or_default();
            if !error.is_empty() {
                logs.error("SYSTEM", "nordgrid::documents", None, format!("Old documents could not be moved to storage and stay on this server: {error}"));
            }
            if let Err(e) = db.set_setting(ERROR, &error) {
                tracing::error!("save the state of document storage: {e:#}");
            }
            wait = if error.is_empty() { BETWEEN_PASSES } else { AFTER_ERROR };
        }
    }
}

impl DocumentStore for Documents {
    fn get<'a>(&'a self, name: &'a str) -> FromStore<'a> {
        Box::pin(Documents::get(self, name))
    }
}

/// Partners' uploads and files waiting to be collected are extra copies of archived documents, and nobody else
/// removes them. A file that the archive cannot give back, such as an unfinished upload, stays.
async fn clear_sftp(root: &Path, db: &Database, vault: &WormVault, cutoff: SystemTime) -> Result<usize> {
    let mut removed = 0;
    for (path, written) in sftp_files(root)? {
        if written >= cutoff {
            continue;
        }
        // The partner can remove files at any time, so one that is gone is fine.
        let Ok(data) = std::fs::read(&path) else { continue };
        let hash = hex::encode(Sha256::digest(&data));
        let mut archived = false;
        for dir in db.vault_dirs(&hash)? {
            archived = archived || vault.read_verified_payload(&dir, &hash).await.is_ok();
        }
        if !archived {
            continue;
        }
        // Taken aside first, in case a new document with the same name was put there a moment ago.
        let aside = path.with_file_name(format!(".old-{}.tmp", uuid::Uuid::new_v4().simple()));
        if std::fs::rename(&path, &aside).is_err() {
            continue;
        }
        if std::fs::metadata(&aside)?.modified()? == written {
            std::fs::remove_file(&aside)?;
            removed += 1;
        } else {
            std::fs::rename(&aside, &path)?;
        }
    }
    Ok(removed)
}

/// Every file in the partners' folders, subfolders included, and when it was written. Links are not followed.
pub fn sftp_files(root: &Path) -> Result<Vec<(PathBuf, SystemTime)>> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, SystemTime)>) -> Result<()> {
        for e in std::fs::read_dir(dir)? {
            let e = e?;
            let Ok(meta) = e.metadata() else { continue };
            if meta.is_dir() {
                walk(&e.path(), out)?;
            } else if meta.is_file() {
                out.push((e.path(), meta.modified()?));
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    if root.exists() {
        for account in std::fs::read_dir(root)? {
            let account = account?.path();
            for folder in ["inbound", "outbound"].map(|f| account.join(f)).iter().filter(|f| f.is_dir()) {
                walk(folder, &mut out)?;
            }
        }
    }
    Ok(out)
}

pub fn moved_until(db: &Database) -> Result<Option<DateTime<Utc>>> {
    Ok(db.get_setting(MOVED_UNTIL)?.and_then(|v| v.parse().ok()))
}

/// A signed URL works like a password while it lasts, so it must not end up in errors or logs.
fn sent<T>(r: reqwest::Result<T>) -> Result<T> {
    r.map_err(|e| e.without_url()).context("contact document storage")
}

fn short(s: &str) -> String {
    s.chars().take(300).collect()
}

async fn check(r: reqwest::Response) -> Result<reqwest::Response> {
    if r.status().is_success() {
        return Ok(r);
    }
    let (s, t) = (r.status(), r.text().await.unwrap_or_default());
    Err(refusal(s, format!("the storage answered {s}: {}", short(&t))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;
    use axum::extract::{Path as UrlPath, State};
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{post, put};
    use axum::{Json, Router};
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct Fake {
        objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        damage: Arc<Mutex<bool>>,
        base: Arc<Mutex<String>>,
        load: Arc<Mutex<Load>>,
    }

    #[derive(Default)]
    struct Load {
        now: usize,
        most: usize,
        bytes: usize,
        most_bytes: usize,
        uploads: usize,
        /// This many of the next uploads are refused.
        busy: usize,
        /// Status for refused uploads; defaults to 503.
        refuse_status: Option<StatusCode>,
        /// This many of the next control-plane grant calls answer 429.
        control_busy: usize,
        delay: Duration,
    }

    async fn fake_put(State(f): State<Fake>, UrlPath(key): UrlPath<String>, h: HeaderMap, body: Bytes) -> StatusCode {
        if h.get("content-md5").and_then(|v| v.to_str().ok()) != Some(&base64::engine::general_purpose::STANDARD.encode(Md5::digest(&body))) {
            return StatusCode::BAD_REQUEST;
        }
        let (refused, status, delay) = {
            let mut l = f.load.lock().unwrap();
            l.uploads += 1;
            l.now += 1;
            l.bytes += body.len();
            (l.most, l.most_bytes) = (l.most.max(l.now), l.most_bytes.max(l.bytes));
            let refused = l.busy > 0;
            l.busy = l.busy.saturating_sub(1);
            (refused, l.refuse_status.unwrap_or(StatusCode::SERVICE_UNAVAILABLE), l.delay)
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        {
            let mut l = f.load.lock().unwrap();
            l.now -= 1;
            l.bytes -= body.len();
        }
        if refused {
            return status;
        }
        let mut b = body.to_vec();
        if *f.damage.lock().unwrap() {
            b[20] ^= 1;
        }
        f.objects.lock().unwrap().insert(key, b);
        StatusCode::OK
    }

    async fn fake_get(State(f): State<Fake>, UrlPath(key): UrlPath<String>) -> (StatusCode, Vec<u8>) {
        match f.objects.lock().unwrap().get(&key) {
            Some(b) => (StatusCode::OK, b.clone()),
            None => (StatusCode::NOT_FOUND, b"<Error><Code>NoSuchKey</Code></Error>".to_vec()),
        }
    }

    async fn fake_control(State(f): State<Fake>, h: HeaderMap, Json(r): Json<DocumentRequest>) -> Result<Json<DocumentGrant>, StatusCode> {
        if h.get("authorization").is_none_or(|v| v != "Bearer tok") {
            return Err(StatusCode::UNAUTHORIZED);
        }
        {
            let mut l = f.load.lock().unwrap();
            if l.control_busy > 0 {
                l.control_busy -= 1;
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
        }
        let headers = r.md5_base64.map(|m| ("content-md5".to_string(), m)).into_iter().collect();
        Ok(Json(DocumentGrant { url: format!("{}/b/cp/{}", f.base.lock().unwrap(), r.name), headers }))
    }

    async fn setup() -> (Fake, String, PathBuf) {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let f = Fake::default();
        let app = Router::new().route("/b/{*key}", put(fake_put).get(fake_get)).route("/sign", post(fake_control)).layer(axum::extract::DefaultBodyLimit::disable()).with_state(f.clone());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        *f.base.lock().unwrap() = base.clone();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-documents-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        (f, base, dir)
    }

    fn documents(vars: &[(&str, &str)]) -> Result<Option<Documents>> {
        let vars: BTreeMap<String, String> = vars.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        Documents::from_settings(|k| vars.get(k).cloned())
    }

    fn cipher() -> Option<SecretCipher> {
        Some(SecretCipher::from_raw_key(&"k".repeat(40)).unwrap())
    }

    fn age(p: &Path, days: i64) {
        std::fs::File::open(p).unwrap().set_modified(SystemTime::now() - Duration::from_secs(days as u64 * 86400)).unwrap();
    }

    /// Stores a document and makes it `days` old.
    fn add(vault: &WormVault, days: i64) -> String {
        add_payload(vault, days, b"PAYLOAD")
    }

    fn add_payload(vault: &WormVault, days: i64, payload: &[u8]) -> String {
        let (rel, mut m) = vault.store_capsule(&uuid::Uuid::now_v7().to_string(), "AS2", "INBOUND", "<m@t>", Some(b"WIRE"), payload, None).unwrap();
        m.created_at -= chrono::Duration::days(days);
        std::fs::write(vault.root().join(&rel).join("manifest.json"), serde_json::to_vec(&m).unwrap()).unwrap();
        // The folder names the month too, so a document that old belongs in another one.
        let moved = format!("{}/{}", m.created_at.format("%Y/%m"), rel.rsplit('/').next().unwrap());
        std::fs::create_dir_all(vault.root().join(&moved).parent().unwrap()).unwrap();
        if moved != rel {
            std::fs::rename(vault.root().join(&rel), vault.root().join(&moved)).unwrap();
        }
        age(&vault.root().join(&moved), days);
        moved
    }

    async fn moves_and_reads_back(d: Documents, dir: &Path) {
        let vault = d.attach(WormVault::new(dir.join("vault")).unwrap(), cipher()).unwrap();
        let db = Database::open(&dir.join("t.sqlite")).unwrap();
        let (old, new) = (add(&vault, 31), add(&vault, 29));
        assert_eq!(d.pass(&vault, &db).await.unwrap(), (1, vec![]));
        assert!(!vault.root().join(&old).exists() && vault.root().join(&new).exists());
        assert_eq!(vault.read_file(&old, "payload.bin").await.unwrap().unwrap(), b"PAYLOAD");
        assert_eq!((Utc::now() - moved_until(&db).unwrap().unwrap()).num_days(), 30);
        assert!(db.get_setting(MOVED_BYTES).unwrap().unwrap().parse::<u64>().unwrap() > 14);
        assert_eq!(d.pass(&vault, &db).await.unwrap(), (0, vec![]));

        // One that just got a receipt or was restored waits until the backup has had time to take it.
        let (fresh, until) = (add(&vault, 31), moved_until(&db).unwrap());
        age(&vault.root().join(&fresh), 0);
        assert_eq!(d.pass(&vault, &db).await.unwrap(), (0, vec![]));
        assert!(vault.root().join(&fresh).exists() && moved_until(&db).unwrap() == until, "a restore must still fetch its backup");
        age(&vault.root().join(&fresh), 1);
        assert_eq!(d.pass(&vault, &db).await.unwrap(), (1, vec![]));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn old_documents_move_with_own_keys_and_through_the_control_plane() {
        let (f, base, dir) = setup().await;
        let own = documents(&[("NORDGRID_S3_ENDPOINT", &base), ("NORDGRID_S3_BUCKET", "b"), ("NORDGRID_S3_ACCESS_KEY_ID", "i"), ("NORDGRID_S3_SECRET_ACCESS_KEY", "s")]).unwrap().unwrap();
        moves_and_reads_back(own, &dir.join("own")).await;
        assert!(f.objects.lock().unwrap().keys().all(|k| k.starts_with("documents/")));
        let cp = documents(&[("NORDGRID_DOCUMENTS_URL", &format!("{base}/sign")), ("NORDGRID_DOCUMENTS_TOKEN", "tok")]).unwrap().unwrap();
        moves_and_reads_back(cp, &dir.join("cp")).await;
        assert_eq!(f.objects.lock().unwrap().keys().filter(|k| k.starts_with("cp/")).count(), 2);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_is_deleted_when_the_storage_damages_or_refuses_documents() {
        let (f, base, dir) = setup().await;
        let d = documents(&[("NORDGRID_DOCUMENTS_URL", &format!("{base}/sign")), ("NORDGRID_DOCUMENTS_TOKEN", "tok")]).unwrap().unwrap();
        let vault = d.attach(WormVault::new(dir.join("vault")).unwrap(), cipher()).unwrap();
        let db = Database::open(&dir.join("t.sqlite")).unwrap();
        let old = add(&vault, 40);
        *f.damage.lock().unwrap() = true;
        let (moved, failed) = d.pass(&vault, &db).await.unwrap();
        assert!(moved == 0 && failed[0].contains("something else"), "{failed:?}");
        *f.damage.lock().unwrap() = false;
        let wrong = documents(&[("NORDGRID_DOCUMENTS_URL", &format!("{base}/sign")), ("NORDGRID_DOCUMENTS_TOKEN", "bad")]).unwrap().unwrap();
        assert_eq!(wrong.pass(&vault, &db).await.unwrap().1.len(), 1);
        assert!(vault.root().join(&old).join("payload.bin").exists() && moved_until(&db).unwrap().is_none());

        // A damaged document stays and is reported. The others still move.
        std::fs::write(vault.root().join(&old).join("payload.bin"), b"CHANGED").unwrap();
        add(&vault, 40);
        let (moved, failed) = d.pass(&vault, &db).await.unwrap();
        assert_eq!((moved, failed.len()), (1, 1));
        assert!(vault.root().join(&old).exists() && moved_until(&db).unwrap().is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn several_documents_move_at_a_time_within_the_memory_limit() {
        let (f, base, dir) = setup().await;
        let d = documents(&[("NORDGRID_DOCUMENTS_URL", &format!("{base}/sign")), ("NORDGRID_DOCUMENTS_TOKEN", "tok")]).unwrap().unwrap();
        let vault = d.attach(WormVault::new(dir.join("vault")).unwrap(), cipher()).unwrap();
        let db = Database::open(&dir.join("t.sqlite")).unwrap();
        f.load.lock().unwrap().delay = Duration::from_millis(20);
        let small: Vec<_> = (0..24).map(|_| add(&vault, 40)).collect();
        let size = |rel: &String| std::fs::read_dir(vault.root().join(rel)).unwrap().map(|e| e.unwrap().metadata().unwrap().len()).sum::<u64>();
        let mut total: u64 = small.iter().map(size).sum();
        assert_eq!(d.pass(&vault, &db).await.unwrap(), (24, vec![]));
        let most = f.load.lock().unwrap().most;
        assert!((AT_ONCE / 2..=AT_ONCE).contains(&most), "{most} at a time");

        // Two of these fit, three do not.
        let large: Vec<_> = (0..4u8).map(|i| add_payload(&vault, 40, &vec![i; 400_000])).collect();
        assert!(large.iter().all(|rel| vault.size(rel) == Some(size(rel))));
        total += large.iter().map(size).sum::<u64>();
        *f.load.lock().unwrap() = Load { delay: Duration::from_millis(20), ..Default::default() };
        assert_eq!(d.pass(&vault, &db).await.unwrap(), (4, vec![]));
        let most = f.load.lock().unwrap().most_bytes as u64;
        assert!(most <= IN_MEMORY, "{most} bytes at a time");

        // One that is larger than the limit still moves.
        let huge = add_payload(&vault, 40, &vec![9; IN_MEMORY as usize + 1]);
        total += size(&huge);
        assert_eq!(d.pass(&vault, &db).await.unwrap(), (1, vec![]));
        assert_eq!(db.get_setting(MOVED_BYTES).unwrap().unwrap(), total.to_string());
        for (i, rel) in large.iter().enumerate() {
            assert!(vault.read_file(rel, "payload.bin").await.unwrap().unwrap() == vec![i as u8; 400_000]);
        }
        for rel in &small {
            assert_eq!(vault.read_file(rel, "payload.bin").await.unwrap().unwrap(), b"PAYLOAD");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn refusals_slow_the_move_down_and_five_in_a_row_stop_it() {
        let (f, base, dir) = setup().await;
        let d = documents(&[("NORDGRID_DOCUMENTS_URL", &format!("{base}/sign")), ("NORDGRID_DOCUMENTS_TOKEN", "tok")]).unwrap().unwrap();
        let vault = d.attach(WormVault::new(dir.join("vault")).unwrap(), cipher()).unwrap();
        let db = Database::open(&dir.join("t.sqlite")).unwrap();
        for _ in 0..32 {
            add(&vault, 40);
        }
        // The move waits only for this kind of refusal, and must recognise it wherever it comes from.
        f.load.lock().unwrap().busy = 1;
        assert!(d.store("2026/01/aa", vec![1; 40]).await.unwrap_err().downcast_ref::<Busy>().is_some());
        *f.load.lock().unwrap() = Load { busy: 1, refuse_status: Some(StatusCode::INTERNAL_SERVER_ERROR), ..Default::default() };
        assert!(d.store("2026/01/aa", vec![1; 40]).await.unwrap_err().downcast_ref::<Busy>().is_none());
        *f.load.lock().unwrap() = Load { control_busy: 1, ..Default::default() };
        assert!(d.store("2026/01/aa", vec![1; 40]).await.unwrap_err().downcast_ref::<Busy>().is_some());
        let down = refusal(reqwest::StatusCode::TOO_MANY_REQUESTS, "".into()).context(STORAGE_DOWN);
        assert!(down.to_string() == STORAGE_DOWN && down.downcast_ref::<Busy>().is_some());
        *f.load.lock().unwrap() = Load::default();
        // 16, 8, 4, 2 and 1 at a time, pausing between busy waves.
        f.load.lock().unwrap().busy = usize::MAX;
        let start = Instant::now();
        let (moved, failed) = d.pass(&vault, &db).await.unwrap();
        assert_eq!((moved, failed.len(), f.load.lock().unwrap().uploads), (0, 31, 31));
        assert!(start.elapsed() >= WHEN_BUSY * 1000, "busy refusals did not pause");
        assert_eq!(vault.older_than(Utc::now()).unwrap().len(), 32);

        // One busy moment is a single refusal, however many documents were on their way.
        f.load.lock().unwrap().busy = AT_ONCE;
        let (moved, failed) = d.pass(&vault, &db).await.unwrap();
        assert_eq!((moved, failed.len()), (32 - AT_ONCE, AT_ONCE));
        assert!(db.get_setting(MOVED_BYTES).unwrap().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) > 0);
        assert!(moved_until(&db).unwrap().is_none());
        assert_eq!(d.pass(&vault, &db).await.unwrap(), (AT_ONCE, vec![]));
        assert!(moved_until(&db).unwrap().is_some());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_incomplete_document_stays_only_if_a_message_refers_to_it() {
        let (_, base, dir) = setup().await;
        let d = documents(&[("NORDGRID_DOCUMENTS_URL", &format!("{base}/sign")), ("NORDGRID_DOCUMENTS_TOKEN", "tok")]).unwrap().unwrap();
        let vault = d.attach(WormVault::new(dir.join("vault")).unwrap(), cipher()).unwrap();
        let db = Database::open(&dir.join("t.sqlite")).unwrap();
        let sftp = nordgrid_sftp::SftpEngine::new(db.clone(), vault.clone(), LogHub::new(dir.join("logs")).unwrap(), dir.join("sftp")).unwrap();
        let conn = nordgrid_core::models::PartnerConnection::new_default("P".into(), nordgrid_core::models::Protocol::Sftp);
        db.upsert_connection(&conn).unwrap();
        sftp.ingest_inbound_file(&conn, "a.edi", b"ACCEPTED").unwrap();
        let dirs = db.vault_dirs(&hex::encode(Sha256::digest(b"ACCEPTED"))).unwrap();
        let msg = db.get_message(dirs[0].rsplit('/').next().unwrap()).unwrap().unwrap();
        let (accepted, unfinished) = (msg.vault_dir.clone().unwrap(), add(&vault, 40));
        for rel in [&accepted, &unfinished] {
            std::fs::remove_file(vault.root().join(rel).join("manifest.json")).unwrap();
            age(&vault.root().join(rel), 40);
        }
        // The folder of this month is only looked at on the last days of a 30 day limit, so the limit is shortened.
        let d = Documents { days: 0, ..d };
        let (moved, failed) = d.pass(&vault, &db).await.unwrap();
        assert!(moved == 0 && failed.len() == 1 && failed[0].starts_with(&accepted), "{failed:?}");
        assert!(vault.root().join(&accepted).join("payload.bin").exists() && !vault.root().join(&unfinished).exists());

        // A new delivery of an old document does not keep its text here.
        let delivery = nordgrid_core::models::DeliveryRecord {
            id: "d".into(), message_uuid: msg.id.clone(), message_id: msg.message_id.clone(), protocol: msg.protocol, filename: "a".into(), doc_type: "".into(), doc_number: "".into(),
            channel: "WEBHOOK".into(), target: "".into(), status: "DELIVERED".into(), http_status: None, latency_ms: None, hmac_verified: None, headers: Default::default(),
            response_body: Some("ok".into()), error_message: None, payload_preview: "ACCEPTED".into(), delivered_at: Utc::now() + chrono::Duration::days(40),
        };
        db.insert_delivery(&delivery).unwrap();
        db.clear_previews(msg.created_at).unwrap();
        assert_eq!(db.list_deliveries(9).unwrap()[0].payload_preview, "ACCEPTED");
        db.clear_previews(msg.created_at + chrono::Duration::seconds(1)).unwrap();
        assert_eq!(db.list_deliveries(9).unwrap()[0].payload_preview, "");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn only_old_and_archived_files_leave_the_sftp_folders() {
        let (_, _, dir) = setup().await;
        let db = Database::open(&dir.join("t.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let sftp = nordgrid_sftp::SftpEngine::new(db.clone(), vault.clone(), LogHub::new(dir.join("logs")).unwrap(), dir.join("sftp")).unwrap();
        let conn = nordgrid_core::models::PartnerConnection::new_default("P".into(), nordgrid_core::models::Protocol::Sftp);
        db.upsert_connection(&conn).unwrap();
        sftp.ingest_inbound_file(&conn, "a.edi", b"ARCHIVED").unwrap();
        let folders = [dir.join("sftp/p/inbound"), dir.join("sftp/p/outbound"), dir.join("sftp/p/inbound/2026/orders")];
        for f in &folders {
            std::fs::create_dir_all(f).unwrap();
            for (name, data, days) in [("old", b"ARCHIVED", 31), ("new", b"ARCHIVED", 29), ("never-archived", b"UNKNOWN!", 31)] {
                std::fs::write(f.join(name), data).unwrap();
                std::fs::File::options().write(true).open(f.join(name)).unwrap().set_modified(SystemTime::now() - Duration::from_secs(days * 86400)).unwrap();
            }
        }
        let clear = async || clear_sftp(&dir.join("sftp"), &db, &vault, SystemTime::now() - Duration::from_secs(30 * 86400)).await.unwrap();
        let payload = vault.root().join(&db.vault_dirs(&hex::encode(Sha256::digest(b"ARCHIVED"))).unwrap()[0]).join("payload.bin");
        std::fs::write(&payload, b"DAMAGED!").unwrap();
        assert_eq!(clear().await, 0, "the last good copy stays");
        std::fs::write(&payload, b"ARCHIVED").unwrap();
        assert_eq!(clear().await, 3);
        for f in &folders {
            assert!(!f.join("old").exists() && f.join("new").exists() && f.join("never-archived").exists());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn incomplete_settings_are_refused() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        assert!(documents(&[]).unwrap().is_none());
        assert!(documents(&[("NORDGRID_S3_ENDPOINT", ""), ("NORDGRID_S3_BUCKET", " ")]).unwrap().is_none(), "empty means not set");
        assert!(documents(&[("NORDGRID_S3_BUCKET", "b")]).is_err());
        assert!(documents(&[("NORDGRID_DOCUMENTS_URL", "https://x")]).is_err());
        let full = [("NORDGRID_DOCUMENTS_URL", "https://x"), ("NORDGRID_DOCUMENTS_TOKEN", "t")];
        for bad in ["0", "-1", "soon"] {
            assert!(documents(&[full[0], full[1], ("NORDGRID_DOCUMENT_DAYS", bad)]).is_err(), "{bad}");
        }
        assert_eq!(documents(&full).unwrap().unwrap().days, 30);
        assert!(documents(&full).unwrap().unwrap().attach(WormVault::new(std::env::temp_dir().join("ng-no-key")).unwrap(), None).is_err());
    }

    #[test]
    fn a_storage_that_never_answers_holds_up_nobody() {
        use nordgrid_core::offload::{large_document, off_workers};
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-documents-{}", uuid::Uuid::new_v4().simple()));
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(64).enable_all().build().unwrap();
        let in_time = rt.block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!("http://{}", l.local_addr().unwrap());
            tokio::spawn(async move {
                let mut open = Vec::new();
                while let Ok(c) = l.accept().await {
                    open.push(c);
                }
            });
            let d = documents(&[("NORDGRID_S3_ENDPOINT", &base), ("NORDGRID_S3_BUCKET", "b"), ("NORDGRID_S3_ACCESS_KEY_ID", "i"), ("NORDGRID_S3_SECRET_ACCESS_KEY", "s")]).unwrap().unwrap();
            let vault = d.attach(WormVault::new(dir.join("vault")).unwrap(), cipher()).unwrap();
            // More than may work at once, and more than Tokio has threads.
            let open = |size| {
                let vault = vault.clone();
                tokio::spawn(off_workers(async move { crate::api::read_document(&vault, Some("2020/01/aaaa"), size, ["payload.bin"]).await.0.is_ok() }))
            };
            let mut viewers = Vec::new();
            for _ in 0..10 {
                viewers.extend((0..20).map(|i| open(if i % 2 == 0 { 2 << 20 } else { 10 })));
                // The system refuses connections that come in too fast.
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            let other = tokio::spawn(off_workers(async { large_document(2 << 20).await.is_some() }));
            let in_time = tokio::time::timeout(Duration::from_secs(5), other).await;
            assert!(viewers.iter().all(|v| !v.is_finished()), "they still wait for the storage");
            in_time.is_ok()
        });
        rt.shutdown_background();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(in_time, "a large document waited for others' storage");
    }
}

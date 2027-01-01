use crate::models::{
    CertificateRecord, DashboardStats, DeliveryRecord, DeliverySettings, Direction, ListenerStatus,
    MessageFilter, MessageRecord, MessageStatus, OutboundJob, PartnerConnection, PendingJobSpec,
    PlatformInfo, Protocol, TransferEvent, url_for_logs,
};
use crate::places::WAITING_FOR_PLACE;
use crate::search::SearchIndex;
use crate::secrets::{SecretCipher, decrypt_opt, encrypt_opt};
use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, ToSql, TransactionBehavior, params};
use std::collections::BTreeMap;
use std::ops::{Deref, DerefMut};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError};

/// Where a job goes: its URL, or its connection when it has none. `idx_jobs_by_target` is built on this exact text.
const JOB_TARGET: &str = "COALESCE(NULLIF(target_url, ''), NULLIF(connection_id, ''), kind)";

/// Setting: `<rowid> <envelope_uuid>` of the newest replay-protection claim that was checked at the last start, `0 ` if there was none.
const DEDUP_CHECKED: &str = "dedup_checked";

/// The setting that says which step of removing old plaintext secrets is left.
const SECRET_CLEANUP: &str = "secret_cleanup";

#[derive(Clone)]
pub struct Database {
    /// Before `writer`, so that they close first: only a connection that can write removes the write-ahead log.
    readers: Arc<Readers>,
    /// The only connection that writes. Use `conn`, `write` or `write_unflushed`.
    writer: Arc<Mutex<Writer>>,
    /// How many are on their way into the open group of `writer`.
    coming: Arc<AtomicUsize>,
    search: Arc<SearchIndex>,
    cipher: Option<Arc<SecretCipher>>,
    /// Documents whose claim could not be released, as when the disk is full. The next claim takes theirs over, so
    /// that the partner can send the document again without a restart.
    unreleased: Arc<Mutex<Vec<String>>>,
}

const MAX_READERS: usize = 4;

/// Connections for reads, opened when first needed and then kept. With the write-ahead log a read never waits for a
/// write or for another read, and it sees everything that was committed before it began.
struct Readers {
    path: PathBuf,
    slots: Vec<Mutex<Option<Connection>>>,
}

/// What a job leaves behind, saved together with its result.
#[derive(Default)]
pub struct JobReport {
    pub delivery: Option<DeliveryRecord>,
    pub events: Vec<(&'static str, String)>,
}

struct Writer {
    conn: Connection,
    /// Whether a commit returns only once it is on disk.
    flushes: bool,
    /// Writes that share the transaction that is open now, and so its flush.
    group: Option<Arc<Group>>,
    members: usize,
}

/// So many writes share a flush at most, so that the first of them does not wait for long.
const MAX_GROUP: usize = 64;

/// How the shared transaction ended: true when it is on disk, false when none of it was kept.
#[derive(Default)]
struct Group {
    kept: Mutex<Option<bool>>,
    ended: Condvar,
}

impl Group {
    fn wait(&self) -> bool {
        let kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        let kept = self.ended.wait_while(kept, |k| k.is_none()).unwrap_or_else(|e| e.into_inner());
        kept.unwrap_or(false)
    }
}

impl Writer {
    fn set_flushes(&mut self, flushes: bool) -> rusqlite::Result<()> {
        if self.flushes != flushes {
            // NORMAL still keeps the order: whatever is flushed later takes all earlier commits along.
            self.conn.execute_batch(if flushes { "PRAGMA synchronous = FULL" } else { "PRAGMA synchronous = NORMAL" })?;
            self.flushes = flushes;
        }
        Ok(())
    }

    fn transaction<T>(&mut self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let done = f(&tx)?;
        tx.commit()?;
        Ok(done)
    }

    /// Runs `f` as one member of the group, and starts a group if there is none. An error or a panic in `f` undoes
    /// only what `f` did.
    fn join<T>(&mut self, f: impl FnOnce(&Connection) -> Result<T>) -> Result<(Arc<Group>, std::thread::Result<Result<T>>)> {
        let group = match &self.group {
            Some(group) => group.clone(),
            None => {
                self.set_flushes(true)?;
                self.conn.execute_batch("BEGIN IMMEDIATE")?;
                self.members = 0;
                self.group.insert(Arc::default()).clone()
            }
        };
        self.members += 1;
        let conn = &mut self.conn;
        let done = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let part = conn.savepoint()?;
            let done = f(&part)?;
            part.commit()?;
            Ok(done)
        }));
        Ok((group, done))
    }

    /// Commits the group, if there is one, and tells its members.
    fn end_group(&mut self) {
        let Some(group) = self.group.take() else { return };
        // SQLite may have ended the transaction itself, for example when the disk is full. Then nothing is left of it.
        let kept = !self.conn.is_autocommit() && self.conn.execute_batch("COMMIT").is_ok();
        if !kept && !self.conn.is_autocommit() {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
        *group.kept.lock().unwrap_or_else(|e| e.into_inner()) = Some(kept);
        group.ended.notify_all();
    }
}

impl Deref for Writer {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.conn
    }
}

impl DerefMut for Writer {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

enum Reader<'a> {
    Own(MutexGuard<'a, Option<Connection>>),
    Shared(MutexGuard<'a, Writer>),
}

impl Deref for Reader<'_> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        match self {
            Reader::Own(slot) => slot.as_ref().expect("opened by reader()"),
            Reader::Shared(conn) => conn,
        }
    }
}

fn open_reader(path: &Path) -> Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    // SQLite opens the write-ahead log at the first query. After this one, no read needs another file handle.
    conn.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |_| Ok(()))?;
    Ok(conn)
}

/// The certificate could not be read. That does not mean that there is none.
#[derive(Debug)]
pub struct CertificateUnreadable;

impl std::fmt::Display for CertificateUnreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("certificate could not be read from the database")
    }
}

impl Database {
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_cipher(path, None)
    }

    pub fn open_with_cipher(path: &Path, cipher: Option<SecretCipher>) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path).context("open sqlite database")?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;

        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS certificates (
                id TEXT PRIMARY KEY,
                alias TEXT NOT NULL UNIQUE,
                kind TEXT NOT NULL,
                pem_cert TEXT NOT NULL,
                pem_key TEXT,
                has_private_key INTEGER NOT NULL DEFAULT 0,
                subject TEXT NOT NULL,
                issuer TEXT NOT NULL,
                serial TEXT NOT NULL,
                algorithm TEXT NOT NULL,
                fingerprint_sha256 TEXT NOT NULL,
                not_before TEXT,
                not_after TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS connections (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                protocol TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                json_body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS envelope_dedup (
                protocol TEXT NOT NULL,
                message_id TEXT NOT NULL,
                envelope_uuid TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (protocol, message_id)
            );

            CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                protocol TEXT NOT NULL,
                direction TEXT NOT NULL,
                status TEXT NOT NULL,
                connection_id TEXT,
                partner_name TEXT NOT NULL,
                message_id TEXT NOT NULL,
                sender_id TEXT NOT NULL,
                receiver_id TEXT NOT NULL,
                filename TEXT NOT NULL,
                content_type TEXT NOT NULL,
                payload_size INTEGER NOT NULL,
                payload_sha256 TEXT NOT NULL,
                doc_format TEXT NOT NULL,
                doc_type TEXT NOT NULL,
                doc_number TEXT NOT NULL,
                control_ref TEXT NOT NULL,
                mic_computed TEXT,
                mic_received TEXT,
                cipher_used TEXT,
                digest_used TEXT,
                signed INTEGER NOT NULL DEFAULT 0,
                encrypted INTEGER NOT NULL DEFAULT 0,
                compressed INTEGER NOT NULL DEFAULT 0,
                receipt_type TEXT,
                receipt_status TEXT,
                vault_dir TEXT,
                error_message TEXT,
                headers_json TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_msg_created ON messages (created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_msg_proto_status ON messages (protocol, status);
            CREATE INDEX IF NOT EXISTS idx_msg_doc_num ON messages (doc_number);
            CREATE INDEX IF NOT EXISTS idx_msg_msgid ON messages (message_id);

            CREATE INDEX IF NOT EXISTS idx_messages_payload ON messages (payload_sha256);
            -- For the status filter of `list_messages`, the usage in `fleet_db` and `flag_interrupted_pending_outbound`.
            -- One index for all three, because building one reads every message, and an upgrade must start in time.
            -- UPPER finds statuses in any case, and keeps SQLite from using the index where it makes queries slower.
            CREATE INDEX IF NOT EXISTS idx_msg_by_status
                ON messages (UPPER(status), created_at DESC, protocol, direction, status, payload_size);
            CREATE INDEX IF NOT EXISTS idx_msg_eerp_unconfirmed
                ON messages (connection_id, created_at) WHERE receipt_status = 'EERP_PENDING_RTR';

            CREATE TABLE IF NOT EXISTS transfer_events (
                id TEXT PRIMARY KEY,
                message_uuid TEXT NOT NULL,
                stage TEXT NOT NULL,
                detail TEXT NOT NULL,
                occurred_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_msg ON transfer_events (message_uuid, occurred_at);

            CREATE TABLE IF NOT EXISTS gateway_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS deliveries (
                id TEXT PRIMARY KEY,
                message_uuid TEXT NOT NULL,
                message_id TEXT NOT NULL,
                protocol TEXT NOT NULL,
                filename TEXT NOT NULL,
                doc_type TEXT NOT NULL,
                doc_number TEXT NOT NULL,
                channel TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                http_status INTEGER,
                latency_ms INTEGER,
                hmac_verified INTEGER,
                headers_json TEXT NOT NULL,
                response_body TEXT,
                error_message TEXT,
                payload_preview TEXT NOT NULL,
                delivered_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_deliveries_time ON deliveries (delivered_at DESC);
            CREATE INDEX IF NOT EXISTS idx_deliveries_msg ON deliveries (message_uuid);
            CREATE INDEX IF NOT EXISTS idx_deliveries_outcome ON deliveries (status);

            CREATE TABLE IF NOT EXISTS outbound_jobs (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                message_uuid TEXT NOT NULL,
                connection_id TEXT,
                target_url TEXT,
                payload_json TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 5,
                status TEXT NOT NULL DEFAULT 'PENDING',
                last_error TEXT,
                next_attempt_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_jobs_status_next ON outbound_jobs (status, next_attempt_at);
            CREATE INDEX IF NOT EXISTS idx_jobs_msg ON outbound_jobs (message_uuid);
            -- With the status in it, `list_jobs` skips jobs of other statuses without reading them from the table.
            CREATE INDEX IF NOT EXISTS idx_jobs_recent ON outbound_jobs (updated_at DESC, UPPER(status));
            "#,
        )?;

        // Databases from 0.1.5 and earlier lack this column. It is set while a waiting job is tried ahead of its
        // timer (see `release_waiting_jobs`) and holds the time of the regular attempt.
        let has_regular_attempt_at: bool = conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM pragma_table_info('outbound_jobs') WHERE name = 'regular_attempt_at')",
            [],
            |r| r.get(0),
        )?;
        if !has_regular_attempt_at {
            conn.execute_batch("ALTER TABLE outbound_jobs ADD COLUMN regular_attempt_at TEXT;")?;
        }
        // Serves the queries that claim and release waiting jobs, and takes the place of `idx_jobs_waiting`.
        conn.execute_batch(&format!(
            "CREATE INDEX IF NOT EXISTS idx_jobs_by_target
             ON outbound_jobs ({JOB_TARGET}, next_attempt_at, kind, regular_attempt_at) WHERE status = 'PENDING';
             DROP INDEX IF EXISTS idx_jobs_waiting;"
        ))?;

        Ok(Self {
            readers: Arc::new(Readers { path: path.to_path_buf(), slots: (0..MAX_READERS).map(|_| Default::default()).collect() }),
            writer: Arc::new(Mutex::new(Writer { conn, flushes: true, group: None, members: 0 })),
            coming: Arc::default(),
            search: Arc::new(SearchIndex::beside(path)),
            cipher: cipher.map(Arc::new),
            unreleased: Default::default(),
        })
    }

    /// Reads on the writing connection too. For sandboxes, of which there can be hundreds: each reader keeps two
    /// files open.
    pub fn without_readers(mut self) -> Self {
        self.readers = Arc::new(Readers { path: self.readers.path.clone(), slots: Vec::new() });
        self
    }

    /// For a read on its own. A read that a write in the same method depends on belongs on `conn`.
    /// When all readers are busy, or none can be opened, the read takes `conn`. So it fails only where a read on
    /// `conn` would, and never waits for another reader.
    fn reader(&self) -> Reader<'_> {
        for slot in &self.readers.slots {
            let mut slot = match slot.try_lock() {
                Ok(slot) => slot,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => continue,
            };
            if slot.is_none() {
                *slot = open_reader(&self.readers.path).ok();
            }
            if slot.is_some() {
                return Reader::Own(slot);
            }
            break;
        }
        Reader::Shared(self.conn())
    }

    fn writer(&self) -> MutexGuard<'_, Writer> {
        self.writer.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The writing connection for one alone. What is committed on it is on disk.
    fn conn(&self) -> MutexGuard<'_, Writer> {
        let mut writer = self.writer();
        writer.end_group();
        writer.set_flushes(true).expect("the database accepts its flush setting");
        writer
    }

    /// Runs `f` in a transaction that is on disk when this returns.
    ///
    /// Writes that arrive while another one is being flushed share the next transaction, and so the next flush. Nobody
    /// sees any of it, on any connection, before it is on disk. If the shared transaction fails, each member runs once
    /// more on its own, so `f` must do nothing but use the connection.
    fn write<T>(&self, f: impl Fn(&Connection) -> Result<T>) -> Result<T> {
        self.coming.fetch_add(1, SeqCst);
        let writer = self.writer();
        self.coming.fetch_sub(1, SeqCst);
        self.write_with(writer, f)
    }

    fn write_with<T>(&self, mut writer: MutexGuard<'_, Writer>, f: impl Fn(&Connection) -> Result<T>) -> Result<T> {
        let joined = writer.join(&f);
        // Whoever is on the way joins and then decides the same. So the last one always ends the group.
        if self.coming.load(SeqCst) == 0 || writer.members >= MAX_GROUP || writer.is_autocommit() {
            writer.end_group();
        }
        drop(writer);
        let (group, done) = joined?;
        match done {
            Err(panic) => std::panic::resume_unwind(panic),
            Ok(done) if group.wait() => done,
            Ok(_) => self.conn().transaction(f),
        }
    }

    /// Runs `f` in a transaction that a power cut can undo until the next flush, whoever asks for that one. Only for
    /// what is harmless to lose. Say why where you use it.
    fn write_unflushed<T>(&self, f: impl Fn(&Connection) -> Result<T>) -> Result<T> {
        let mut writer = self.writer();
        if writer.group.is_some() {
            return self.write_with(writer, f);
        }
        writer.set_flushes(false)?;
        writer.transaction(f)
    }

    pub fn encryption_enabled(&self) -> bool {
        self.cipher.is_some()
    }

    /// Lightweight DB liveness/readiness check.
    pub fn health_check(&self) -> Result<()> {
        let conn = self.conn();
        let v: i64 = conn.query_row("SELECT 1", [], |r| r.get(0))?;
        if v != 1 {
            anyhow::bail!("unexpected sqlite health_check value");
        }
        Ok(())
    }

    /// Flushes and truncates the SQLite WAL cleanly during graceful shutdown, and notes beside the database how it
    /// was left, so the next start can tell that nothing touched it since.
    pub fn checkpoint_wal(&self) -> Result<()> {
        let conn = self.conn();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        let path = db_path(&conn)?;
        if let Some(state) = file_state(&path)? {
            std::fs::write(clean_stop_note(&path), state)?;
        }
        Ok(())
    }

    /// True if the database is exactly as a clean stop left it. Call it before anything is written.
    ///
    /// Everything else gets the full checks: a crash, a power cut, a lost or old WAL, a restored backup, an edit by
    /// hand or a start of a version that leaves no note. The note is used up here, before the first write.
    pub fn take_clean_stop(&self) -> Result<bool> {
        let conn = self.conn();
        let path = db_path(&conn)?;
        let note = clean_stop_note(&path);
        let left = match std::fs::read_to_string(&note) {
            Ok(left) => left,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => String::new(),
        };
        let clean = file_state(&path)?.is_some_and(|now| now == left);
        std::fs::remove_file(&note).context("remove the note of the last clean stop")?;
        if let Some(dir) = path.parent().and_then(|p| std::fs::File::open(p).ok()) {
            let _ = dir.sync_all();
        }
        Ok(clean)
    }

    /// Makes replay protection whole again before any listener starts. Returns how many claims were removed and added.
    ///
    /// Removes orphaned claims left behind if the process crashed between `claim_message_id` and
    /// `upsert_message`, so legitimate partner retries are never swallowed. Also adds the AS2 claims scoped by
    /// partnership (`<connection_id>:<message_id>`) for stored messages that have none, so an upgrade from unscoped
    /// claims can never redeliver processed orders.
    ///
    /// After a clean stop only the claims added since the last start are checked. If that does not work out for any
    /// reason, everything is checked.
    pub fn recover_dedup_claims(&self, clean_stop: bool) -> Result<(usize, usize)> {
        let mut conn = self.conn();
        if clean_stop {
            if let Ok(removed) = check_new_dedup_claims(&mut conn) {
                return Ok((removed, 0));
            }
        }
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let removed = tx.execute("DELETE FROM envelope_dedup WHERE envelope_uuid NOT IN (SELECT id FROM messages)", [])?;
        let added = tx.execute(MIGRATE_AS2_DEDUP_SQL, [])?;
        tx.commit()?;
        // Without the bookmark the next start only takes longer.
        let _ = bookmark_dedup_claims(&conn);
        Ok((removed, added))
    }

    /// Schedules a retry for sends that still waited for a free place at the partner when the gateway stopped: they
    /// are the only interrupted sends of which it is certain that nothing was sent.
    pub fn retry_sends_that_waited_for_a_place(&self) -> Result<usize> {
        let ids: Vec<String> = {
            let conn = self.conn();
            conn.prepare("SELECT id FROM messages WHERE protocol IN ('SFTP', 'OFTP2') AND status = 'PENDING' AND direction = 'OUTBOUND' AND receipt_status = ?1")?
                .query_map(params![WAITING_FOR_PLACE], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        let mut scheduled = 0;
        for id in &ids {
            let Some(rec) = self.get_message(id)? else { continue };
            let Some(partner) = self.get_connection(rec.connection_id.as_deref().unwrap_or(""))? else { continue };
            let mut conn = self.conn();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            insert_job_on_conn(&tx, &PendingJobSpec::retry_send(&rec, &partner, 0))?;
            tx.execute(
                "UPDATE messages SET status = 'FAILED', receipt_status = 'INTERRUPTED_ON_SHUTDOWN', error_message = 'Process terminated before the partner had a free place; nothing was sent, retry scheduled', updated_at = ?2 WHERE id = ?1",
                params![id, Utc::now().to_rfc3339()],
            )?;
            tx.commit()?;
            scheduled += 1;
        }
        Ok(scheduled)
    }

    /// Flags outbound messages left in `PENDING` state across a crash/restart so operators
    /// see them as `FAILED (INTERRUPTED_ON_SHUTDOWN)` instead of silently stuck forever.
    pub fn flag_interrupted_pending_outbound(&self, clean_stop: bool) -> Result<usize> {
        let conn = self.conn();
        let now = Utc::now().to_rfc3339();
        // `idx_msg_proto_status` starts with the protocol, so after a clean stop step through the protocols in use.
        // Otherwise read every message, as a damaged index may miss some.
        if clean_stop {
            if let Ok(n) = conn.execute(&interrupted_outbound_sql(true), params![now]) {
                return Ok(n);
            }
        }
        let n = conn.execute(&interrupted_outbound_sql(false), params![now])?;
        Ok(n)
    }

    /// Re-encrypts any legacy plaintext private keys, partner passwords, and webhook secrets
    /// when `NORDGRID_MASTER_KEY` is enabled. Also verifies all existing encrypted rows decrypt cleanly.
    pub fn verify_and_migrate_secrets(&self) -> Result<usize> {
        let certs = self.list_certificates()?;
        let stored_conns = self.stored_connections()?;
        let conns = stored_conns.iter().map(|c| self.decrypt_connection_secrets(c.clone())).collect::<Result<Vec<_>>>()?;
        let settings = self.get_delivery_settings()?;
        if !self.encryption_enabled() {
            return Ok(0);
        }
        // Everything decrypted, so the key is right. Only what is still plaintext is written.
        let is_plaintext = |s: &Option<String>| s.as_deref().map_or(false, |s| !s.is_empty() && !SecretCipher::is_encrypted(s));
        let mut migrated = 0usize;
        for cert in &certs {
            if cert.pem_key.as_deref().map_or(false, |k| !k.is_empty()) {
                let raw_key: Option<String> = {
                    let conn = self.conn();
                    conn.query_row(
                        "SELECT pem_key FROM certificates WHERE alias = ?1",
                        params![cert.alias],
                        |r| r.get(0),
                    )
                    .optional()?
                    .flatten()
                };
                if is_plaintext(&raw_key) {
                    self.set_setting(SECRET_CLEANUP, "vacuum")?;
                    self.upsert_certificate(cert)?;
                    migrated += 1;
                }
            }
        }
        for (stored, c) in stored_conns.iter().zip(&conns) {
            let secrets = [&stored.http_auth_pass, &stored.inbound_http_auth_pass, &stored.sftp_password, &stored.oftp2_password, &stored.webhook_secret];
            if secrets.into_iter().any(is_plaintext) {
                self.set_setting(SECRET_CLEANUP, "vacuum")?;
                self.upsert_connection(c)?;
                migrated += 1;
            }
        }
        let stored: DeliverySettings =
            self.get_setting("delivery_settings")?.and_then(|raw| serde_json::from_str(&raw).ok()).unwrap_or_default();
        if is_plaintext(&stored.default_webhook_secret) || is_plaintext(&stored.alert_webhook_secret) {
            self.set_setting(SECRET_CLEANUP, "vacuum")?;
            self.set_delivery_settings(&settings)?;
            migrated += 1;
        }
        self.finish_secret_cleanup();
        Ok(migrated)
    }

    /// Removes old plaintext copies of secrets that were encrypted. SQLite keeps those in the file until it is rebuilt,
    /// and in the write-ahead log until no reader needs them. What remains is saved, so a later call goes on with it.
    pub fn finish_secret_cleanup(&self) -> bool {
        let done = (|| -> Result<bool> {
            let Some(step) = self.get_setting(SECRET_CLEANUP)? else { return Ok(true) };
            if step == "vacuum" {
                self.conn().execute_batch("VACUUM")?;
                self.set_setting(SECRET_CLEANUP, "checkpoint")?;
            }
            // On a connection of its own, which gives up soon, so that no one waits for a slow reader to finish.
            let checkpoint = Connection::open(&self.readers.path)?;
            checkpoint.busy_timeout(std::time::Duration::from_millis(100))?;
            let busy: bool = checkpoint.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
            if !busy {
                self.conn().execute("DELETE FROM gateway_settings WHERE key = ?1", params![SECRET_CLEANUP])?;
            }
            Ok(!busy)
        })();
        let why = match &done {
            Ok(true) => return true,
            Ok(false) => "another program is reading the database".to_string(),
            Err(e) => format!("{e:#}"),
        };
        tracing::warn!("Secrets are encrypted, but old plaintext copies remain in {} until this succeeds: {why}", self.readers.path.display());
        false
    }

    pub fn secret_cleanup_pending(&self) -> bool {
        self.get_setting(SECRET_CLEANUP).map_or(true, |step| step.is_some())
    }

    /// Marks an original failed outbound message as superseded by a retry attempt so it does not
    /// trigger duplicate `ASYNC_MDN_TIMEOUT` alerts or misreport delivery without a WORM receipt.
    pub fn mark_message_superseded(
        &self,
        orig_id: &str,
        retry_id: &str,
        receipt_note: &str,
    ) -> Result<()> {
        let Some(mut orig) = self.get_message(orig_id)? else {
            return Ok(());
        };
        orig.receipt_type = Some("RETRY_SUPERSEDED".into());
        orig.receipt_status = Some(receipt_note.to_string());
        if let Some(obj) = orig.metadata.as_object_mut() {
            obj.insert("retry_message_uuid".into(), serde_json::json!(retry_id));
        }
        orig.updated_at = Utc::now();
        self.upsert_message(&orig)?;
        Ok(())
    }

    fn encrypt_connection_secrets(&self, conn: &PartnerConnection) -> Result<PartnerConnection> {
        let mut c = conn.clone();
        let cipher = self.cipher.as_deref();
        c.http_auth_pass = encrypt_opt(cipher, &format!("conn:http_auth_pass:{}", c.id), c.http_auth_pass.as_deref())?;
        c.inbound_http_auth_pass = encrypt_opt(cipher, &format!("conn:inbound_http_auth_pass:{}", c.id), c.inbound_http_auth_pass.as_deref())?;
        c.sftp_password = encrypt_opt(cipher, &format!("conn:sftp_password:{}", c.id), c.sftp_password.as_deref())?;
        c.oftp2_password = encrypt_opt(cipher, &format!("conn:oftp2_password:{}", c.id), c.oftp2_password.as_deref())?;
        c.webhook_secret = encrypt_opt(cipher, &format!("conn:webhook_secret:{}", c.id), c.webhook_secret.as_deref())?;
        Ok(c)
    }

    fn decrypt_connection_secrets(&self, mut c: PartnerConnection) -> Result<PartnerConnection> {
        let cipher = self.cipher.as_deref();
        c.http_auth_pass = decrypt_opt(cipher, &format!("conn:http_auth_pass:{}", c.id), c.http_auth_pass)?;
        c.inbound_http_auth_pass = decrypt_opt(cipher, &format!("conn:inbound_http_auth_pass:{}", c.id), c.inbound_http_auth_pass)?;
        c.sftp_password = decrypt_opt(cipher, &format!("conn:sftp_password:{}", c.id), c.sftp_password)?;
        c.oftp2_password = decrypt_opt(cipher, &format!("conn:oftp2_password:{}", c.id), c.oftp2_password)?;
        c.webhook_secret = decrypt_opt(cipher, &format!("conn:webhook_secret:{}", c.id), c.webhook_secret)?;
        Ok(c)
    }

    fn decrypt_cert_record(&self, mut rec: CertificateRecord) -> Result<CertificateRecord> {
        let cipher = self.cipher.as_deref();
        rec.pem_key = decrypt_opt(cipher, &format!("cert:pem_key:{}", rec.alias), rec.pem_key)?;
        Ok(rec)
    }

    // ---- GATEWAY DELIVERY & ALERT SETTINGS ----
    pub fn get_delivery_settings(&self) -> Result<DeliverySettings> {
        let conn = self.reader();
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM gateway_settings WHERE key = 'delivery_settings'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        drop(conn);
        let Some(raw) = val else {
            return Ok(DeliverySettings::default());
        };
        let mut s: DeliverySettings = serde_json::from_str(&raw).unwrap_or_default();
        let cipher = self.cipher.as_deref();
        s.default_webhook_secret = decrypt_opt(cipher, "settings:default_webhook_secret", s.default_webhook_secret)?;
        s.alert_webhook_secret = decrypt_opt(cipher, "settings:alert_webhook_secret", s.alert_webhook_secret)?;
        Ok(s)
    }

    pub fn set_delivery_settings(&self, settings: &DeliverySettings) -> Result<()> {
        let mut sealed = settings.clone();
        let cipher = self.cipher.as_deref();
        sealed.default_webhook_secret = encrypt_opt(
            cipher,
            "settings:default_webhook_secret",
            sealed.default_webhook_secret.as_deref(),
        )?;
        sealed.alert_webhook_secret = encrypt_opt(
            cipher,
            "settings:alert_webhook_secret",
            sealed.alert_webhook_secret.as_deref(),
        )?;
        let val = serde_json::to_string(&sealed)?;
        let conn = self.conn();
        conn.execute(
            r#"
            INSERT INTO gateway_settings (key, value, updated_at)
            VALUES ('delivery_settings', ?1, ?2)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            "#,
            params![val, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Where the vault should have documents with exactly this content.
    pub fn vault_dirs(&self, payload_sha256: &str) -> Result<Vec<String>> {
        let conn = self.reader();
        let mut q = conn.prepare("SELECT vault_dir FROM messages WHERE payload_sha256 = ?1 AND vault_dir IS NOT NULL")?;
        let dirs = q.query_map(params![payload_sha256], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        Ok(dirs)
    }

    pub fn has_vault_dir(&self, dir: &str) -> Result<bool> {
        let conn = self.reader();
        // A folder is named after its message, so the full search is only needed when that message is missing.
        Ok(conn.query_row(HAS_VAULT_DIR_SQL, params![dir, dir.rsplit('/').next()], |r| r.get(0))?)
    }

    /// Deliveries keep the start of the document and of the receiver's answer. Those of old documents are blanked,
    /// also when the document was delivered again recently.
    pub fn clear_previews(&self, before: DateTime<Utc>) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            "UPDATE deliveries SET payload_preview = '', response_body = NULL WHERE (payload_preview != '' OR response_body IS NOT NULL)
               AND (delivered_at < ?1 OR message_uuid IN (SELECT id FROM messages WHERE created_at < ?1))",
            params![before.to_rfc3339()],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let conn = self.reader();
        Ok(conn
            .query_row("SELECT value FROM gateway_settings WHERE key = ?1", params![key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let conn = self.conn();
        conn.execute(
            r#"
            INSERT INTO gateway_settings (key, value, updated_at)
            VALUES (?1, ?2, ?3)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            "#,
            params![key, value, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    // ---- GATEWAY SETTINGS (SFTP Global IP Allowlist) ----
    pub fn get_sftp_global_allowed_ips(&self) -> Result<Vec<String>> {
        let conn = self.reader();
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM gateway_settings WHERE key = 'sftp_global_allowed_ips'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(val
            .map(|s| serde_json::from_str(&s))
            .transpose()?
            .unwrap_or_default())
    }

    pub fn set_sftp_global_allowed_ips(&self, ips: &[String]) -> Result<()> {
        let conn = self.conn();
        let val = serde_json::to_string(ips)?;
        conn.execute(
            r#"
            INSERT INTO gateway_settings (key, value, updated_at)
            VALUES ('sftp_global_allowed_ips', ?1, ?2)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            "#,
            params![val, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    // ---- CERTIFICATES ----
    pub fn upsert_certificate(&self, cert: &CertificateRecord) -> Result<()> {
        let sealed_key = encrypt_opt(
            self.cipher.as_deref(),
            &format!("cert:pem_key:{}", cert.alias),
            cert.pem_key.as_deref(),
        )?;
        let conn = self.conn();
        conn.execute(
            r#"
            INSERT INTO certificates (id, alias, kind, pem_cert, pem_key, has_private_key, subject, issuer, serial, algorithm, fingerprint_sha256, not_before, not_after, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
            ON CONFLICT(alias) DO UPDATE SET
                kind = excluded.kind,
                pem_cert = excluded.pem_cert,
                pem_key = CASE
                    WHEN excluded.pem_key IS NOT NULL THEN excluded.pem_key
                    WHEN excluded.fingerprint_sha256 = certificates.fingerprint_sha256 THEN certificates.pem_key
                    ELSE NULL
                END,
                has_private_key = CASE
                    WHEN excluded.pem_key IS NOT NULL THEN 1
                    WHEN excluded.fingerprint_sha256 = certificates.fingerprint_sha256 THEN certificates.has_private_key
                    ELSE 0
                END,
                subject = excluded.subject,
                issuer = excluded.issuer,
                serial = excluded.serial,
                algorithm = excluded.algorithm,
                fingerprint_sha256 = excluded.fingerprint_sha256,
                not_before = excluded.not_before,
                not_after = excluded.not_after
            "#,
            params![
                cert.id,
                cert.alias,
                cert.kind,
                cert.pem_cert,
                sealed_key,
                cert.has_private_key as i64,
                cert.subject,
                cert.issuer,
                cert.serial,
                cert.algorithm,
                cert.fingerprint_sha256,
                cert.not_before.map(|d| d.to_rfc3339()),
                cert.not_after.map(|d| d.to_rfc3339()),
                cert.created_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_certificates(&self) -> Result<Vec<CertificateRecord>> {
        let raw_list = {
            let conn = self.reader();
            let mut stmt = conn.prepare(
                "SELECT id, alias, kind, pem_cert, pem_key, has_private_key, subject, issuer, serial, algorithm, fingerprint_sha256, not_before, not_after, created_at FROM certificates ORDER BY alias ASC",
            )?;
            let rows = stmt.query_map([], map_cert_row)?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            out
        };
        let mut decrypted = Vec::with_capacity(raw_list.len());
        for c in raw_list {
            decrypted.push(self.decrypt_cert_record(c)?);
        }
        Ok(decrypted)
    }

    /// An error here is always a `CertificateUnreadable`.
    pub fn get_certificate_by_alias(&self, alias: &str) -> Result<Option<CertificateRecord>> {
        self.read_certificate(alias).context(CertificateUnreadable)
    }

    fn read_certificate(&self, alias: &str) -> Result<Option<CertificateRecord>> {
        let raw = {
            let conn = self.reader();
            let mut stmt = conn.prepare(
                "SELECT id, alias, kind, pem_cert, pem_key, has_private_key, subject, issuer, serial, algorithm, fingerprint_sha256, not_before, not_after, created_at FROM certificates WHERE alias = ?1",
            )?;
            stmt.query_row(params![alias], map_cert_row).optional()?
        };
        match raw {
            Some(rec) => Ok(Some(self.decrypt_cert_record(rec)?)),
            None => Ok(None),
        }
    }

    pub fn delete_certificate(&self, alias: &str) -> Result<bool> {
        let conn = self.conn();
        let n = conn.execute("DELETE FROM certificates WHERE alias = ?1", params![alias])?;
        Ok(n > 0)
    }

    // ---- CONNECTIONS ----
    pub fn upsert_connection(&self, c: &PartnerConnection) -> Result<()> {
        let sealed = self.encrypt_connection_secrets(c)?;
        let json_body = serde_json::to_string(&sealed)?;
        let conn = self.conn();
        conn.execute(
            r#"
            INSERT INTO connections (id, name, protocol, enabled, json_body, created_at, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                protocol = excluded.protocol,
                enabled = excluded.enabled,
                json_body = excluded.json_body,
                updated_at = excluded.updated_at
            "#,
            params![
                c.id,
                c.name,
                c.protocol.as_str(),
                c.enabled as i64,
                json_body,
                c.created_at.to_rfc3339(),
                c.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    pub fn list_connections(&self) -> Result<Vec<PartnerConnection>> {
        self.stored_connections()?.into_iter().map(|c| self.decrypt_connection_secrets(c)).collect()
    }

    /// Connections as they are in the database, with their secrets still encrypted.
    fn stored_connections(&self) -> Result<Vec<PartnerConnection>> {
        let bodies = {
            let conn = self.reader();
            let mut stmt = conn.prepare("SELECT json_body FROM connections ORDER BY protocol ASC, name ASC")?;
            stmt.query_map([], |row| row.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?
        };
        bodies.iter().map(|body| serde_json::from_str(body).context("deserialize partner connection JSON")).collect()
    }

    pub fn get_connection(&self, id: &str) -> Result<Option<PartnerConnection>> {
        let body: Option<String> = {
            let conn = self.reader();
            conn.query_row("SELECT json_body FROM connections WHERE id = ?1 OR name = ?1", params![id], |r| r.get(0))
                .optional()?
        };
        match body {
            Some(b) => {
                let parsed: PartnerConnection = serde_json::from_str(&b)
                    .context("deserialize partner connection JSON")?;
                Ok(Some(self.decrypt_connection_secrets(parsed)?))
            }
            None => Ok(None),
        }
    }

    pub fn delete_connection(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let n = conn.execute("DELETE FROM connections WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }

    pub fn find_as2_connection(&self, remote_as2_id: &str, local_as2_id: &str) -> Result<Option<PartnerConnection>> {
        let all = self.list_connections()?;
        Ok(all.into_iter().find(|c| {
            c.enabled
                && c.protocol == Protocol::As2
                && c.remote_id.eq_ignore_ascii_case(remote_as2_id)
                && c.local_id.eq_ignore_ascii_case(local_as2_id)
        }))
    }

    pub fn find_sftp_connection_by_user(&self, username: &str) -> Result<Option<PartnerConnection>> {
        let all = self.list_connections()?;
        Ok(all.into_iter().find(|c| {
            c.enabled
                && c.protocol == Protocol::Sftp
                && c.sftp_username.as_deref().map_or(false, |u| u == username)
        }))
    }

    pub fn find_oftp2_connection(&self, remote_ssid: &str) -> Result<Option<PartnerConnection>> {
        let all = self.list_connections()?;
        Ok(all.into_iter().find(|c| {
            c.enabled
                && c.protocol == Protocol::Oftp2
                && (c.oftp2_remote_ssid.as_deref() == Some(remote_ssid) || c.remote_id == remote_ssid)
        }))
    }

    // ---- ATOMIC DEDUPLICATION ----
    /// Returns Ok(None) if this (protocol, message_id) is NEW and was claimed atomically.
    /// Returns Ok(Some(existing_uuid)) if this message is a duplicate/replay!
    ///
    /// Not flushed: the partner hears nothing before `commit_inbound_atomically`, and that flushes the claim too.
    /// If a power cut takes the claim, no document is left that it could belong to.
    pub fn claim_message_id(&self, protocol: Protocol, message_id: &str, envelope_uuid: &str) -> Result<Option<String>> {
        let (existing, taken) = self.write_unflushed(|conn| {
            let inserted = conn.execute(
                "INSERT OR IGNORE INTO envelope_dedup (protocol, message_id, envelope_uuid, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![protocol.as_str(), message_id, envelope_uuid, Utc::now().to_rfc3339()],
            )?;
            if inserted > 0 {
                return Ok((None, None));
            }
            let existing: Option<String> = conn
                .query_row(
                    "SELECT envelope_uuid FROM envelope_dedup WHERE protocol = ?1 AND message_id = ?2",
                    params![protocol.as_str(), message_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(old) = existing.as_deref().filter(|old| {
                self.unreleased.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|u| u == old)
            }) {
                conn.execute(
                    "UPDATE envelope_dedup SET envelope_uuid = ?1 WHERE protocol = ?2 AND message_id = ?3 AND envelope_uuid = ?4",
                    params![envelope_uuid, protocol.as_str(), message_id, old],
                )?;
                return Ok((None, Some(old.to_string())));
            }
            Ok((existing, None))
        })?;
        if let Some(old) = taken {
            let mut unreleased = self.unreleased.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(at) = unreleased.iter().position(|u| u == &old) {
                unreleased.swap_remove(at);
            }
        }
        Ok(existing)
    }

    /// Releases a claimed Message-ID if inbound verification/decryption or WORM persistence fails,
    /// preventing unauthenticated Message-ID poisoning of legitimate retries.
    ///
    /// Not flushed: `recover_dedup_claims` releases a claim without a document at the next start.
    pub fn release_message_id(&self, protocol: Protocol, message_id: &str, envelope_uuid: &str) -> Result<()> {
        let released = self.write_unflushed(|conn| {
            conn.execute(
                "DELETE FROM envelope_dedup WHERE protocol = ?1 AND message_id = ?2 AND envelope_uuid = ?3",
                params![protocol.as_str(), message_id, envelope_uuid],
            )?;
            Ok(())
        });
        if released.is_err() {
            self.unreleased.lock().unwrap_or_else(|e| e.into_inner()).push(envelope_uuid.to_string());
        }
        released
    }

    /// Look up ALL outbound messages matching `(protocol, message_id)` ordered by authoritative
    /// delivery priority (`DELIVERED` > `SENT` > `PENDING` > `FAILED`, then newest first).
    pub fn find_outbound_messages_by_message_id(
        &self,
        protocol: Protocol,
        message_id: &str,
    ) -> Result<Vec<MessageRecord>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, protocol, direction, status, connection_id, partner_name, message_id,
                   sender_id, receiver_id, filename, content_type, payload_size, payload_sha256,
                   doc_format, doc_type, doc_number, control_ref, mic_computed, mic_received,
                   cipher_used, digest_used, signed, encrypted, compressed, receipt_type,
                   receipt_status, vault_dir, error_message, headers_json, metadata_json,
                   created_at, updated_at
            FROM messages
            WHERE protocol = ?1 AND direction = 'OUTBOUND' AND message_id = ?2
            ORDER BY CASE
                WHEN receipt_type = 'RETRY_SUPERSEDED' THEN 4
                WHEN status = 'DELIVERED' THEN 0
                WHEN status = 'SENT' THEN 1
                WHEN status = 'PENDING' THEN 2
                ELSE 3
            END, created_at DESC
            "#,
        )?;
        let rows = stmt.query_map(params![protocol.as_str(), message_id], map_msg_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Look up the most authoritative outbound message by its RFC Message-ID (`DELIVERED` > `SENT` > `PENDING` > `FAILED`, newest first).
    pub fn find_outbound_message_by_message_id(&self, protocol: Protocol, message_id: &str) -> Result<Option<MessageRecord>> {
        Ok(self
            .find_outbound_messages_by_message_id(protocol, message_id)?
            .into_iter()
            .next())
    }

    /// Lists inbound OFTP2 messages for `connection_id` whose EERP has not yet been acknowledged with RTR ('P').
    /// The 64 oldest receipts that the partner has not confirmed, without those in `skip`.
    pub fn list_pending_oftp2_eerps(&self, connection_id: &str, skip: &[String]) -> Result<Vec<MessageRecord>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, protocol, direction, status, connection_id, partner_name, message_id,
                   sender_id, receiver_id, filename, content_type, payload_size, payload_sha256,
                   doc_format, doc_type, doc_number, control_ref, mic_computed, mic_received,
                   cipher_used, digest_used, signed, encrypted, compressed, receipt_type,
                   receipt_status, vault_dir, error_message, headers_json, metadata_json,
                   created_at, updated_at
            FROM messages
            WHERE protocol = 'OFTP2'
              AND direction = 'INBOUND'
              AND connection_id = ?1
              AND receipt_status = 'EERP_PENDING_RTR'
              AND id NOT IN (SELECT value FROM json_each(?2))
            ORDER BY created_at ASC
            LIMIT 64
            "#,
        )?;
        let rows = stmt.query_map(params![connection_id, serde_json::to_string(skip)?], map_msg_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn mark_inbound_eerp_acknowledged(&self, id: &str, receipt_status: &str) -> Result<()> {
        self.write(|conn| {
            conn.execute(
                "UPDATE messages SET receipt_status = ?2, updated_at = ?3 WHERE id = ?1 AND direction = 'INBOUND'",
                params![id, receipt_status, Utc::now().to_rfc3339()],
            )?;
            Ok(())
        })
    }

    fn load_delivery_settings_on_conn(&self, conn: &Connection) -> Result<DeliverySettings> {
        let val: Option<String> = conn
            .query_row(
                "SELECT value FROM gateway_settings WHERE key = 'delivery_settings'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        let Some(raw) = val else {
            return Ok(DeliverySettings::default());
        };
        let mut s: DeliverySettings =
            serde_json::from_str(&raw).context("deserialize delivery_settings JSON")?;
        let cipher = self.cipher.as_deref();
        s.default_webhook_secret =
            decrypt_opt(cipher, "settings:default_webhook_secret", s.default_webhook_secret)?;
        s.alert_webhook_secret =
            decrypt_opt(cipher, "settings:alert_webhook_secret", s.alert_webhook_secret)?;
        Ok(s)
    }

    fn load_connection_on_conn(
        &self,
        conn: &Connection,
        id: &str,
    ) -> Result<Option<PartnerConnection>> {
        let body: Option<String> = conn
            .query_row(
                "SELECT json_body FROM connections WHERE id = ?1 OR name = ?1",
                params![id],
                |r| r.get(0),
            )
            .optional()?;
        match body {
            Some(b) => {
                let parsed: PartnerConnection =
                    serde_json::from_str(&b).context("deserialize partner connection JSON")?;
                Ok(Some(self.decrypt_connection_secrets(parsed)?))
            }
            None => Ok(None),
        }
    }

    fn build_corner4_job_specs_on_conn(
        &self,
        conn: &Connection,
        rec: &MessageRecord,
    ) -> Result<Vec<PendingJobSpec>> {
        let settings = self.load_delivery_settings_on_conn(conn)?;
        let partner = match rec.connection_id.as_deref() {
            Some(cid) => self.load_connection_on_conn(conn, cid)?,
            None => None,
        };
        let mut specs = Vec::new();

        // 1. Optional durable Corner-4 SFTP `/outbound` staging job
        let want_sftp_stage = partner.as_ref().map_or(false, |c| c.stage_to_sftp_outbound)
            || settings.default_stage_to_sftp_outbound;
        if want_sftp_stage {
            specs.push(PendingJobSpec {
                kind: "CORNER4_SFTP_STAGE".into(),
                message_uuid: rec.id.clone(),
                connection_id: rec.connection_id.clone(),
                target_url: None,
                payload_json: serde_json::json!({
                    "protocol": rec.protocol.as_str(),
                    "message_id": rec.message_id,
                    "filename": rec.filename,
                    "doc_type": rec.doc_type,
                    "doc_number": rec.doc_number,
                    "vault_dir": rec.vault_dir,
                }),
                max_attempts: 12,
                delay_secs: 0,
            });
        }

        // 2. Optional durable Corner-4 HMAC Webhook job
        let conn_url = partner
            .as_ref()
            .and_then(|c| c.webhook_url.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (target_url, using_partner_override) = match conn_url {
            Some(u) => (Some(u.to_string()), true),
            None => (
                settings
                    .default_webhook_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from),
                false,
            ),
        };
        if let Some(url) = target_url {
            specs.push(PendingJobSpec {
                kind: "CORNER4_WEBHOOK".into(),
                message_uuid: rec.id.clone(),
                connection_id: rec.connection_id.clone(),
                target_url: Some(url),
                payload_json: serde_json::json!({
                    "using_partner_override": using_partner_override,
                    "protocol": rec.protocol.as_str(),
                    "message_id": rec.message_id,
                    "filename": rec.filename,
                    "content_type": rec.content_type,
                    "doc_format": rec.doc_format,
                    "doc_type": rec.doc_type,
                    "doc_number": rec.doc_number,
                    "sender_id": rec.sender_id,
                    "receiver_id": rec.receiver_id,
                    "partner_name": rec.partner_name,
                    "payload_sha256": rec.payload_sha256,
                    "vault_dir": rec.vault_dir,
                }),
                max_attempts: 12,
                delay_secs: 0,
            });
        }

        Ok(specs)
    }

    /// Atomically commits an inbound `messages` row, its audit `transfer_events`, any protocol-specific
    /// jobs (such as `ASYNC_MDN_DISPATCH`), AND (when `enqueue_corner4` is true) all Corner-4 delivery
    /// jobs (`CORNER4_WEBHOOK` and/or `CORNER4_SFTP_STAGE`) inside ONE `BEGIN IMMEDIATE` SQLite
    /// transaction (`PRAGMA synchronous = FULL`).
    ///
    /// Eliminates every crash window between acknowledging a trading partner and scheduling ERP delivery.
    pub fn commit_inbound_atomically(
        &self,
        m: &MessageRecord,
        extra_jobs: &[PendingJobSpec],
        events: &[(&str, &str)],
        enqueue_corner4: bool,
    ) -> Result<Vec<OutboundJob>> {
        self.write(|conn| {

            let corner4_specs = if enqueue_corner4 {
                self.build_corner4_job_specs_on_conn(conn, m)?
            } else {
                Vec::new()
            };

            upsert_message_on_conn(conn, m)?;
            for (stage, detail) in events {
                insert_event_on_conn(conn, &m.id, stage, detail)?;
            }

            let mut committed_jobs = Vec::with_capacity(extra_jobs.len() + corner4_specs.len());
            for spec in extra_jobs.iter().chain(corner4_specs.iter()) {
                let job = insert_job_on_conn(conn, spec)?;
                let ev_stage = match spec.kind.as_str() {
                    "CORNER4_WEBHOOK" => "CORNER4_WEBHOOK_QUEUED",
                    "CORNER4_SFTP_STAGE" => "CORNER4_SFTP_QUEUED",
                    "ASYNC_MDN_DISPATCH" => "ASYNC_MDN_QUEUED",
                    _ => "JOB_QUEUED",
                };
                let ev_detail = match &spec.target_url {
                    Some(u) => format!("Queued durable {} job {} -> {}", spec.kind, job.id, url_for_logs(u)),
                    None => format!("Queued durable {} job {}", spec.kind, job.id),
                };
                insert_event_on_conn(conn, &m.id, ev_stage, &ev_detail)?;
                committed_jobs.push(job);
            }

            Ok(committed_jobs)
        })
    }

    /// Atomically enqueues Corner-4 delivery jobs (`CORNER4_WEBHOOK` / `CORNER4_SFTP_STAGE`)
    /// for an existing inbound message (used by `POST /api/messages/{id}/redeliver`).
    pub fn enqueue_corner4_jobs_for_message(&self, m: &MessageRecord) -> Result<Vec<OutboundJob>> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let specs = self.build_corner4_job_specs_on_conn(&tx, m)?;
        let mut committed = Vec::with_capacity(specs.len());
        for spec in &specs {
            let job = insert_job_on_conn(&tx, spec)?;
            let ev_stage = match spec.kind.as_str() {
                "CORNER4_WEBHOOK" => "CORNER4_WEBHOOK_QUEUED",
                "CORNER4_SFTP_STAGE" => "CORNER4_SFTP_QUEUED",
                _ => "JOB_QUEUED",
            };
            let ev_detail = match &spec.target_url {
                Some(u) => format!("Queued durable {} job {} -> {}", spec.kind, job.id, url_for_logs(u)),
                None => format!("Queued durable {} job {}", spec.kind, job.id),
            };
            insert_event_on_conn(&tx, &m.id, ev_stage, &ev_detail)?;
            committed.push(job);
        }
        tx.commit()?;
        Ok(committed)
    }

    // ---- MESSAGES & EVENTS ----
    pub fn upsert_message(&self, m: &MessageRecord) -> Result<()> {
        self.write(|conn| upsert_message_on_conn(conn, m))
    }

    /// Saves a message and the event that led to it, both or neither.
    pub fn save_message(&self, m: &MessageRecord, stage: &str, detail: impl AsRef<str>) -> Result<()> {
        self.write(|conn| {
            upsert_message_on_conn(conn, m)?;
            insert_event_on_conn(conn, &m.id, stage, detail.as_ref())
        })
    }

    pub fn add_event(&self, message_uuid: &str, stage: &str, detail: impl AsRef<str>) -> Result<()> {
        self.write(|conn| insert_event_on_conn(conn, message_uuid, stage, detail.as_ref()))
    }

    pub fn list_events(&self, message_uuid: &str) -> Result<Vec<TransferEvent>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            "SELECT id, message_uuid, stage, detail, occurred_at FROM transfer_events WHERE message_uuid = ?1 ORDER BY occurred_at ASC",
        )?;
        let rows = stmt.query_map(params![message_uuid], |r| {
            let dt_str: String = r.get(4)?;
            Ok(TransferEvent {
                id: r.get(0)?,
                message_uuid: r.get(1)?,
                stage: r.get(2)?,
                detail: r.get(3)?,
                occurred_at: parse_dt(&dt_str),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ---- CORNER 4 DOWNSTREAM DELIVERIES (Inbox / Webhooks / SFTP Outbound) ----
    pub fn insert_delivery(&self, d: &DeliveryRecord) -> Result<()> {
        self.write(|conn| insert_delivery_on_conn(conn, d))
    }

    pub fn list_deliveries(&self, limit: i64) -> Result<Vec<DeliveryRecord>> {
        let conn = self.reader();
        let lim = limit.clamp(1, 500);
        let mut stmt = conn.prepare(
            r#"
            SELECT id, message_uuid, message_id, protocol, filename, doc_type, doc_number,
                   channel, target, status, http_status, latency_ms, hmac_verified,
                   headers_json, response_body, error_message, payload_preview, delivered_at
            FROM deliveries
            ORDER BY delivered_at DESC
            LIMIT ?1
            "#,
        )?;
        let rows = stmt.query_map(params![lim], |r| {
            let proto: String = r.get(3)?;
            let hmac_opt: Option<i64> = r.get(12)?;
            let headers_str: String = r.get(13)?;
            let delivered_str: String = r.get(17)?;
            Ok(DeliveryRecord {
                id: r.get(0)?,
                message_uuid: r.get(1)?,
                message_id: r.get(2)?,
                protocol: Protocol::parse(&proto),
                filename: r.get(4)?,
                doc_type: r.get(5)?,
                doc_number: r.get(6)?,
                channel: r.get(7)?,
                target: r.get(8)?,
                status: r.get(9)?,
                http_status: r.get(10)?,
                latency_ms: r.get(11)?,
                hmac_verified: hmac_opt.map(|v| v != 0),
                headers: serde_json::from_str(&headers_str).unwrap_or_default(),
                response_body: r.get(14)?,
                error_message: r.get(15)?,
                payload_preview: r.get(16)?,
                delivered_at: parse_dt(&delivered_str),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Channel and status of what `list_deliveries` returns.
    pub fn recent_delivery_states(&self, limit: i64) -> Result<Vec<(String, String)>> {
        let conn = self.reader();
        let lim = limit.clamp(1, 500);
        let mut stmt = conn.prepare(
            "SELECT channel, status FROM deliveries ORDER BY delivered_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Conditionally marks a Pending outbound message as Sent (AWAITING_ASYNC_MDN), with a `SENT` event, without
    /// clobbering a fast partner's already-verified Delivered/Failed status.
    pub fn mark_outbound_sent_if_pending(&self, id: &str, receipt_status: &str, detail: &str) -> Result<bool> {
        self.write(|conn| {
            let n = conn.execute(
                "UPDATE messages SET status = 'SENT', receipt_status = ?2, updated_at = ?3 WHERE id = ?1 AND status = 'PENDING'",
                params![id, receipt_status, Utc::now().to_rfc3339()],
            )?;
            if n > 0 {
                insert_event_on_conn(conn, id, "SENT", detail)?;
            }
            Ok(n > 0)
        })
    }

    /// Purges runtime messages, dedup ledger, events, deliveries, and queued jobs while preserving connections & certs.
    /// Used by 1-click Customer Sandbox Reset.
    pub fn clear_runtime_data(&self) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM transfer_events", [])?;
        tx.execute("DELETE FROM envelope_dedup", [])?;
        tx.execute("DELETE FROM deliveries", [])?;
        tx.execute("DELETE FROM outbound_jobs", [])?;
        tx.execute("DELETE FROM messages", [])?;
        tx.commit()?;
        Ok(())
    }

    // ---- DURABLE OUTBOUND / ASYNC-MDN / CORNER-4 RETRY QUEUE ----
    pub fn enqueue_job(
        &self,
        kind: &str,
        message_uuid: &str,
        connection_id: Option<&str>,
        target_url: Option<&str>,
        payload_json: serde_json::Value,
        max_attempts: i64,
        delay_secs: i64,
    ) -> Result<OutboundJob> {
        let now = Utc::now();
        let next_attempt_at = now + chrono::Duration::seconds(delay_secs.max(0));
        let job = OutboundJob {
            id: uuid::Uuid::now_v7().to_string(),
            kind: kind.to_string(),
            message_uuid: message_uuid.to_string(),
            connection_id: connection_id.map(|s| s.to_string()),
            target_url: target_url.map(|s| s.to_string()),
            payload_json,
            attempts: 0,
            max_attempts: max_attempts.clamp(1, 20),
            status: "PENDING".into(),
            last_error: None,
            next_attempt_at,
            created_at: now,
            updated_at: now,
        };
        let payload_str = serde_json::to_string(&job.payload_json)?;
        let conn = self.conn();
        conn.execute(
            r#"
            INSERT INTO outbound_jobs (
                id, kind, message_uuid, connection_id, target_url, payload_json,
                attempts, max_attempts, status, last_error, next_attempt_at, created_at, updated_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            "#,
            params![
                job.id,
                job.kind,
                job.message_uuid,
                job.connection_id,
                job.target_url,
                payload_str,
                job.attempts,
                job.max_attempts,
                job.status,
                job.last_error,
                job.next_attempt_at.to_rfc3339(),
                job.created_at.to_rfc3339(),
                job.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(job)
    }

    pub fn enqueue(&self, spec: &PendingJobSpec) -> Result<OutboundJob> {
        self.write(|conn| insert_job_on_conn(conn, spec))
    }

    /// Re-queues any jobs left in `RUNNING` state after an unexpected crash or restart.
    pub fn recover_stuck_running_jobs(&self) -> Result<usize> {
        let conn = self.conn();
        let now = Utc::now().to_rfc3339();
        let n = conn.execute(
            "UPDATE outbound_jobs SET status = 'PENDING', next_attempt_at = ?1, updated_at = ?1 WHERE status = 'RUNNING'",
            params![now],
        )?;
        Ok(n)
    }

    /// Atomically claims up to `limit` due `PENDING` jobs and marks them `RUNNING`: one for each target, the one
    /// that has waited longest first, then a second for each, and so on. `take(target, document_bytes)` says
    /// whether a job may start now; after a no the target is left alone. Goes from target to target in the index,
    /// so jobs waiting for a full target cost nothing however many they are.
    /// A job released ahead of its timer does not use up one of its attempts.
    ///
    /// Not flushed: after a power cut a job is `PENDING` again, which `recover_stuck_running_jobs` makes of a
    /// `RUNNING` one too. Only the count of that attempt is lost. Never shared with other writes: those can run
    /// twice, and `take` counts what it gives away.
    pub fn claim_due_jobs(&self, limit: usize, mut take: impl FnMut(&str, i64) -> bool) -> Result<Vec<OutboundJob>> {
        let mut writer = self.writer();
        writer.end_group();
        writer.set_flushes(false)?;
        writer.transaction(|conn| {
            let now = Utc::now().to_rfc3339();
            let mut jobs = Vec::new();
            {
                let mut next_target = conn.prepare_cached(&next_target_sql())?;
                let mut due: Vec<(String, String)> = Vec::new();
                let mut last = String::new();
                while let Some((target, at)) = next_target
                    .query_row(params![last], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                    .optional()?
                {
                    if at <= now {
                        due.push((at, target.clone()));
                    }
                    last = target;
                }
                due.sort_unstable();
                let mut due: Vec<String> = due.into_iter().map(|(_, target)| target).collect();

                let mut nth = conn.prepare_cached(&nth_due_job_sql())?;
                let mut ids: Vec<String> = Vec::new();
                let mut round = 0;
                while !due.is_empty() && ids.len() < limit {
                    let mut more = Vec::new();
                    for target in due {
                        if ids.len() >= limit {
                            break;
                        }
                        let job: Option<(String, i64)> =
                            nth.query_row(params![target, now, round], |r| Ok((r.get(0)?, r.get(1)?))).optional()?;
                        if let Some((id, bytes)) = job
                            && take(&target, bytes)
                        {
                            ids.push(id);
                            more.push(target);
                        }
                    }
                    due = more;
                    round += 1;
                }

                let mut start = conn.prepare_cached(
                    r#"
                    UPDATE outbound_jobs SET
                        status = 'RUNNING',
                        attempts = attempts + (regular_attempt_at IS NULL OR regular_attempt_at <= ?2),
                        regular_attempt_at = CASE WHEN regular_attempt_at > ?2 THEN regular_attempt_at END,
                        updated_at = ?2
                    WHERE id = ?1
                    RETURNING id, kind, message_uuid, connection_id, target_url, payload_json,
                              attempts, max_attempts, status, last_error, next_attempt_at, created_at, updated_at
                    "#,
                )?;
                for id in ids {
                    jobs.push(start.query_row(params![id, now], map_job_row)?);
                }
            }
            Ok(jobs)
        })
    }

    /// Gives a send job back that found no free place at its partner. That is no attempt. The other due sends to the
    /// same partner go to the end of the queue with it, so that all other jobs come first.
    pub fn put_back_job(&self, job: &OutboundJob) -> Result<()> {
        self.write(|conn| {
            conn.execute(
                r#"
                UPDATE outbound_jobs
                SET attempts = attempts - (id = ?1 AND regular_attempt_at IS NULL), status = 'PENDING', next_attempt_at = ?3, updated_at = ?3
                WHERE id = ?1
                   OR (status = 'PENDING' AND kind = 'OUTBOUND_SEND' AND connection_id = ?2 AND next_attempt_at < ?3)
                "#,
                params![job.id, job.connection_id, Utc::now().to_rfc3339()],
            )?;
            Ok(())
        })
    }

    /// Saves the result of a job and its report at once. A job counts as done even if its report cannot be saved,
    /// because it must not run again.
    fn finish_job(&self, job_id: &str, message_uuid: &str, report: &JobReport, result: impl Fn(&Connection) -> Result<()>) -> Result<()> {
        self.write(|conn| {
            if let Some(d) = &report.delivery {
                insert_delivery_on_conn(conn, d)?;
            }
            for (stage, detail) in &report.events {
                insert_event_on_conn(conn, message_uuid, stage, detail)?;
            }
            result(conn)
        })
        .or_else(|e| {
            tracing::warn!("the report of job {job_id} was not saved: {e:#}");
            self.write(|conn| result(conn))
        })
    }

    /// Marks the job `SUCCEEDED`. Its receiver is evidently up, so jobs waiting for the same receiver are released.
    pub fn mark_job_succeeded(&self, job: &OutboundJob, report: &JobReport) -> Result<()> {
        self.finish_job(&job.id, &job.message_uuid, report, |conn| {
            let now = Utc::now().to_rfc3339();
            let done: Option<(String, Option<String>)> = conn
                .query_row(
                    "UPDATE outbound_jobs SET status = 'SUCCEEDED', last_error = NULL, updated_at = ?2 WHERE id = ?1 RETURNING kind, target_url",
                    params![job.id, now],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((kind, Some(target_url))) = done
                && matches!(kind.as_str(), "CORNER4_WEBHOOK" | "ASYNC_MDN_DISPATCH")
            {
                release_waiting_jobs(conn, &kind, &target_url, &now)?;
            }
            Ok(())
        })
    }

    /// Schedules the next exponential-backoff retry or marks the job `DEAD` when `attempts >= max_attempts`
    /// (or when `permanent == true`). Returns `true` if the job transitioned to `DEAD`.
    /// A job that was released ahead of its timer goes back to that timer, and another waiting job tries the
    /// receiver in 15s, so a short network failure does not end the release.
    pub fn mark_job_failed(&self, job: &OutboundJob, err: &str, permanent: bool, report: &JobReport) -> Result<bool> {
        let now = Utc::now();
        let is_dead = permanent || job.attempts >= job.max_attempts;
        // Backoff across ~4+ hours for up to 12 attempts:
        // 15s -> 30s -> 60s -> 120s -> 300s -> 600s -> 900s -> 1800s -> 1800s -> 3600s -> 3600s
        let delay_secs: i64 = match job.attempts {
            1 => 15,
            2 => 30,
            3 => 60,
            4 => 120,
            5 => 300,
            6 => 600,
            7 => 900,
            8 | 9 => 1800,
            _ => 3600,
        };
        let next_at = now + chrono::Duration::seconds(delay_secs);
        self.finish_job(&job.id, &job.message_uuid, report, |conn| {
            let failed: Option<(String, Option<String>, bool)> = conn
                .query_row(
                    r#"
                    UPDATE outbound_jobs SET
                        status = ?2,
                        last_error = ?3,
                        next_attempt_at = CASE WHEN ?2 = 'DEAD' THEN next_attempt_at ELSE COALESCE(regular_attempt_at, ?4) END,
                        updated_at = ?5
                    WHERE id = ?1
                    RETURNING kind, target_url, regular_attempt_at IS NOT NULL
                    "#,
                    params![job.id, if is_dead { "DEAD" } else { "PENDING" }, err, next_at.to_rfc3339(), now.to_rfc3339()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            if let Some((kind, Some(target_url), true)) = failed {
                probe_with_waiting_job(conn, &kind, &target_url, &(now + chrono::Duration::seconds(15)).to_rfc3339())?;
            }
            Ok(())
        })?;
        Ok(is_dead)
    }

    pub fn list_jobs(&self, status: Option<&str>, limit: i64) -> Result<Vec<OutboundJob>> {
        let conn = self.reader();
        let lim = limit.clamp(1, 500);
        let st_filter = status.unwrap_or("").trim().to_uppercase();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, kind, message_uuid, connection_id, target_url, payload_json,
                   attempts, max_attempts, status, last_error, next_attempt_at, created_at, updated_at
            FROM outbound_jobs
            WHERE (?1 = '' OR UPPER(status) = ?1)
            ORDER BY updated_at DESC, rowid
            LIMIT ?2
            "#,
        )?;
        let rows = stmt.query_map(params![st_filter, lim], map_job_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn requeue_job(&self, id: &str) -> Result<bool> {
        let conn = self.conn();
        let now = Utc::now().to_rfc3339();
        let n = conn.execute(
            "UPDATE outbound_jobs SET status = 'PENDING', attempts = 0, next_attempt_at = ?2, regular_attempt_at = NULL, updated_at = ?2 WHERE id = ?1 AND status IN ('DEAD', 'PENDING')",
            params![id, now],
        )?;
        Ok(n > 0)
    }

    /// Finds outbound AS2 (`MDN-ASYNC`) and OFTP2 (`OFTP2-EERP`) messages stuck in `SENT`
    /// awaiting an asynchronous receipt older than `timeout_secs`.
    pub fn find_stale_async_mdn_messages(&self, timeout_secs: u64) -> Result<Vec<MessageRecord>> {
        let cutoff = (Utc::now() - chrono::Duration::seconds(timeout_secs.max(30) as i64)).to_rfc3339();
        let conn = self.reader();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, protocol, direction, status, connection_id, partner_name, message_id,
                   sender_id, receiver_id, filename, content_type, payload_size, payload_sha256,
                   doc_format, doc_type, doc_number, control_ref, mic_computed, mic_received,
                   cipher_used, digest_used, signed, encrypted, compressed, receipt_type,
                   receipt_status, vault_dir, error_message, headers_json, metadata_json,
                   created_at, updated_at
            FROM messages
            WHERE direction = 'OUTBOUND'
              AND status = 'SENT'
              AND (
                  (protocol = 'AS2' AND receipt_type = 'MDN-ASYNC')
                  OR (protocol = 'OFTP2' AND receipt_status = 'AWAITING_ASYNC_EERP')
              )
              AND updated_at <= ?1
            LIMIT 100
            "#,
        )?;
        let rows = stmt.query_map(params![cutoff], map_msg_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Conditionally marks a stale `SENT` outbound message as `FAILED` (`ASYNC_RECEIPT_TIMEOUT`)
    /// without clobbering a concurrent late Async MDN/EERP that just flipped it to `DELIVERED`.
    pub fn mark_outbound_timed_out_if_sent(&self, id: &str, receipt_status: &str, err: &str) -> Result<bool> {
        let conn = self.conn();
        let n = conn.execute(
            "UPDATE messages SET status = 'FAILED', receipt_status = ?2, error_message = ?3, updated_at = ?4 WHERE id = ?1 AND status = 'SENT'",
            params![id, receipt_status, err, Utc::now().to_rfc3339()],
        )?;
        Ok(n > 0)
    }

    pub fn job_counts(&self) -> Result<BTreeMap<String, i64>> {
        let reader = self.reader();
        let conn = reader.unchecked_transaction()?;
        let mut out = BTreeMap::new();
        for st in ["PENDING", "RUNNING", "SUCCEEDED", "DEAD"] {
            let c: i64 = conn.query_row(
                "SELECT COUNT(*) FROM outbound_jobs WHERE status = ?1",
                params![st],
                |r| r.get(0),
            )?;
            out.insert(st.to_string(), c);
        }
        Ok(out)
    }

    pub fn delivery_counts(&self) -> Result<BTreeMap<String, i64>> {
        let reader = self.reader();
        let conn = reader.unchecked_transaction()?;
        let mut out = BTreeMap::new();
        for st in ["DELIVERED", "FAILED"] {
            let c: i64 = conn.query_row(
                "SELECT COUNT(*) FROM deliveries WHERE status = ?1",
                params![st],
                |r| r.get(0),
            )?;
            out.insert(st.to_string(), c);
        }
        Ok(out)
    }

    pub fn message_counts_by_protocol_status(&self) -> Result<Vec<(String, String, i64)>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            "SELECT protocol, status, COUNT(*) FROM messages GROUP BY protocol, status ORDER BY protocol, status",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Adds the next messages to the search index, if there are enough of them. Returns whether to go on at once. Can
    /// stop at any point: messages that are not in it yet are found too, only slower when they are many.
    pub fn index_messages(&self) -> Result<bool> {
        let added = self.index_next_messages();
        if added.is_err() {
            self.search.delete();
        }
        added
    }

    fn index_next_messages(&self) -> Result<bool> {
        const FEWEST: usize = 100;
        const MOST: i64 = 500;
        let last = self.search.last()?;
        let next = {
            let conn = self.reader();
            let conn = conn.unchecked_transaction()?;
            if !last.fits(&conn)? {
                // The messages were cleared, or an older backup of them was put back.
                self.search.delete();
                return Ok(false);
            }
            conn.prepare(
                "SELECT rowid, id, message_id, partner_name, doc_number, filename, sender_id, receiver_id
                 FROM messages WHERE rowid > ?1 ORDER BY rowid LIMIT ?2",
            )?
            .query_map(params![last.row, MOST], |r| {
                Ok((r.get(0)?, r.get(1)?, [r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?]))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
        };
        Ok(next.len() >= FEWEST && self.search.add(&next)?)
    }

    pub fn list_messages(&self, f: &MessageFilter) -> Result<Vec<MessageRecord>> {
        let limit = f.limit.unwrap_or(200).clamp(1, 1000);
        let q = f.query.as_deref().unwrap_or("").trim().to_string();
        let q_like = format!("%{}%", q);
        let found = self.search.find(&q, limit);

        let conn = self.reader();
        // The reads below must see the same messages.
        let conn = conn.unchecked_transaction()?;
        let candidates = match found {
            Some(c) if c.last.fits(&conn)? => {
                // Messages that are not in the index yet
                let mut newer = conn.prepare("SELECT rowid FROM messages WHERE rowid > ?1 ORDER BY rowid LIMIT ?2")?;
                let mut rows = c.rows;
                for row in newer.query_map(params![c.last.row, (c.most - rows.len()) as i64 + 1], |r| r.get(0))? {
                    rows.push(row?);
                }
                if rows.len() > c.most { None } else { Some(serde_json::to_string(&rows)?) }
            }
            _ => None,
        };
        // CROSS JOIN makes SQLite begin with the candidates.
        let from = match candidates {
            Some(_) => "json_each(?7) AS candidate CROSS JOIN messages ON messages.rowid = candidate.value",
            None => "messages",
        };
        // Written out only when used, because SQLite cannot use an index for `?3 = '' OR ...`.
        let status = f.status.as_deref().unwrap_or("");
        let mut stmt = conn.prepare(&list_messages_sql(from, !status.is_empty()))?;

        let protocol = f.protocol.as_deref().unwrap_or("");
        let direction = f.direction.as_deref().unwrap_or("");
        let mut args: Vec<&dyn ToSql> = vec![&protocol, &direction, &status, &q, &q_like, &limit];
        args.extend(candidates.as_ref().map(|c| c as &dyn ToSql));
        let rows = stmt.query_map(&args[..], map_msg_row)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// What `list_messages` without a filter returns, but only the columns that say how each message went.
    pub fn recent_message_states(&self, limit: i64) -> Result<Vec<(Protocol, Direction, MessageStatus)>> {
        let conn = self.reader();
        let lim = limit.clamp(1, 1000);
        let mut stmt = conn.prepare(
            "SELECT protocol, direction, status FROM messages ORDER BY created_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], |r| {
            Ok((
                Protocol::parse(&r.get::<_, String>(0)?),
                Direction::parse(&r.get::<_, String>(1)?),
                MessageStatus::parse(&r.get::<_, String>(2)?),
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn get_message(&self, id: &str) -> Result<Option<MessageRecord>> {
        let conn = self.reader();
        let mut stmt = conn.prepare(
            r#"
            SELECT id, protocol, direction, status, connection_id, partner_name, message_id,
                   sender_id, receiver_id, filename, content_type, payload_size, payload_sha256,
                   doc_format, doc_type, doc_number, control_ref, mic_computed, mic_received,
                   cipher_used, digest_used, signed, encrypted, compressed, receipt_type,
                   receipt_status, vault_dir, error_message, headers_json, metadata_json,
                   created_at, updated_at
            FROM messages WHERE id = ?1 OR message_id = ?1 LIMIT 1
            "#,
        )?;
        Ok(stmt.query_row(params![id], map_msg_row).optional()?)
    }

    pub fn stats(&self, listeners: Vec<ListenerStatus>, platform: PlatformInfo) -> Result<DashboardStats> {
        let (mut total_messages, mut delivered_count, mut failed_count, mut duplicate_blocked_count) = (0, 0, 0, 0);
        let mut by_protocol = BTreeMap::from(["AS2", "SFTP", "OFTP2"].map(|p| (p.to_string(), 0)));
        for (protocol, status, n) in self.message_counts_by_protocol_status()? {
            total_messages += n;
            match status.as_str() {
                "DELIVERED" | "RECEIVED" => delivered_count += n,
                "FAILED" => failed_count += n,
                "DUPLICATE" => duplicate_blocked_count += n,
                _ => {}
            }
            if let Some(count) = by_protocol.get_mut(&protocol) {
                *count += n;
            }
        }
        let active_connections: i64 = {
            let conn = self.reader();
            conn.query_row("SELECT COUNT(*) FROM connections WHERE enabled = 1", [], |r| r.get(0))?
        };

        let certs = self.list_certificates()?;
        let total_certificates = certs.len() as i64;
        let expiring_certificates = certs
            .iter()
            .filter(|c| c.days_remaining.map_or(false, |d| d <= 30))
            .count() as i64;

        Ok(DashboardStats {
            total_messages,
            delivered_count,
            failed_count,
            duplicate_blocked_count,
            by_protocol,
            active_connections,
            total_certificates,
            expiring_certificates,
            listeners,
            platform,
        })
    }
}

fn upsert_message_on_conn(conn: &Connection, m: &MessageRecord) -> Result<()> {
    let headers_json = serde_json::to_string(&m.headers)?;
    let metadata_json = serde_json::to_string(&m.metadata)?;
    conn.execute(
        r#"
        INSERT INTO messages (
            id, protocol, direction, status, connection_id, partner_name, message_id,
            sender_id, receiver_id, filename, content_type, payload_size, payload_sha256,
            doc_format, doc_type, doc_number, control_ref, mic_computed, mic_received,
            cipher_used, digest_used, signed, encrypted, compressed, receipt_type,
            receipt_status, vault_dir, error_message, headers_json, metadata_json,
            created_at, updated_at
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17, ?18, ?19,
            ?20, ?21, ?22, ?23, ?24, ?25,
            ?26, ?27, ?28, ?29, ?30,
            ?31, ?32
        )
        ON CONFLICT(id) DO UPDATE SET
            status = excluded.status,
            mic_received = COALESCE(excluded.mic_received, messages.mic_received),
            receipt_type = COALESCE(excluded.receipt_type, messages.receipt_type),
            receipt_status = COALESCE(excluded.receipt_status, messages.receipt_status),
            vault_dir = COALESCE(excluded.vault_dir, messages.vault_dir),
            error_message = excluded.error_message,
            metadata_json = excluded.metadata_json,
            updated_at = excluded.updated_at
        "#,
        params![
            m.id,
            m.protocol.as_str(),
            m.direction.as_str(),
            m.status.as_str(),
            m.connection_id,
            m.partner_name,
            m.message_id,
            m.sender_id,
            m.receiver_id,
            m.filename,
            m.content_type,
            m.payload_size,
            m.payload_sha256,
            m.doc_format,
            m.doc_type,
            m.doc_number,
            m.control_ref,
            m.mic_computed,
            m.mic_received,
            m.cipher_used,
            m.digest_used,
            m.signed as i64,
            m.encrypted as i64,
            m.compressed as i64,
            m.receipt_type,
            m.receipt_status,
            m.vault_dir,
            m.error_message,
            headers_json,
            metadata_json,
            m.created_at.to_rfc3339(),
            m.updated_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

fn insert_event_on_conn(conn: &Connection, message_uuid: &str, stage: &str, detail: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO transfer_events (id, message_uuid, stage, detail, occurred_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            uuid::Uuid::now_v7().to_string(),
            message_uuid,
            stage,
            detail,
            Utc::now().to_rfc3339(),
        ],
    )?;
    Ok(())
}

fn insert_delivery_on_conn(conn: &Connection, d: &DeliveryRecord) -> Result<()> {
    let headers_json = serde_json::to_string(&d.headers)?;
    conn.execute(
        r#"
        INSERT INTO deliveries (
            id, message_uuid, message_id, protocol, filename, doc_type, doc_number,
            channel, target, status, http_status, latency_ms, hmac_verified,
            headers_json, response_body, error_message, payload_preview, delivered_at
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17, ?18
        )
        "#,
        params![
            d.id,
            d.message_uuid,
            d.message_id,
            d.protocol.as_str(),
            d.filename,
            d.doc_type,
            d.doc_number,
            d.channel,
            d.target,
            d.status,
            d.http_status,
            d.latency_ms,
            d.hmac_verified.map(|b| if b { 1_i64 } else { 0_i64 }),
            headers_json,
            d.response_body,
            d.error_message,
            d.payload_preview,
            d.delivered_at.to_rfc3339(),
        ],
    )?;
    Ok(())
}

fn insert_job_on_conn(conn: &Connection, spec: &PendingJobSpec) -> Result<OutboundJob> {
    let now = Utc::now();
    let next_attempt_at = now + chrono::Duration::seconds(spec.delay_secs.max(0));
    let job = OutboundJob {
        id: uuid::Uuid::now_v7().to_string(),
        kind: spec.kind.clone(),
        message_uuid: spec.message_uuid.clone(),
        connection_id: spec.connection_id.clone(),
        target_url: spec.target_url.clone(),
        payload_json: spec.payload_json.clone(),
        attempts: 0,
        max_attempts: spec.max_attempts.clamp(1, 20),
        status: "PENDING".into(),
        last_error: None,
        next_attempt_at,
        created_at: now,
        updated_at: now,
    };
    let payload_str = serde_json::to_string(&job.payload_json)?;
    conn.execute(
        r#"
        INSERT INTO outbound_jobs (
            id, kind, message_uuid, connection_id, target_url, payload_json,
            attempts, max_attempts, status, last_error, next_attempt_at, created_at, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
        "#,
        params![
            job.id,
            job.kind,
            job.message_uuid,
            job.connection_id,
            job.target_url,
            payload_str,
            job.attempts,
            job.max_attempts,
            job.status,
            job.last_error,
            job.next_attempt_at.to_rfc3339(),
            job.created_at.to_rfc3339(),
            job.updated_at.to_rfc3339(),
        ],
    )?;
    Ok(job)
}

/// The first target after `?1` that has waiting jobs, and when the earliest of them is due.
/// Without the hint here and below SQLite, or a newer version of it, reads all waiting jobs instead. Opening the
/// database always creates the index.
fn next_target_sql() -> String {
    format!(
        "SELECT {JOB_TARGET}, next_attempt_at FROM outbound_jobs INDEXED BY idx_jobs_by_target
         WHERE status = 'PENDING' AND {JOB_TARGET} > ?1 ORDER BY {JOB_TARGET}, next_attempt_at LIMIT 1"
    )
}

/// The due job number `?3` of a target and the size of its document. A receipt is small even when its document is not.
fn nth_due_job_sql() -> String {
    format!(
        "SELECT id, CASE kind WHEN 'ASYNC_MDN_DISPATCH' THEN 0
                 ELSE COALESCE((SELECT payload_size FROM messages WHERE messages.id = message_uuid), 0) END
         FROM outbound_jobs INDEXED BY idx_jobs_by_target
         WHERE status = 'PENDING' AND {JOB_TARGET} = ?1 AND next_attempt_at <= ?2
         ORDER BY next_attempt_at LIMIT 1 OFFSET ?3"
    )
}

fn release_sql() -> String {
    format!(
        "UPDATE outbound_jobs SET regular_attempt_at = next_attempt_at, next_attempt_at = ?3
         WHERE rowid IN (
             SELECT rowid FROM outbound_jobs
             WHERE status = 'PENDING' AND kind = ?1 AND {JOB_TARGET} = ?2
               AND next_attempt_at > ?3 AND regular_attempt_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM outbound_jobs
                   WHERE status = 'PENDING' AND kind = ?1 AND {JOB_TARGET} = ?2 AND next_attempt_at <= ?3
               )
             ORDER BY next_attempt_at
             LIMIT 2
         )"
    )
}

fn probe_sql() -> String {
    format!(
        "UPDATE outbound_jobs SET regular_attempt_at = next_attempt_at, next_attempt_at = ?3
         WHERE rowid IN (
             SELECT rowid FROM outbound_jobs
             WHERE status = 'PENDING' AND kind = ?1 AND {JOB_TARGET} = ?2
               AND next_attempt_at > ?3 AND regular_attempt_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM outbound_jobs
                   WHERE status = 'PENDING' AND kind = ?1 AND {JOB_TARGET} = ?2
                     AND next_attempt_at <= ?3 AND regular_attempt_at > next_attempt_at
               )
             ORDER BY next_attempt_at
             LIMIT 1
         )"
    )
}

/// Makes the next two jobs that wait for this receiver due now, unless some already are. Two per success
/// lets a receiver that just came up ramp up instead of getting everything at once.
///
/// Each job gets one such extra try per wait. It costs no attempt and a failure puts the job back on its
/// timer, so neither an unstable receiver nor a document it rejects can use up attempts faster.
fn release_waiting_jobs(conn: &Connection, kind: &str, target_url: &str, now: &str) -> Result<()> {
    conn.prepare_cached(&release_sql())?
    .execute(params![kind, target_url, now])?;
    Ok(())
}

/// Moves one waiting job that has not had its early try to `at`, unless a released job is still to run before that.
/// A receiver that stays down gets no more than this one try at a time.
fn probe_with_waiting_job(conn: &Connection, kind: &str, target_url: &str, at: &str) -> Result<()> {
    conn.prepare_cached(&probe_sql())?.execute(params![kind, target_url, at])?;
    Ok(())
}

fn parse_dt(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn map_cert_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<CertificateRecord> {
    let nb: Option<String> = r.get(11)?;
    let na: Option<String> = r.get(12)?;
    let not_before = nb.as_deref().map(parse_dt);
    let not_after = na.as_deref().map(parse_dt);
    let days_remaining = not_after.map(|exp| (exp - Utc::now()).num_days());
    let created: String = r.get(13)?;
    Ok(CertificateRecord {
        id: r.get(0)?,
        alias: r.get(1)?,
        kind: r.get(2)?,
        pem_cert: r.get(3)?,
        pem_key: r.get(4)?,
        has_private_key: r.get::<_, i64>(5)? != 0,
        subject: r.get(6)?,
        issuer: r.get(7)?,
        serial: r.get(8)?,
        algorithm: r.get(9)?,
        fingerprint_sha256: r.get(10)?,
        not_before,
        not_after,
        days_remaining,
        created_at: parse_dt(&created),
    })
}

fn map_job_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<OutboundJob> {
    let payload_str: String = r.get(5)?;
    let next_str: String = r.get(10)?;
    let created_str: String = r.get(11)?;
    let updated_str: String = r.get(12)?;
    Ok(OutboundJob {
        id: r.get(0)?,
        kind: r.get(1)?,
        message_uuid: r.get(2)?,
        connection_id: r.get(3)?,
        target_url: r.get(4)?,
        payload_json: serde_json::from_str(&payload_str).unwrap_or(serde_json::json!({})),
        attempts: r.get(6)?,
        max_attempts: r.get(7)?,
        status: r.get(8)?,
        last_error: r.get(9)?,
        next_attempt_at: parse_dt(&next_str),
        created_at: parse_dt(&created_str),
        updated_at: parse_dt(&updated_str),
    })
}

/// Removes orphaned claims among those added after the newest one of the last check. A claim whose message is stored
/// stays good for as long as the message exists, and SQLite gives a new claim a higher rowid than all others. So while
/// that newest claim is still in its place, everything added later is behind it. If it is gone or moved, this fails.
/// Code that deletes messages must therefore delete their claims too, as `clear_runtime_data` does.
fn check_new_dedup_claims(conn: &mut Connection) -> Result<usize> {
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let bookmark: String = tx.query_row("SELECT value FROM gateway_settings WHERE key = ?1", params![DEDUP_CHECKED], |r| r.get(0))?;
    let (row, uuid) = bookmark.split_once(' ').context("unreadable bookmark")?;
    let row: i64 = row.parse()?;
    if row != 0 {
        tx.query_row("SELECT 1 FROM envelope_dedup WHERE rowid = ?1 AND envelope_uuid = ?2", params![row, uuid], |_| Ok(()))?;
    }
    let removed = tx.execute(
        "DELETE FROM envelope_dedup WHERE rowid > ?1 AND envelope_uuid NOT IN (SELECT id FROM messages)",
        params![row],
    )?;
    bookmark_dedup_claims(&tx)?;
    tx.commit()?;
    Ok(removed)
}

/// Nothing is written, and so nothing flushed to disk, when no claim was added since the last start.
fn bookmark_dedup_claims(conn: &Connection) -> Result<()> {
    conn.execute(
        r#"
        INSERT INTO gateway_settings (key, value, updated_at)
        VALUES (?1, COALESCE((SELECT rowid || ' ' || envelope_uuid FROM envelope_dedup ORDER BY rowid DESC LIMIT 1), '0 '), ?2)
        ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
        WHERE gateway_settings.value != excluded.value
        "#,
        params![DEDUP_CHECKED, Utc::now().to_rfc3339()],
    )?;
    Ok(())
}

fn interrupted_outbound_sql(clean_stop: bool) -> String {
    let update = "UPDATE messages SET status = 'FAILED', receipt_status = 'INTERRUPTED_ON_SHUTDOWN', error_message = 'Process terminated while outbound transfer was in flight', updated_at = ?1 WHERE direction = 'OUTBOUND' AND status = 'PENDING'";
    if !clean_stop {
        return update.to_string();
    }
    let in_use = r#"
        WITH RECURSIVE used(protocol) AS (
            SELECT MIN(protocol) FROM messages
            UNION ALL
            SELECT (SELECT MIN(m.protocol) FROM messages m WHERE m.protocol > used.protocol) FROM used WHERE used.protocol IS NOT NULL
        )
        SELECT protocol FROM used
    "#;
    format!("{update} AND protocol IN ({in_use})")
}

fn db_path(conn: &Connection) -> Result<PathBuf> {
    Ok(PathBuf::from(conn.path().context("the database has no file")?))
}

fn beside(db: &Path, suffix: &str) -> PathBuf {
    let mut name = db.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

fn clean_stop_note(db: &Path) -> PathBuf {
    beside(db, "-clean")
}

/// Size and last change of the database file, or `None` while the WAL still holds changes.
fn file_state(db: &Path) -> Result<Option<String>> {
    if std::fs::metadata(beside(db, "-wal")).is_ok_and(|wal| wal.len() > 0) {
        return Ok(None);
    }
    let file = std::fs::metadata(db)?;
    let changed = file.modified()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos();
    Ok(Some(format!("{} {changed}", file.len())))
}

const HAS_VAULT_DIR_SQL: &str = "SELECT EXISTS (SELECT 1 FROM messages WHERE id = ?2 AND vault_dir = ?1 UNION ALL SELECT 1 FROM messages WHERE vault_dir = ?1)";

const MIGRATE_AS2_DEDUP_SQL: &str = r#"
INSERT OR IGNORE INTO envelope_dedup (protocol, message_id, envelope_uuid, created_at)
SELECT 'AS2', connection_id || ':' || message_id, id, created_at
FROM (SELECT 1 FROM messages WHERE protocol = 'AS2' LIMIT 1) CROSS JOIN messages NOT INDEXED
WHERE protocol = 'AS2'
  AND direction = 'INBOUND'
  AND status != 'DUPLICATE'
  AND status != 'FAILED'
  AND connection_id IS NOT NULL
  AND connection_id != ''
  AND message_id != ''
"#;

fn list_messages_sql(from: &str, has_status: bool) -> String {
    let status_filter = if has_status { "UPPER(status) = UPPER(?3)" } else { "?3 = ''" };
    format!(
        r#"
        SELECT messages.id, protocol, direction, status, connection_id, partner_name, message_id,
               sender_id, receiver_id, filename, content_type, payload_size, payload_sha256,
               doc_format, doc_type, doc_number, control_ref, mic_computed, mic_received,
               cipher_used, digest_used, signed, encrypted, compressed, receipt_type,
               receipt_status, vault_dir, error_message, headers_json, metadata_json,
               created_at, updated_at
        FROM {from}
        WHERE (?1 = '' OR UPPER(protocol) = UPPER(?1))
          AND (?2 = '' OR UPPER(direction) = UPPER(?2))
          AND {status_filter}
          AND (?4 = '' OR message_id LIKE ?5 OR partner_name LIKE ?5 OR doc_number LIKE ?5 OR filename LIKE ?5 OR sender_id LIKE ?5 OR receiver_id LIKE ?5)
        ORDER BY created_at DESC, messages.rowid
        LIMIT ?6
        "#,
    )
}

fn map_msg_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<MessageRecord> {
    let proto: String = r.get(1)?;
    let dir: String = r.get(2)?;
    let status: String = r.get(3)?;
    let headers_str: String = r.get(28)?;
    let meta_str: String = r.get(29)?;
    let created: String = r.get(30)?;
    let updated: String = r.get(31)?;
    Ok(MessageRecord {
        id: r.get(0)?,
        protocol: Protocol::parse(&proto),
        direction: Direction::parse(&dir),
        status: MessageStatus::parse(&status),
        connection_id: r.get(4)?,
        partner_name: r.get(5)?,
        message_id: r.get(6)?,
        sender_id: r.get(7)?,
        receiver_id: r.get(8)?,
        filename: r.get(9)?,
        content_type: r.get(10)?,
        payload_size: r.get(11)?,
        payload_sha256: r.get(12)?,
        doc_format: r.get(13)?,
        doc_type: r.get(14)?,
        doc_number: r.get(15)?,
        control_ref: r.get(16)?,
        mic_computed: r.get(17)?,
        mic_received: r.get(18)?,
        cipher_used: r.get(19)?,
        digest_used: r.get(20)?,
        signed: r.get::<_, i64>(21)? != 0,
        encrypted: r.get::<_, i64>(22)? != 0,
        compressed: r.get::<_, i64>(23)? != 0,
        receipt_type: r.get(24)?,
        receipt_status: r.get(25)?,
        vault_dir: r.get(26)?,
        error_message: r.get(27)?,
        headers: serde_json::from_str(&headers_str).unwrap_or_default(),
        metadata: serde_json::from_str(&meta_str).unwrap_or(serde_json::json!({})),
        created_at: parse_dt(&created),
        updated_at: parse_dt(&updated),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_claim_that_could_not_be_released_does_not_block_the_document() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-unreleased-{}", uuid::Uuid::new_v4()));
        let db = Database::open(&dir.join("db")).unwrap();
        let writable = |yes: bool| db.conn().pragma_update(None, "query_only", !yes).unwrap();
        let claim = |uuid: &str| db.claim_message_id(Protocol::As2, "<1@t>", uuid);
        assert_eq!(claim("a").unwrap(), None);
        writable(false);
        assert!(db.release_message_id(Protocol::As2, "<1@t>", "a").is_err());
        assert!(claim("b").is_err(), "still no room");
        writable(true);
        // Simulate INSERT OR IGNORE succeeding on conflict while the takeover UPDATE still hits a full disk.
        db.conn().execute_batch("CREATE TRIGGER full_upd BEFORE UPDATE ON envelope_dedup BEGIN SELECT RAISE(ABORT, 'full'); END").unwrap();
        assert!(claim("b2").is_err(), "takeover UPDATE failed; must keep unreleased entry");
        db.conn().execute_batch("DROP TRIGGER full_upd").unwrap();
        assert_eq!(claim("c").unwrap(), None, "the partner sends it again");
        assert_eq!(claim("d").unwrap().as_deref(), Some("c"), "it is claimed only once");
        db.release_message_id(Protocol::As2, "<1@t>", "c").unwrap();
        assert_eq!(claim("e").unwrap(), None);
        assert_eq!(claim("f").unwrap().as_deref(), Some("e"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn reads_do_not_wait_for_a_write_and_see_everything_committed_before() {
        let dir = std::env::temp_dir().join(format!("ng-readers-{}", uuid::Uuid::new_v4()));
        let cipher = SecretCipher::from_raw_key("reader-test-master-key-32-characters!").unwrap();
        let db = Database::open_with_cipher(&dir.join("nordgrid.sqlite"), Some(cipher)).unwrap();
        let mut partner = PartnerConnection::new_default("Partner".into(), Protocol::Sftp);
        partner.sftp_password = Some("secret".into());
        db.upsert_connection(&partner).unwrap();

        let writer = db.conn();
        writer.execute_batch("BEGIN IMMEDIATE; INSERT INTO gateway_settings VALUES ('k', 'new', 'now');").unwrap();
        // As many at once as there are readers. Each would wait forever if it needed the writing connection.
        std::thread::scope(|s| {
            for _ in 0..MAX_READERS {
                s.spawn(|| {
                    assert_eq!(db.get_setting("k").unwrap(), None, "not committed yet");
                    let c = db.get_connection("Partner").unwrap().unwrap();
                    assert_eq!(c.sftp_password.as_deref(), Some("secret"), "every connection decrypts");
                });
            }
        });
        writer.execute_batch("COMMIT").unwrap();
        drop(writer);
        assert_eq!(db.get_setting("k").unwrap().as_deref(), Some("new"));
        for i in 0..20 {
            db.set_setting("k", &i.to_string()).unwrap();
            assert_eq!(db.get_setting("k").unwrap(), Some(i.to_string()), "a caller sees its own write");
        }
        assert!(db.reader().execute("DELETE FROM connections", []).is_err(), "readers cannot write");
        db.checkpoint_wal().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn test_db() -> (PathBuf, Database) {
        let dir = std::env::temp_dir().join(format!("ng-readers-{}", uuid::Uuid::new_v4()));
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        db.set_setting("k", "v").unwrap();
        (dir, db)
    }

    #[test]
    fn a_read_works_when_no_reader_can_be_had() {
        let (dir, mut db) = test_db();
        let held: Vec<_> = (0..MAX_READERS).map(|_| db.reader()).collect();
        assert!(held.iter().all(|r| matches!(r, Reader::Own(_))));
        assert!(matches!(db.reader(), Reader::Shared(_)), "all are busy");
        assert_eq!(db.get_setting("k").unwrap().as_deref(), Some("v"), "a read inside a read does not wait for itself");
        drop(held);
        assert!(matches!(db.reader(), Reader::Own(_)));

        let no_readers = db.clone().without_readers();
        assert!(matches!(no_readers.reader(), Reader::Shared(_)));
        assert_eq!(no_readers.get_setting("k").unwrap().as_deref(), Some("v"));
        drop(no_readers);

        // As when no file handle is free.
        db.readers = Arc::new(Readers { path: dir.join("missing").join("db"), slots: vec![Default::default()] });
        assert!(matches!(db.reader(), Reader::Shared(_)));
        assert_eq!(db.get_setting("k").unwrap().as_deref(), Some("v"));
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_panic_during_a_read_costs_no_reader() {
        let (dir, db) = test_db();
        let begun = std::sync::Barrier::new(MAX_READERS);
        std::thread::scope(|s| {
            let panics: Vec<_> = (0..MAX_READERS)
                .map(|_| {
                    s.spawn(|| {
                        let reader = db.reader();
                        let read = reader.unchecked_transaction().unwrap();
                        read.query_row("SELECT count(*) FROM gateway_settings", [], |r| r.get::<_, i64>(0)).unwrap();
                        begun.wait();
                        panic!("on purpose");
                    })
                })
                .collect();
            assert!(panics.into_iter().all(|p| p.join().is_err()));
        });
        let mut held = Vec::new();
        for _ in 0..MAX_READERS {
            held.push(db.reader());
            let r = held.last().unwrap();
            assert!(matches!(r, Reader::Own(_)) && r.is_autocommit(), "a reader is lost or still reads");
        }
        drop(held);
        // The write-ahead log can only be emptied when nobody still reads from it.
        db.set_setting("k", "w").unwrap();
        db.checkpoint_wal().unwrap();
        assert_eq!(std::fs::metadata(dir.join("nordgrid.sqlite-wal")).unwrap().len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn closing_leaves_only_the_database_file() {
        let (dir, db) = test_db();
        let other = db.clone();
        std::thread::scope(|s| {
            for _ in 0..20 {
                s.spawn(|| db.get_setting("k").unwrap());
            }
        });
        drop(db);
        drop(other);
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, ["nordgrid.sqlite"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn counts_belong_together() {
        let (dir, db) = test_db();
        let job = db.enqueue_job("K", "m", None, None, serde_json::json!({}), 5, 0).unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                while !done.load(std::sync::atomic::Ordering::Relaxed) {
                    let conn = db.conn();
                    conn.execute("UPDATE outbound_jobs SET status = CASE status WHEN 'DEAD' THEN 'PENDING' ELSE 'DEAD' END WHERE id = ?1", params![job.id]).unwrap();
                }
            });
            let wrong = (0..2000).filter(|_| db.job_counts().unwrap().values().sum::<i64>() != 1).count();
            done.store(true, std::sync::atomic::Ordering::Relaxed);
            assert_eq!(wrong, 0, "the only job was missing or counted twice");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_allowlist_is_not_an_empty_one() {
        let (dir, db) = test_db();
        assert!(db.get_sftp_global_allowed_ips().unwrap().is_empty());
        db.set_setting("sftp_global_allowed_ips", "[\"10.0.0.0/8\"").unwrap();
        assert!(db.get_sftp_global_allowed_ips().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `list_messages` as it was before the search index.
    fn ids_without_index(conn: &Connection, f: &MessageFilter) -> Vec<String> {
        let q = f.query.as_deref().unwrap_or("").trim();
        let text = |v: &Option<String>| v.clone().unwrap_or_default();
        conn.prepare(
            "SELECT id FROM messages
             WHERE (?1 = '' OR UPPER(protocol) = UPPER(?1))
               AND (?2 = '' OR UPPER(direction) = UPPER(?2))
               AND (?3 = '' OR UPPER(status) = UPPER(?3))
               AND (?4 = '' OR message_id LIKE ?5 OR partner_name LIKE ?5 OR doc_number LIKE ?5 OR filename LIKE ?5 OR sender_id LIKE ?5 OR receiver_id LIKE ?5)
             ORDER BY created_at DESC
             LIMIT ?6",
        )
        .unwrap()
        .query_map(params![text(&f.protocol), text(&f.direction), text(&f.status), q, format!("%{q}%"), f.limit.unwrap_or(200)], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
    }

    /// Small, repeatable random numbers.
    struct Random(u64);
    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) as usize % n
        }
        fn text(&mut self, longest: usize) -> String {
            const PARTS: [&str; 34] = [
                "a", "A", "b", "B", "ab", "å", "Å", "ä", "Ä", "ö", "Ö", "\"", "'", "%", "_", "\\", "-", " ", "1", "0", "00", "ORD", "ord",
                "é", "e\u{301}", "\u{301}", "ß", "\u{212a}", "k", "😀", "\u{ffff}", "\u{fffd}", "\0", "*",
            ];
            (0..self.below(longest + 1)).map(|_| PARTS[self.below(PARTS.len())]).collect()
        }
    }

    /// Inserts with plain SQL, as an older version does that knows nothing of the search index.
    fn insert_messages(conn: &Connection, r: &mut Random, count: usize) {
        conn.execute_batch("BEGIN").unwrap();
        for _ in 0..count {
            insert_message(conn, r);
        }
        conn.execute_batch("COMMIT").unwrap();
    }

    fn insert_message(conn: &Connection, r: &mut Random) {
        let texts: Vec<String> = (0..6).map(|_| r.text(6)).collect();
        conn.execute(
            "INSERT INTO messages (id, protocol, direction, status, message_id, partner_name, doc_number, filename, sender_id, receiver_id,
                content_type, payload_size, payload_sha256, doc_format, doc_type, control_ref, headers_json, metadata_json, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, '', 1, '', '', '', '', '{}', '{}', ?11, ?11)",
            params![
                uuid::Uuid::new_v4().to_string(),
                ["AS2", "SFTP", "oftp2"][r.below(3)],
                ["INBOUND", "OUTBOUND"][r.below(2)],
                ["DELIVERED", "SENT", "failed"][r.below(3)],
                texts[0], texts[1], texts[2], texts[3], texts[4], texts[5],
                format!("2026-01-01T00:00:{:02}+00:00", r.below(20)),
            ],
        )
        .unwrap();
    }

    fn assert_searches_unchanged(db: &Database, r: &mut Random, times: usize) {
        let plain = Connection::open(&db.readers.path).unwrap();
        for _ in 0..times {
            let one_of = |r: &mut Random, v: [&str; 3]| Some(v[r.below(3)].to_string()).filter(|_| r.below(3) == 0);
            let query = if r.below(3) > 0 {
                // Part of a stored text, in another case
                let column = ["message_id", "partner_name", "doc_number", "filename", "sender_id", "receiver_id"][r.below(6)];
                let row = r.below(300);
                let text: Option<String> =
                    plain.query_row(&format!("SELECT {column} FROM messages LIMIT 1 OFFSET {row}"), [], |r| r.get(0)).optional().unwrap();
                let text = text.unwrap_or_default();
                let skip = r.below(3);
                let part: String = text.chars().skip(skip).take(3 + r.below(5)).collect();
                if r.below(2) == 0 { part.to_ascii_lowercase() } else { part.to_ascii_uppercase() }
            } else {
                r.text(5)
            };
            let f = MessageFilter {
                protocol: one_of(r, ["as2", "SFTP", "OFTP2"]),
                direction: one_of(r, ["INBOUND", "outbound", ""]),
                status: one_of(r, ["SENT", "FAILED", "delivered"]),
                query: Some(query),
                limit: Some([1, 5, 200][r.below(3)]),
            };
            let found: Vec<String> = db.list_messages(&f).unwrap().into_iter().map(|m| m.id).collect();
            assert_eq!(found, ids_without_index(&plain, &f), "{f:?}");
        }
    }

    #[test]
    fn searches_find_the_same_as_without_the_index() {
        let dir = std::env::temp_dir().join(format!("ng-search-{}", uuid::Uuid::new_v4()));
        let path = dir.join("nordgrid.sqlite");
        let index = dir.join("nordgrid.search.tmp");
        let mut r = Random(1);
        let db = Database::open(&path).unwrap();
        let old = Connection::open(&path).unwrap();
        insert_messages(&old, &mut r, 800);
        assert_searches_unchanged(&db, &mut r, 100);

        assert!(db.index_messages().unwrap());
        // Stopped halfway, while messages keep coming
        let db = Database::open(&path).unwrap();
        assert_searches_unchanged(&db, &mut r, 50);
        assert_eq!(db.search.last().unwrap().row, 500);
        insert_messages(&old, &mut r, 150);
        assert_searches_unchanged(&db, &mut r, 100);
        while db.index_messages().unwrap() {}
        assert_eq!(db.search.last().unwrap().row, 950);
        insert_messages(&old, &mut r, 50);
        assert_searches_unchanged(&db, &mut r, 500);
        old.execute("DELETE FROM messages WHERE rowid % 11 = 0", []).unwrap();
        assert_searches_unchanged(&db, &mut r, 200);

        // Not only right, but found through the index
        let doc_number: String = old.query_row("SELECT doc_number FROM messages WHERE rowid < 900 AND length(doc_number) > 8", [], |r| r.get(0)).unwrap();
        let found = db.search.find(&doc_number, 200).unwrap();
        assert!((1..100).contains(&found.rows.len()), "{:?}", found.rows);

        // Backups leave the index out. The rows close their gaps, as SQLite may do in a backup.
        let copy = dir.with_extension("copy");
        crate::fleet_db::snapshot(&dir, &copy).unwrap();
        assert_eq!(std::fs::read_dir(&copy).unwrap().count(), 1);
        old.execute_batch("CREATE TEMP TABLE m AS SELECT * FROM messages; DELETE FROM messages; INSERT INTO messages SELECT * FROM m;").unwrap();
        // The old index over the new rows, and over an older backup that has gone on with other messages
        for path in [&path, &copy.join("nordgrid.sqlite")] {
            if !path.with_extension("search.tmp").exists() {
                std::fs::copy(&index, path.with_extension("search.tmp")).unwrap();
            }
            let db = Database::open(path).unwrap();
            let conn = Connection::open(path).unwrap();
            conn.execute("DELETE FROM messages WHERE rowid > 700", []).unwrap();
            for more in [0, 150, 300] {
                insert_messages(&conn, &mut r, more);
                assert_searches_unchanged(&db, &mut r, 60);
                while db.index_messages().unwrap() {}
                assert_searches_unchanged(&db, &mut r, 60);
            }
        }
        let _ = std::fs::remove_dir_all(&copy);

        db.clear_runtime_data().unwrap();
        for _ in 0..3 {
            insert_messages(&old, &mut r, 400);
            assert_searches_unchanged(&db, &mut r, 60);
            db.index_messages().unwrap();
            assert_searches_unchanged(&db, &mut r, 60);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_broken_search_index_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("ng-broken-{}", uuid::Uuid::new_v4()));
        let path = dir.join("nordgrid.sqlite");
        let index = dir.join("nordgrid.search.tmp");
        let mut r = Random(2);
        let db = Database::open(&path).unwrap();
        insert_messages(&Connection::open(&path).unwrap(), &mut r, 400);

        // Nothing can be written there
        std::fs::create_dir(&index).unwrap();
        assert!(db.index_messages().is_err());
        assert_searches_unchanged(&db, &mut r, 50);
        std::fs::remove_dir(&index).unwrap();

        // Broken while in use: the search that notices reads the messages, and then there is a new index
        while db.index_messages().unwrap() {}
        Connection::open(&index).unwrap().execute_batch("DROP TABLE message_text").unwrap();
        assert_searches_unchanged(&db, &mut r, 50);
        assert!(db.search.find("abc", 200).is_none());
        assert!(db.index_messages().is_err());
        assert!(db.index_messages().unwrap());
        assert!(db.search.find("abc", 200).is_some());

        // Broken while the server was down
        drop(db);
        for how in ["noise", "a table is gone", "negative bookmark", "overflow bookmark", "empty bookmark id"] {
            match how {
                "noise" => std::fs::write(&index, vec![7; 50_000]).unwrap(),
                "negative bookmark" => Connection::open(&index)
                    .unwrap()
                    .execute("INSERT OR REPLACE INTO last_message (one, message_row, id) VALUES (1, -1, 'bad')", [])
                    .map(|_| ())
                    .unwrap(),
                "overflow bookmark" => Connection::open(&index)
                    .unwrap()
                    .execute("INSERT OR REPLACE INTO last_message (one, message_row, id) VALUES (1, ?1, 'big')", params![i64::MAX / 2])
                    .map(|_| ())
                    .unwrap(),
                "empty bookmark id" => Connection::open(&index)
                    .unwrap()
                    .execute("INSERT OR REPLACE INTO last_message (one, message_row, id) VALUES (1, 999999, '')", [])
                    .map(|_| ())
                    .unwrap(),
                _ => Connection::open(&index).unwrap().execute_batch("DROP TABLE message_text").unwrap(),
            }
            let db = Database::open(&path).unwrap();
            if how == "overflow bookmark" {
                // Valid bookmark shape that does not fit any message row: must not overflow or panic, and rebuilds cleanly.
                assert!(!db.index_messages().unwrap(), "{how}");
            } else {
                assert!(db.index_messages().is_err(), "{how}");
            }
            assert_searches_unchanged(&db, &mut r, 50);
            assert!(db.index_messages().unwrap());
            assert_searches_unchanged(&db, &mut r, 50);
            assert!(db.search.find("abc", 200).is_some());
        }
        // Corrupt bookmark while the index is open: live searches must never panic.
        let db = Database::open(&path).unwrap();
        while db.index_messages().unwrap() {}
        for (row, id) in [(-1_i64, "bad"), (i64::MAX / 2, "big"), (999_999, "")] {
            Connection::open(&index)
                .unwrap()
                .execute("INSERT OR REPLACE INTO last_message (one, message_row, id) VALUES (1, ?1, ?2)", params![row, id])
                .unwrap();
            assert_searches_unchanged(&db, &mut r, 10);
            let _ = db.index_messages();
            while db.index_messages().unwrap() {}
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn database_encrypts_private_keys_and_passwords_at_rest() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-db-enc-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("nordgrid.sqlite");
        let cipher = SecretCipher::from_raw_key(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let db = Database::open_with_cipher(&db_path, Some(cipher)).unwrap();

        let cert = CertificateRecord {
            id: uuid::Uuid::now_v7().to_string(),
            alias: "prod-local".into(),
            kind: "x509_local".into(),
            pem_cert: "-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----".into(),
            pem_key: Some("SUPER_SECRET_PRIVATE_KEY_MATERIAL".into()),
            has_private_key: true,
            subject: "CN=prod".into(),
            issuer: "CN=prod".into(),
            serial: "01".into(),
            algorithm: "RSA".into(),
            fingerprint_sha256: "deadbeef".into(),
            not_before: None,
            not_after: None,
            days_remaining: None,
            created_at: Utc::now(),
        };
        db.upsert_certificate(&cert).unwrap();

        let mut conn = PartnerConnection::new_default("Partner A".into(), Protocol::As2);
        conn.http_auth_pass = Some("SECRET_HTTP_PW".into());
        conn.inbound_http_auth_pass = Some("SECRET_INBOUND_PW".into());
        conn.sftp_password = Some("SECRET_SFTP_PW".into());
        conn.oftp2_password = Some("SECRET_OFTP2_PW".into());
        conn.webhook_secret = Some("SECRET_WEBHOOK_SIGN".into());
        db.upsert_connection(&conn).unwrap();

        // Inspect raw SQLite columns directly to verify zero plaintext leakage on disk
        let raw_conn = Connection::open(&db_path).unwrap();
        let raw_pem_key: String = raw_conn
            .query_row("SELECT pem_key FROM certificates WHERE alias = 'prod-local'", [], |r| r.get(0))
            .unwrap();
        assert!(raw_pem_key.starts_with("enc:v1:"));
        assert!(!raw_pem_key.contains("SUPER_SECRET_PRIVATE_KEY_MATERIAL"));

        let raw_json: String = raw_conn
            .query_row("SELECT json_body FROM connections WHERE id = ?1", params![conn.id], |r| r.get(0))
            .unwrap();
        for needle in [
            "SECRET_HTTP_PW",
            "SECRET_INBOUND_PW",
            "SECRET_SFTP_PW",
            "SECRET_OFTP2_PW",
            "SECRET_WEBHOOK_SIGN",
        ] {
            assert!(!raw_json.contains(needle), "plaintext {} leaked in SQLite", needle);
        }

        // Roundtrip read decrypts transparently
        let loaded_cert = db.get_certificate_by_alias("prod-local").unwrap().unwrap();
        assert_eq!(loaded_cert.pem_key.as_deref(), Some("SUPER_SECRET_PRIVATE_KEY_MATERIAL"));
        let loaded_conn = db.get_connection(&conn.id).unwrap().unwrap();
        assert_eq!(loaded_conn.http_auth_pass.as_deref(), Some("SECRET_HTTP_PW"));
        assert_eq!(loaded_conn.inbound_http_auth_pass.as_deref(), Some("SECRET_INBOUND_PW"));
        assert_eq!(loaded_conn.webhook_secret.as_deref(), Some("SECRET_WEBHOOK_SIGN"));

        // Opening without master key MUST fail closed instead of handing back ciphertext
        let no_key_db = Database::open(&db_path).unwrap();
        assert!(no_key_db.get_certificate_by_alias("prod-local").unwrap_err().is::<CertificateUnreadable>());
        assert!(no_key_db.get_connection(&conn.id).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn event(n: usize) -> impl Fn(&Connection) -> Result<()> {
        move |conn| insert_event_on_conn(conn, &format!("doc-{n}"), "TEST", "")
    }

    /// Lets `writes` arrive while another write is busy, so that they end up in one group. Gives the size of the last one.
    fn together(db: &Database, writes: Vec<Box<dyn FnOnce(&Database) + Send>>) -> usize {
        let n = writes.len();
        std::thread::scope(|s| {
            let busy = db.conn();
            for w in writes {
                s.spawn(move || w(db));
            }
            while db.coming.load(SeqCst) < n {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            drop(busy);
        });
        db.writer().members
    }

    #[test]
    fn writes_that_wait_share_a_transaction_and_each_answers_for_itself() {
        let (dir, db) = test_db();
        let ok = |n: usize| -> Box<dyn FnOnce(&Database) + Send> {
            Box::new(move |db| {
                db.write(event(n)).unwrap();
                assert_eq!(db.list_events(&format!("doc-{n}")).unwrap().len(), 1, "saved once, and visible to its writer");
            })
        };
        let mut writes: Vec<_> = (0..20).map(ok).collect();
        writes.insert(5, Box::new(|db| {
            let failed = db.write(|conn| {
                event(100)(conn)?;
                anyhow::bail!("on purpose") as Result<()>
            });
            assert_eq!(failed.unwrap_err().to_string(), "on purpose");
        }));
        writes.insert(10, Box::new(|db| {
            let panics = std::panic::catch_unwind(AssertUnwindSafe(|| {
                db.write(|conn| -> Result<()> {
                    event(101)(conn)?;
                    panic!("on purpose")
                })
            }));
            assert!(panics.is_err());
        }));
        assert_eq!(together(&db, writes), 22);
        for n in [100, 101] {
            assert!(db.list_events(&format!("doc-{n}")).unwrap().is_empty(), "what failed leaves nothing");
        }
        // More than fit into one group.
        together(&db, (200..200 + MAX_GROUP * 2 + 5).map(ok).collect());
        assert!(db.writer().group.is_none() && db.writer().is_autocommit());
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn when_a_shared_transaction_is_lost_each_write_runs_on_its_own() {
        let (dir, db) = test_db();
        let mut writes: Vec<Box<dyn FnOnce(&Database) + Send>> = Vec::new();
        for n in 0..10 {
            writes.push(Box::new(move |db| db.write(event(n)).unwrap()));
        }
        // SQLite does this itself after some errors, a full disk for example.
        writes.insert(5, Box::new(|db| assert!(db.write(|conn| Ok(conn.execute_batch("ROLLBACK")?)).is_err())));
        together(&db, writes);
        for n in 0..10 {
            assert_eq!(db.list_events(&format!("doc-{n}")).unwrap().len(), 1);
        }
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_full_disk_fails_writes_but_loses_none_that_succeeded() {
        let (dir, db) = test_db();
        {
            let conn = db.conn();
            let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0)).unwrap();
            conn.query_row(&format!("PRAGMA max_page_count = {}", pages + 20), [], |_| Ok(())).unwrap();
        }
        let saved = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for t in 0..8 {
                let (db, saved) = (&db, &saved);
                s.spawn(move || {
                    for n in t * 100..t * 100 + 40 {
                        let detail = "x".repeat(1500);
                        if db.write(|conn| insert_event_on_conn(conn, &format!("doc-{n}"), "TEST", &detail)).is_ok() {
                            saved.lock().unwrap().push(n);
                        }
                    }
                });
            }
        });
        let saved = saved.into_inner().unwrap();
        assert!(!saved.is_empty() && saved.len() < 320, "{} saved", saved.len());
        for n in 0..800 {
            assert_eq!(db.list_events(&format!("doc-{n}")).unwrap().len(), saved.contains(&n) as usize, "doc-{n}");
        }
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_claims_do_without_a_flush() {
        let (dir, db) = test_db();
        let level = |conn: &Connection| Ok(conn.query_row("PRAGMA synchronous", [], |r| r.get::<_, i64>(0))?);
        assert_eq!(db.write_unflushed(level).unwrap(), 1);
        assert_eq!(db.write(level).unwrap(), 2);
        assert_eq!(db.write_unflushed(level).unwrap(), 1);
        assert_eq!(level(&db.conn()).unwrap(), 2);
        // A claim that finds a shared transaction joins it, and that one stays flushed.
        let mut writer = db.writer();
        writer.set_flushes(false).unwrap();
        let (group, done) = writer.join(level).unwrap();
        assert_eq!(done.unwrap().unwrap(), 2);
        drop(writer);
        assert_eq!(db.write_unflushed(level).unwrap(), 2);
        assert!(group.wait());
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn save_message_and_sent_transition_are_atomic() {
        let (dir, db) = test_db();
        let now = Utc::now();
        let mut msg = MessageRecord {
            id: "msg-atomic-1".into(),
            protocol: Protocol::As2,
            direction: Direction::Outbound,
            status: MessageStatus::Pending,
            connection_id: None,
            partner_name: "Partner".into(),
            message_id: "<atomic@test>".into(),
            sender_id: "US".into(),
            receiver_id: "THEM".into(),
            filename: "a.edi".into(),
            content_type: "application/EDIFACT".into(),
            payload_size: 10,
            payload_sha256: "00".repeat(32),
            doc_format: "EDIFACT".into(),
            doc_type: "ORDERS".into(),
            doc_number: "1".into(),
            control_ref: "1".into(),
            mic_computed: None,
            mic_received: None,
            cipher_used: None,
            digest_used: None,
            signed: false,
            encrypted: false,
            compressed: false,
            receipt_type: None,
            receipt_status: None,
            vault_dir: None,
            error_message: None,
            headers: Default::default(),
            metadata: serde_json::json!({}),
            created_at: now,
            updated_at: now,
        };
        db.save_message(&msg, "SECURED", "ready").unwrap();
        assert_eq!(db.list_events(&msg.id).unwrap().len(), 1);

        assert!(db.mark_outbound_sent_if_pending(&msg.id, "AWAITING_ASYNC_MDN", "sent").unwrap());
        assert_eq!(db.get_message(&msg.id).unwrap().unwrap().status, MessageStatus::Sent);
        assert_eq!(db.list_events(&msg.id).unwrap().len(), 2);
        // Repeating once already Sent must not transition or append another SENT event.
        assert!(!db.mark_outbound_sent_if_pending(&msg.id, "AWAITING_ASYNC_MDN", "sent again").unwrap());
        assert_eq!(db.list_events(&msg.id).unwrap().len(), 2);

        // If the event cannot be written, save_message must not persist the message either.
        db.conn().execute_batch("CREATE TRIGGER no_events BEFORE INSERT ON transfer_events BEGIN SELECT RAISE(ABORT, 'no'); END").unwrap();
        msg.id = "msg-atomic-2".into();
        assert!(db.save_message(&msg, "SECURED", "blocked").is_err());
        assert!(db.get_message("msg-atomic-2").unwrap().is_none());
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn outbound_job_queue_claim_retry_and_dead_letter() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-db-jobs-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();

        let job = db
            .enqueue_job(
                "CORNER4_WEBHOOK",
                "msg-1",
                Some("conn-1"),
                Some("https://erp.example.com/hook"),
                serde_json::json!({"test": true}),
                2,
                0,
            )
            .unwrap();
        let claimed = db.claim_due_jobs(10, |_, _| true).unwrap();
        assert_eq!(claimed.len(), 1);
        assert_eq!(claimed[0].id, job.id);
        assert_eq!(claimed[0].attempts, 1);
        assert_eq!(claimed[0].status, "RUNNING");

        // Second claim sees nothing while job is RUNNING
        assert!(db.claim_due_jobs(10, |_, _| true).unwrap().is_empty());

        // First failure schedules retry (not dead yet)
        let dead = db.mark_job_failed(&claimed[0], "503 service unavailable", false, &JobReport::default()).unwrap();
        assert!(!dead);
        // Second failure marks DEAD
        let dead2 = db.mark_job_failed(&OutboundJob { attempts: 2, ..job.clone() }, "503 again", false, &JobReport::default()).unwrap();
        assert!(dead2);

        let counts = db.job_counts().unwrap();
        assert_eq!(counts.get("DEAD"), Some(&1));

        // Manual requeue resets attempts and status to PENDING
        assert!(db.requeue_job(&job.id).unwrap());
        let reclaimed = db.claim_due_jobs(10, |_, _| true).unwrap();
        assert_eq!(reclaimed.len(), 1);
        assert_eq!(reclaimed[0].attempts, 1);

        // A report that cannot be saved must not make the job run again.
        db.add_event("msg-1", "TEST", "").unwrap();
        db.conn().execute_batch("CREATE TRIGGER no_events BEFORE INSERT ON transfer_events BEGIN SELECT RAISE(ABORT, 'no'); END").unwrap();
        db.mark_job_succeeded(&job, &JobReport { delivery: None, events: vec![("DELIVERED", String::new())] }).unwrap();
        assert_eq!(db.job_counts().unwrap().get("SUCCEEDED"), Some(&1));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_send_job_without_a_place_goes_behind_all_other_jobs_and_loses_no_attempt() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-db-put-back-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let add = |kind: &str, partner: &str| {
            std::thread::sleep(std::time::Duration::from_millis(2));
            db.enqueue_job(kind, "m", Some(partner), None, serde_json::json!({}), 12, 0).unwrap().id
        };
        let first = add("OUTBOUND_SEND", "full");
        let second = add("OUTBOUND_SEND", "full");
        let (webhook, other) = (add("CORNER4_WEBHOOK", "full"), add("OUTBOUND_SEND", "other"));
        let job = db.claim_due_jobs(1, |_, _| true).unwrap().remove(0);
        assert_eq!((&job.id, job.attempts), (&first, 1));
        std::thread::sleep(std::time::Duration::from_millis(2));
        db.put_back_job(&job).unwrap();
        let mut due = db.claim_due_jobs(10, |_, _| true).unwrap();
        assert!(due.iter().all(|j| j.attempts == 1), "{due:?}");
        let mut last = due.split_off(2).into_iter().map(|j| j.id).collect::<Vec<_>>();
        last.sort();
        assert_eq!(due.iter().map(|j| &j.id).collect::<Vec<_>>(), [&webhook, &other]);
        assert_eq!(last, [first, second]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_sends_that_waited_for_a_place_are_retried_after_a_crash() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-db-waited-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let conn = PartnerConnection::new_default("Partner".into(), Protocol::Sftp);
        db.upsert_connection(&conn).unwrap();
        for (id, receipt) in [("waited", WAITING_FOR_PLACE), ("uploading", "CONNECTING")] {
            let now = Utc::now().to_rfc3339();
            let rec: MessageRecord = serde_json::from_value(serde_json::json!({
                "id": id, "protocol": "SFTP", "direction": "OUTBOUND", "status": "PENDING", "connection_id": conn.id,
                "partner_name": "Partner", "message_id": id, "sender_id": "", "receiver_id": "", "filename": "a.edi",
                "content_type": "application/EDIFACT", "payload_size": 1, "payload_sha256": "", "doc_format": "",
                "doc_type": "", "doc_number": "", "control_ref": "", "signed": false, "encrypted": false,
                "compressed": false, "receipt_status": receipt, "vault_dir": "v", "headers": {}, "metadata": {},
                "created_at": now, "updated_at": now,
            }))
            .unwrap();
            db.upsert_message(&rec).unwrap();
        }
        assert_eq!(db.retry_sends_that_waited_for_a_place().unwrap(), 1);
        assert_eq!(db.flag_interrupted_pending_outbound(false).unwrap(), 1);
        assert_eq!(db.retry_sends_that_waited_for_a_place().unwrap(), 0, "only once");
        let jobs = db.list_jobs(None, 10).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!((jobs[0].kind.as_str(), jobs[0].message_uuid.as_str()), ("OUTBOUND_SEND", "waited"));
        assert_eq!(jobs[0].payload_json["vault_dir"], "v");
        for id in ["waited", "uploading"] {
            assert_eq!(db.get_message(id).unwrap().unwrap().status, MessageStatus::Failed);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    const MASTER_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const ALL: [Protocol; 3] = [Protocol::As2, Protocol::Sftp, Protocol::Oftp2];

    fn test_dir(name: &str) -> std::path::PathBuf {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-db-{name}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sql(db: &Database, sql: &str) {
        db.conn().execute_batch(sql).unwrap();
    }

    fn count(db: &Database, query: &str) -> i64 {
        db.conn().query_row(query, [], |r| r.get(0)).unwrap()
    }

    fn orphans(db: &Database) -> i64 {
        count(db, "SELECT COUNT(*) FROM envelope_dedup WHERE envelope_uuid NOT IN (SELECT id FROM messages)")
    }

    fn store(db: &Database, id: &str, protocol: Protocol, direction: &str, status: &str) {
        db.conn()
            .execute(
                "INSERT INTO messages (id, protocol, direction, status, connection_id, partner_name, message_id, sender_id, receiver_id, filename,
                    content_type, payload_size, payload_sha256, doc_format, doc_type, doc_number, control_ref, headers_json, metadata_json, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, 'conn', 'P', ?5, '', '', '', '', 0, '', '', '', '', '', '{}', '{}', '2026', '2026')",
                params![id, protocol.as_str(), direction, status, format!("<{id}>")],
            )
            .unwrap();
    }

    fn claim(db: &Database, id: &str, protocol: Protocol) -> Option<String> {
        db.claim_message_id(protocol, &format!("conn:<{id}>"), id).unwrap()
    }

    fn receive(db: &Database, id: &str, protocol: Protocol) {
        assert_eq!(claim(db, id, protocol), None);
        store(db, id, protocol, "INBOUND", "RECEIVED");
    }

    #[test]
    fn a_start_checks_only_the_claims_added_since_the_last_one() {
        let dir = test_dir("claims");
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        assert_eq!(db.recover_dedup_claims(true).unwrap(), (0, 0));
        for p in ALL {
            receive(&db, &format!("old-{}", p.as_str()), p);
        }
        assert_eq!(db.recover_dedup_claims(true).unwrap(), (0, 0));
        // Without its message this claim is an orphan, but it was checked before and is not looked at again.
        sql(&db, "DELETE FROM messages WHERE id = 'old-AS2'");
        // A crash between the claim and its message.
        for p in ALL {
            claim(&db, &format!("lost-{}", p.as_str()), p);
        }
        assert_eq!(db.recover_dedup_claims(true).unwrap(), (3, 0));
        for p in ALL {
            assert_eq!(claim(&db, &format!("lost-{}", p.as_str()), p), None, "the partner can send it again");
            let old = format!("old-{}", p.as_str());
            assert_eq!(claim(&db, &old, p), Some(old), "a stored message stays blocked");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A database as an older version left it, with statuses, protocols and directions in any case and equal times.
    fn old_database(dir: &Path) -> Database {
        let path = dir.join("nordgrid.sqlite");
        let db = Database::open(&path).unwrap();
        db.conn().execute_batch(
            "DROP INDEX idx_msg_by_status; DROP INDEX idx_msg_eerp_unconfirmed; DROP INDEX idx_jobs_recent;
             WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 600)
             INSERT INTO messages (id, protocol, direction, status, connection_id, partner_name, message_id, sender_id, receiver_id,
                 filename, content_type, payload_size, payload_sha256, doc_format, doc_type, doc_number, control_ref,
                 receipt_status, vault_dir, headers_json, metadata_json, created_at, updated_at)
             SELECT 'm' || i, CASE i % 5 WHEN 0 THEN 'AS2' WHEN 1 THEN 'SFTP' WHEN 2 THEN 'sftp' ELSE 'OFTP2' END,
                 CASE i % 3 WHEN 0 THEN 'INBOUND' WHEN 1 THEN 'OUTBOUND' ELSE 'inbound' END,
                 CASE i % 7 WHEN 0 THEN 'FAILED' WHEN 1 THEN 'failed' WHEN 2 THEN 'Sent' WHEN 3 THEN 'PENDING' ELSE 'DELIVERED' END,
                 'c' || (i % 2), 'P' || (i % 9), '<' || i || '>', 's', 'r', 'f', 't', i, i, 'x', 'x', 'D' || i, 'x',
                 IIF(i % 4 = 0, 'EERP_PENDING_RTR', 'DONE'), '2026/12/m' || i, '{}', '{}',
                 '2026-12-01T00:00:' || (10 + i % 50) || '+00:00', '2026-12-01T00:00:00+00:00' FROM n;
             INSERT INTO outbound_jobs (id, kind, message_uuid, payload_json, status, next_attempt_at, created_at, updated_at)
             SELECT 'j' || id, 'K', id, '{}', status, created_at, created_at, created_at FROM messages;",
        ).unwrap();
        drop(db);
        Database::open(&path).unwrap()
    }

    fn ids(db: &Database, sql: &str) -> Vec<String> {
        let conn = db.conn();
        let mut stmt = conn.prepare(sql).unwrap();
        stmt.query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
    }

    #[test]
    fn message_filters_find_text_in_any_case_and_newest_first() {
        let dir = std::env::temp_dir().join(format!("ng-filter-{}", uuid::Uuid::new_v4()));
        let db = old_database(&dir);
        let mut found = 0;
        for protocol in ["", "AS2", "sftp", "OFTP2"] {
            for direction in ["", "INBOUND", "outbound"] {
                for status in ["", "FAILED", "failed", "SENT", "Pending", "DELIVERED", "RECEIVED"] {
                    for query in ["", "P3"] {
                        let some = |s: &str| Some(s.to_string());
                        let f = MessageFilter { protocol: some(protocol), direction: some(direction), status: some(status), query: some(query), limit: Some(20) };
                        let got: Vec<_> = db.list_messages(&f).unwrap().into_iter().map(|m| m.id).collect();
                        // The `+` keeps every index out of it.
                        let want = ids(&db, &format!(
                            "SELECT id FROM messages WHERE UPPER(protocol) LIKE UPPER('{protocol}%') AND UPPER(direction) LIKE UPPER('{direction}%')
                             AND UPPER(status) LIKE UPPER('{status}%') AND partner_name LIKE '{query}%' ORDER BY +created_at DESC, rowid LIMIT 20"
                        ));
                        assert_eq!(got, want, "{f:?}");
                        found += got.len();
                    }
                }
            }
        }
        assert!(found > 1000);
        for status in [None, Some("failed"), Some("SENT"), Some("DEAD")] {
            let got: Vec<_> = db.list_jobs(status, 20).unwrap().into_iter().map(|j| j.id).collect();
            let want = ids(&db, &format!(
                "SELECT id FROM outbound_jobs WHERE UPPER(status) LIKE UPPER('{}%') ORDER BY +updated_at DESC, rowid LIMIT 20", status.unwrap_or("")
            ));
            assert_eq!(got, want, "{status:?}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn waiting_receipts_are_listed_per_partner_until_confirmed() {
        let dir = std::env::temp_dir().join(format!("ng-eerp-{}", uuid::Uuid::new_v4()));
        let db = old_database(&dir);
        let waiting = |db: &Database| db.list_pending_oftp2_eerps("c0", &[]).unwrap().into_iter().map(|m| m.id).collect::<Vec<_>>();
        let before = waiting(&db);
        let want = "SELECT id FROM messages WHERE +protocol = 'OFTP2' AND direction = 'INBOUND' AND +connection_id = 'c0'
                    AND +receipt_status = 'EERP_PENDING_RTR' ORDER BY +created_at, rowid";
        assert!(!before.is_empty());
        assert_eq!(before, ids(&db, want));
        db.mark_inbound_eerp_acknowledged(&before[0], "EERP_CONFIRMED").unwrap();
        assert_eq!(waiting(&db), before[1..]);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_vault_folder_is_known_also_when_it_is_not_named_after_its_message() {
        let dir = std::env::temp_dir().join(format!("ng-dirs-{}", uuid::Uuid::new_v4()));
        let db = old_database(&dir);
        db.conn().execute("UPDATE messages SET vault_dir = '2026/11/other' WHERE id = 'm9'", []).unwrap();
        assert!(db.has_vault_dir("2026/12/m8").unwrap());
        assert!(db.has_vault_dir("2026/11/other").unwrap());
        assert!(!db.has_vault_dir("2026/12/m9").unwrap());
        assert!(!db.has_vault_dir("2026/11/m8").unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The indexes only help while SQLite picks them, and they must not lead it astray elsewhere.
    #[test]
    fn slow_lists_use_their_index() {
        let dir = std::env::temp_dir().join(format!("ng-plan-{}", uuid::Uuid::new_v4()));
        let db = old_database(&dir);
        let plan = |sql: &str| {
            let conn = db.conn();
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            stmt.query_map([], |r| r.get::<_, String>(3)).unwrap().map(|r| r.unwrap()).collect::<Vec<_>>().join("; ")
        };
        for (sql, index) in [
            ("SELECT * FROM messages WHERE UPPER(status) = UPPER('SENT') ORDER BY created_at DESC, rowid LIMIT 9", "idx_msg_by_status"),
            ("SELECT * FROM messages WHERE protocol = 'OFTP2' AND direction = 'INBOUND' AND connection_id = 'c' AND receipt_status = 'EERP_PENDING_RTR' ORDER BY created_at LIMIT 64", "idx_msg_eerp_unconfirmed"),
            ("SELECT * FROM outbound_jobs WHERE ('' = 'X' OR UPPER(status) = 'X') ORDER BY updated_at DESC, rowid LIMIT 9", "idx_jobs_recent"),
            ("SELECT * FROM messages WHERE UPPER(protocol) = 'SFTP' ORDER BY created_at DESC, rowid LIMIT 9", "idx_msg_created"),
            ("SELECT COUNT(*) FROM messages WHERE created_at >= '2026-12-25' AND status = 'FAILED'", "idx_msg_created"),
            ("SELECT id FROM messages WHERE direction = 'OUTBOUND' AND status = 'PENDING' AND UPPER(status) = 'PENDING'", "idx_msg_by_status"),
        ] {
            let p = plan(sql);
            assert!(p.contains(index) && !p.contains("TEMP B-TREE FOR ORDER") && !p.contains("TEMP B-TREE FOR GROUP"), "{sql}: {p}");
        }
        let plan_with = |sql: &str, p: &[&dyn rusqlite::ToSql]| {
            let conn = db.conn();
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            stmt.query_map(p, |r| r.get::<_, String>(3)).unwrap().map(|r| r.unwrap()).collect::<Vec<_>>().join("; ")
        };
        let p_status = plan_with(&list_messages_sql("messages", true), &[&"", &"", &"SENT", &"", &"%%", &20i64]);
        assert!(p_status.contains("idx_msg_by_status") && !p_status.contains("TEMP B-TREE FOR ORDER"), "{p_status}");
        let p_all = plan_with(&list_messages_sql("messages", false), &[&"", &"", &"", &"", &"%%", &20i64]);
        assert!(p_all.contains("idx_msg_created") && !p_all.contains("TEMP B-TREE FOR ORDER"), "{p_all}");
        let p_vault = plan_with(HAS_VAULT_DIR_SQL, &[&"2026/12/m8", &"m8"]);
        assert!(p_vault.contains("SEARCH messages USING INDEX sqlite_autoindex_messages_1 (id=?)"), "{p_vault}");
        let p_as2 = plan(MIGRATE_AS2_DEDUP_SQL);
        assert!(p_as2.contains("idx_msg_proto_status") && p_as2.contains("SCAN messages"), "{p_as2}");
        assert!(db.recover_dedup_claims(false).unwrap().1 > 0);
        db.conn().execute("DELETE FROM messages WHERE protocol = 'AS2'", []).unwrap();
        assert_eq!(db.recover_dedup_claims(false).unwrap().1, 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn delivery_and_status_counts_use_their_covering_indexes() {
        let dir = std::env::temp_dir().join(format!("ng-counts-{}", uuid::Uuid::new_v4()));
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        {
            let conn = db.conn();
            for (i, st) in ["DELIVERED", "DELIVERED", "FAILED", "OTHER"].iter().enumerate() {
                conn.execute(
                    "INSERT INTO deliveries (id, message_uuid, message_id, protocol, filename, doc_type, doc_number,
                         channel, target, status, headers_json, payload_preview, delivered_at)
                     VALUES (?1, 'm', '<m>', 'AS2', 'f', 't', 'd', 'WEBHOOK', 'u', ?2, '{}', '', '2026-12-01T00:00:00Z')",
                    params![format!("d{i}"), st],
                ).unwrap();
            }
            conn.execute(
                "INSERT INTO messages (id, protocol, direction, status, partner_name, message_id, sender_id, receiver_id,
                     filename, content_type, payload_size, payload_sha256, doc_format, doc_type, doc_number, control_ref,
                     headers_json, metadata_json, created_at, updated_at)
                 VALUES ('m-other', 'OTHER', 'INBOUND', 'DELIVERED', 'p', '<m>', 's', 'r', 'f', 't', 1, 'h', 'x', 'x', 'x', 'x', '{}', '{}', '2026', '2026')",
                [],
            ).unwrap();
        }
        let dcounts = db.delivery_counts().unwrap();
        assert_eq!(dcounts.get("DELIVERED"), Some(&2));
        assert_eq!(dcounts.get("FAILED"), Some(&1));
        assert_eq!(dcounts.len(), 2);

        let platform = PlatformInfo { version: "".into(), os: "".into(), arch: "".into(), data_dir: "".into(), uptime_secs: 0 };
        let s = db.stats(vec![], platform).unwrap();
        assert_eq!(s.total_messages, 1);
        assert_eq!(s.delivered_count, 1);
        assert_eq!(s.by_protocol.keys().cloned().collect::<Vec<_>>(), vec!["AS2", "OFTP2", "SFTP"]);

        let plan = |sql: &str| {
            let conn = db.conn();
            let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
            stmt.query_map([], |r| r.get::<_, String>(3)).unwrap().map(|r| r.unwrap()).collect::<Vec<_>>().join("; ")
        };
        let p_del = plan("SELECT COUNT(*) FROM deliveries WHERE status = 'DELIVERED'");
        assert!(p_del.contains("COVERING INDEX idx_deliveries_outcome"), "{p_del}");
        let p_msg = plan("SELECT protocol, status, COUNT(*) FROM messages GROUP BY protocol, status ORDER BY protocol, status");
        assert!(p_msg.contains("COVERING INDEX idx_msg_proto_status") && !p_msg.contains("TEMP B-TREE"), "{p_msg}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    const HOOK: &str = "https://erp.example.com/hook";

    fn job_test_db(name: &str) -> (std::path::PathBuf, Database) {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-db-{}-{}", name, uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        (dir, db)
    }

    fn add_job(db: &Database, kind: &str, url: &str, delay_secs: i64) -> String {
        db.enqueue_job(kind, "msg", None, Some(url), serde_json::json!({}), 12, delay_secs).unwrap().id
    }

    fn job(db: &Database, id: &str) -> OutboundJob {
        db.list_jobs(None, 500).unwrap().into_iter().find(|j| j.id == id).unwrap()
    }

    /// Delivers one new document, which shows that the receiver is up.
    fn deliver_one(db: &Database, kind: &str, url: &str) {
        let id = add_job(db, kind, url, 0);
        let claimed = db.claim_due_jobs(50, |_, _| true).unwrap();
        db.mark_job_succeeded(claimed.iter().find(|j| j.id == id).unwrap(), &JobReport::default()).unwrap();
    }

    #[test]
    fn a_delivery_releases_two_waiting_jobs_of_the_same_receiver_and_kind() {
        let (dir, db) = job_test_db("release");
        let waiting: Vec<String> = (0..5).map(|i| add_job(&db, "CORNER4_WEBHOOK", HOOK, 1800 + i)).collect();
        add_job(&db, "CORNER4_WEBHOOK", "https://other.example.com/hook", 1800);
        add_job(&db, "ASYNC_MDN_DISPATCH", HOOK, 1800);
        add_job(&db, "OUTBOUND_SEND", HOOK, 1800);

        deliver_one(&db, "OUTBOUND_SEND", HOOK);
        assert!(db.claim_due_jobs(50, |_, _| true).unwrap().is_empty(), "a resend to a partner releases nothing");

        deliver_one(&db, "CORNER4_WEBHOOK", HOOK);
        let first = db.claim_due_jobs(50, |_, _| true).unwrap();
        assert_eq!(first.iter().map(|j| j.id.clone()).collect::<Vec<_>>(), waiting[..2]);

        // Two successes before the next claim still leave only two jobs due.
        db.mark_job_succeeded(&first[0], &JobReport::default()).unwrap();
        db.mark_job_succeeded(&first[1], &JobReport::default()).unwrap();
        let second = db.claim_due_jobs(50, |_, _| true).unwrap();
        assert_eq!(second.iter().map(|j| j.id.clone()).collect::<Vec<_>>(), waiting[2..4]);

        db.mark_job_succeeded(&second[0], &JobReport::default()).unwrap();
        let third = db.claim_due_jobs(50, |_, _| true).unwrap();
        assert_eq!(third.len(), 1);
        db.mark_job_succeeded(&third[0], &JobReport::default()).unwrap();
        assert!(db.claim_due_jobs(50, |_, _| true).unwrap().is_empty());

        deliver_one(&db, "ASYNC_MDN_DISPATCH", HOOK);
        assert_eq!(db.claim_due_jobs(50, |_, _| true).unwrap()[0].kind, "ASYNC_MDN_DISPATCH");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_early_try_costs_no_attempt_and_is_given_once_per_wait() {
        let (dir, db) = job_test_db("early");
        let id = add_job(&db, "CORNER4_WEBHOOK", HOOK, 0);
        let attempt = db.claim_due_jobs(1, |_, _| true).unwrap().remove(0);
        db.mark_job_failed(&attempt, "503", false, &JobReport::default()).unwrap();
        let timer = job(&db, &id).next_attempt_at;

        deliver_one(&db, "CORNER4_WEBHOOK", HOOK);
        let early = db.claim_due_jobs(50, |_, _| true).unwrap().remove(0);
        assert_eq!((early.id.as_str(), early.attempts), (id.as_str(), 1));

        // A crash in the middle of the early try costs no attempt either.
        assert_eq!(db.recover_stuck_running_jobs().unwrap(), 1);
        let early = db.claim_due_jobs(50, |_, _| true).unwrap().remove(0);
        assert_eq!(early.attempts, 1);
        assert!(!db.mark_job_failed(&early, "503", false, &JobReport::default()).unwrap());
        let back = job(&db, &id);
        assert_eq!((back.status.as_str(), back.attempts, back.next_attempt_at), ("PENDING", 1, timer));

        // The receiver takes other documents but not this one: it waits for its timer.
        for _ in 0..20 {
            deliver_one(&db, "CORNER4_WEBHOOK", HOOK);
            assert!(db.claim_due_jobs(50, |_, _| true).unwrap().is_empty());
        }

        // The timer runs out: a regular attempt, which counts, and the next wait allows an early try again.
        let past = (Utc::now() - chrono::Duration::seconds(1)).to_rfc3339();
        db.conn()
            .execute("UPDATE outbound_jobs SET next_attempt_at = ?2, regular_attempt_at = ?2 WHERE id = ?1", params![id, past])
            .unwrap();
        let regular = db.claim_due_jobs(50, |_, _| true).unwrap().remove(0);
        assert_eq!(regular.attempts, 2);
        db.mark_job_failed(&regular, "503", false, &JobReport::default()).unwrap();
        assert!(job(&db, &id).next_attempt_at > Utc::now() + chrono::Duration::seconds(25));
        deliver_one(&db, "CORNER4_WEBHOOK", HOOK);
        assert_eq!(db.claim_due_jobs(50, |_, _| true).unwrap()[0].attempts, 2);

        // A manual retry starts over and counts, also when the job had its early try.
        db.mark_job_failed(&job(&db, &id), "503", false, &JobReport::default()).unwrap();
        assert!(db.requeue_job(&id).unwrap());
        assert_eq!(db.claim_due_jobs(50, |_, _| true).unwrap()[0].attempts, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_a_valid_bookmark_every_claim_is_checked() {
        // An orphan placed before the newest claim, so that only a full check finds it.
        for (name, damage) in [
            ("bookmark row deleted", "DELETE FROM gateway_settings WHERE key = 'dedup_checked'"),
            ("bookmark unreadable", "UPDATE gateway_settings SET value = 'x' WHERE key = 'dedup_checked'"),
            ("bookmarked claim deleted", "DELETE FROM envelope_dedup WHERE envelope_uuid = 'b'"),
            ("bookmarked claim moved", "UPDATE envelope_dedup SET rowid = 9 WHERE envelope_uuid = 'b'"),
            ("another claim in its place", "UPDATE envelope_dedup SET envelope_uuid = 'a' WHERE envelope_uuid = 'b'"),
        ] {
            let dir = test_dir("bookmark");
            let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
            for id in ["a", "gone", "b"] {
                receive(&db, id, Protocol::Sftp);
            }
            db.recover_dedup_claims(true).unwrap();
            sql(&db, "DELETE FROM messages WHERE id = 'gone'");
            assert_eq!(db.recover_dedup_claims(true).unwrap(), (0, 0));
            sql(&db, damage);
            assert_eq!(db.recover_dedup_claims(true).unwrap(), (1, 0), "{name}");
            assert_eq!(orphans(&db), 0, "{name}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_rowid_used_again_does_not_hide_an_orphan() {
        let dir = test_dir("rowid");
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        db.recover_dedup_claims(true).unwrap();
        assert_eq!(count(&db, "SELECT value = '0 ' FROM gateway_settings WHERE key = 'dedup_checked'"), 1);
        receive(&db, "a", Protocol::As2);
        assert_eq!(db.recover_dedup_claims(true).unwrap(), (0, 0));
        // The newest claim is released, and the next one gets its rowid.
        claim(&db, "released", Protocol::As2);
        db.release_message_id(Protocol::As2, "conn:<released>", "released").unwrap();
        claim(&db, "lost", Protocol::Oftp2);
        assert_eq!(count(&db, "SELECT rowid FROM envelope_dedup WHERE envelope_uuid = 'lost'"), 2);
        assert_eq!(db.recover_dedup_claims(true).unwrap(), (1, 0));
        // Emptied and filled again up to the bookmarked rowid.
        db.clear_runtime_data().unwrap();
        claim(&db, "lost-again", Protocol::Sftp);
        assert_eq!(count(&db, "SELECT rowid FROM envelope_dedup"), 1);
        assert_eq!(db.recover_dedup_claims(true).unwrap(), (1, 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_job_before_its_last_attempt_survives_a_failed_early_try() {
        let (dir, db) = job_test_db("last");
        let id = add_job(&db, "CORNER4_WEBHOOK", HOOK, 3600);
        db.conn().execute("UPDATE outbound_jobs SET attempts = 11", []).unwrap();
        deliver_one(&db, "CORNER4_WEBHOOK", HOOK);
        let early = db.claim_due_jobs(50, |_, _| true).unwrap().remove(0);
        assert!(!db.mark_job_failed(&early, "503", false, &JobReport::default()).unwrap());
        assert_eq!((job(&db, &id).status.as_str(), job(&db, &id).attempts), ("PENDING", 11));

        // A document the receiver rejects for good still ends at once.
        assert!(db.mark_job_failed(&early, "422", true, &JobReport::default()).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bookmark_that_cannot_be_written_stops_nothing() {
        let dir = test_dir("readonly");
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        db.recover_dedup_claims(false).unwrap();
        sql(&db, "CREATE TRIGGER fail BEFORE INSERT ON gateway_settings BEGIN SELECT RAISE(ABORT, 'damaged'); END");
        for clean_stop in [true, false] {
            claim(&db, "lost", Protocol::Sftp);
            assert_eq!(db.recover_dedup_claims(clean_stop).unwrap(), (1, 0));
            assert_eq!(orphans(&db), 0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_as2_claims_are_added_unless_the_stop_was_clean() {
        let dir = test_dir("scoped");
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        store(&db, "in", Protocol::As2, "INBOUND", "RECEIVED");
        db.claim_message_id(Protocol::As2, "<in>", "in").unwrap();
        for (id, protocol, direction, status) in [
            ("out", Protocol::As2, "OUTBOUND", "SENT"),
            ("failed", Protocol::As2, "INBOUND", "FAILED"),
            ("dup", Protocol::As2, "INBOUND", "DUPLICATE"),
            ("sftp", Protocol::Sftp, "INBOUND", "RECEIVED"),
        ] {
            store(&db, id, protocol, direction, status);
        }
        assert_eq!(db.recover_dedup_claims(false).unwrap(), (0, 1));
        assert_eq!(claim(&db, "in", Protocol::As2), Some("in".into()));
        store(&db, "later", Protocol::As2, "INBOUND", "RECEIVED");
        assert_eq!(db.recover_dedup_claims(true).unwrap(), (0, 0));
        assert_eq!(db.recover_dedup_claims(false).unwrap(), (0, 1));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_stop_is_clean_only_while_nothing_touched_the_database() {
        let dir = test_dir("clean");
        let path = dir.join("nordgrid.sqlite");
        let stop = || {
            let db = Database::open(&path).unwrap();
            db.take_clean_stop().unwrap();
            db.set_setting("k", &uuid::Uuid::new_v4().to_string()).unwrap();
            db.checkpoint_wal().unwrap();
        };
        let clean = || Database::open(&path).unwrap().take_clean_stop().unwrap();
        let note = dir.join("nordgrid.sqlite-clean");

        assert!(!clean(), "a new database");
        stop();
        assert!(clean());
        assert!(!clean(), "a crash right after that start");

        stop();
        let kept = std::fs::read(&note).unwrap();
        for (name, damage) in [("cut off", &kept[..kept.len() - 1]), ("empty", b"".as_slice()), ("not text", b"\xff".as_slice())] {
            std::fs::write(&note, damage).unwrap();
            assert!(!clean(), "{name}");
        }

        // An older version neither uses up the note nor writes one.
        stop();
        Database::open(&path).unwrap().set_setting("k", "older").unwrap();
        assert!(!clean(), "written since");

        // Changes still in the WAL, as after a crash.
        stop();
        let db = Database::open(&path).unwrap();
        db.set_setting("k", "in the WAL").unwrap();
        assert!(!db.take_clean_stop().unwrap());
        drop(db);

        // A copy, a restored backup.
        stop();
        let bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, bytes).unwrap();
        // Written so soon, it can get the time of the first one on Linux.
        let later = std::time::SystemTime::now() + std::time::Duration::from_secs(1);
        std::fs::File::options().write(true).open(&path).unwrap().set_modified(later).unwrap();
        assert!(!clean(), "another file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Any order of traffic, crashes, backups, older versions and lost bookmarks must end like a full check.
    #[test]
    fn a_start_always_leaves_the_same_claims_as_a_full_check() {
        let dir = test_dir("mix");
        let open = |path: &Path| {
            let db = Database::open(path).unwrap();
            sql(&db, "PRAGMA synchronous = OFF");
            db
        };
        let mut db = open(&dir.join("first.sqlite"));
        let mut seed = 7u64;
        let mut next = |n: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % n
        };
        for step in 0..3000 {
            let (id, protocol) = (format!("m{step}"), ALL[next(3) as usize]);
            match next(40) {
                0..=17 => receive(&db, &id, protocol),
                18..=23 => assert_eq!(claim(&db, &id, protocol), None),
                24..=28 => {
                    claim(&db, &id, protocol);
                    db.release_message_id(protocol, &format!("conn:<{id}>"), &id).unwrap();
                }
                29 => sql(&db, "DELETE FROM envelope_dedup WHERE rowid = (SELECT MAX(rowid) FROM envelope_dedup)"),
                30 => sql(&db, "VACUUM"),
                31 => {
                    let path = dir.join(format!("{step}.sqlite"));
                    db.conn().execute("VACUUM INTO ?1", params![path.to_str().unwrap()]).unwrap();
                    db = open(&path);
                }
                32 => sql(&db, "DELETE FROM gateway_settings WHERE key = 'dedup_checked'"),
                // A start of a version without bookmarks.
                33 => sql(&db, "DELETE FROM envelope_dedup WHERE envelope_uuid NOT IN (SELECT id FROM messages)"),
                34 if next(8) == 0 => db.clear_runtime_data().unwrap(),
                _ => {
                    let (lost, all) = (orphans(&db), count(&db, "SELECT COUNT(*) FROM envelope_dedup"));
                    let (removed, added) = db.recover_dedup_claims(next(2) == 0).unwrap();
                    assert_eq!(removed as i64, lost, "step {step}");
                    assert_eq!(orphans(&db), 0, "step {step}");
                    assert_eq!(count(&db, "SELECT COUNT(*) FROM envelope_dedup"), all - lost + added as i64, "step {step}");
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interrupted_outbound_messages_of_any_protocol_are_flagged() {
        for clean_stop in [true, false] {
            let dir = test_dir("pending");
            let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
            assert_eq!(db.flag_interrupted_pending_outbound(clean_stop).unwrap(), 0);
            for p in ALL {
                store(&db, &format!("out-{}", p.as_str()), p, "OUTBOUND", "PENDING");
                store(&db, &format!("in-{}", p.as_str()), p, "INBOUND", "PENDING");
                store(&db, &format!("sent-{}", p.as_str()), p, "OUTBOUND", "SENT");
            }
            store(&db, "out-new", Protocol::Sftp, "OUTBOUND", "PENDING");
            sql(&db, "UPDATE messages SET protocol = 'NEW' WHERE id = 'out-new'");
            assert_eq!(db.flag_interrupted_pending_outbound(clean_stop).unwrap(), 4);
            assert_eq!(count(&db, "SELECT COUNT(*) FROM messages WHERE id LIKE 'out-%' AND status = 'FAILED' AND receipt_status = 'INTERRUPTED_ON_SHUTDOWN'"), 4);
            assert_eq!(count(&db, "SELECT COUNT(*) FROM messages WHERE status = 'FAILED'"), 4);
            let plan = {
                let conn = db.conn();
                let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {}", interrupted_outbound_sql(clean_stop))).unwrap();
                stmt.query_map(params!["2026"], |r| r.get::<_, String>(3)).unwrap().map(|r| r.unwrap()).collect::<Vec<_>>().join("; ")
            };
            if clean_stop {
                assert!(plan.contains("USING INDEX idx_msg_proto_status") && !plan.contains("SCAN messages"), "{plan}");
            } else {
                assert!(plan.contains("SCAN messages"), "{plan}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A backup or another tool that reads the database holds up the cleaning, which must then not count as done.
    #[test]
    fn old_plaintext_goes_away_also_when_someone_reads_the_database() {
        let dir = std::env::temp_dir().join(format!("nordgrid-cleanup-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.sqlite");
        let readable = || {
            let files = std::fs::read_dir(&dir).unwrap().map(|f| std::fs::read(f.unwrap().path()).unwrap());
            files.into_iter().any(|f| f.windows(11).any(|w| w == b"OLD-SECRET!"))
        };
        let mut conn = PartnerConnection::new_default("P".into(), Protocol::Sftp);
        conn.sftp_password = Some("OLD-SECRET!".into());
        Database::open(&path).unwrap().upsert_connection(&conn).unwrap();

        let reader = rusqlite::Connection::open(&path).unwrap();
        reader.execute_batch("BEGIN; SELECT COUNT(*) FROM connections;").unwrap();
        let _: i64 = reader.query_row("SELECT COUNT(*) FROM connections", [], |r| r.get(0)).unwrap();
        let open = || Database::open_with_cipher(&path, Some(SecretCipher::from_raw_key(&"a".repeat(64)).unwrap())).unwrap();
        let db = open();
        let begun = std::time::Instant::now();
        assert_eq!(db.verify_and_migrate_secrets().unwrap(), 1);
        assert!(begun.elapsed().as_secs() < 3, "a reader does not hold up the start");
        assert!(db.secret_cleanup_pending() && readable());
        drop(db);

        // Also after a restart, when nothing is left to encrypt.
        let db = open();
        reader.execute_batch("COMMIT").unwrap();
        assert_eq!(db.verify_and_migrate_secrets().unwrap(), 0);
        assert!(!db.secret_cleanup_pending() && !readable());
        assert_eq!(db.get_connection(&conn.id).unwrap().unwrap().sftp_password.as_deref(), Some("OLD-SECRET!"));
        drop((db, reader));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_plaintext_secrets_are_encrypted_at_start() {
        let dir = test_dir("secrets");
        let path = dir.join("nordgrid.sqlite");
        let open = |key: &str| Database::open_with_cipher(&path, Some(SecretCipher::from_raw_key(key).unwrap())).unwrap();
        let stored = |db: &Database| -> Vec<String> {
            let conn = db.conn();
            let mut q = conn
                .prepare("SELECT json_body FROM connections UNION ALL SELECT value FROM gateway_settings ORDER BY 1")
                .unwrap();
            q.query_map([], |r| r.get(0)).unwrap().map(|r| r.unwrap()).collect()
        };

        let plain = Database::open(&path).unwrap();
        for (name, field) in [("http", 0), ("inbound", 1), ("sftp", 2), ("oftp2", 3), ("webhook", 4), ("none", 5)] {
            let mut c = PartnerConnection::new_default(name.into(), Protocol::As2);
            c.oftp2_password = None;
            let secrets = [&mut c.http_auth_pass, &mut c.inbound_http_auth_pass, &mut c.sftp_password, &mut c.oftp2_password, &mut c.webhook_secret];
            if let Some(s) = secrets.into_iter().nth(field) {
                *s = Some("PLAIN".into());
            }
            plain.upsert_connection(&c).unwrap();
        }
        plain.set_delivery_settings(&DeliverySettings {
            default_webhook_secret: Some("PLAIN".into()),
            alert_webhook_secret: Some("PLAIN".into()),
            ..Default::default()
        }).unwrap();
        assert_eq!(plain.verify_and_migrate_secrets().unwrap(), 0);

        let db = open(MASTER_KEY);
        assert_eq!(db.verify_and_migrate_secrets().unwrap(), 6, "five partners and the settings");
        let sealed = stored(&db);
        assert!(sealed.iter().all(|v| !v.contains("PLAIN")));
        assert_eq!(db.verify_and_migrate_secrets().unwrap(), 0);
        assert_eq!(stored(&db), sealed, "nothing is written again");
        assert_eq!(db.list_connections().unwrap().iter().filter(|c| c.sftp_password.as_deref() == Some("PLAIN")).count(), 1);

        // One plaintext secret beside encrypted ones: a wrong key stops the start before anything is written.
        plain.upsert_connection(&PartnerConnection { sftp_password: Some("PLAIN".into()), ..PartnerConnection::new_default("late".into(), Protocol::Sftp) }).unwrap();
        let before = stored(&db);
        assert!(open(&MASTER_KEY.replace('0', "1")).verify_and_migrate_secrets().is_err());
        assert!(plain.verify_and_migrate_secrets().is_err());
        assert_eq!(stored(&db), before);
        assert_eq!(db.verify_and_migrate_secrets().unwrap(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_short_network_failure_does_not_end_the_release() {
        let (dir, db) = job_test_db("blip");
        for i in 0..5 {
            add_job(&db, "CORNER4_WEBHOOK", HOOK, 1800 + i);
        }
        // Jobs that will be tried within the next minute, and a way to let that minute pass.
        let soon = || {
            let limit = Utc::now() + chrono::Duration::seconds(60);
            let mut jobs = db.list_jobs(Some("PENDING"), 500).unwrap();
            jobs.retain(|j| j.next_attempt_at < limit);
            jobs
        };
        let let_time_pass = || {
            let now = Utc::now();
            db.conn()
                .execute(
                    "UPDATE outbound_jobs SET next_attempt_at = ?1 WHERE status = 'PENDING' AND next_attempt_at < ?2",
                    params![now.to_rfc3339(), (now + chrono::Duration::seconds(60)).to_rfc3339()],
                )
                .unwrap();
        };
        let fail = |j: &OutboundJob, permanent| db.mark_job_failed(j, "refused", permanent, &JobReport::default()).unwrap();

        // Both released jobs fail: exactly one other job tries again, and not at once.
        deliver_one(&db, "CORNER4_WEBHOOK", HOOK);
        let pair = db.claim_due_jobs(50, |_, _| true).unwrap();
        assert_eq!(pair.len(), 2);
        pair.iter().for_each(|j| assert!(!fail(j, false)));
        assert!(db.claim_due_jobs(50, |_, _| true).unwrap().is_empty());
        assert_eq!(soon().len(), 1);

        // A refused document passes the try on as well, and so does the next failure.
        for permanent in [true, false] {
            let_time_pass();
            let probe = db.claim_due_jobs(50, |_, _| true).unwrap();
            assert_eq!((probe.len(), probe[0].attempts), (1, 0));
            assert!(pair.iter().all(|j| j.id != probe[0].id));
            assert_eq!(fail(&probe[0], permanent), permanent);
            assert_eq!(soon().len(), 1);
        }

        // The last untried job fails: nothing is left to try, everything waits for its timer.
        let_time_pass();
        let last = db.claim_due_jobs(50, |_, _| true).unwrap();
        assert_eq!(last.len(), 1);
        fail(&last[0], false);
        assert!(soon().is_empty());
        assert!(db.list_jobs(Some("PENDING"), 500).unwrap().iter().all(|j| j.attempts == 0));

        // A failed regular attempt starts no early tries.
        let regular = add_job(&db, "CORNER4_WEBHOOK", "https://other.example.com/hook", 0);
        add_job(&db, "CORNER4_WEBHOOK", "https://other.example.com/hook", 1800);
        fail(&db.claim_due_jobs(50, |_, _| true).unwrap()[0], false);
        assert_eq!(soon().iter().map(|j| j.id.as_str()).collect::<Vec<_>>(), [regular.as_str()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_database_from_before_early_tries_opens_with_its_jobs() {
        let (dir, db) = job_test_db("upgrade");
        let id = add_job(&db, "CORNER4_WEBHOOK", HOOK, 1800);
        db.conn()
            .execute_batch("DROP INDEX idx_jobs_by_target; ALTER TABLE outbound_jobs DROP COLUMN regular_attempt_at;")
            .unwrap();
        drop(db);
        for _ in 0..2 {
            let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
            assert_eq!(job(&db, &id).status, "PENDING");
        }
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        deliver_one(&db, "CORNER4_WEBHOOK", HOOK);
        assert_eq!(db.claim_due_jobs(50, |_, _| true).unwrap()[0].id, id);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn jobs_for_a_full_target_are_skipped_and_the_others_take_turns() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-db-targets-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("nordgrid.sqlite");
        // A database from before the index gets it when it is opened.
        Database::open(&path).unwrap().conn().execute("DROP INDEX idx_jobs_by_target", []).unwrap();
        let db = Database::open(&path).unwrap();
        let put = |conn: Option<&str>, url: Option<&str>, delay| {
            db.enqueue_job("OUTBOUND_SEND", "msg", conn, url, serde_json::json!({}), 12, delay).unwrap().id
        };

        for _ in 0..200 {
            put(Some("c1"), Some("https://hangs.example/hook"), 0);
        }
        let b1 = put(Some("c1"), Some("https://b.example/hook"), 0);
        let sftp = put(Some("c-sftp"), Some(""), 0);
        let a1 = put(None, Some("https://a.example/hook"), 0);
        let b2 = put(Some("c2"), Some("https://b.example/hook"), 0);
        put(None, Some("https://later.example/hook"), 3600);

        let mut seen = Vec::new();
        let got = db
            .claim_due_jobs(10, |t, _| {
                seen.push(t.to_string());
                t != "https://hangs.example/hook"
            })
            .unwrap();
        assert_eq!(got.iter().map(|j| &j.id).collect::<Vec<_>>(), [&b1, &sftp, &a1, &b2]);
        assert!(got.iter().all(|j| j.status == "RUNNING" && j.attempts == 1));
        assert_eq!(seen.iter().filter(|t| t.contains("hangs")).count(), 1, "a full target is asked about once");
        assert!(seen.contains(&"c-sftp".to_string()) && !seen.iter().any(|t| t.contains("later")));

        // The limit holds, and a job never comes twice.
        let mut ids: Vec<String> = Vec::new();
        for _ in 0..100 {
            let jobs = db.claim_due_jobs(7, |_, _| true).unwrap();
            assert!(jobs.len() <= 7);
            ids.extend(jobs.into_iter().map(|j| j.id));
        }
        assert_eq!(ids.len(), 200);
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 200);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn claimed_jobs_report_document_size_except_for_receipts() {
        let (dir, db) = job_test_db("sizes");
        let now = Utc::now().to_rfc3339();
        let big_msg: MessageRecord = serde_json::from_value(serde_json::json!({
            "id": "big-msg", "protocol": "AS2", "direction": "INBOUND", "status": "RECEIVED",
            "connection_id": null, "partner_name": "P", "message_id": "<big>", "sender_id": "S",
            "receiver_id": "R", "filename": "big.edi", "content_type": "application/EDIFACT",
            "payload_size": 500_000, "payload_sha256": "sha", "doc_format": "EDIFACT", "doc_type": "ORDERS",
            "doc_number": "1", "control_ref": "1", "signed": false, "encrypted": false, "compressed": false,
            "vault_dir": "v", "headers": {}, "metadata": {}, "created_at": now, "updated_at": now,
        }))
        .unwrap();
        db.upsert_message(&big_msg).unwrap();

        db.enqueue_job("CORNER4_WEBHOOK", "big-msg", None, Some("https://hook.example/a"), serde_json::json!({}), 12, 0).unwrap();
        db.enqueue_job("ASYNC_MDN_DISPATCH", "big-msg", None, Some("https://mdn.example/a"), serde_json::json!({}), 12, 0).unwrap();
        db.enqueue_job("OUTBOUND_SEND", "missing-msg", Some("conn-1"), Some(""), serde_json::json!({}), 12, 0).unwrap();
        // Empty target_url and empty connection_id still fall back to kind instead of being skipped.
        db.enqueue_job("CORNER4_SFTP_STAGE", "big-msg", Some(""), Some(""), serde_json::json!({}), 12, 0).unwrap();

        let mut seen: BTreeMap<String, i64> = BTreeMap::new();
        let claimed = db
            .claim_due_jobs(10, |target, bytes| {
                seen.insert(target.to_string(), bytes);
                true
            })
            .unwrap();
        assert_eq!(claimed.len(), 4);
        assert_eq!(seen.get("https://hook.example/a"), Some(&500_000));
        assert_eq!(seen.get("https://mdn.example/a"), Some(&0));
        assert_eq!(seen.get("conn-1"), Some(&0));
        assert_eq!(seen.get("CORNER4_SFTP_STAGE"), Some(&500_000));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_job_queries_use_one_index_which_every_older_database_gets() {
        let (dir, db) = job_test_db("plan");
        let path = dir.join("nordgrid.sqlite");
        let old_index = "DROP INDEX idx_jobs_by_target; CREATE INDEX idx_jobs_waiting
            ON outbound_jobs (kind, target_url, next_attempt_at, regular_attempt_at) WHERE status = 'PENDING';";
        let no_index = "DROP INDEX idx_jobs_by_target; ALTER TABLE outbound_jobs DROP COLUMN regular_attempt_at;";
        // The plan must not depend on how full the table is, nor on statistics.
        let full = "INSERT INTO outbound_jobs (id, kind, message_uuid, target_url, payload_json, status, next_attempt_at, created_at, updated_at)
            WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 3000)
            SELECT 'j' || i, 'CORNER4_WEBHOOK', 'm', 'https://erp' || (i % 7), '{}', IIF(i % 3 = 0, 'PENDING', 'SUCCEEDED'), i, i, i FROM n; ANALYZE;";
        db.conn().execute_batch(old_index).unwrap();
        drop(db);
        for before in [no_index, full, ""] {
            let db = Database::open(&path).unwrap();
            let conn = db.conn();
            for (sql, n) in [(next_target_sql(), 1), (nth_due_job_sql(), 3), (release_sql(), 3), (probe_sql(), 3)] {
                let mut st = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                let args = rusqlite::params_from_iter(std::iter::repeat_n("1", n));
                let plan: Vec<String> = st.query_map(args, |r| r.get(3)).unwrap().map(|r| r.unwrap()).collect();
                let plan = plan.join("; ");
                assert!(plan.contains("idx_jobs_by_target (<expr>"), "{plan}");
                assert!(!plan.contains("TEMP B-TREE FOR ORDER") && !plan.contains("SCAN outbound") && !plan.contains("idx_jobs_status"), "{plan}");
            }
            let old: i64 = conn
                .query_row("SELECT COUNT(*) FROM sqlite_master WHERE name = 'idx_jobs_waiting'", [], |r| r.get(0))
                .unwrap();
            assert_eq!(old, 0);
            conn.execute_batch(before).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

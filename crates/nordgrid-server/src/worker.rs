use crate::sandbox::hmac_sha256_hex;
use anyhow::{Result, anyhow};
use base64::Engine;
use chrono::Utc;
#[cfg(test)]
use futures::stream::{self, StreamExt};
use nordgrid_as2::As2Engine;
use nordgrid_core::db::{Database, JobReport};
use nordgrid_core::ip_filter::normalize_ip;
use nordgrid_core::logs::LogHub;
use nordgrid_core::models::url_for_logs;
use nordgrid_core::models::{
    DeliveryRecord, MessageRecord, MessageStatus, OutboundJob, PartnerConnection, PendingJobSpec, Protocol,
};
use nordgrid_core::offload::off_workers;
use nordgrid_core::places::NO_FREE_PLACE;
use nordgrid_core::vault::WormVault;
use nordgrid_oftp2::Oftp2Engine;
use nordgrid_sftp::{SftpEngine, stage_outbound_file_in_root};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, watch};
use tokio::task::{Id, JoinSet};
use uuid::Uuid;

const MAX_WEBHOOK_RESP_BYTES: usize = 64 * 1024;
/// At most this many jobs run at once to one receiver. It is what the whole gateway used to run,
/// so no receiver gets more at once than before.
const MAX_JOBS_PER_TARGET: usize = 8;
/// Receivers that failed the last time have places of their own, so however many of them do not answer, they
/// never take those of the others, and the others never stop them from being tried.
/// `more` is one busy receiver and as much again for the rest. It is low because a crash sends the running jobs again.
const JOBS: Places = Places { first: 64, more: 16 };
const JOBS_TO_FAILING: Places = Places { first: 32, more: 8 };
/// A receiver that has a job but has answered none for this long counts as failing until it does. Its jobs go
/// on undisturbed.
const SLOW_AFTER: Duration = Duration::from_millis(1500);
const MAX_JOBS: usize = 128;
/// Every running job holds its document in memory, a webhook about four times over. Large ones run as long as
/// they are not many, or as long as they are few bytes together.
const LARGE_JOBS: Places = Places { first: 9, more: 8 };
const LARGE_JOBS_TO_FAILING: Places = Places { first: 2, more: 1 };
const LARGE_BYTES: Places = Places { first: 16 << 20, more: 8 << 20 };
const LARGE_BYTES_TO_FAILING: Places = Places { first: 4 << 20, more: 2 << 20 };
const LARGE_DOCUMENT_BYTES: usize = 128 * 1024;
const MAX_FAILING_TARGETS: usize = 1000;

/// How many jobs, or bytes, may run. The first job of a receiver may use every place, further ones leave some free for
/// receivers that have none.
struct Places {
    first: usize,
    more: usize,
}

struct RunningJob {
    target: String,
    /// Size of the document if it is large, otherwise 0.
    large_bytes: usize,
    failing: bool,
    /// Whether the receiver was failing when the job started. Memory is counted by this, because a job that
    /// turns out to be slow still holds its document.
    began_failing: bool,
    /// When the job started, or when the receiver last answered another one.
    waiting_since: Instant,
}

/// What the worker runs right now, and which receivers failed the last time.
#[derive(Default)]
struct JobSlots {
    running: HashMap<Id, RunningJob>,
    failing: HashSet<String>,
}

impl JobSlots {
    /// The job to start, if there is room for it beside those running and those already `picked`.
    fn place(&self, picked: &[RunningJob], target: String, bytes: i64) -> Option<RunningJob> {
        let failing = self.failing.contains(&target);
        let size = usize::try_from(bytes).unwrap_or(0);
        let large_bytes = if size > LARGE_DOCUMENT_BYTES { size } else { 0 };
        let (mut all, mut own, mut large, mut held) = (0, 0, 0, large_bytes);
        for j in self.running.values().chain(picked) {
            own += (j.target == target) as usize;
            all += (j.failing == failing) as usize;
            if j.began_failing == failing && j.large_bytes > 0 {
                large += 1;
                held += j.large_bytes;
            }
        }
        let max = |working: Places, to_failing: Places| {
            let p = if failing { to_failing } else { working };
            if own == 0 { p.first } else { p.more }
        };
        let fits_in_memory = large_bytes == 0
            || large < max(LARGE_JOBS, LARGE_JOBS_TO_FAILING)
            || held <= max(LARGE_BYTES, LARGE_BYTES_TO_FAILING);
        let room = own < MAX_JOBS_PER_TARGET && all < max(JOBS, JOBS_TO_FAILING) && fits_in_memory;
        room.then(|| RunningJob { target, large_bytes, failing, began_failing: failing, waiting_since: Instant::now() })
    }

    /// Receivers that let a job wait give up its place to the others long before the job times out.
    fn mark_slow(&mut self) {
        let slow: Vec<String> = self
            .running
            .values()
            .filter(|j| !j.failing && j.waiting_since.elapsed() >= SLOW_AFTER)
            .map(|j| j.target.clone())
            .collect();
        for target in slow {
            self.set_failing(target, true);
        }
    }

    fn set_failing(&mut self, target: String, failing: bool) {
        for j in self.running.values_mut().filter(|j| j.target == target) {
            j.failing = failing;
            if !failing {
                j.waiting_since = Instant::now();
            }
        }
        if !failing {
            self.failing.remove(&target);
        } else {
            // Forgetting is harmless: a receiver that still fails is back after one attempt.
            if self.failing.len() >= MAX_FAILING_TARGETS {
                self.failing.clear();
            }
            self.failing.insert(target);
        }
    }

    /// `done` holds the job's id and whether the receiver failed it. A job that panicked has only an id.
    fn finished(&mut self, done: std::result::Result<(Id, bool), tokio::task::JoinError>) {
        let (id, failed) = match done {
            Ok((id, failed)) => (id, failed),
            Err(e) => (e.id(), true),
        };
        if let Some(job) = self.running.remove(&id) {
            self.set_failing(job.target, failed);
        }
    }
}

/// Jobs to the same server share their places, whatever the path or the kind of job.
fn job_target(target: &str) -> String {
    match reqwest::Url::parse(target) {
        Ok(u) if u.has_host() => format!("{}:{}", u.host_str().unwrap_or(""), u.port_or_known_default().unwrap_or(0)),
        _ => target.to_string(),
    }
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Corner4CommitReport {
    pub sftp_job_id: Option<String>,
    pub webhook_job_id: Option<String>,
    pub error: Option<String>,
}

/// Production Corner-4 delivery dispatcher (`CORNER4_WEBHOOK` & `CORNER4_SFTP_STAGE`),
/// durable retry worker, Async MDN/EERP timeout sweeper, certificate expiry watchdog,
/// and operational alerting engine.
#[derive(Clone)]
pub struct ProductionWorker {
    pub db: Database,
    pub vault: WormVault,
    pub logs: LogHub,
    pub as2: Arc<As2Engine>,
    pub sftp: Arc<SftpEngine>,
    pub oftp2: Arc<Oftp2Engine>,
    webhooks: Arc<Mutex<WebhookConnections>>,
    pub sftp_storage_root: PathBuf,
    pub notify: Arc<Notify>,
    /// Every detached send holds a receiver, so shutdown can wait for them.
    sends: Arc<watch::Sender<()>>,
}

impl ProductionWorker {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        db: Database,
        vault: WormVault,
        logs: LogHub,
        as2: Arc<As2Engine>,
        sftp: Arc<SftpEngine>,
        oftp2: Arc<Oftp2Engine>,
        sftp_storage_root: PathBuf,
        notify: Arc<Notify>,
    ) -> Self {
        Self {
            db,
            vault,
            logs,
            as2,
            sftp,
            oftp2,
            webhooks: Arc::default(),
            sftp_storage_root,
            notify,
            sends: Arc::new(watch::Sender::new(())),
        }
    }

    pub fn redeliver_inbound(&self, rec: MessageRecord) -> Corner4CommitReport {
        let mut report = Corner4CommitReport::default();
        match self.db.enqueue_corner4_jobs_for_message(&rec) {
            Ok(jobs) => {
                for j in jobs {
                    match j.kind.as_str() {
                        "CORNER4_SFTP_STAGE" => report.sftp_job_id = Some(j.id),
                        "CORNER4_WEBHOOK" => report.webhook_job_id = Some(j.id),
                        _ => {}
                    }
                }
                self.notify.notify_one();
            }
            Err(e) => {
                report.error = Some(e.to_string());
            }
        }
        report
    }

    pub fn wake(&self) {
        self.notify.notify_one();
    }

    /// Runs outbound send inside a detached `tokio::spawn` task so an ERP HTTP client disconnect
    /// or timeout NEVER cancels an in-flight wire send or its retry scheduling!
    pub async fn send_detached(
        &self,
        conn: PartnerConnection,
        filename: String,
        content_type: String,
        payload: Vec<u8>,
    ) -> Result<MessageRecord> {
        let worker = self.clone();
        let running = self.sends.subscribe();
        let handle = tokio::spawn(off_workers(async move {
            let _running = running;
            worker
                .send_and_schedule_retry(&conn, &filename, &content_type, &payload)
                .await
        }));
        handle
            .await
            .map_err(|e| anyhow!("outbound send task panicked or aborted: {}", e))?
    }

    /// Executes an outbound send and, if it fails due to a transient transport/5xx error,
    /// automatically schedules a durable background retry job.
    pub async fn send_and_schedule_retry(
        &self,
        conn: &PartnerConnection,
        filename: &str,
        content_type: &str,
        payload: &[u8],
    ) -> Result<MessageRecord> {
        let rec = match conn.protocol {
            Protocol::As2 => self.as2.send_message(conn, filename, content_type, payload).await?,
            Protocol::Sftp => self.sftp.send_message(conn, filename, content_type, payload).await?,
            Protocol::Oftp2 => self.oftp2.send_message(conn, filename, content_type, payload).await?,
        };
        if rec.status == MessageStatus::Failed && is_transient_outbound_failure(&rec) {
            // Nothing was sent if there was no free place, so the job can wait for one at once
            let no_place = rec.error_message.as_deref().is_some_and(|e| e.contains(NO_FREE_PLACE));
            let delay_secs = if no_place { 0 } else { 15 };
            if let Ok(job) = self.db.enqueue(&PendingJobSpec::retry_send(&rec, conn, delay_secs)) {
                let _ = self.db.add_event(
                    &rec.id,
                    "RETRY_SCHEDULED",
                    format!(
                        "Transient failure ({}); scheduled automatic retry job {} in {}s (max {} attempts)",
                        rec.receipt_status.as_deref().unwrap_or("ERROR"),
                        job.id,
                        delay_secs,
                        job.max_attempts
                    ),
                );
                self.logs.warn(
                    conn.protocol.as_str(),
                    "nordgrid::retry",
                    Some(&rec.message_id),
                    format!("Scheduled automatic outbound retry job {} for '{}'", job.id, conn.name),
                );
                if no_place {
                    self.wake();
                }
            }
        }
        Ok(rec)
    }

    /// Fires a non-blocking operational alert to the configured `alert_webhook_url` (if set).
    pub fn emit_alert_bg(
        &self,
        event_type: impl Into<String>,
        severity: impl Into<String>,
        summary: impl Into<String>,
        details: serde_json::Value,
    ) {
        let worker = self.clone();
        let event_type = event_type.into();
        let severity = severity.into();
        let summary = summary.into();
        tokio::spawn(async move {
            worker.emit_alert(&event_type, &severity, &summary, details).await;
        });
    }

    pub async fn emit_alert(
        &self,
        event_type: &str,
        severity: &str,
        summary: &str,
        details: serde_json::Value,
    ) {
        self.logs.warn(
            "ALERT",
            "nordgrid::alerts",
            None,
            format!("[{}] {}: {}", severity, event_type, summary),
        );
        let settings = match self.db.get_delivery_settings() {
            Ok(s) => s,
            Err(e) => {
                self.logs.error("ALERT", "nordgrid::alerts", None, format!("Failed reading alert settings: {}", e));
                return;
            }
        };
        let Some(url) = settings
            .alert_webhook_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return;
        };
        let pinned_client = match resolve_webhook_target(url, settings.allow_private_webhooks).await.and_then(|t| t.client(Duration::from_secs(10))) {
            Ok(c) => c,
            Err(e) => {
                self.logs.warn("ALERT", "nordgrid::alerts", None, format!("Alert webhook URL failed validation/DNS: {}", e));
                return;
            }
        };
        let body = serde_json::json!({
            "service": "nordgrid",
            "event": event_type,
            "severity": severity,
            "text": format!("[NORDGRID {}] {}: {}", severity, event_type, summary),
            "summary": summary,
            "details": details,
            "timestamp": Utc::now().to_rfc3339(),
        });
        let body_bytes = match serde_json::to_vec(&body) {
            Ok(b) => b,
            Err(_) => return,
        };
        let mut req = pinned_client
            .post(url)
            .header("Content-Type", "application/json")
            .header("X-Nordgrid-Event", event_type)
            .body(body_bytes.clone());
        if let Some(secret) = settings
            .alert_webhook_secret
            .as_deref()
            .filter(|s| !s.is_empty())
        {
            let sig = format!("sha256={}", hmac_sha256_hex(secret.as_bytes(), &body_bytes));
            req = req.header("X-Nordgrid-Signature-256", sig);
        }
        if let Err(e) = req.send().await {
            self.logs.error("ALERT", "nordgrid::alerts", None, format!("Alert webhook POST failed: {}", e.without_url()));
        }
    }

    /// Background supervisor loop: dispatches durable retry jobs concurrently onto a
    /// `JoinSet` bounded per receiver and in total by `JobSlots` (so one blackholed partner never
    /// head-of-line blocks newly arriving webhooks or Async MDNs) and sweeps timed-out Async MDNs/EERPs
    /// until `shutdown_rx` signals shutdown.
    pub async fn run_loop(self, mut shutdown_rx: watch::Receiver<bool>) {
        if let Ok(recovered) = self.db.recover_stuck_running_jobs() {
            if recovered > 0 {
                self.logs.info(
                    "SYSTEM",
                    "nordgrid::worker",
                    None,
                    format!("Recovered {} interrupted background job(s) back to PENDING", recovered),
                );
            }
        }

        let mut slots = JobSlots::default();
        let mut in_flight: JoinSet<bool> = JoinSet::new();
        let mut sweep_interval = tokio::time::interval(Duration::from_secs(60));
        let mut poll_interval = tokio::time::interval(Duration::from_secs(2));

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        self.sftp.places.stop();
                        self.oftp2.places.stop();
                        self.logs.info(
                            "SYSTEM",
                            "nordgrid::worker",
                            None,
                            format!(
                                "Background retry & delivery worker draining {} in-flight job(s)...",
                                in_flight.len()
                            ),
                        );
                        break;
                    }
                }
                Some(done) = in_flight.join_next_with_id(), if !in_flight.is_empty() => {
                    slots.finished(done);
                    while let Some(done) = in_flight.try_join_next_with_id() {
                        slots.finished(done);
                    }
                    if !*shutdown_rx.borrow() {
                        self.spawn_due_jobs(&mut slots, &mut in_flight);
                    }
                }
                _ = self.notify.notified() => {
                    if !*shutdown_rx.borrow() {
                        self.spawn_due_jobs(&mut slots, &mut in_flight);
                    }
                }
                _ = poll_interval.tick() => {
                    if !*shutdown_rx.borrow() {
                        self.spawn_due_jobs(&mut slots, &mut in_flight);
                    }
                }
                _ = sweep_interval.tick() => {
                    if !*shutdown_rx.borrow() {
                        self.sweep_stale_async_mdns().await;
                    }
                }
            }
        }

        // Drain in-flight jobs and detached sends on graceful shutdown (bounded by outer shutdown timeout in main.rs)
        let _ = tokio::time::timeout(Duration::from_secs(12), async {
            while in_flight.join_next().await.is_some() {}
            self.sends.closed().await;
        })
        .await;
        in_flight.abort_all();
    }

    fn spawn_due_jobs(&self, slots: &mut JobSlots, in_flight: &mut JoinSet<bool>) {
        self.webhooks.lock().unwrap().idle.retain(WebhookConnection::is_fresh);
        slots.mark_slow();
        let available = MAX_JOBS.saturating_sub(slots.running.len());
        if available == 0 {
            return;
        }
        let mut picked = Vec::new();
        let claimed = self.db.claim_due_jobs(available, |target, bytes| {
            let job = slots.place(&picked, job_target(target), bytes);
            let room = job.is_some();
            picked.extend(job);
            room
        });
        let jobs = match claimed {
            Ok(j) => j,
            Err(e) => {
                self.logs.error(
                    "SYSTEM",
                    "nordgrid::worker",
                    None,
                    format!("Failed claiming due jobs: {}", e),
                );
                return;
            }
        };
        for (job, running) in jobs.into_iter().zip(picked) {
            let worker = self.clone();
            let task = in_flight.spawn(off_workers(async move { worker.run_single_job(job).await }));
            slots.running.insert(task.id(), running);
        }
    }

    #[cfg(test)]
    pub async fn process_due_jobs(&self) {
        let jobs = match self.db.claim_due_jobs(MAX_JOBS_PER_TARGET, |_, _| true) {
            Ok(j) => j,
            Err(e) => {
                self.logs.error("SYSTEM", "nordgrid::worker", None, format!("Failed claiming due jobs: {}", e));
                return;
            }
        };
        if jobs.is_empty() {
            return;
        }
        stream::iter(jobs)
            .for_each_concurrent(MAX_JOBS_PER_TARGET, |job| async move {
                self.run_single_job(job).await;
            })
            .await;
    }

    /// Returns whether the job has to be tried again, so the receiver counts as failing.
    async fn run_single_job(&self, job: OutboundJob) -> bool {
        let mut report = JobReport::default();
        let outcome = match job.kind.as_str() {
            "CORNER4_WEBHOOK" => self.execute_corner4_webhook(&job, &mut report).await,
            "CORNER4_SFTP_STAGE" => self.execute_corner4_sftp_stage(&job, &mut report).await,
            "ASYNC_MDN_DISPATCH" => self.execute_async_mdn_dispatch(&job, &mut report).await,
            "OUTBOUND_SEND" => self.execute_outbound_retry(&job).await,
            other => Err((format!("unknown job kind '{}'", other), true)),
        };
        let failed = matches!(outcome, Err((_, false)));
        match outcome {
            Ok(()) => {
                self.until_saved(&job, || self.db.mark_job_succeeded(&job, &report)).await;
            }
            Err((err_msg, false)) if err_msg.contains(NO_FREE_PLACE) => {
                self.until_saved(&job, || self.db.put_back_job(&job)).await;
            }
            Err((err_msg, permanent)) => {
                let became_dead = self
                    .until_saved(&job, || self.db.mark_job_failed(&job, &err_msg, permanent, &report))
                    .await;
                if became_dead {
                    let _ = self.db.add_event(
                        &job.message_uuid,
                        "JOB_DEAD_LETTER",
                        format!("{} permanently failed after {} attempt(s): {}", job.kind, job.attempts, err_msg),
                    );
                    self.emit_alert(
                        "JOB_DEAD_LETTER",
                        "CRITICAL",
                        &format!("{} dead-lettered after {} attempt(s): {}", job.kind, job.attempts, err_msg),
                        serde_json::json!({
                            "job_id": job.id,
                            "kind": job.kind,
                            "message_uuid": job.message_uuid,
                            "target_url": job.target_url.as_deref().map(url_for_logs),
                            "attempts": job.attempts,
                            "error": err_msg,
                        }),
                    )
                    .await;
                }
            }
        }
        failed
    }

    /// Saves how a job ended. A job that stays RUNNING is not picked up again before a restart, so this goes on until
    /// it is saved, as when the disk is full and later has room again.
    async fn until_saved<T>(&self, job: &OutboundJob, save: impl Fn() -> Result<T>) -> T {
        let mut told = false;
        loop {
            match save() {
                Ok(saved) => return saved,
                Err(e) if !told => {
                    self.logs.error("SYSTEM", "nordgrid::worker", Some(&job.message_uuid), format!("Cannot save the result of {} yet: {e:#}", job.kind));
                    told = true;
                }
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Idempotently stages a verified inbound WORM payload into the configured `Protocol::Sftp`
    /// `/outbound` directory (transactional `CORNER4_SFTP_STAGE` job — crash-safe and retryable!).
    async fn execute_corner4_sftp_stage(&self, job: &OutboundJob, report: &mut JobReport) -> std::result::Result<(), (String, bool)> {
        let settings = self
            .db
            .get_delivery_settings()
            .map_err(|e| (format!("failed loading delivery_settings: {}", e), false))?;
        let conn = match job.connection_id.as_deref() {
            Some(cid) => self
                .db
                .get_connection(cid)
                .map_err(|e| (format!("failed loading connection '{}': {}", cid, e), false))?,
            None => None,
        };
        let vault_dir = job
            .payload_json
            .get("vault_dir")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ("missing vault_dir on CORNER4_SFTP_STAGE job".to_string(), true))?;
        let payload = self
            .vault
            .read_file(vault_dir, "payload.bin").await
            .map_err(|e| (format!("vault read failed: {}", e), !self.vault.has_store()))?
            .ok_or_else(|| ("payload.bin missing in document vault".to_string(), true))?;

        let proto = Protocol::parse(job.payload_json["protocol"].as_str().unwrap_or("AS2"));
        let msg_id = job.payload_json["message_id"].as_str().unwrap_or("").to_string();
        let filename = job.payload_json["filename"].as_str().unwrap_or("document.edi").to_string();
        let doc_type = job.payload_json["doc_type"].as_str().unwrap_or("UNKNOWN").to_string();
        let doc_number = job.payload_json["doc_number"].as_str().unwrap_or("-").to_string();
        let preview: String = String::from_utf8_lossy(&payload).chars().take(280).collect();

        // Check explicit per-partner `sftp_outbound_connection_id` FIRST, then gateway-wide
        // `default_sftp_outbound_connection_id`, falling back to inbound SFTP partner ONLY when neither is set.
        let explicit_target_id = conn
            .as_ref()
            .and_then(|c| c.sftp_outbound_connection_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                settings
                    .default_sftp_outbound_connection_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let target_sftp_conn: std::result::Result<PartnerConnection, (String, bool)> =
            match explicit_target_id {
                Some(tid) => match self.db.get_connection(tid) {
                    Ok(Some(sc)) if sc.protocol == Protocol::Sftp => Ok(sc),
                    Ok(Some(other)) => Err((
                        format!(
                            "Configured sftp_outbound_connection_id '{}' is {} (must be an SFTP connection)",
                            tid,
                            other.protocol.as_str()
                        ),
                        true,
                    )),
                    Ok(None) => Err((
                        format!("Configured sftp_outbound_connection_id '{}' not found", tid),
                        true,
                    )),
                    Err(e) => Err((
                        format!("Failed loading SFTP staging connection '{}': {}", tid, e),
                        false,
                    )),
                },
                None => match conn.as_ref() {
                    Some(c) if c.protocol == Protocol::Sftp => Ok(c.clone()),
                    _ => Err((
                        format!(
                            "SFTP /outbound staging requested for {} inbound message, but no sftp_outbound_connection_id (or default_sftp_outbound_connection_id) is configured",
                            proto.as_str()
                        ),
                        true,
                    )),
                },
            };

        let staged_name = format!("{}_{}", job.message_uuid, filename);
        let sc = match target_sftp_conn {
            Ok(sc) => sc,
            Err((err, permanent)) => {
                let del = DeliveryRecord {
                    id: Uuid::now_v7().to_string(),
                    message_uuid: job.message_uuid.clone(),
                    message_id: msg_id.clone(),
                    protocol: proto,
                    filename,
                    doc_type,
                    doc_number,
                    channel: "SFTP_OUTBOUND".into(),
                    target: format!("sftp://unconfigured/outbound/{}", staged_name),
                    status: "FAILED".into(),
                    http_status: None,
                    latency_ms: None,
                    hmac_verified: None,
                    headers: BTreeMap::new(),
                    response_body: None,
                    error_message: Some(err.clone()),
                    payload_preview: preview,
                    delivered_at: Utc::now(),
                };
                report.delivery = Some(del);
                report.events.push(("CORNER4_SFTP_FAILED", err.clone()));
                self.logs.error("DELIVERY", "nordgrid::corner4", Some(&msg_id), &err);
                return Err((err, permanent));
            }
        };

        let started = Instant::now();
        match stage_outbound_file_in_root(&self.sftp_storage_root, &sc.id, &staged_name, &payload) {
            Ok(path) => {
                let path_str = path.display().to_string();
                let latency_ms = started.elapsed().as_millis() as i64;
                let del = DeliveryRecord {
                    id: Uuid::now_v7().to_string(),
                    message_uuid: job.message_uuid.clone(),
                    message_id: msg_id.clone(),
                    protocol: proto,
                    filename,
                    doc_type,
                    doc_number,
                    channel: "SFTP_OUTBOUND".into(),
                    target: path_str.clone(),
                    status: "DELIVERED".into(),
                    http_status: None,
                    latency_ms: Some(latency_ms),
                    hmac_verified: None,
                    headers: BTreeMap::new(),
                    response_body: Some(format!("Atomically staged {} bytes to SFTP /outbound", payload.len())),
                    error_message: None,
                    payload_preview: preview,
                    delivered_at: Utc::now(),
                };
                report.delivery = Some(del);
                report.events.push(("CORNER4_SFTP_STAGED", format!("Staged to {}", path_str)));
                self.logs.info(
                    "DELIVERY",
                    "nordgrid::corner4",
                    Some(&msg_id),
                    format!("Corner-4 SFTP /outbound staged: {}", path_str),
                );
                Ok(())
            }
            Err(e) => {
                let err = format!("SFTP /outbound staging I/O error: {}", e);
                let del = DeliveryRecord {
                    id: Uuid::now_v7().to_string(),
                    message_uuid: job.message_uuid.clone(),
                    message_id: msg_id.clone(),
                    protocol: proto,
                    filename,
                    doc_type,
                    doc_number,
                    channel: "SFTP_OUTBOUND".into(),
                    target: format!("sftp://{}/outbound/{}", sc.id, staged_name),
                    status: "FAILED".into(),
                    http_status: None,
                    latency_ms: None,
                    hmac_verified: None,
                    headers: BTreeMap::new(),
                    response_body: None,
                    error_message: Some(err.clone()),
                    payload_preview: preview,
                    delivered_at: Utc::now(),
                };
                report.delivery = Some(del);
                report.events.push(("CORNER4_SFTP_FAILED", err.clone()));
                self.logs.error("DELIVERY", "nordgrid::corner4", Some(&msg_id), &err);
                Err((err, false))
            }
        }
    }

    async fn execute_corner4_webhook(&self, job: &OutboundJob, report: &mut JobReport) -> std::result::Result<(), (String, bool)> {
        // Fail closed & retry if delivery settings fail to load/decrypt (never send unsigned webhooks silently!)
        let settings = self
            .db
            .get_delivery_settings()
            .map_err(|e| (format!("failed loading delivery_settings: {}", e), false))?;
        let url = job
            .target_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ("missing webhook target_url".to_string(), true))?;
        let shown = url_for_logs(url);
        let vault_dir = job
            .payload_json
            .get("vault_dir")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ("missing vault_dir on Corner-4 webhook job".to_string(), true))?;
        let payload_bytes = self
            .vault
            .read_file(vault_dir, "payload.bin").await
            .map_err(|e| (format!("vault read failed: {}", e), !self.vault.has_store()))?
            .ok_or_else(|| ("payload.bin missing in document vault".to_string(), true))?;

        let preview: String = String::from_utf8_lossy(&payload_bytes).chars().take(280).collect();
        let proto = Protocol::parse(job.payload_json["protocol"].as_str().unwrap_or("AS2"));
        let msg_id = job.payload_json["message_id"].as_str().unwrap_or("").to_string();
        let filename = job.payload_json["filename"].as_str().unwrap_or("document.edi").to_string();
        let doc_type = job.payload_json["doc_type"].as_str().unwrap_or("UNKNOWN").to_string();
        let doc_number = job.payload_json["doc_number"].as_str().unwrap_or("-").to_string();

        // Resolve DNS, validate against SSRF, and pin validated SocketAddrs into the HTTP client (eliminates DNS rebinding TOCTOU!)
        let mut webhook = match self.webhook_connection(url, settings.allow_private_webhooks).await {
            Ok(w) => w,
            Err(WebhookResolveError::Blocked(reason)) => {
                let err = format!("SSRF guard blocked Corner-4 webhook URL '{}': {}", shown, reason);
                let del = DeliveryRecord {
                    id: Uuid::now_v7().to_string(),
                    message_uuid: job.message_uuid.clone(),
                    message_id: msg_id,
                    protocol: proto,
                    filename,
                    doc_type,
                    doc_number,
                    channel: "WEBHOOK".into(),
                    target: shown.clone(),
                    status: "FAILED".into(),
                    http_status: None,
                    latency_ms: Some(0),
                    hmac_verified: None,
                    headers: BTreeMap::new(),
                    response_body: None,
                    error_message: Some(err.clone()),
                    payload_preview: preview,
                    delivered_at: Utc::now(),
                };
                report.delivery = Some(del);
                return Err((err, true));
            }
            Err(WebhookResolveError::DnsTransient(reason)) => {
                let err = format!("Transient DNS resolution error for webhook '{}': {}", shown, reason);
                let del = DeliveryRecord {
                    id: Uuid::now_v7().to_string(),
                    message_uuid: job.message_uuid.clone(),
                    message_id: msg_id,
                    protocol: proto,
                    filename,
                    doc_type,
                    doc_number,
                    channel: "WEBHOOK".into(),
                    target: shown.clone(),
                    status: "FAILED".into(),
                    http_status: None,
                    latency_ms: Some(0),
                    hmac_verified: None,
                    headers: BTreeMap::new(),
                    response_body: None,
                    error_message: Some(err.clone()),
                    payload_preview: preview,
                    delivered_at: Utc::now(),
                };
                report.delivery = Some(del);
                return Err((err, false));
            }
        };

        // Resolve HMAC signing secret (partner secret if using partner override, else gateway default secret)
        let use_partner_override = job.payload_json["using_partner_override"].as_bool().unwrap_or(false);
        let secret = if use_partner_override {
            let partner_sec = match job.connection_id.as_deref() {
                Some(cid) => self
                    .db
                    .get_connection(cid)
                    .map_err(|e| (format!("failed loading partner connection for webhook secret: {}", e), false))?
                    .and_then(|c| c.webhook_secret)
                    .filter(|s| !s.is_empty()),
                None => None,
            };
            partner_sec.or_else(|| settings.default_webhook_secret.clone().filter(|s| !s.is_empty()))
        } else {
            settings.default_webhook_secret.clone().filter(|s| !s.is_empty())
        };

        let event_payload = serde_json::json!({
            "event": "document.received",
            "message_uuid": job.message_uuid,
            "message_id": msg_id,
            "protocol": proto.as_str(),
            "partner_name": job.payload_json["partner_name"],
            "sender_id": job.payload_json["sender_id"],
            "receiver_id": job.payload_json["receiver_id"],
            "filename": filename,
            "content_type": job.payload_json["content_type"],
            "doc_format": job.payload_json["doc_format"],
            "doc_type": doc_type,
            "doc_number": doc_number,
            "payload_sha256": job.payload_json["payload_sha256"],
            "payload_bytes": payload_bytes.len(),
            "payload_base64": base64::engine::general_purpose::STANDARD.encode(&payload_bytes),
            "attempt": job.attempts,
            "received_at": Utc::now().to_rfc3339(),
        });
        let body_bytes = serde_json::to_vec(&event_payload)
            .map_err(|e| (format!("serialize webhook JSON: {}", e), true))?;

        let mut req_headers: BTreeMap<String, String> = BTreeMap::new();
        req_headers.insert("Content-Type".into(), "application/json".into());
        req_headers.insert("X-Nordgrid-Event".into(), "document.received".into());
        req_headers.insert("X-Nordgrid-Delivery-Id".into(), job.id.clone());
        req_headers.insert("X-Nordgrid-Message-Uuid".into(), job.message_uuid.clone());
        if let Some(ref sec) = secret {
            let sig = format!("sha256={}", hmac_sha256_hex(sec.as_bytes(), &body_bytes));
            req_headers.insert("X-Nordgrid-Signature-256".into(), sig);
        }

        let started = Instant::now();
        let mut req = webhook.client.post(url).body(body_bytes);
        for (k, v) in &req_headers {
            req = req.header(k.as_str(), v.as_str());
        }
        let again = if webhook.used { req.try_clone() } else { None };
        let mut sent = req.send().await;
        // The receiver may have closed a used connection just before this document reached it, or it left the previous
        // document unread, takes the rest of it for the start of this request and refuses it. So send the document
        // again now instead of on the retry, and use new connections for this receiver.
        if let Some(again) = again
            && match &sent {
                Ok(resp) => matches!(resp.status().as_u16(), 400 | 408 | 414 | 431 | 501),
                Err(e) => e.is_request() && !e.is_connect() && !e.is_timeout() && started.elapsed() < WEBHOOK_SECOND_TRY,
            }
        {
            self.webhooks.lock().unwrap().stop_keeping(&webhook.target);
            webhook = self.webhook_connection(url, settings.allow_private_webhooks).await.map_err(|e| (e.to_string(), false))?;
            let mut req = again.build().map_err(|e| (e.to_string(), false))?;
            *req.timeout_mut() = Some(WEBHOOK_TIMEOUT.saturating_sub(started.elapsed()));
            sent = webhook.client.execute(req).await;
        }

        match sent {
            Ok(mut resp) => {
                let code = resp.status();
                let mut buf = Vec::new();
                while let Ok(Some(chunk)) = resp.chunk().await {
                    let rem = MAX_WEBHOOK_RESP_BYTES.saturating_sub(buf.len());
                    if rem == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
                }
                let latency_ms = started.elapsed().as_millis() as i64;
                let resp_text: String = String::from_utf8_lossy(&buf).chars().take(500).collect();
                let ok = code.is_success();
                let del = DeliveryRecord {
                    id: Uuid::now_v7().to_string(),
                    message_uuid: job.message_uuid.clone(),
                    message_id: msg_id.clone(),
                    protocol: proto,
                    filename,
                    doc_type,
                    doc_number,
                    channel: "WEBHOOK".into(),
                    target: shown.clone(),
                    status: if ok { "DELIVERED".into() } else { "FAILED".into() },
                    http_status: Some(code.as_u16() as i64),
                    latency_ms: Some(latency_ms),
                    hmac_verified: None,
                    headers: req_headers,
                    response_body: Some(resp_text),
                    error_message: if ok { None } else { Some(format!("HTTP {}", code)) },
                    payload_preview: preview,
                    delivered_at: Utc::now(),
                };
                report.delivery = Some(del);
                if ok {
                    self.webhooks.lock().unwrap().keep(webhook);
                    report.events.push((
                        "CORNER4_WEBHOOK_DELIVERED",
                        format!("Webhook {} -> HTTP {} ({}ms, attempt {})", shown, code.as_u16(), latency_ms, job.attempts),
                    ));
                    self.logs.info(
                        "DELIVERY",
                        "nordgrid::corner4",
                        Some(&msg_id),
                        format!("Corner-4 Webhook DELIVERED {} -> HTTP {} ({}ms)", shown, code.as_u16(), latency_ms),
                    );
                    Ok(())
                } else {
                    // Only 400 Bad Request and 422 Unprocessable Entity are permanent payload rejections.
                    // 401/403/404/408/429/5xx are retried (e.g. rotating ERP token or deploying route on go-live day!).
                    let permanent = matches!(code.as_u16(), 400 | 422);
                    // The answer can repeat the address, so it stays in the delivery record and out of logs and alerts.
                    let err = format!("Webhook {} returned HTTP {}", shown, code.as_u16());
                    report.events.push(("CORNER4_WEBHOOK_FAILED", err.clone()));
                    self.logs.warn("DELIVERY", "nordgrid::corner4", Some(&msg_id), &err);
                    Err((err, permanent))
                }
            }
            Err(e) => {
                let latency_ms = started.elapsed().as_millis() as i64;
                let err = format!("Webhook POST {} transport error: {}", shown, e.without_url());
                let del = DeliveryRecord {
                    id: Uuid::now_v7().to_string(),
                    message_uuid: job.message_uuid.clone(),
                    message_id: msg_id.clone(),
                    protocol: proto,
                    filename,
                    doc_type,
                    doc_number,
                    channel: "WEBHOOK".into(),
                    target: shown.clone(),
                    status: "FAILED".into(),
                    http_status: None,
                    latency_ms: Some(latency_ms),
                    hmac_verified: None,
                    headers: req_headers,
                    response_body: None,
                    error_message: Some(err.clone()),
                    payload_preview: preview,
                    delivered_at: Utc::now(),
                };
                report.delivery = Some(del);
                report.events.push(("CORNER4_WEBHOOK_FAILED", err.clone()));
                self.logs.warn("DELIVERY", "nordgrid::corner4", Some(&msg_id), &err);
                Err((err, false))
            }
        }
    }

    /// Looks up and checks the receiver's addresses for every delivery. A kept connection is used only if they are the
    /// same ones as when it was made.
    async fn webhook_connection(&self, url: &str, allow_private: bool) -> std::result::Result<WebhookConnection, WebhookResolveError> {
        let target = resolve_webhook_target(url, allow_private).await?;
        let kept = self.webhooks.lock().unwrap().take(&target);
        match kept {
            Some(webhook) => Ok(webhook),
            None => {
                let now = Instant::now();
                Ok(WebhookConnection { client: target.client(WEBHOOK_TIMEOUT)?, target, made: now, idle_since: now, used: false })
            }
        }
    }

    async fn execute_async_mdn_dispatch(&self, job: &OutboundJob, report: &mut JobReport) -> std::result::Result<(), (String, bool)> {
        let rdo_url = job.payload_json["rdo_url"].as_str().unwrap_or("");
        let mdn_ct = job.payload_json["mdn_ct"].as_str().unwrap_or("multipart/report");
        let mdn_from = job.payload_json["mdn_from"].as_str().unwrap_or("");
        let mdn_to = job.payload_json["mdn_to"].as_str().unwrap_or("");
        let mdn_mid = job.payload_json["mdn_mid"].as_str().unwrap_or("");
        let orig_mid = job.payload_json["orig_mid"].as_str().unwrap_or("");
        let vault_dir = job
            .payload_json
            .get("vault_dir")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ("missing vault_dir for Async MDN job".to_string(), true))?;
        let mdn_bytes = self
            .vault
            .read_file(vault_dir, "signed_receipt.bin").await
            .map_err(|e| (format!("read signed_receipt.bin: {}", e), !self.vault.has_store()))?
            .ok_or_else(|| ("signed_receipt.bin missing in vault".to_string(), true))?;

        match self
            .as2
            .dispatch_async_mdn_once(rdo_url, mdn_ct, mdn_from, mdn_to, mdn_mid, orig_mid, mdn_bytes)
            .await
        {
            Ok(()) => {
                report.events.push((
                    "ASYNC_MDN_DELIVERED",
                    format!("Signed Async MDN delivered to {} (attempt {})", rdo_url, job.attempts),
                ));
                Ok(())
            }
            Err(e) => {
                let err = format!("{:#}", e);
                report.events.push((
                    "ASYNC_MDN_RETRY",
                    format!("Attempt {} failed: {}", job.attempts, err),
                ));
                Err((err, false))
            }
        }
    }

    async fn execute_outbound_retry(&self, job: &OutboundJob) -> std::result::Result<(), (String, bool)> {
        // Never re-send or overwrite an outbound message already finalized via a late Async MDN/EERP,
        // terminal negative partner receipt (`NERP_RECEIVED` / `ASYNC_MDN_REJECTED`), or sibling recovery!
        let orig = self
            .db
            .get_message(&job.message_uuid)
            .map_err(|e| (format!("db error loading original message: {}", e), false))?;
        if let Some(orig) = orig {
            if orig.status == MessageStatus::Delivered {
                self.logs.info(
                    orig.protocol.as_str(),
                    "nordgrid::retry",
                    Some(&orig.message_id),
                    format!(
                        "Skipping outbound retry job {} — message {} is already Delivered",
                        job.id, orig.id
                    ),
                );
                let _ = self.db.add_event(
                    &job.message_uuid,
                    "RETRY_SKIPPED_ALREADY_DELIVERED",
                    format!("Skipped job {} because message is already Delivered", job.id),
                );
                return Ok(());
            }
            if matches!(
                orig.receipt_status.as_deref(),
                Some("NERP_RECEIVED") | Some("ASYNC_MDN_REJECTED")
            ) {
                let err = format!(
                    "Aborted outbound retry job {} — message {} already finalized by terminal negative partner receipt ({:?})",
                    job.id, orig.id, orig.receipt_status
                );
                self.logs.warn(orig.protocol.as_str(), "nordgrid::retry", Some(&orig.message_id), &err);
                return Err((err, true));
            }
            let siblings = self
                .db
                .find_outbound_messages_by_message_id(orig.protocol, &orig.message_id)
                .map_err(|e| (format!("db error loading earlier attempts: {}", e), false))?;
            if let Some(deliv) = siblings.iter().find(|r| r.status == MessageStatus::Delivered) {
                if orig.receipt_type.as_deref() != Some("RETRY_SUPERSEDED") {
                    let note = format!("SUPERSEDED_BY_RECOVERY ({})", deliv.id);
                    let _ = self.db.mark_message_superseded(&orig.id, &deliv.id, &note);
                }
                self.logs.info(
                    orig.protocol.as_str(),
                    "nordgrid::retry",
                    Some(&orig.message_id),
                    format!(
                        "Skipping outbound retry job {} — sibling row {} is already Delivered",
                        job.id, deliv.id
                    ),
                );
                return Ok(());
            }
            if let Some(neg) = siblings.iter().find(|r| {
                matches!(
                    r.receipt_status.as_deref(),
                    Some("NERP_RECEIVED") | Some("ASYNC_MDN_REJECTED")
                )
            }) {
                if orig.receipt_type.as_deref() != Some("RETRY_SUPERSEDED") {
                    let note = format!("SUPERSEDED_BY_NEGATIVE_RECEIPT ({})", neg.id);
                    let _ = self.db.mark_message_superseded(&orig.id, &neg.id, &note);
                }
                let err = format!(
                    "Aborted outbound retry job {} — sibling row {} already finalized with terminal negative receipt ({:?})",
                    job.id, neg.id, neg.receipt_status
                );
                self.logs.warn(orig.protocol.as_str(), "nordgrid::retry", Some(&orig.message_id), &err);
                return Err((err, true));
            }
            if let Some(sent) = siblings
                .iter()
                .find(|r| r.id != orig.id && r.status == MessageStatus::Sent)
            {
                if orig.receipt_type.as_deref() != Some("RETRY_SUPERSEDED") {
                    let note = format!("SUPERSEDED_BY_RECOVERY ({})", sent.id);
                    let _ = self.db.mark_message_superseded(&orig.id, &sent.id, &note);
                }
                self.logs.info(
                    orig.protocol.as_str(),
                    "nordgrid::retry",
                    Some(&orig.message_id),
                    format!(
                        "Skipping outbound retry job {} — sibling row {} is already Sent",
                        job.id, sent.id
                    ),
                );
                return Ok(());
            }
            if orig.receipt_type.as_deref() == Some("RETRY_SUPERSEDED") {
                self.logs.info(
                    orig.protocol.as_str(),
                    "nordgrid::retry",
                    Some(&orig.message_id),
                    format!(
                        "Skipping outbound retry job {} — message {} is already RETRY_SUPERSEDED",
                        job.id, orig.id
                    ),
                );
                return Ok(());
            }
        }

        let conn_id = job
            .connection_id
            .as_deref()
            .ok_or_else(|| ("missing connection_id on retry job".to_string(), true))?;
        let conn = self
            .db
            .get_connection(conn_id)
            .map_err(|e| (format!("db error loading connection: {}", e), false))?
            .ok_or_else(|| (format!("connection '{}' no longer exists", conn_id), true))?;
        if !conn.enabled {
            return Err((format!("connection '{}' is disabled", conn.name), true));
        }
        let orig_rec = self
            .db
            .get_message(&job.message_uuid)
            .map_err(|e| (format!("db error loading original message: {}", e), false))?;
        let vault_dir = job
            .payload_json
            .get("vault_dir")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ("missing vault_dir on outbound retry job".to_string(), true))?;
        let orig = orig_rec
            .as_ref()
            .ok_or_else(|| (format!("original message '{}' missing for retry", job.message_uuid), true))?;
        // A place at the partner comes first, so that a full partner costs no reading of the document
        let place = match conn.protocol {
            Protocol::Sftp => self.sftp.place_for_job(&conn).await.map(Some),
            Protocol::Oftp2 => self.oftp2.place_for_job(&conn, orig).await.map(Some),
            Protocol::As2 => Ok(None),
        }
        .map_err(|e| (format!("{} retry error: {:#}", conn.protocol.as_str(), e), false));
        if place.as_ref().is_err_and(|(e, _)| e.contains(NO_FREE_PLACE)) {
            return place.map(|_| ());
        }
        let payload = self
            .vault
            .read_verified_payload(vault_dir, &orig.payload_sha256).await
            .map_err(|e| (format!("vault payload verification failed (fail-closed): {:#}", e), !self.vault.has_store()))?;
        let place = place?;
        let filename = job.payload_json["filename"].as_str().unwrap_or("document.edi");
        let content_type = job.payload_json["content_type"].as_str().unwrap_or("application/EDIFACT");
        let sfid_dt = match (
            job.payload_json.get("sfid_date").and_then(|v| v.as_str()),
            job.payload_json.get("sfid_time").and_then(|v| v.as_str()),
        ) {
            (Some(d), Some(t)) if !d.is_empty() && !t.is_empty() => Some((d, t)),
            _ => None,
        };

        let _ = self.db.add_event(
            &job.message_uuid,
            "RETRY_ATTEMPT",
            format!("Automatic retry attempt {}/{} to '{}'", job.attempts, job.max_attempts, conn.name),
        );

        let retry_rec = match conn.protocol {
            Protocol::As2 => {
                // RFC 4130 §5.5 exact wire replay: retransmit unchanged vaulted wire bytes, Message-ID & Date!
                // Fail closed permanently if required vault wire evidence is missing (never silently reconstruct ciphertext!).
                let orig = orig_rec.ok_or_else(|| {
                    (format!("original AS2 message '{}' missing for exact-wire retry", job.message_uuid), true)
                })?;
                self.as2
                    .retry_outbound_from_vault(&conn, &orig)
                    .await
                    .map_err(|e| {
                        let msg = format!("AS2 retry error: {:#}", e);
                        let perm = evidence_is_unusable(&msg);
                        (msg, perm)
                    })?
            }
            Protocol::Sftp => self
                .sftp
                .retry_message(&conn, filename, content_type, &payload, place.expect("taken above"))
                .await
                .map_err(|e| (format!("SFTP retry error: {:#}", e), false))?,
            Protocol::Oftp2 => {
                // Retransmit exact vaulted raw_wire.bin + (SFIDDATE, SFIDTIME) so wire_sha256 NEVER changes across retries!
                let orig = orig_rec.ok_or_else(|| {
                    (format!("original OFTP2 message '{}' missing for exact-wire retry", job.message_uuid), true)
                })?;
                self.oftp2
                    .retry_outbound_from_vault(&conn, &orig, place.expect("taken above"))
                    .await
                    .map_err(|e| {
                        let msg = format!("OFTP2 retry error: {:#}", e);
                        let perm = evidence_is_unusable(&msg);
                        (msg, perm)
                    })?
            }
        };

        if matches!(retry_rec.status, MessageStatus::Delivered | MessageStatus::Sent) {
            // Mark the original failed row as SUPERSEDED rather than duplicating SENT/DELIVERED state
            // without a receipt capsule — `retry_rec` is now the single authoritative transfer row!
            let note = format!("SUPERSEDED_BY_RETRY_{} ({})", job.attempts, retry_rec.id);
            let _ = self.db.mark_message_superseded(&job.message_uuid, &retry_rec.id, &note);
            let _ = self.db.add_event(
                &job.message_uuid,
                "RETRY_SUCCEEDED",
                format!("Superseded by retry message {} (status={:?})", retry_rec.id, retry_rec.status),
            );
            Ok(())
        } else if retry_rec.receipt_status.as_deref() == Some("NERP_RECEIVED") {
            // Terminal negative partner receipt persisted & sealed on `retry_rec`: supersede original
            // failed row (if not already finalized) and fail the retry job permanently (zero retries)!
            if let Ok(Some(orig)) = self.db.get_message(&job.message_uuid) {
                if orig.status != MessageStatus::Delivered
                    && orig.receipt_status.as_deref() != Some("NERP_RECEIVED")
                    && orig.receipt_type.as_deref() != Some("RETRY_SUPERSEDED")
                {
                    let _ = self.db.mark_message_superseded(
                        &orig.id,
                        &retry_rec.id,
                        &format!("SUPERSEDED_BY_NERP ({})", retry_rec.id),
                    );
                }
            }
            let err = retry_rec
                .error_message
                .clone()
                .unwrap_or_else(|| "Partner rejected transfer via NERP".into());
            Err((err, true))
        } else if retry_rec.receipt_type.as_deref() == Some("RETRY_SUPERSEDED") {
            // Retry row was already superseded by a concurrent async receipt on a sibling row!
            let siblings = self
                .db
                .find_outbound_messages_by_message_id(conn.protocol, &retry_rec.message_id)
                .unwrap_or_default();
            if siblings.iter().any(|r| r.status == MessageStatus::Delivered) {
                Ok(())
            } else {
                let err = retry_rec
                    .error_message
                    .clone()
                    .unwrap_or_else(|| "Transfer finalized by sibling receipt".into());
                Err((err, true))
            }
        } else {
            let err = retry_rec
                .error_message
                .clone()
                .unwrap_or_else(|| format!("retry failed ({:?})", retry_rec.receipt_status));
            // OFTP2 lost-EFPA recovery: if we retried with the exact same (SFIDDATE, SFIDTIME, raw_wire.bin)
            // and the partner replied SFNA 13 (duplicate file), it means the partner ALREADY accepted our prior send!
            // Transition the original row to SENT / AWAITING_ASYNC_EERP AND supersede the failed retry row so
            // subsequent async EERP/NERP lookup always correlates to the authoritative `SENT` row!
            if conn.protocol == Protocol::Oftp2
                && sfid_dt.is_some()
                && err.to_ascii_lowercase().contains("sfna 13")
            {
                if let Ok(Some(mut orig)) = self.db.get_message(&job.message_uuid) {
                    let siblings = self
                        .db
                        .find_outbound_messages_by_message_id(Protocol::Oftp2, &orig.message_id)
                        .unwrap_or_default();
                    let any_sibling_finalized = siblings.iter().any(|r| {
                        r.status == MessageStatus::Delivered
                            || r.receipt_status.as_deref() == Some("NERP_RECEIVED")
                    });
                    if !any_sibling_finalized
                        && orig.status != MessageStatus::Delivered
                        && orig.receipt_status.as_deref() != Some("NERP_RECEIVED")
                        && orig.receipt_type.as_deref() != Some("RETRY_SUPERSEDED")
                    {
                        orig.status = MessageStatus::Sent;
                        orig.receipt_status = Some("AWAITING_ASYNC_EERP".into());
                        orig.error_message = None;
                        orig.updated_at = Utc::now();
                        let _ = self.db.save_message(
                            &orig,
                            "OFTP2_SFNA13_AWAITING_EERP",
                            "Partner returned SFNA 13 (duplicate) on wire-preserving retry; treating prior transfer as accepted and awaiting async EERP",
                        );
                    }
                    let _ = self.db.mark_message_superseded(
                        &retry_rec.id,
                        &orig.id,
                        "DUPLICATE_RETRY_SFNA_13",
                    );
                }
                return Ok(());
            }
            let permanent = !is_transient_outbound_failure(&retry_rec);
            Err((err, permanent))
        }
    }

    async fn sweep_stale_async_mdns(&self) {
        let settings = match self.db.get_delivery_settings() {
            Ok(s) => s,
            Err(_) => return,
        };
        let timeout_secs = settings.async_mdn_timeout_secs.max(60);
        let stale = match self.db.find_stale_async_mdn_messages(timeout_secs) {
            Ok(v) => v,
            Err(_) => return,
        };
        for rec in stale {
            let (receipt_code, event_type, err) = match rec.protocol {
                Protocol::Oftp2 => (
                    "ASYNC_EERP_TIMEOUT",
                    "ASYNC_EERP_TIMEOUT",
                    format!(
                        "No signed Async EERP received from '{}' within {}s",
                        rec.partner_name, timeout_secs
                    ),
                ),
                _ => (
                    "ASYNC_MDN_TIMEOUT",
                    "ASYNC_MDN_TIMEOUT",
                    format!(
                        "No signed Async MDN received from '{}' within {}s",
                        rec.partner_name, timeout_secs
                    ),
                ),
            };
            if self
                .db
                .mark_outbound_timed_out_if_sent(&rec.id, receipt_code, &err)
                .unwrap_or(false)
            {
                let _ = self.db.add_event(&rec.id, event_type, &err);
                self.emit_alert_bg(
                    event_type,
                    "HIGH",
                    &err,
                    serde_json::json!({
                        "message_uuid": rec.id,
                        "message_id": rec.message_id,
                        "protocol": rec.protocol.as_str(),
                        "partner_name": rec.partner_name,
                        "timeout_secs": timeout_secs,
                    }),
                );
            }
        }
    }

    /// Checks expiring certificates at start and then every hour. Runs beside `run_loop`, because an alert
    /// receiver that does not answer takes 10 s per certificate.
    pub async fn watch_certificates(self, mut shutdown_rx: watch::Receiver<bool>) {
        loop {
            self.check_expiring_certificates(&shutdown_rx).await;
            tokio::select! {
                _ = shutdown_rx.wait_for(|stop| *stop) => return,
                _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
            }
        }
    }

    async fn check_expiring_certificates(&self, shutdown_rx: &watch::Receiver<bool>) {
        let certs = match self.db.list_certificates() {
            Ok(v) => v,
            Err(_) => return,
        };
        let today = Utc::now().format("%Y-%m-%d").to_string();
        for cert in certs {
            let Some(days) = cert.days_remaining else {
                continue;
            };
            if days > 30 {
                continue;
            }
            let bucket = if days <= 0 {
                "expired"
            } else if days <= 1 {
                "1d"
            } else if days <= 7 {
                "7d"
            } else if days <= 14 {
                "14d"
            } else {
                "30d"
            };
            let dedup_key = format!("cert_alert:{}:{}", cert.alias, bucket);
            if self.db.get_setting(&dedup_key).ok().flatten().as_deref() == Some(today.as_str()) {
                continue;
            }
            // The next start sends the rest: only certificates marked below count as alerted.
            if *shutdown_rx.borrow() {
                return;
            }
            let _ = self.db.set_setting(&dedup_key, &today);
            let severity = if days <= 7 { "CRITICAL" } else { "WARN" };
            let summary = if days <= 0 {
                format!("Certificate '{}' has EXPIRED ({} days)", cert.alias, days)
            } else {
                format!("Certificate '{}' expires in {} day(s)", cert.alias, days)
            };
            self.emit_alert(
                "CERTIFICATE_EXPIRING",
                severity,
                &summary,
                serde_json::json!({
                    "alias": cert.alias,
                    "kind": cert.kind,
                    "subject": cert.subject,
                    "days_remaining": days,
                    "not_after": cert.not_after,
                }),
            )
            .await;
        }
    }
}

/// Whether an exact-wire retry can never work, unlike when the storage is down for a while.
fn evidence_is_unusable(err: &str) -> bool {
    let low = err.to_ascii_lowercase();
    !low.contains(nordgrid_core::vault::STORAGE_DOWN)
        && ["missing in vault", "missing original", "no worm vault", "integrity failure", "hash mismatch", "fail-closed"].iter().any(|s| low.contains(s))
}

/// Returns true only for transient transport/5xx/rate-limit errors that are safe to retry automatically.
/// Never auto-retries cryptographic/auth/MDN-MIC/EERP verification rejections!
pub fn is_transient_outbound_failure(rec: &MessageRecord) -> bool {
    let status = rec.receipt_status.as_deref().unwrap_or("");
    // Pure HTTP transport / 408 / 429 / 5xx failures are always transient regardless of proxy HTML body text.
    if matches!(
        status,
        "TRANSPORT_ERROR"
            | "HTTP_408"
            | "HTTP_429"
            | "HTTP_500"
            | "HTTP_502"
            | "HTTP_503"
            | "HTTP_504"
    ) {
        return true;
    }
    if !matches!(status, "SFTP_ERROR" | "OFTP2_ERROR") {
        return false;
    }
    let err_lower = rec.error_message.as_deref().unwrap_or("").to_ascii_lowercase();
    for non_retryable in [
        "authentication rejected",
        "invalid password",
        "retry=n",
        "esid 03",
        "esid 04",
        "sfna 10",
        "sfna 13",
        "sfna 15",
        "sfna 17",
        "sfna 18",
        "sfna 20",
        "sfna 21",
        "efna 18",
        "efna 21",
        "efna 22",
        "efna 23",
        "nerp",
        "host-key",
        "unknown key",
        "unknown server key",
        "integrity failure",
        "hash mismatch",
        "fail-closed",
        "not found",
        "missing ",
        "has neither ssh",
        "signature",
        "mic mismatch",
        "digest mismatch",
        "downgrade",
    ] {
        if err_lower.contains(non_retryable) {
            return false;
        }
    }
    true
}

#[derive(Debug)]
pub enum WebhookResolveError {
    /// Policy/SSRF violation or syntactically invalid URL (non-retryable).
    Blocked(String),
    /// Temporary DNS/network resolution failure (retryable).
    DnsTransient(String),
}

impl std::fmt::Display for WebhookResolveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WebhookResolveError::Blocked(s) | WebhookResolveError::DnsTransient(s) => write!(f, "{}", s),
        }
    }
}

fn is_always_blocked_ip(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct[0] == 0 // 0.0.0.0/8 ("this host", routes to loopback on Linux!)
                || v4.is_link_local() // 169.254.0.0/16 (AWS/GCP/Azure IMDS)
                || v4 == Ipv4Addr::new(100, 100, 100, 200) // Alibaba Cloud IMDS
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) // AWS IPv6 IMDS fd00:ec2::254
        }
    }
}

fn is_private_or_loopback(ip: IpAddr) -> bool {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00
        }
    }
}

/// Validates a production Corner-4 or Alert webhook URL statically.
/// Always blocks non-HTTP(S), embedded credentials, `0.0.0.0/8`, and cloud metadata/link-local addresses.
/// Blocks private/loopback addresses unless `allow_private` is explicitly enabled for LAN/VPN ERPs.
pub fn validate_production_webhook_url(raw_url: &str, allow_private: bool) -> Result<()> {
    let url = raw_url.trim();
    let parsed = reqwest::Url::parse(url).map_err(|e| anyhow!("invalid webhook URL: {}", e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        anyhow::bail!("webhook URL must use http:// or https://");
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        anyhow::bail!("webhook URL must not contain embedded credentials");
    }
    let Some(host_raw) = parsed.host_str() else {
        anyhow::bail!("webhook URL is missing a hostname");
    };
    let host_unbracketed = host_raw.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        if is_always_blocked_ip(ip) {
            anyhow::bail!("webhook URL IP '{}' is blocked (link-local/metadata/0.0.0.0/8)", ip);
        }
        if !allow_private && is_private_or_loopback(ip) {
            anyhow::bail!(
                "webhook URL IP '{}' is private/loopback (enable allow_private_webhooks for internal LAN/VPN ERP targets)",
                ip
            );
        }
    } else {
        let clean = host_unbracketed.trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() || clean == "metadata.google.internal" || clean == "metadata" {
            anyhow::bail!("webhook URL host '{}' is blocked by SSRF protection", host_raw);
        }
        if !allow_private && (clean == "localhost" || clean.ends_with(".localhost")) {
            anyhow::bail!(
                "webhook URL host '{}' is loopback (enable allow_private_webhooks for local/LAN ERP targets)",
                host_raw
            );
        }
    }
    Ok(())
}

const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(20);
/// A connection that breaks because the receiver closed it breaks within one round trip. Later the receiver may have
/// been working on the document.
const WEBHOOK_SECOND_TRY: Duration = Duration::from_millis(500);
/// Most receivers close idle connections after one second or more. Let go before they do.
const WEBHOOK_MAX_IDLE: Duration = Duration::from_millis(500);
/// A connection is replaced after this time, so changed certificates and root certificates count soon.
const WEBHOOK_MAX_AGE: Duration = Duration::from_secs(60);
const MAX_IDLE_WEBHOOKS: usize = 64;
/// How long a receiver gets only new connections after a used one went wrong. Long, because a receiver that reads a
/// document and then breaks the connection gets it once too often when the connection was a used one.
const WEBHOOK_NOT_KEPT: Duration = Duration::from_secs(3600);

/// A webhook receiver whose addresses have all been checked.
struct WebhookTarget {
    /// Scheme, host and port.
    origin: String,
    host: String,
    addrs: Vec<SocketAddr>,
}

impl PartialEq for WebhookTarget {
    /// The order of the addresses does not matter, load balancers change it with every lookup.
    fn eq(&self, other: &Self) -> bool {
        let sorted = |t: &Self| {
            let mut addrs = t.addrs.clone();
            addrs.sort();
            addrs
        };
        self.origin == other.origin && sorted(self) == sorted(other)
    }
}

impl WebhookTarget {
    /// A `reqwest::Client` that connects ONLY to the checked addresses, so DNS rebinding TOCTOU cannot occur.
    fn client(&self, timeout: Duration) -> std::result::Result<reqwest::Client, WebhookResolveError> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(timeout.min(Duration::from_secs(15)))
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none());
        if self.host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(&self.host, &self.addrs);
        }
        builder
            .build()
            .map_err(|e| WebhookResolveError::DnsTransient(format!("build HTTP client: {}", e)))
    }
}

/// A client that only one delivery uses at a time, so it holds one connection.
struct WebhookConnection {
    target: WebhookTarget,
    client: reqwest::Client,
    made: Instant,
    idle_since: Instant,
    used: bool,
}

impl WebhookConnection {
    fn is_fresh(&self) -> bool {
        self.idle_since.elapsed() < WEBHOOK_MAX_IDLE && self.made.elapsed() < WEBHOOK_MAX_AGE
    }
}

#[derive(Default)]
struct WebhookConnections {
    idle: Vec<WebhookConnection>,
    /// Receivers by origin, and since when their connections are not kept.
    not_kept: BTreeMap<String, Instant>,
}

impl WebhookConnections {
    fn take(&mut self, target: &WebhookTarget) -> Option<WebhookConnection> {
        self.idle.retain(WebhookConnection::is_fresh);
        let i = self.idle.iter().position(|w| w.target == *target)?;
        Some(self.idle.remove(i))
    }

    fn keep(&mut self, mut webhook: WebhookConnection) {
        self.not_kept.retain(|_, since| since.elapsed() < WEBHOOK_NOT_KEPT);
        if self.idle.len() < MAX_IDLE_WEBHOOKS && !self.not_kept.contains_key(&webhook.target.origin) {
            webhook.used = true;
            webhook.idle_since = Instant::now();
            self.idle.push(webhook);
        }
    }

    fn stop_keeping(&mut self, target: &WebhookTarget) {
        self.idle.retain(|w| w.target.origin != target.origin);
        self.not_kept.insert(target.origin.clone(), Instant::now());
    }
}

/// Validates webhook URL, resolves DNS once (stripping IPv6 brackets), validates ALL returned IPs
/// and rejects empty resolution.
async fn resolve_webhook_target(raw_url: &str, allow_private: bool) -> std::result::Result<WebhookTarget, WebhookResolveError> {
    validate_production_webhook_url(raw_url, allow_private)
        .map_err(|e| WebhookResolveError::Blocked(e.to_string()))?;
    let parsed = reqwest::Url::parse(raw_url.trim())
        .map_err(|e| WebhookResolveError::Blocked(e.to_string()))?;
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| WebhookResolveError::Blocked("missing webhook host".into()))?;
    let host_unbracketed = host_raw.trim_start_matches('[').trim_end_matches(']');
    let port = parsed.port_or_known_default().unwrap_or(80);

    let validated_addrs: Vec<SocketAddr> = if let Ok(ip) = host_unbracketed.parse::<IpAddr>() {
        if is_always_blocked_ip(ip) {
            return Err(WebhookResolveError::Blocked(format!("blocked IP {}", ip)));
        }
        if !allow_private && is_private_or_loopback(ip) {
            return Err(WebhookResolveError::Blocked(format!("private/loopback IP {}", ip)));
        }
        vec![SocketAddr::new(ip, port)]
    } else {
        let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host_unbracketed, port))
            .await
            .map_err(|e| {
                WebhookResolveError::DnsTransient(format!(
                    "DNS lookup failed for '{}': {}",
                    host_unbracketed, e
                ))
            })?
            .collect();
        if resolved.is_empty() {
            return Err(WebhookResolveError::DnsTransient(format!(
                "DNS lookup returned zero addresses for '{}'",
                host_unbracketed
            )));
        }
        for addr in &resolved {
            if is_always_blocked_ip(addr.ip()) {
                return Err(WebhookResolveError::Blocked(format!(
                    "webhook host '{}' resolved to blocked link-local/metadata IP {}",
                    host_unbracketed,
                    addr.ip()
                )));
            }
            if !allow_private && is_private_or_loopback(addr.ip()) {
                return Err(WebhookResolveError::Blocked(format!(
                    "webhook host '{}' resolved to private/loopback IP {}",
                    host_unbracketed,
                    addr.ip()
                )));
            }
        }
        resolved
    };

    Ok(WebhookTarget { origin: parsed.origin().ascii_serialization(), host: host_unbracketed.to_string(), addrs: validated_addrs })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nordgrid_core::models::DeliverySettings;

    #[test]
    fn a_storage_outage_does_not_end_a_retry() {
        let down = format!("AS2 retry error: AS2 exact-wire retry aborted (fail-closed) for 'x': {}: timeout", nordgrid_core::vault::STORAGE_DOWN);
        assert!(!evidence_is_unusable(&down));
        assert!(evidence_is_unusable("AS2 exact-wire retry aborted (fail-closed): vault evidence integrity failure"));
    }

    #[tokio::test]
    async fn a_hanging_alert_receiver_does_not_hold_up_deliveries_and_every_alert_is_sent_once() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        use axum::{Json, Router, routing::post};

        async fn until(what: &str, done: impl Fn() -> bool) {
            let started = Instant::now();
            while !done() {
                assert!(started.elapsed() < Duration::from_secs(5), "timed out: {what}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-worker-certs-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let cipher = nordgrid_core::secrets::SecretCipher::from_raw_key(&"0123456789abcdef".repeat(4)).unwrap();
        let db = Database::open_with_cipher(&dir.join("nordgrid.sqlite"), Some(cipher)).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let sftp_root = dir.join("sftp");
        let as2 = Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone()).unwrap());
        let sftp = Arc::new(SftpEngine::new(db.clone(), vault.clone(), logs.clone(), sftp_root.clone()).unwrap());
        let oftp2 = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()));
        let worker =
            ProductionWorker::new(db.clone(), vault.clone(), logs, as2, sftp, oftp2, sftp_root, Arc::new(Notify::new()));

        // The alert receiver answers only once `answer` has a permit. The webhook receiver answers at once.
        let alerts = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let answer = Arc::new(tokio::sync::Semaphore::new(0));
        let (seen, gate) = (alerts.clone(), answer.clone());
        let app = Router::new().route("/hook", post(|| async {})).route(
            "/alert",
            post(move |Json(alert): Json<serde_json::Value>| async move {
                seen.lock().unwrap().push(alert["details"]["alias"].as_str().unwrap().to_string());
                gate.acquire().await.unwrap().forget();
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let receiver = tokio::spawn(async move { axum::serve(listener, app).await });

        let settings = DeliverySettings {
            allow_private_webhooks: true,
            alert_webhook_url: Some(format!("{base}/alert")),
            ..Default::default()
        };
        db.set_delivery_settings(&settings).unwrap();
        for (alias, days) in [("a", 5), ("b", 10), ("c", 20), ("later", 90)] {
            db.upsert_certificate(&nordgrid_core::models::CertificateRecord {
                id: alias.into(),
                alias: alias.into(),
                kind: "x509_partner".into(),
                pem_cert: String::new(),
                pem_key: None,
                has_private_key: false,
                subject: String::new(),
                issuer: String::new(),
                serial: String::new(),
                algorithm: String::new(),
                fingerprint_sha256: alias.into(),
                not_before: None,
                not_after: Some(Utc::now() + chrono::Duration::days(days)),
                days_remaining: None,
                created_at: Utc::now(),
            })
            .unwrap();
        }
        let (vault_dir, _) =
            vault.store_capsule(&Uuid::now_v7().to_string(), "AS2", "INBOUND", "<m1>", None, b"UNA", None).unwrap();

        let (stop, stopped) = watch::channel(false);
        let deliveries = tokio::spawn(worker.clone().run_loop(stopped.clone()));
        let certificates = tokio::spawn(worker.clone().watch_certificates(stopped));
        until("first alert", || alerts.lock().unwrap().len() == 1).await;
        let url = format!("{base}/hook");
        db.enqueue_job("CORNER4_WEBHOOK", "m1", None, Some(&url), serde_json::json!({"vault_dir": vault_dir}), 12, 0)
            .unwrap();
        worker.wake();
        until("delivery", || db.job_counts().unwrap().get("SUCCEEDED") == Some(&1)).await;
        assert_eq!(*alerts.lock().unwrap(), ["a"], "alerts go one at a time");

        // A shutdown lets the open alert finish and leaves the others to the next start.
        stop.send(true).unwrap();
        deliveries.await.unwrap();
        assert!(!certificates.is_finished());
        answer.add_permits(1);
        tokio::time::timeout(Duration::from_secs(5), certificates).await.unwrap().unwrap();
        assert_eq!(*alerts.lock().unwrap(), ["a"]);

        answer.add_permits(10);
        for _ in 0..2 {
            let (stop, stopped) = watch::channel(false);
            let certificates = tokio::spawn(worker.clone().watch_certificates(stopped));
            until("all alerts", || alerts.lock().unwrap().len() >= 3).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
            stop.send(true).unwrap();
            certificates.await.unwrap();
            assert_eq!(*alerts.lock().unwrap(), ["a", "b", "c"]);
        }

        receiver.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn production_webhook_ssrf_blocks_metadata_and_zero_net_even_when_allow_private_is_true() {
        assert!(validate_production_webhook_url("https://erp.customer.example/hooks/edi", false).is_ok());
        assert!(validate_production_webhook_url("http://10.0.5.10:8080/edi", false).is_err());
        assert!(validate_production_webhook_url("http://10.0.5.10:8080/edi", true).is_ok());
        assert!(validate_production_webhook_url("http://[::1]:8080/edi", true).is_ok());

        for always_blocked in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/",
            "http://[fe80::1]/hook",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://100.100.100.200/latest/meta-data/",
            "http://0.1.2.3/internal",
            "http://0.0.0.0/",
            "http://metadata.google.internal/",
            "http://user:pass@erp.customer.example/hook",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_production_webhook_url(always_blocked, true).is_err(),
                "must block even with allow_private=true: {}",
                always_blocked
            );
        }
    }

    /// What a webhook receiver does with its connections.
    #[derive(Clone, Copy, PartialEq)]
    enum Receiver {
        KeepsThem,
        /// Closes each one this many milliseconds after its answer, without saying so.
        ClosesAfter(u64),
        /// Leaves the document unread, so it takes it for the start of the next request.
        LeavesDocumentUnread,
        /// Reads the second document of a connection and breaks it this many milliseconds later without an answer.
        BreaksSecond(u64),
    }

    /// Delivers one webhook after each of the `pauses`. Returns how many connections and HTTP requests the receiver
    /// saw, and how many deliveries were recorded with which status.
    async fn deliver_webhooks(receiver: Receiver, pauses: &[u64]) -> (usize, usize, BTreeMap<String, usize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-webhook-connections-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let sftp_root = dir.join("sftp");
        let as2 = Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone()).unwrap());
        let sftp = Arc::new(SftpEngine::new(db.clone(), vault.clone(), logs.clone(), sftp_root.clone()).unwrap());
        let oftp2 = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()));
        let worker = ProductionWorker::new(db.clone(), vault.clone(), logs, as2, sftp, oftp2, sftp_root, Arc::new(Notify::new()));
        db.set_delivery_settings(&DeliverySettings { allow_private_webhooks: true, ..Default::default() }).unwrap();
        let doc = Uuid::now_v7().to_string();
        let (vault_dir, _) = vault.store_capsule(&doc, "AS2", "INBOUND", "<doc@partner>", None, b"UNB+1'", None).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(AtomicUsize::new(0));
        let (seen, seen_reqs) = (connections.clone(), requests.clone());
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                seen.fetch_add(1, Ordering::SeqCst);
                let seen_reqs = seen_reqs.clone();
                tokio::spawn(async move {
                    let mut socket = BufReader::new(socket);
                    for request in 1.. {
                        let (mut first, mut length) = (String::new(), 0);
                        if socket.read_line(&mut first).await.unwrap_or(0) == 0 {
                            return;
                        }
                        loop {
                            let mut line = String::new();
                            if socket.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                                length = n.trim().parse().unwrap();
                            }
                            if line == "\r\n" {
                                break;
                            }
                        }
                        seen_reqs.fetch_add(1, Ordering::SeqCst);
                        if receiver != Receiver::LeavesDocumentUnread {
                            socket.read_exact(&mut vec![0; length]).await.unwrap();
                        }
                        if let Receiver::BreaksSecond(ms) = receiver
                            && request == 2
                        {
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                            return;
                        }
                        let status = if first.starts_with("POST ") { "200 OK" } else { "400 Bad Request" };
                        let answer = format!("HTTP/1.1 {status}\r\ncontent-length: 2\r\n\r\nok");
                        let _ = socket.write_all(answer.as_bytes()).await;
                        if let Receiver::ClosesAfter(ms) = receiver {
                            tokio::time::sleep(Duration::from_millis(ms)).await;
                            return;
                        }
                    }
                });
            }
        });

        for pause in pauses {
            tokio::time::sleep(Duration::from_millis(*pause)).await;
            db.enqueue_job("CORNER4_WEBHOOK", &doc, None, Some(&url), serde_json::json!({ "vault_dir": vault_dir }), 1, 0).unwrap();
            worker.process_due_jobs().await;
        }
        server.abort();
        let mut statuses = BTreeMap::new();
        for d in db.list_deliveries(100).unwrap() {
            *statuses.entry(d.status).or_insert(0) += 1;
        }
        let _ = std::fs::remove_dir_all(&dir);
        (connections.load(Ordering::SeqCst), requests.load(Ordering::SeqCst), statuses)
    }

    fn delivered(n: usize) -> BTreeMap<String, usize> {
        BTreeMap::from([("DELIVERED".to_string(), n)])
    }

    #[tokio::test]
    async fn webhooks_share_a_connection_that_was_not_idle_for_long() {
        assert_eq!(deliver_webhooks(Receiver::KeepsThem, &[0, 0, 100, 600, 0]).await, (2, 5, delivered(5)));
    }

    #[tokio::test]
    async fn a_webhook_does_not_wait_when_the_receiver_closed_the_connection() {
        for ms in [0, 5, 50] {
            assert_eq!(deliver_webhooks(Receiver::ClosesAfter(ms), &[0, 0, 5, 40, 0]).await, (5, 5, delivered(5)));
        }
        // After one break the receiver gets a new connection for every document, so only the second document is sent twice.
        assert_eq!(deliver_webhooks(Receiver::BreaksSecond(0), &[0, 0, 0, 0]).await, (4, 5, delivered(4)));
    }

    #[tokio::test]
    async fn a_receiver_that_leaves_documents_unread_still_gets_the_next_one() {
        assert_eq!(deliver_webhooks(Receiver::LeavesDocumentUnread, &[0, 0, 0]).await, (3, 4, delivered(3)));
    }

    #[tokio::test]
    async fn a_document_the_receiver_may_have_worked_on_is_not_sent_again_at_once() {
        let statuses = BTreeMap::from([("DELIVERED".to_string(), 1), ("FAILED".to_string(), 1)]);
        assert_eq!(deliver_webhooks(Receiver::BreaksSecond(600), &[0, 0]).await, (1, 2, statuses));
    }

    #[test]
    fn a_kept_connection_is_only_for_the_same_checked_addresses() {
        let target = |origin: &str, addrs: &[&str]| WebhookTarget {
            origin: origin.into(),
            host: "erp.example".into(),
            addrs: addrs.iter().map(|a| a.parse().unwrap()).collect(),
        };
        let kept = target("https://erp.example", &["192.0.2.1:443", "192.0.2.2:443"]);
        assert!(kept == target("https://erp.example", &["192.0.2.2:443", "192.0.2.1:443"]));
        assert!(kept != target("https://erp.example", &["192.0.2.1:443"]));
        assert!(kept != target("https://erp.example", &["192.0.2.1:443", "192.0.2.3:443"]));
        assert!(kept != target("http://erp.example:443", &["192.0.2.1:443", "192.0.2.2:443"]));
    }

    #[tokio::test]
    async fn a_result_that_cannot_be_saved_yet_is_saved_later() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target").join(format!("test-worker-full-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let as2 = Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone()).unwrap());
        let sftp = Arc::new(SftpEngine::new(db.clone(), vault.clone(), logs.clone(), dir.join("sftp")).unwrap());
        let oftp2 = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()));
        let worker = ProductionWorker::new(db.clone(), vault.clone(), logs.clone(), as2, sftp, oftp2, dir.join("sftp"), Arc::new(Notify::new()));
        db.set_delivery_settings(&DeliverySettings { allow_private_webhooks: true, ..Default::default() }).unwrap();
        let (vault_dir, _) = vault.store_capsule(&Uuid::now_v7().to_string(), "AS2", "INBOUND", "<m2>", None, b"UNA", None).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hook_url = format!("http://{}/hook", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut s, _)) = listener.accept().await {
                let _ = s.read(&mut [0; 4096]).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok").await;
            }
        });
        let dead_id = db.enqueue_job("UNKNOWN", "m1", None, None, serde_json::json!({}), 1, 0).unwrap().id;
        let ok_id = db.enqueue_job("CORNER4_WEBHOOK", "m2", None, Some(&hook_url), serde_json::json!({"vault_dir": vault_dir}), 1, 0).unwrap().id;

        // Every end of a job is refused, as when the disk is full.
        let disk = rusqlite::Connection::open(dir.join("nordgrid.sqlite")).unwrap();
        disk.execute_batch("CREATE TRIGGER full BEFORE UPDATE ON outbound_jobs WHEN OLD.status = 'RUNNING' BEGIN SELECT RAISE(ABORT, 'full'); END").unwrap();
        let run = tokio::spawn(async move { worker.process_due_jobs().await });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(db.list_jobs(None, 9).unwrap().iter().all(|j| j.status == "RUNNING"));
        disk.execute_batch("DROP TRIGGER full").unwrap();
        tokio::time::timeout(Duration::from_secs(5), run).await.unwrap().unwrap();
        srv.abort();
        let jobs = db.list_jobs(None, 9).unwrap();
        assert_eq!(jobs.iter().find(|j| j.id == dead_id).unwrap().status, "DEAD");
        assert_eq!(jobs.iter().find(|j| j.id == ok_id).unwrap().status, "SUCCEEDED");
        assert_eq!(logs.recent(Some("ERROR"), None, Some("Cannot save the result"), 10).len(), 2, "each failing job logs once");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn production_corner4_webhook_hmac_retry_sftp_stage_and_raw_payload() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        use axum::extract::State;
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::post;
        use axum::{Router, body::Bytes};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-worker-e2e-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();

        let cipher = nordgrid_core::secrets::SecretCipher::from_raw_key(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .unwrap();
        let db = Database::open_with_cipher(&dir.join("nordgrid.sqlite"), Some(cipher)).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let notify = Arc::new(Notify::new());
        let sftp_root = dir.join("sftp");
        let as2 = Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone()).unwrap());
        let sftp = Arc::new(SftpEngine::new(db.clone(), vault.clone(), logs.clone(), sftp_root.clone()).unwrap());
        let oftp2 = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()));
        let worker = ProductionWorker::new(db.clone(), vault.clone(), logs.clone(), as2, sftp, oftp2, sftp_root, notify);

        // Spin up a local ERP webhook receiver that fails first attempt (503) and second attempt (404),
        // then verifies HMAC-SHA256 on attempt 3 (200)
        let attempts = Arc::new(AtomicUsize::new(0));
        let verified_hmac = Arc::new(std::sync::Mutex::new(false));
        let secret = "whsec_live_customer_secret_2026";
        let hook_state = (attempts.clone(), verified_hmac.clone(), secret.to_string());
        let hook_app = Router::new()
            .route(
                "/erp-hook",
                post(
                    |State((att, ver, sec)): State<(Arc<AtomicUsize>, Arc<std::sync::Mutex<bool>>, String)>,
                     headers: HeaderMap,
                     body: Bytes| async move {
                        let n = att.fetch_add(1, Ordering::SeqCst);
                        if n == 0 {
                            return (StatusCode::SERVICE_UNAVAILABLE, "ERP maintenance");
                        }
                        if n == 1 {
                            return (StatusCode::NOT_FOUND, "route deploying");
                        }
                        let expected = format!("sha256={}", hmac_sha256_hex(sec.as_bytes(), &body));
                        let got = headers
                            .get("x-nordgrid-signature-256")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if got == expected {
                            *ver.lock().unwrap() = true;
                            (StatusCode::OK, "accepted")
                        } else {
                            (StatusCode::UNAUTHORIZED, "bad hmac")
                        }
                    },
                ),
            )
            .with_state(hook_state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, hook_app).await;
        });

        // Create dedicated ERP SFTP pickup connection + AS2 partner connection pointing to it!
        let mut erp_sftp = PartnerConnection::new_default("ERP SFTP Pickup".into(), Protocol::Sftp);
        erp_sftp.sftp_username = Some("erp-pickup".into());
        db.upsert_connection(&erp_sftp).unwrap();

        let mut settings = DeliverySettings::default();
        settings.allow_private_webhooks = true;
        settings.default_webhook_url = Some(format!("http://127.0.0.1:{}/erp-hook", port));
        settings.default_webhook_secret = Some(secret.into());
        settings.default_stage_to_sftp_outbound = true;
        settings.default_sftp_outbound_connection_id = Some(erp_sftp.id.clone());
        db.set_delivery_settings(&settings).unwrap();

        let conn = PartnerConnection::new_default("Customer Partner".into(), Protocol::As2);
        db.upsert_connection(&conn).unwrap();

        // Non-UTF-8 ISO-8859-1 Nordic payload (contains ÅÄÖ bytes 0xC5 0xC4 0xD6)
        let raw_payload = b"UNA:+.? '\nUNB+UNOC:3+A+B+261222:2055+1'\nNAD+BY+\xc5\xc4\xd6 AB'\n".to_vec();
        let env_id = Uuid::now_v7().to_string();
        let (vdir, _) = vault
            .store_capsule(&env_id, "AS2", "INBOUND", "<msg-iso@partner>", None, &raw_payload, None)
            .unwrap();
        let rec = MessageRecord {
            id: env_id.clone(),
            protocol: Protocol::As2,
            direction: nordgrid_core::models::Direction::Inbound,
            status: MessageStatus::Received,
            connection_id: Some(conn.id.clone()),
            partner_name: conn.name.clone(),
            message_id: "<msg-iso@partner>".into(),
            sender_id: "PARTNER".into(),
            receiver_id: "LOCAL".into(),
            filename: "ORDER_ISO.edi".into(),
            content_type: "application/EDIFACT".into(),
            payload_size: raw_payload.len() as i64,
            payload_sha256: nordgrid_core::vault::sha256_hex(&raw_payload),
            doc_format: "EDIFACT".into(),
            doc_type: "ORDERS".into(),
            doc_number: "ORD-1".into(),
            control_ref: "1".into(),
            mic_computed: None,
            mic_received: None,
            cipher_used: None,
            digest_used: None,
            signed: true,
            encrypted: true,
            compressed: false,
            receipt_type: Some("MDN-SYNC".into()),
            receipt_status: Some("SENT_PROCESSED".into()),
            vault_dir: Some(vdir.clone()),
            error_message: None,
            headers: BTreeMap::new(),
            metadata: serde_json::json!({}),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        // Atomic single-transaction commit of inbound message + CORNER4_SFTP_STAGE + CORNER4_WEBHOOK jobs!
        let committed_jobs = db
            .commit_inbound_atomically(&rec, &[], &[("RECEIVED", "atomic test commit")], true)
            .unwrap();
        assert_eq!(committed_jobs.len(), 2, "must atomically commit BOTH SFTP stage and webhook jobs");

        // Attempt 1: CORNER4_SFTP_STAGE succeeds immediately; CORNER4_WEBHOOK hits 503 (retried)
        worker.process_due_jobs().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        let jobs1 = db.list_jobs(Some("PENDING"), 10).unwrap();
        assert_eq!(jobs1.len(), 1);
        assert_eq!(jobs1[0].kind, "CORNER4_WEBHOOK");
        assert!(db.requeue_job(&jobs1[0].id).unwrap());

        // Attempt 2: CORNER4_WEBHOOK hits 404 (retried on go-live day!)
        worker.process_due_jobs().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        let jobs2 = db.list_jobs(Some("PENDING"), 10).unwrap();
        assert_eq!(jobs2.len(), 1, "404 must be retried on go-live day, not dead-lettered");
        assert!(db.requeue_job(&jobs2[0].id).unwrap());

        // Attempt 3: CORNER4_WEBHOOK succeeds (200) with verified HMAC!
        worker.process_due_jobs().await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert!(*verified_hmac.lock().unwrap());
        assert_eq!(db.job_counts().unwrap().get("SUCCEEDED"), Some(&2));

        // Verify SFTP /outbound staging landed in the REACHABLE ERP SFTP connection directory with FULL UUID filename
        let deliveries = db.list_deliveries(20).unwrap();
        let staged = deliveries.iter().find(|d| d.channel == "SFTP_OUTBOUND" && d.status == "DELIVERED").unwrap();
        assert!(staged.target.contains(&erp_sftp.id), "must stage under ERP SFTP connection id");
        assert!(staged.target.contains(&env_id), "must include full UUIDv7 to prevent 65s collisions");
        let staged_bytes = std::fs::read(&staged.target).unwrap();
        assert_eq!(staged_bytes, raw_payload);

        // Verify IPv6 literal client pinning works cleanly without bracket DNS error
        assert!(resolve_webhook_target("http://[::1]:8080/hook", true).await.unwrap().client(WEBHOOK_TIMEOUT).is_ok());

        // Verify external SFTP partner inbound files stage into ERP pickup `default_sftp_outbound_connection_id`
        // rather than echoing back into the external SFTP partner's own `/outbound` folder!
        let mut ext_sftp = PartnerConnection::new_default("External SFTP Trading Partner".into(), Protocol::Sftp);
        ext_sftp.sftp_username = Some("partner-upload".into());
        db.upsert_connection(&ext_sftp).unwrap();

        let sftp_env_id = Uuid::now_v7().to_string();
        let (sftp_vdir, _) = vault
            .store_capsule(&sftp_env_id, "SFTP", "INBOUND", "sftp-partner-order-1", None, &raw_payload, None)
            .unwrap();
        let sftp_rec = MessageRecord {
            id: sftp_env_id.clone(),
            protocol: Protocol::Sftp,
            direction: nordgrid_core::models::Direction::Inbound,
            status: MessageStatus::Received,
            connection_id: Some(ext_sftp.id.clone()),
            partner_name: ext_sftp.name.clone(),
            message_id: "sftp-partner-order-1".into(),
            sender_id: "partner-upload".into(),
            receiver_id: "NORDGRID".into(),
            filename: "PARTNER_ORDER.edi".into(),
            content_type: "application/EDIFACT".into(),
            payload_size: raw_payload.len() as i64,
            payload_sha256: nordgrid_core::vault::sha256_hex(&raw_payload),
            doc_format: "EDIFACT".into(),
            doc_type: "ORDERS".into(),
            doc_number: "ORD-SFTP-1".into(),
            control_ref: "2".into(),
            mic_computed: None,
            mic_received: None,
            cipher_used: None,
            digest_used: None,
            signed: false,
            encrypted: true,
            compressed: false,
            receipt_type: Some("SSH-SFTP".into()),
            receipt_status: Some("STORED".into()),
            vault_dir: Some(sftp_vdir),
            error_message: None,
            headers: BTreeMap::new(),
            metadata: serde_json::json!({}),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        db.upsert_message(&sftp_rec).unwrap();
        let sftp_report = worker.redeliver_inbound(sftp_rec);
        assert!(sftp_report.sftp_job_id.is_some(), "redeliver must enqueue durable CORNER4_SFTP_STAGE job");
        worker.process_due_jobs().await;
        let deliveries2 = db.list_deliveries(30).unwrap();
        let erp_staged = deliveries2
            .iter()
            .find(|d| d.message_uuid == sftp_env_id && d.channel == "SFTP_OUTBOUND" && d.status == "DELIVERED")
            .expect("external SFTP inbound must stage into ERP pickup");
        assert!(
            erp_staged.target.contains(&erp_sftp.id) && !erp_staged.target.contains(&ext_sftp.id),
            "external SFTP inbound MUST route to ERP pickup ({}), NOT echo back into partner ({}), got {}",
            erp_sftp.id,
            ext_sftp.id,
            erp_staged.target
        );
        assert_eq!(std::fs::read(&erp_staged.target).unwrap(), raw_payload);

        // Verify queued OFTP2 retry aborts permanently (0 retransmits) if async NERP already finalized `orig`!
        let mut oftp2_conn = PartnerConnection::new_default("OFTP2 NERP Peer".into(), Protocol::Oftp2);
        oftp2_conn.oftp2_host = Some("127.0.0.1".into());
        oftp2_conn.oftp2_port = Some(1); // unreachable port — would fail transport if ever attempted
        db.upsert_connection(&oftp2_conn).unwrap();
        let nerp_msg_id = Uuid::now_v7().to_string();
        let (nerp_vdir, _) = vault
            .store_capsule(&nerp_msg_id, "OFTP2", "OUTBOUND", "oftp2-NERP.EDI-20261222-1200000001", Some(b"WIRE"), b"DATA", None)
            .unwrap();
        let nerp_msg = MessageRecord {
            id: nerp_msg_id.clone(),
            protocol: Protocol::Oftp2,
            direction: nordgrid_core::models::Direction::Outbound,
            status: MessageStatus::Failed,
            connection_id: Some(oftp2_conn.id.clone()),
            partner_name: oftp2_conn.name.clone(),
            message_id: "oftp2-NERP.EDI-20261222-1200000001".into(),
            sender_id: "LOCAL".into(),
            receiver_id: "REMOTE".into(),
            filename: "NERP.EDI".into(),
            content_type: "application/EDIFACT".into(),
            payload_size: 4,
            payload_sha256: nordgrid_core::vault::sha256_hex(b"DATA"),
            doc_format: "RAW".into(),
            doc_type: "FILE".into(),
            doc_number: "-".into(),
            control_ref: "-".into(),
            mic_computed: None,
            mic_received: None,
            cipher_used: None,
            digest_used: None,
            signed: false,
            encrypted: false,
            compressed: false,
            receipt_type: Some("OFTP2-EERP".into()),
            receipt_status: Some("NERP_RECEIVED".into()),
            vault_dir: Some(nerp_vdir.clone()),
            error_message: Some("Partner async NERP: reason 14".into()),
            headers: BTreeMap::new(),
            metadata: serde_json::json!({"sfid_date": "20261222", "sfid_time": "1200000001"}),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        db.upsert_message(&nerp_msg).unwrap();
        let nerp_job = db
            .enqueue_job(
                "OUTBOUND_SEND",
                &nerp_msg_id,
                Some(&oftp2_conn.id),
                None,
                serde_json::json!({
                    "filename": "NERP.EDI",
                    "content_type": "application/EDIFACT",
                    "vault_dir": nerp_vdir,
                    "sfid_date": "20261222",
                    "sfid_time": "1200000001",
                }),
                12,
                0,
            )
            .unwrap();
        let rows_before = db.list_messages(&Default::default()).unwrap().len();
        worker.process_due_jobs().await;
        assert_eq!(
            db.list_messages(&Default::default()).unwrap().len(),
            rows_before,
            "queued OFTP2 retry after NERP_RECEIVED MUST NOT transmit or create any retry row!"
        );
        let dead_nerp_job = db.list_jobs(None, 50).unwrap().into_iter().find(|j| j.id == nerp_job.id).unwrap();
        assert_eq!(dead_nerp_job.status, "DEAD", "queued retry after NERP_RECEIVED must terminate permanently");
        assert!(
            dead_nerp_job
                .last_error
                .as_deref()
                .unwrap_or("")
                .contains("terminal negative partner receipt"),
            "expected terminal negative partner receipt guard error, got {:?}",
            dead_nerp_job.last_error
        );

        // Verify SFTP retry fails closed permanently if vault payload.bin was tampered!
        let sftp_retry_id = Uuid::now_v7().to_string();
        let (sftp_retry_vdir, _) = vault
            .store_capsule(&sftp_retry_id, "SFTP", "OUTBOUND", "sftp-tamper-1", None, b"ORIGINAL_ORDER", None)
            .unwrap();
        let sftp_retry_msg = MessageRecord {
            id: sftp_retry_id.clone(),
            protocol: Protocol::Sftp,
            direction: nordgrid_core::models::Direction::Outbound,
            status: MessageStatus::Failed,
            connection_id: Some(ext_sftp.id.clone()),
            partner_name: ext_sftp.name.clone(),
            message_id: "sftp-tamper-1".into(),
            sender_id: "LOCAL".into(),
            receiver_id: "REMOTE".into(),
            filename: "ORDER.edi".into(),
            content_type: "application/EDIFACT".into(),
            payload_size: 14,
            payload_sha256: nordgrid_core::vault::sha256_hex(b"ORIGINAL_ORDER"),
            doc_format: "RAW".into(),
            doc_type: "FILE".into(),
            doc_number: "-".into(),
            control_ref: "-".into(),
            mic_computed: None,
            mic_received: None,
            cipher_used: None,
            digest_used: None,
            signed: false,
            encrypted: false,
            compressed: false,
            receipt_type: Some("SSH-SFTP".into()),
            receipt_status: Some("SFTP_ERROR".into()),
            vault_dir: Some(sftp_retry_vdir.clone()),
            error_message: Some("connection reset".into()),
            headers: BTreeMap::new(),
            metadata: serde_json::json!({}),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        db.upsert_message(&sftp_retry_msg).unwrap();
        std::fs::write(dir.join("vault").join(&sftp_retry_vdir).join("payload.bin"), b"CORRUPTED").unwrap();
        let tamper_job = db
            .enqueue_job(
                "OUTBOUND_SEND",
                &sftp_retry_id,
                Some(&ext_sftp.id),
                None,
                serde_json::json!({
                    "filename": "ORDER.edi",
                    "content_type": "application/EDIFACT",
                    "vault_dir": sftp_retry_vdir,
                }),
                12,
                0,
            )
            .unwrap();
        worker.process_due_jobs().await;
        let dead_sftp_job = db.list_jobs(None, 50).unwrap().into_iter().find(|j| j.id == tamper_job.id).unwrap();
        assert_eq!(dead_sftp_job.status, "DEAD", "SFTP retry with tampered payload.bin must fail permanently");
        assert!(
            dead_sftp_job
                .last_error
                .as_deref()
                .unwrap_or("")
                .contains("vault payload verification failed"),
            "expected vault payload verification guard error, got {:?}",
            dead_sftp_job.last_error
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn send_interrupted_by_shutdown_is_retried_after_the_restart() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-worker-shutdown-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let as2 = Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone()).unwrap());
        let sftp = SftpEngine::new(db.clone(), vault.clone(), logs.clone(), dir.join("sftp")).unwrap().with_shutdown(shutdown_rx.clone());
        let oftp2 = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()));
        let worker = ProductionWorker::new(db.clone(), vault, logs, as2, Arc::new(sftp), oftp2, dir.join("sftp"), Arc::new(Notify::new()));

        // A partner that takes the connection and then says nothing
        let partner = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut conn = PartnerConnection::new_default("Silent partner".into(), Protocol::Sftp);
        conn.sftp_host = Some("127.0.0.1".into());
        conn.sftp_port = Some(partner.local_addr().unwrap().port());
        conn.sftp_username = Some("silent".into());
        conn.sftp_password = Some("silent-pass".into());
        db.upsert_connection(&conn).unwrap();

        let running = tokio::spawn(worker.clone().run_loop(shutdown_rx));
        // The caller gives up as soon as the send is on its way, like an ERP client that times out
        let _partner_side = tokio::select! {
            _ = worker.send_detached(conn, "big.edi".into(), "application/EDIFACT".into(), b"UNB+A'".to_vec()) => panic!("send ended by itself"),
            accepted = partner.accept() => accepted.unwrap(),
        };
        shutdown_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(12), running).await.expect("shutdown takes too long").unwrap();

        let sent = db.list_messages(&Default::default()).unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].status, MessageStatus::Failed);
        assert!(sent[0].error_message.as_deref().unwrap().contains("shutting down"), "{:?}", sent[0].error_message);
        let jobs = db.list_jobs(None, 10).unwrap();
        assert_eq!(jobs.len(), 1, "the send must be retried after the restart");
        assert_eq!((jobs[0].kind.as_str(), jobs[0].status.as_str()), ("OUTBOUND_SEND", "PENDING"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    const BIG: i64 = 20 << 20;

    /// Starts jobs of `target` until there is no room, and returns how many fitted.
    fn fill(slots: &JobSlots, picked: &mut Vec<RunningJob>, target: &str, bytes: i64) -> usize {
        let before = picked.len();
        while let Some(job) = slots.place(picked, target.into(), bytes) {
            picked.push(job);
        }
        picked.len() - before
    }

    #[test]
    fn receivers_that_hang_leave_room_for_the_others() {
        let mut slots = JobSlots::default();
        assert_eq!(fill(&slots, &mut Vec::new(), "erp", 0), MAX_JOBS_PER_TARGET);

        // Sixty receivers hang and nobody knows yet: another one still gets a place.
        let mut picked = Vec::new();
        for i in 0..60 {
            picked.extend(slots.place(&picked, format!("hangs{i}"), 0));
        }
        assert!(fill(&slots, &mut picked, "erp", 0) >= 1);

        // Once they have failed, any number of them leaves a healthy one all its places, also for large documents.
        for i in 0..200 {
            slots.failing.insert(format!("hangs{i}"));
        }
        let mut picked = Vec::new();
        for i in 0..200 {
            fill(&slots, &mut picked, &format!("hangs{i}"), BIG * (i % 2));
        }
        assert_eq!(picked.len(), JOBS_TO_FAILING.first);
        assert_eq!(fill(&slots, &mut picked, "erp", BIG), MAX_JOBS_PER_TARGET);

        // And busy healthy ones do not keep the failing ones from being tried.
        let mut picked = Vec::new();
        for i in 0..200 {
            fill(&slots, &mut picked, &format!("t{i}"), 0);
        }
        assert_eq!(picked.len(), JOBS.first);
        assert_eq!(fill(&slots, &mut picked, "hangs1", 0), MAX_JOBS_PER_TARGET);
    }

    #[test]
    fn a_busy_receiver_leaves_another_one_all_its_places() {
        let slots = JobSlots::default();
        let mut picked = Vec::new();
        assert_eq!(fill(&slots, &mut picked, "busy", 0), MAX_JOBS_PER_TARGET);
        assert_eq!(fill(&slots, &mut picked, "erp", 0), MAX_JOBS_PER_TARGET);
        assert_eq!(fill(&slots, &mut picked, "third", 0), 1, "further ones get one each");
    }

    #[test]
    fn few_large_documents_are_in_memory_at_once() {
        let slots = JobSlots::default();
        let mut picked = Vec::new();
        for i in 0..50 {
            fill(&slots, &mut picked, &format!("t{i}"), BIG);
        }
        assert_eq!(picked.len(), LARGE_JOBS.first);
        assert_eq!(fill(&slots, &mut picked, "erp", 0), JOBS.more - LARGE_JOBS.first, "small ones still go");
    }

    #[test]
    fn hanging_receivers_with_middle_sized_documents_leave_room_for_another_one() {
        let slots = JobSlots::default();
        let mut picked = Vec::new();
        for i in 0..15 {
            fill(&slots, &mut picked, &format!("hangs{i}"), 500 << 10);
        }
        assert!(fill(&slots, &mut picked, "erp", 500 << 10) >= 1);
        // However many there are, they hold no more than this.
        for i in 0..200 {
            fill(&slots, &mut picked, &format!("t{i}"), 500 << 10);
        }
        assert!(picked.iter().map(|j| j.large_bytes).sum::<usize>() <= LARGE_BYTES.first);
    }

    #[tokio::test]
    async fn slow_jobs_give_up_their_places_but_not_their_memory() {
        let mut slots = JobSlots::default();
        let mut set: JoinSet<bool> = JoinSet::new();
        for i in 0..64 {
            let mut job = slots.place(&[], format!("hangs{i}"), if i < 9 { BIG } else { 0 }).unwrap();
            job.waiting_since -= SLOW_AFTER;
            slots.running.insert(set.spawn(std::future::pending()).id(), job);
        }
        assert!(slots.place(&[], "erp".into(), 0).is_none());
        slots.mark_slow();
        assert_eq!(slots.running.len(), 64, "the slow jobs go on");
        assert!(slots.place(&[], "erp".into(), BIG).is_none());
        assert_eq!(fill(&slots, &mut Vec::new(), "erp", 0), MAX_JOBS_PER_TARGET);
        assert!(slots.place(&[], "hangs1".into(), 0).is_none());

        // An answer makes the receiver a working one again.
        slots.set_failing("hangs1".into(), false);
        assert!(slots.place(&[], "hangs1".into(), 0).is_some());
    }

    #[tokio::test]
    async fn a_slow_receiver_keeps_its_places_while_it_answers() {
        let mut slots = JobSlots::default();
        let mut set: JoinSet<bool> = JoinSet::new();
        let first = set.spawn(async { false }).id();
        for i in 0..MAX_JOBS_PER_TARGET {
            let mut job = slots.place(&[], "erp".into(), 5 << 20).unwrap();
            job.waiting_since -= SLOW_AFTER;
            let id = if i == 0 { first } else { set.spawn(std::future::pending()).id() };
            slots.running.insert(id, job);
        }
        slots.mark_slow();
        slots.finished(set.join_next_with_id().await.unwrap());
        slots.mark_slow();
        assert!(!slots.failing.contains("erp"));

        // Without a further answer it gives them up again.
        for job in slots.running.values_mut() {
            job.waiting_since -= SLOW_AFTER;
        }
        slots.mark_slow();
        assert!(slots.failing.contains("erp"));
    }

    #[test]
    fn jobs_to_one_server_share_their_places() {
        assert_eq!(job_target("https://ERP.example/a?x=1"), job_target("https://erp.example:443/b"));
        assert_ne!(job_target("https://erp.example/a"), job_target("https://erp.example:8443/a"));
        assert_ne!(job_target("sftp://one.example:22"), job_target("sftp://two.example:22"));
        assert_eq!(job_target("0198-connection-id"), "0198-connection-id");
    }

    #[tokio::test]
    async fn a_job_that_panics_gives_its_place_back_and_a_success_clears_a_failure() {
        let mut slots = JobSlots::default();
        let mut set: JoinSet<bool> = JoinSet::new();
        for step in 0..2 {
            let id = set.spawn(async move { if step == 0 { panic!("job") } else { false } }).id();
            slots.running.insert(id, slots.place(&[], "erp".into(), 0).unwrap());
            slots.finished(set.join_next_with_id().await.unwrap());
            assert!(slots.running.is_empty());
            assert_eq!(slots.failing.contains("erp"), step == 0);
        }
    }

    #[tokio::test]
    async fn a_hanging_receiver_does_not_hold_up_another_one() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-worker-hang-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let cipher = nordgrid_core::secrets::SecretCipher::from_raw_key(&"0123456789abcdef".repeat(4)).unwrap();
        let db = Database::open_with_cipher(&dir.join("nordgrid.sqlite"), Some(cipher)).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let sftp_root = dir.join("sftp");
        let as2 = Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone()).unwrap());
        let sftp = Arc::new(SftpEngine::new(db.clone(), vault.clone(), logs.clone(), sftp_root.clone()).unwrap());
        let oftp2 = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()));
        let worker =
            ProductionWorker::new(db.clone(), vault.clone(), logs, as2, sftp, oftp2, sftp_root, Arc::new(Notify::new()));
        let settings = DeliverySettings { allow_private_webhooks: true, ..Default::default() };
        db.set_delivery_settings(&settings).unwrap();
        let (vault_dir, _) = vault.store_capsule(&Uuid::now_v7().to_string(), "AS2", "INBOUND", "<m1>", None, b"UNA", None).unwrap();
        let put = |port: u16| {
            let url = format!("http://127.0.0.1:{port}/hook");
            db.enqueue_job("CORNER4_WEBHOOK", "m1", None, Some(&url), serde_json::json!({"vault_dir": vault_dir}), 12, 0)
                .unwrap();
        };

        // One receiver accepts and never answers, the other answers at once.
        let hanging = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for _ in 0..40 {
            put(hanging.local_addr().unwrap().port());
        }
        let open = Arc::new(AtomicUsize::new(0));
        let accepted = open.clone();
        let hanging_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = hanging.accept().await {
                held.push(s);
                accepted.fetch_add(1, Ordering::SeqCst);
            }
        });
        let healthy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for _ in 0..20 {
            put(healthy.local_addr().unwrap().port());
        }
        let healthy_task = tokio::spawn(async move {
            while let Ok((mut s, _)) = healthy.accept().await {
                tokio::spawn(async move {
                    // The answer may not come before the request.
                    let _ = s.read(&mut [0; 4096]).await;
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").await;
                    tokio::io::copy(&mut s, &mut tokio::io::sink()).await
                });
            }
        });

        let (stop, stopped) = watch::channel(false);
        let loop_task = tokio::spawn(worker.run_loop(stopped));
        let started = Instant::now();
        while db.job_counts().unwrap().get("SUCCEEDED") != Some(&20) || open.load(Ordering::SeqCst) < MAX_JOBS_PER_TARGET {
            assert!(started.elapsed() < Duration::from_secs(10), "{:?} open={}", db.job_counts().unwrap(), open.load(Ordering::SeqCst));
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(open.load(Ordering::SeqCst), MAX_JOBS_PER_TARGET);
        assert_eq!(db.job_counts().unwrap().get("RUNNING"), Some(&(MAX_JOBS_PER_TARGET as i64)));

        // Killed in the middle: the next start tries the interrupted jobs again.
        drop(stop);
        loop_task.abort();
        let _ = loop_task.await;
        hanging_task.abort();
        healthy_task.abort();
        assert_eq!(db.recover_stuck_running_jobs().unwrap(), MAX_JOBS_PER_TARGET);
        assert_eq!(db.job_counts().unwrap().get("PENDING"), Some(&40));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn outbound_send_without_a_free_place_retries_immediately_and_puts_job_back() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("test-worker-places-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("nordgrid.sqlite")).unwrap();
        let vault = WormVault::new(dir.join("vault")).unwrap();
        let logs = LogHub::new(dir.join("logs")).unwrap();
        let sftp_root = dir.join("sftp");
        let as2 = Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone()).unwrap());
        let sftp = Arc::new(SftpEngine::new(db.clone(), vault.clone(), logs.clone(), sftp_root.clone()).unwrap());
        let oftp2 = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()));
        let worker =
            ProductionWorker::new(db.clone(), vault.clone(), logs, as2, sftp.clone(), oftp2, sftp_root, Arc::new(Notify::new()));

        let mut conn = PartnerConnection::new_default("FullSftp".into(), Protocol::Sftp);
        conn.sftp_host = Some("127.0.0.1".into());
        conn.sftp_port = Some(9);
        conn.sftp_username = Some("user".into());
        conn.sftp_password = Some("pass".into());
        db.upsert_connection(&conn).unwrap();

        // Occupy the partner's single learned place.
        let mut open = sftp.places.place_for_job("127.0.0.1:9").await.unwrap();
        open.logged_in();
        let mut refused = sftp.places.place_for_job("127.0.0.1:9").await.unwrap();
        refused.refused(nordgrid_core::places::Refused("full".into()));
        drop(refused);

        // Retry job with no free place is put back without losing an attempt and before vault read.
        let orig_id = Uuid::now_v7().to_string();
        let orig: MessageRecord = serde_json::from_value(serde_json::json!({
            "id": orig_id, "protocol": "SFTP", "direction": "OUTBOUND", "status": "FAILED",
            "connection_id": conn.id, "partner_name": "FullSftp", "message_id": "<full-1>",
            "sender_id": "S", "receiver_id": "R", "filename": "a.edi", "content_type": "application/EDIFACT",
            "payload_size": 3, "payload_sha256": "missing-on-purpose", "doc_format": "EDIFACT",
            "doc_type": "ORDERS", "doc_number": "1", "control_ref": "1", "signed": false,
            "encrypted": false, "compressed": false, "receipt_status": "SFTP_ERROR",
            "vault_dir": "does/not/exist", "headers": {}, "metadata": {},
            "created_at": Utc::now().to_rfc3339(), "updated_at": Utc::now().to_rfc3339(),
        }))
        .unwrap();
        db.upsert_message(&orig).unwrap();
        let job = db.enqueue(&PendingJobSpec::retry_send(&orig, &conn, 0)).unwrap();
        worker.process_due_jobs().await;
        let after = db.list_jobs(None, 10).unwrap().into_iter().find(|j| j.id == job.id).unwrap();
        assert_eq!((after.status.as_str(), after.attempts), ("PENDING", 0));

        // Shutdown stops places so a new send fails at once with NO_FREE_PLACE and schedules retry with 0s delay.
        let (stop, stopped) = watch::channel(false);
        let loop_task = tokio::spawn(worker.clone().run_loop(stopped));
        stop.send(true).unwrap();
        loop_task.await.unwrap();
        let before_send = Utc::now();
        let rec = worker.send_and_schedule_retry(&conn, "b.edi", "application/EDIFACT", b"UNB+1'").await.unwrap();
        assert_eq!(rec.status, MessageStatus::Failed);
        assert!(rec.error_message.as_deref().unwrap_or("").contains(NO_FREE_PLACE), "{:?}", rec.error_message);
        let sched = db.list_jobs(None, 10).unwrap().into_iter().find(|j| j.message_uuid == rec.id).unwrap();
        assert!(sched.next_attempt_at <= before_send + chrono::Duration::seconds(3), "expected immediate retry, got {}", sched.next_attempt_at);

        drop(open);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

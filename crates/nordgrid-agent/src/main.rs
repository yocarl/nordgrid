//! Runs next to a NORDGRID gateway and keeps it converged with the control plane.
//! It only makes outbound HTTPS calls, so tenant servers need no management port open.
//! If the control plane is unreachable the gateway keeps running unchanged.

mod host;

use anyhow::{Context, Result, bail};
use nordgrid_agent::archive::{self, Sealed, VaultBatch};
use nordgrid_agent::watch::Watch;
use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use futures::StreamExt;
use host::*;
use nordgrid_core::fleet::*;
use rand::RngCore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::AsyncWriteExt;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::task::JoinSet;

const VERSION: &str = nordgrid_core::fleet::VERSION;
const SEGMENT_CAP: u64 = 256 * 1024 * 1024;
/// How many backup files a restore fetches at a time, and how many bytes of them may wait on disk.
const AT_ONCE: usize = 16;
const AHEAD_CAP: u64 = 4 * SEGMENT_CAP;
/// Unit of the waits between attempts to fetch a backup file.
const RETRY: Duration = Duration::from_millis(if cfg!(test) { 5 } else { 1000 });

#[derive(Parser)]
#[command(name = "nordgrid-agent", version, about = "NORDGRID tenant agent")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Register this server with the control plane (run by the installer)
    Enroll {
        #[arg(long)]
        control: String,
        #[arg(long, env = "NORDGRID_ENROLL_TOKEN")]
        token: String,
        /// Recovery key of an existing managed gateway, needed to restore it onto this server
        #[arg(long, env = "NORDGRID_RECOVERY_KEY")]
        recovery_key: Option<String>,
    },
    /// Run the agent (started by systemd)
    Run,
    /// Restore an export into an empty directory, for self-hosting without the control plane
    Restore {
        /// Export file downloaded from the portal
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, env = "NORDGRID_RECOVERY_KEY")]
        recovery_key: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    match Cli::parse().cmd {
        Cmd::Enroll { control, token, recovery_key } => enroll(control, token, recovery_key).await,
        Cmd::Run => Agent::new(Identity::load()?, State::load())?.run().await,
        Cmd::Restore { manifest, data_dir, recovery_key } => {
            if data_dir.exists() && fs::read_dir(&data_dir)?.next().is_some() {
                bail!("{} is not empty", data_dir.display());
            }
            let m: RestoreManifest = serde_json::from_slice(&fs::read(&manifest)?)?;
            let work = data_dir.with_extension("download");
            fs::create_dir_all(&work)?;
            let res = download_and_unpack(&http()?, &m, &work, &data_dir, &recovery_key, false).await;
            let _ = fs::remove_dir_all(&work);
            res?;
            println!("Restored {} into {}.", m.tenant_slug, data_dir.display());
            println!("Start the gateway with NORDGRID_MASTER_KEY set to the same recovery key.");
            Ok(())
        }
    }
}

fn client() -> reqwest::ClientBuilder {
    reqwest::Client::builder().connect_timeout(Duration::from_secs(10)).user_agent(format!("nordgrid-agent/{VERSION}"))
}

fn http() -> Result<reqwest::Client> {
    Ok(client().read_timeout(Duration::from_secs(60)).build()?)
}

/// New documents are backed up this often.
const DOCUMENTS_EVERY: Duration = Duration::from_secs(30);
/// A drain waits for an archive file larger than this, which would otherwise be sent again while the gateway is stopped.
const GIVE_WAY_CAP: u64 = 16 * 1024 * 1024;

/// How long an upload may stand still. The system takes up to about 4 MB at once and sends it on its own,
/// which looks like standing still, so there is time for that at 512 kbit/s.
fn stall_limit(size: u64) -> Duration {
    Duration::from_secs(60 + size.min(4 << 20) / 64_000)
}

/// The limit after a try in which nothing moved, so that silent storage does not hold up a stop for a move longer.
const STALL_AGAIN: Duration = Duration::from_secs(45);

/// Nothing has moved to the backup storage for this many seconds.
#[derive(Debug)]
struct Stalled(u64);

impl std::fmt::Display for Stalled {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "nothing has moved to the backup storage for {} s", self.0)
    }
}

impl std::error::Error for Stalled {}

/// Sends a file for as long as it takes, but gives up when nothing has moved for `limit`.
async fn put_file(http: &reqwest::Client, grant: &UploadGrant, path: &Path, size: u64, limit: Duration) -> Result<()> {
    let file = tokio::fs::File::open(path).await?;
    let moved = Arc::new(Mutex::new(Instant::now()));
    let body = futures::stream::try_unfold((file, moved.clone()), |(mut file, moved)| async move {
        let mut b = vec![0u8; 64 * 1024];
        let n = tokio::io::AsyncReadExt::read(&mut file, &mut b).await?;
        b.truncate(n);
        *moved.lock().unwrap() = Instant::now();
        Ok::<_, std::io::Error>((n > 0).then_some((b, (file, moved))))
    });
    let mut put = http.put(&grant.url).header("Content-Length", size).body(reqwest::Body::wrap_stream(body));
    for (k, v) in &grant.headers {
        put = put.header(k, v);
    }
    let send = async {
        let resp = put.send().await.map_err(|e| e.without_url()).context("send to backup storage")?;
        if !resp.status().is_success() {
            let (st, body) = (resp.status(), resp.text().await.unwrap_or_default());
            bail!("backup storage answered {st}: {}", body.chars().take(300).collect::<String>());
        }
        Ok(())
    };
    let stalled = async {
        loop {
            let still = moved.lock().unwrap().elapsed();
            if still >= limit {
                return;
            }
            tokio::time::sleep(limit - still).await;
        }
    };
    tokio::select! {
        r = send => r,
        _ = stalled => Err(Stalled(limit.as_secs()).into()),
    }
}

fn random_hex() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

async fn enroll(control: String, token: String, recovery_key: Option<String>) -> Result<()> {
    let control = control.trim_end_matches('/').to_string();
    let recovery_key = recovery_key.map(|k| k.trim().to_string()).filter(|k| !k.is_empty());
    if let Some(k) = &recovery_key {
        if k.len() < 32 {
            bail!("the recovery key must be at least 32 characters");
        }
    }
    if env_path().exists() || Path::new(ETC).join("agent.json").exists() {
        bail!("this server is already enrolled; remove {ETC} only if you intend to start over");
    }
    let req = EnrollRequest {
        token,
        hostname: fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string(),
        arch: std::env::consts::ARCH.into(),
        os: os_name(),
        agent_version: VERSION.into(),
        has_recovery_key: recovery_key.is_some(),
    };
    let resp = http()?.post(format!("{control}/agent/v1/enroll")).json(&req).send().await.context("contact the control plane")?;
    let r: EnrollResponse = read_json(resp).await?;
    let generated = r.recovery_key.is_none() && recovery_key.is_none();
    let key = r.recovery_key.clone().or(recovery_key).unwrap_or_else(random_hex);

    fs::create_dir_all(ETC)?;
    let public = r.config.as2_hosts.first().map(|h| format!("https://{h}")).unwrap_or_default();
    let env = format!(
        "# Written by nordgrid-agent. Holds secrets; keep it readable by root only.\n\
         NORDGRID_PRODUCTION=true\nNORDGRID_DATA_DIR={DATA}\n\
         NORDGRID_HTTP_ADDR=127.0.0.1:8080\nNORDGRID_AS2_ADDR=127.0.0.1:10080\n\
         NORDGRID_SFTP_ADDR=0.0.0.0:2222\nNORDGRID_OFTP2_ADDR=0.0.0.0:6619\n\
         NORDGRID_TRUST_PROXY=true\nNORDGRID_PUBLIC_URL={public}\n\
         NORDGRID_API_TOKEN={}\nNORDGRID_MASTER_KEY={key}\n\
         NORDGRID_SSO_TENANT={}\nNORDGRID_SSO_SECRET={}\n",
        random_hex(),
        r.tenant_id,
        r.sso_secret
    );
    write_private(&env_path(), env.as_bytes())?;
    for (k, v) in gateway_settings(&r.config) {
        set_env(k, &v)?;
    }
    fs::create_dir_all(STATE)?;
    State { standby: r.restore_required, ..Default::default() }.save()?;
    Identity {
        control_url: control,
        tenant_id: r.tenant_id,
        tenant_slug: r.tenant_slug.clone(),
        machine_id: r.machine_id,
        agent_secret: r.agent_secret,
    }
    .save()?;
    println!("Enrolled as {}.", r.tenant_slug);
    if generated {
        println!("\n  RECOVERY KEY: {key}\n");
        println!("  Store it in your password manager now. It encrypts your keys and backups,");
        println!("  NORDGRID does not have a copy, and backups cannot be restored without it.\n");
    }
    Ok(())
}

fn os_name() -> String {
    fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_string())))
        .unwrap_or_else(|| "Linux".into())
}

async fn read_json<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    let body = resp.bytes().await?;
    if !status.is_success() {
        let msg = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["error"].as_str().map(String::from))
            .unwrap_or_else(|| String::from_utf8_lossy(&body).chars().take(300).collect());
        bail!("control plane answered {status}: {msg}");
    }
    serde_json::from_slice(&body).context("unexpected answer from the control plane")
}

/// Survives agent restarts, for example the one at the end of an upgrade.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    standby: bool,
    vault_cursor: Option<SystemTime>,
    fingerprint: Option<u64>,
    last_snapshot_at: Option<DateTime<Utc>>,
    last_vault_sync_at: Option<DateTime<Utc>>,
    last_verified_at: Option<DateTime<Utc>>,
    updates_due: Option<DateTime<Utc>>,
    /// Finished jobs the control plane has not acknowledged yet.
    reports: Vec<JobReport>,
}

impl State {
    fn path() -> PathBuf {
        Path::new(STATE).join("state.json")
    }
    fn load() -> Self {
        fs::read(Self::path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
    fn save(&self) -> Result<()> {
        write_private(&Self::path(), &serde_json::to_vec(self)?)
    }
}

struct Agent {
    id: Identity,
    http: reqwest::Client,
    /// Without a read timeout: that one also counts the time spent sending, and would stop every long upload.
    uploads: reqwest::Client,
    state: Mutex<State>,
    config: Mutex<DesiredConfig>,
    running: Mutex<Option<JobReport>>,
    seen: Mutex<Vec<String>>,
    backup_error: Mutex<Option<String>>,
    config_error: Mutex<Option<String>>,
    vault_bytes: Mutex<u64>,
    host: Mutex<Option<HostReport>>,
    /// Held by anything that stops the gateway or reads its files as a set. Never while a backup is sent.
    ops: AsyncMutex<()>,
    /// One backup at a time, also while it is sent. Whoever needs both locks takes this one first.
    backup: AsyncMutex<()>,
    /// True while a drain waits for `backup`.
    give_way: tokio::sync::watch::Sender<bool>,
}

impl Agent {
    fn new(id: Identity, state: State) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            id,
            http: http()?,
            uploads: client().build()?,
            seen: Mutex::new(state.reports.iter().map(|r| r.id.clone()).collect()),
            state: Mutex::new(state),
            config: Default::default(),
            running: Default::default(),
            backup_error: Default::default(),
            config_error: Default::default(),
            vault_bytes: Default::default(),
            host: Default::default(),
            ops: Default::default(),
            backup: Default::default(),
            give_way: tokio::sync::watch::Sender::new(false),
        }))
    }

    fn update(&self, f: impl FnOnce(&mut State)) {
        let mut s = self.state.lock().unwrap();
        f(&mut s);
        if let Err(e) = s.save() {
            tracing::error!("cannot save agent state: {e:#}");
        }
    }

    fn standby(&self) -> bool {
        self.state.lock().unwrap().standby
    }

    async fn api<T: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<T> {
        let resp = self
            .http
            .post(format!("{}/agent/v1/{path}", self.id.control_url))
            .bearer_auth(&self.id.agent_secret)
            .timeout(Duration::from_secs(20))
            .json(body)
            .send()
            .await?;
        read_json(resp).await
    }

    async fn run(self: Arc<Self>) -> Result<()> {
        tracing::info!("agent {VERSION} for {} started", self.id.tenant_slug);
        // What an agent that was stopped in the middle left behind. It can be as large as the data.
        for dir in [Path::new(STATE).join("work"), Path::new(CACHE).join("snapshot"), Path::new(CACHE).join("verify")] {
            let _ = fs::remove_dir_all(dir);
        }
        let (tx, mut rx) = mpsc::unbounded_channel::<AgentJob>();
        let worker = self.clone();
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                worker.execute(job).await;
            }
        });
        let backups = self.clone();
        tokio::spawn(async move { backups.backup_loop().await });
        let watch = self.clone();
        tokio::spawn(async move { watch.watch_loop().await });

        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = term.recv() => return Ok(()),
                _ = tick.tick() => {}
            }
            // Keep the gateway up, or down in standby, without the control plane's help. The lock is held all
            // the way, so an operation that stops the gateway cannot have it started again behind its back.
            if let Ok(_guard) = self.ops.try_lock() {
                let (standby, active) = (self.standby(), service_active("nordgrid").await);
                if standby == active {
                    tracing::warn!("gateway is {}; {} it", if active { "running in standby" } else { "not running" }, if active { "stopping" } else { "starting" });
                    if let Err(e) = if active { stop_gateway().await } else { start_gateway().await } {
                        tracing::error!("{e:#}");
                    }
                }
            }
            if let Err(e) = self.heartbeat(&tx).await {
                tracing::warn!("heartbeat failed: {e:#}");
            }
        }
    }

    async fn summary(&self) -> Result<GatewaySummary> {
        let token = read_env("NORDGRID_API_TOKEN")?;
        let r = self
            .http
            .get(format!("{GATEWAY_URL}/api/fleet/summary"))
            .bearer_auth(token)
            .timeout(Duration::from_secs(8))
            .send()
            .await?
            .error_for_status()?;
        Ok(serde_json::from_slice(&r.bytes().await?)?)
    }

    async fn heartbeat(&self, tx: &mpsc::UnboundedSender<AgentJob>) -> Result<()> {
        let m = metrics();
        // Running first: a job that finishes in between is then listed twice instead of not at all.
        let running = self.running.lock().unwrap().clone();
        let s = self.state.lock().unwrap().clone();
        let mut jobs = s.reports.clone();
        jobs.extend(running);
        let summary = if s.standby { None } else { self.summary().await.ok() };
        let hb = Heartbeat {
            agent_version: VERSION.into(),
            gateway_active: service_active("nordgrid").await,
            summary,
            disk_total: m.disk_total,
            disk_free: m.disk_free,
            mem_total: m.mem_total,
            mem_available: m.mem_available,
            load1: m.load1,
            vault_bytes: *self.vault_bytes.lock().unwrap(),
            last_snapshot_at: s.last_snapshot_at,
            last_vault_sync_at: s.last_vault_sync_at,
            last_verified_at: s.last_verified_at,
            backup_error: self.backup_error.lock().unwrap().clone(),
            config_error: self.config_error.lock().unwrap().clone(),
            standby: s.standby,
            jobs,
            host: self.host.lock().unwrap().clone(),
        };
        let reply: HeartbeatReply = self.api("heartbeat", &hb).await?;
        // Those reports were delivered; keep any that finished while the request was in flight.
        let sent: Vec<String> = s.reports.into_iter().map(|r| r.id).collect();
        if !sent.is_empty() {
            self.update(|s| s.reports.retain(|r| !sent.contains(&r.id)));
        }
        for job in reply.jobs {
            let mut seen = self.seen.lock().unwrap();
            if !seen.contains(&job.id) {
                seen.push(job.id.clone());
                let excess = seen.len().saturating_sub(500);
                seen.drain(..excess);
                let _ = tx.send(job);
            }
        }
        *self.config.lock().unwrap() = reply.config.clone();
        if reply.config.replaced {
            if !s.standby || service_active("nordgrid").await {
                tracing::warn!("another server has taken over; stopping the gateway here");
                self.update(|s| s.standby = true);
                stop_gateway().await?;
            }
            return Ok(());
        }
        if let Ok(_guard) = self.ops.try_lock() {
            let res = converge(&reply.config, self.standby()).await;
            if let Err(e) = &res {
                tracing::error!("proxy configuration: {e:#}");
            }
            *self.config_error.lock().unwrap() = res.err().map(|e| format!("{e:#}"));
        }
        Ok(())
    }

    fn progress(&self, detail: impl Into<String>) {
        let detail = detail.into();
        tracing::info!("{detail}");
        if let Some(r) = self.running.lock().unwrap().as_mut() {
            r.detail = detail;
        }
    }

    async fn execute(&self, job: AgentJob) {
        tracing::info!("job {} ({}) started", job.kind.name(), job.id);
        *self.running.lock().unwrap() = Some(JobReport { id: job.id.clone(), status: "running".into(), detail: "Started".into() });
        let res = match &job.kind {
            JobKind::Upgrade { version } => self.upgrade(version).await,
            JobKind::Backup => self.backup_now().await.map(|_| "Backup uploaded".into()),
            JobKind::VerifyBackup => self.verify_backup().await,
            JobKind::Restore => self.restore().await,
            JobKind::Drain { force } => self.drain(*force).await,
            JobKind::Resume => self.resume().await,
            JobKind::RestartGateway => self.restart().await,
            JobKind::Diagnostics => {
                // Each on its own, so that a busy one cannot push the others out.
                let mut out = String::new();
                for unit in ["caddy", "nordgrid-agent", "nordgrid"] {
                    let log = journal(unit, 250).await;
                    let from = log.char_indices().rev().nth(19_999).map_or(0, |(i, _)| i);
                    out += &format!("==> {unit}\n{}\n", log[from..].trim_end());
                }
                Ok(out)
            }
        };
        let (status, detail) = match res {
            Ok(d) => ("succeeded", d),
            Err(e) => ("failed", format!("{e:#}")),
        };
        if job.kind != JobKind::Diagnostics {
            tracing::info!("job {} {status}: {detail}", job.kind.name());
        }
        let upgraded = status == "succeeded" && matches!(job.kind, JobKind::Upgrade { .. });
        self.update(|s| s.reports.push(JobReport { id: job.id, status: status.into(), detail }));
        *self.running.lock().unwrap() = None;
        if upgraded {
            // The finished report is on disk, so the new agent delivers it.
            let _ = run("systemctl", &["restart", "--no-block", "nordgrid-agent"]).await;
        }
    }

    // ---- Gateway lifecycle ----

    async fn wait_ready(&self, version: Option<&str>, timeout: Duration) -> Result<()> {
        let start = Instant::now();
        let mut last = String::from("no answer");
        let crashes_before = restarts("nordgrid").await;
        while start.elapsed() < timeout {
            tokio::time::sleep(Duration::from_millis(500)).await;
            // A gateway that keeps crashing will not recover by waiting, and partners are cut off meanwhile.
            if restarts("nordgrid").await >= crashes_before + 3 {
                bail!("the gateway crashes at start");
            }
            match self.summary().await {
                Ok(s) if s.ready && version.is_none_or(|v| v == s.version) => {
                    // Confirm it stays up, which catches a gateway that crashes just after start.
                    tokio::time::sleep(Duration::from_secs(4)).await;
                    match self.summary().await {
                        Ok(s) if s.ready => return Ok(()),
                        _ => last = "stopped answering right after start".into(),
                    }
                }
                Ok(s) => last = format!("ready={} version={}", s.ready, s.version),
                Err(e) => last = format!("{e:#}"),
            }
        }
        bail!("gateway did not become ready within {}s ({last})", timeout.as_secs())
    }

    /// A server in standby has given its work to another one, or is waiting for data.
    fn in_service(&self) -> Result<()> {
        if self.standby() { bail!("this gateway is stopped on purpose; use 'Start gateway' if that is wrong") } else { Ok(()) }
    }

    async fn restart(&self) -> Result<String> {
        let _g = self.ops.lock().await;
        self.in_service()?;
        start_gateway().await?;
        self.wait_ready(None, Duration::from_secs(60)).await?;
        Ok("Gateway restarted".into())
    }

    async fn resume(&self) -> Result<String> {
        let _g = self.ops.lock().await;
        // First, so that a slow start still ends with this server watched, restarted and backed up.
        self.update(|s| s.standby = false);
        start_gateway().await?;
        self.wait_ready(None, Duration::from_secs(60)).await?;
        Ok("Gateway started".into())
    }

    async fn drain(&self, force: bool) -> Result<String> {
        // The final backup holds everything a running one is sending, so that one stops.
        self.give_way.send_replace(true);
        let _b = self.backup.lock().await;
        self.give_way.send_replace(false);
        {
            let _g = self.ops.lock().await;
            self.progress("Stopping the gateway");
            // From here on nothing but this job starts the gateway.
            self.update(|s| s.standby = true);
            stop_gateway().await?;
        }
        self.progress("Uploading the final backup");
        if let Err(e) = self.backup_locked(true).await {
            if force {
                return Err(e.context("final backup failed; the gateway stays stopped"));
            }
            // Without a final backup nothing may be moved, so put the gateway back in service.
            let _g = self.ops.lock().await;
            self.update(|s| s.standby = false);
            start_gateway().await?;
            return Err(e.context("final backup failed; the gateway was started again"));
        }
        Ok("Gateway stopped, final backup uploaded".into())
    }

    async fn upgrade(&self, version: &str) -> Result<String> {
        if version.is_empty() || !version.bytes().all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b)) || version.contains("..") {
            bail!("invalid version '{version}'");
        }
        let _g = self.ops.lock().await;
        self.in_service()?;
        let releases = Path::new(OPT).join("releases");
        let target = releases.join(version);
        let current = fs::canonicalize(Path::new(OPT).join("current"))?;
        if !target.join("nordgrid").exists() {
            self.progress(format!("Downloading {version}"));
            self.fetch_release(version, &target).await?;
        }
        gateway_cmd(&target.join("nordgrid"), &["--version"], &[]).await.context("the new release does not run on this server")?;
        if current == fs::canonicalize(&target)? && self.summary().await.is_ok_and(|s| s.version == version) {
            return Ok(format!("Already on {version}"));
        }
        self.progress("Taking a snapshot");
        let safety = scratch("pre-upgrade").await?;
        let safety_s = safety.to_str().context("path")?;
        gateway_cmd(&current_bin(), &["snapshot", "--data-dir", DATA, "--out", safety_s], &[]).await?;

        self.progress(format!("Switching to {version}"));
        switch_release(&target)?;
        let res = async {
            start_gateway().await?;
            self.wait_ready(Some(version), Duration::from_secs(60)).await
        }
        .await;
        if let Err(e) = res {
            let log = journal("nordgrid", 25).await;
            self.progress("New version is not healthy, rolling back");
            switch_release(&current)?;
            let _ = start_gateway().await;
            let mut kept = String::new();
            if self.wait_ready(None, Duration::from_secs(60)).await.is_err() {
                // The new version changed the data in a way the old one cannot read: use the snapshot.
                self.progress("Restoring the pre-upgrade snapshot");
                let _ = run("systemctl", &["stop", "nordgrid"]).await;
                let aside = scratch(&format!("before-rollback-{}", Utc::now().format("%Y%m%d%H%M%S"))).await?;
                overlay_snapshot(&safety, &aside).await?;
                start_gateway().await?;
                self.wait_ready(None, Duration::from_secs(60)).await.context("ROLLBACK FAILED, the gateway is down")?;
                kept = format!(" The databases were put back as they were just before the upgrade; the ones they replaced are in {} for 7 days.", aside.display());
            }
            bail!("rolled back to {}.{kept} {e:#}\n{log}", current.file_name().unwrap_or_default().to_string_lossy());
        }
        let _ = fs::remove_dir_all(&safety);
        prune_releases(&releases, &[&target, &current]);
        Ok(format!("Upgraded to {version}"))
    }

    async fn fetch_release(&self, version: &str, target: &Path) -> Result<()> {
        let base = format!("{}/agent/v1/releases/{version}/{}", self.id.control_url, std::env::consts::ARCH);
        let info: ReleaseInfo = read_json(self.http.get(&base).bearer_auth(&self.id.agent_secret).send().await?).await?;
        let work = Path::new(STATE).join("work");
        fs::create_dir_all(&work)?;
        let file = work.join("release.tar.gz");
        let req = self.http.get(format!("{base}/download")).bearer_auth(&self.id.agent_secret);
        download(req, &file, &info.sha256).await?;
        let staging = target.with_extension("partial");
        let _ = fs::remove_dir_all(&staging);
        fs::create_dir_all(&staging)?;
        tar::Archive::new(flate2::read::GzDecoder::new(fs::File::open(&file)?)).unpack(&staging)?;
        for b in ["nordgrid", "nordgrid-agent"] {
            if !staging.join(b).is_file() {
                bail!("release {version} does not contain {b}");
            }
            fs::set_permissions(staging.join(b), fs::Permissions::from_mode(0o755))?;
        }
        // The agent creates private files by default, but the gateway runs this as its own user.
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o755))?;
        let _ = fs::remove_dir_all(target);
        fs::rename(&staging, target)?;
        let _ = fs::remove_file(&file);
        Ok(())
    }

    // ---- Break-ins and missing updates ----

    async fn watch_loop(&self) {
        let current = Path::new(OPT).join("current");
        let mut watch = Watch::new(vec![current.join("nordgrid"), current.join("nordgrid-agent")], self.state.lock().unwrap().updates_due);
        loop {
            let report = watch.look().await;
            if report.updates_due != self.state.lock().unwrap().updates_due {
                self.update(|s| s.updates_due = report.updates_due);
            }
            *self.host.lock().unwrap() = Some(report);
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    // ---- Backups ----

    async fn backup_loop(&self) {
        tokio::time::sleep(Duration::from_secs(8)).await;
        let mut next_snapshot = Instant::now();
        let mut next_size = Instant::now();
        loop {
            if Instant::now() >= next_size {
                let bytes = tokio::task::spawn_blocking(|| {
                    clear_leftovers();
                    dir_size(&Path::new(DATA).join("vault"))
                })
                .await
                .unwrap_or(0);
                *self.vault_bytes.lock().unwrap() = bytes;
                next_size = Instant::now() + Duration::from_secs(600);
            }
            let c = self.config.lock().unwrap().clone();
            if c.backups_enabled && !self.standby() {
                let snapshot_due = Instant::now() >= next_snapshot;
                let res = {
                    let _b = self.backup.lock().await;
                    if self.standby() {
                        Ok(0)
                    } else if snapshot_due {
                        self.backup_locked(false).await
                    } else {
                        self.sync_vault().await.map(|_| 0)
                    }
                };
                if snapshot_due {
                    // Large data sets are captured less often so backups never dominate the machine.
                    let size = *res.as_ref().unwrap_or(&0);
                    next_snapshot = Instant::now() + Duration::from_secs(c.backup_interval_secs.max(30) * (1 + size / (100 << 20)));
                }
                if let Err(e) = &res {
                    tracing::error!("backup failed: {e:#}");
                }
                *self.backup_error.lock().unwrap() = res.err().map(|e| format!("{e:#}"));
            }
            tokio::time::sleep(DOCUMENTS_EVERY).await;
        }
    }

    async fn backup_now(&self) -> Result<()> {
        let _b = self.backup.lock().await;
        let res = self.backup_locked(true).await;
        *self.backup_error.lock().unwrap() = res.as_ref().err().map(|e| format!("{e:#}"));
        res.map(|_| ())
    }

    /// Snapshot first, vault second: every message in the snapshot then has its evidence in the backup.
    /// The caller holds `backup`, but not `ops`.
    async fn backup_locked(&self, force: bool) -> Result<u64> {
        let (fp, snapshot) = {
            let _g = self.ops.lock().await;
            let fp = tokio::task::spawn_blocking(data_fingerprint).await?;
            let unchanged = self.state.lock().unwrap().fingerprint == Some(fp);
            (fp, if force || !unchanged { Some(seal_snapshot().await?) } else { None })
        };
        let size = snapshot.as_ref().map_or(0, |s| s.size);
        let sent = match snapshot {
            Some(s) => self.send_snapshot(s).await?,
            None => true,
        };
        if !sent {
            return Ok(0);
        }
        self.update(|s| {
            s.fingerprint = Some(fp);
            s.last_snapshot_at = Some(Utc::now());
        });
        self.sync_vault().await?;
        Ok(size)
    }

    /// A slow line can need hours for a snapshot, so new documents are backed up meanwhile.
    async fn send_snapshot(&self, sealed: Sealed) -> Result<bool> {
        if self.standby() {
            // A stopped gateway gets no new documents.
            return self.upload("snapshot", sealed).await;
        }
        let done = tokio::sync::Notify::new();
        let send = async {
            let res = self.upload("snapshot", sealed).await;
            done.notify_one();
            res
        };
        let documents = async {
            while tokio::time::timeout(DOCUMENTS_EVERY, done.notified()).await.is_err() {
                if let Err(e) = self.sync_vault().await {
                    tracing::error!("backup of new documents failed: {e:#}");
                }
            }
        };
        tokio::join!(send, documents).0
    }

    async fn sync_vault(&self) -> Result<()> {
        loop {
            if *self.give_way.borrow() {
                return Ok(());
            }
            let cursor = self.state.lock().unwrap().vault_cursor.unwrap_or(SystemTime::UNIX_EPOCH);
            let root = Path::new(DATA).join("vault");
            let ops = self.ops.lock().await;
            let VaultBatch { files, cursor, more } =
                tokio::task::spawn_blocking(move || archive::collect_vault(&root, cursor, SEGMENT_CAP)).await??;
            let n = files.len();
            if n > 0 {
                let (key, dest, root) = (read_env("NORDGRID_MASTER_KEY")?, work_file("vault.ngbk")?, Path::new(DATA).join("vault"));
                let sealed = tokio::task::spawn_blocking(move || archive::seal_vault(&root, &files, &dest, &key)).await??;
                drop(ops);
                if !self.upload("vault", sealed).await? {
                    return Ok(());
                }
                self.update(|s| s.vault_cursor = Some(cursor));
                if more {
                    continue;
                }
            }
            self.update(|s| {
                s.vault_cursor = Some(cursor);
                s.last_vault_sync_at = Some(Utc::now());
            });
            return Ok(());
        }
    }

    /// Sends a file and deletes it. Gives false when it stopped to let a drain begin.
    async fn upload(&self, kind: &str, s: Sealed) -> Result<bool> {
        let mut waiting = self.give_way.subscribe();
        let give_way = async {
            if kind == "vault" && s.size > GIVE_WAY_CAP {
                std::future::pending::<()>().await;
            }
            let _ = waiting.wait_for(|w| *w).await;
        };
        let res = tokio::select! {
            biased;
            _ = give_way => Ok(false),
            r = self.upload_patiently(kind, &s) => r.map(|_| true),
        };
        let _ = fs::remove_file(&s.path);
        res
    }

    async fn upload_patiently(&self, kind: &str, s: &Sealed) -> Result<()> {
        let retry_step = Duration::from_secs(if cfg!(test) { 0 } else { 3 });
        self.upload_patiently_with(kind, s, stall_limit(s.size), STALL_AGAIN, retry_step).await
    }

    async fn upload_patiently_with(&self, kind: &str, s: &Sealed, first: Duration, again: Duration, retry_step: Duration) -> Result<()> {
        let req = UploadRequest { kind: kind.into(), size: s.size, sha256: s.sha256.clone(), md5_base64: s.md5_base64.clone() };
        let (mut last, mut limit) = (None, first);
        for attempt in 0..3u64 {
            if attempt > 0 {
                tokio::time::sleep(retry_step * attempt as u32).await;
            }
            match self.try_upload(&req, &s.path, limit).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if e.is::<Stalled>() {
                        limit = again;
                    }
                    last = Some(e);
                }
            }
        }
        Err(last.context("upload")?.context(format!("upload {kind}")))
    }

    async fn try_upload(&self, req: &UploadRequest, path: &Path, limit: Duration) -> Result<()> {
        let grant: UploadGrant = self.api("backup/upload", req).await?;
        put_file(&self.uploads, &grant, path, req.size, limit).await?;
        let _: serde_json::Value = self.api("backup/commit", &serde_json::json!({ "object_id": grant.object_id })).await?;
        Ok(())
    }

    async fn manifest(&self) -> Result<RestoreManifest> {
        self.api("backup/manifest", &serde_json::json!({})).await
    }

    /// Restores the newest snapshot into a scratch directory and has the gateway open it with the real key.
    async fn verify_backup(&self) -> Result<String> {
        let mut m = self.manifest().await?;
        let segments = m.vault.len();
        m.vault.drain(..segments.saturating_sub(1));
        let key = read_env("NORDGRID_MASTER_KEY")?;
        // Sibling of the other temporary folders, in a parent only root can change.
        cache_dir().await?;
        let scratch = Path::new(CACHE).join("verify");
        let _ = fs::remove_dir_all(&scratch);
        let res = async {
            let work = Path::new(STATE).join("work");
            fs::create_dir_all(&work)?;
            download_and_unpack(&self.http, &m, &work, &scratch, &key, true).await?;
            gateway_cmd(&current_bin(), &["verify-data", "--data-dir", scratch.to_str().context("path")?], &[("NORDGRID_MASTER_KEY", &key)]).await
        }
        .await;
        let _ = fs::remove_dir_all(&scratch);
        let out = res?;
        self.update(|s| s.last_verified_at = Some(Utc::now()));
        Ok(format!("Backup from {} restores correctly. {out}", m.snapshot.created_at.format("%Y-%m-%d %H:%M UTC")))
    }

    async fn restore(&self) -> Result<String> {
        // A running backup finishes first: it is the newest one, and it must not be stored after this server got other data.
        let _b = self.backup.lock().await;
        let _g = self.ops.lock().await;
        let m = self.manifest().await?;
        let key = read_env("NORDGRID_MASTER_KEY")?;
        self.progress(format!("Downloading the backup from {} and {} archive files", m.snapshot.created_at.format("%Y-%m-%d %H:%M UTC"), m.vault.len()));
        let fresh = PathBuf::from(format!("{DATA}.restore"));
        let _ = fs::remove_dir_all(&fresh);
        let work = Path::new(STATE).join("work");
        fs::create_dir_all(&work)?;
        download_and_unpack(&self.http, &m, &work, &fresh, &key, true).await?;
        self.progress("Checking the restored data");
        gateway_cmd(&current_bin(), &["verify-data", "--data-dir", fresh.to_str().context("path")?], &[("NORDGRID_MASTER_KEY", &key)])
            .await
            .context("the restored data did not pass its checks; nothing was changed")?;
        let _ = stop_gateway().await;
        let old = format!("{DATA}.before-restore-{}", Utc::now().format("%Y%m%d%H%M%S"));
        let mut kept = String::new();
        if Path::new(DATA).exists() {
            fs::rename(DATA, &old)?;
            kept = format!(". What was on this server before is in {old} for 7 days");
        }
        fs::rename(&fresh, DATA)?;
        self.progress("Starting the gateway");
        // What was restored is already in the backup. Everything written from here on is not.
        let cursor = SystemTime::now();
        let started = async {
            start_gateway().await?;
            self.wait_ready(None, Duration::from_secs(60)).await
        };
        if let Err(e) = started.await {
            // Left running it would accept documents that the next attempt replaces.
            let _ = stop_gateway().await;
            return Err(e);
        }
        self.update(|s| {
            s.standby = false;
            s.vault_cursor = Some(cursor);
            s.fingerprint = None;
        });
        Ok(format!("Restored the backup from {}{kept}", m.snapshot.created_at.format("%Y-%m-%d %H:%M UTC")))
    }
}

/// Copies the data as it is now and packs the copy. The copy is deleted in any case, or a full disk would stay full.
async fn seal_snapshot() -> Result<Sealed> {
    let snap = scratch("snapshot").await?;
    let res = async {
        gateway_cmd(&current_bin(), &["snapshot", "--data-dir", DATA, "--out", snap.to_str().context("path")?], &[]).await?;
        let (key, dest, dir) = (read_env("NORDGRID_MASTER_KEY")?, work_file("snapshot.ngbk")?, snap.clone());
        tokio::task::spawn_blocking(move || archive::seal_dir(&dir, &dest, &key)).await?
    }
    .await;
    let _ = fs::remove_dir_all(&snap);
    res
}

/// A path the gateway user may write below. The folder above it belongs to root, so a hijacked gateway
/// cannot swap it for a link and make this process, which runs as root, write somewhere else.
async fn scratch(name: &str) -> Result<PathBuf> {
    cache_dir().await?;
    let dir = Path::new(CACHE).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir)?;
    run("chown", &["nordgrid:nordgrid", dir.to_str().context("path")?]).await?;
    Ok(dir.join("data"))
}

async fn cache_dir() -> Result<()> {
    fs::create_dir_all(CACHE)?;
    run("chown", &["root:root", CACHE]).await?;
    Ok(fs::set_permissions(CACHE, fs::Permissions::from_mode(0o711))?)
}

/// Failed upgrades and restores keep the data they replaced, documents included. Nobody needs it after a week.
/// Only names that this program makes count, because a customer's own server has other folders here.
fn clear_leftovers() {
    let old = |p: &Path| fs::metadata(p).and_then(|m| Ok(m.modified()?.max(SystemTime::UNIX_EPOCH + Duration::from_secs(m.ctime().max(0) as u64)))).is_ok_and(|t| t + Duration::from_secs(7 * 86400) < SystemTime::now());
    let data = Path::new(DATA);
    for dir in [data.parent().unwrap_or(data), Path::new(CACHE)] {
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            if is_leftover(&e.path()) && old(&e.path()) {
                let _ = fs::remove_dir_all(e.path());
            }
        }
    }
}

fn is_leftover(p: &Path) -> bool {
    let p = p.to_string_lossy();
    let dated = |prefix: String| p.strip_prefix(&prefix).is_some_and(|d| d.len() == 14 && d.bytes().all(|b| b.is_ascii_digit()));
    p == format!("{DATA}.restore") || p == format!("{CACHE}/pre-upgrade") || dated(format!("{DATA}.before-restore-")) || dated(format!("{CACHE}/before-rollback-"))
}

fn work_file(name: &str) -> Result<PathBuf> {
    let dir = Path::new(STATE).join("work");
    fs::create_dir_all(&dir)?;
    Ok(dir.join(name))
}

fn switch_release(target: &Path) -> Result<()> {
    let tmp = Path::new(OPT).join("current.new");
    let _ = fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp)?;
    fs::rename(&tmp, Path::new(OPT).join("current"))?;
    Ok(())
}

/// Puts the snapshot's databases and files back over the live data and moves what they replace to `aside`.
/// The vault is never touched. Runs as the gateway user, because that user owns all three folders.
async fn overlay_snapshot(snapshot: &Path, aside: &Path) -> Result<()> {
    let script = r#"set -e
cd "$1"
find . -type f | while IFS= read -r f; do
  for s in "" -wal -shm; do
    if [ -f "$2/$f$s" ]; then mkdir -p "$3/$(dirname "$f")"; mv "$2/$f$s" "$3/$f$s"; fi
  done
done
cp -rp . "$2/""#;
    run("runuser", &["-u", "nordgrid", "--", "sh", "-c", script, "sh", snapshot.to_str().context("path")?, DATA, aside.to_str().context("path")?]).await?;
    Ok(())
}

fn prune_releases(dir: &Path, keep: &[&Path]) {
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if !keep.iter().any(|k| fs::canonicalize(k).ok() == fs::canonicalize(&p).ok()) {
            let _ = fs::remove_dir_all(&p);
        }
    }
}

/// An answer other than success.
#[derive(Debug)]
struct Refused(reqwest::StatusCode);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "download answered {}", self.0)
    }
}

impl std::error::Error for Refused {}

/// The file is unpacked and deleted right away, so it is not forced to disk.
async fn download(req: reqwest::RequestBuilder, dest: &Path, sha256: &str) -> Result<()> {
    // Signed URLs work like passwords while they last, so they are kept out of errors and logs.
    let resp = req.send().await.map_err(|e| e.without_url())?;
    if !resp.status().is_success() {
        return Err(Refused(resp.status()).into());
    }
    let mut out = tokio::fs::File::create(dest).await?;
    let mut hash = Sha256::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| e.without_url())?;
        hash.update(&chunk);
        out.write_all(&chunk).await?;
    }
    out.flush().await?;
    if !hex::encode(hash.finalize()).eq_ignore_ascii_case(sha256) {
        bail!("downloaded file does not match its checksum");
    }
    Ok(())
}

/// Three attempts, and more when the storage asks for fewer requests: a limit per minute must be over before this gives up.
async fn download_patiently(http: &reqwest::Client, obj: &BackupObject, dest: &Path) -> Result<()> {
    let mut last = None;
    for wait in [0, 2, 4, 8, 16, 32, 60] {
        let busy = last.as_ref().and_then(|e: &anyhow::Error| e.downcast_ref()).is_some_and(|Refused(s)| matches!(s.as_u16(), 429 | 503));
        if wait > 4 && !busy {
            break;
        }
        tokio::time::sleep(RETRY * wait).await;
        match download(http.get(&obj.url), dest, &obj.sha256).await {
            Ok(()) => return Ok(()),
            Err(e) => last = Some(e),
        }
    }
    Err(last.context("download")?)
}

/// Fetches several files at a time, but unpacks them one by one in the given order, because a later one may replace
/// what an earlier one held.
async fn fetch_and_unpack(http: &reqwest::Client, m: &RestoreManifest, work: &Path, into: &Path, key: &str) -> Result<()> {
    let objects: Vec<&BackupObject> = std::iter::once(&m.snapshot).chain(&m.vault).collect();
    let file = |i: usize| work.join(format!("{i}.ngbk"));
    let mut fetching = JoinSet::new();
    let res = async {
        let mut fetched = HashMap::new();
        let (mut next, mut ahead) = (0, 0u64);
        for (i, obj) in objects.iter().enumerate() {
            // A file larger than the cap is fetched on its own.
            while next < objects.len() && (next == i || next < i + AT_ONCE && ahead.saturating_add(objects[next].size) <= AHEAD_CAP) {
                let (n, req, dest, sha256) = (next, http.get(&objects[next].url), file(next), objects[next].sha256.clone());
                fetching.spawn(async move { (n, download(req, &dest, &sha256).await.is_ok()) });
                ahead = ahead.saturating_add(objects[next].size);
                next += 1;
            }
            while !fetched.contains_key(&i) {
                let (n, ok) = fetching.join_next().await.context("download")??;
                fetched.insert(n, ok);
            }
            if fetched.remove(&i) == Some(false) {
                // The storage may not take this many requests, so the others finish first and this one is tried alone.
                while let Some(done) = fetching.join_next().await {
                    let (n, ok) = done?;
                    fetched.insert(n, ok);
                }
                download_patiently(http, obj, &file(i)).await.with_context(|| format!("backup file {} of {}", i + 1, objects.len()))?;
            }
            let (f, to, k) = (file(i), into.to_path_buf(), key.to_string());
            tokio::task::spawn_blocking(move || archive::open_into(&f, &to, &k)).await??;
            let _ = fs::remove_file(file(i));
            ahead = ahead.saturating_sub(obj.size);
        }
        Ok(())
    }
    .await;
    // Wait for aborted prefetch tasks to stop before the caller removes `work`.
    fetching.shutdown().await;
    res
}

async fn download_and_unpack(http: &reqwest::Client, m: &RestoreManifest, work: &Path, into: &Path, key: &str, chown: bool) -> Result<()> {
    let _ = fs::remove_dir_all(into);
    fs::create_dir_all(into)?;
    // A folder of its own, so that a new restore clears what a killed one left.
    let dir = work.join("restore");
    let _ = fs::remove_dir_all(&dir);
    let files = dir.join("in");
    fs::create_dir_all(&files)?;
    let res = fetch_and_unpack(http, m, &files, into, key).await;
    // Rename first so a blocking file create from an aborted fetch cannot repopulate the folder during deletion.
    let _ = fs::rename(&files, dir.join("out"));
    let _ = fs::remove_dir_all(&dir);
    res?;
    if chown {
        run("chown", &["-R", "nordgrid:nordgrid", into.to_str().context("path")?]).await?;
        run("chmod", &["700", into.to_str().context("path")?]).await?;
    }
    Ok(())
}

#[cfg(test)]
mod upload_tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Clone, Copy)]
    enum Storage {
        /// Takes 1 MB, then waits this many milliseconds.
        Slow(u64),
        /// Takes everything, but never answers.
        Mute,
        /// Takes nothing.
        Silent,
        /// Refuses every upload with 500.
        Refuse,
    }

    async fn answer(mut c: TcpStream, storage: Storage, seen: Arc<Mutex<Vec<String>>>) -> std::io::Result<()> {
        loop {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(c.read_u8().await?);
            }
            let head = String::from_utf8(head).unwrap().to_lowercase();
            let mut left: usize = head.lines().find_map(|l| l.strip_prefix("content-length: ")).unwrap().parse().unwrap();
            let path = head.split(' ').nth(1).unwrap().rsplit('/').next().unwrap().to_string();
            seen.lock().unwrap().push(path.clone());
            let pause = match storage {
                Storage::Silent if path == "store" => return std::future::pending().await,
                Storage::Slow(ms) if path == "store" => ms,
                _ => 0,
            };
            let mut part = vec![0u8; 1 << 20];
            while left > 0 {
                let n = left.min(part.len());
                c.read_exact(&mut part[..n]).await?;
                left -= n;
                tokio::time::sleep(Duration::from_millis(pause)).await;
            }
            if path == "store" && matches!(storage, Storage::Mute) {
                return std::future::pending().await;
            }
            if path == "store" && matches!(storage, Storage::Refuse) {
                c.write_all(b"HTTP/1.1 500 Internal Server Error\r\ncontent-length: 3\r\n\r\nerr").await?;
                continue;
            }
            let body = format!(r#"{{"object_id":"o","url":"http://{}/store","headers":{{}}}}"#, c.local_addr()?);
            c.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}", body.len()).as_bytes()).await?;
        }
    }

    /// An agent whose control plane and storage are this program, a file to send, and the requests that came in.
    async fn agent(storage: Storage, size: u64) -> (Arc<Agent>, Sealed, Arc<Mutex<Vec<String>>>) {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let id = Identity {
            control_url: format!("http://{}", l.local_addr().unwrap()),
            tenant_id: "t".into(),
            tenant_slug: "t".into(),
            machine_id: "m".into(),
            agent_secret: "s".into(),
        };
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((c, _)) = l.accept().await {
                tokio::spawn(answer(c, storage, log.clone()));
            }
        });
        let path = std::env::temp_dir().join(format!("ng-upload-{}", random_hex()));
        fs::File::create(&path).unwrap().set_len(size).unwrap();
        (Agent::new(id, State::default()).unwrap(), Sealed { path, size, sha256: "x".into(), md5_base64: "x".into() }, seen)
    }

    async fn put(storage: Storage, limit: Duration) -> (Result<()>, Duration) {
        let (a, s, _) = agent(storage, 32 << 20).await;
        let grant = UploadGrant { object_id: "o".into(), url: format!("{}/store", a.id.control_url), headers: Default::default() };
        let start = Instant::now();
        let res = put_file(&a.uploads, &grant, &s.path, s.size, limit).await;
        fs::remove_file(&s.path).unwrap();
        (res, start.elapsed())
    }

    #[tokio::test]
    async fn a_slow_upload_may_take_long_but_not_stand_still() {
        let limit = Duration::from_secs(1);
        // Linux takes up to about 10 MB at once, which the storage must get through within the limit.
        let (res, took) = put(Storage::Slow(60), limit).await;
        res.unwrap();
        assert!(took > limit, "too fast to prove anything");
        for storage in [Storage::Silent, Storage::Mute] {
            let (res, took) = put(storage, limit).await;
            assert!(format!("{:#}", res.unwrap_err()).contains("nothing has moved"));
            assert!(took >= limit);
        }
    }

    #[test]
    fn silent_storage_is_given_up_no_later_than_with_a_fixed_time_for_2_mbit() {
        for size in [0, 1_600_000, 4 << 20, 16 << 20, 5 << 30] {
            assert!(stall_limit(size) + 2 * STALL_AGAIN <= 3 * Duration::from_secs(60 + size / 250_000), "{size} bytes");
        }
    }

    #[tokio::test]
    async fn an_upload_makes_way_for_a_drain() {
        for kind in ["snapshot", "vault"] {
            let (a, s, seen) = agent(Storage::Silent, 1000).await;
            let path = s.path.clone();
            let drain = async {
                while !seen.lock().unwrap().contains(&"store".to_string()) {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                a.give_way.send_replace(true);
            };
            let both = async { tokio::join!(a.upload(kind, s), drain).0 };
            let sent = tokio::time::timeout(Duration::from_secs(30), both).await.expect("the drain waits");
            assert!(!sent.unwrap() && !path.exists());
        }
    }

    #[tokio::test]
    async fn a_drain_waits_for_a_large_archive_file_only() {
        for (kind, size, sent) in [("vault", GIVE_WAY_CAP + 1, true), ("vault", GIVE_WAY_CAP, false), ("snapshot", GIVE_WAY_CAP + 1, false)] {
            let (a, s, seen) = agent(Storage::Slow(0), size).await;
            a.give_way.send_replace(true);
            assert_eq!(a.upload(kind, s).await.unwrap(), sent);
            assert_eq!(*seen.lock().unwrap(), if sent { vec!["upload", "store", "commit"] } else { vec![] });
            a.give_way.send_replace(false);
        }
        let (a, s, _) = agent(Storage::Slow(0), 1000).await;
        assert!(a.upload("snapshot", s).await.unwrap(), "the final backup itself is sent");

        // A waiting drain stops new vault batches from starting and taking `ops`.
        a.give_way.send_replace(true);
        let _ops = a.ops.lock().await;
        tokio::time::timeout(Duration::from_secs(2), a.sync_vault()).await.expect("sync_vault waits on ops").unwrap();
    }

    #[tokio::test]
    async fn retries_shorten_after_a_stall_and_a_failed_upload_deletes_its_file() {
        let (a, s, seen) = agent(Storage::Silent, 1000).await;
        let err = a.upload_patiently_with("snapshot", &s, Duration::from_secs(1), Duration::from_millis(50), Duration::ZERO).await.unwrap_err();
        let _ = fs::remove_file(&s.path);
        assert!(format!("{err:#}").contains("for 0 s"), "limit did not shorten after first stall: {err:#}");
        assert_eq!(seen.lock().unwrap().iter().filter(|p| p.as_str() == "store").count(), 3);

        let (a, s, seen) = agent(Storage::Refuse, 1000).await;
        let path = s.path.clone();
        assert!(a.upload("snapshot", s).await.is_err());
        assert!(!path.exists(), "a failed upload left its file behind");
        assert_eq!(seen.lock().unwrap().iter().filter(|p| p.as_str() == "store").count(), 3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn only_folders_this_program_made_are_leftovers() {
        for name in [".restore", ".before-restore-20261225120000"] {
            assert!(is_leftover(Path::new(&format!("{DATA}{name}"))));
        }
        assert!(is_leftover(Path::new(&format!("{CACHE}/pre-upgrade"))) && is_leftover(Path::new(&format!("{CACHE}/before-rollback-20261225120000"))));
        for name in ["", ".restored", ".restore-mine", ".before-restore-", ".before-restore-of-mine-1"] {
            assert!(!is_leftover(Path::new(&format!("{DATA}{name}"))), "{name}");
        }
    }

    /// What the storage saw: how often each file was asked for, and the most requests at one time.
    #[derive(Default)]
    struct Seen {
        asked: HashMap<usize, usize>,
        now: usize,
        most: usize,
    }

    /// Restores a snapshot and `count` archive files that all hold `same.txt`, plus one file of their own each.
    /// `answer` gets the file's number, how often it was asked for and how many requests are open, and gives the
    /// wait, the status and whether to damage the file.
    async fn try_restore(count: usize, size: u64, answer: fn(usize, usize, usize) -> (u64, u16, bool)) -> (Result<()>, Vec<String>, Seen) {
        let t = std::env::temp_dir().join(format!("ng-restore-{}", random_hex()));
        let key = "k".repeat(64);
        let vault = t.join("src/vault");
        fs::create_dir_all(&vault).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut files = Vec::new();
        let mut objects: Vec<BackupObject> = (0..=count)
            .map(|i| {
                fs::write(vault.join("same.txt"), format!("{i}")).unwrap();
                fs::write(vault.join(format!("{i:03}.txt")), "own").unwrap();
                let sealed = archive::seal_vault(&vault, &["same.txt".into(), format!("{i:03}.txt").into()], &t.join("sealed"), &key).unwrap();
                files.push(fs::read(&sealed.path).unwrap());
                BackupObject { url: format!("{base}/{i}"), sha256: sealed.sha256, size, created_at: Utc::now() }
            })
            .collect();
        let m = RestoreManifest { tenant_slug: "t".into(), created_at: Utc::now(), expires_at: Utc::now(), snapshot: objects.remove(0), vault: objects };
        let (files, seen) = (Arc::new(files), Arc::new(Mutex::new(Seen::default())));
        let storage = seen.clone();
        let server = tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let (files, seen) = (files.clone(), storage.clone());
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        head.push(conn.read_u8().await.unwrap());
                    }
                    let n: usize = std::str::from_utf8(&head).unwrap().split(['/', ' ']).nth(2).unwrap().parse().unwrap();
                    let (wait, status, damage) = {
                        let mut s = seen.lock().unwrap();
                        s.now += 1;
                        s.most = s.most.max(s.now);
                        let asked = s.asked.entry(n).or_default();
                        *asked += 1;
                        let asked = *asked;
                        answer(n, asked, s.now)
                    };
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                    let mut body = files[n].clone();
                    if damage {
                        body[20] ^= 1;
                    }
                    seen.lock().unwrap().now -= 1;
                    let _ = conn.write_all(format!("HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len()).as_bytes()).await;
                    let _ = conn.write_all(&body).await;
                });
            }
        });
        let (work, out) = (t.join("work"), t.join("out"));
        // Left by a restore that was killed.
        fs::create_dir_all(work.join("restore")).unwrap();
        fs::write(work.join("restore/7.ngbk"), "half a file").unwrap();
        fs::create_dir_all(&out).unwrap();
        fs::write(out.join("old.txt"), "old").unwrap();
        let _ = rustls::crypto::ring::default_provider().install_default();
        let res = download_and_unpack(&http().unwrap(), &m, &work, &out, &key, false).await;
        server.abort();
        assert_eq!(fs::read_dir(&work).unwrap().count(), 0, "nothing downloaded is left");
        assert!(!out.join("old.txt").exists());
        let mut found: Vec<String> = fs::read_dir(out.join("vault")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        found.sort();
        assert_eq!(found.pop().unwrap(), "same.txt");
        found.push(fs::read_to_string(out.join("vault/same.txt")).unwrap());
        fs::remove_dir_all(t).unwrap();
        let seen = std::mem::take(&mut *seen.lock().unwrap());
        (res, found, seen)
    }

    /// The files' own names up to `last`, then the content of the file they share.
    fn applied_until(last: usize) -> Vec<String> {
        (0..=last).map(|i| format!("{i:03}.txt")).chain([last.to_string()]).collect()
    }

    #[tokio::test]
    async fn a_restore_fetches_several_files_at_a_time_and_applies_them_in_order() {
        // In every group of ten the first file arrives last.
        let (res, found, seen) = try_restore(40, 1000, |n, _, _| (200 - 10 * (n as u64 % 10), 200, false)).await;
        res.unwrap();
        assert_eq!(found, applied_until(40));
        assert!((AT_ONCE / 2..=AT_ONCE).contains(&seen.most), "{} at a time", seen.most);
        assert!(seen.asked.len() == 41 && seen.asked.values().all(|a| *a == 1));
    }

    #[tokio::test]
    async fn files_waiting_on_disk_are_limited_by_size() {
        let (res, found, seen) = try_restore(12, AHEAD_CAP / 3, |_, _, _| (100, 200, false)).await;
        res.unwrap();
        assert_eq!(found, applied_until(12));
        assert!((2..=3).contains(&seen.most), "{} at a time", seen.most);
        let (res, found, seen) = try_restore(4, AHEAD_CAP * 2, |_, _, _| (100, 200, false)).await;
        res.unwrap();
        assert_eq!((found, seen.most), (applied_until(4), 1), "a file larger than the limit is fetched on its own");
    }

    #[tokio::test]
    async fn a_busy_storage_slows_a_restore_down_but_does_not_stop_it() {
        let (res, found, _) = try_restore(20, 1000, |_, _, now| (5, if now > 1 { 503 } else { 200 }, false)).await;
        res.unwrap();
        assert_eq!(found, applied_until(20));
        // Both 429 and 503 trigger the longer retry schedule.
        let (res, found, seen) = try_restore(5, 1000, |n, asked, _| (1, if n == 3 && asked < 8 { if asked % 2 == 0 { 503 } else { 429 } } else { 200 }, false)).await;
        res.unwrap();
        assert_eq!((found, seen.asked[&3]), (applied_until(5), 8));
        let (res, _, _) = try_restore(5, 1000, |n, _, _| (1, if n == 3 { 429 } else { 200 }, false)).await;
        assert!(format!("{:#}", res.unwrap_err()).contains("download answered 429"));
    }

    #[tokio::test]
    async fn a_damaged_or_missing_file_stops_a_restore_at_that_file() {
        for (answer, why) in [
            ((|n, _, _| (1, 200, n == 3)) as fn(usize, usize, usize) -> (u64, u16, bool), "downloaded file does not match its checksum"),
            (|n, _, _| (1, if n == 3 { 404 } else { 200 }, false), "download answered 404 Not Found"),
            (|n, _, _| (1, if n == 3 { 403 } else { 200 }, false), "download answered 403 Forbidden"),
        ] {
            let (res, found, seen) = try_restore(30, 1000, answer).await;
            assert_eq!(format!("{:#}", res.unwrap_err()), format!("backup file 4 of 31: {why}"));
            assert_eq!(found, applied_until(2));
            assert_eq!(seen.asked[&3], 4, "once ahead and three times alone");
        }
        // Once is not enough to stop it.
        let (res, found, _) = try_restore(30, 1000, |n, asked, _| (1, 200, n % 7 == 3 && asked == 1)).await;
        res.unwrap();
        assert_eq!(found, applied_until(30));
        // Snapshot only (no vault files) works too.
        let (res, found, seen) = try_restore(0, 1000, |_, _, _| (0, 200, false)).await;
        res.unwrap();
        assert_eq!((found, seen.most), (applied_until(0), 1));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_wrong_key_cleans_up_even_while_other_files_are_still_downloading() {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let t = std::env::temp_dir().join(format!("ng-restore-key-{}", random_hex()));
        let key = "k".repeat(64);
        let vault = t.join("src/vault");
        fs::create_dir_all(&vault).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let mut files = Vec::new();
        let mut objects: Vec<BackupObject> = (0..24)
            .map(|i| {
                fs::write(vault.join(format!("{i:03}.txt")), vec![b'a'; 64 * 1024]).unwrap();
                let sealed = archive::seal_vault(&vault, &[format!("{i:03}.txt").into()], &t.join("sealed"), &key).unwrap();
                files.push(fs::read(&sealed.path).unwrap());
                BackupObject { url: format!("{base}/{i}"), sha256: sealed.sha256, size: 65536, created_at: Utc::now() }
            })
            .collect();
        let m = RestoreManifest { tenant_slug: "t".into(), created_at: Utc::now(), expires_at: Utc::now(), snapshot: objects.remove(0), vault: objects };
        let files = Arc::new(files);
        let server = tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let files = files.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let Ok(b) = conn.read_u8().await else { return };
                        head.push(b);
                    }
                    let n: usize = std::str::from_utf8(&head).unwrap().split(['/', ' ']).nth(2).unwrap().parse().unwrap();
                    let body = &files[n];
                    let _ = conn.write_all(format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len()).as_bytes()).await;
                    let _ = conn.write_all(body).await;
                });
            }
        });
        let client = http().unwrap();
        let (work, out) = (t.join("work"), t.join("out"));
        fs::create_dir_all(&work).unwrap();
        for _ in 0..10 {
            assert!(download_and_unpack(&client, &m, &work, &out, &"x".repeat(64), false).await.is_err());
            assert_eq!(fs::read_dir(&work).unwrap().count(), 0, "aborted downloads left files behind");
        }
        server.abort();
        fs::remove_dir_all(&t).unwrap();
    }
}

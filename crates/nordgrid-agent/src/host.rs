//! Everything that touches the machine: files, systemd, Caddy and system metrics.

use anyhow::{Context, Result, bail};
use nordgrid_core::fleet::DesiredConfig;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tokio::process::Command;

pub const ETC: &str = "/etc/nordgrid";
pub const OPT: &str = "/opt/nordgrid";
pub const DATA: &str = "/var/lib/nordgrid";
pub const STATE: &str = "/var/lib/nordgrid-agent";
/// Owned by the gateway user, because snapshots are taken as that user.
pub const CACHE: &str = "/var/cache/nordgrid";
pub const USER: &str = "nordgrid";
pub const GATEWAY_URL: &str = "http://127.0.0.1:8080";
const CADDYFILE: &str = "/etc/caddy/Caddyfile";

#[derive(Clone, Serialize, Deserialize)]
pub struct Identity {
    pub control_url: String,
    pub tenant_id: String,
    pub tenant_slug: String,
    pub machine_id: String,
    pub agent_secret: String,
}

impl Identity {
    pub fn load() -> Result<Self> {
        let p = Path::new(ETC).join("agent.json");
        let raw = fs::read(&p).with_context(|| format!("read {} (has this server been enrolled?)", p.display()))?;
        Ok(serde_json::from_slice(&raw)?)
    }
    pub fn save(&self) -> Result<()> {
        write_private(&Path::new(ETC).join("agent.json"), &serde_json::to_vec_pretty(self)?)
    }
}

/// Atomic write, readable by root only.
pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("new");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn env_path() -> PathBuf {
    Path::new(ETC).join("gateway.env")
}

pub fn read_env(key: &str) -> Result<String> {
    let raw = fs::read_to_string(env_path()).context("read gateway.env")?;
    raw.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .map(|v| v.trim().to_string())
        .with_context(|| format!("{key} is missing from gateway.env"))
}

pub fn set_env(key: &str, value: &str) -> Result<()> {
    let raw = fs::read_to_string(env_path())?;
    let mut lines: Vec<String> = raw.lines().filter(|l| !l.starts_with(&format!("{key}="))).map(String::from).collect();
    lines.push(format!("{key}={value}"));
    write_private(&env_path(), (lines.join("\n") + "\n").as_bytes())
}

pub async fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd).args(args).output().await.with_context(|| format!("run {cmd}"))?;
    if !out.status.success() {
        bail!("{cmd} {} failed: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Runs the installed gateway binary as the gateway user, so files it creates keep the right owner.
pub async fn gateway_cmd(bin: &Path, args: &[&str], env: &[(&str, &str)]) -> Result<String> {
    let mut c = Command::new("runuser");
    c.args(["-u", USER, "--"]).arg(bin).args(args).env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").env("RUST_LOG", "warn");
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().await.context("run gateway command")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("nordgrid {} failed: {}", args.first().unwrap_or(&""), err.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn current_bin() -> PathBuf {
    Path::new(OPT).join("current/nordgrid")
}

pub async fn service_active(name: &str) -> bool {
    run("systemctl", &["is-active", "--quiet", name]).await.is_ok()
}

/// How often systemd has restarted a crashed service.
pub async fn restarts(name: &str) -> u32 {
    run("systemctl", &["show", "-p", "NRestarts", "--value", name]).await.ok().and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}

pub async fn start_gateway() -> Result<()> {
    let _ = run("systemctl", &["reset-failed", "nordgrid"]).await;
    run("systemctl", &["enable", "nordgrid"]).await?;
    run("systemctl", &["restart", "nordgrid"]).await?;
    Ok(())
}

pub async fn stop_gateway() -> Result<()> {
    run("systemctl", &["disable", "--now", "nordgrid"]).await?;
    Ok(())
}

pub async fn journal(unit: &str, lines: u32) -> String {
    run("journalctl", &["-n", &lines.to_string(), "--no-pager", "-o", "short-iso", "-u", unit]).await.unwrap_or_else(|e| e.to_string())
}

fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && h.contains('.') && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

pub fn render_caddyfile(c: &DesiredConfig) -> Result<String> {
    if let Some(bad) = c.app_hosts.iter().chain(&c.as2_hosts).find(|h| !valid_host(h)) {
        bail!("refusing invalid host name '{bad}'");
    }
    let email = c.acme_email.as_deref().filter(|e| e.contains('@') && !e.contains(char::is_whitespace) && !e.contains(['{', '}']));
    let mut s = String::from("# Managed by nordgrid-agent. Changes here are overwritten.\n{\n");
    if let Some(e) = email {
        s += &format!("\temail {e}\n");
    }
    s += "}\n";
    let tls = if c.tls == "internal" { "\ttls internal\n" } else { "" };
    if !c.app_hosts.is_empty() {
        s += &format!(
            "\n{} {{\n{tls}\theader {{\n\t\tStrict-Transport-Security \"max-age=31536000\"\n\t\tX-Content-Type-Options nosniff\n\t\tX-Frame-Options DENY\n\t\tReferrer-Policy no-referrer\n\t\t-Server\n\t}}\n\trequest_body {{\n\t\tmax_size 64MB\n\t}}\n\treverse_proxy 127.0.0.1:8080 {{\n\t\tflush_interval -1\n\t}}\n}}\n",
            c.app_hosts.join(", ")
        );
    }
    if !c.as2_hosts.is_empty() {
        s += &format!(
            "\n{} {{\n{tls}\theader -Server\n\t@as2 path / /as2 /as2/* /sandbox/* /healthz\n\thandle @as2 {{\n\t\trequest_body {{\n\t\t\tmax_size 64MB\n\t\t}}\n\t\treverse_proxy 127.0.0.1:10080\n\t}}\n\thandle {{\n\t\trespond 404\n\t}}\n}}\n",
            c.as2_hosts.join(", ")
        );
    }
    Ok(s)
}

pub fn gateway_settings(c: &DesiredConfig) -> Vec<(&'static str, String)> {
    let mut v = Vec::new();
    if let Some(h) = c.as2_hosts.first() {
        v.push(("NORDGRID_PUBLIC_URL", format!("https://{h}")));
    }
    if let Some(d) = &c.documents {
        v.push(("NORDGRID_DOCUMENTS_URL", d.url.clone()));
        v.push(("NORDGRID_DOCUMENTS_TOKEN", d.token.clone()));
        v.push(("NORDGRID_DOCUMENT_DAYS", d.days.to_string()));
    }
    v
}

/// Brings Caddy and the gateway's settings in line with the control plane. Does nothing when already converged.
pub async fn converge(c: &DesiredConfig, standby: bool) -> Result<()> {
    let wanted = render_caddyfile(c)?;
    let before = fs::read_to_string(CADDYFILE).unwrap_or_default();
    if before != wanted {
        let tmp = "/etc/caddy/Caddyfile.nordgrid";
        fs::write(tmp, &wanted)?;
        fs::set_permissions(tmp, fs::Permissions::from_mode(0o644))?;
        run("caddy", &["validate", "--adapter", "caddyfile", "--config", tmp]).await?;
        fs::rename(tmp, CADDYFILE)?;
        if let Err(e) = run("systemctl", &["reload-or-restart", "caddy"]).await {
            // Put the old file back, so the next heartbeat sees the difference and tries again.
            fs::write(CADDYFILE, before)?;
            return Err(e);
        }
        tracing::info!("applied new proxy configuration for {:?} {:?}", c.app_hosts, c.as2_hosts);
    } else if !service_active("caddy").await {
        run("systemctl", &["start", "caddy"]).await?;
    }
    let mut changed = false;
    for (key, value) in gateway_settings(c) {
        if value.contains(char::is_control) {
            bail!("refusing an invalid value for {key}");
        }
        if read_env(key).unwrap_or_default() != value {
            set_env(key, &value)?;
            changed = true;
        }
    }
    if changed && !standby && service_active("nordgrid").await {
        run("systemctl", &["restart", "nordgrid"]).await?;
    }
    Ok(())
}

pub struct Metrics {
    pub disk_total: u64,
    pub disk_free: u64,
    pub mem_total: u64,
    pub mem_available: u64,
    pub load1: f64,
}

pub fn metrics() -> Metrics {
    let (disk_total, disk_free) = rustix::fs::statvfs("/var/lib")
        .map(|s| (s.f_blocks * s.f_frsize, s.f_bavail * s.f_frsize))
        .unwrap_or((0, 0));
    let mem = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let field = |k: &str| {
        mem.lines()
            .find(|l| l.starts_with(k))
            .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    };
    let load1 = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse().ok())
        .unwrap_or(0.0);
    Metrics { disk_total, disk_free, mem_total: field("MemTotal:"), mem_available: field("MemAvailable:"), load1 }
}

/// Changes whenever anything a snapshot would contain has changed.
pub fn data_fingerprint() -> u64 {
    use std::hash::{Hash, Hasher};
    fn walk(dir: &Path, top: bool, h: &mut impl Hasher) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let n = e.file_name().to_string_lossy().to_string();
            let Ok(m) = e.metadata() else { continue };
            if m.is_dir() {
                if n != "logs" && !(top && n == "vault") {
                    walk(&e.path(), false, h);
                }
            } else if !n.ends_with("-shm") && !n.ends_with(".tmp") {
                (n, m.len(), m.modified().ok()).hash(h);
            }
        }
    }
    let mut h = std::collections::hash_map::DefaultHasher::new();
    walk(Path::new(DATA), true, &mut h);
    h.finish()
}

pub fn dir_size(dir: &Path) -> u64 {
    let Ok(rd) = fs::read_dir(dir) else { return 0 };
    rd.flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_size(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caddyfile_rejects_injection_and_separates_hosts() {
        let mut c = DesiredConfig {
            app_hosts: vec!["acme.app.example.com".into(), "edi.acme.example".into()],
            as2_hosts: vec!["acme.as2.example.com".into()],
            tls: "acme".into(),
            acme_email: Some("ops@example.com".into()),
            ..Default::default()
        };
        let f = render_caddyfile(&c).unwrap();
        assert!(f.contains("acme.app.example.com, edi.acme.example {"));
        assert!(f.contains("email ops@example.com") && !f.contains("tls internal"));
        // The partner-facing host must never expose the management port.
        let as2 = f.split("acme.as2.example.com {").nth(1).unwrap();
        assert!(as2.contains("127.0.0.1:10080") && !as2.contains("127.0.0.1:8080"));
        c.app_hosts.push("x.com {\n respond hi\n}".into());
        assert!(render_caddyfile(&c).is_err());
    }
}

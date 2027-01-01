//! Signs of a break-in, and missing updates, on the server this runs on. The agent uses it on customer servers
//! and the control plane on its own. It only collects: what is normal is decided and remembered elsewhere, where
//! someone who broke in here cannot change it.

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use nordgrid_core::fleet::{HostLogin, HostReport};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::process::Command;

/// Where a break-in leaves a way back in: keys, rights, scheduled jobs, services and programs outside any package.
const WATCHED: &[&str] = &[
    "/root/.ssh",
    "/etc/ssh/sshd_config",
    "/etc/ssh/sshd_config.d",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.hourly",
    "/etc/cron.daily",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/var/spool/cron/crontabs",
    "/etc/systemd/system",
    "/etc/ld.so.preload",
    "/etc/rc.local",
    "/usr/local/bin",
    "/usr/local/sbin",
];
/// Checking every installed package reads the whole system, so it is done less often than the rest.
const PACKAGES_EVERY: Duration = Duration::from_secs(6 * 3600);
const CHECK_AGAIN: Duration = Duration::from_secs(300);
const MAX_LOGINS: usize = 20;

pub struct Watch {
    programs: Vec<PathBuf>,
    updates_due: Option<DateTime<Utc>>,
    altered: Vec<String>,
    /// Seen once. An update being installed looks the same for a moment, so a file counts from the second time.
    suspects: Vec<String>,
    next_packages: Instant,
}

impl Watch {
    /// `updates_due` is the value from the last report, so that a restart does not start the count again.
    pub fn new(programs: Vec<PathBuf>, updates_due: Option<DateTime<Utc>>) -> Self {
        Self { programs, updates_due, altered: vec![], suspects: vec![], next_packages: Instant::now() }
    }

    /// Meant to be called about once a minute.
    pub async fn look(&mut self) -> HostReport {
        let mut errors = Vec::new();
        if Instant::now() >= self.next_packages {
            match altered_files().await {
                Ok(v) => (self.altered, self.suspects) = v.into_iter().partition(|p| self.altered.contains(p) || self.suspects.contains(p)),
                Err(e) => errors.push(format!("{e:#}")),
            }
            match updates_wait().await {
                Ok(true) => self.updates_due = self.updates_due.or(Some(Utc::now())),
                Ok(false) => self.updates_due = None,
                Err(e) => errors.push(format!("{e:#}")),
            }
            self.next_packages = Instant::now() + if errors.is_empty() && self.suspects.is_empty() { PACKAGES_EVERY } else { CHECK_AGAIN };
        }
        let logins = logins().await.unwrap_or_else(|e| {
            errors.push(format!("{e:#}"));
            vec![]
        });
        let (programs, altered) = (self.programs.clone(), self.altered.clone());
        let (files, programs) = tokio::task::spawn_blocking(move || {
            let mut files = watched_files();
            files.extend(altered.iter().filter_map(|p| Some((p.clone(), hash_file(Path::new(p))?))));
            let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            (files, programs.iter().filter_map(|p| Some((name(p), hash_file(p)?))).collect())
        })
        .await
        .unwrap_or_default();
        HostReport {
            logins,
            files,
            programs,
            updates_due: [self.updates_due, lists_too_old()].into_iter().flatten().min(),
            reboot_due: changed_at("/run/reboot-required"),
            error: (!errors.is_empty()).then(|| errors.join("; ")),
        }
    }
}

async fn output(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd).args(args).env("LC_ALL", "C").output().await.with_context(|| format!("run {cmd}"))?;
    // Several of these tools exit with an error code when they merely found nothing.
    if !out.status.success() && out.stdout.is_empty() && !out.stderr.is_empty() {
        bail!("{cmd} failed: {}", String::from_utf8_lossy(&out.stderr).trim().chars().take(300).collect::<String>());
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn changed_at(path: &str) -> Option<DateTime<Utc>> {
    fs::metadata(path).ok()?.modified().ok().map(Into::into)
}

// ---- Sign-ins ----

async fn logins() -> Result<Vec<HostLogin>> {
    // The message id is logind's "session started". It also covers the console, where SSH says nothing.
    let raw = output(
        "journalctl",
        &["-q", "--no-pager", "-o", "json", "--since", "-24h", "-g", "^(Accepted|New session)", "MESSAGE_ID=8d45620c1a4348dbb17410da57c60c66", "+", "_COMM=sshd", "+", "_COMM=sshd-session"],
    )
    .await?;
    Ok(parse_logins(&raw))
}

/// One line for each day, user and address.
fn parse_logins(raw: &str) -> Vec<HostLogin> {
    let entries: Vec<Value> = raw.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    let text = |e: &Value, k: &str| e[k].as_str().unwrap_or("").to_string();
    let mut ssh = HashSet::new();
    let mut found = Vec::new();
    for e in &entries {
        let Some(at) = text(e, "__REALTIME_TIMESTAMP").parse().ok().and_then(DateTime::from_timestamp_micros) else { continue };
        let message = text(e, "MESSAGE");
        if let ["Accepted", _, "for", user, "from", address, ..] = message.split_whitespace().collect::<Vec<_>>()[..] {
            ssh.insert(text(e, "_PID"));
            found.push((HostLogin { at, user: user.into(), from: Some(address.into()) }, None));
        } else if !e["USER_ID"].is_null() && !message.contains("class 'manager") {
            found.push((HostLogin { at, user: text(e, "USER_ID"), from: None }, Some(text(e, "LEADER"))));
        }
    }
    let mut seen = BTreeSet::new();
    // An SSH sign-in also starts a session. It belongs to the process that logged the address.
    let mut v: Vec<HostLogin> = found.into_iter().filter(|(_, leader)| leader.as_ref().is_none_or(|l| !ssh.contains(l))).map(|(l, _)| l).collect();
    v.sort_by_key(|l| l.at);
    v.retain(|l| seen.insert((l.at.date_naive(), l.user.clone(), l.from.clone())));
    v.split_off(v.len().saturating_sub(MAX_LOGINS))
}

// ---- Files ----

fn hash_file(p: &Path) -> Option<String> {
    let mut h = Sha256::new();
    std::io::copy(&mut fs::File::open(p).ok()?, &mut h).ok()?;
    Some(hex::encode(h.finalize()))
}

fn watched_files() -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let homes = fs::read_dir("/home").into_iter().flatten().flatten().map(|e| e.path().join(".ssh"));
    for p in WATCHED.iter().map(PathBuf::from).chain(homes) {
        collect(&p, &mut found);
    }
    if let Ok(accounts) = fs::read_to_string("/etc/passwd") {
        found.insert("/etc/passwd".into(), hex::encode(Sha256::digest(usable_accounts(&accounts))));
    }
    found
}

fn collect(p: &Path, found: &mut BTreeMap<String, String>) {
    let Ok(m) = fs::symlink_metadata(p) else { return };
    let hash = if m.is_dir() {
        for e in fs::read_dir(p).into_iter().flatten().flatten() {
            collect(&e.path(), found);
        }
        return;
    } else if m.is_symlink() {
        let target = fs::read_link(p).unwrap_or_default();
        // How a service is switched on or off. The service itself belongs to a package or is watched here.
        if ["/usr/lib/systemd/", "/lib/systemd/", "/etc/systemd/system/", "/dev/null"].iter().any(|d| target.to_string_lossy().starts_with(d)) {
            return;
        }
        Some(hex::encode(Sha256::digest(target.to_string_lossy().as_bytes())))
    } else if m.is_file() && !p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("known_hosts")) {
        hash_file(p)
    } else {
        None
    };
    if let Some(h) = hash {
        found.insert(p.to_string_lossy().into_owned(), h);
    }
}

/// Packages add accounts for their services all the time. Only those that can sign in, or are root, matter.
fn usable_accounts(passwd: &str) -> String {
    let usable = |l: &&str| {
        let f: Vec<&str> = l.split(':').collect();
        f.get(2) == Some(&"0") || !f.last().is_some_and(|s| ["/nologin", "/false", "/sync"].iter().any(|n| s.ends_with(n)))
    };
    passwd.lines().filter(usable).collect::<Vec<_>>().join("\n")
}

/// Files that no longer have the contents their package installed.
async fn altered_files() -> Result<Vec<String>> {
    Ok(parse_verify(&output("nice", &["-n", "19", "dpkg", "--verify"]).await?))
}

/// Lines look like `??5?????? c /etc/some/file`, where 5 means other contents and c a settings file.
fn parse_verify(raw: &str) -> Vec<String> {
    let changed = |l: &&str| l.as_bytes().get(2) == Some(&b'5') && l.as_bytes().get(10) == Some(&b' ');
    raw.lines().filter(changed).filter_map(|l| l.get(12..)).map(String::from).collect()
}

// ---- Updates ----

async fn updates_wait() -> Result<bool> {
    Ok(security_updates(&output("nice", &["-n", "19", "apt-get", "-s", "--with-new-pkgs", "upgrade"]).await?))
}

fn security_updates(raw: &str) -> bool {
    raw.lines().filter(|l| l.starts_with("Inst ")).any(|l| ["-security", "Debian-Security", "cloudsmith/caddy"].iter().any(|s| l.contains(s)))
}

/// Without fresh lists nothing ever seems to be missing. The time of the last refresh, if it is long ago.
fn lists_too_old() -> Option<DateTime<Utc>> {
    let uptime: f64 = fs::read_to_string("/proc/uptime").ok()?.split_whitespace().next()?.parse().ok()?;
    // A server that was off for a while gets a day to catch up.
    if uptime < 86400.0 {
        return None;
    }
    // Before the first refresh, count from the installation.
    let last = changed_at("/var/lib/apt/periodic/update-stamp").or(changed_at("/etc/apt/apt.conf.d/52nordgrid"))?;
    (Utc::now() - last > chrono::Duration::days(2)).then_some(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_ins_are_found_once_with_their_address() {
        let ssh = |us: u64, pid: &str, ip: &str| format!(r#"{{"__REALTIME_TIMESTAMP":"{us}","_PID":"{pid}","_COMM":"sshd","MESSAGE":"Accepted publickey for root from {ip} port 5 ssh2: ED25519 SHA256:x"}}"#);
        let session = |us: u64, leader: &str, user: &str, more: &str| format!(r#"{{"__REALTIME_TIMESTAMP":"{us}","_PID":"1","USER_ID":"{user}","LEADER":"{leader}","MESSAGE":"New session 1 of user {user}{more}."}}"#);
        let t = 1_798_109_521_914_247;
        let raw = [
            ssh(t, "70", "192.0.2.1"),
            session(t + 10, "70", "root", ""),
            ssh(t + 20, "71", "192.0.2.1"),
            session(t + 30, "71", "root", ""),
            session(t + 40, "99", "ops", ""),
            session(t + 50, "98", "ops", " with class 'manager' and type 'unspecified'"),
            "not json".into(),
        ]
        .join("\n");
        let v: Vec<_> = parse_logins(&raw).into_iter().map(|l| (l.user, l.from)).collect();
        assert_eq!(v, [("root".into(), Some("192.0.2.1".into())), ("ops".into(), None)]);
        assert!(parse_logins("").is_empty());
    }

    #[test]
    fn only_changed_programs_count_not_settings_or_missing_files() {
        let raw = "missing     /etc/apparmor.d/disable\nmissing   c /etc/a\n??5?????? c /etc/caddy/Caddyfile\n?????????   /boot/vmlinuz\n??5??????   /usr/sbin/sshd\n";
        assert_eq!(parse_verify(raw), ["/usr/sbin/sshd"]);
    }

    #[test]
    fn new_service_accounts_are_ignored_but_new_people_are_not() {
        let base = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n";
        let with = |l: &str| usable_accounts(&format!("{base}{l}"));
        assert_eq!(usable_accounts(base), with("caddy:x:999:999::/var/lib/caddy:/usr/sbin/nologin\n"));
        assert_ne!(usable_accounts(base), with("eve:x:1000:1000::/home/eve:/bin/sh\n"));
        assert_ne!(usable_accounts(base), with("eve:x:0:0::/:/usr/sbin/nologin\n"));
    }

    #[test]
    fn security_and_caddy_updates_count() {
        assert!(security_updates("Inst libc6 [2.39-0ubuntu8.13] (2.39-0ubuntu8.14 Ubuntu:24.04/noble-security [amd64])"));
        assert!(security_updates("Inst openssl [3.0.15] (3.0.17 Debian-Security:12/stable-security [arm64])"));
        assert!(security_updates("Inst caddy [2.11.8] (2.11.9 cloudsmith/caddy/stable:any-version [amd64])"));
        assert!(!security_updates("Conf libc6 (2.39 Ubuntu:24.04/noble-security [amd64])\nInst x [1] (2 Ubuntu:24.04/noble-updates [all])"));
    }
}

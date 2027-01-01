//! Wire types shared by the gateway, the tenant agent and the control plane.

use anyhow::{Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Set by the release build, so a build reports exactly the version it was released as.
pub const VERSION: &str = match option_env!("NORDGRID_BUILD_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner = Sha256::new()
        .chain_update(block.map(|b| b ^ 0x36))
        .chain_update(data)
        .finalize();
    Sha256::new()
        .chain_update(block.map(|b| b ^ 0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// Constant-time comparison. Both sides are hashed so length does not leak.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let (a, b) = (Sha256::digest(a), Sha256::digest(b));
    a.iter().zip(b.iter()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

// ---- Single sign-on from the control plane into a tenant gateway ----

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SsoTicket {
    pub tenant: String,
    pub email: String,
    /// "admin" (full access) or "viewer" (read-only)
    pub role: String,
    /// Set when NORDGRID staff open the gateway under an approved support session.
    #[serde(default)]
    pub support: bool,
    /// Unique id; a gateway accepts each ticket once.
    pub jti: String,
    /// Ticket must be redeemed before this time.
    pub exp: DateTime<Utc>,
    /// The resulting gateway session ends no later than this.
    pub session_exp: DateTime<Utc>,
}

impl SsoTicket {
    pub fn sign(&self, secret: &str) -> Result<String> {
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(self)?);
        let sig = hmac_sha256(secret.as_bytes(), format!("ng-sso-v1.{body}").as_bytes());
        Ok(format!("{body}.{}", URL_SAFE_NO_PAD.encode(sig)))
    }

    pub fn verify(token: &str, secret: &str, tenant: &str, now: DateTime<Utc>) -> Result<Self> {
        let Some((body, sig)) = token.trim().split_once('.') else {
            bail!("malformed sign-in ticket");
        };
        let expected = hmac_sha256(secret.as_bytes(), format!("ng-sso-v1.{body}").as_bytes());
        let given = URL_SAFE_NO_PAD.decode(sig).unwrap_or_default();
        if secret.len() < 32 || !ct_eq(&expected, &given) {
            bail!("invalid sign-in ticket signature");
        }
        let t: SsoTicket = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(body)?)?;
        if t.tenant != tenant {
            bail!("sign-in ticket belongs to another gateway");
        }
        if t.exp < now || t.session_exp < now {
            bail!("sign-in ticket has expired");
        }
        if !matches!(t.role.as_str(), "admin" | "viewer") {
            bail!("unknown role in sign-in ticket");
        }
        Ok(t)
    }
}

// ---- Gateway telemetry (GET /api/fleet/summary) ----

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct GatewaySummary {
    pub version: String,
    pub uptime_secs: u64,
    pub ready: bool,
    pub encryption_at_rest: bool,
    pub connections: Vec<ConnectionInfo>,
    pub certificates: Vec<CertInfo>,
    /// Messages that ended FAILED during the last 24 hours.
    pub failed_24h: i64,
    /// Background jobs that used up all retries.
    pub dead_jobs: i64,
    pub pending_jobs: i64,
    pub sftp_bans: i64,
    pub last_message_at: Option<DateTime<Utc>>,
    /// Newest first, last three calendar months, keyed "YYYY-MM".
    pub usage: BTreeMap<String, MonthUsage>,
    pub webhook_configured: bool,
    /// Every document from before this time is in document storage.
    pub documents_moved_until: Option<DateTime<Utc>>,
    /// Size of all documents that have been moved there and deleted from the server.
    pub documents_moved_bytes: u64,
    /// Why old documents could not be moved.
    pub documents_error: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct MonthUsage {
    pub inbound: i64,
    pub outbound: i64,
    pub bytes: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub name: String,
    pub protocol: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertInfo {
    pub alias: String,
    pub kind: String,
    pub not_after: Option<DateTime<Utc>>,
}

// ---- Agent <-> control plane ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub token: String,
    pub hostname: String,
    pub arch: String,
    pub os: String,
    pub agent_version: String,
    /// The operator supplied the recovery key, needed to restore a managed gateway.
    #[serde(default)]
    pub has_recovery_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollResponse {
    pub tenant_id: String,
    pub tenant_slug: String,
    pub machine_id: String,
    pub agent_secret: String,
    pub sso_secret: String,
    /// Present for hosted tenants. Managed servers generate and keep their own key.
    pub recovery_key: Option<String>,
    /// True when the tenant already has backups that this machine must restore before it starts.
    pub restore_required: bool,
    pub config: DesiredConfig,
}

/// State the agent keeps the machine converged to. Sent with every heartbeat reply.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct DesiredConfig {
    /// Host names that serve the dashboard and API.
    pub app_hosts: Vec<String>,
    /// Host names that serve the partner AS2 endpoint.
    pub as2_hosts: Vec<String>,
    /// "acme" or "internal" (self-signed, for private networks and tests).
    pub tls: String,
    pub acme_email: Option<String>,
    pub backups_enabled: bool,
    pub backup_interval_secs: u64,
    /// Another server has taken over. The gateway must stay off, even if this one was only thought to be dead.
    pub replaced: bool,
    /// Where the gateway moves old documents. None leaves the gateway's own settings alone.
    pub documents: Option<DocumentsConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct DocumentsConfig {
    pub url: String,
    pub token: String,
    /// How many days documents stay on the server.
    pub days: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Heartbeat {
    pub agent_version: String,
    pub gateway_active: bool,
    pub summary: Option<GatewaySummary>,
    pub disk_total: u64,
    pub disk_free: u64,
    pub mem_total: u64,
    pub mem_available: u64,
    pub load1: f64,
    pub vault_bytes: u64,
    pub last_snapshot_at: Option<DateTime<Utc>>,
    pub last_vault_sync_at: Option<DateTime<Utc>>,
    pub last_verified_at: Option<DateTime<Utc>>,
    pub backup_error: Option<String>,
    pub config_error: Option<String>,
    /// Gateway is held back on purpose (waiting for a restore, drained or decommissioned).
    pub standby: bool,
    pub jobs: Vec<JobReport>,
    /// None until the first look, shortly after the agent has started.
    pub host: Option<HostReport>,
}

/// What a server says about itself outside the gateway: signs of a break-in, and missing updates.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct HostReport {
    /// Sign-ins to the operating system during the last 24 hours, oldest first.
    pub logins: Vec<HostLogin>,
    /// SHA-256 of files that a break-in usually changes, and of package files that differ from their package.
    pub files: BTreeMap<String, String>,
    /// SHA-256 of the installed NORDGRID programs.
    pub programs: BTreeMap<String, String>,
    /// Since when security updates have been waiting.
    pub updates_due: Option<DateTime<Utc>>,
    /// Since when a restart has been needed to finish an update.
    pub reboot_due: Option<DateTime<Utc>>,
    /// Part of this could not be checked.
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostLogin {
    pub at: DateTime<Utc>,
    pub user: String,
    /// None when it was not over SSH, for example at the console.
    pub from: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatReply {
    pub config: DesiredConfig,
    pub jobs: Vec<AgentJob>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentJob {
    pub id: String,
    #[serde(flatten)]
    pub kind: JobKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", content = "params", rename_all = "snake_case")]
pub enum JobKind {
    /// Install a release, restart the gateway, roll back if it does not become ready.
    Upgrade { version: String },
    /// Take and upload a snapshot now.
    Backup,
    /// Download the newest snapshot and prove it can be restored.
    VerifyBackup,
    /// Restore the newest backup into this machine and start the gateway.
    Restore,
    /// Stop the gateway and upload a final backup. The machine stays in standby.
    /// With `force` it stays stopped even if that backup fails, because another server takes over anyway.
    Drain { force: bool },
    /// Leave standby and start the gateway.
    Resume,
    RestartGateway,
    /// Return recent service logs for support.
    Diagnostics,
}

impl JobKind {
    pub fn name(&self) -> &'static str {
        match self {
            JobKind::Upgrade { .. } => "upgrade",
            JobKind::Backup => "backup",
            JobKind::VerifyBackup => "verify_backup",
            JobKind::Restore => "restore",
            JobKind::Drain { .. } => "drain",
            JobKind::Resume => "resume",
            JobKind::RestartGateway => "restart_gateway",
            JobKind::Diagnostics => "diagnostics",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobReport {
    pub id: String,
    /// running | succeeded | failed
    pub status: String,
    pub detail: String,
}

// ---- Backups: the agent uploads through short-lived signed URLs and never holds storage keys ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadRequest {
    /// "snapshot" (databases and SFTP files) or "vault" (new evidence capsules)
    pub kind: String,
    pub size: u64,
    pub sha256: String,
    pub md5_base64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadGrant {
    pub object_id: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
}

/// Asks for permission to store or fetch one old document. The gateway never holds storage keys either.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocumentRequest {
    /// The document's folder in the vault: "YYYY/MM/<id>"
    pub name: String,
    /// Set to store the document, absent to fetch it.
    pub md5_base64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocumentGrant {
    pub url: String,
    pub headers: BTreeMap<String, String>,
}

/// Everything needed to rebuild a gateway: one snapshot plus every vault segment, oldest first.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreManifest {
    pub tenant_slug: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub snapshot: BackupObject,
    pub vault: Vec<BackupObject>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupObject {
    pub url: String,
    pub sha256: String,
    pub size: u64,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub version: String,
    pub arch: String,
    pub sha256: String,
    pub size: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn hmac_matches_rfc4231_vector() {
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn sso_ticket_rejects_tampering_wrong_tenant_and_expiry() {
        let secret = "s".repeat(64);
        let now = Utc::now();
        let t = SsoTicket {
            tenant: "t1".into(),
            email: "a@example.com".into(),
            role: "viewer".into(),
            support: false,
            jti: "1".into(),
            exp: now + Duration::seconds(60),
            session_exp: now + Duration::hours(8),
        };
        let tok = t.sign(&secret).unwrap();
        assert_eq!(SsoTicket::verify(&tok, &secret, "t1", now).unwrap(), t);
        assert!(SsoTicket::verify(&tok, &"x".repeat(64), "t1", now).is_err());
        assert!(SsoTicket::verify(&tok, &secret, "t2", now).is_err());
        assert!(SsoTicket::verify(&tok, &secret, "t1", now + Duration::minutes(5)).is_err());
        assert!(SsoTicket::verify(&tok, "", "t1", now).is_err());
        let mut forged = t.clone();
        forged.role = "admin".into();
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).unwrap());
        let sig = tok.split_once('.').unwrap().1;
        assert!(SsoTicket::verify(&format!("{body}.{sig}"), &secret, "t1", now).is_err());
    }
}

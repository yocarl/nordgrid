mod api;
mod documents;
mod fleet;
mod guide;
mod mcp;
mod sandbox;
mod worker;

use anyhow::Result;
use clap::{Parser, Subcommand};
use nordgrid_as2::As2Engine;
use nordgrid_core::db::Database;
use nordgrid_core::logs::LogHub;
use nordgrid_core::models::{
    FaultProfile, InboundHook, ListenerStatus, MessageStatus, PartnerConnection, Protocol,
};
use nordgrid_core::offload::{limit_arenas, off_workers};
use nordgrid_core::openas2_migrate::migrate_from_dir;
use nordgrid_core::secrets::SecretCipher;
use nordgrid_core::vault::WormVault;
use nordgrid_crypto::certs::{generate_ssh_ed25519, generate_x509_rsa};
use nordgrid_oftp2::Oftp2Engine;
use nordgrid_sftp::{BannedIpEntry, SftpEngine};
use sandbox::{CreateSandboxReq, SandboxManager, SandboxSendReq, UpdateSandboxConfigReq};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc, watch};
use worker::{ProductionWorker, validate_production_webhook_url};

#[derive(Parser, Debug)]
#[command(name = "nordgrid", version, about = "NORDGRID — Zero-Java Cross-Platform B2B Gateway (AS2 1.2 · SFTP · OFTP2)")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the NORDGRID gateway with AS2, SFTP, OFTP2 and the management Dashboard
    Serve {
        /// Cross-platform data directory (SQLite WAL, stored documents, SFTP virtual store, JSONL logs)
        #[arg(long, env = "NORDGRID_DATA_DIR", default_value = "nordgrid-data")]
        data_dir: PathBuf,
        /// Dashboard UI + REST API + Live SSE bind address
        #[arg(long, env = "NORDGRID_HTTP_ADDR", default_value = "127.0.0.1:8080")]
        http_addr: String,
        /// Dedicated AS2 1.2 partner receiver bind address
        #[arg(long, env = "NORDGRID_AS2_ADDR", default_value = "127.0.0.1:10080")]
        as2_addr: String,
        /// Embedded SFTP server bind address
        #[arg(long, env = "NORDGRID_SFTP_ADDR", default_value = "127.0.0.1:2222")]
        sftp_addr: String,
        /// RFC 5024 OFTP2 server bind address
        #[arg(long, env = "NORDGRID_OFTP2_ADDR", default_value = "127.0.0.1:6619")]
        oftp2_addr: String,
        /// Extra OFTP2 bind address for partners without TLS, who are greeted there without delay (e.g. 0.0.0.0:3305; off unless set)
        #[arg(long, env = "NORDGRID_OFTP2_PLAIN_ADDR")]
        oftp2_plain_addr: Option<String>,
        /// Disable automatic seeding of loopback demo certificates and partner connections
        #[arg(long, default_value_t = false)]
        no_demo_seed: bool,
        /// Run in production mode (strict asymmetric keys, disables demo seeding, requires --api-token & --master-key)
        #[arg(long, env = "NORDGRID_PRODUCTION", default_value_t = false)]
        production: bool,
        /// Bearer / Dashboard API token protecting management API & /mcp (required in --production mode)
        #[arg(long, env = "NORDGRID_API_TOKEN")]
        api_token: Option<String>,
        /// AES-256-GCM master key encrypting private keys & passwords at rest in SQLite (required in --production; e.g. `openssl rand -hex 32`)
        #[arg(long, env = "NORDGRID_MASTER_KEY")]
        master_key: Option<String>,
        /// Trust X-Forwarded-For / X-Forwarded-Proto headers from a reverse proxy (Caddy/Nginx)
        #[arg(long, env = "NORDGRID_TRUST_PROXY", default_value_t = false)]
        trust_proxy: bool,
        /// Public HTTPS base URL (e.g. https://as2.customer.example) shown in partner Exchange Sheets
        #[arg(long, env = "NORDGRID_PUBLIC_URL")]
        public_url: Option<String>,
        /// Optional gateway-wide default Corner-4 webhook URL for verified inbound documents
        #[arg(long, env = "NORDGRID_WEBHOOK_URL")]
        webhook_url: Option<String>,
        /// Optional HMAC-SHA256 signing secret for default Corner-4 webhook
        #[arg(long, env = "NORDGRID_WEBHOOK_SECRET")]
        webhook_secret: Option<String>,
        /// Optional operational alert webhook URL (dead-lettered transfers, Async MDN timeouts, cert expiry, SFTP bans)
        #[arg(long, env = "NORDGRID_ALERT_WEBHOOK_URL")]
        alert_webhook_url: Option<String>,
        /// Allow Corner-4 / alert webhooks targeting RFC 1918 private LAN/VPN IPs (cloud metadata always blocked; omit or leave empty to preserve saved UI setting)
        #[arg(long, env = "NORDGRID_ALLOW_PRIVATE_WEBHOOKS")]
        allow_private_webhooks: Option<String>,
    },
    /// Run the built-in guardrailed AI MCP server over stdio (for Claude Desktop, Cursor, T3 Code)
    Mcp {
        /// Cross-platform data directory (used without --server-url)
        #[arg(long, env = "NORDGRID_DATA_DIR", default_value = "nordgrid-data")]
        data_dir: PathBuf,
        /// Address of a running NORDGRID server. All calls go to it, and fail if it does not answer
        #[arg(long, env = "NORDGRID_SERVER_URL")]
        server_url: Option<String>,
        /// Optional Bearer token when proxying to an authenticated NORDGRID server
        #[arg(long, env = "NORDGRID_API_TOKEN")]
        api_token: Option<String>,
        /// Optional AES-256-GCM master key if opening an encrypted local SQLite database directly
        #[arg(long, env = "NORDGRID_MASTER_KEY")]
        master_key: Option<String>,
    },
    /// Audit and import legacy OpenAS2 config.xml & partnerships.xml into NORDGRID
    MigrateOpenas2 {
        /// Path to OpenAS2 config directory containing partnerships.xml
        #[arg(default_value = "reference/openas2/Server/src/config")]
        config_dir: PathBuf,
        #[arg(long, default_value = "nordgrid-data")]
        data_dir: PathBuf,
        /// Apply imported partnerships directly into SQLite database
        #[arg(long, default_value_t = false)]
        apply: bool,
        /// Optional AES-256-GCM master key if writing into an encrypted SQLite database
        #[arg(long, env = "NORDGRID_MASTER_KEY")]
        master_key: Option<String>,
    },
    /// Write a consistent copy of the data directory (without vault and logs) while the gateway runs
    Snapshot {
        #[arg(long, env = "NORDGRID_DATA_DIR", default_value = "nordgrid-data")]
        data_dir: PathBuf,
        /// New directory to create
        #[arg(long)]
        out: PathBuf,
    },
    /// Check that a data directory is intact and that the master key decrypts its secrets
    VerifyData {
        #[arg(long, env = "NORDGRID_DATA_DIR", default_value = "nordgrid-data")]
        data_dir: PathBuf,
        #[arg(long, env = "NORDGRID_MASTER_KEY")]
        master_key: Option<String>,
    },
    /// Run a live end-to-end wire round-trip self-test across AS2 1.2, SFTP, and OFTP2
    SelfTest {
        #[arg(long, default_value = "nordgrid-selftest-data")]
        data_dir: PathBuf,
    },
}

fn main() -> Result<()> {
    limit_arenas();
    run()
}

#[tokio::main]
async fn run() -> Result<()> {
    // Install rustls ring crypto provider cross-platform (Linux, Windows, macOS)
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    // For stdio MCP mode, write tracing logs to stderr so stdout stays pure JSON-RPC 2.0!
    let is_mcp_stdio = matches!(cli.command, Some(Commands::Mcp { .. }));
    if is_mcp_stdio {
        tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
            )
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info,russh=warn")),
            )
            .init();
    }

    let env_bool = |k: &str| {
        std::env::var(k)
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false)
    };
    let env_opt = |k: &str| {
        std::env::var(k)
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let default_prod = env_bool("NORDGRID_PRODUCTION");
    let default_api_token = env_opt("NORDGRID_API_TOKEN");
    let default_master_key = env_opt("NORDGRID_MASTER_KEY");
    match cli.command.unwrap_or(Commands::Serve {
        data_dir: PathBuf::from("nordgrid-data"),
        http_addr: "127.0.0.1:8080".into(),
        as2_addr: "127.0.0.1:10080".into(),
        sftp_addr: "127.0.0.1:2222".into(),
        oftp2_addr: "127.0.0.1:6619".into(),
        oftp2_plain_addr: env_opt("NORDGRID_OFTP2_PLAIN_ADDR"),
        no_demo_seed: false,
        production: default_prod,
        api_token: default_api_token,
        master_key: default_master_key,
        trust_proxy: env_bool("NORDGRID_TRUST_PROXY"),
        public_url: env_opt("NORDGRID_PUBLIC_URL"),
        webhook_url: env_opt("NORDGRID_WEBHOOK_URL"),
        webhook_secret: env_opt("NORDGRID_WEBHOOK_SECRET"),
        alert_webhook_url: env_opt("NORDGRID_ALERT_WEBHOOK_URL"),
        allow_private_webhooks: env_opt("NORDGRID_ALLOW_PRIVATE_WEBHOOKS"),
    }) {
        Commands::Serve {
            data_dir,
            http_addr,
            as2_addr,
            sftp_addr,
            oftp2_addr,
            oftp2_plain_addr,
            no_demo_seed,
            production,
            api_token,
            master_key,
            trust_proxy,
            public_url,
            webhook_url,
            webhook_secret,
            alert_webhook_url,
            allow_private_webhooks,
        } => {
            let parsed_allow_private = parse_optional_bool_flag(
                "NORDGRID_ALLOW_PRIVATE_WEBHOOKS / --allow-private-webhooks",
                allow_private_webhooks,
            )?;
            run_server(ServerOpts {
                data_dir,
                http_addr,
                as2_addr,
                sftp_addr,
                oftp2_addr,
                oftp2_plain_addr: oftp2_plain_addr.filter(|a| !a.trim().is_empty()),
                seed_demo: !no_demo_seed && !production,
                production,
                api_token,
                master_key,
                trust_proxy,
                public_url,
                webhook_url,
                webhook_secret,
                alert_webhook_url,
                allow_private_webhooks: parsed_allow_private,
            })
            .await
        }
        Commands::Mcp {
            data_dir,
            server_url,
            api_token,
            master_key,
        } => run_mcp_stdio_cmd(data_dir, server_url, api_token, master_key).await,
        Commands::MigrateOpenas2 {
            config_dir,
            data_dir,
            apply,
            master_key,
        } => {
            let report = migrate_from_dir(&config_dir)?;
            println!("=== NORDGRID OpenAS2 Migration & Security Audit ===");
            println!("Partners found: {} | Partnerships found: {}", report.partners_found, report.partnerships_found);
            println!("\nSecurity findings ({}):", report.security_findings.len());
            for f in &report.security_findings {
                let what = if f.changed_on_import { "CHANGED ON IMPORT" } else { "NOT CHANGED" };
                println!("  [{}] ({}) {}\n      {}: {}", f.severity, f.source, f.issue, what, f.action);
            }
            println!("\nCertificates are not imported. Add them in NORDGRID under the aliases that OpenAS2 used.");
            if apply {
                let cipher = match master_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(k) => Some(SecretCipher::from_raw_key(k)?),
                    None => None,
                };
                let db = Database::open_with_cipher(&data_dir.join("nordgrid.sqlite"), cipher)?;
                for c in &report.imported_connections {
                    let mut conn = c.clone();
                    if let Ok(Some(existing)) = db.get_connection(&conn.name) {
                        conn.id = existing.id;
                    }
                    db.upsert_connection(&conn)?;
                }
                println!("\nImported {} connections into {}", report.imported_connections.len(), data_dir.display());
            }
            Ok(())
        }
        Commands::Snapshot { data_dir, out } => nordgrid_core::fleet_db::snapshot(&data_dir, &out),
        Commands::VerifyData { data_dir, master_key } => {
            let path = data_dir.join("nordgrid.sqlite");
            nordgrid_core::fleet_db::integrity_check(&path)?;
            let cipher = match master_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(k) => Some(SecretCipher::from_raw_key(k)?),
                None => None,
            };
            let db = Database::open_with_cipher(&path, cipher.clone())?;
            let (certs, conns) = (db.list_certificates()?.len(), db.list_connections()?.len());
            db.get_delivery_settings()?;
            let sandboxes = sandbox::verify_files(&data_dir, cipher.as_ref())?;
            println!("OK: {conns} connection(s), {certs} certificate(s), {sandboxes} sandbox(es)");
            Ok(())
        }
        Commands::SelfTest { data_dir } => run_self_test(data_dir).await,
    }
}

async fn bootstrap_demo_data(
    db: &Database,
    logs: &LogHub,
    as2_addr: &str,
    sftp_addr: &str,
    oftp2_addr: &str,
) -> Result<()> {
    // 1. Ensure local RSA-2048 cert + demo partner RSA-2048 cert + demo SSH key exist
    if db.get_certificate_by_alias("nordgrid-local")?.is_none() {
        let local = generate_x509_rsa("nordgrid-local", "as2.nordgrid.local", "NORDGRID Local Gateway AB", 730, "x509_local")?;
        db.upsert_certificate(&local)?;
        logs.info("CRYPTO", "nordgrid::bootstrap", None, "Generated local RSA-2048 X.509 cert 'nordgrid-local'");
    }
    if db.get_certificate_by_alias("demo-partner")?.is_none() {
        let partner = generate_x509_rsa("demo-partner", "edi.fjordmart.example", "Demo Retail Partner AB", 730, "x509_partner")?;
        db.upsert_certificate(&partner)?;
        logs.info("CRYPTO", "nordgrid::bootstrap", None, "Generated partner RSA-2048 X.509 cert 'demo-partner'");
    }
    if db.get_certificate_by_alias("demo-sftp-key")?.is_none() {
        let ssh = generate_ssh_ed25519("demo-sftp-key", "ssh_partner", "demo-sftp@partner.example")?;
        db.upsert_certificate(&ssh)?;
        logs.info("CRYPTO", "nordgrid::bootstrap", None, "Generated Ed25519 SSH key 'demo-sftp-key'");
    }

    // 2. Seed all 3 ready-to-test loopback connections if DB is empty
    if db.list_connections()?.is_empty() {
        let sftp_port: u16 = sftp_addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(2222);
        let oftp2_port: u16 = oftp2_addr.rsplit(':').next().and_then(|p| p.parse().ok()).unwrap_or(6619);

        let mut as2_conn = PartnerConnection::new_default("Fjordmart Retail Direct (AS2 Loopback)".into(), Protocol::As2);
        as2_conn.description = "Live local AS2 1.2 loopback — RSA-SHA256 CMS signed, AES-256-CBC encrypted, ZLIB compressed, Signed Sync MDN".into();
        as2_conn.local_id = "NORDGRID_LOCAL".into();
        as2_conn.remote_id = "FJORDMART_SE".into();
        as2_conn.endpoint_url = format!("http://{}/as2", as2_addr);
        as2_conn.local_cert_alias = Some("nordgrid-local".into());
        as2_conn.partner_cert_alias = Some("demo-partner".into());
        db.upsert_connection(&as2_conn)?;

        let mut sftp_conn = PartnerConnection::new_default("Nordic ERP Direct (SFTP Loopback)".into(), Protocol::Sftp);
        sftp_conn.description = "Live embedded SFTP loopback — virtual chroot /inbound with atomic .tmp -> rename ingest".into();
        sftp_conn.local_id = "NORDGRID_LOCAL".into();
        sftp_conn.remote_id = "NORDIC_ERP_NO".into();
        sftp_conn.endpoint_url = format!("sftp://127.0.0.1:{}", sftp_port);
        sftp_conn.sftp_host = Some("127.0.0.1".into());
        sftp_conn.sftp_port = Some(sftp_port);
        sftp_conn.sftp_username = Some("demo-sftp".into());
        sftp_conn.local_cert_alias = Some("demo-sftp-key".into());
        sftp_conn.sftp_public_key = db.get_certificate_by_alias("demo-sftp-key")?.map(|c| c.pem_cert);
        sftp_conn.sftp_allowed_ips = vec!["127.0.0.1/32".into(), "::1/128".into()];
        db.upsert_connection(&sftp_conn)?;

        let mut oftp_conn = PartnerConnection::new_default("Granvik Plant Direct (OFTP2 Loopback)".into(), Protocol::Oftp2);
        oftp_conn.description = "Live RFC 5024 OFTP2 loopback — SSID/SFID/DATA/EFID + CMS encryption & signed EERP receipt".into();
        oftp_conn.local_id = "O0013NORDGRID001".into();
        oftp_conn.remote_id = "O0013GRANVIKAB1".into();
        oftp_conn.endpoint_url = format!("oftp2://127.0.0.1:{}", oftp2_port);
        oftp_conn.oftp2_host = Some("127.0.0.1".into());
        oftp_conn.oftp2_port = Some(oftp2_port);
        oftp_conn.oftp2_local_ssid = Some("O0013NORDGRID001".into());
        oftp_conn.oftp2_remote_ssid = Some("O0013GRANVIKAB1".into());
        oftp_conn.oftp2_password = Some(uuid::Uuid::new_v4().simple().to_string()[..8].to_uppercase());
        oftp_conn.oftp2_use_tls = false; // Stays on this computer
        oftp_conn.local_cert_alias = Some("nordgrid-local".into());
        oftp_conn.partner_cert_alias = Some("demo-partner".into());
        db.upsert_connection(&oftp_conn)?;

        logs.info("SYSTEM", "nordgrid::bootstrap", None, "Seeded 3 live loopback connections: AS2, SFTP, and OFTP2");
    }
    Ok(())
}

fn is_loopback_bind(addr: &str) -> bool {
    if let Ok(sock) = addr.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    let host = addr.rsplit_once(':').map(|(h, _)| h).unwrap_or(addr);
    matches!(host, "127.0.0.1" | "::1" | "[::1]" | "localhost")
}

struct ServerOpts {
    data_dir: PathBuf,
    http_addr: String,
    as2_addr: String,
    sftp_addr: String,
    oftp2_addr: String,
    oftp2_plain_addr: Option<String>,
    seed_demo: bool,
    production: bool,
    api_token: Option<String>,
    master_key: Option<String>,
    trust_proxy: bool,
    public_url: Option<String>,
    webhook_url: Option<String>,
    webhook_secret: Option<String>,
    alert_webhook_url: Option<String>,
    allow_private_webhooks: Option<bool>,
}

fn parse_optional_bool_flag(name: &str, raw: Option<String>) -> Result<Option<bool>> {
    let Some(val) = raw else {
        return Ok(None);
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(Some(true)),
        "0" | "false" | "no" => Ok(Some(false)),
        _ => anyhow::bail!(
            "invalid boolean value '{}' for {} (expected true/false/1/0/yes/no or empty)",
            val,
            name
        ),
    }
}

/// Listens for SIGTERM and Ctrl+C from the moment it is called; the returned future ends when one arrives.
fn shutdown_signal() -> std::io::Result<impl std::future::Future<Output = ()>> {
    #[cfg(unix)]
    let (mut terminate, mut ctrl_c) = {
        use tokio::signal::unix::{SignalKind, signal};
        (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?)
    };
    #[cfg(windows)]
    let (mut terminate, mut ctrl_c) =
        (tokio::signal::windows::ctrl_shutdown()?, tokio::signal::windows::ctrl_c()?);
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = ctrl_c.recv() => {}
        }
    })
}

async fn run_server(opts: ServerOpts) -> Result<()> {
    let ServerOpts {
        data_dir,
        http_addr,
        as2_addr,
        sftp_addr,
        oftp2_addr,
        oftp2_plain_addr,
        seed_demo,
        production,
        api_token,
        master_key,
        trust_proxy,
        public_url,
        webhook_url,
        webhook_secret,
        alert_webhook_url,
        allow_private_webhooks,
    } = opts;

    let cleaned_token = api_token
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());
    let cleaned_master_key = master_key
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty());

    if production {
        match cleaned_token.as_deref() {
            None => anyhow::bail!(
                "--production requires --api-token or NORDGRID_API_TOKEN (at least 16 characters, e.g. `openssl rand -hex 32`)"
            ),
            Some(tok) if tok.len() < 16 => anyhow::bail!(
                "--production requires --api-token / NORDGRID_API_TOKEN to be at least 16 characters"
            ),
            _ => {}
        }
        if cleaned_master_key.is_none() {
            anyhow::bail!(
                "--production requires --master-key or NORDGRID_MASTER_KEY (at least 32 characters, e.g. `openssl rand -hex 32`) for AES-256-GCM encryption of private keys and passwords at rest"
            );
        }
    }

    let cipher = match cleaned_master_key.as_deref() {
        Some(k) => Some(SecretCipher::from_raw_key(k)?),
        None => None,
    };

    let cleaned_public_url = public_url
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty());

    std::fs::create_dir_all(&data_dir)?;
    let documents = documents::Documents::from_env()?;
    let vault = WormVault::new(data_dir.join("vault"))?;
    let vault = match &documents {
        Some(d) => d.attach(vault, cipher.clone())?,
        None => vault,
    };
    let db = Database::open_with_cipher(&data_dir.join("nordgrid.sqlite"), cipher.clone())?;
    let clean_stop = db.take_clean_stop()?;
    let logs = LogHub::new(data_dir.join("logs"))?;
    let auth = api::ManagementAuth::from_optional_token(cleaned_token).with_sso(fleet::SsoAuth::from_env());

    // Fail FAST on startup if NORDGRID_MASTER_KEY cannot decrypt existing certificates/connections/settings,
    // and migrate any legacy plaintext secrets to AES-256-GCM before serving traffic!
    let migrated_secrets = db.verify_and_migrate_secrets()?;
    if migrated_secrets > 0 {
        logs.info(
            "SECURITY",
            "nordgrid::crypto",
            None,
            format!("Encrypted {} legacy plaintext secret record(s) at rest with AES-256-GCM", migrated_secrets),
        );
    }

    // Recover from any prior abrupt crash (SIGKILL/power loss) & migrate legacy AS2 dedup keys
    // BEFORE starting protocol listeners (fail-closed on DB errors so we never boot without replay protection!)
    let (orphaned, migrated_dedup) = db.recover_dedup_claims(clean_stop)?;
    if orphaned > 0 {
        logs.warn(
            "SYSTEM",
            "nordgrid::recovery",
            None,
            format!("Cleaned {} orphaned envelope_dedup claim(s) from prior crash", orphaned),
        );
    }
    if migrated_dedup > 0 {
        logs.info(
            "SECURITY",
            "nordgrid::recovery",
            None,
            format!("Backfilled {} partnership-scoped AS2 dedup claim(s) from existing inbound records", migrated_dedup),
        );
    }
    let waited = db.retry_sends_that_waited_for_a_place()?;
    if waited > 0 {
        logs.info(
            "SYSTEM",
            "nordgrid::recovery",
            None,
            format!("Scheduled a retry for {} send(s) that still waited for a free place at the partner", waited),
        );
    }
    let interrupted = db.flag_interrupted_pending_outbound(clean_stop)?;
    if interrupted > 0 {
        logs.warn(
            "SYSTEM",
            "nordgrid::recovery",
            None,
            format!("Flagged {} interrupted PENDING outbound message(s) as FAILED (INTERRUPTED_ON_SHUTDOWN)", interrupted),
        );
    }

    if db.encryption_enabled() {
        logs.info(
            "SECURITY",
            "nordgrid::crypto",
            None,
            "AES-256-GCM at-rest envelope encryption ENABLED for SQLite private keys & partner secrets",
        );
    } else {
        logs.warn(
            "SECURITY",
            "nordgrid::crypto",
            None,
            "NORDGRID_MASTER_KEY not set — private keys & passwords stored unencrypted in SQLite (set --master-key / --production before live customer data)",
        );
    }

    if auth.is_enabled() {
        logs.info(
            "SECURITY",
            "nordgrid::auth",
            None,
            "Management API, Dashboard & MCP authentication ENABLED (Bearer + HttpOnly SameSite=Strict session + login rate limit)",
        );
    } else if !is_loopback_bind(&http_addr) {
        anyhow::bail!(
            "the dashboard and API would be open to everyone on '{http_addr}': set --api-token / NORDGRID_API_TOKEN, or listen on 127.0.0.1"
        );
    }

    // Apply optional CLI/env Corner-4 delivery & alert defaults into persistent DeliverySettings
    let mut delivery_cfg = db.get_delivery_settings()?;
    let mut delivery_dirty = false;
    if let Some(allow_priv) = allow_private_webhooks {
        if delivery_cfg.allow_private_webhooks != allow_priv {
            delivery_cfg.allow_private_webhooks = allow_priv;
            delivery_dirty = true;
        }
    }
    if let Some(ref u) = cleaned_public_url {
        if delivery_cfg.public_base_url.as_deref() != Some(u.as_str()) {
            delivery_cfg.public_base_url = Some(u.clone());
            delivery_dirty = true;
        }
    }
    if let Some(ref u) = webhook_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_production_webhook_url(u, delivery_cfg.allow_private_webhooks)?;
        delivery_cfg.default_webhook_url = Some((*u).to_string());
        delivery_dirty = true;
    }
    if let Some(ref sec) = webhook_secret.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        delivery_cfg.default_webhook_secret = Some((*sec).to_string());
        delivery_dirty = true;
    }
    if let Some(ref u) = alert_webhook_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        validate_production_webhook_url(u, delivery_cfg.allow_private_webhooks)?;
        delivery_cfg.alert_webhook_url = Some((*u).to_string());
        delivery_dirty = true;
    }
    if delivery_dirty {
        db.set_delivery_settings(&delivery_cfg)?;
    }

    if seed_demo {
        bootstrap_demo_data(&db, &logs, &as2_addr, &sftp_addr, &oftp2_addr).await?;
    }

    // Atomic transactional Corner-4 delivery: AS2/SFTP/OFTP2 commit `messages` + `CORNER4_WEBHOOK` +
    // `CORNER4_SFTP_STAGE` + `ASYNC_MDN_DISPATCH` inside ONE SQLite transaction (`PRAGMA synchronous = FULL`)
    // BEFORE acknowledging the trading partner; the lightweight hook simply wakes the delivery worker!
    let worker_notify = Arc::new(Notify::new());
    let sftp_root = data_dir.join("sftp");
    let wake_notify = worker_notify.clone();
    let inbound_hook: InboundHook = Arc::new(move |_rec, _payload| {
        wake_notify.notify_one();
    });
    let (ban_tx, mut ban_rx) = mpsc::unbounded_channel::<BannedIpEntry>();
    let ban_hook: nordgrid_sftp::BanHook = Arc::new(move |ban| {
        let _ = ban_tx.send(ban);
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let as2 = Arc::new(
        As2Engine::new(db.clone(), vault.clone(), logs.clone())?
            .with_strict_asymmetric(production)
            .with_durable_async_mdn(true)
            .with_transactional_corner4(true)
            .with_inbound_hook(inbound_hook.clone()),
    );
    let sftp = Arc::new(
        SftpEngine::new(db.clone(), vault.clone(), logs.clone(), sftp_root.clone())?
            .with_strict_host_key(production)
            .with_transactional_corner4(true)
            .with_inbound_hook(inbound_hook.clone())
            .with_ban_hook(ban_hook)
            .with_shutdown(shutdown_rx.clone()),
    );
    let oftp2 = Arc::new(
        Oftp2Engine::new(db.clone(), vault.clone(), logs.clone())
            .with_strict_asymmetric(production)
            .with_transactional_corner4(true)
            .with_inbound_hook(inbound_hook),
    );
    let worker = ProductionWorker::new(
        db.clone(),
        vault.clone(),
        logs.clone(),
        as2.clone(),
        sftp.clone(),
        oftp2.clone(),
        sftp_root,
        worker_notify,
    );

    // From here on partners can connect, so a stop must end their sessions properly instead of killing the process
    let stop_requested = shutdown_signal()?;

    // Bind ALL FOUR protocol listeners BEFORE spawning so port conflicts fail startup fast!
    let sftp_listener = tokio::net::TcpListener::bind(&sftp_addr)
        .await
        .map_err(|e| anyhow::anyhow!("failed binding SFTP listener on {}: {}", sftp_addr, e))?;
    let oftp2_listener = tokio::net::TcpListener::bind(&oftp2_addr)
        .await
        .map_err(|e| anyhow::anyhow!("failed binding OFTP2 listener on {}: {}", oftp2_addr, e))?;
    let oftp2_plain_listener = match &oftp2_plain_addr {
        Some(addr) => Some(
            tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| anyhow::anyhow!("failed binding plaintext OFTP2 listener on {}: {}", addr, e))?,
        ),
        None => None,
    };
    let as2_listener = tokio::net::TcpListener::bind(&as2_addr)
        .await
        .map_err(|e| anyhow::anyhow!("failed binding AS2 listener on {}: {}", as2_addr, e))?;
    let http_listener = tokio::net::TcpListener::bind(&http_addr)
        .await
        .map_err(|e| anyhow::anyhow!("failed binding HTTP management listener on {}: {}", http_addr, e))?;

    let sandboxes = SandboxManager::new(&data_dir, &http_addr, &as2_addr, logs.clone(), cipher)?;
    // Kept until the server stops, so that `nordgrid mcp` on the same folder leaves the sandboxes alone.
    let _claim = sandboxes.claim();
    sandboxes.load_existing().await?;
    if seed_demo && sandboxes.list().is_empty() {
        let _ = sandboxes
            .create(CreateSandboxReq {
                customer_name: "Acme Nordic AB".into(),
                slug: Some("acme-nordic".into()),
                webhook_url: None,
                auto_contrl: Some(true),
            })
            .await;
    }

    let mut listeners = vec![
        ListenerStatus {
            protocol: "HTTP / UI".into(),
            bind_addr: http_addr.clone(),
            status: "ACTIVE".into(),
            detail: "Dashboard, REST API, Sandboxes, SSE Logs, /healthz, /readyz, /metrics".into(),
        },
        ListenerStatus {
            protocol: "AS2 1.2".into(),
            bind_addr: as2_addr.clone(),
            status: "ACTIVE".into(),
            detail: "RFC 4130/5402 S/MIME + Signed Sync/Async MDN + Durable Retry".into(),
        },
        ListenerStatus {
            protocol: "SFTP".into(),
            bind_addr: sftp_addr.clone(),
            status: "ACTIVE".into(),
            detail: "Embedded Virtual SSH/SFTP (Ed25519 + Fail2Ban + Dedup)".into(),
        },
        ListenerStatus {
            protocol: "OFTP2".into(),
            bind_addr: oftp2_addr.clone(),
            status: "ACTIVE".into(),
            detail: "RFC 5024 Odette Multi-File + CMS Sign/Encrypt + Signed EERP".into(),
        },
        ListenerStatus {
            protocol: "MCP / AI".into(),
            bind_addr: format!("{}/mcp", http_addr),
            status: "ACTIVE".into(),
            detail: "MCP 2025-03-26 (HTTP & stdio) · dry_run Guardrails".into(),
        },
    ];
    if let Some(addr) = oftp2_plain_addr {
        listeners.push(ListenerStatus {
            protocol: "OFTP2 (plaintext)".into(),
            bind_addr: addr,
            status: "ACTIVE".into(),
            detail: "RFC 5024 for partners without TLS, greeted without delay".into(),
        });
    }

    let state = api::AppState {
        db: db.clone(),
        vault,
        logs: logs.clone(),
        as2,
        sftp: sftp.clone(),
        oftp2: oftp2.clone(),
        mcp: mcp::McpHub::new(),
        sandboxes: sandboxes.clone(),
        worker: Some(worker.clone()),
        listeners,
        data_dir: data_dir.clone(),
        started_at: Instant::now(),
        auth,
        trust_proxy,
        public_base_url: cleaned_public_url,
        shutdown_rx: shutdown_rx.clone(),
    };

    // Spawn SFTP Fail2Ban operational alert bridge
    let alert_worker = worker.clone();
    let ban_task = tokio::spawn(async move {
        while let Some(ban) = ban_rx.recv().await {
            alert_worker.emit_alert_bg(
                "SFTP_AUTO_BAN",
                "WARN",
                format!(
                    "SFTP Fail2Ban auto-banned {} for {}s after {} auth failures (offense #{})",
                    ban.ip, ban.remaining_secs, ban.failures, ban.offense_count
                ),
                serde_json::json!(ban),
            );
        }
    });

    // Spawn durable background retry & Async MDN sweeper worker, and the cert-expiry watchdog beside it
    let worker_task = tokio::spawn(off_workers(worker.clone().run_loop(shutdown_rx.clone())));
    let cert_task = tokio::spawn(off_workers(worker.clone().watch_certificates(shutdown_rx.clone())));

    let documents_task = documents.map(|d| tokio::spawn(off_workers(d.run(state.vault.clone(), db.clone(), logs.clone(), data_dir.join("sftp")))));

    // Adds received messages to the search index. After an upgrade that is all of them, so it waits as long as it works.
    let (search_db, search_logs) = (db.clone(), logs.clone());
    let search_index_task = tokio::spawn(off_workers(async move {
        loop {
            let begun = Instant::now();
            let wait = match search_db.index_messages() {
                Ok(true) => begun.elapsed(),
                Ok(false) => Duration::from_secs(5),
                Err(e) => {
                    search_logs.warn("SYSTEM", "nordgrid::search", None, format!("Searches by text are slow until the search index is made again, in 10 minutes: {e:#}"));
                    Duration::from_secs(600)
                }
            };
            tokio::time::sleep(wait).await;
        }
    }));

    let expiring = sandboxes.clone();
    let sandbox_task = tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(6 * 3600));
        loop {
            every.tick().await;
            let s = expiring.clone();
            if let Err(e) = tokio::task::spawn_blocking(move || s.expire()).await {
                tracing::error!("expire sandbox documents: {e}");
            }
        }
    });

    // Another program that reads a database can hold up the removal of old plaintext secrets.
    let (cleaning_db, cleaning_sandboxes) = (db.clone(), sandboxes.clone());
    let cleanup_task = tokio::spawn(off_workers(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(600)).await;
            cleaning_db.finish_secret_cleanup();
            cleaning_sandboxes.finish_secret_cleanup();
        }
    }));

    // Spawn SFTP Server (pre-bound) with graceful shutdown + session JoinSet drain
    let sftp_srv = sftp.clone();
    let sftp_shut = shutdown_rx.clone();
    let sftp_task = tokio::spawn(async move {
        if let Err(e) = sftp_srv.start_server_bound_with_shutdown(sftp_listener, sftp_shut).await {
            tracing::error!("SFTP server error: {}", e);
        }
    });

    // Spawn OFTP2 Server (pre-bound) with graceful shutdown + session JoinSet drain
    let oftp2_srv = oftp2.clone();
    let oftp2_shut = shutdown_rx.clone();
    let oftp2_task = tokio::spawn(async move {
        if let Err(e) = oftp2_srv.start_server_bound_with_shutdown(oftp2_listener, oftp2_shut).await {
            tracing::error!("OFTP2 server error: {}", e);
        }
    });
    let oftp2_plain_srv = Arc::new((*oftp2).clone().with_plaintext_only(true));
    let oftp2_plain_shut = shutdown_rx.clone();
    let oftp2_plain_task = tokio::spawn(async move {
        let Some(listener) = oftp2_plain_listener else { return };
        if let Err(e) = oftp2_plain_srv.start_server_bound_with_shutdown(listener, oftp2_plain_shut).await {
            tracing::error!("plaintext OFTP2 server error: {}", e);
        }
    });

    // Spawn Dedicated AS2 HTTP Receiver with ConnectInfo + graceful shutdown
    let as2_app = api::build_as2_router(state.clone());
    logs.info("AS2", "nordgrid_as2::server", None, format!("Dedicated AS2 1.2 listener active on http://{}/as2", as2_addr));
    let mut as2_shut = shutdown_rx.clone();
    let as2_task = tokio::spawn(async move {
        let _ = axum::serve(
            as2_listener,
            as2_app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = as2_shut.wait_for(|v| *v).await;
        })
        .await;
    });

    // Serve Dashboard UI & Control Plane API with ConnectInfo + graceful shutdown (SSE streams close via shutdown_rx)
    let app = api::build_router(state);
    logs.info(
        "SYSTEM",
        "nordgrid::boot",
        None,
        format!(
            "NORDGRID v{} ready on {}/{} (prod={} enc={} proxy={}) | Dashboard: http://{} | AS2: {} | SFTP: {} | OFTP2: {}",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            production,
            db.encryption_enabled(),
            trust_proxy,
            http_addr,
            as2_addr,
            sftp_addr,
            oftp2_addr
        ),
    );

    let mut http_shut = shutdown_rx.clone();
    let http_task = tokio::spawn(async move {
        let _ = axum::serve(
            http_listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = http_shut.wait_for(|v| *v).await;
        })
        .await;
    });

    // Wait for SIGTERM/SIGINT, then drain ALL listeners + active sessions within 15s (inside Docker's 20s grace period)
    stop_requested.await;
    let _ = shutdown_tx.send(true);
    logs.info("SYSTEM", "nordgrid::shutdown", None, "Shutdown signal received — draining HTTP, AS2, SFTP, OFTP2 & workers (up to 15s)...");
    sandboxes.shutdown_all();

    let _ = tokio::time::timeout(Duration::from_secs(15), async {
        let _ = tokio::join!(http_task, as2_task, sftp_task, oftp2_task, oftp2_plain_task, worker_task, cert_task);
    })
    .await;
    ban_task.abort();
    sandbox_task.abort();
    cleanup_task.abort();
    search_index_task.abort();
    if let Some(t) = documents_task {
        t.abort();
    }

    if let Err(e) = db.checkpoint_wal() {
        logs.warn("SYSTEM", "nordgrid::shutdown", None, format!("SQLite WAL checkpoint warning: {}", e));
    }
    logs.info("SYSTEM", "nordgrid::shutdown", None, "NORDGRID shutdown complete");
    Ok(())
}

/// Automated end-to-end live wire test across ALL THREE direct protocols (AS2, SFTP, OFTP2)
/// AND per-customer isolated sandboxes (Customer <-> Virtual Counterparty, Corner 4 HMAC Webhook,
/// Auto-CONTRL, Duplicate Replay Guard, Fault Injection, Reset & Safe Promote)!
async fn run_self_test(data_dir: PathBuf) -> Result<()> {
    let _ = std::fs::remove_dir_all(&data_dir);
    std::fs::create_dir_all(&data_dir)?;

    let http_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let http_addr = http_listener.local_addr()?.to_string();
    let as2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let as2_addr = as2_listener.local_addr()?.to_string();
    let sftp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let sftp_addr = sftp_listener.local_addr()?.to_string();
    let oftp2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let oftp2_addr = oftp2_listener.local_addr()?.to_string();

    let db = Database::open(&data_dir.join("nordgrid.sqlite"))?;
    let vault = WormVault::new(data_dir.join("vault"))?;
    let logs = LogHub::new(data_dir.join("logs"))?;
    bootstrap_demo_data(&db, &logs, &as2_addr, &sftp_addr, &oftp2_addr).await?;

    let as2 = Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone())?);
    let sftp = Arc::new(SftpEngine::new(db.clone(), vault.clone(), logs.clone(), data_dir.join("sftp"))?);
    let oftp2 = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()));
    let sandboxes = SandboxManager::new(&data_dir, &http_addr, &as2_addr, logs.clone(), None)?;

    let (_st_shut_tx, st_shut_rx) = watch::channel(false);
    let state = api::AppState {
        db: db.clone(),
        vault: vault.clone(),
        logs: logs.clone(),
        as2: as2.clone(),
        sftp: sftp.clone(),
        oftp2: oftp2.clone(),
        mcp: mcp::McpHub::new(),
        sandboxes: sandboxes.clone(),
        worker: None,
        listeners: vec![],
        data_dir: data_dir.clone(),
        started_at: Instant::now(),
        auth: api::ManagementAuth::disabled(),
        trust_proxy: false,
        public_base_url: None,
        shutdown_rx: st_shut_rx,
    };

    let http_state = state.clone();
    tokio::spawn(async move {
        let _ = axum::serve(http_listener, api::build_router(http_state)).await;
    });
    tokio::spawn(async move {
        let _ = axum::serve(as2_listener, api::build_as2_router(state)).await;
    });
    let sftp_srv = sftp.clone();
    tokio::spawn(async move { let _ = sftp_srv.start_server_bound(sftp_listener).await; });
    let oftp2_srv = oftp2.clone();
    tokio::spawn(async move { let _ = oftp2_srv.start_server_bound(oftp2_listener).await; });

    tokio::time::sleep(std::time::Duration::from_millis(250)).await;

    let conns = db.list_connections()?;
    for conn in &conns {
        match conn.protocol {
            Protocol::As2 => {
                let payload = api::sample_edifact_orders("TEST-AS2-001");
                let rec = as2.send_message(conn, "PO_AS2.edi", "application/EDIFACT", payload.as_bytes()).await?;
                println!("[AS2   SELF-TEST] status={:?} receipt={:?} mic={:?}", rec.status, rec.receipt_status, rec.mic_received);
                assert_eq!(rec.status, MessageStatus::Delivered, "AS2 failed: {:?}", rec.error_message);
            }
            Protocol::Sftp => {
                let payload = api::sample_peppol_invoice("TEST-SFTP-001");
                let rec = sftp.send_message(conn, "INV_SFTP.xml", "application/xml", payload.as_bytes()).await?;
                println!("[SFTP  SELF-TEST] status={:?} receipt={:?}", rec.status, rec.receipt_status);
                assert_eq!(rec.status, MessageStatus::Delivered, "SFTP failed: {:?}", rec.error_message);
            }
            Protocol::Oftp2 => {
                let payload = api::sample_edifact_desadv("TEST-OFTP2-001");
                let rec = oftp2.send_message(conn, "DESADV_OFTP2.edi", "application/EDIFACT", payload.as_bytes()).await?;
                println!("[OFTP2 SELF-TEST] status={:?} receipt={:?}", rec.status, rec.receipt_status);
                assert_eq!(rec.status, MessageStatus::Delivered, "OFTP2 failed: {:?}", rec.error_message);
            }
        }
    }

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let total = db.list_messages(&Default::default())?;
    println!("=== BASELINE 3 LIVE PROTOCOLS PASSED! Ledger messages: {} ===", total.len());
    assert!(total.len() >= 6, "Expected >= 6 messages (3 outbound + 3 inbound), got {}", total.len());

    // ---- PART 2: Per-Customer Isolated Sandboxes E2E Verification ----
    let acme = sandboxes
        .create(CreateSandboxReq {
            customer_name: "Acme Nordic AB".into(),
            slug: Some("acme".into()),
            webhook_url: None,
            auto_contrl: Some(true),
        })
        .await?;
    let globex = sandboxes
        .create(CreateSandboxReq {
            customer_name: "Globex Industri AB".into(),
            slug: Some("globex".into()),
            webhook_url: None,
            auto_contrl: Some(false),
        })
        .await?;

    // Verify strict asymmetric key isolation (Customer has NO partner private key; Partner has NO customer private key!)
    assert!(acme.customer.db.get_certificate_by_alias("virtual-partner")?.unwrap().pem_key.is_none());
    assert!(acme.partner.db.get_certificate_by_alias("customer-local")?.unwrap().pem_key.is_none());
    assert_ne!(acme.customer.sftp_port, globex.customer.sftp_port);
    assert_ne!(acme.customer.oftp2_port, globex.customer.oftp2_port);

    // Run full 1-click E2E suite on Acme (AS2 + SSH-Key-Only SFTP + OFTP2 + Inbound Corner 4 Webhook/SFTP + Duplicate Replay)
    let suite = acme.run_e2e_suite().await?;
    println!(
        "[SANDBOX SUITE] acme all_passed={} readiness={}/{}",
        suite["all_passed"], suite["readiness"]["passed"], suite["readiness"]["total"]
    );
    assert_eq!(suite["all_passed"], true, "Acme sandbox suite failed: {}", suite);
    assert_eq!(suite["readiness"]["passed"], 5, "Expected 5/5 readiness checks: {}", suite["readiness"]);

    // Verify Auto-CONTRL round-trip + built-in HMAC Webhook Sink verified!
    let deliveries = acme.customer.db.list_deliveries(100)?;
    assert!(
        deliveries.iter().any(|d| d.channel == "WEBHOOK_SINK" && d.hmac_verified == Some(true)),
        "Expected HMAC-verified built-in Webhook Sink delivery!"
    );
    assert!(
        deliveries.iter().any(|d| d.channel == "SFTP_OUTBOUND" && d.status == "DELIVERED"),
        "Expected SFTP /outbound staging delivery!"
    );

    // Verify multi-customer isolation: Globex still has 0 messages!
    assert_eq!(globex.customer.db.list_messages(&Default::default())?.len(), 0);
    assert_eq!(globex.partner.db.list_messages(&Default::default())?.len(), 0);

    // Verify Fault Injection on Virtual Counterparty!
    // (a) Unsigned MDN downgrade MUST be rejected by Customer Sandbox
    sandboxes.update_config("acme", UpdateSandboxConfigReq {
        webhook_url: None,
        auto_contrl: None,
        fault_profile: Some(FaultProfile { as2_unsigned_mdn: true, ..Default::default() }),
    })?;
    let f1 = acme.send_from_customer(&SandboxSendReq { protocol: "AS2".into(), template: Some("orders".into()), filename: None, content_type: None, payload: None }).await?;
    assert_eq!(f1["customer_outbound"]["status"], "FAILED", "Unsigned MDN should have been rejected!");
    println!("[SANDBOX FAULT] Unsigned MDN downgrade blocked: {:?}", f1["customer_outbound"]["error_message"]);

    // (b) Corrupt MIC MUST be rejected
    sandboxes.update_config("acme", UpdateSandboxConfigReq {
        webhook_url: None,
        auto_contrl: None,
        fault_profile: Some(FaultProfile { as2_corrupt_mic: true, ..Default::default() }),
    })?;
    let f2 = acme.send_from_customer(&SandboxSendReq { protocol: "AS2".into(), template: Some("orders".into()), filename: None, content_type: None, payload: None }).await?;
    assert_eq!(f2["customer_outbound"]["status"], "FAILED", "Corrupted MIC should have been rejected!");
    println!("[SANDBOX FAULT] Corrupted MIC blocked: {:?}", f2["customer_outbound"]["error_message"]);

    // (c) Zero-downtime Fallback Certificate Rotation MUST succeed!
    sandboxes.update_config("acme", UpdateSandboxConfigReq {
        webhook_url: None,
        auto_contrl: None,
        fault_profile: Some(FaultProfile { as2_use_fallback_cert: true, ..Default::default() }),
    })?;
    let f3 = acme.send_from_customer(&SandboxSendReq { protocol: "AS2".into(), template: Some("orders".into()), filename: None, content_type: None, payload: None }).await?;
    assert_eq!(f3["customer_outbound"]["status"], "DELIVERED", "Fallback cert rotation should succeed: {}", f3);
    println!("[SANDBOX FAULT] Fallback cert rotation PASSED with zero downtime!");

    // (d) OFTP2 Corrupted EERP MUST be rejected!
    sandboxes.update_config("acme", UpdateSandboxConfigReq {
        webhook_url: None,
        auto_contrl: None,
        fault_profile: Some(FaultProfile { oftp2_corrupt_eerp: true, ..Default::default() }),
    })?;
    let f4 = acme.send_from_customer(&SandboxSendReq { protocol: "OFTP2".into(), template: Some("desadv".into()), filename: None, content_type: None, payload: None }).await?;
    assert_eq!(f4["customer_outbound"]["status"], "FAILED", "Corrupted OFTP2 EERP should have been rejected!");
    println!("[SANDBOX FAULT] Corrupted OFTP2 EERP blocked: {:?}", f4["customer_outbound"]["error_message"]);

    // Verify Safe Promote to Production (drafts disabled & test certs stripped!)
    let promo = acme.promote_to_prod(&db, Some("AS2"))?;
    let draft_id = promo["created_draft_connections"][0]["id"].as_str().unwrap();
    let draft = db.get_connection(draft_id)?.unwrap();
    assert!(!draft.enabled, "Promoted prod draft must start disabled");
    assert!(draft.local_cert_alias.is_none() && draft.partner_cert_alias.is_none(), "Test certs must be stripped on promote");
    assert!(draft.endpoint_url.is_empty(), "Simulator endpoint must be stripped on promote");

    // Verify 1-Click Reset clears messages & deliveries while keeping certs/connections
    acme.reset()?;
    assert_eq!(acme.customer.db.list_messages(&Default::default())?.len(), 0);
    assert_eq!(acme.customer.db.list_deliveries(50)?.len(), 0);
    assert_eq!(acme.customer.db.list_connections()?.len(), 3);

    sandboxes.delete("acme")?;
    sandboxes.delete("globex")?;

    println!("=== ALL BASELINE + MULTI-CUSTOMER SANDBOX E2E TESTS PASSED! ===");
    let _ = std::fs::remove_dir_all(&data_dir);
    Ok(())
}

/// Runs NORDGRID's built-in guardrailed MCP server over stdio (newline-delimited JSON-RPC 2.0).
async fn run_mcp_stdio_cmd(
    data_dir: PathBuf,
    server_url: Option<String>,
    api_token: Option<String>,
    master_key: Option<String>,
) -> Result<()> {
    if let Some(url) = server_url {
        anyhow::ensure!(!url.trim().is_empty(), "--server-url / NORDGRID_SERVER_URL is empty: give the server's address, or leave it out to use the data on this computer");
        return mcp::run_stdio_mcp(mcp::McpTarget::Server { url, api_token }).await;
    }
    std::fs::create_dir_all(&data_dir)?;
    let cipher = match master_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(k) => Some(SecretCipher::from_raw_key(k)?),
        None => None,
    };
    let vault = WormVault::new(data_dir.join("vault"))?;
    let vault = match documents::Documents::from_env()? {
        Some(d) => d.attach(vault, cipher.clone())?,
        None => vault,
    };
    let db = Database::open_with_cipher(&data_dir.join("nordgrid.sqlite"), cipher.clone())?;
    let logs = LogHub::new(data_dir.join("logs"))?;
    let as2 = Arc::new(As2Engine::new(db.clone(), vault.clone(), logs.clone())?);
    let sftp = Arc::new(SftpEngine::new(
        db.clone(),
        vault.clone(),
        logs.clone(),
        data_dir.join("sftp"),
    )?);
    let oftp2 = Arc::new(Oftp2Engine::new(db.clone(), vault.clone(), logs.clone()));
    let sandboxes = SandboxManager::new(
        &data_dir,
        "127.0.0.1:8080",
        "127.0.0.1:10080",
        logs.clone(),
        cipher,
    )?;
    // A server that runs on this folder has the sandboxes. Loading them here too would move its ports.
    let claim = sandboxes.claim();
    match &claim {
        Ok(_) => drop(sandboxes.load_existing().await),
        Err(e) => tracing::warn!("sandboxes are not loaded, a running server has them: {e:#}"),
    }

    let (_mcp_shut_tx, mcp_shut_rx) = watch::channel(false);
    let state = api::AppState {
        db,
        vault,
        logs,
        as2,
        sftp,
        oftp2,
        mcp: mcp::McpHub::new(),
        sandboxes,
        worker: None,
        listeners: vec![ListenerStatus {
            protocol: "MCP (stdio)".into(),
            bind_addr: "local-sqlite".into(),
            status: "ACTIVE".into(),
            detail: "MCP 2025-03-26 Stdio Server".into(),
        }],
        data_dir,
        started_at: Instant::now(),
        auth: api::ManagementAuth::from_optional_token(api_token),
        trust_proxy: false,
        public_base_url: None,
        shutdown_rx: mcp_shut_rx,
    };

    mcp::run_stdio_mcp(mcp::McpTarget::Local(state)).await
}

#[cfg(test)]
mod tests {
    use super::parse_optional_bool_flag;

    #[test]
    fn parse_optional_bool_flag_preserves_unset_and_empty_env() {
        assert_eq!(parse_optional_bool_flag("TEST", None).unwrap(), None);
        assert_eq!(parse_optional_bool_flag("TEST", Some("".into())).unwrap(), None);
        assert_eq!(parse_optional_bool_flag("TEST", Some("   ".into())).unwrap(), None);
        assert_eq!(parse_optional_bool_flag("TEST", Some("true".into())).unwrap(), Some(true));
        assert_eq!(parse_optional_bool_flag("TEST", Some("1".into())).unwrap(), Some(true));
        assert_eq!(parse_optional_bool_flag("TEST", Some("YES".into())).unwrap(), Some(true));
        assert_eq!(parse_optional_bool_flag("TEST", Some("false".into())).unwrap(), Some(false));
        assert_eq!(parse_optional_bool_flag("TEST", Some("0".into())).unwrap(), Some(false));
        assert_eq!(parse_optional_bool_flag("TEST", Some("no".into())).unwrap(), Some(false));
        assert!(parse_optional_bool_flag("TEST", Some("maybe".into())).is_err());
    }
}

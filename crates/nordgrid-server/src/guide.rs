use nordgrid_core::db::Database;
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize)]
pub struct SetupStep {
    pub id: String,
    pub title: String,
    pub done: bool,
    pub what: String,
    pub why: String,
    pub action_tab: String,
    pub tip: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct GlossaryCard {
    pub key: String,
    pub title: String,
    pub badge: String,
    pub one_liner: String,
    pub details: String,
    pub setup_note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolPlaybook {
    pub protocol: String,
    pub title: String,
    pub when_to_use: String,
    pub port: String,
    pub security_model: String,
    pub give_partner: Vec<String>,
    pub get_from_partner: Vec<String>,
    pub gotchas: Vec<String>,
}

/// Builds the live, plain-English Setup Checklist, Glossary, and Protocol Playbooks
/// shared by BOTH the Dashboard UI (`GET /api/guide`) and the AI MCP Server (`nordgrid_explain`).
pub fn build_guide_payload(db: &Database, mcp_call_count: usize) -> Value {
    let conns = db.list_connections().unwrap_or_default();
    let certs = db.list_certificates().unwrap_or_default();
    let msgs = db.list_messages(&Default::default()).unwrap_or_default();

    let has_local_cert = certs.iter().any(|c| c.kind == "x509_local");
    let has_all_protocols_tested = {
        let has_as2 = msgs.iter().any(|m| m.protocol.as_str() == "AS2");
        let has_sftp = msgs.iter().any(|m| m.protocol.as_str() == "SFTP");
        let has_oftp2 = msgs.iter().any(|m| m.protocol.as_str() == "OFTP2");
        has_as2 && has_sftp && has_oftp2
    };
    let has_external_partner = conns.iter().any(|c| {
        let ep = c.endpoint_url.to_lowercase();
        !ep.contains("127.0.0.1") && !ep.contains("localhost")
    });
    let has_expiring_cert = certs
        .iter()
        .any(|c| c.days_remaining.map(|d| d <= 30).unwrap_or(false));

    let setup_steps = vec![
        SetupStep {
            id: "identity-certs".into(),
            title: "1. Verify your gateway identity certificates & SSH host key".into(),
            done: has_local_cert && !has_expiring_cert,
            what: "NORDGRID uses your local X.509 certificate to sign outbound AS2/OFTP2 traffic and decrypt inbound traffic, plus an Ed25519 SSH host key for the embedded SFTP server.".into(),
            why: "Without a valid local certificate, trading partners cannot verify that an order or invoice really came from your company.".into(),
            action_tab: "certificates".into(),
            tip: "Download your public .pem certificate from the Vault and email it to your partner. Never share your private key — NORDGRID never exports it.".into(),
        },
        SetupStep {
            id: "loopback-wire-tests".into(),
            title: "2. Run live wire tests across AS2 1.2, SFTP, and OFTP2".into(),
            done: has_all_protocols_tested,
            what: "Fire one real loopback transfer on each of the three seeded connections to confirm encryption, signed MDN/EERP receipts, atomic SFTP renames, and the stored transfer record work end-to-end.".into(),
            why: "Proves your crypto stack, local ports (:10080, :2222, :6619), EDI parser, and evidence vault are healthy before connecting an external customer or supplier.".into(),
            action_tab: "overview".into(),
            tip: "Click any transferred message to inspect decoded EDIFACT/Peppol segments, SHA-256 MIC receipt proof, and the auto-generated CONTRL acknowledgement.".into(),
        },
        SetupStep {
            id: "first-real-partner".into(),
            title: "3. Onboard your first external trading partner & export Exchange Sheet".into(),
            done: has_external_partner,
            what: "Create a connection in Connections (or import legacy OpenAS2 partnerships.xml), import the partner's public certificate or SSH key, and click 'Exchange Sheet' to hand them your exact parameters.".into(),
            why: "Direct B2B EDI replaces VAN fees by letting your server talk directly to your customers, suppliers and ERP.".into(),
            action_tab: "connections".into(),
            tip: "Set a Fallback Partner Certificate before a partner's cert expires so NORDGRID rotates zero-downtime automatically.".into(),
        },
        SetupStep {
            id: "connect-ai-mcp".into(),
            title: "4. Connect Claude, Cursor, or T3 Code to the built-in MCP server".into(),
            done: mcp_call_count > 0,
            what: "Point your AI agent at http://127.0.0.1:8080/mcp (Streamable HTTP) or `nordgrid mcp` (stdio) so agents can inspect traffic, explain errors, validate EDI, and stage partner setups safely.".into(),
            why: "NORDGRID's MCP server shows a preview and asks for a single-use confirm_token before an AI agent can change a partner or send a document to one. Private keys are not returned.".into(),
            action_tab: "mcp".into(),
            tip: "Try running `nordgrid_status` right from the AI / MCP Cockpit sandbox to see the exact structured data agents receive.".into(),
        },
        SetupStep {
            id: "production-hardening".into(),
            title: "5. Production Go-Live: Reverse proxy TLS, firewall allowlist & backups".into(),
            done: false,
            what: "Put Caddy/Nginx/Cloudflare TLS in front of :10080 (AS2), expose :2222 (SFTP) and :6619 (OFTP2) only to partner IPs, back up `nordgrid-data/`, and start with `--production`.".into(),
            why: "Keeps the Dashboard UI internal to your VPN/LAN while exposing only the signed, encrypted partner listeners to the internet.".into(),
            action_tab: "guide".into(),
            tip: "Start with `NORDGRID_PRODUCTION=true` or `--production`. It requires an API token and a master key, and leaves out the demo partners.".into(),
        },
    ];

    let glossary = vec![
        GlossaryCard {
            key: "as2".into(),
            title: "AS2 1.2 (Applicability Statement 2)".into(),
            badge: "HTTP/S · Retail & Global B2B".into(),
            one_liner: "Signed & encrypted EDI payloads over standard HTTPS with signed cryptographic receipts (MDN).".into(),
            details: "Used by retail chains and their suppliers. Every message is ZLIB-compressed, CMS-signed with your private key, encrypted with the partner's public certificate, and acknowledged by a signed MDN containing a SHA-256 MIC hash proving exact bytes received.".into(),
            setup_note: "Exchange 4 things: AS2-ID, HTTPS endpoint URL (/as2), public X.509 .pem certificate, and cipher/MDN mode (default: AES-256-CBC + SHA-256 + Sync Signed MDN).".into(),
        },
        GlossaryCard {
            key: "sftp".into(),
            title: "SFTP (SSH File Transfer Protocol)".into(),
            badge: "TCP 2222 · ERPs & Suppliers".into(),
            one_liner: "Encrypted SSH folder dropbox with chrooted /inbound & /outbound directories and atomic file renames.".into(),
            details: "The simplest direct link for ERPs (Monitor, Jeeves, Visma, Fortnox, NetSuite) and mid-size suppliers who don't run AS2. NORDGRID embeds a native Rust SSH/SFTP server with an Ed25519 host key — no OS user accounts or OpenSSH daemon required.".into(),
            setup_note: "Create a partner username + SSH public key (preferred) or password. Tell partners to upload `<file>.tmp` and RENAME to `<file>` so NORDGRID never ingests half-written files.".into(),
        },
        GlossaryCard {
            key: "oftp2".into(),
            title: "OFTP2 (Odette File Transfer Protocol 2)".into(),
            badge: "TCP 6619 · Automotive & Nordic Industry".into(),
            one_liner: "Dedicated high-reliability B2B file protocol with session restart and CMS-signed EERP delivery receipts.".into(),
            details: "Standard across European/Nordic automotive and manufacturing (car and truck makers and their suppliers). Exchanges structured control frames (SSRM → SSID → SFID → DATA → EFID → signed EERP) and encrypts payloads via CMS.".into(),
            setup_note: "Exchange Odette SSIDs (e.g. O0013...), session passwords, host:6619, and public X.509 certificates for CMS encryption & signed EERPs.".into(),
        },
        GlossaryCard {
            key: "mdn_eerp".into(),
            title: "Signed MDN, EERP & MIC Hash".into(),
            badge: "Signed Receipts".into(),
            one_liner: "Receipts signed by your partner for the exact document they received.".into(),
            details: "When NORDGRID sends an AS2 message, it computes a SHA-256 hash (MIC) of the payload. The receiver signs that exact hash in its MDN (or EERP in OFTP2). NORDGRID strictly rejects unsigned downgrades and mismatched MICs — fixing OpenAS2's classic silent bypass bugs.".into(),
            setup_note: "Always leave 'Signed MDN' and 'Require Signed' enabled. Keep Sync MDN unless a partner requires an Async callback URL.".into(),
        },
        GlossaryCard {
            key: "certificates".into(),
            title: "X.509 Certificates & Dual-Cert Rotation".into(),
            badge: "Zero-Downtime Crypto".into(),
            one_liner: "Digital identities for signing and encrypting transfers, stored cleanly in SQLite instead of brittle Java JKS files.".into(),
            details: "Your Local Certificate has a private key (stays locked inside NORDGRID) and a public certificate (shared with partners). Partner Certificates contain only the partner's public key. Dual-cert fallback lets you load a partner's upcoming certificate weeks before expiry with zero outage.".into(),
            setup_note: "Generate RSA-2048 or ECDSA P-256 certs in the Vault. When a partner sends a renewed cert, place it in 'Fallback Partner Cert' before cutover.".into(),
        },
        GlossaryCard {
            key: "worm_vault".into(),
            title: "Transfer Records".into(),
            badge: "Records".into(),
            one_liner: "Stored copy of each transfer: raw wire bytes, decoded payload, the receipt if the protocol has one, and a manifest of SHA-256 hashes.".into(),
            details: "Every inbound and outbound message is fsync-committed to `nordgrid-data/vault/YYYY/MM/<uuid>/` BEFORE an MDN/EERP acknowledgement is returned. Use it to check what was sent or received, to export a transfer, and to send it again. The hashes show if a stored file was changed by accident. They do not stop someone with access to the server from changing both the file and its hash. You are responsible for retention, backups and any archive that the law requires.".into(),
            setup_note: "Back up the `nordgrid-data/` folder daily — it holds both `nordgrid.sqlite` and the `vault/` tree. With document storage (S3) set up, documents older than 30 days are moved there and still open from here.".into(),
        },
        GlossaryCard {
            key: "edi_formats".into(),
            title: "EDIFACT, ANSI X12 & Peppol BIS UBL".into(),
            badge: "Built-In Decoder".into(),
            one_liner: "NORDGRID automatically detects and decodes EDI business documents into readable tables and auto-generates CONTRL ACKs.".into(),
            details: "Supports UN/EDIFACT (ORDERS, DESADV, INVOIC, CONTRL), ANSI X12 (850, 856, 810), Peppol BIS 3.0 UBL XML, Finvoice 3.0, and JSON. No cryptic raw segment hunting required.".into(),
            setup_note: "Use the Send Composer or `nordgrid_validate_edi` MCP tool to preflight-check any payload before sending.".into(),
        },
        GlossaryCard {
            key: "sftp_ip_whitelist".into(),
            title: "SFTP Hardening: Edge Firewall + Pre-Handshake TCP Gate + Fail2Ban".into(),
            badge: "Defense-in-Depth".into(),
            one_liner: "Never rely on an app whitelist alone — layer Edge Firewall + Pre-Handshake TCP Gate + Built-in Fail2Ban + SSH Key Only.".into(),
            details: "An edge/OS firewall (AWS Security Group, ufw, nftables, Windows Firewall) drops internet scanners before TCP SYN-ACK so your app burns zero CPU. Inside NORDGRID, the Pre-Handshake TCP Gate drops banned & non-whitelisted IPs BEFORE SSH key exchange, Built-in Fail2Ban auto-bans after 5 failed logins (15m→120m), SSH Key Only eliminates password brute force, and Per-Partner IP Allowlists prevent Partner A's IP from accessing Partner B's account. DNS only resolves hostnames and cannot block traffic.".into(),
            setup_note: "Use Connections → SFTP Hardening & Firewall Export to manage per-partner IPs, enforce SSH Key Only, monitor/unban brute-force IPs, and export ready-to-paste ufw / nftables / PowerShell / pf / AWS Terraform firewall scripts.".into(),
        },
        GlossaryCard {
            key: "mcp_safety".into(),
            title: "AI Agent Safety & MCP Guardrails".into(),
            badge: "AI Guardrails".into(),
            one_liner: "Built-in Model Context Protocol server with previews, single-use confirmation tokens, and secret redaction.".into(),
            details: "AI agents (Claude, Cursor, T3 Code) connect via HTTP `/mcp` or stdio `nordgrid mcp`. Changes to partners and certificates, and documents sent to partners, default to `dry_run: true` and need a parameter-bound `confirm_token` (`ngc_...`) to execute. Most actions in a test sandbox run at once. Private keys and passwords are not returned. Document contents are, so connect only an AI service that may see them.".into(),
            setup_note: "Copy the 1-line config from the AI / MCP Cockpit tab into Claude Desktop, Claude Code, Cursor, or T3 Code.".into(),
        },
        GlossaryCard {
            key: "customer_sandbox".into(),
            title: "Per-Customer Isolated Test Sandbox".into(),
            badge: "End-to-End Flow".into(),
            one_liner: "Dedicated two-sided test environment (Customer Sandbox <-> Virtual Counterparty) with strictly separate asymmetric keys, Corner 4 HMAC webhooks, and fault injection.".into(),
            details: "Each customer gets their own isolated SQLite DB, short-lived test documents, dedicated SFTP/OFTP2 listeners, scoped `ng_test_...` API token, and a Virtual Counterparty simulator holding only the partner's private key. Tests real wire encryption, signed MDN/EERP, SSH-Key-Only SFTP, Auto-CONTRL acknowledgements, duplicate replay blocking, and Corner 4 webhook/SFTP delivery before safely promoting config drafts to production.".into(),
            setup_note: "Open the Customer Sandboxes tab, provision a customer, click Run Full E2E Suite, or toggle Fault Injection to verify error handling.".into(),
        },
    ];

    let playbooks = json!({
        "AS2": ProtocolPlaybook {
            protocol: "AS2".into(),
            title: "AS2 1.2 Partner Onboarding Playbook".into(),
            when_to_use: "Retail chains, logistics, healthcare, large companies, and replacing OpenAS2.".into(),
            port: "HTTP/S :10080 (reverse-proxy to public HTTPS :443 -> /as2)".into(),
            security_model: "ZLIB compress → CMS Sign (SHA-256) → CMS Encrypt (AES-256-CBC) + Mandatory Signed MDN & MIC match".into(),
            give_partner: vec![
                "Your AS2 Identifier (e.g. NORDGRID_LOCAL or your GLN)".into(),
                "Your public HTTPS AS2 URL (e.g. https://edi.yourdomain.com/as2)".into(),
                "Your public X.509 .pem certificate (download from Certificate Vault)".into(),
                "Required crypto profile: AES-256-CBC encryption, SHA-256 signature, Sync Signed MDN".into(),
            ],
            get_from_partner: vec![
                "Partner's AS2 Identifier (exact case-sensitive string)".into(),
                "Partner's inbound AS2 HTTPS URL".into(),
                "Partner's public X.509 .pem/.cer certificate file".into(),
                "Confirm whether they expect Sync MDN or Async MDN (and allowlist their Async URL)".into(),
            ],
            gotchas: vec![
                "AS2-From and AS2-To IDs are strictly case-sensitive — copy them verbatim.".into(),
                "Never disable 'Signed MDN' or 'Require Encrypted' unless the partner uses a temporary sandbox.".into(),
                "Duplicate Message-IDs are automatically blocked and answered with the cached signed MDN.".into(),
            ],
        },
        "SFTP": ProtocolPlaybook {
            protocol: "SFTP".into(),
            title: "SFTP Direct Partner / ERP Playbook".into(),
            when_to_use: "ERP integrations (Visma, Monitor, Jeeves, NetSuite), smaller suppliers, customs brokers, and bank/invoice drops.".into(),
            port: "TCP :2222 (standard SSH-2 protocol; map external :22 or :2222)".into(),
            security_model: "SSH-2 Transport (Ed25519 host key) + SSH Public Key (or password) + Virtual Chroot + Atomic .tmp→rename".into(),
            give_partner: vec![
                "SFTP Hostname & Port (e.g. sftp.yourdomain.com:2222)".into(),
                "Assigned Username (and temporary password if not using SSH pubkey)".into(),
                "Upload path (/inbound) and Download path (/outbound)".into(),
                "Server Host Public Key fingerprint (from Exchange Sheet) + Atomic rename rule (.tmp → final name)".into(),
            ],
            get_from_partner: vec![
                "Partner's SSH Public Key (`ssh-ed25519 ...` or `ssh-rsa ...`) for passwordless login".into(),
                "If NORDGRID pushes to their SFTP: their host, port, username, password/key, and target directory".into(),
                "Partner's static egress IP address(es) for firewall allowlisting".into(),
            ],
            gotchas: vec![
                "Always upload to `<filename>.tmp` first and RENAME to `<filename>` so partial files are never processed.".into(),
                "Each connection is chrooted — partners cannot traverse outside their virtual `/inbound` & `/outbound` folders.".into(),
            ],
        },
        "OFTP2": ProtocolPlaybook {
            protocol: "OFTP2".into(),
            title: "OFTP2 (Odette RFC 5024) Industrial Playbook".into(),
            when_to_use: "Car and truck makers, their suppliers, and Nordic industrial manufacturing.".into(),
            port: "TCP :6619 (TLS OFTP2 standard port)".into(),
            security_model: "RFC 5024 STB Framing + CMS Payload Encryption + Signed EERP Delivery Receipts".into(),
            give_partner: vec![
                "Your Odette SSID Code (format: O + 4-digit ICD + org code, e.g. O0013NORDGRID001)".into(),
                "Your OFTP2 session password (max 8 chars in classic Odette profiles)".into(),
                "Your OFTP2 Host & Port (6619) and public X.509 certificate for CMS/EERP".into(),
            ],
            get_from_partner: vec![
                "Partner's Odette SSID Code and session password".into(),
                "Partner's OFTP2 Hostname/IP and Port (usually 6619)".into(),
                "Partner's public X.509 certificate (often issued by Odette CA or bilateral)".into(),
            ],
            gotchas: vec![
                "SSID codes are padded to 25 ASCII chars on the wire — NORDGRID handles padding automatically.".into(),
                "Keep 'Signed EERP' enabled so every delivered DESADV/DELFOR generates a verifiable cryptographic receipt.".into(),
            ],
        }
    });

    json!({
        "summary": {
            "completed_steps": setup_steps.iter().filter(|s| s.done).count(),
            "total_steps": setup_steps.len(),
            "connections_count": conns.len(),
            "certificates_count": certs.len(),
            "messages_count": msgs.len(),
        },
        "setup_steps": setup_steps,
        "glossary": glossary,
        "protocol_playbooks": playbooks,
    })
}

/// Plain-English mentor response for MCP `nordgrid_explain` and UI contextual drawers.
pub fn explain_topic(topic: &str, db: &Database) -> Value {
    let key = topic.trim().to_lowercase();
    let guide = build_guide_payload(db, 0);

    match key.as_str() {
        "as2" => json!({
            "topic": "as2",
            "title": "AS2 1.2 (Applicability Statement 2)",
            "plain_english": "AS2 sends EDI documents (EDIFACT, X12, Peppol UBL) over standard HTTP/HTTPS wrapped in S/MIME signatures and encryption, and returns a cryptographically signed receipt (MDN) containing a SHA-256 hash (MIC) of the exact payload.",
            "playbook": guide["protocol_playbooks"]["AS2"],
            "next_steps": [
                "Run `nordgrid_list_partners` to inspect existing AS2 connections.",
                "Run `nordgrid_get_exchange_sheet` to generate the exact onboarding details to email your partner.",
                "Use `nordgrid_setup_partner` (defaults to dry_run=true) to stage a new AS2 partner safely."
            ]
        }),
        "sftp" | "ip_whitelist" | "sftp_ip_whitelist" => json!({
            "topic": "sftp",
            "title": "SFTP (Embedded SSH File Transfer & Live IP Whitelisting)",
            "plain_english": "NORDGRID includes an embedded cross-platform Rust SSH/SFTP server on port 2222 with virtual chrooted /inbound and /outbound directories, atomic .tmp→rename uploads, and live pre-auth IP/CIDR whitelisting (both gateway-wide and per-partner `sftp_allowed_ips`). IP whitelisting is managed directly from the Dashboard or API/MCP — NEVER via DNS (DNS only resolves hostnames). In public production, also mirror the IPs in your OS/cloud firewall on port 2222 for defense-in-depth.",
            "playbook": guide["protocol_playbooks"]["SFTP"],
            "next_steps": [
                "Run `nordgrid_certificates` with action='generate' and algorithm='ssh_ed25519' if you need a fresh SSH key.",
                "Run `nordgrid_setup_partner` with protocol='SFTP' and `sftp_allowed_ips: ['195.67.12.40/32']` (dry_run=true first) to stage a locked-down SFTP partner."
            ]
        }),
        "oftp2" => json!({
            "topic": "oftp2",
            "title": "OFTP2 (Odette RFC 5024)",
            "plain_english": "OFTP2 is the automotive and Nordic industrial standard (car and truck makers and their suppliers). It runs over TCP/TLS port 6619 using Odette SSIDs, encrypts payloads with CMS, and returns signed EERP receipts.",
            "playbook": guide["protocol_playbooks"]["OFTP2"],
            "next_steps": [
                "Run `nordgrid_get_exchange_sheet` on an OFTP2 connection to share your Odette SSID and certificate.",
                "Use `nordgrid_test_connection` on the local OFTP2 loopback connection to watch a live SSRM→SSID→SFID→DATA→EFID→EERP exchange."
            ]
        }),
        "certificates" | "certs" | "rotation" => json!({
            "topic": "certificates",
            "title": "Certificates, SSH Keys & Zero-Downtime Rotation",
            "plain_english": "Your 'x509_local' certificate holds your private key (never exported) and signs outbound traffic / decrypts inbound traffic. Each trading partner gets an 'x509_partner' entry with ONLY their public certificate. For zero-downtime renewal, put the partner's new certificate in `partner_fallback_cert_alias` weeks before cutover — NORDGRID verifies against both automatically.",
            "never_do": [
                "Never paste or ask for private keys in chat/MCP logs — NORDGRID generates private keys inside the vault and permanently redacts them from API/MCP output.",
                "Never use MD5, SHA-1, or 3DES certificates — NORDGRID enforces RSA-2048+ or ECDSA P-256 with SHA-256+."
            ],
            "next_steps": [
                "Call `nordgrid_certificates` with action='list' to check expiry dates across all keys."
            ]
        }),
        "mdn" | "mdn_eerp" | "mic" | "receipts" => json!({
            "topic": "mdn_eerp",
            "title": "Signed MDN, EERP & MIC Verification",
            "plain_english": "An MDN (AS2) or EERP (OFTP2) is a signed cryptographic delivery receipt. The receiver hashes the exact decrypted document (MIC = SHA-256) and signs the receipt with their private key. NORDGRID verifies both the signature and MIC match before marking a transfer DELIVERED.",
            "why_safer_than_openas2": "Unlike legacy OpenAS2, NORDGRID refuses unsigned MDN downgrades, never ignores a missing MIC, blocks duplicate Message-IDs atomically, and commits to the fsync document vault before acknowledging."
        }),
        "edifact" | "peppol" | "x12" | "edi" => json!({
            "topic": "edi",
            "title": "Supported EDI Document Formats",
            "plain_english": "NORDGRID natively decodes UN/EDIFACT (ORDERS, DESADV, INVOIC, CONTRL), ANSI X12 (850, 856, 810), Peppol BIS 3.0 UBL XML, Finvoice 3.0, and JSON into structured fields and auto-generates EDIFACT CONTRL acknowledgements.",
            "next_steps": [
                "Call `nordgrid_validate_edi` on any draft payload before sending to verify syntax and preview parsed business fields."
            ]
        }),
        "openas2" | "openas2_migration" | "migrate" => json!({
            "topic": "openas2_migration",
            "title": "Migrating from OpenAS2",
            "plain_english": "NORDGRID includes an XXE-safe OpenAS2 config importer (`nordgrid_audit_openas2`) that reads legacy `partnerships.xml`, flags weak settings such as SHA-1, MD5 and 3DES, and says which ones it changed on import and which ones are left for you.",
            "next_steps": [
                "Call `nordgrid_audit_openas2` without `apply` first to inspect all security findings safely."
            ]
        }),
        "mcp" | "mcp_safety" | "ai" => json!({
            "topic": "mcp_safety",
            "title": "How NORDGRID Keeps AI Agents Safe",
            "plain_english": "Tools that change partners or certificates, or send documents to partners, default to `dry_run: true`. The preview validates inputs, decodes EDI payloads, and returns a single-use `confirm_token` bound to those exact parameters (valid 10 minutes). To execute, re-call with `dry_run: false` AND that `confirm_token`. Resetting or promoting a sandbox works the same way. Connection tests on this computer and the other sandbox actions run at once unless you pass `dry_run: true`. Private keys and passwords are not returned.",
            "golden_workflow": [
                "1. Call `nordgrid_status` first to learn live partner IDs, cert aliases, and listener health.",
                "2. Validate payloads with `nordgrid_validate_edi` before sending.",
                "3. Call tools that change partners or send documents with default `dry_run: true`, inspect the preview, then confirm with `dry_run: false` + `confirm_token`."
            ]
        }),
        "sandbox" | "customer_sandbox" | "test_env" => json!({
            "topic": "sandbox",
            "title": "Per-Customer Isolated Test Sandboxes (Send -> Receive E2E)",
            "plain_english": "Every customer can be provisioned an isolated two-sided test environment: their own Customer Sandbox gateway paired with a Virtual Counterparty simulator. Each side holds ONLY its own private keys and dedicated SFTP/OFTP2 listeners, plus a built-in Corner 4 HMAC Webhook Sink and SFTP /outbound pickup folder. You can test both Outbound (Customer -> Partner + Auto-CONTRL) and Inbound (Partner -> Customer -> Webhook/Inbox), inject protocol faults (unsigned MDN, corrupt MIC, fallback cert rotation, corrupt EERP), verify duplicate replay protection, reset in 1 click, and safely promote disabled drafts to production with all test certs stripped.",
            "next_steps": [
                "Call `nordgrid_sandbox` with action='list' or action='create' to provision a customer test environment.",
                "Run `nordgrid_sandbox` with action='run_suite' and slug='<slug>' to execute a full AS2 + SFTP + OFTP2 + Webhook + Replay E2E test."
            ]
        }),
        _ => json!({
            "topic": "overview",
            "title": "NORDGRID Gateway Overview & Setup Guide",
            "plain_english": "NORDGRID is a zero-Java, single-binary cross-platform B2B EDI gateway running AS2 1.2 (:10080), SFTP (:2222), OFTP2 (:6619), a Management Dashboard (:8080), isolated Per-Customer Sandboxes, and a guardrailed MCP server (/mcp & stdio).",
            "setup_steps": guide["setup_steps"],
            "available_topics": ["overview", "as2", "sftp", "oftp2", "certificates", "mdn_eerp", "edi", "openas2_migration", "mcp_safety", "sandbox"],
        }),
    }
}

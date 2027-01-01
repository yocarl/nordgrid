<div align="center">

# NORDGRID

**Zero-Java, Single-Binary B2B / EDI Gateway — AS2 1.2 · Hardened SFTP · OFTP2 · Per-Customer Sandboxes · Guardrailed AI MCP**

[![Rust](https://img.shields.io/badge/Rust-Edition_2024-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/License-PolyForm_Shield_1.0.0-1D4ED8)](LICENSE)
[![Protocols](https://img.shields.io/badge/Protocols-AS2_1.2_%C2%B7_SFTP_%C2%B7_OFTP2-15803D)](#what-runs-out-of-the-box)
[![MCP](https://img.shields.io/badge/MCP-2025--03--26-B45309)](#ai--mcp-integration)
[![Platform](https://img.shields.io/badge/OS-macOS_%C2%B7_Linux_%C2%B7_Windows-59606B)](#quick-start)

*Built in Rust to replace OpenAS2 and VAN middlemen, with a stored record of every transfer, isolated per-customer send-to-receive sandboxes, and a built-in dashboard.*

</div>

<p align="center">
  <img src="docs/assets/dashboard-operations.png" alt="NORDGRID Operations Studio — Live AS2, SFTP, and OFTP2 Message Ledger with Contextual Field Manual" width="100%" />
</p>

---

## Why NORDGRID?

- **Single Native Binary (~15 MB, <20 MB RSS):** Zero JVM, zero Java deserialization CVEs, zero external database required (embedded SQLite WAL + documents stored as files).
- **All 3 Direct B2B Protocols Native:** RFC 4130/5402 **AS2 1.2** (CMS Signed + Encrypted + ZLIB + strict Signed MDN/MIC), embedded **SFTP** (`russh` with Pre-Handshake TCP Gate + Fail2Ban + SSH-Key-Only), and RFC 5024 **OFTP2** (Odette state machine + CMS + Signed EERP).
- **Transfer Records:** Nordgrid stores transfer records, document hashes and available protocol receipts for operational verification, and writes them to disk *before* it acknowledges the partner. You are responsible for retention, backups and any legally required archive.
- **Per-Customer Isolated Sandboxes:** Provision a two-sided `Customer Sandbox ↔ Virtual Counterparty` test environment per customer in under a second to validate complete **Send → Wire → Receive → Webhook/SFTP Pickup** flows before going live.
- **AI MCP Server:** Streamable HTTP (`/mcp`) and stdio (`nordgrid mcp`). Changes to partners and certificates, and documents sent to partners, are previewed first and need a single-use `confirm_token`. Private keys are not returned.

---

## What Runs Out of the Box

| Service | Default Address | Capabilities |
|---|---|---|
| **Operations Studio UI & REST/SSE API** | `127.0.0.1:8080` | Nordic Editorial Dashboard, live message ledger & forensic dossiers, decoded EDIFACT/X12/Peppol segments, contextual Field Manual, Exchange Sheets, SFTP Hardening & Firewall Exporter, 1-click OpenAS2 migrator, real-time SSE wire logs |
| **Per-Customer Sandboxes** | `127.0.0.1:8080/#sandboxes` | Isolated `Customer ↔ Virtual Counterparty` test environments with separate asymmetric keys, dedicated ephemeral SFTP/OFTP2 ports, Corner 4 HMAC Webhook Sink, Auto-CONTRL, fault injection, and safe prod promotion |
| **Built-In AI MCP Server** | `127.0.0.1:8080/mcp` + `nordgrid mcp` | Native MCP `2025-03-26` (Streamable HTTP + stdio) with 13 intent-based tools, 4 resources, 4 prompts, `dry_run: true` defaults, and single-use `confirm_token` guardrails |
| **Direct AS2 1.2 Receiver** | `127.0.0.1:10080` | RFC 4130/5402, pure-Rust RFC 5652 CMS SignedData + EnvelopedData (`AES-256-CBC`/`AES-128-CBC`, `SHA-256`/`384`/`512`), bounded ZLIB zip-bomb guard, atomic `Message-ID` deduplication, strict Signed Sync/Async MDN & SSRF allowlist |
| **Embedded Virtual SFTP Server** | `127.0.0.1:2222` | Pure-Rust `russh` + `russh-sftp` server & client, Ed25519 host key, Pre-Handshake TCP Gate, Built-In Fail2Ban (5 fails → 15–120m ban), SSH-Key-Only mode, per-partner IP/CIDR allowlist, chrooted `/inbound` & `/outbound`, atomic `.tmp` → rename |
| **Direct OFTP2 Server (RFC 5024)** | `127.0.0.1:6619` | Odette `SSRM`/`SSID`/`SFID`/`SFPA`/`DATA`/`EFID`/`EFPA`/`EERP`/`ESID` state machine + CMS payload encryption + cryptographically signed `EERP` receipts |

OFTP2 partners without TLS wait up to 2 seconds for the greeting, because this port must first rule out a TLS partner. Set `NORDGRID_OFTP2_PLAIN_ADDR` (or `--oftp2-plain-addr`), for example `0.0.0.0:3305`, to open a second port that greets them at once and never accepts TLS.

---

## Per-Customer Isolated Test Sandboxes (Send → Receive E2E)

Each customer or onboarding user gets a dedicated, completely isolated two-sided test environment under `<data_dir>/sandboxes/<slug>/` — with **strictly separated asymmetric keypairs** (the customer node never holds the partner's private key, and vice versa), dedicated SFTP & OFTP2 listeners, scoped `ng_test_...` Bearer tokens, and test documents that are deleted after 14 days.

<p align="center">
  <img src="docs/assets/dashboard-sandboxes.png" alt="NORDGRID Customer Sandboxes — Isolated Customer Gateway vs Virtual Counterparty with 5/5 Readiness Checks and Fault Injection" width="100%" />
</p>

```text
  [Customer Test ERP / API / SFTP / UI]
         │                             ▲
         │ Flow A: Send (ng_test_...)  │ Corner 4 Receive (HMAC Webhook + SFTP /outbound + Inbox)
         ▼                             │
  ┌─────────────────────────┐   Real Wire    ┌─────────────────────────────────┐
  │ Customer Sandbox Node   │ ─── AS2 ─────▶ │ Virtual Counterparty Simulator  │
  │ • Own RSA + Ed25519 key │ ─── SFTP ────▶ │ • Separate RSA + Ed25519 keys   │
  │ • Isolated SQLite/Vault │ ─── OFTP2 ───▶ │ • Auto-CONTRL EDIFACT replies   │
  │ • Dedicated SFTP/OFTP2  │ ◀── Receipts ──│ • Live Fault Injection toggles  │
  └─────────────────────────┘  + Flow B In   └─────────────────────────────────┘
```

### What Customers Can Validate Before Go-Live
- **Flow A (Outbound E2E):** Send real signed/encrypted AS2, SSH-Key-Only SFTP, or CMS OFTP2 traffic to the Virtual Counterparty and verify signed MDN/EERP receipts + automatic EDIFACT `CONTRL` replies.
- **Flow B (Inbound → Corner 4):** Trigger simulated partner sends into the customer's ingress and verify that it is stored, atomic staging to Customer SFTP `/outbound`, and **HMAC-SHA256 signed Webhook delivery** (with a built-in verifying echo sink out of the box).
- **Negative & Resilience Testing (Fault Injection):** Toggle `AS2 Unsigned MDN` (downgrade rejection), `AS2 Corrupt MIC`, `AS2 HTTP 500`, `AS2 Fallback Cert Rotation` (proves zero-downtime key renewal), `OFTP2 Corrupt EERP`, `OFTP2 Reject Auth (ESID F04)`, and **Duplicate `Message-ID` Replay** blocking.
- **Safe Promote to Production:** Copies hardened protocol/cipher settings into disabled production draft connections while explicitly stripping all `TEST ONLY` certificates, simulator URLs, and test credentials.

```bash
# Provision an isolated customer sandbox and run a full 5/5 E2E verification suite
curl -s -X POST http://127.0.0.1:8080/api/sandboxes \
  -H 'Content-Type: application/json' \
  -d '{"customer_name": "Nordic Timber AB", "slug": "nordic-timber"}'

curl -s -X POST http://127.0.0.1:8080/api/sandboxes/nordic-timber/run-suite | jq '.readiness'
```

With an API token set, add `-H "Authorization: Bearer $NORDGRID_API_TOKEN"`. A customer's own system sends into its sandbox with that sandbox's `ng_test_...` token, which works only for `/api/sandboxes/<slug>/send`.

---

## Quick Start

### Prerequisites
- **Rust** (`cargo` 1.89 or later) — no Java, no external database required.

```bash
# 1. Run end-to-end live wire self-test across AS2, SFTP, OFTP2 AND multi-customer sandboxes
cargo run --bin nordgrid -- self-test

# 2. Start NORDGRID (Dashboard + Sandboxes + AS2 + SFTP + OFTP2 + MCP)
cargo run --bin nordgrid -- serve
# Open http://127.0.0.1:8080 in your browser

# 3. Audit & migrate legacy OpenAS2 config.xml / partnerships.xml
cargo run --bin nordgrid -- migrate-openas2 /path/to/openas2/config --apply

# 4. Run stdio MCP server (for Claude Desktop, Cursor, T3 Code)
cargo run --bin nordgrid -- mcp --server-url http://127.0.0.1:8080
```

**Windows (PowerShell):**
```powershell
cargo run --release --bin nordgrid -- serve --data-dir .\nordgrid-data
```

**Docker:**
```bash
# Creates .env with the two secrets, readable only by you. It stops if the file already exists.
(umask 077; set -o noclobber; printf 'NORDGRID_API_TOKEN=%s\nNORDGRID_MASTER_KEY=%s\n' "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > .env)
docker compose up --build
```
**Save a copy of `NORDGRID_MASTER_KEY` somewhere safe before you go live**, for example in a password manager. Without it, stored private keys and passwords cannot be read again.

Sign in at http://127.0.0.1:8080 with `NORDGRID_API_TOKEN`.

### Let partners connect

Everything listens on this computer only until you change it. To go live:

1. In the firewall in front of the server (for example your cloud provider's), allow ports `2222` (SFTP) and `6619` (OFTP2) only from your partners' addresses. Ports that Docker opens bypass `ufw`, so a rule there is not enough.
2. Set `NORDGRID_BIND=0.0.0.0` in `.env` and run `docker compose up -d`.
3. Put HTTPS in front of AS2 and the dashboard with [Caddyfile.prod](Caddyfile.prod).

New SFTP partners log in with an SSH key only, and new OFTP2 partners need TLS and a password you agree on. You can turn key-only login or TLS off for a partner that cannot use them.

---

## Moving old documents to S3 storage

By default every document stays on the server's disk. Set these to move documents older than 30 days to any S3-compatible storage (Hetzner, AWS, MinIO, Cloudflare R2 and others):

| Setting | Example |
|---|---|
| `NORDGRID_S3_ENDPOINT` | `https://fsn1.your-objectstorage.com` (without the bucket) |
| `NORDGRID_S3_REGION` | `fsn1` (default `auto`) |
| `NORDGRID_S3_BUCKET` | `my-documents` |
| `NORDGRID_S3_ACCESS_KEY_ID`, `NORDGRID_S3_SECRET_ACCESS_KEY` | A key that can read, write and list in that bucket (on AWS: `s3:GetObject`, `s3:PutObject` and `s3:ListBucket`) |
| `NORDGRID_DOCUMENT_DAYS` | `30` (default) |

- `NORDGRID_MASTER_KEY` is required, because every document is encrypted with it before it leaves the server. **Without that key the documents cannot be opened again.**
- A document is deleted from the disk only after it was read back from the storage unharmed. If the storage is down, documents stay on the server and the log says why.
- Moved documents open, download and resend as before. That needs the storage to be reachable, so keep these settings for as long as you need the documents.
- Files older than this are also removed from the SFTP `inbound` and `outbound` folders, if the same document is in the archive. One that was never collected can be sent again from the dashboard.
- The message list keeps its entries, but their text previews are cleared at the same age. Open the document to read it.
- The storage then holds the only copy. Turn on versioning in the bucket, or copy it somewhere else, and keep backing up `nordgrid-data/`.
- The first move starts 10 minutes after the gateway, then every 6 hours.

---

## AI / MCP Integration

Connect any MCP-compatible AI agent over **Streamable HTTP** (`http://127.0.0.1:8080/mcp`) or **stdio** (`nordgrid mcp --server-url http://127.0.0.1:8080`):

```bash
# Claude Code CLI (Streamable HTTP)
claude mcp add --transport http nordgrid http://127.0.0.1:8080/mcp
```

Guardrails:
- **Preview first:** `nordgrid_send_document`, `nordgrid_setup_partner`, `nordgrid_certificates` and `nordgrid_audit_openas2` change or send nothing by default (`dry_run: true`).
- **Single-use `confirm_token`** (`ngc_...`, 10 minutes): changing any parameter after the preview makes it invalid.
- **Document check before sending:** refuses empty documents, EDIFACT and X12 without their envelope, and XML or JSON that cannot be parsed. It does not check a document against a schema or a partner's rules.
- **No keys or passwords in answers:** private keys and passwords are not returned, and private keys are refused on import. Document contents are returned, so connect only an AI service that may see them.
- **Test sandboxes:** `nordgrid_sandbox` runs tests, sets faults and creates sandboxes at once, unless you pass `dry_run: true`. Resetting one, or copying its settings to production drafts, needs a `confirm_token`. Connection tests that stay on this computer also run at once.


---

## SFTP Defense-in-Depth Hardening

NORDGRID layers **Edge Firewall export**, **Pre-Handshake TCP drops**, **Built-In Fail2Ban**, and **SSH-Key-Only isolation**:

1. **Edge / OS Firewall Exporter (`GET /api/security/firewall-export`):** Generates copy-paste `ufw`, `nftables`, Windows PowerShell, macOS `pf`, and AWS Terraform rules from your partner IPs so scanners are dropped before TCP SYN-ACK.
2. **Pre-Handshake TCP Gate + Fail2Ban:** Drops banned and non-whitelisted global IPs at `TcpListener::accept()` *before* SSH banner/key exchange, caps concurrent sockets per IP (`8`), and auto-bans after `5` failed logins in `5` minutes (`15m → 30m → 60m → 120m`).
3. **Per-Partner IP Isolation & SSH-Key-Only (`sftp_require_pubkey`):** Locks each account to its partner's static CIDR(s) and disables password auth completely.

---

## Workspace Layout

```text
crates/
├── nordgrid-core/    # SQLite WAL repo, atomic envelope_dedup, Corner 4 deliveries,
│                     # stored transfer records, EDIFACT/X12/UBL/Finvoice parser + CONTRL,
│                     # XXE-safe OpenAS2 migrator, IP/CIDR filter, SSE + JSONL LogHub
├── nordgrid-crypto/  # Pure-Rust X.509 RSA-2048 & ECDSA P-256, SSH Ed25519 keygen,
│                     # RFC 5652 CMS sign/verify/encrypt/decrypt, bounded ZLIB, RFC 4130 MIC
├── nordgrid-as2/     # AS2 1.2 sender/receiver, strict asymmetric mode, fault injection, Signed MDN
├── nordgrid-sftp/    # Cross-platform russh/russh-sftp server & client, Fail2Ban shield, atomic rename
├── nordgrid-oftp2/   # RFC 5024 Odette OFTP2 server & client with CMS encryption & signed EERP
└── nordgrid-server/  # Single CLI binary, Axum REST/SSE API, SandboxManager, MCP server,
                      # plain-English Setup Guide engine, embedded Nordic Editorial UI
docs/assets/          # Screenshots
```

## License

[PolyForm Shield 1.0.0](LICENSE). You may use NORDGRID for free in your own company, on your own servers, and change it to fit. You may not use it to offer a product or service that competes with NORDGRID or NORDGRID Cloud. The license text is what counts.

Want us to run it for you, or need help? See [nordgrid.net](https://nordgrid.net).

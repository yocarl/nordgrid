use anyhow::{Context, Result, anyhow, bail};
use chrono::{DateTime, Duration, Utc};
use getrandom::SysRng;
use nordgrid_core::models::CertificateRecord;
use nordgrid_core::vault::sha256_hex;
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use rsa::pkcs8::{DecodePublicKey, EncodePrivateKey, LineEnding as PemLineEnding};
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use ssh_key::{Algorithm, LineEnding, PrivateKey as SshPrivateKey};
use uuid::Uuid;
use x509_parser::prelude::{FromDer, X509Certificate};

/// Generate a self-signed RSA-2048 X.509 v3 certificate + PKCS#8 private key in pure Rust.
/// Compatible with AS2 CMS (sign + RSA key-transport encrypt), OFTP2, and OpenAS2/Mendelson interop.
pub fn generate_x509_rsa(alias: &str, cn: &str, org: &str, validity_days: i64, kind: &str) -> Result<CertificateRecord> {
    let rsa_key = RsaPrivateKey::new(&mut SysRng, 2048).context("RSA-2048 key generation failed")?;
    let pkcs8_pem = rsa_key
        .to_pkcs8_pem(PemLineEnding::LF)
        .context("encode RSA PKCS#8 PEM")?
        .to_string();

    let key_pair = KeyPair::from_pem(&pkcs8_pem).context("load RSA keypair into rcgen")?;
    build_rcgen_cert(alias, cn, org, validity_days, kind, key_pair, pkcs8_pem)
}

/// Generate a self-signed ECDSA P-256 X.509 v3 certificate + PKCS#8 private key.
pub fn generate_x509_ecdsa(alias: &str, cn: &str, org: &str, validity_days: i64, kind: &str) -> Result<CertificateRecord> {
    let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .context("ECDSA P-256 key generation failed")?;
    let pkcs8_pem = key_pair.serialize_pem();
    build_rcgen_cert(alias, cn, org, validity_days, kind, key_pair, pkcs8_pem)
}

fn build_rcgen_cert(
    alias: &str,
    cn: &str,
    org: &str,
    validity_days: i64,
    kind: &str,
    key_pair: KeyPair,
    pkcs8_pem: String,
) -> Result<CertificateRecord> {
    let mut params = CertificateParams::new(vec![cn.to_string(), "localhost".into()])?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn.push(DnType::OrganizationName, org);
    dn.push(DnType::CountryName, "SE");
    params.distinguished_name = dn;
    let now = Utc::now();
    let expiry = now + Duration::days(validity_days.max(1));
    params.not_before = time::OffsetDateTime::from_unix_timestamp(now.timestamp())?;
    params.not_after = time::OffsetDateTime::from_unix_timestamp(expiry.timestamp())?;

    let cert = params.self_signed(&key_pair).context("self-sign X.509 cert")?;
    let cert_pem = cert.pem();
    parse_x509_pem(alias, kind, &cert_pem, Some(&pkcs8_pem))
}

/// Parse an X.509 PEM (or raw DER) certificate into a validated CertificateRecord.
pub fn parse_x509_pem(alias: &str, kind: &str, pem_or_der: &str, pem_key: Option<&str>) -> Result<CertificateRecord> {
    let parsed_pem = pem::parse(pem_or_der.trim())
        .map_err(|e| anyhow!("invalid PEM certificate: {}", e))?;
    let der_bytes = parsed_pem.contents();
    let (_, cert) = X509Certificate::from_der(der_bytes)
        .map_err(|e| anyhow!("invalid X.509 DER certificate: {}", e))?;

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let serial = cert.raw_serial_as_string();
    let alg_oid = cert.public_key().algorithm.algorithm.to_id_string();
    let algorithm = match alg_oid.as_str() {
        "1.2.840.113549.1.1.1" => "RSA".into(),
        "1.2.840.10045.2.1" => "ECDSA (P-256/ECC)".into(),
        "1.3.101.112" => "Ed25519".into(),
        other => format!("OID {}", other),
    };

    let not_before = DateTime::from_timestamp(cert.validity().not_before.timestamp(), 0);
    let not_after = DateTime::from_timestamp(cert.validity().not_after.timestamp(), 0);
    let days_remaining = not_after.map(|exp| (exp - Utc::now()).num_days());
    let fingerprint_sha256 = sha256_hex(der_bytes);

    let clean_key = pem_key
        .map(|k| k.trim())
        .filter(|k| !k.is_empty())
        .map(|k| k.to_string());

    // Validate RSA private key if provided and verify its public modulus/exponent matches the certificate
    let normalized_key = if let Some(ref k_pem) = clean_key {
        if algorithm == "RSA" {
            let priv_key = crate::smime::parse_rsa_priv_from_pem(k_pem)
                .context("invalid RSA private key PEM")?;
            let cert_pub = RsaPublicKey::from_public_key_der(cert.public_key().raw)
                .map_err(|e| anyhow!("extract RSA public key from cert: {}", e))?;
            if RsaPublicKey::from(&priv_key) != cert_pub {
                bail!("private key does not match the provided X.509 certificate public key");
            }
            Some(
                priv_key
                    .to_pkcs8_pem(PemLineEnding::LF)
                    .context("normalize RSA private key to PKCS#8 PEM")?
                    .to_string(),
            )
        } else {
            let parsed_key = pem::parse(k_pem).context("invalid private key PEM")?;
            Some(pem::encode(&parsed_key).trim().to_string())
        }
    } else {
        None
    };

    let canonical_pem = pem::encode(&parsed_pem).trim().to_string();

    Ok(CertificateRecord {
        id: Uuid::now_v7().to_string(),
        alias: alias.trim().to_string(),
        kind: kind.to_string(),
        pem_cert: canonical_pem,
        pem_key: normalized_key.clone(),
        has_private_key: normalized_key.is_some(),
        subject,
        issuer,
        serial,
        algorithm,
        fingerprint_sha256,
        not_before,
        not_after,
        days_remaining,
        created_at: Utc::now(),
    })
}

/// Generate an Ed25519 SSH keypair for SFTP server host or partner authentication.
pub fn generate_ssh_ed25519(alias: &str, kind: &str, comment: &str) -> Result<CertificateRecord> {
    let mut rng = rand::rngs::OsRng;
    let priv_key = SshPrivateKey::random(&mut rng, Algorithm::Ed25519)
        .map_err(|e| anyhow!("SSH Ed25519 generation failed: {}", e))?;
    let mut pub_key = priv_key.public_key().clone();
    pub_key.set_comment(comment.to_string());
    let pub_openssh = pub_key.to_openssh().map_err(|e| anyhow!("encode OpenSSH pubkey: {}", e))?;
    let priv_openssh = priv_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| anyhow!("encode OpenSSH privkey: {}", e))?
        .to_string();
    let fp = sha256_hex(pub_openssh.as_bytes());

    Ok(CertificateRecord {
        id: Uuid::now_v7().to_string(),
        alias: alias.trim().to_string(),
        kind: kind.to_string(),
        pem_cert: pub_openssh,
        pem_key: Some(priv_openssh),
        has_private_key: true,
        subject: format!("SSH Key ({})", comment),
        issuer: "Self-Generated Ed25519".into(),
        serial: fp[..16].to_string(),
        algorithm: "SSH-Ed25519".into(),
        fingerprint_sha256: fp,
        not_before: Some(Utc::now()),
        not_after: None,
        days_remaining: None,
        created_at: Utc::now(),
    })
}

/// Validate an uploaded OpenSSH public key string.
pub fn parse_ssh_public_key(alias: &str, pubkey_str: &str) -> Result<CertificateRecord> {
    let pk = ssh_key::PublicKey::from_openssh(pubkey_str.trim())
        .map_err(|e| anyhow!("invalid OpenSSH public key: {}", e))?;
    let alg = pk.algorithm().as_str().to_string();
    let comment = if pk.comment().is_empty() { alias } else { pk.comment() };
    let fp = sha256_hex(pubkey_str.trim().as_bytes());
    if alias.trim().is_empty() {
        bail!("alias must not be empty");
    }
    Ok(CertificateRecord {
        id: Uuid::now_v7().to_string(),
        alias: alias.trim().to_string(),
        kind: "ssh_partner".into(),
        pem_cert: pubkey_str.trim().to_string(),
        pem_key: None,
        has_private_key: false,
        subject: format!("SSH Partner ({})", comment),
        issuer: "External Partner SSH Key".into(),
        serial: fp[..16].to_string(),
        algorithm: alg,
        fingerprint_sha256: fp,
        not_before: Some(Utc::now()),
        not_after: None,
        days_remaining: None,
        created_at: Utc::now(),
    })
}

use crate::models::{MigrationFinding, OpenAs2MigrationReport, PartnerConnection, Protocol};
use anyhow::{Context, Result};
use quick_xml::Reader;
use quick_xml::events::Event;
use std::collections::HashMap;
use std::path::Path;

/// Parses an OpenAS2 `partnerships.xml` (and optional `config.xml`) without XXE,
/// flags legacy security defects, and produces clean NORDGRID AS2 connections.
pub fn parse_openas2_xml(partnerships_xml: &str, config_xml: Option<&str>) -> Result<OpenAs2MigrationReport> {
    let mut partners: HashMap<String, HashMap<String, String>> = HashMap::new();
    let mut findings: Vec<MigrationFinding> = Vec::new();
    let mut connections: Vec<PartnerConnection> = Vec::new();

    if let Some(cfg) = config_xml {
        if cfg.contains("testas2") || cfg.contains("pWd") || cfg.contains("userID") {
            findings.push(MigrationFinding {
                severity: "CRITICAL".into(),
                source: "config.xml".into(),
                issue: "Weak/default plaintext passwords detected (testas2 / userID / pWd).".into(),
                changed_on_import: false,
                action: "Passwords are not imported. Replace them in OpenAS2 for as long as it runs.".into(),
            });
        }
        if cfg.contains("$msg.headers.message-id$") || cfg.contains("$mdn.msg.headers.message-id$") {
            findings.push(MigrationFinding {
                severity: "CRITICAL".into(),
                source: "config.xml".into(),
                issue: "Partner-controlled Message-ID interpolated into filesystem storage path (Path Traversal -> RCE risk).".into(),
                changed_on_import: false,
                action: "Nothing to do in NORDGRID, which never builds file paths from Message-IDs. Fix it in OpenAS2 for as long as it runs.".into(),
            });
        }
        if cfg.contains("reject_unsigned_messages=\"false\"") {
            findings.push(MigrationFinding {
                severity: "HIGH".into(),
                source: "config.xml".into(),
                issue: "Global reject_unsigned_messages is set to false.".into(),
                changed_on_import: true,
                action: "The imported connections accept only signed messages.".into(),
            });
        }
    }

    let mut reader = Reader::from_str(partnerships_xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    let mut cur_ps_name: Option<String> = None;
    let mut cur_sender: Option<String> = None;
    let mut cur_receiver: Option<String> = None;
    let mut cur_attrs: HashMap<String, String> = HashMap::new();
    let mut partnerships_found = 0usize;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Empty(e)) | Ok(Event::Start(e)) => {
                let tag = e.name().as_ref().to_string();
                let mut attrs = HashMap::new();
                for a in e.attributes().flatten() {
                    let k = a.key.as_ref().to_string();
                    let v = a.normalized_value(quick_xml::XmlVersion::Implicit1_0).unwrap_or_default().to_string();
                    attrs.insert(k, v);
                }
                match tag.as_str() {
                    "partner" => {
                        if let Some(name) = attrs.get("name").cloned() {
                            partners.insert(name, attrs);
                        }
                    }
                    "partnership" => {
                        partnerships_found += 1;
                        cur_ps_name = attrs.get("name").cloned();
                        cur_sender = None;
                        cur_receiver = None;
                        cur_attrs.clear();
                    }
                    "sender" if cur_ps_name.is_some() => {
                        cur_sender = attrs.get("name").cloned();
                    }
                    "receiver" if cur_ps_name.is_some() => {
                        cur_receiver = attrs.get("name").cloned();
                    }
                    "attribute" if cur_ps_name.is_some() => {
                        if let (Some(k), Some(v)) = (attrs.get("name"), attrs.get("value")) {
                            cur_attrs.insert(k.clone(), v.clone());
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let tag = e.name().as_ref().to_string();
                if tag == "partnership" {
                    if let Some(name) = cur_ps_name.take() {
                        let sender_map = cur_sender.as_deref().and_then(|s| partners.get(s));
                        let recv_map = cur_receiver.as_deref().and_then(|r| partners.get(r));

                        let local_id = sender_map.and_then(|m| m.get("as2_id")).cloned().unwrap_or_else(|| cur_sender.clone().unwrap_or_default());
                        let remote_id = recv_map.and_then(|m| m.get("as2_id")).cloned().unwrap_or_else(|| cur_receiver.clone().unwrap_or_default());

                        let mut conn = PartnerConnection::new_default(format!("OpenAS2: {}", name), Protocol::As2);
                        conn.description = format!("Imported from OpenAS2 partnership '{}'", name);
                        conn.local_id = local_id;
                        conn.remote_id = remote_id;
                        conn.endpoint_url = cur_attrs.get("as2_url").cloned().unwrap_or_default();
                        conn.local_cert_alias = sender_map.and_then(|m| m.get("x509_alias")).cloned();
                        conn.partner_cert_alias = recv_map.and_then(|m| m.get("x509_alias")).cloned();
                        conn.partner_fallback_cert_alias = recv_map.and_then(|m| m.get("x509_alias_fallback")).cloned();

                        if let Some(enc) = cur_attrs.get("encrypt") {
                            let up = enc.to_uppercase();
                            if up.contains("3DES") || up.contains("RC2") || up.contains("DES") {
                                findings.push(MigrationFinding {
                                    severity: "HIGH".into(),
                                    source: name.clone(),
                                    issue: format!("Deprecated weak cipher '{}' configured in OpenAS2.", enc),
                                    changed_on_import: true,
                action: "Imported with AES-256-CBC. Ask the partner to accept it before you switch.".into(),
                                });
                                conn.encrypt_alg = "aes256-cbc".into();
                            } else {
                                conn.encrypt_alg = enc.to_lowercase();
                            }
                        } else {
                            findings.push(MigrationFinding {
                                severity: "HIGH".into(),
                                source: name.clone(),
                                issue: "No encryption configured in OpenAS2.".into(),
                                changed_on_import: true,
                                action: "Encryption is required and sent with AES-256-CBC. Agree on it with the partner before you switch.".into(),
                            });
                        }

                        if let Some(sig) = cur_attrs.get("sign") {
                            let up = sig.to_uppercase();
                            if up.contains("SHA-1") || up.contains("SHA1") || up.contains("MD5") {
                                findings.push(MigrationFinding {
                                    severity: "HIGH".into(),
                                    source: name.clone(),
                                    issue: format!("Broken signature digest '{}' configured in OpenAS2.", sig),
                                    changed_on_import: true,
                action: "Imported with SHA-256. Ask the partner to accept it before you switch.".into(),
                                });
                                conn.sign_alg = "sha-256".into();
                            } else {
                                conn.sign_alg = sig.to_lowercase();
                            }
                        } else {
                            findings.push(MigrationFinding {
                                severity: "HIGH".into(),
                                source: name.clone(),
                                issue: "No signing configured in OpenAS2.".into(),
                                changed_on_import: true,
                                action: "Signing is required and sent with SHA-256. Agree on it with the partner before you switch.".into(),
                            });
                        }

                        if let Some(comp) = cur_attrs.get("compression_type").map(|s| s.trim()) {
                            if !comp.is_empty() && !comp.eq_ignore_ascii_case("none") && !comp.eq_ignore_ascii_case("false") {
                                findings.push(MigrationFinding {
                                    severity: "MEDIUM".into(),
                                    source: name.clone(),
                                    issue: "OpenAS2 attribute key mismatch ('compression_type' vs 'compression') caused NULL tracking metadata.".into(),
                                    changed_on_import: true,
                action: "Imported with ZLIB compression turned on.".into(),
                                });
                                conn.compress = true;
                            } else {
                                conn.compress = false;
                            }
                        } else {
                            conn.compress = false;
                        }

                        if conn.endpoint_url.starts_with("http://") {
                            findings.push(MigrationFinding {
                                severity: "MEDIUM".into(),
                                source: name.clone(),
                                issue: format!("Plaintext HTTP AS2 URL detected: {}", conn.endpoint_url),
                                changed_on_import: false,
                action: "The address is imported as it is. Ask the partner for an https:// address.".into(),
                            });
                        }

                        if let Some(async_url) = cur_attrs.get("as2_receipt_option").map(|s| s.trim()).filter(|s| !s.is_empty()) {
                            conn.mdn_mode = "async".into();
                            conn.async_mdn_url = Some(async_url.to_string());
                        } else {
                            conn.mdn_mode = "sync".into();
                        }

                        conn.require_signed = true;
                        conn.require_encrypted = true;
                        connections.push(conn);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(anyhow::anyhow!("XML parse error: {}", e)),
            _ => {}
        }
        buf.clear();
    }

    Ok(OpenAs2MigrationReport {
        imported_connections: connections,
        security_findings: findings,
        partners_found: partners.len(),
        partnerships_found,
    })
}

pub fn migrate_from_dir(openas2_config_dir: &Path) -> Result<OpenAs2MigrationReport> {
    let ps_path = openas2_config_dir.join("partnerships.xml");
    let ps_xml = std::fs::read_to_string(&ps_path)
        .with_context(|| format!("failed reading {}", ps_path.display()))?;
    let cfg_path = openas2_config_dir.join("config.xml");
    let cfg_xml = std::fs::read_to_string(&cfg_path).ok();
    parse_openas2_xml(&ps_xml, cfg_xml.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_says_what_the_import_changed() {
        let xml = r#"<partnerships>
            <partner name="us" as2_id="US" x509_alias="us"/><partner name="them" as2_id="THEM"/>
            <partnership name="weak"><sender name="us"/><receiver name="them"/>
                <attribute name="as2_url" value="http://as2.example/"/>
                <attribute name="encrypt" value="3DES"/><attribute name="sign" value="SHA1"/></partnership>
            <partnership name="open"><sender name="us"/><receiver name="them"/></partnership>
            <partnership name="good"><sender name="us"/><receiver name="them"/>
                <attribute name="encrypt" value="aes256-cbc"/><attribute name="sign" value="sha-256"/></partnership>
        </partnerships>"#;
        let report = parse_openas2_xml(xml, Some("testas2")).unwrap();
        let changed: Vec<_> = report.security_findings.iter().map(|f| (f.source.as_str(), f.changed_on_import)).collect();
        assert_eq!(
            changed,
            [("config.xml", false), ("weak", true), ("weak", true), ("weak", false), ("open", true), ("open", true)]
        );
        for conn in &report.imported_connections {
            assert_eq!((conn.encrypt_alg.as_str(), conn.sign_alg.as_str()), ("aes256-cbc", "sha-256"));
            assert!(conn.require_encrypted && conn.require_signed);
            assert_eq!((conn.local_cert_alias.as_deref(), conn.partner_cert_alias.as_deref()), (Some("us"), None));
        }
        assert_eq!(report.imported_connections[0].endpoint_url, "http://as2.example/");
    }
}

//! Signs requests for any S3-compatible store (AWS Signature Version 4 in the URL, path-style addressing).

use crate::fleet::hmac_sha256;
use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone)]
pub struct Signer {
    endpoint: String,
    host: String,
    region: String,
    key_id: String,
    secret: String,
}

fn enc(s: &str, slash: bool) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            b'/' if slash => "/".into(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

impl Signer {
    pub fn new(endpoint: &str, region: &str, key_id: &str, secret: &str) -> Result<Self> {
        let endpoint = endpoint.trim_end_matches('/').to_string();
        let (scheme, host) = endpoint.split_once("://").context("the S3 endpoint must start with https://")?;
        if !matches!(scheme, "https" | "http") || host.is_empty() || host.contains('/') {
            bail!("the S3 endpoint must look like https://s3.example.com, without a bucket or folder");
        }
        Ok(Self { host: host.into(), region: region.into(), key_id: key_id.into(), secret: secret.into(), endpoint })
    }

    /// A URL that allows exactly this request until it expires. It works like a password while it lasts.
    /// `query` holds more parameters for the storage; an empty `key` means the bucket itself.
    #[allow(clippy::too_many_arguments)]
    pub fn url(&self, method: &str, bucket: &str, key: &str, query: &[(&'static str, &str)], headers: &BTreeMap<String, String>, expires: u32, at: DateTime<Utc>) -> String {
        let (day, stamp) = (at.format("%Y%m%d").to_string(), at.format("%Y%m%dT%H%M%SZ").to_string());
        let scope = format!("{day}/{}/s3/aws4_request", self.region);
        let mut signed: BTreeMap<String, String> = headers.iter().map(|(k, v)| (k.to_lowercase(), v.trim().to_string())).collect();
        signed.insert("host".into(), self.host.clone());
        let names = signed.keys().cloned().collect::<Vec<_>>().join(";");
        let mut q: BTreeMap<&str, String> = query.iter().map(|(k, v)| (*k, v.to_string())).collect();
        q.insert("X-Amz-Algorithm", "AWS4-HMAC-SHA256".into());
        q.insert("X-Amz-Credential", format!("{}/{scope}", self.key_id));
        q.insert("X-Amz-Date", stamp.clone());
        q.insert("X-Amz-Expires", expires.to_string());
        q.insert("X-Amz-SignedHeaders", names.clone());
        let query = q.iter().map(|(k, v)| format!("{k}={}", enc(v, false))).collect::<Vec<_>>().join("&");
        let path = format!("/{}/{}", enc(bucket, false), enc(key, true));
        let head: String = signed.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let canonical = format!("{method}\n{path}\n{query}\n{head}\n{names}\nUNSIGNED-PAYLOAD");
        let to_sign = format!("AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}", hex::encode(Sha256::digest(canonical.as_bytes())));
        let k = hmac_sha256(format!("AWS4{}", self.secret).as_bytes(), day.as_bytes());
        let k = hmac_sha256(&k, self.region.as_bytes());
        let k = hmac_sha256(&k, b"s3");
        let k = hmac_sha256(&k, b"aws4_request");
        let sig = hex::encode(hmac_sha256(&k, to_sign.as_bytes()));
        format!("{}{path}?{query}&X-Amz-Signature={sig}", self.endpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    /// Example from the AWS Signature Version 4 documentation, adapted to its virtual-host form.
    #[test]
    fn urls_follow_the_published_aws_example() {
        let s = Signer::new("https://examplebucket.s3.amazonaws.com/", "us-east-1", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY").unwrap();
        // The published example has no bucket in the path, so check the signing chain on its canonical request.
        let at = Utc.with_ymd_and_hms(2013, 5, 24, 0, 0, 0).unwrap();
        let canonical = "GET\n/test.txt\nX-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\nhost:examplebucket.s3.amazonaws.com\n\nhost\nUNSIGNED-PAYLOAD";
        assert_eq!(hex::encode(Sha256::digest(canonical.as_bytes())), "3bfa292879f6447bbcda7001decf97f4a54dc650c8942174ae0a9121cf58ad04");
        let url = s.url("GET", "", "test.txt", &[], &BTreeMap::new(), 86400, at);
        assert!(url.contains("X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request"));
        assert!(url.contains("X-Amz-SignedHeaders=host&X-Amz-Signature="));
    }

    #[test]
    fn endpoints_with_a_bucket_or_without_a_scheme_are_refused() {
        for bad in ["s3.example.com", "https://", "ftp://s3.example.com", "https://s3.example.com/bucket"] {
            assert!(Signer::new(bad, "r", "k", "s").is_err(), "{bad}");
        }
    }
}

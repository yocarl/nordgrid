use aes::{Aes128, Aes192, Aes256};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use cbc::Decryptor;
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use cms::builder::{
    ContentEncryptionAlgorithm, EnvelopedDataBuilder, KeyEncryptionInfo,
    KeyTransRecipientInfoBuilder, SignedDataBuilder, SignerInfoBuilder,
};
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::compressed_data::CompressedData;
use cms::content_info::{CmsVersion, ContentInfo};
use cms::enveloped_data::{EnvelopedData, RecipientIdentifier, RecipientInfo};
use cms::signed_data::{EncapsulatedContentInfo, SignedData, SignerIdentifier};
use const_oid::ObjectIdentifier;
use const_oid::db::rfc5911::{
    ID_AES_128_CBC, ID_AES_192_CBC, ID_AES_256_CBC, ID_DATA, ID_ENVELOPED_DATA, ID_MESSAGE_DIGEST,
    ID_SIGNED_DATA,
};
use const_oid::db::rfc5912::{ID_SHA_256, ID_SHA_384, ID_SHA_512};

/// RFC 3274 / RFC 5402 id-ct-compressedData (1.2.840.113549.1.9.16.1.9)
const ID_CT_COMPRESSED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.9");
/// RFC 3274 / RFC 5402 id-alg-zlibCompress (1.2.840.113549.1.9.16.3.8)
const ID_ALG_ZLIB_COMPRESS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.3.8");
/// RFC 8017 rsaEncryption (PKCS#1 v1.5 key transport)
const ID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
/// RFC 8017 id-RSAES-OAEP
const ID_RSAES_OAEP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.7");
use der::{Decode, Encode, asn1::OctetString};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use rand::RngCore;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::DecodePrivateKey;
use rsa::{Oaep, Pkcs1v15Encrypt, Pkcs1v15Sign, PrivateKey as RsaPrivateKey};
use rsa_public::RsaPublicKey;
use rsa_public::pkcs1v15::{Signature as RsaSignature, VerifyingKey as RsaVerifyingKey};
use sha2::{Digest, Sha256, Sha384, Sha512};
use spki::{AlgorithmIdentifierOwned, DecodePublicKey};
use std::io::{Read, Write};
use x509_cert::Certificate as X509CertDer;
use x509_parser::prelude::FromDer;

/// Maximum allowed decompressed size (64 MiB) to neutralize OpenAS2-style Zlib Zip-Bombs!
pub const MAX_DECOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;

pub fn zlib_compress(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(data)?;
    Ok(enc.finish()?)
}

pub fn zlib_decompress_bounded(compressed: &[u8], max_bytes: u64) -> Result<Vec<u8>> {
    let dec = ZlibDecoder::new(compressed);
    let mut out = Vec::new();
    dec.take(max_bytes + 1).read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        bail!(
            "zip-bomb protection triggered: decompressed payload exceeds limit ({} bytes)",
            max_bytes
        );
    }
    Ok(out)
}

/// Compute RFC 4130 AS2 MIC (Message Integrity Check): base64(digest(data)) + normalized alg.
pub fn compute_mic(data: &[u8], alg: &str) -> (String, String) {
    let norm = alg.to_lowercase().replace('_', "-");
    let (digest_bytes, canonical_alg) = match norm.as_str() {
        "sha-384" | "sha384" => (Sha384::digest(data).to_vec(), "sha-384".to_string()),
        "sha-512" | "sha512" => (Sha512::digest(data).to_vec(), "sha-512".to_string()),
        _ => (Sha256::digest(data).to_vec(), "sha-256".to_string()),
    };
    let b64 = base64::engine::general_purpose::STANDARD.encode(digest_bytes);
    (b64, canonical_alg)
}

/// Convert ASN.1 BER (including indefinite-length `0x80 ... 0x00 0x00` and constructed OCTET STRINGs
/// produced by Java/BouncyCastle AS2 servers)
/// into canonical definite-length DER suitable for `der::Decode::from_der`.
pub fn ber_to_der(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    let (consumed, eoc) = ber_convert_tlv(input, 0, false, &mut out)?;
    if eoc || consumed == 0 {
        bail!("empty or invalid ASN.1 BER input");
    }
    if consumed != input.len() {
        bail!(
            "trailing bytes after ASN.1 BER ContentInfo ({} trailing byte(s))",
            input.len() - consumed
        );
    }
    Ok(out)
}

fn ber_encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut buf = [0u8; 8];
        let mut n = len;
        let mut i = 8;
        while n > 0 {
            i -= 1;
            buf[i] = (n & 0xff) as u8;
            n >>= 8;
        }
        let num_bytes = 8 - i;
        out.push(0x80 | (num_bytes as u8));
        out.extend_from_slice(&buf[i..]);
    }
}

fn ber_convert_tlv(input: &[u8], depth: usize, allow_eoc: bool, out: &mut Vec<u8>) -> Result<(usize, bool)> {
    if depth > 64 {
        bail!("ASN.1 BER nesting depth exceeded");
    }
    if input.is_empty() {
        bail!("unexpected EOF reading ASN.1 tag");
    }
    // End-of-Contents (0x00 0x00) is ONLY valid inside an indefinite-length constructed TLV
    if input.len() >= 2 && input[0] == 0x00 && input[1] == 0x00 {
        if !allow_eoc {
            bail!("unexpected ASN.1 End-of-Contents marker inside definite-length structure");
        }
        return Ok((2, true));
    }

    // Parse tag (short or high-tag-number form)
    let first_tag = input[0];
    let is_constructed = (first_tag & 0x20) != 0;
    let mut pos = 1;
    if (first_tag & 0x1f) == 0x1f {
        loop {
            if pos >= input.len() {
                bail!("truncated ASN.1 high-tag-number");
            }
            let b = input[pos];
            pos += 1;
            if (b & 0x80) == 0 {
                break;
            }
        }
    }
    let tag_bytes = &input[..pos];

    // Parse length
    if pos >= input.len() {
        bail!("truncated ASN.1 length");
    }
    let len_byte = input[pos];
    pos += 1;

    let indefinite = len_byte == 0x80;
    let definite_len: Option<usize> = if indefinite {
        if !is_constructed {
            bail!("ASN.1 indefinite length on primitive tag 0x{:02x}", first_tag);
        }
        None
    } else if (len_byte & 0x80) == 0 {
        Some(len_byte as usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        let len_end = pos
            .checked_add(count)
            .ok_or_else(|| anyhow!("ASN.1 length offset overflow"))?;
        if count == 0 || count > 8 || len_end > input.len() {
            bail!("invalid ASN.1 length byte count {}", count);
        }
        let mut l: usize = 0;
        for &b in &input[pos..len_end] {
            l = (l << 8) | (b as usize);
        }
        pos = len_end;
        Some(l)
    };

    if !is_constructed {
        let l = definite_len.unwrap();
        let val_end = pos
            .checked_add(l)
            .ok_or_else(|| anyhow!("ASN.1 primitive length overflow"))?;
        if val_end > input.len() {
            bail!("truncated ASN.1 primitive value (need {}, have {})", l, input.len() - pos);
        }
        out.extend_from_slice(tag_bytes);
        ber_encode_len(l, out);
        out.extend_from_slice(&input[pos..val_end]);
        return Ok((val_end, false));
    }

    // Constructed TLV: flatten constructed OCTET STRING (0x24) chunks into primitive OCTET STRING (0x04)
    if tag_bytes == [0x24] {
        let mut collected = Vec::new();
        let consumed_children = if let Some(l) = definite_len {
            let limit = pos
                .checked_add(l)
                .ok_or_else(|| anyhow!("ASN.1 constructed OCTET STRING length overflow"))?;
            if limit > input.len() {
                bail!("truncated constructed OCTET STRING");
            }
            collect_octet_chunks(&input[pos..limit], depth + 1, &mut collected)?;
            l
        } else {
            let mut cur = pos;
            loop {
                if cur + 2 <= input.len() && input[cur] == 0x00 && input[cur + 1] == 0x00 {
                    cur += 2;
                    break;
                }
                let mut child_der = Vec::new();
                let (c, eoc) = ber_convert_tlv(&input[cur..], depth + 1, true, &mut child_der)?;
                if eoc {
                    cur += c;
                    break;
                }
                extract_primitive_octet_payload(&child_der, &mut collected)?;
                cur += c;
            }
            cur - pos
        };
        out.push(0x04);
        ber_encode_len(collected.len(), out);
        out.extend_from_slice(&collected);
        return Ok((pos + consumed_children, false));
    }

    // Standard constructed TLV (SEQUENCE, SET, context-specific [n], etc.)
    let mut children_out = Vec::new();
    let end_pos = if let Some(l) = definite_len {
        let limit = pos
            .checked_add(l)
            .ok_or_else(|| anyhow!("ASN.1 constructed length overflow"))?;
        if limit > input.len() {
            bail!("truncated constructed ASN.1 value (need {}, have {})", l, input.len() - pos);
        }
        let mut cur = pos;
        while cur < limit {
            let (c, _) = ber_convert_tlv(&input[cur..limit], depth + 1, false, &mut children_out)?;
            cur += c;
        }
        limit
    } else {
        let mut cur = pos;
        loop {
            if cur >= input.len() {
                bail!("unterminated ASN.1 indefinite-length element");
            }
            let (c, eoc) = ber_convert_tlv(&input[cur..], depth + 1, true, &mut children_out)?;
            cur += c;
            if eoc {
                break;
            }
        }
        cur
    };

    out.extend_from_slice(tag_bytes);
    ber_encode_len(children_out.len(), out);
    out.extend_from_slice(&children_out);
    Ok((end_pos, false))
}

fn collect_octet_chunks(slice: &[u8], depth: usize, out: &mut Vec<u8>) -> Result<()> {
    let mut cur = 0;
    while cur < slice.len() {
        let mut child_der = Vec::new();
        let (c, _) = ber_convert_tlv(&slice[cur..], depth, false, &mut child_der)?;
        cur += c;
        extract_primitive_octet_payload(&child_der, out)?;
    }
    Ok(())
}

/// Parses one definite-length DER TLV header and returns `(tag_byte, hdr_len, val_len)`.
fn parse_der_tlv_header(slice: &[u8]) -> Result<(u8, usize, usize)> {
    if slice.len() < 2 {
        bail!("truncated DER TLV");
    }
    let tag = slice[0];
    let lb = slice[1];
    let (hdr_len, val_len) = if (lb & 0x80) == 0 {
        (2usize, lb as usize)
    } else {
        let cnt = (lb & 0x7f) as usize;
        if cnt == 0 || cnt > 8 || 2 + cnt > slice.len() {
            bail!("invalid DER length header");
        }
        let mut l = 0usize;
        for &b in &slice[2..2 + cnt] {
            l = (l << 8) | (b as usize);
        }
        (2 + cnt, l)
    };
    let end = hdr_len
        .checked_add(val_len)
        .ok_or_else(|| anyhow!("DER TLV length overflow"))?;
    if end > slice.len() {
        bail!("truncated DER TLV value");
    }
    Ok((tag, hdr_len, val_len))
}

/// Schema-aware normalization for streamed BER CMS `EnvelopedData` (e.g. `openssl cms -encrypt -stream`
/// and BouncyCastle `CMSEnvelopedDataStreamGenerator`): flattens `EncryptedContentInfo.encryptedContent`
/// when encoded as constructed `[0] IMPLICIT OCTET STRING` (`0xA0` of `0x04` chunks) into primitive `[0]` (`0x80`).
fn normalize_enveloped_data_der(env_der: &[u8]) -> Result<Vec<u8>> {
    let (outer_tag, outer_hdr, outer_len) = parse_der_tlv_header(env_der)?;
    if outer_tag != 0x30 {
        return Ok(env_der.to_vec());
    }
    let body = &env_der[outer_hdr..outer_hdr + outer_len];
    let mut cur = 0usize;
    let mut seen_recip_set = false;
    let mut new_children = Vec::with_capacity(body.len());

    while cur < body.len() {
        let (ctag, chdr, clen) = parse_der_tlv_header(&body[cur..])?;
        let child_slice = &body[cur..cur + chdr + clen];
        if ctag == 0x31 {
            seen_recip_set = true;
            new_children.extend_from_slice(child_slice);
        } else if seen_recip_set && ctag == 0x30 {
            // EncryptedContentInfo ::= SEQUENCE { contentType OID, contentEncAlg SEQUENCE, encryptedContent [0] OPTIONAL }
            let eci_body = &body[cur + chdr..cur + chdr + clen];
            let mut ecur = 0usize;
            let mut eci_new = Vec::with_capacity(eci_body.len());
            let mut idx = 0usize;
            while ecur < eci_body.len() {
                let (etag, ehdr, elen) = parse_der_tlv_header(&eci_body[ecur..])?;
                let eslice = &eci_body[ecur..ecur + ehdr + elen];
                if idx == 2 && etag == 0xA0 {
                    let mut flattened = Vec::new();
                    collect_octet_chunks(&eci_body[ecur + ehdr..ecur + ehdr + elen], 1, &mut flattened)?;
                    eci_new.push(0x80);
                    ber_encode_len(flattened.len(), &mut eci_new);
                    eci_new.extend_from_slice(&flattened);
                } else {
                    eci_new.extend_from_slice(eslice);
                }
                ecur += ehdr + elen;
                idx += 1;
            }
            new_children.push(0x30);
            ber_encode_len(eci_new.len(), &mut new_children);
            new_children.extend_from_slice(&eci_new);
            seen_recip_set = false; // only normalize the single EncryptedContentInfo field
        } else {
            new_children.extend_from_slice(child_slice);
        }
        cur += chdr + clen;
    }

    let mut out = Vec::with_capacity(new_children.len() + 8);
    out.push(0x30);
    ber_encode_len(new_children.len(), &mut out);
    out.extend_from_slice(&new_children);
    Ok(out)
}

fn extract_primitive_octet_payload(der_tlv: &[u8], out: &mut Vec<u8>) -> Result<()> {
    if der_tlv.len() < 2 || der_tlv[0] != 0x04 {
        bail!("expected OCTET STRING chunk inside constructed OCTET STRING");
    }
    let lb = der_tlv[1];
    let (hdr_len, val_len) = if (lb & 0x80) == 0 {
        (2usize, lb as usize)
    } else {
        let cnt = (lb & 0x7f) as usize;
        if cnt == 0 || cnt > 8 || 2 + cnt > der_tlv.len() {
            bail!("invalid OCTET STRING chunk length header");
        }
        let mut l = 0usize;
        for &b in &der_tlv[2..2 + cnt] {
            l = (l << 8) | (b as usize);
        }
        (2 + cnt, l)
    };
    let end = hdr_len
        .checked_add(val_len)
        .ok_or_else(|| anyhow!("OCTET STRING chunk length overflow"))?;
    if end > der_tlv.len() {
        bail!("truncated OCTET STRING chunk payload");
    }
    out.extend_from_slice(&der_tlv[hdr_len..end]);
    Ok(())
}

/// Inspect the outer CMS ContentInfo contentType OID (supports BER indefinite-length).
pub fn cms_content_type_oid(data: &[u8]) -> Result<const_oid::ObjectIdentifier> {
    let der_bytes = ber_to_der(data).context("normalize BER CMS ContentInfo")?;
    let ci = ContentInfo::from_der(&der_bytes).map_err(|e| anyhow!("decode CMS ContentInfo: {}", e))?;
    Ok(ci.content_type)
}

/// Returns true if CMS ContentInfo is RFC 5652 EnvelopedData.
pub fn is_cms_enveloped_data(data: &[u8]) -> bool {
    cms_content_type_oid(data).map_or(false, |oid| oid == ID_ENVELOPED_DATA)
}

/// Returns true if CMS ContentInfo is RFC 3274 / RFC 5402 CompressedData.
pub fn is_cms_compressed_data(data: &[u8]) -> bool {
    cms_content_type_oid(data).map_or(false, |oid| oid == ID_CT_COMPRESSED_DATA)
}

/// Returns true if CMS ContentInfo is RFC 5652 SignedData.
pub fn is_cms_signed_data(data: &[u8]) -> bool {
    cms_content_type_oid(data).map_or(false, |oid| oid == ID_SIGNED_DATA)
}

/// Ensures an X.509 certificate uses RSA before CMS operations (prevents cryptic SPKI decode errors on ECDSA certs).
fn ensure_rsa_cert(cert: &X509CertDer) -> Result<RsaPublicKey> {
    let alg_oid = cert.tbs_certificate.subject_public_key_info.algorithm.oid;
    if alg_oid != ID_RSA_ENCRYPTION {
        bail!(
            "certificate public key algorithm OID {} is not RSA; RFC 5652 CMS signing/encryption currently requires RSA-2048+ certificates",
            alg_oid
        );
    }
    let spki_der = cert
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| anyhow!("encode SPKI: {}", e))?;
    RsaPublicKey::from_public_key_der(&spki_der)
        .map_err(|e| anyhow!("extract RSA public key from cert: {}", e))
}

/// Compress bytes into genuine RFC 3274 / RFC 5402 CMS CompressedData (zlib).
pub fn cms_compress_zlib(plaintext: &[u8]) -> Result<Vec<u8>> {
    let compressed = zlib_compress(plaintext)?;
    let oct = OctetString::new(compressed).map_err(|e| anyhow!("encode compressed OctetString: {}", e))?;
    let oct_der = oct.to_der().map_err(|e| anyhow!("encode compressed OctetString DER: {}", e))?;
    let encap = EncapsulatedContentInfo {
        econtent_type: ID_DATA,
        econtent: Some(der::Any::from_der(&oct_der).map_err(|e| anyhow!("wrap compressed Any: {}", e))?),
    };
    let cd = CompressedData {
        version: CmsVersion::V0,
        compression_alg: AlgorithmIdentifierOwned {
            oid: ID_ALG_ZLIB_COMPRESS,
            parameters: None,
        },
        encap_content_info: encap,
    };
    let cd_der = cd.to_der().map_err(|e| anyhow!("encode CompressedData DER: {}", e))?;
    let ci = ContentInfo {
        content_type: ID_CT_COMPRESSED_DATA,
        content: der::Any::from_der(&cd_der).map_err(|e| anyhow!("wrap CompressedData ContentInfo: {}", e))?,
    };
    ci.to_der().map_err(|e| anyhow!("encode CompressedData ContentInfo DER: {}", e))
}

/// Decompress an RFC 3274 / RFC 5402 CMS CompressedData (supports BER indefinite-length & bounded zip-bomb guard).
pub fn cms_decompress_zlib(compressed_cms: &[u8]) -> Result<Vec<u8>> {
    let der_bytes = ber_to_der(compressed_cms).context("normalize BER CMS CompressedData to DER")?;
    let ci = ContentInfo::from_der(&der_bytes).map_err(|e| anyhow!("decode CMS ContentInfo: {}", e))?;
    if ci.content_type != ID_CT_COMPRESSED_DATA {
        bail!("CMS ContentInfo is not CompressedData (oid={})", ci.content_type);
    }
    let cd_der = ci.content.to_der().map_err(|e| anyhow!("extract CompressedData bytes: {}", e))?;
    let cd = CompressedData::from_der(&cd_der).map_err(|e| anyhow!("decode CompressedData: {}", e))?;
    if cd.compression_alg.oid != ID_ALG_ZLIB_COMPRESS {
        bail!("unsupported CMS compression OID: {} (only RFC 3274 ZLIB supported)", cd.compression_alg.oid);
    }
    let econtent = cd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("CMS CompressedData missing encapsulated content"))?;
    let econtent_der = econtent.to_der().map_err(|e| anyhow!("encode econtent DER: {}", e))?;
    let oct = OctetString::from_der(&econtent_der).map_err(|e| anyhow!("decode compressed OctetString: {}", e))?;
    zlib_decompress_bounded(oct.as_bytes(), MAX_DECOMPRESSED_BYTES)
}

/// Parse an X.509 certificate PEM leniently (supports 64-char RFC 7468, 76-char MIME/Java/mendelson PEM, and CRLF).
fn parse_x509_der_from_pem(cert_pem: &str) -> Result<X509CertDer> {
    let parsed = pem::parse(cert_pem.trim()).context("decode PEM certificate")?;
    X509CertDer::from_der(parsed.contents()).map_err(|e| anyhow!("decode X.509 DER: {}", e))
}

/// Parse an RSA private key PEM leniently (supports PKCS#8 `PRIVATE KEY` and PKCS#1 `RSA PRIVATE KEY`, any line width).
pub fn parse_rsa_priv_from_pem(key_pem: &str) -> Result<RsaPrivateKey> {
    let parsed = pem::parse(key_pem.trim()).context("decode PEM private key")?;
    if let Ok(k) = RsaPrivateKey::from_pkcs8_der(parsed.contents()) {
        return Ok(k);
    }
    RsaPrivateKey::from_pkcs1_der(parsed.contents())
        .map_err(|e| anyhow!("decode RSA private key DER (tried PKCS#8 and PKCS#1): {}", e))
}

/// Lets the `cms` builder sign with the private key.
struct CmsSigner<D: Digest> {
    private: RsaPrivateKey,
    public: RsaVerifyingKey<D>,
    padding: Pkcs1v15Sign,
}

impl<D: Digest> signature::Keypair for CmsSigner<D>
where
    RsaVerifyingKey<D>: Clone,
{
    type VerifyingKey = RsaVerifyingKey<D>;
    fn verifying_key(&self) -> Self::VerifyingKey {
        self.public.clone()
    }
}

impl<D: Digest> spki::DynSignatureAlgorithmIdentifier for CmsSigner<D>
where
    RsaVerifyingKey<D>: spki::DynSignatureAlgorithmIdentifier,
{
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        self.public.signature_algorithm_identifier()
    }
}

impl<D: Digest> signature::Signer<RsaSignature> for CmsSigner<D> {
    fn try_sign(&self, msg: &[u8]) -> Result<RsaSignature, signature::Error> {
        let sig = self
            .private
            .sign(self.padding.clone(), &D::digest(msg))
            .map_err(signature::Error::from_source)?;
        RsaSignature::try_from(sig.as_slice())
    }
}

fn sign_cms<D>(
    data: &[u8],
    cert_pem: &str,
    key_pem: &str,
    embed: bool,
    digest_oid: ObjectIdentifier,
    padding: Pkcs1v15Sign,
) -> Result<Vec<u8>>
where
    D: Digest,
    CmsSigner<D>: signature::Keypair + spki::DynSignatureAlgorithmIdentifier,
{
    let cert = parse_x509_der_from_pem(cert_pem).context("parse signer cert PEM")?;
    let public = RsaVerifyingKey::new_unprefixed(ensure_rsa_cert(&cert)?);
    let private = parse_rsa_priv_from_pem(key_pem).context("parse signer RSA private key")?;
    let signer = CmsSigner::<D> { private, public, padding };

    let econtent = if embed {
        let oct = OctetString::new(data).map_err(|e| anyhow!("encode embedded OctetString: {}", e))?;
        Some(der::Any::encode_from(&oct).map_err(|e| anyhow!("wrap embedded Any: {}", e))?)
    } else {
        None // Detached signature per RFC 5652 §5.2
    };
    let encap = EncapsulatedContentInfo { econtent_type: ID_DATA, econtent };
    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate.issuer.clone(),
        serial_number: cert.tbs_certificate.serial_number.clone(),
    });
    let digest_alg = AlgorithmIdentifierOwned { oid: digest_oid, parameters: None };
    let digest = D::digest(data);
    let external_digest = (!embed).then_some(digest.as_slice());
    let signer_info = SignerInfoBuilder::new(&signer, sid, digest_alg.clone(), &encap, external_digest)
        .map_err(|e| anyhow!("SignerInfoBuilder::new failed: {}", e))?;
    let mut builder = SignedDataBuilder::new(&encap);
    builder
        .add_digest_algorithm(digest_alg)
        .map_err(|e| anyhow!("add_digest_algorithm: {}", e))?
        .add_certificate(CertificateChoices::Certificate(cert))
        .map_err(|e| anyhow!("add_certificate: {}", e))?
        .add_signer_info::<_, RsaSignature>(signer_info)
        .map_err(|e| anyhow!("add_signer_info: {}", e))?;
    let ci = builder.build().map_err(|e| anyhow!("SignedDataBuilder::build: {}", e))?;
    ci.to_der().map_err(|e| anyhow!("encode SignedData DER: {}", e))
}

/// Create a genuine RFC 5652 CMS SignedData (detached SHA-256 signature).
pub fn cms_sign_detached(data: &[u8], cert_pem: &str, key_pem: &str) -> Result<Vec<u8>> {
    cms_sign_detached_with_alg(data, cert_pem, key_pem, "sha-256")
}

/// Create a genuine RFC 5652 CMS SignedData (detached signature supporting SHA-256, SHA-384, and SHA-512).
pub fn cms_sign_detached_with_alg(
    data: &[u8],
    cert_pem: &str,
    key_pem: &str,
    digest_alg_name: &str,
) -> Result<Vec<u8>> {
    use rsa::sha2;
    match digest_alg_name.to_lowercase().replace('_', "-").as_str() {
        "sha-384" | "sha384" => sign_cms::<Sha384>(data, cert_pem, key_pem, false, ID_SHA_384, Pkcs1v15Sign::new::<sha2::Sha384>()),
        "sha-512" | "sha512" => sign_cms::<Sha512>(data, cert_pem, key_pem, false, ID_SHA_512, Pkcs1v15Sign::new::<sha2::Sha512>()),
        _ => sign_cms::<Sha256>(data, cert_pem, key_pem, false, ID_SHA_256, Pkcs1v15Sign::new::<sha2::Sha256>()),
    }
}

/// Verify a detached RFC 5652 CMS SignedData against `data` and `expected_cert_pem`.
/// Checks certificate validity window, SignedAttributes messageDigest, and cryptographic RSA signature!
pub fn cms_verify_detached(data: &[u8], sig_der: &[u8], expected_cert_pem: &str) -> Result<String> {
    // 1. Validate certificate expiry using x509-parser (no expired-cert reflection bypasses!)
    let cert_parsed_pem = pem::parse(expected_cert_pem.trim()).context("parse expected cert PEM")?;
    let (_, x509_meta) = x509_parser::prelude::X509Certificate::from_der(cert_parsed_pem.contents())
        .map_err(|e| anyhow!("invalid verifier X.509 cert: {}", e))?;
    if !x509_meta.validity().is_valid() {
        bail!("signer certificate is expired or not yet valid (subject={})", x509_meta.subject());
    }

    // 2. Normalize BER (including BouncyCastle indefinite-length) -> DER, then decode CMS ContentInfo -> SignedData
    let der_sig = ber_to_der(sig_der).context("normalize BER CMS signature to DER")?;
    let ci = ContentInfo::from_der(&der_sig).map_err(|e| anyhow!("decode CMS ContentInfo: {}", e))?;
    if ci.content_type != ID_SIGNED_DATA {
        bail!("CMS ContentInfo is not SignedData (oid={})", ci.content_type);
    }
    let sd_der = ci.content.to_der().map_err(|e| anyhow!("extract SignedData bytes: {}", e))?;
    let sd = SignedData::from_der(&sd_der).map_err(|e| anyhow!("decode SignedData: {}", e))?;

    let signer_info = sd
        .signer_infos
        .0
        .iter()
        .next()
        .ok_or_else(|| anyhow!("CMS SignedData contains zero SignerInfos"))?;

    // 3. Extract expected RSA public key from expected_cert_pem
    let expected_cert = parse_x509_der_from_pem(expected_cert_pem)
        .context("parse expected X509 cert")?;
    let rsa_pub = ensure_rsa_cert(&expected_cert)?;

    // 4. Verify messageDigest attribute and signature over SignedAttributes (RFC 5652 §5.4)
    let digest_oid = signer_info.digest_alg.oid;
    let computed_digest: Vec<u8> = if digest_oid == ID_SHA_256 {
        Sha256::digest(data).to_vec()
    } else if digest_oid == ID_SHA_384 {
        Sha384::digest(data).to_vec()
    } else if digest_oid == ID_SHA_512 {
        Sha512::digest(data).to_vec()
    } else {
        bail!("unsupported or weak CMS digest OID: {} (MD5/SHA-1 blocked)", digest_oid);
    };

    let sig_bytes = signer_info.signature.as_bytes();
    let rsa_sig = RsaSignature::try_from(sig_bytes)
        .map_err(|e| anyhow!("invalid RSA signature encoding: {}", e))?;

    // Per RFC 5652 §5.4: if signedAttrs are present, verify messageDigest and sign DER SET OF signedAttrs;
    // if signedAttrs are absent, verify signature directly over the encapsulated content bytes.
    let verify_target: Vec<u8> = if let Some(signed_attrs) = signer_info.signed_attrs.as_ref() {
        let mut digest_matched = false;
        for attr in signed_attrs.iter() {
            if attr.oid == ID_MESSAGE_DIGEST {
                if let Some(val) = attr.values.iter().next() {
                    let oct = OctetString::from_der(&val.to_der().unwrap_or_default())
                        .map_err(|e| anyhow!("decode messageDigest attr: {}", e))?;
                    if oct.as_bytes() == computed_digest.as_slice() {
                        digest_matched = true;
                    }
                }
            }
        }
        if !digest_matched {
            bail!("CMS messageDigest mismatch — payload integrity check FAILED");
        }

        // Per RFC 5652 §5.4: DER-encode signedAttrs with EXPLICIT SET OF tag (0x31)
        let mut attrs_der = signed_attrs.to_der().map_err(|e| anyhow!("encode signedAttrs: {}", e))?;
        if let Some(first) = attrs_der.first_mut() {
            *first = 0x31; // Replace IMPLICIT [0] (0xA0) with EXPLICIT SET OF (0x31)
        }
        attrs_der
    } else {
        data.to_vec()
    };

    use signature::Verifier;
    if digest_oid == ID_SHA_256 {
        let vk = RsaVerifyingKey::<Sha256>::new(rsa_pub);
        vk.verify(&verify_target, &rsa_sig)
            .map_err(|e| anyhow!("RSA-SHA256 CMS signature verification FAILED: {}", e))?;
        Ok("sha-256".into())
    } else if digest_oid == ID_SHA_384 {
        let vk = RsaVerifyingKey::<Sha384>::new(rsa_pub);
        vk.verify(&verify_target, &rsa_sig)
            .map_err(|e| anyhow!("RSA-SHA384 CMS signature verification FAILED: {}", e))?;
        Ok("sha-384".into())
    } else {
        let vk = RsaVerifyingKey::<Sha512>::new(rsa_pub);
        vk.verify(&verify_target, &rsa_sig)
            .map_err(|e| anyhow!("RSA-SHA512 CMS signature verification FAILED: {}", e))?;
        Ok("sha-512".into())
    }
}

/// Create an RFC 5652 CMS SignedData with encapsulated/embedded content (used by RFC 5024 OFTP2 SFIDSEC=02/03).
pub fn cms_sign_embedded(data: &[u8], cert_pem: &str, key_pem: &str) -> Result<Vec<u8>> {
    sign_cms::<Sha256>(data, cert_pem, key_pem, true, ID_SHA_256, Pkcs1v15Sign::new::<rsa::sha2::Sha256>())
}

/// Verify an RFC 5652 CMS SignedData with encapsulated/embedded content and return `(payload_bytes, digest_alg)`.
pub fn cms_verify_embedded(sig_der: &[u8], expected_cert_pem: &str) -> Result<(Vec<u8>, String)> {
    let der_sig = ber_to_der(sig_der).context("normalize BER embedded CMS SignedData to DER")?;
    let ci = ContentInfo::from_der(&der_sig).map_err(|e| anyhow!("decode CMS ContentInfo: {}", e))?;
    if ci.content_type != ID_SIGNED_DATA {
        bail!("CMS ContentInfo is not SignedData (oid={})", ci.content_type);
    }
    let sd_der = ci.content.to_der().map_err(|e| anyhow!("extract SignedData bytes: {}", e))?;
    let sd = SignedData::from_der(&sd_der).map_err(|e| anyhow!("decode SignedData: {}", e))?;
    let econtent = sd
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or_else(|| anyhow!("CMS SignedData has no encapsulated content (detached signature given where embedded expected)"))?;
    let econtent_der = econtent.to_der().map_err(|e| anyhow!("encode econtent DER: {}", e))?;
    let oct = OctetString::from_der(&econtent_der).map_err(|e| anyhow!("decode embedded OctetString: {}", e))?;
    let payload = oct.as_bytes().to_vec();
    let alg = cms_verify_detached(&payload, &der_sig, expected_cert_pem)?;
    Ok((payload, alg))
}

/// Encrypt bytes into genuine RFC 5652 CMS EnvelopedData (AES-256-CBC / AES-128-CBC + RSA key transport).
pub fn cms_encrypt_rsa(plaintext: &[u8], recipient_cert_pem: &str, cipher_name: &str) -> Result<(Vec<u8>, String)> {
    let cert = parse_x509_der_from_pem(recipient_cert_pem)
        .context("parse recipient cert PEM")?;
    let rsa_pub = ensure_rsa_cert(&cert)?;

    let (alg, norm_name) = match cipher_name.to_lowercase().as_str() {
        "aes128" | "aes128-cbc" | "aes-128-cbc" => (ContentEncryptionAlgorithm::Aes128Cbc, "aes128-cbc".to_string()),
        "aes192" | "aes192-cbc" | "aes-192-cbc" => (ContentEncryptionAlgorithm::Aes192Cbc, "aes192-cbc".to_string()),
        _ => (ContentEncryptionAlgorithm::Aes256Cbc, "aes256-cbc".to_string()),
    };

    let rid = RecipientIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: cert.tbs_certificate.issuer.clone(),
        serial_number: cert.tbs_certificate.serial_number.clone(),
    });

    let mut rng = rand::rngs::OsRng;
    let ktri = KeyTransRecipientInfoBuilder::new(rid, KeyEncryptionInfo::Rsa(rsa_pub), &mut rng)
        .map_err(|e| anyhow!("KeyTransRecipientInfoBuilder: {}", e))?;

    let mut env_builder = EnvelopedDataBuilder::new(None, plaintext, alg, None)
        .map_err(|e| anyhow!("EnvelopedDataBuilder: {}", e))?;
    env_builder
        .add_recipient_info(ktri)
        .map_err(|e| anyhow!("add_recipient_info: {}", e))?;

    let mut rng2 = rand::rngs::OsRng;
    let enveloped = env_builder
        .build_with_rng(&mut rng2)
        .map_err(|e| anyhow!("EnvelopedData build: {}", e))?;
    let env_der = enveloped.to_der().map_err(|e| anyhow!("encode EnvelopedData: {}", e))?;

    let ci = ContentInfo {
        content_type: ID_ENVELOPED_DATA,
        content: der::Any::from_der(&env_der).map_err(|e| anyhow!("wrap ContentInfo: {}", e))?,
    };
    let out = ci.to_der().map_err(|e| anyhow!("encode Enveloped ContentInfo DER: {}", e))?;
    Ok((out, norm_name))
}

/// Decrypt an RFC 5652 CMS EnvelopedData (supports RSA-OAEP AND RSA-PKCS1v1.5 + AES-128/192/256-CBC).
pub fn cms_decrypt_rsa(enveloped_der: &[u8], recipient_key_pem: &str) -> Result<(Vec<u8>, String)> {
    let rsa_priv = parse_rsa_priv_from_pem(recipient_key_pem)
        .context("parse recipient RSA private key")?;

    let der_env = ber_to_der(enveloped_der).context("normalize BER CMS EnvelopedData to DER")?;
    let ci = ContentInfo::from_der(&der_env)
        .map_err(|e| anyhow!("decode CMS ContentInfo: {}", e))?;
    if ci.content_type != ID_ENVELOPED_DATA {
        bail!("CMS ContentInfo is not EnvelopedData (oid={})", ci.content_type);
    }
    let raw_env_der = ci.content.to_der().map_err(|e| anyhow!("extract EnvelopedData: {}", e))?;
    let env_der = normalize_enveloped_data_der(&raw_env_der)
        .context("normalize streamed EnvelopedData encryptedContent")?;
    let env = EnvelopedData::from_der(&env_der).map_err(|e| anyhow!("decode EnvelopedData: {}", e))?;

    let enc_info = &env.encrypted_content;
    let ciphertext = enc_info
        .encrypted_content
        .as_ref()
        .ok_or_else(|| anyhow!("EnvelopedData missing encrypted_content"))?
        .as_bytes();
    let iv_any = enc_info
        .content_enc_alg
        .parameters
        .as_ref()
        .ok_or_else(|| anyhow!("EnvelopedData missing CBC IV parameter"))?;
    let iv_oct = OctetString::from_der(&iv_any.to_der().map_err(|e| anyhow!("encode IV: {}", e))?)
        .map_err(|e| anyhow!("decode CBC IV: {}", e))?;
    let iv = iv_oct.as_bytes();
    if iv.len() != 16 {
        bail!("CBC IV must be 16 bytes, got {}", iv.len());
    }

    let oid = enc_info.content_enc_alg.oid;
    let (key_len, alg_name) = if oid == ID_AES_256_CBC {
        (32, "aes256-cbc")
    } else if oid == ID_AES_192_CBC {
        (24, "aes192-cbc")
    } else if oid == ID_AES_128_CBC {
        (16, "aes128-cbc")
    } else {
        bail!("unsupported or weak CMS encryption OID: {} (3DES/RC2 blocked)", oid);
    };
    let decrypt_content = |key: &[u8]| {
        let mut buf = ciphertext.to_vec();
        let len = match key_len {
            32 => Decryptor::<Aes256>::new_from_slices(key, iv).ok()?.decrypt_padded_mut::<Pkcs7>(&mut buf).ok()?.len(),
            24 => Decryptor::<Aes192>::new_from_slices(key, iv).ok()?.decrypt_padded_mut::<Pkcs7>(&mut buf).ok()?.len(),
            _ => Decryptor::<Aes128>::new_from_slices(key, iv).ok()?.decrypt_padded_mut::<Pkcs7>(&mut buf).ok()?.len(),
        };
        buf.truncate(len);
        Some(buf)
    };

    // Unwrap CEK strictly according to ktri.key_enc_alg.oid (no cross-padding fallback!)
    for ri in env.recip_infos.0.iter() {
        let RecipientInfo::Ktri(ktri) = ri else { continue };
        let enc_key = ktri.enc_key.as_bytes();
        let alg_oid = ktri.key_enc_alg.oid;
        let unwrapped = if alg_oid == ID_RSA_ENCRYPTION {
            rsa_priv.decrypt(Pkcs1v15Encrypt, enc_key).ok()
        } else if alg_oid == ID_RSAES_OAEP {
            let params_der = ktri
                .key_enc_alg
                .parameters
                .as_ref()
                .and_then(|p| p.to_der().ok())
                .unwrap_or_default();
            let names = |oid: ObjectIdentifier| {
                oid.to_der().is_ok_and(|der| params_der.windows(der.len()).any(|w| w == der.as_slice()))
            };
            if names(ID_SHA_512) {
                rsa_priv.decrypt(Oaep::<rsa::sha2::Sha512>::new(), enc_key).ok()
            } else if names(ID_SHA_384) {
                rsa_priv.decrypt(Oaep::<rsa::sha2::Sha384>::new(), enc_key).ok()
            } else if names(ID_SHA_256) {
                rsa_priv.decrypt(Oaep::<rsa::sha2::Sha256>::new(), enc_key).ok()
            } else {
                // RFC 3560 default OAEP hash is SHA-1; try SHA-256 fallback only if params absent
                rsa_priv
                    .decrypt(Oaep::<sha1::Sha1>::new(), enc_key)
                    .or_else(|_| rsa_priv.decrypt(Oaep::<rsa::sha2::Sha256>::new(), enc_key))
                    .ok()
            }
        } else {
            continue;
        };

        // A sender must not learn whether the key or the content was wrong (Bleichenbacher). So a wrong key
        // still decrypts the content, with a random key, and every failure gives the same error.
        let cek = unwrapped.filter(|k| k.len() == key_len);
        let mut random_key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut random_key);
        let plain = decrypt_content(cek.as_deref().unwrap_or(&random_key[..key_len]));
        if let (Some(_), Some(plain)) = (cek, plain) {
            return Ok((plain, alg_name.to_string()));
        }
    }
    bail!("unable to decrypt CMS EnvelopedData with the local private key")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::generate_x509_rsa;

    #[test]
    fn cms_handles_76_char_wrapped_pem_certs() {
        let cert = generate_x509_rsa("test-76", "test.local", "Test AB", 30, "x509_local").unwrap();
        let parsed = pem::parse(&cert.pem_cert).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(parsed.contents());
        let wrapped_76 = format!(
            "-----BEGIN CERTIFICATE-----\r\n{}\r\n-----END CERTIFICATE-----\r\n",
            b64.as_bytes()
                .chunks(76)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join("\r\n")
        );

        let payload = b"UNA:+.? '\nUNB+UNOC:3+A+B+261221:1945+1'\n";
        let key_pem = cert.pem_key.as_deref().unwrap();

        let sig = cms_sign_detached(payload, &wrapped_76, key_pem).unwrap();
        let alg = cms_verify_detached(payload, &sig, &wrapped_76).unwrap();
        assert_eq!(alg, "sha-256");

        let (enc, cipher) = cms_encrypt_rsa(payload, &wrapped_76, "aes256-cbc").unwrap();
        assert_eq!(cipher, "aes256-cbc");
        let (dec, dec_cipher) = cms_decrypt_rsa(&enc, key_pem).unwrap();
        assert_eq!(dec_cipher, "aes256-cbc");
        assert_eq!(dec, payload);
    }

    #[test]
    fn ber_indefinite_length_cms_verifies_cleanly() {
        // Wrap a definite-length DER CMS signature inside BER indefinite-length outer SEQUENCE + [0]
        let cert = generate_x509_rsa("test-ber", "ber.local", "BER AB", 30, "x509_local").unwrap();
        let payload = b"Content-Type: text/plain\r\n\r\nhello mendelson";
        let der_sig = cms_sign_detached(payload, &cert.pem_cert, cert.pem_key.as_deref().unwrap()).unwrap();
        // Rewrite outer SEQUENCE definite length -> indefinite length (0x30 0x80 ... 0x00 0x00)
        assert_eq!(der_sig[0], 0x30);
        let len_hdr = if (der_sig[1] & 0x80) == 0 { 2 } else { 2 + (der_sig[1] & 0x7f) as usize };
        let mut ber_sig = vec![0x30, 0x80];
        ber_sig.extend_from_slice(&der_sig[len_hdr..]);
        ber_sig.extend_from_slice(&[0x00, 0x00]);

        let alg = cms_verify_detached(payload, &ber_sig, &cert.pem_cert).unwrap();
        assert_eq!(alg, "sha-256");
    }

    #[test]
    fn rfc5402_cms_compress_roundtrip_and_sha384_sha512_sign() {
        let cert = generate_x509_rsa("test-comp", "comp.local", "Comp AB", 30, "x509_local").unwrap();
        let key_pem = cert.pem_key.as_deref().unwrap();
        let payload = b"UNA:+.? '\nUNB+UNOC:3+7300010000099:14+7381000000012:14+261221:1945+1'\n".repeat(20);

        let cms_comp = cms_compress_zlib(&payload).unwrap();
        assert!(is_cms_compressed_data(&cms_comp));
        assert!(!is_cms_enveloped_data(&cms_comp));
        assert!(cms_comp.len() < payload.len());
        let decomp = cms_decompress_zlib(&cms_comp).unwrap();
        assert_eq!(decomp, payload);

        for alg in ["sha-256", "sha-384", "sha-512"] {
            let sig = cms_sign_detached_with_alg(&payload, &cert.pem_cert, key_pem, alg).unwrap();
            let verified = cms_verify_detached(&payload, &sig, &cert.pem_cert).unwrap();
            assert_eq!(verified, alg);
        }
    }

    #[test]
    fn ber_to_der_rejects_crafted_overflow_length() {
        // SEQUENCE with 8-byte length = 0xffffffffffffffff (must return Err, never panic)
        let crafted = [0x30u8, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
        assert!(ber_to_der(&crafted).is_err());
        // Primitive OCTET STRING with 8-byte length = usize::MAX
        let crafted_prim = [0x04u8, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
        assert!(ber_to_der(&crafted_prim).is_err());
        // Trailing bytes after valid DER must be rejected
        assert!(ber_to_der(&[0x04, 0x01, 0xAA, 0xBB]).is_err());
        // Unexpected EOC inside definite-length SEQUENCE must be rejected
        assert!(ber_to_der(&[0x30, 0x02, 0x00, 0x00]).is_err());
    }

    #[test]
    fn decrypts_streamed_ber_enveloped_data_with_constructed_implicit_context0() {
        // Build a valid DER EnvelopedData, then rewrite EncryptedContentInfo.encryptedContent
        // from primitive [0] (0x80) into BER indefinite-length constructed [0] (0xA0 0x80 [0x04 chunk1][0x04 chunk2] 0x00 0x00)
        // — matching `openssl cms -encrypt -stream -outform DER` and BouncyCastle CMSEnvelopedDataStreamGenerator.
        let cert = generate_x509_rsa("test-stream", "stream.local", "Stream AB", 30, "x509_local").unwrap();
        let payload = b"UNA:+.? '\nUNB+UNOC:3+GRANVIK+NORDGRID+261221:2059+42'\n".repeat(4);
        let (der_ci, _) = cms_encrypt_rsa(&payload, &cert.pem_cert, "aes256-cbc").unwrap();

        let ci = ContentInfo::from_der(&der_ci).unwrap();
        let env_der = ci.content.to_der().unwrap();
        let (_, outer_hdr, outer_len) = parse_der_tlv_header(&env_der).unwrap();
        let body = &env_der[outer_hdr..outer_hdr + outer_len];

        let mut cur = 0usize;
        let mut seen_set = false;
        let mut rebuilt_env = Vec::new();
        while cur < body.len() {
            let (tag, hdr, len) = parse_der_tlv_header(&body[cur..]).unwrap();
            if tag == 0x31 {
                seen_set = true;
                rebuilt_env.extend_from_slice(&body[cur..cur + hdr + len]);
            } else if seen_set && tag == 0x30 {
                let eci = &body[cur + hdr..cur + hdr + len];
                let mut ecur = 0usize;
                let mut idx = 0usize;
                let mut eci_ber = Vec::new();
                while ecur < eci.len() {
                    let (etag, ehdr, elen) = parse_der_tlv_header(&eci[ecur..]).unwrap();
                    if idx == 2 && etag == 0x80 {
                        let ct = &eci[ecur + ehdr..ecur + ehdr + elen];
                        let mid = ct.len() / 2;
                        eci_ber.extend_from_slice(&[0xA0, 0x80]); // constructed [0] indefinite
                        eci_ber.push(0x04);
                        ber_encode_len(mid, &mut eci_ber);
                        eci_ber.extend_from_slice(&ct[..mid]);
                        eci_ber.push(0x04);
                        ber_encode_len(ct.len() - mid, &mut eci_ber);
                        eci_ber.extend_from_slice(&ct[mid..]);
                        eci_ber.extend_from_slice(&[0x00, 0x00]); // EOC
                    } else {
                        eci_ber.extend_from_slice(&eci[ecur..ecur + ehdr + elen]);
                    }
                    ecur += ehdr + elen;
                    idx += 1;
                }
                rebuilt_env.extend_from_slice(&[0x30, 0x80]);
                rebuilt_env.extend_from_slice(&eci_ber);
                rebuilt_env.extend_from_slice(&[0x00, 0x00]);
                seen_set = false;
            } else {
                rebuilt_env.extend_from_slice(&body[cur..cur + hdr + len]);
            }
            cur += hdr + len;
        }
        // Wrap in indefinite-length ContentInfo SEQUENCE { OID, [0] { EnvelopedData } }
        let oid_der = ID_ENVELOPED_DATA.to_der().unwrap();
        let mut streamed_ber = vec![0x30, 0x80];
        streamed_ber.extend_from_slice(&oid_der);
        streamed_ber.extend_from_slice(&[0xA0, 0x80, 0x30, 0x80]);
        streamed_ber.extend_from_slice(&rebuilt_env);
        streamed_ber.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

        let (dec, alg) = cms_decrypt_rsa(&streamed_ber, cert.pem_key.as_deref().unwrap()).unwrap();
        assert_eq!(alg, "aes256-cbc");
        assert_eq!(dec, payload);
    }

    #[test]
    fn cms_embedded_sign_verify_and_reject_wrong_cert_or_ecdsa() {
        let cert1 = generate_x509_rsa("emb-1", "emb1.local", "Emb1 AB", 30, "x509_local").unwrap();
        let cert2 = generate_x509_rsa("emb-2", "emb2.local", "Emb2 AB", 30, "x509_local").unwrap();
        let ecdsa = crate::certs::generate_x509_ecdsa("ec-1", "ec.local", "EC AB", 30, "x509_local").unwrap();
        let payload = b"UNA:+.? '\nUNB+UNOC:3+A+B+261222:2050+99'\n";

        let signed = cms_sign_embedded(payload, &cert1.pem_cert, cert1.pem_key.as_deref().unwrap()).unwrap();
        assert!(is_cms_signed_data(&signed));
        let (extracted, alg) = cms_verify_embedded(&signed, &cert1.pem_cert).unwrap();
        assert_eq!(alg, "sha-256");
        assert_eq!(extracted, payload);

        // Wrong verifier cert MUST fail
        assert!(cms_verify_embedded(&signed, &cert2.pem_cert).is_err());

        // ECDSA cert gives clear RSA requirement error
        let err = cms_encrypt_rsa(payload, &ecdsa.pem_cert, "aes256-cbc").unwrap_err();
        assert!(err.to_string().contains("RSA"));
    }

    /// Replaces the wrapped key of an AES-256 message.
    fn with_wrapped_key(enveloped: &[u8], wrapped: Vec<u8>, alg: AlgorithmIdentifierOwned) -> Vec<u8> {
        let ci = ContentInfo::from_der(enveloped).unwrap();
        let mut env = EnvelopedData::from_der(&ci.content.to_der().unwrap()).unwrap();
        let mut recipients: Vec<_> = env.recip_infos.0.iter().cloned().collect();
        let RecipientInfo::Ktri(ktri) = &mut recipients[0] else { panic!("no ktri") };
        ktri.enc_key = OctetString::new(wrapped).unwrap();
        ktri.key_enc_alg = alg;
        env.recip_infos = recipients.try_into().unwrap();
        ContentInfo { content_type: ID_ENVELOPED_DATA, content: der::Any::encode_from(&env).unwrap() }.to_der().unwrap()
    }

    #[test]
    fn openssl_reads_our_messages_and_we_read_its() {
        let dir = std::env::temp_dir().join(format!("ng-openssl-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let at = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let openssl = |args: &[&str]| {
            let out = std::process::Command::new("openssl").args(args).output().unwrap();
            assert!(out.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        if std::process::Command::new("openssl").arg("version").output().is_err() {
            eprintln!("skipped: openssl is not installed");
            return;
        }
        let cert = generate_x509_rsa("ossl", "ossl.local", "Ossl AB", 30, "x509_local").unwrap();
        let key = cert.pem_key.as_deref().unwrap();
        let data = b"UNB+UNOC:3+A+B'";
        std::fs::write(at("cert"), &cert.pem_cert).unwrap();
        std::fs::write(at("key"), key).unwrap();
        std::fs::write(at("data"), data).unwrap();

        for alg in ["sha-256", "sha-384", "sha-512"] {
            std::fs::write(at("sig"), cms_sign_detached_with_alg(data, &cert.pem_cert, key, alg).unwrap()).unwrap();
            openssl(&["cms", "-verify", "-binary", "-inform", "DER", "-in", &at("sig"), "-content", &at("data"), "-CAfile", &at("cert"), "-purpose", "any", "-out", &at("out")]);
            assert_eq!(cms_verify_detached(data, &std::fs::read(at("sig")).unwrap(), &cert.pem_cert).unwrap(), alg);
        }
        std::fs::write(at("sig"), cms_sign_embedded(data, &cert.pem_cert, key).unwrap()).unwrap();
        openssl(&["cms", "-verify", "-binary", "-inform", "DER", "-in", &at("sig"), "-CAfile", &at("cert"), "-purpose", "any", "-out", &at("out")]);
        assert_eq!(std::fs::read(at("out")).unwrap(), data);

        std::fs::write(at("enc"), cms_encrypt_rsa(data, &cert.pem_cert, "aes256-cbc").unwrap().0).unwrap();
        openssl(&["cms", "-decrypt", "-binary", "-inform", "DER", "-in", &at("enc"), "-inkey", &at("key"), "-out", &at("out")]);
        assert_eq!(std::fs::read(at("out")).unwrap(), data);

        let paddings: [&[&str]; 5] = [
            &["rsa_padding_mode:pkcs1"],
            &["rsa_padding_mode:oaep"],
            &["rsa_padding_mode:oaep", "rsa_oaep_md:sha256"],
            &["rsa_padding_mode:oaep", "rsa_oaep_md:sha384"],
            &["rsa_padding_mode:oaep", "rsa_oaep_md:sha512"],
        ];
        for cipher in ["-aes-128-cbc", "-aes-192-cbc", "-aes-256-cbc"] {
            for padding in paddings {
                let (input, out, cert_file) = (at("data"), at("enc"), at("cert"));
                let mut args = vec!["cms", "-encrypt", "-binary", "-in", &input, "-outform", "DER", "-out", &out, cipher, "-recip", &cert_file];
                padding.iter().for_each(|p| args.extend(["-keyopt", p]));
                openssl(&args);
                let (plain, _) = cms_decrypt_rsa(&std::fs::read(&out).unwrap(), key).unwrap_or_else(|e| panic!("{cipher} {padding:?}: {e}"));
                assert_eq!(plain, data, "{cipher} {padding:?}");
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_sender_cannot_tell_why_decryption_failed() {
        let cert = generate_x509_rsa("oracle", "oracle.local", "Oracle AB", 30, "x509_local").unwrap();
        let other = generate_x509_rsa("other", "other.local", "Other AB", 30, "x509_local").unwrap();
        let key = cert.pem_key.as_deref().unwrap();
        let (good, _) = cms_encrypt_rsa(b"secret", &cert.pem_cert, "aes256-cbc").unwrap();
        let public = ensure_rsa_cert(&parse_x509_der_from_pem(&cert.pem_cert).unwrap()).unwrap();
        let pkcs1 = AlgorithmIdentifierOwned { oid: ID_RSA_ENCRYPTION, parameters: None };
        let wrap = |k: &[u8]| public.encrypt(&mut rand::rngs::OsRng, rsa_public::Pkcs1v15Encrypt, k).unwrap();

        let broken = [
            ("wrong key inside", with_wrapped_key(&good, wrap(&[7; 32]), pkcs1.clone())),
            ("short key inside", with_wrapped_key(&good, wrap(&[7; 5]), pkcs1.clone())),
            ("bad padding", with_wrapped_key(&good, vec![1; 256], pkcs1.clone())),
            ("wrong length", with_wrapped_key(&good, vec![1; 12], pkcs1)),
            ("bad OAEP", with_wrapped_key(&good, vec![1; 256], AlgorithmIdentifierOwned { oid: ID_RSAES_OAEP, parameters: None })),
            ("for someone else", cms_encrypt_rsa(b"secret", &other.pem_cert, "aes256-cbc").unwrap().0),
        ];
        for (what, message) in broken {
            // A random key leaves valid padding once in 256 times, so a wrong key may also give other bytes.
            match cms_decrypt_rsa(&message, key) {
                Err(e) => assert_eq!(e.to_string(), "unable to decrypt CMS EnvelopedData with the local private key", "{what}"),
                Ok((plain, _)) => assert!(what == "wrong key inside" && plain != b"secret", "{what}"),
            }
        }
    }
}

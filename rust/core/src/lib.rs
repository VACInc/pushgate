#![forbid(unsafe_code)]
use data_encoding::{BASE32_NOPAD, HEXLOWER};
use ring::{
    digest, hmac,
    rand::{SecureRandom, SystemRandom},
};
use subtle::ConstantTimeEq;

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("OS randomness unavailable");
    bytes
}
pub fn hash(s: &str) -> String {
    HEXLOWER.encode(digest::digest(&digest::SHA256, s.as_bytes()).as_ref())
}
pub fn equal(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}
pub fn nonce() -> String {
    HEXLOWER.encode(&random::<16>())
}
pub fn sign(
    secret: &str,
    method: &str,
    path: &str,
    timestamp: &str,
    nonce: &str,
    body: &[u8],
) -> String {
    let mut mac = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()));
    for field in [&method.to_ascii_uppercase(), path, timestamp, nonce] {
        mac.update(field.as_bytes());
        mac.update(b"\n");
    }
    mac.update(body);
    HEXLOWER.encode(mac.sign().as_ref())
}
pub const RESPONSE_SIGNATURE: &str = "x-pushgate-response-signature";

/// The wire bytes have already been serialized. Both endpoints authenticate
/// those same bytes, including any whitespace and the HTTP status.
pub fn sign_response(secret: &str, nonce: &str, status: u16, body: &[u8]) -> String {
    let mut mac = hmac::Context::with_key(&hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()));
    mac.update(b"pushgate-response-v1\n");
    mac.update(nonce.as_bytes());
    mac.update(b"\n");
    mac.update(status.to_string().as_bytes());
    mac.update(b"\n");
    mac.update(body);
    format!("v1={}", HEXLOWER.encode(mac.sign().as_ref()))
}

pub fn totp(secret: &str, code: &str, now: i64, last: i64) -> Option<i64> {
    let key = BASE32_NOPAD
        .decode(secret.trim_end_matches('=').to_ascii_uppercase().as_bytes())
        .ok()?;
    if key.is_empty() {
        return None;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &key);
    let mut matched = None;
    for counter in now / 30 - 1..=now / 30 + 1 {
        let tag = hmac::sign(&key, &counter.to_be_bytes());
        let bytes = tag.as_ref();
        let i = (bytes[19] & 15) as usize;
        let v = u32::from_be_bytes(bytes[i..i + 4].try_into().unwrap()) & 0x7fffffff;
        if equal(&format!("{:06}", v % 1_000_000), code) && counter > last && matched.is_none() {
            matched = Some(counter)
        }
    }
    matched
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc6238_and_replay() {
        let s = BASE32_NOPAD.encode(b"12345678901234567890");
        assert_eq!(totp(&s, "287082", 59, -1), Some(1));
        assert_eq!(totp(&s, "287082", 59, 1), None);
        assert_eq!(totp(&s, "287082", 90, -1), None);
    }
    #[test]
    fn signature_binds_raw_body() {
        let a = sign("example", "post", "/path", "10", "nonce", b"{}");
        assert_eq!(
            a,
            "7fbc0413907d3388a42c8abc7e295869c00c568ae247f9150bcb00f2a555ca32"
        );
        for i in 0..64 {
            let mut b = a.clone();
            b.replace_range(i..=i, "!");
            assert!(!equal(&a, &b));
        }
        assert!(!equal(
            &a,
            &sign("example", "POST", "/path", "10", "nonce", b"{ }")
        ));
    }
}

//! Zero-dependency FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256,
//! Base64 / Base64url helpers, and MobilePad pairing proof computation.
//!
//! Kept in `pc/crates/protocol` with zero extra crates so both `control` and tests share
//! one audited implementation that matches Android's `javax.crypto.Mac("HmacSHA256")`.

use crate::SessionKey;

/// HKDF info string from SPEC section 5.
pub const HKDF_INFO_V1: &[u8] = b"mobilepad v1";

/// Domain-separation prefix for TCP `HELLO` authentication proof.
pub const HELLO_PROOF_PREFIX: &[u8] = b"mobilepad-hello:";

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

struct Sha256 {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            h: SHA256_H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(h: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes += data.len() as u64;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            Self::compress(&mut self.h, &block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes * 8;
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            Self::compress(&mut self.h, &block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.h, &block);

        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// Compute SHA-256 over `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize()
}

/// Compute RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha256(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// RFC 5869 HKDF-Extract using SHA-256. Empty salt uses 32 zero bytes per RFC 5869 §2.2.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    if salt.is_empty() {
        hmac_sha256(&[0u8; 32], ikm)
    } else {
        hmac_sha256(salt, ikm)
    }
}

/// RFC 5869 HKDF-Expand using SHA-256 into `okm` (up to 255 * 32 bytes).
pub fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], okm: &mut [u8]) {
    let mut prev: [u8; 32] = [0u8; 32];
    let mut has_prev = false;
    let mut offset = 0usize;
    let mut counter: u8 = 1;

    while offset < okm.len() {
        let mut msg_buf = Vec::with_capacity(32 + info.len() + 1);
        if has_prev {
            msg_buf.extend_from_slice(&prev);
        }
        msg_buf.extend_from_slice(info);
        msg_buf.push(counter);

        prev = hmac_sha256(prk, &msg_buf);
        has_prev = true;

        let take = (okm.len() - offset).min(32);
        okm[offset..offset + take].copy_from_slice(&prev[..take]);
        offset += take;
        counter = counter.wrapping_add(1);
    }
}

/// Derive the 128-bit MobilePad v1 UDP session key from a 128-bit pairing secret:
/// `HKDF-SHA256(salt = empty, ikm = secret, info = "mobilepad v1")[0..16]`.
pub fn derive_session_key_bytes(secret: &[u8; 16]) -> [u8; 16] {
    let prk = hkdf_sha256_extract(&[], secret);
    let mut okm = [0u8; 16];
    hkdf_sha256_expand(&prk, HKDF_INFO_V1, &mut okm);
    okm
}

/// Derive a [`SessionKey`] ready for UDP SipHash-2-4 authentication.
pub fn derive_session_key(secret: &[u8; 16]) -> SessionKey {
    let bytes = derive_session_key_bytes(secret);
    SessionKey::from_bytes(&bytes)
}

/// Compute the 8-byte TCP `HELLO` authentication proof for `(session_key, device_id)`:
/// `SipHash-2-4(session_key, "mobilepad-hello:" || device_id.as_bytes())` (little-endian bytes).
pub fn compute_hello_proof(session_key: &SessionKey, device_id: &str) -> [u8; 8] {
    let mut msg = Vec::with_capacity(HELLO_PROOF_PREFIX.len() + device_id.len());
    msg.extend_from_slice(HELLO_PROOF_PREFIX);
    msg.extend_from_slice(device_id.as_bytes());
    session_key.compute_tag(&msg)
}

/// Format an 8-byte proof as 16 lowercase hex characters.
pub fn proof_to_hex(proof: &[u8; 8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(16);
    for &b in proof {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

/// Constant-time verification of a 16-char hex TCP `HELLO` proof.
pub fn verify_hello_proof_hex(session_key: &SessionKey, device_id: &str, proof_hex: &str) -> bool {
    if proof_hex.len() != 16 {
        return false;
    }
    let expected = compute_hello_proof(session_key, device_id);
    let mut decoded = [0u8; 8];
    let bytes = proof_hex.as_bytes();
    for i in 0..8 {
        let hi = match hex_val(bytes[i * 2]) {
            Some(v) => v,
            None => return false,
        };
        let lo = match hex_val(bytes[i * 2 + 1]) {
            Some(v) => v,
            None => return false,
        };
        decoded[i] = (hi << 4) | lo;
    }
    let mut diff = 0u8;
    for i in 0..8 {
        diff |= expected[i] ^ decoded[i];
    }
    diff == 0
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode bytes using URL-safe Base64 without padding (RFC 4648 §5).
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64URL_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(B64URL_ALPHABET[((n >> 6) & 63) as usize] as char);
        out.push(B64URL_ALPHABET[(n & 63) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(B64URL_ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 63) as usize] as char);
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(B64URL_ALPHABET[((n >> 18) & 63) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 12) & 63) as usize] as char);
            out.push(B64URL_ALPHABET[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Decode URL-safe (or standard) Base64 with optional padding.
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, &'static str> {
    let trimmed = input.trim().trim_end_matches('=');
    let mut vals = Vec::with_capacity(trimmed.len());
    for b in trimmed.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err("invalid base64url character"),
        };
        vals.push(v);
    }
    if vals.len() % 4 == 1 {
        return Err("invalid base64url length");
    }

    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | (vals[i + 3] as u32);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    match vals.len() - i {
        2 => {
            let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
            out.push((n >> 16) as u8);
        }
        3 => {
            let n = ((vals[i] as u32) << 18)
                | ((vals[i + 1] as u32) << 12)
                | ((vals[i + 2] as u32) << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => {}
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 180-4 SHA-256("abc") test vector.
    #[test]
    fn sha256_abc_vector() {
        assert_eq!(
            sha256(b"abc"),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
                0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
                0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
                0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );
    }

    /// RFC 5869 Appendix A.1 — Basic HKDF-SHA256 test case.
    #[test]
    fn rfc5869_test_case_1() {
        let ikm = [0x0bu8; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];

        let prk = hkdf_sha256_extract(&salt, &ikm);
        assert_eq!(
            prk,
            [
                0x07, 0x77, 0x09, 0x36, 0x2c, 0x2e, 0x32, 0xdf,
                0x0d, 0xdc, 0x3f, 0x0d, 0xc4, 0x7b, 0xba, 0x63,
                0x90, 0xb6, 0xc7, 0x3b, 0xb5, 0x0f, 0x9c, 0x31,
                0x22, 0xec, 0x84, 0x4a, 0xd7, 0xc2, 0xb3, 0xe5,
            ]
        );

        let mut okm = [0u8; 42];
        hkdf_sha256_expand(&prk, &info, &mut okm);
        assert_eq!(
            okm,
            [
                0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a,
                0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36, 0x2f, 0x2a,
                0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c,
                0x5d, 0xb0, 0x2d, 0x56, 0xec, 0xc4, 0xc5, 0xbf,
                0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18,
                0x58, 0x65,
            ]
        );
    }

    #[test]
    fn mobilepad_hkdf_and_hello_proof_vector() {
        let secret = crate::M0_TEST_KEY;
        let derived = derive_session_key_bytes(&secret);
        assert_eq!(
            derived,
            [
                0x25, 0xe0, 0x76, 0x1e, 0xbb, 0xc1, 0x7e, 0xde,
                0x88, 0x91, 0xf3, 0xe7, 0xed, 0xef, 0xda, 0x65,
            ]
        );
        let key = SessionKey::from_bytes(&derived);
        let proof = compute_hello_proof(&key, "device-test-01");
        assert_eq!(proof_to_hex(&proof), "9927a0ae12d86d12");

        assert!(verify_hello_proof_hex(&key, "device-test-01", "9927a0ae12d86d12"));
        assert!(!verify_hello_proof_hex(&key, "device-other", "9927a0ae12d86d12"));
        assert!(!verify_hello_proof_hex(&key, "device-test-01", "0000000000000000"));

        // Base64url round-trip for 16-byte secret
        let encoded = base64url_encode(&secret);
        assert_eq!(encoded, "AAECAwQFBgcICQoLDA0ODw");
        assert_eq!(base64url_decode(&encoded).unwrap(), secret.to_vec());
    }
}

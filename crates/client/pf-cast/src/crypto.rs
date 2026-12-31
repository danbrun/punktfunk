//! Cast Streaming frame encryption: per-stream AES-128-CTR with `aes_iv_mask` nonce derivation.
//!
//! Each offered audio or video stream mints a fresh random 16-byte `aes_key` and 16-byte
//! `aes_iv_mask`, kept in [`Zeroizing`] storage. Before RTP packetization, each encoded frame
//! derives its 16-byte initial counter block by XORing `frame_id` in big-endian into bytes
//! `8..12` of `aes_iv_mask`, then applies AES-128-CTR with a 128-bit big-endian counter across
//! the whole frame payload (`openscreen` `cast/streaming/impl/frame_crypto.cc`).

use crate::CastError;
use ctr::cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroizing;

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;

/// Per-stream AES-128-CTR key material negotiated in a Cast Streaming `OFFER`.
#[derive(Clone)]
pub struct CastStreamKeys {
    key: Zeroizing<[u8; 16]>,
    iv_mask: Zeroizing<[u8; 16]>,
}

impl std::fmt::Debug for CastStreamKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CastStreamKeys").finish_non_exhaustive()
    }
}

impl CastStreamKeys {
    /// Generate fresh random key and IV mask bytes using `rustls`'s `aws-lc-rs` CSPRNG.
    pub fn random() -> Result<Self, CastError> {
        let rng = rustls::crypto::aws_lc_rs::default_provider().secure_random;
        let mut key = Zeroizing::new([0u8; 16]);
        let mut iv_mask = Zeroizing::new([0u8; 16]);
        rng.fill(&mut *key)
            .map_err(|_| CastError::Protocol("rng fill for cast aes key".into()))?;
        rng.fill(&mut *iv_mask)
            .map_err(|_| CastError::Protocol("rng fill for cast iv mask".into()))?;
        Ok(Self { key, iv_mask })
    }

    /// Construct from explicit 16-byte arrays (tests and loopback receivers).
    pub fn from_raw(key: [u8; 16], iv_mask: [u8; 16]) -> Self {
        Self {
            key: Zeroizing::new(key),
            iv_mask: Zeroizing::new(iv_mask),
        }
    }

    /// Lowercase 32-char hex string of `aesKey` for `OFFER` JSON serialization.
    pub fn key_hex(&self) -> Zeroizing<String> {
        hex16(&self.key)
    }

    /// Lowercase 32-char hex string of `aesIvMask` for `OFFER` JSON serialization.
    pub fn iv_mask_hex(&self) -> Zeroizing<String> {
        hex16(&self.iv_mask)
    }

    /// Encrypt (or decrypt) `payload` in place for `frame_id`.
    pub fn apply_in_place(&self, frame_id: u32, payload: &mut [u8]) {
        let nonce = aes_nonce(frame_id, &self.iv_mask);
        let mut cipher = Aes128Ctr::new((&*self.key).into(), (&nonce).into());
        cipher.apply_keystream(payload);
    }
}

/// Derive Open Screen's 16-byte AES-CTR initial counter block for `frame_id`.
pub fn aes_nonce(frame_id: u32, iv_mask: &[u8; 16]) -> [u8; 16] {
    let mut nonce = *iv_mask;
    let id = frame_id.to_be_bytes();
    for i in 0..4 {
        nonce[8 + i] ^= id[i];
    }
    nonce
}

fn hex16(bytes: &[u8; 16]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(32);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    Zeroizing::new(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};

    #[test]
    fn nonce_xors_big_endian_frame_id_into_bytes_8_to_12() {
        let mask = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, //
            0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        ];
        let nonce = aes_nonce(0x0102_0304, &mask);
        assert_eq!(&nonce[0..8], &mask[0..8]);
        assert_eq!(nonce[8], 0x88 ^ 0x01);
        assert_eq!(nonce[9], 0x99 ^ 0x02);
        assert_eq!(nonce[10], 0xAA ^ 0x03);
        assert_eq!(nonce[11], 0xBB ^ 0x04);
        assert_eq!(&nonce[12..16], &mask[12..16]);
    }

    #[test]
    fn ctr_matches_manual_big_endian_block_counter_across_carry() {
        let key = [0x42u8; 16];
        // Force a carry across the low byte (`0xFF -> 0x0100`) on block 1.
        let mask = [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, //
            0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0xFF,
        ];
        let keys = CastStreamKeys::from_raw(key, mask);
        let plain = [0xA5u8; 40];
        let mut buf = plain;
        keys.apply_in_place(7, &mut buf);

        // Manually compute 3 AES-ECB encrypted counter blocks with 128-bit BE increment.
        let raw_aes = aes::Aes128::new((&key).into());
        let mut ctr_val = u128::from_be_bytes(aes_nonce(7, &mask));
        let mut expected = plain;
        for chunk in expected.chunks_mut(16) {
            let mut block = aes::Block::from(ctr_val.to_be_bytes());
            raw_aes.encrypt_block(&mut block);
            for (b, &k) in chunk.iter_mut().zip(block.iter()) {
                *b ^= k;
            }
            ctr_val = ctr_val.wrapping_add(1);
        }
        assert_eq!(buf, expected);

        // CTR decryption restores the plaintext.
        keys.apply_in_place(7, &mut buf);
        assert_eq!(buf, plain);
    }
}

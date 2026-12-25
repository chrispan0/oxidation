//! AES-128 block cipher (FIPS 197) and RFC 3394 AES key wrap.
//! Only what WPA2 needs: encrypt/decrypt one block, unwrap the GTK
//! in message 3 (and wrap, for the AP simulator in tests).
//!
//! The S-box is generated (GF(2^8) inverse + affine transform)
//! instead of transcribed, so there is no 256-entry table to typo;
//! the FIPS 197 known-answer test pins the result.

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    // a^254 by square-and-multiply.
    let mut result = 1u8;
    let mut base = a;
    let mut exp = 254u16;
    while exp > 0 {
        if exp & 1 == 1 {
            result = gf_mul(result, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    result
}

fn sbox_byte(x: u8) -> u8 {
    let inv = gf_inv(x);
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

fn inv_sbox_byte(x: u8) -> u8 {
    // Inverse affine, then GF inverse.
    let y = x.rotate_left(1) ^ x.rotate_left(3) ^ x.rotate_left(6) ^ 0x05;
    gf_inv(y)
}

struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    fn new(key: &[u8; 16]) -> Self {
        let mut w = [[0u8; 4]; 44];
        for i in 0..4 {
            w[i] = [key[i * 4], key[i * 4 + 1], key[i * 4 + 2], key[i * 4 + 3]];
        }
        let mut rcon = 1u8;
        for i in 4..44 {
            let mut temp = w[i - 1];
            if i % 4 == 0 {
                temp = [
                    sbox_byte(temp[1]) ^ rcon,
                    sbox_byte(temp[2]),
                    sbox_byte(temp[3]),
                    sbox_byte(temp[0]),
                ];
                rcon = gf_mul(rcon, 2);
            }
            for j in 0..4 {
                w[i][j] = w[i - 4][j] ^ temp[j];
            }
        }
        let mut round_keys = [[0u8; 16]; 11];
        for (round, rk) in round_keys.iter_mut().enumerate() {
            for col in 0..4 {
                rk[col * 4..col * 4 + 4].copy_from_slice(&w[round * 4 + col]);
            }
        }
        Self { round_keys }
    }

    fn encrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[0]);
        for rk in &self.round_keys[1..10] {
            sub_bytes(block);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, rk);
        }
        sub_bytes(block);
        shift_rows(block);
        add_round_key(block, &self.round_keys[10]);
    }

    fn decrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[10]);
        for round in (1..10).rev() {
            inv_shift_rows(block);
            inv_sub_bytes(block);
            add_round_key(block, &self.round_keys[round]);
            inv_mix_columns(block);
        }
        inv_shift_rows(block);
        inv_sub_bytes(block);
        add_round_key(block, &self.round_keys[0]);
    }
}

fn add_round_key(state: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        state[i] ^= rk[i];
    }
}
fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = sbox_byte(*b);
    }
}
fn inv_sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = inv_sbox_byte(*b);
    }
}
// State is column-major: state[col*4 + row].
fn shift_rows(s: &mut [u8; 16]) {
    let old = *s;
    for row in 0..4 {
        for col in 0..4 {
            s[col * 4 + row] = old[((col + row) % 4) * 4 + row];
        }
    }
}
fn inv_shift_rows(s: &mut [u8; 16]) {
    let old = *s;
    for row in 0..4 {
        for col in 0..4 {
            s[col * 4 + row] = old[((col + 4 - row) % 4) * 4 + row];
        }
    }
}
fn mix_columns(s: &mut [u8; 16]) {
    for col in 0..4 {
        let a = [s[col * 4], s[col * 4 + 1], s[col * 4 + 2], s[col * 4 + 3]];
        s[col * 4] = gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3];
        s[col * 4 + 1] = a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3];
        s[col * 4 + 2] = a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3);
        s[col * 4 + 3] = gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2);
    }
}
fn inv_mix_columns(s: &mut [u8; 16]) {
    for col in 0..4 {
        let a = [s[col * 4], s[col * 4 + 1], s[col * 4 + 2], s[col * 4 + 3]];
        s[col * 4] = gf_mul(a[0], 14) ^ gf_mul(a[1], 11) ^ gf_mul(a[2], 13) ^ gf_mul(a[3], 9);
        s[col * 4 + 1] = gf_mul(a[0], 9) ^ gf_mul(a[1], 14) ^ gf_mul(a[2], 11) ^ gf_mul(a[3], 13);
        s[col * 4 + 2] = gf_mul(a[0], 13) ^ gf_mul(a[1], 9) ^ gf_mul(a[2], 14) ^ gf_mul(a[3], 11);
        s[col * 4 + 3] = gf_mul(a[0], 11) ^ gf_mul(a[1], 13) ^ gf_mul(a[2], 9) ^ gf_mul(a[3], 14);
    }
}

/// RFC 3394 wrap. `plain` must be a multiple of 8 and at least 16.
pub fn key_wrap(kek: &[u8; 16], plain: &[u8]) -> Option<Vec<u8>> {
    if plain.len() < 16 || !plain.len().is_multiple_of(8) {
        return None;
    }
    let aes = Aes128::new(kek);
    let n = plain.len() / 8;
    let mut a = [0xa6u8; 8];
    #[allow(clippy::chunks_exact_to_as_chunks)]
    let mut r: Vec<[u8; 8]> = plain
        .chunks_exact(8)
        .map(|c| c.try_into().expect("8-byte chunk"))
        .collect();
    for j in 0..6u64 {
        for (i, ri) in r.iter_mut().enumerate() {
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a);
            block[8..].copy_from_slice(ri);
            aes.encrypt_block(&mut block);
            let t = (n as u64) * j + (i as u64) + 1;
            a.copy_from_slice(&block[..8]);
            for (k, byte) in t.to_be_bytes().iter().enumerate() {
                a[k] ^= byte;
            }
            ri.copy_from_slice(&block[8..]);
        }
    }
    let mut out = Vec::with_capacity(plain.len() + 8);
    out.extend_from_slice(&a);
    for chunk in &r {
        out.extend_from_slice(chunk);
    }
    Some(out)
}

/// RFC 3394 unwrap. Returns None on integrity-check failure; the
/// caller must treat that as a failed handshake, never install.
pub fn key_unwrap(kek: &[u8; 16], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return None;
    }
    let aes = Aes128::new(kek);
    let n = wrapped.len() / 8 - 1;
    let mut a: [u8; 8] = wrapped[..8].try_into().expect("8-byte chunk");
    #[allow(clippy::chunks_exact_to_as_chunks)]
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks_exact(8)
        .map(|c| c.try_into().expect("8-byte chunk"))
        .collect();
    for j in (0..6u64).rev() {
        for i in (0..n).rev() {
            let t = (n as u64) * j + (i as u64) + 1;
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a);
            for (k, byte) in t.to_be_bytes().iter().enumerate() {
                block[k] ^= byte;
            }
            block[8..].copy_from_slice(&r[i]);
            aes.decrypt_block(&mut block);
            a.copy_from_slice(&block[..8]);
            r[i].copy_from_slice(&block[8..]);
        }
    }
    if a != [0xa6u8; 8] {
        return None;
    }
    let mut out = Vec::with_capacity(n * 8);
    for chunk in &r {
        out.extend_from_slice(chunk);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn aes128_fips197() {
        let key: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .expect("16");
        let aes = Aes128::new(&key);
        let mut block: [u8; 16] = unhex("00112233445566778899aabbccddeeff")
            .try_into()
            .expect("16");
        aes.encrypt_block(&mut block);
        assert_eq!(hex(&block), "69c4e0d86a7b0430d8cdb78070b4c55a");
        aes.decrypt_block(&mut block);
        assert_eq!(hex(&block), "00112233445566778899aabbccddeeff");
    }

    #[test]
    fn key_wrap_rfc3394() {
        // RFC 3394 section 4.1: 128-bit KEK, 128-bit key data.
        let kek: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .expect("16");
        let plain = unhex("00112233445566778899aabbccddeeff");
        let wrapped = key_wrap(&kek, &plain).expect("wrap");
        assert_eq!(
            hex(&wrapped),
            "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"
        );
        assert_eq!(key_unwrap(&kek, &wrapped).expect("unwrap"), plain);
        // Tampered wrap must fail the integrity check.
        let mut bad = wrapped.clone();
        bad[10] ^= 1;
        assert!(key_unwrap(&kek, &bad).is_none());
    }
}

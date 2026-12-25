//! Streaming gzip (RFC 1952) + DEFLATE (RFC 1951) decoder,
//! zero-dependency and safe Rust only.
//!
//! Why in-tree: the workspace is deliberately near-zero-dependency
//! (in-tree SHA-256 and JSON in this crate), and OCI layers are
//! `tar+gzip`, so unpacking needs inflate. Pulling flate2/miniz
//! would be the first compression dependency in the tree; this
//! decoder is small, fuzz-targeted (`fuzz/fuzz_targets/
//! contain_unpack.rs`), and byte-at-a-time by design: correctness
//! and bounded memory over speed. It never allocates based on a
//! claimed size; output flows through the caller's buffer and the
//! 32 KiB history window is fixed.
//!
//! Integrity: every gzip member's CRC-32 and ISIZE are verified
//! before EOF is reported, so a truncated or corrupted layer
//! fails instead of unpacking a prefix. Multi-member streams are
//! supported (concatenated members, as some registries emit).

use std::io::{self, Read};

const WINDOW: usize = 32 * 1024;

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// Order in which dynamic-block code-length code lengths arrive.
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("gzip/inflate: {msg}"))
}

/// Canonical Huffman decoder: counts per code length plus symbols
/// sorted by (length, symbol), decoded bit by bit. No table is
/// sized by untrusted counts beyond the fixed alphabet bounds the
/// caller enforces.
#[derive(Clone)]
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self, io::Error> {
        Self::build(lengths, false)
    }

    /// Distance codes may be incomplete (the fixed table is 30
    /// codes of 5 bits in a 32-slot space); missing patterns
    /// error at decode time instead.
    fn new_distance(lengths: &[u8]) -> Result<Self, io::Error> {
        Self::build(lengths, true)
    }

    fn build(lengths: &[u8], allow_incomplete: bool) -> Result<Self, io::Error> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return Err(err("code length over 15"));
            }
            counts[len as usize] += 1;
        }
        if counts.iter().skip(1).all(|&c| c == 0) {
            return Err(err("empty Huffman code"));
        }
        // Over-subscription / incompleteness check (zlib puff.c
        // logic): a single-symbol code of length 1 is the one
        // legal incomplete case (one distance code).
        let mut left: i32 = 1;
        for count in counts.iter().skip(1) {
            left <<= 1;
            left -= i32::from(*count);
            if left < 0 {
                return Err(err("over-subscribed Huffman code"));
            }
        }
        let total: usize = counts.iter().skip(1).map(|&c| usize::from(c)).sum();
        if left > 0 && total != 1 && !allow_incomplete {
            return Err(err("incomplete Huffman code"));
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                symbols[offsets[len as usize] as usize] = sym as u16;
                offsets[len as usize] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn fixed_literal() -> Self {
        let mut lengths = [0u8; 288];
        lengths[..144].fill(8);
        lengths[144..256].fill(9);
        lengths[256..280].fill(7);
        lengths[280..].fill(8);
        Self::new(&lengths).expect("fixed literal code is valid")
    }

    fn fixed_distance() -> Self {
        Self::new_distance(&[5u8; 30]).expect("fixed distance code is valid")
    }
}

enum State {
    /// Between gzip members; `first` distinguishes a clean empty
    /// stream (error: no member) from end after a member.
    MemberStart {
        first: bool,
    },
    /// Inside DEFLATE blocks of a member.
    Blocks {
        lit: Option<Huffman>,
        dist: Option<Huffman>,
        final_block: bool,
    },
    /// Copying a stored block: bytes remaining.
    Stored {
        remaining: u32,
        final_block: bool,
    },
    /// Copying a length/distance match: bytes remaining, distance.
    Match {
        remaining: u32,
        distance: usize,
        lit: Huffman,
        dist: Huffman,
        final_block: bool,
    },
    /// Member trailer (CRC + ISIZE) still to read/verify.
    Trailer,
    Done,
}

/// `Read` adapter decoding a gzip stream. Errors are
/// `InvalidData` with a named cause; EOF is only reported after
/// the final member's CRC-32 and ISIZE verify.
pub struct GzipReader<R: Read> {
    inner: R,
    // Bit reader (LSB-first per RFC 1951).
    bit_buf: u32,
    bit_len: u32,
    // Byte pushback for header/trailer parsing after bit reads.
    byte_buf: Vec<u8>,
    byte_pos: usize,
    input_eof: bool,
    state: State,
    window: Box<[u8; WINDOW]>,
    window_pos: usize,
    window_filled: usize,
    crc: u32,
    member_bytes: u64,
}

impl<R: Read> GzipReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            bit_buf: 0,
            bit_len: 0,
            byte_buf: Vec::new(),
            byte_pos: 0,
            input_eof: false,
            state: State::MemberStart { first: true },
            window: Box::new([0; WINDOW]),
            window_pos: 0,
            window_filled: 0,
            crc: 0xffff_ffff,
            member_bytes: 0,
        }
    }

    fn fill_byte_buf(&mut self) -> Result<bool, io::Error> {
        if self.byte_pos < self.byte_buf.len() {
            return Ok(true);
        }
        if self.input_eof {
            return Ok(false);
        }
        self.byte_buf.clear();
        self.byte_pos = 0;
        self.byte_buf.resize(8192, 0);
        match self.inner.read(&mut self.byte_buf) {
            Ok(0) => {
                self.input_eof = true;
                self.byte_buf.clear();
                Ok(false)
            }
            Ok(n) => {
                self.byte_buf.truncate(n);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => self.fill_byte_buf(),
            Err(e) => Err(e),
        }
    }

    /// Next raw input byte, or None at end of input. Whole bytes
    /// left in the bit buffer are drained first (they were read
    /// ahead of the DEFLATE stream and belong to the trailer /
    /// next member).
    fn next_raw_byte(&mut self) -> Result<Option<u8>, io::Error> {
        if self.bit_len >= 8 {
            let byte = (self.bit_buf & 0xff) as u8;
            self.bit_buf >>= 8;
            self.bit_len -= 8;
            return Ok(Some(byte));
        }
        // Sub-byte residue at a block boundary is padding.
        self.bit_buf = 0;
        self.bit_len = 0;
        if !self.fill_byte_buf()? {
            return Ok(None);
        }
        let byte = self.byte_buf[self.byte_pos];
        self.byte_pos += 1;
        Ok(Some(byte))
    }

    fn read_raw_exact(&mut self, out: &mut [u8]) -> Result<(), io::Error> {
        for slot in out {
            *slot = self
                .next_raw_byte()?
                .ok_or_else(|| err("truncated gzip stream"))?;
        }
        Ok(())
    }

    fn bits(&mut self, count: u32) -> Result<u32, io::Error> {
        while self.bit_len < count {
            if !self.fill_byte_buf()? {
                return Err(err("truncated DEFLATE stream"));
            }
            let byte = self.byte_buf[self.byte_pos];
            self.byte_pos += 1;
            self.bit_buf |= u32::from(byte) << self.bit_len;
            self.bit_len += 8;
        }
        let value = if count == 0 {
            0
        } else {
            self.bit_buf & ((1u32 << count) - 1)
        };
        self.bit_buf >>= count;
        self.bit_len -= count;
        Ok(value)
    }

    fn decode(&mut self, code: &Huffman) -> Result<u16, io::Error> {
        let mut code_bits: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code_bits |= self.bits(1)? as i32;
            let count = i32::from(code.counts[len]);
            if code_bits - first < count {
                return Ok(code.symbols[(index + (code_bits - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code_bits <<= 1;
        }
        Err(err("invalid Huffman code in stream"))
    }

    fn emit(&mut self, byte: u8, out: &mut [u8], written: &mut usize) {
        out[*written] = byte;
        *written += 1;
        self.window[self.window_pos] = byte;
        self.window_pos = (self.window_pos + 1) % WINDOW;
        self.window_filled = (self.window_filled + 1).min(WINDOW);
        self.crc = crc32_update(self.crc, byte);
        self.member_bytes += 1;
    }

    /// Parse one gzip member header. Returns false on clean EOF
    /// between members (only legal after at least one member).
    fn start_member(&mut self, first: bool) -> Result<bool, io::Error> {
        let mut head = [0u8; 10];
        match self.next_raw_byte()? {
            None => {
                if first {
                    return Err(err("empty input, no gzip member"));
                }
                return Ok(false);
            }
            Some(b) => head[0] = b,
        }
        self.read_raw_exact(&mut head[1..])?;
        if head[0] != 0x1f || head[1] != 0x8b {
            return Err(err("bad gzip magic"));
        }
        if head[2] != 8 {
            return Err(err("gzip method is not DEFLATE"));
        }
        let flags = head[3];
        if flags & 0xe0 != 0 {
            return Err(err("reserved gzip flag bits set"));
        }
        if flags & 0x04 != 0 {
            // FEXTRA
            let mut len = [0u8; 2];
            self.read_raw_exact(&mut len)?;
            let mut skip = usize::from(u16::from_le_bytes(len));
            while skip > 0 {
                self.next_raw_byte()?
                    .ok_or_else(|| err("truncated gzip FEXTRA"))?;
                skip -= 1;
            }
        }
        for flag in [0x08u8, 0x10] {
            // FNAME, FCOMMENT: zero-terminated, bounded.
            if flags & flag != 0 {
                let mut seen = 0usize;
                loop {
                    let byte = self
                        .next_raw_byte()?
                        .ok_or_else(|| err("truncated gzip header string"))?;
                    if byte == 0 {
                        break;
                    }
                    seen += 1;
                    if seen > 64 * 1024 {
                        return Err(err("gzip header string too long"));
                    }
                }
            }
        }
        if flags & 0x02 != 0 {
            // FHCRC: low 16 bits of the header CRC. We do not
            // track header bytes; the member CRC over the payload
            // is the integrity check that matters, so skip it.
            let mut crc = [0u8; 2];
            self.read_raw_exact(&mut crc)?;
        }
        self.crc = 0xffff_ffff;
        self.member_bytes = 0;
        self.window_pos = 0;
        self.window_filled = 0;
        self.state = State::Blocks {
            lit: None,
            dist: None,
            final_block: false,
        };
        Ok(true)
    }

    fn start_block(&mut self) -> Result<(), io::Error> {
        let final_block = self.bits(1)? == 1;
        match self.bits(2)? {
            0 => {
                // Stored: discard to byte boundary, LEN/NLEN.
                self.bit_buf = 0;
                self.bit_len = 0;
                let mut len = [0u8; 4];
                self.read_raw_exact(&mut len)?;
                let n = u16::from_le_bytes([len[0], len[1]]);
                let nlen = u16::from_le_bytes([len[2], len[3]]);
                if n != !nlen {
                    return Err(err("stored block LEN/NLEN mismatch"));
                }
                self.state = State::Stored {
                    remaining: u32::from(n),
                    final_block,
                };
            }
            1 => {
                self.state = State::Blocks {
                    lit: Some(Huffman::fixed_literal()),
                    dist: Some(Huffman::fixed_distance()),
                    final_block,
                };
            }
            2 => {
                let (lit, dist) = self.dynamic_tables()?;
                self.state = State::Blocks {
                    lit: Some(lit),
                    dist: Some(dist),
                    final_block,
                };
            }
            _ => return Err(err("reserved DEFLATE block type")),
        }
        Ok(())
    }

    fn dynamic_tables(&mut self) -> Result<(Huffman, Huffman), io::Error> {
        let hlit = self.bits(5)? as usize + 257;
        let hdist = self.bits(5)? as usize + 1;
        let hclen = self.bits(4)? as usize + 4;
        if hlit > 288 || hdist > 32 {
            return Err(err("dynamic table counts out of range"));
        }
        let mut clen_lengths = [0u8; 19];
        for &idx in CLEN_ORDER.iter().take(hclen) {
            clen_lengths[idx] = self.bits(3)? as u8;
        }
        let clen = Huffman::new(&clen_lengths)?;
        let total = hlit + hdist;
        let mut lengths = vec![0u8; total];
        let mut i = 0;
        while i < total {
            let sym = self.decode(&clen)?;
            match sym {
                0..=15 => {
                    lengths[i] = sym as u8;
                    i += 1;
                }
                16 => {
                    if i == 0 {
                        return Err(err("repeat code with no previous length"));
                    }
                    let prev = lengths[i - 1];
                    let repeat = 3 + self.bits(2)? as usize;
                    if i + repeat > total {
                        return Err(err("code-length repeat overruns table"));
                    }
                    for slot in &mut lengths[i..i + repeat] {
                        *slot = prev;
                    }
                    i += repeat;
                }
                17 => {
                    let repeat = 3 + self.bits(3)? as usize;
                    if i + repeat > total {
                        return Err(err("code-length repeat overruns table"));
                    }
                    i += repeat;
                }
                18 => {
                    let repeat = 11 + self.bits(7)? as usize;
                    if i + repeat > total {
                        return Err(err("code-length repeat overruns table"));
                    }
                    i += repeat;
                }
                _ => return Err(err("bad code-length symbol")),
            }
        }
        if lengths[256] == 0 {
            return Err(err("dynamic table has no end-of-block code"));
        }
        let lit = Huffman::new(&lengths[..hlit])?;
        // Distance codes 30/31 are never valid symbols; a table
        // may still carry lengths for them (fixed does not).
        let dist = Huffman::new_distance(&lengths[hlit..])?;
        Ok((lit, dist))
    }

    fn finish_member(&mut self) -> Result<(), io::Error> {
        let mut trailer = [0u8; 8];
        self.read_raw_exact(&mut trailer)?;
        let want_crc = u32::from_le_bytes(trailer[..4].try_into().expect("4 bytes"));
        let want_size = u32::from_le_bytes(trailer[4..].try_into().expect("4 bytes"));
        if want_crc != !self.crc {
            return Err(err("gzip CRC-32 mismatch"));
        }
        if want_size != (self.member_bytes & 0xffff_ffff) as u32 {
            return Err(err("gzip ISIZE mismatch"));
        }
        self.state = State::MemberStart { first: false };
        Ok(())
    }
}

fn crc32_update(crc: u32, byte: u8) -> u32 {
    let mut crc = crc ^ u32::from(byte);
    for _ in 0..8 {
        crc = if crc & 1 != 0 {
            (crc >> 1) ^ 0xedb8_8320
        } else {
            crc >> 1
        };
    }
    crc
}

impl<R: Read> Read for GzipReader<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let mut written = 0;
        while written < out.len() {
            // Take the state out to satisfy the borrow checker;
            // every arm puts a state back before continuing.
            let state = std::mem::replace(&mut self.state, State::Done);
            match state {
                State::Done => break,
                State::MemberStart { first } => {
                    if !self.start_member(first)? {
                        self.state = State::Done;
                        break;
                    }
                }
                State::Trailer => self.finish_member()?,
                State::Stored {
                    remaining,
                    final_block,
                } => {
                    if remaining == 0 {
                        self.state = if final_block {
                            State::Trailer
                        } else {
                            State::Blocks {
                                lit: None,
                                dist: None,
                                final_block: false,
                            }
                        };
                        continue;
                    }
                    let byte = self
                        .next_raw_byte()?
                        .ok_or_else(|| err("truncated stored block"))?;
                    self.emit(byte, out, &mut written);
                    self.state = State::Stored {
                        remaining: remaining - 1,
                        final_block,
                    };
                }
                State::Match {
                    remaining,
                    distance,
                    lit,
                    dist,
                    final_block,
                } => {
                    if remaining == 0 {
                        self.state = State::Blocks {
                            lit: Some(lit),
                            dist: Some(dist),
                            final_block,
                        };
                        continue;
                    }
                    let idx = (self.window_pos + WINDOW - distance) % WINDOW;
                    let byte = self.window[idx];
                    self.emit(byte, out, &mut written);
                    self.state = State::Match {
                        remaining: remaining - 1,
                        distance,
                        lit,
                        dist,
                        final_block,
                    };
                }
                State::Blocks {
                    lit: None,
                    dist: _,
                    final_block: _,
                } => {
                    self.start_block()?;
                }
                State::Blocks {
                    lit: Some(lit),
                    dist: Some(dist),
                    final_block,
                } => {
                    let sym = self.decode(&lit)?;
                    match sym {
                        0..=255 => {
                            self.emit(sym as u8, out, &mut written);
                            self.state = State::Blocks {
                                lit: Some(lit),
                                dist: Some(dist),
                                final_block,
                            };
                        }
                        256 => {
                            self.state = if final_block {
                                State::Trailer
                            } else {
                                State::Blocks {
                                    lit: None,
                                    dist: None,
                                    final_block: false,
                                }
                            };
                        }
                        257..=285 => {
                            let idx = usize::from(sym - 257);
                            let length =
                                u32::from(LENGTH_BASE[idx]) + self.bits(LENGTH_EXTRA[idx])?;
                            let dsym = self.decode(&dist)?;
                            if dsym > 29 {
                                return Err(err("invalid distance symbol"));
                            }
                            let didx = usize::from(dsym);
                            let distance = usize::from(DIST_BASE[didx])
                                + self.bits(DIST_EXTRA[didx])? as usize;
                            if distance > self.window_filled {
                                return Err(err("match distance beyond start of stream"));
                            }
                            self.state = State::Match {
                                remaining: length,
                                distance,
                                lit,
                                dist,
                                final_block,
                            };
                        }
                        _ => return Err(err("invalid literal/length symbol")),
                    }
                }
                State::Blocks {
                    lit: Some(_),
                    dist: None,
                    ..
                } => return Err(err("internal: literal table without distance table")),
            }
        }
        Ok(written)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    fn decode_all(bytes: &[u8]) -> io::Result<Vec<u8>> {
        let mut reader = GzipReader::new(bytes);
        let mut out = Vec::new();
        // Small reads exercise the state machine across calls.
        let mut buf = [0u8; 97];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
        }
        Ok(out)
    }

    // Fixtures generated with CPython gzip (zlib) at level 6/1;
    // plaintext is the pattern built in expected_pattern().
    const GZIP_L6: &str = "1f8b0800000000000003cb48cdc9c957c8afc84c492cc9cccf5328282d4a55c849ac4c2d5228cd2b484ccee6ca185531aa6254c5a88a5115a32a46558caa185531aa6254c5a88a5115a32a46558caa185531aa6254c5a88a5115a32a46558caa185531aa826c150c8c4ccc2cac6cec1c9c5cdc3cbc7cfc028242c222a262e2129252d232b272f20a8a4aca2aaa6aea1a9a5ada3aba7afa068646c626a666e6169656d636b676f60e8e4ece2eae6eee1e9e5ede3ebe7efe018141c121a161e1119151d131b171f1098949c929a969e9199959d939b979f9058545c525a565e5159555d535b575f50d8d4dcd2dad6ded1d9d5ddd3dbd7dfd13264e9a3c65eab4e93366ce9a3d67eebcf90b162e5abc64e9b2e52b56ae5abd66edbaf51b366edabc65ebb6ed3b76eedabd67efbefd070e1e3a7ce4e8b1e3274e9e3a7de6ecb9f3172e5eba7ce5eab5eb376edeba7de7eebdfb0f1e3e7afce4e9b3e72f5ebe7afde6edbbf71f3e7efafce5ebb7ef3f7efefafde7efbfffa3fe1ff5ff48f63f00afb7e68a901e0000";
    const GZIP_L1: &str = "1f8b0800000000000403cb48cdc9c957c8afc84c492cc9cccf5328282d4a55c849ac4c2d5228cd2b484ccee6ca1855311a1ea3e96334378c960ea365e168dd305a578eb60c465b4aa3edc2d176f268bf61b49734da6b1ced238f8e198c8e908c8e908c8e908c8e908c8e908c8e908c8e908c8e908c8e90903d42c2c0c8c4ccc2cac6cec1c9c5cdc3cbc72f2028242c222a262e2129252d232b27afa0a8a4aca2aaa6aea1a9a5ada3aba76f6068646c626a666e6169656d636b67efe0e8e4ece2eae6eee1e9e5ede3ebe71f1018141c121a161e1119151d131b179f9098949c929a969e9199959d939b975f5058545c525a565e5159555d535b57dfd0d8d4dcd2dad6ded1d9d5ddd3dbd73f61e2a4c953a64e9b3e63e6acd973e6ce9bbf60e1a2c54b962e5bbe62e5aad56bd6ae5bbf61e3a6cd5bb66edbbe63e7aedd7bf6eedb7fe0e0a1c3478e1e3b7ee2e4a9d367ce9e3b7fe1e2a5cb57ae5ebb7ee3e6addb77eedebbffe0e1a3c74f9e3e7bfee2e5abd76fdebe7bffe1e3a7cf5fbe7efbfee3e7afdf7ffefefb3feaffd1f81fc9e91f00afb7e68a901e0000";

    fn expected_pattern() -> Vec<u8> {
        let mut data = b"hello oxidation pure layer unpack\n".repeat(200);
        for _ in 0..4 {
            data.extend(0u8..=255);
        }
        data
    }

    #[test]
    fn decodes_zlib_fixtures() {
        assert_eq!(decode_all(&unhex(GZIP_L6)).unwrap(), expected_pattern());
        assert_eq!(decode_all(&unhex(GZIP_L1)).unwrap(), expected_pattern());
    }

    #[test]
    fn decodes_empty_and_multi_member() {
        let empty = unhex("1f8b080000000000020303000000000000000000");
        assert_eq!(decode_all(&empty).unwrap(), b"");
        let mut two = unhex(GZIP_L6);
        two.extend_from_slice(&empty);
        two.extend_from_slice(&unhex(GZIP_L1));
        let mut want = expected_pattern();
        want.extend(expected_pattern());
        assert_eq!(decode_all(&two).unwrap(), want);
    }

    #[test]
    fn rejects_corruption() {
        let good = unhex(GZIP_L6);
        // Bad magic, truncated, CRC flip, ISIZE flip.
        let mut bad = good.clone();
        bad[0] = 0;
        assert!(decode_all(&bad).is_err());
        assert!(decode_all(&good[..good.len() - 20]).is_err());
        let mut bad = good.clone();
        let n = bad.len();
        bad[n - 8] ^= 0xff;
        assert!(decode_all(&bad).is_err());
        let mut bad = good.clone();
        let n = bad.len();
        bad[n - 1] ^= 0xff;
        assert!(decode_all(&bad).is_err());
        assert!(decode_all(b"").is_err());
        assert!(decode_all(b"not gzip at all").is_err());
    }

    #[test]
    fn stored_block_round_trip() {
        // Hand-built gzip member with one stored block "abc".
        let mut member = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        member.extend_from_slice(&[0x01, 3, 0, 0xfc, 0xff]);
        member.extend_from_slice(b"abc");
        let crc = !crc32_update(crc32_update(crc32_update(0xffff_ffff, b'a'), b'b'), b'c');
        member.extend_from_slice(&crc.to_le_bytes());
        member.extend_from_slice(&3u32.to_le_bytes());
        assert_eq!(decode_all(&member).unwrap(), b"abc");
    }
}

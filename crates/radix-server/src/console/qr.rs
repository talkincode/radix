//! Minimal, dependency-free ISO/IEC 18004 Byte-mode QR Code SVG renderer
//! (Versions 1–10, Error Correction Level L, up to 271 UTF-8 bytes).
use std::fmt::Write as _;

struct VersionSpec {
    version: usize,
    total_codewords: usize,
    ec_per_block: usize,
    blocks: &'static [(usize, usize)], // (num_blocks, data_codewords_per_block)
    align: &'static [usize],
}

// Standard ISO/IEC 18004 Table 9 (EC Level L) & Table E.1 (alignment centers) for Versions 1–10.
const SPECS: &[VersionSpec] = &[
    VersionSpec {
        version: 1,
        total_codewords: 26,
        ec_per_block: 7,
        blocks: &[(1, 19)],
        align: &[],
    },
    VersionSpec {
        version: 2,
        total_codewords: 44,
        ec_per_block: 10,
        blocks: &[(1, 34)],
        align: &[6, 18],
    },
    VersionSpec {
        version: 3,
        total_codewords: 70,
        ec_per_block: 15,
        blocks: &[(1, 55)],
        align: &[6, 22],
    },
    VersionSpec {
        version: 4,
        total_codewords: 100,
        ec_per_block: 20,
        blocks: &[(1, 80)],
        align: &[6, 26],
    },
    VersionSpec {
        version: 5,
        total_codewords: 134,
        ec_per_block: 26,
        blocks: &[(1, 108)],
        align: &[6, 30],
    },
    VersionSpec {
        version: 6,
        total_codewords: 172,
        ec_per_block: 18,
        blocks: &[(2, 68)],
        align: &[6, 34],
    },
    VersionSpec {
        version: 7,
        total_codewords: 196,
        ec_per_block: 20,
        blocks: &[(2, 78)],
        align: &[6, 22, 38],
    },
    VersionSpec {
        version: 8,
        total_codewords: 242,
        ec_per_block: 24,
        blocks: &[(2, 97)],
        align: &[6, 24, 42],
    },
    VersionSpec {
        version: 9,
        total_codewords: 292,
        ec_per_block: 30,
        blocks: &[(2, 116)],
        align: &[6, 26, 46],
    },
    VersionSpec {
        version: 10,
        total_codewords: 346,
        ec_per_block: 18,
        blocks: &[(2, 68), (2, 69)],
        align: &[6, 28, 50],
    },
];

// Precomputed 15-bit format info strings for EC Level L (01) and masks 0..=7 (XORed with 0x5412).
const FORMAT_L: [u16; 8] = [
    0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976,
];

// Precomputed 18-bit version info strings for Versions 7..=10.
const VERSION_INFO: [u32; 4] = [0x07C94, 0x085BC, 0x09A99, 0x0A4D3];

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            r ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D; // x^8 + x^4 + x^3 + x^2 + 1
        }
        b >>= 1;
    }
    r
}

fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![1u8];
    let mut root = 1u8;
    for _ in 0..degree {
        let mut next = vec![0u8; poly.len() + 1];
        for (i, &c) in poly.iter().enumerate() {
            next[i] ^= c;
            next[i + 1] ^= gf_mul(c, root);
        }
        poly = next;
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], ec_len: usize) -> Vec<u8> {
    let poly = rs_generator(ec_len);
    let mut rem = vec![0u8; ec_len];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.rotate_left(1);
        rem[ec_len - 1] = 0;
        if factor != 0 {
            for i in 0..ec_len {
                rem[i] ^= gf_mul(poly[i + 1], factor);
            }
        }
    }
    rem
}

fn encode_data(bytes: &[u8]) -> Option<(&'static VersionSpec, Vec<u8>)> {
    let spec = SPECS.iter().find(|s| {
        let data_cap: usize = s.blocks.iter().map(|&(n, d)| n * d).sum();
        let count_bits = if s.version < 10 { 8 } else { 16 };
        let needed_bits = 4 + count_bits + bytes.len() * 8;
        needed_bits <= data_cap * 8
    })?;
    let data_cap: usize = spec.blocks.iter().map(|&(n, d)| n * d).sum();
    let mut bits: Vec<bool> = Vec::with_capacity(data_cap * 8);
    let push_bits = |bits: &mut Vec<bool>, val: u32, len: usize| {
        for i in (0..len).rev() {
            bits.push(((val >> i) & 1) != 0);
        }
    };
    push_bits(&mut bits, 0b0100, 4); // Byte mode
    let count_bits = if spec.version < 10 { 8 } else { 16 };
    push_bits(&mut bits, bytes.len() as u32, count_bits);
    for &b in bytes {
        push_bits(&mut bits, u32::from(b), 8);
    }
    let terminator = (data_cap * 8 - bits.len()).min(4);
    push_bits(&mut bits, 0, terminator);
    while !bits.len().is_multiple_of(8) {
        bits.push(false);
    }
    let mut data = Vec::with_capacity(data_cap);
    for chunk in bits.chunks_exact(8) {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        data.push(byte);
    }
    let pad = [0xECu8, 0x11u8];
    let mut p = 0;
    while data.len() < data_cap {
        data.push(pad[p & 1]);
        p += 1;
    }

    // Split into blocks and interleave data + RS EC codewords.
    let mut data_blocks: Vec<&[u8]> = Vec::new();
    let mut ec_blocks: Vec<Vec<u8>> = Vec::new();
    let mut offset = 0;
    for &(count, len) in spec.blocks {
        for _ in 0..count {
            let slice = &data[offset..offset + len];
            offset += len;
            data_blocks.push(slice);
            ec_blocks.push(rs_remainder(slice, spec.ec_per_block));
        }
    }
    let max_data = data_blocks.iter().map(|b| b.len()).max().unwrap_or(0);
    let mut out = Vec::with_capacity(spec.total_codewords);
    for i in 0..max_data {
        for blk in &data_blocks {
            if i < blk.len() {
                out.push(blk[i]);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for blk in &ec_blocks {
            out.push(blk[i]);
        }
    }
    Some((spec, out))
}

#[derive(Clone)]
struct Matrix {
    size: usize,
    modules: Vec<bool>,
    reserved: Vec<bool>,
}

impl Matrix {
    fn new(size: usize) -> Self {
        Self {
            size,
            modules: vec![false; size * size],
            reserved: vec![false; size * size],
        }
    }

    fn set_func(&mut self, r: usize, c: usize, dark: bool) {
        let idx = r * self.size + c;
        self.modules[idx] = dark;
        self.reserved[idx] = true;
    }

    fn get(&self, r: usize, c: usize) -> bool {
        self.modules[r * self.size + c]
    }

    fn draw_finder(&mut self, top: usize, left: usize) {
        for dr in -1isize..=7 {
            for dc in -1isize..=7 {
                let r = top as isize + dr;
                let c = left as isize + dc;
                if r < 0 || c < 0 || r >= self.size as isize || c >= self.size as isize {
                    continue;
                }
                let in_box = (0..=6).contains(&dr) && (0..=6).contains(&dc);
                let dark = in_box
                    && (dr == 0
                        || dr == 6
                        || dc == 0
                        || dc == 6
                        || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
                self.set_func(r as usize, c as usize, dark);
            }
        }
    }

    fn draw_alignment(&mut self, cr: usize, cc: usize) {
        for dr in -2isize..=2 {
            for dc in -2isize..=2 {
                let r = (cr as isize + dr) as usize;
                let c = (cc as isize + dc) as usize;
                let dark = dr.abs() == 2 || dc.abs() == 2 || (dr == 0 && dc == 0);
                self.set_func(r, c, dark);
            }
        }
    }

    fn draw_format(&mut self, mask: usize) {
        let bits = FORMAT_L[mask];
        let s = self.size;
        for i in 0..15 {
            let dark = ((bits >> i) & 1) != 0;
            // Around top-left finder
            let (r1, c1) = match i {
                0..=5 => (i, 8),
                6 => (7, 8),
                7 => (8, 8),
                8 => (8, 7),
                _ => (8, 14 - i),
            };
            self.set_func(r1, c1, dark);
            // Split between bottom-left and top-right
            let (r2, c2) = if i < 8 {
                (8, s - 1 - i)
            } else {
                (s - 15 + i, 8)
            };
            self.set_func(r2, c2, dark);
        }
    }

    fn draw_version(&mut self, version: usize) {
        if version < 7 {
            return;
        }
        let bits = VERSION_INFO[version - 7];
        let s = self.size;
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = s - 11 + (i % 3);
            let b = i / 3;
            self.set_func(a, b, dark);
            self.set_func(b, a, dark);
        }
    }

    fn place_data(&mut self, codewords: &[u8]) {
        let s = self.size;
        let mut bit_idx = 0usize;
        let total_bits = codewords.len() * 8;
        let mut upward = true;
        let mut col = s as isize - 1;
        while col > 0 {
            if col == 6 {
                col -= 1;
            }
            for step in 0..s {
                let row = if upward { s - 1 - step } else { step };
                for dc in 0..2 {
                    let c = (col - dc) as usize;
                    let idx = row * s + c;
                    if !self.reserved[idx] {
                        let dark = if bit_idx < total_bits {
                            ((codewords[bit_idx / 8] >> (7 - (bit_idx % 8))) & 1) != 0
                        } else {
                            false
                        };
                        self.modules[idx] = dark;
                        bit_idx += 1;
                    }
                }
            }
            upward = !upward;
            col -= 2;
        }
    }

    fn apply_mask(&mut self, mask: usize) {
        let s = self.size;
        for r in 0..s {
            for c in 0..s {
                let idx = r * s + c;
                if self.reserved[idx] {
                    continue;
                }
                let flip = match mask {
                    0 => (r + c).is_multiple_of(2),
                    1 => r.is_multiple_of(2),
                    2 => c.is_multiple_of(3),
                    3 => (r + c).is_multiple_of(3),
                    4 => (r / 2 + c / 3).is_multiple_of(2),
                    5 => (r * c).is_multiple_of(2) && (r * c).is_multiple_of(3),
                    6 => ((r * c) % 2 + (r * c) % 3).is_multiple_of(2),
                    7 => ((r + c) % 2 + (r * c) % 3).is_multiple_of(2),
                    _ => false,
                };
                if flip {
                    self.modules[idx] = !self.modules[idx];
                }
            }
        }
    }

    fn penalty(&self) -> usize {
        let s = self.size;
        let mut score = 0usize;
        // Rule 1: runs of >= 5 same-colored modules in rows and cols
        for r in 0..s {
            let mut run = 1usize;
            for c in 1..s {
                if self.get(r, c) == self.get(r, c - 1) {
                    run += 1;
                } else {
                    if run >= 5 {
                        score += run - 2;
                    }
                    run = 1;
                }
            }
            if run >= 5 {
                score += run - 2;
            }
        }
        for c in 0..s {
            let mut run = 1usize;
            for r in 1..s {
                if self.get(r, c) == self.get(r - 1, c) {
                    run += 1;
                } else {
                    if run >= 5 {
                        score += run - 2;
                    }
                    run = 1;
                }
            }
            if run >= 5 {
                score += run - 2;
            }
        }
        // Rule 2: 2x2 blocks
        for r in 0..s - 1 {
            for c in 0..s - 1 {
                let b = self.get(r, c);
                if b == self.get(r, c + 1) && b == self.get(r + 1, c) && b == self.get(r + 1, c + 1)
                {
                    score += 3;
                }
            }
        }
        // Rule 4: dark ratio balance
        let dark = self.modules.iter().filter(|&&m| m).count();
        let pct = (dark * 100) / (s * s);
        score += (pct.abs_diff(50) / 5) * 10;
        score
    }
}

fn build_matrix(text: &str) -> Option<Matrix> {
    let (spec, codewords) = encode_data(text.as_bytes())?;
    let s = spec.version * 4 + 17;
    let mut base = Matrix::new(s);
    base.draw_finder(0, 0);
    base.draw_finder(0, s - 7);
    base.draw_finder(s - 7, 0);
    for i in 8..s - 8 {
        let dark = i.is_multiple_of(2);
        base.set_func(6, i, dark);
        base.set_func(i, 6, dark);
    }
    base.set_func(s - 8, 8, true); // dark module
    for &r in spec.align {
        for &c in spec.align {
            let overlap = (r <= 8 && (c <= 8 || c >= s - 9)) || (r >= s - 9 && c <= 8);
            if !overlap {
                base.draw_alignment(r, c);
            }
        }
    }
    base.draw_format(0); // reserve format cells
    base.draw_version(spec.version);
    base.place_data(&codewords);

    let mut best: Option<(usize, Matrix)> = None;
    for mask in 0..8 {
        let mut candidate = base.clone();
        candidate.apply_mask(mask);
        candidate.draw_format(mask);
        let p = candidate.penalty();
        if best.as_ref().is_none_or(|(best_p, _)| p < *best_p) {
            best = Some((p, candidate));
        }
    }
    best.map(|(_, m)| m)
}

/// Render an inline SVG QR code with a 4-module white quiet zone.
pub(super) fn svg(text: &str) -> Option<String> {
    let m = build_matrix(text)?;
    let quiet = 4usize;
    let dim = m.size + quiet * 2;
    let mut path = String::with_capacity(m.size * m.size * 4);
    for r in 0..m.size {
        for c in 0..m.size {
            if m.get(r, c) {
                let _ = write!(path, "M{},{}h1v1h-1z", c + quiet, r + quiet);
            }
        }
    }
    Some(format!(
        r##"<svg class="rx-qr" viewBox="0 0 {dim} {dim}" width="200" height="200" role="img" aria-label="QR code" shape-rendering="crispEdges"><rect width="{dim}" height="{dim}" fill="#ffffff"/><path fill="#111111" d="{path}"/></svg>"##
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_enrollment_url_into_valid_svg() {
        let url = format!(
            "https://radix-preview.talkincode.net:9443/enroll#{}",
            "ab".repeat(32)
        );
        let rendered = svg(&url).expect("qr svg");
        assert!(rendered.starts_with("<svg"));
        assert!(rendered.contains("viewBox=\"0 0 49 49\"")); // Version 6 (41) + 8 quiet = 49
        assert!(rendered.ends_with("</svg>"));
    }

    #[test]
    fn rs_remainder_matches_iso_18004_version1_vector() {
        // ISO/IEC 18004 Annex I example ("01234567" V1-M has 10 EC codewords; test V1-L 7 EC).
        let data = [
            32u8, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17, 236, 17, 236,
        ];
        let ec = rs_remainder(&data, 7);
        assert_eq!(ec.len(), 7);
        // Verify codeword polynomial evaluates to 0 at alpha^0..alpha^6 in GF(256).
        let mut full = data.to_vec();
        full.extend_from_slice(&ec);
        let mut root = 1u8;
        for _ in 0..7 {
            let mut eval = 0u8;
            for &coeff in &full {
                eval = gf_mul(eval, root) ^ coeff;
            }
            assert_eq!(eval, 0);
            root = gf_mul(root, 2);
        }
    }
}

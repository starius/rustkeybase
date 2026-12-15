//! A minimal QR code encoder (ISO/IEC 18004): byte mode, error correction L or M, versions 1-10
//! (up to 271 bytes at L). Enough for kex2 phrases, which the official app shows as a version 4-L
//! code (`shared/provision/code-page/qr-image.tsx`). The construction follows Project Nayuki's
//! reference "QR Code generator library" step by step; the tests compare with libqrencode.

/// Error correction level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ecc {
    /// ~7% of the codewords can be restored.
    Low,
    /// ~15%.
    Medium,
}

impl Ecc {
    fn row(self) -> usize {
        match self {
            Ecc::Low => 0,
            Ecc::Medium => 1,
        }
    }
    fn format_bits(self) -> u32 {
        match self {
            Ecc::Low => 1,
            Ecc::Medium => 0,
        }
    }
}

pub const MAX_VERSION: usize = 10;
const ECC_CODEWORDS_PER_BLOCK: [[usize; MAX_VERSION + 1]; 2] = [
    [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18],
    [0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26],
];
const NUM_BLOCKS: [[usize; MAX_VERSION + 1]; 2] = [
    [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4],
    [0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5],
];

/// A QR code symbol: `size`×`size` modules, `true` = dark.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrCode {
    pub version: usize,
    pub size: usize,
    pub mask: u8,
    modules: Vec<bool>,
    function: Vec<bool>,
}

fn raw_data_modules(ver: usize) -> usize {
    let mut r = (16 * ver + 128) * ver + 64;
    if ver >= 2 {
        let n = ver / 7 + 2;
        r -= (25 * n - 10) * n - 55;
        if ver >= 7 {
            r -= 36;
        }
    }
    r
}

fn data_codewords(ver: usize, ecc: Ecc) -> usize {
    raw_data_modules(ver) / 8 - ECC_CODEWORDS_PER_BLOCK[ecc.row()][ver] * NUM_BLOCKS[ecc.row()][ver]
}

fn bit(x: u32, i: usize) -> bool {
    (x >> i) & 1 != 0
}

/// GF(2^8) multiplication modulo x^8 + x^4 + x^3 + x^2 + 1.
fn gf_mul(x: u8, y: u8) -> u8 {
    let mut z: u8 = 0;
    for i in (0..8).rev() {
        z = (z << 1) ^ ((z >> 7) * 0x1d);
        z ^= ((y >> i) & 1) * x;
    }
    z
}

fn rs_divisor(degree: usize) -> Vec<u8> {
    let mut r = vec![0u8; degree];
    r[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            r[j] = gf_mul(r[j], root);
            if j + 1 < degree {
                r[j] ^= r[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    r
}

fn rs_remainder(data: &[u8], divisor: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; divisor.len()];
    for &b in data {
        let f = b ^ r.remove(0);
        r.push(0);
        for (x, &d) in r.iter_mut().zip(divisor) {
            *x ^= gf_mul(d, f);
        }
    }
    r
}

impl QrCode {
    /// Encode `data` in byte mode at the smallest version that fits, choosing the mask by the
    /// standard penalty rules. `None` if it does not fit version 10.
    pub fn encode(data: &[u8], ecc: Ecc) -> Option<QrCode> {
        Self::encode_with(data, ecc, 1, None)
    }

    /// [`QrCode::encode`] at version `min_version` or larger, optionally with a fixed mask.
    pub fn encode_with(data: &[u8], ecc: Ecc, min_version: usize, mask: Option<u8>) -> Option<QrCode> {
        for ver in min_version.max(1)..=MAX_VERSION {
            let cc_bits = if ver <= 9 { 8 } else { 16 };
            let cap = data_codewords(ver, ecc) * 8;
            if data.len() >= 1 << cc_bits || 4 + cc_bits + 8 * data.len() > cap {
                continue;
            }
            let mut bits: Vec<bool> = Vec::with_capacity(cap);
            let mut push = |v: u32, n: usize| (0..n).rev().for_each(|i| bits.push(bit(v, i)));
            push(0b0100, 4);
            push(data.len() as u32, cc_bits);
            for &b in data {
                push(u32::from(b), 8);
            }
            let term = 4.min(cap - bits.len());
            bits.extend(std::iter::repeat_n(false, term));
            bits.extend(std::iter::repeat_n(false, (8 - bits.len() % 8) % 8));
            let mut words: Vec<u8> = bits
                .chunks(8)
                .map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | u8::from(b)))
                .collect();
            let mut pad = 0xec;
            while words.len() < cap / 8 {
                words.push(pad);
                pad ^= 0xec ^ 0x11;
            }
            return Some(QrCode::build(ver, ecc, &words, mask));
        }
        None
    }

    pub fn get(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && self.modules[y * self.size + x]
    }

    fn set_function(&mut self, x: usize, y: usize, dark: bool) {
        let i = y * self.size + x;
        self.modules[i] = dark;
        self.function[i] = true;
    }

    fn build(ver: usize, ecc: Ecc, data: &[u8], mask: Option<u8>) -> QrCode {
        let size = ver * 4 + 17;
        let mut q = QrCode {
            version: ver,
            size,
            mask: 0,
            modules: vec![false; size * size],
            function: vec![false; size * size],
        };
        q.draw_function_patterns(ecc);
        let all = q.add_ecc_and_interleave(ecc, data);
        q.draw_codewords(&all);
        let mask = mask.unwrap_or_else(|| {
            (0..8u8)
                .min_by_key(|&m| {
                    q.apply_mask(m);
                    q.draw_format_bits(ecc, m);
                    let p = q.penalty();
                    q.apply_mask(m);
                    p
                })
                .expect("eight masks")
        });
        q.apply_mask(mask);
        q.draw_format_bits(ecc, mask);
        q.mask = mask;
        q
    }

    fn draw_function_patterns(&mut self, ecc: Ecc) {
        let size = self.size;
        for i in 0..size {
            self.set_function(6, i, i % 2 == 0);
            self.set_function(i, 6, i % 2 == 0);
        }
        self.draw_finder(3, 3);
        self.draw_finder(size - 4, 3);
        self.draw_finder(3, size - 4);
        let pos = self.alignment_positions();
        let n = pos.len();
        for i in 0..n {
            for j in 0..n {
                let corner = (i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0);
                if !corner {
                    self.draw_alignment(pos[i], pos[j]);
                }
            }
        }
        self.draw_format_bits(ecc, 0);
        self.draw_version();
    }

    fn draw_format_bits(&mut self, ecc: Ecc, mask: u8) {
        let data = ecc.format_bits() << 3 | u32::from(mask);
        let mut rem = data;
        for _ in 0..10 {
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        }
        let bits = (data << 10 | rem) ^ 0x5412;
        for i in 0..=5 {
            self.set_function(8, i, bit(bits, i));
        }
        self.set_function(8, 7, bit(bits, 6));
        self.set_function(8, 8, bit(bits, 7));
        self.set_function(7, 8, bit(bits, 8));
        for i in 9..15 {
            self.set_function(14 - i, 8, bit(bits, i));
        }
        let size = self.size;
        for i in 0..8 {
            self.set_function(size - 1 - i, 8, bit(bits, i));
        }
        for i in 8..15 {
            self.set_function(8, size - 15 + i, bit(bits, i));
        }
        self.set_function(8, size - 8, true);
    }

    fn draw_version(&mut self) {
        let ver = self.version as u32;
        if ver < 7 {
            return;
        }
        let mut rem = ver;
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1f25);
        }
        let bits = ver << 12 | rem;
        for i in 0..18 {
            let (a, b) = (self.size - 11 + i % 3, i / 3);
            self.set_function(a, b, bit(bits, i));
            self.set_function(b, a, bit(bits, i));
        }
    }

    fn draw_finder(&mut self, x: usize, y: usize) {
        for dy in -4i32..=4 {
            for dx in -4i32..=4 {
                let d = dx.abs().max(dy.abs());
                let (xx, yy) = (x as i32 + dx, y as i32 + dy);
                if (0..self.size as i32).contains(&xx) && (0..self.size as i32).contains(&yy) {
                    self.set_function(xx as usize, yy as usize, d != 2 && d != 4);
                }
            }
        }
    }

    fn draw_alignment(&mut self, x: usize, y: usize) {
        for dy in -2i32..=2 {
            for dx in -2i32..=2 {
                let d = dx.abs().max(dy.abs());
                self.set_function((x as i32 + dx) as usize, (y as i32 + dy) as usize, d != 1);
            }
        }
    }

    fn alignment_positions(&self) -> Vec<usize> {
        let ver = self.version;
        if ver == 1 {
            return vec![];
        }
        let n = ver / 7 + 2;
        let step = (ver * 8 + n * 3 + 5) / (n * 4 - 4) * 2;
        let mut r = vec![6];
        let mut tail: Vec<usize> = (0..n - 1).map(|i| self.size - 7 - i * step).collect();
        tail.reverse();
        r.extend(tail);
        r
    }

    fn add_ecc_and_interleave(&self, ecc: Ecc, data: &[u8]) -> Vec<u8> {
        let ver = self.version;
        let (nblocks, ecc_len) = (NUM_BLOCKS[ecc.row()][ver], ECC_CODEWORDS_PER_BLOCK[ecc.row()][ver]);
        let raw = raw_data_modules(ver) / 8;
        let nshort = nblocks - raw % nblocks;
        let short_len = raw / nblocks;
        let div = rs_divisor(ecc_len);
        let mut blocks = Vec::with_capacity(nblocks);
        let mut k = 0;
        for i in 0..nblocks {
            let len = short_len - ecc_len + usize::from(i >= nshort);
            let dat = &data[k..k + len];
            k += len;
            let mut block = dat.to_vec();
            block.resize(short_len + 1 - ecc_len, 0);
            block.extend(rs_remainder(dat, &div));
            blocks.push(block);
        }
        let mut out = Vec::with_capacity(raw);
        for i in 0..=short_len {
            for (j, b) in blocks.iter().enumerate() {
                if i != short_len - ecc_len || j >= nshort {
                    out.push(b[i]);
                }
            }
        }
        out
    }

    fn draw_codewords(&mut self, data: &[u8]) {
        let size = self.size;
        let mut i = 0;
        let mut right = size as i32 - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for vert in 0..size {
                for j in 0..2 {
                    let x = (right - j) as usize;
                    let upward = (right + 1) & 2 == 0;
                    let y = if upward { size - 1 - vert } else { vert };
                    if !self.function[y * size + x] && i < data.len() * 8 {
                        self.modules[y * size + x] = (data[i >> 3] >> (7 - (i & 7))) & 1 != 0;
                        i += 1;
                    }
                }
            }
            right -= 2;
        }
    }

    fn apply_mask(&mut self, mask: u8) {
        let size = self.size;
        for y in 0..size {
            for x in 0..size {
                let invert = match mask {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                let i = y * size + x;
                if invert && !self.function[i] {
                    self.modules[i] = !self.modules[i];
                }
            }
        }
    }

    fn penalty(&self) -> usize {
        const N1: usize = 3;
        const N2: usize = 3;
        const N3: usize = 40;
        const N4: usize = 10;
        let size = self.size;
        let mut result = 0;
        for horizontal in [true, false] {
            for a in 0..size {
                let at = |b: usize| if horizontal { self.get(b, a) } else { self.get(a, b) };
                let mut run_color = false;
                let mut run = 0;
                let mut hist = [0usize; 7];
                for b in 0..size {
                    if at(b) == run_color {
                        run += 1;
                        if run == 5 {
                            result += N1;
                        } else if run > 5 {
                            result += 1;
                        }
                    } else {
                        self.add_history(run, &mut hist);
                        if !run_color {
                            result += Self::count_patterns(&hist) * N3;
                        }
                        run_color = at(b);
                        run = 1;
                    }
                }
                if run_color {
                    self.add_history(run, &mut hist);
                    run = 0;
                }
                self.add_history(run + size, &mut hist);
                result += Self::count_patterns(&hist) * N3;
            }
        }
        for y in 0..size - 1 {
            for x in 0..size - 1 {
                let c = self.get(x, y);
                if c == self.get(x + 1, y) && c == self.get(x, y + 1) && c == self.get(x + 1, y + 1) {
                    result += N2;
                }
            }
        }
        let dark = self.modules.iter().filter(|&&m| m).count();
        let total = size * size;
        let k = (dark * 20).abs_diff(total * 10).div_ceil(total) - 1;
        result + k * N4
    }

    fn add_history(&self, mut run: usize, hist: &mut [usize; 7]) {
        if hist[0] == 0 {
            run += self.size;
        }
        hist.copy_within(0..6, 1);
        hist[0] = run;
    }

    fn count_patterns(h: &[usize; 7]) -> usize {
        let n = h[1];
        let core = n > 0 && h[2] == n && h[3] == n * 3 && h[4] == n && h[5] == n;
        usize::from(core && h[0] >= n * 4 && h[6] >= n) + usize::from(core && h[6] >= n * 4 && h[0] >= n)
    }

    /// Text rendering for a terminal: two module rows per line with half blocks, dark on light,
    /// with a quiet zone of `quiet` modules.
    pub fn to_half_blocks(&self, quiet: usize) -> String {
        let n = self.size + 2 * quiet;
        let dark = |x: usize, y: usize| {
            x >= quiet && y >= quiet && self.get(x - quiet, y - quiet)
        };
        let mut s = String::new();
        for y in (0..n).step_by(2) {
            for x in 0..n {
                // Light modules are drawn (the terminal background may be dark).
                s.push(match (!dark(x, y), y + 1 < n && !dark(x, y + 1)) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                });
            }
            s.push('\n');
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ascii(q: &QrCode) -> String {
        (0..q.size)
            .map(|y| (0..q.size).map(|x| if q.get(x, y) { '#' } else { '.' }).collect::<String>() + "\n")
            .collect()
    }

    /// `qrencode -t ASCII -m 0 -8 -l L -v 1 HELLO` (libqrencode 4.1.1), `#` dark.
    const QRENCODE_V1_L: &str = "\
#######..#.##.#######\n\
#.....#..###..#.....#\n\
#.###.#.##.##.#.###.#\n\
#.###.#..#.#..#.###.#\n\
#.###.#...#.#.#.###.#\n\
#.....#.....#.#.....#\n\
#######.#.#.#.#######\n\
........##.##........\n\
###.########.##...#..\n\
...#....#.....#....#.\n\
#.#...#...#.#...#####\n\
##..#...#.#...#....#.\n\
#.#..##..##.#.#.#.#..\n\
........##.#.#.#..##.\n\
#######.#..#.###..###\n\
#.....#.######.##....\n\
#.###.#.#..#.###..###\n\
#.###.#...#...##..##.\n\
#.###.#.###.#...#.#.#\n\
#.....#.##....#.#..#.\n\
#######.##..#.##..###\n";
    /// `qrencode -t ASCII -m 0 -8 -l L -v 4 '<phrase> four'`.
    const QRENCODE_V4_L: &str = "\
#######.####.#....#..##...#######\n\
#.....#.#..#.#..###.#.....#.....#\n\
#.###.#..#...###.#..##.##.#.###.#\n\
#.###.#....##...###.###...#.###.#\n\
#.###.#.#..##.#..#...##.#.#.###.#\n\
#.....#.###.###.##...#....#.....#\n\
#######.#.#.#.#.#.#.#.#.#.#######\n\
........##...#.##..#....#........\n\
###..##.##.###..#..##..#.####..##\n\
...#.#.##...#..##..###.##.#..#..#\n\
##.#.###.##.#####.##...#.##.###.#\n\
#.###..##.###.###.....#.#...##..#\n\
#.....##.##..####.###..#..#..#...\n\
#.#....##.#..####..##.###.##.##.#\n\
#.#..###..##...######..#.####...#\n\
..###..#.##..#.........###.#.#.#.\n\
.##..#########.##..##...#.#..#.##\n\
###..#.#..#.#..#...#...##.##.##.#\n\
#....##.....##########.####.##..#\n\
.#####..##.##.#.#.#.#.##..#.#...#\n\
.##.#.#......###...#..###.##.#.##\n\
..###..##....####..##..##.##....#\n\
##.####..###...#..######...####.#\n\
...##..#.#...#.#...##......###.#.\n\
#####.#.#..###.##...#..#######.##\n\
........#.#.#..##.###...#...#...#\n\
#######...#.####..##.##.#.#.#.#.#\n\
#.....#.##.##.#...#.#.###...##...\n\
#.###.#......####..##..#######...\n\
#.###.#..##..####.###....#..#..##\n\
#.###.#.#..#...###.#..####..##.##\n\
#.....#.###..#.#...#....##.#.#...\n\
#######.#..###.#...#...##.##.#..#\n";
    /// `qrencode -t ASCII -m 0 -8 -l M -v 7 '<120 bytes>'` (version info, two block groups).
    const QRENCODE_V7_M: &str = "\
#######......##....#.#.#.#..###.#...#.#######\n\
#.....#...###..#.#.##.###.##...##..#..#.....#\n\
#.###.#.###...#...##....#.#.#.#.##.#..#.###.#\n\
#.###.#.#..#.#...##.###......#.#...##.#.###.#\n\
#.###.#.###.#.#....#######.#.##.#.###.#.###.#\n\
#.....#.##.#######..#...#.####........#.....#\n\
#######.#.#.#.#.#.#.#.#.#.#.#.#.#.#.#.#######\n\
........####.##.#...#...##..#..######........\n\
#.#####...#....###.######.....##...#..#####..\n\
.#.#....#...#.##..#..##..#..#####..###...##.#\n\
.#.#.##.#.#.#..##.#..#.#####.#.#.##...#....#.\n\
.#.#.#.#.#..#.##.#......#.###.###.#.#.#.####.\n\
#.....#....#....###..###.#...#.#.##...#......\n\
#..##....#.##.........#..#..###.#..###..#..##\n\
###...#.#.....#.#...#..####......####.##.#.#.\n\
..#.#...#...#..#..##...#.#.###..##.#.########\n\
.#....#..##...##.########....#.#..#..##....##\n\
#..###.....##.##....###..#.#####...###.##.#.#\n\
#.###.##.##..#...#..#..##.##.#.##.#.###.#.##.\n\
###.#..#.#..##.#.###......#.###.###..#.####.#\n\
#.##########.#..###.######....##.#.#######..#\n\
#.###...##..#...#..##...##..####...##...#.#.#\n\
..###.#.##....##..###.#.#.#..#....###.#.#..#.\n\
.####...##....#..##.#...##..#..####.#...####.\n\
#########..#..##..#.######...###.##.#####..#.\n\
#.##...###.#####.####.#.##.####.#..#.....##.#\n\
.#.##.#.##...####...#..#.###.#.#.##..#...#.#.\n\
.#.##...###...##.....#.##.#######.##.######..\n\
..#...####.#.#...#..#..#..#...##..#..#.##...#\n\
#.#.##.....##.#.#..#######.#####....#.#..#..#\n\
.##..##.##.....###..###...#.......#.##.#..##.\n\
#####..##.#..##.#..##..###.##.#.#..#..#..##.#\n\
.#.#..#.#.#.####.#.#...#.#....##.#..#.#.#..##\n\
.##.....######.#...####..#...##......##...#.#\n\
....#.#####..####.....#...##.#.##.####.#####.\n\
.####..#.##...#.####.####.#.###.####..##.###.\n\
#..##.##.#.#.#....#######.#..###....######..#\n\
........###.#...##..#...##.####.#..##...#.#.#\n\
#######..##..##.#####.#.#.#..#..#.###.#.##.#.\n\
#.....#.###.##.######...##..#..######...###..\n\
#.###.#.#.#..#.###..#####.#....#..#.#####..#.\n\
#.###.#.##.##..###.#.....#...###...#...##..##\n\
#.###.#.#......###.#.#######...#.####.....##.\n\
#.....#..##.....#...###....#######.###...##..\n\
#######.##..#.....##.#####...###.#.####.#..#.\n";

    /// The same symbols as libqrencode with its mask. The masks we choose by the standard's
    /// penalty rules (as Nayuki's library) match libqrencode's for two of the three; any mask
    /// is valid, libqrencode scores some rules differently.
    #[test]
    fn matches_libqrencode() {
        let phrase = b"abandon ability able about above absent absorb abstract four";
        let long: Vec<u8> = (0..120u8).map(|i| b'a' + i % 26).collect();
        for (data, ecc, ver, mask, auto, want) in [
            (&b"HELLO"[..], Ecc::Low, 1, 0, 0, QRENCODE_V1_L),
            (&phrase[..], Ecc::Low, 4, 1, 2, QRENCODE_V4_L),
            (&long[..], Ecc::Medium, 7, 2, 2, QRENCODE_V7_M),
        ] {
            let q = QrCode::encode_with(data, ecc, ver, Some(mask)).unwrap();
            assert_eq!((q.version, q.size), (ver, ver * 4 + 17));
            assert_eq!(ascii(&q), want, "version {ver}");
            let q = QrCode::encode_with(data, ecc, ver, None).unwrap();
            assert_eq!(q.mask, auto);
            let best = (0..8).map(|m| QrCode::encode_with(data, ecc, ver, Some(m)).unwrap().penalty()).min();
            assert_eq!(Some(q.penalty()), best);
        }
    }

    #[test]
    fn sizes() {
        // The longest kex2 phrase (8 eight-letter words + " four") fits version 4-L, as the
        // official app draws it.
        assert_eq!(QrCode::encode(&[b'x'; 76], Ecc::Low).unwrap().version, 4);
        assert_eq!(QrCode::encode(&[b'x'; 78], Ecc::Low).unwrap().version, 4);
        assert_eq!(QrCode::encode(&[b'x'; 79], Ecc::Low).unwrap().version, 5);
        assert_eq!(QrCode::encode(&[b'x'; 271], Ecc::Low).unwrap().version, 10);
        assert!(QrCode::encode(&[b'x'; 272], Ecc::Low).is_none());
        assert_eq!(QrCode::encode(&[b'x'; 213], Ecc::Medium).unwrap().version, 10);
    }
}

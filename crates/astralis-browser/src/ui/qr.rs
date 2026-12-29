//! Zero-dependency pure-Rust ISO/IEC 18004 Byte-mode QR code encoder.
//!
//! Supports Versions 1–20 with automatic Error Correction Level M (up to 666 bytes)
//! and automatic fallback to Error Correction Level L (up to 858 bytes) for long URLs.
//! Renders directly to [`egui::Painter`] and exports crisp PNG bytes via the `image` crate.

use std::io::Cursor;

use egui::{Color32, CornerRadius, Painter, Rect, pos2};
use image::{ImageFormat, Rgb, RgbImage};

/// ISO/IEC 18004 QR error correction levels supported by this encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCorrectionLevel {
    /// ~7% recovery capacity (format indicator `0b01`).
    Low,
    /// ~15% recovery capacity (format indicator `0b00`).
    Medium,
}

impl ErrorCorrectionLevel {
    fn format_bits(self) -> u32 {
        match self {
            Self::Low => 0b01,
            Self::Medium => 0b00,
        }
    }
}

/// Encoded QR code square matrix (`size × size` dark/light modules).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrCode {
    /// Matrix side length in modules (`4 * version + 17`).
    pub size: usize,
    /// Row-major module buffer (`true` = dark module, `false` = light module).
    pub modules: Vec<bool>,
}

/// Maximum QR version supported by this encoder.
const MAX_VERSION: usize = 20;

/// Maximum UTF-8 byte length encodable (Version 20, EC Level L).
pub const MAX_QR_BYTES: usize = 858;

/// Alignment pattern center coordinates for Versions 1–20 (ISO/IEC 18004 Table E.1).
const ALIGNMENT_CENTERS: [&[usize]; MAX_VERSION] = [
    &[],                   // V1
    &[6, 18],              // V2
    &[6, 22],              // V3
    &[6, 26],              // V4
    &[6, 30],              // V5
    &[6, 34],              // V6
    &[6, 22, 38],          // V7
    &[6, 24, 42],          // V8
    &[6, 26, 46],          // V9
    &[6, 28, 50],          // V10
    &[6, 30, 54],          // V11
    &[6, 32, 58],          // V12
    &[6, 34, 62],          // V13
    &[6, 26, 46, 66],      // V14
    &[6, 26, 48, 70],      // V15
    &[6, 26, 50, 74],      // V16
    &[6, 30, 54, 78],      // V17
    &[6, 30, 56, 82],      // V18
    &[6, 30, 58, 86],      // V19
    &[6, 34, 62, 90],      // V20
];

/// `(ec_codewords_per_block, num_blocks)` for Versions 1–20 at EC Level M (ISO/IEC 18004 Table 9).
const EC_TABLE_M: [(usize, usize); MAX_VERSION] = [
    (10, 1),  // V1:  16 data
    (16, 1),  // V2:  28 data
    (26, 1),  // V3:  44 data
    (18, 2),  // V4:  64 data
    (24, 2),  // V5:  86 data
    (16, 4),  // V6:  108 data
    (18, 4),  // V7:  124 data
    (22, 4),  // V8:  154 data
    (22, 5),  // V9:  182 data
    (26, 5),  // V10: 216 data
    (30, 5),  // V11: 254 data
    (22, 8),  // V12: 290 data
    (22, 9),  // V13: 334 data
    (24, 9),  // V14: 365 data
    (24, 10), // V15: 415 data
    (28, 10), // V16: 453 data
    (28, 11), // V17: 507 data
    (26, 13), // V18: 563 data
    (26, 14), // V19: 627 data
    (26, 16), // V20: 669 data
];

/// `(ec_codewords_per_block, num_blocks)` for Versions 1–20 at EC Level L (ISO/IEC 18004 Table 9).
const EC_TABLE_L: [(usize, usize); MAX_VERSION] = [
    (7, 1),  // V1:  19 data
    (10, 1), // V2:  34 data
    (15, 1), // V3:  55 data
    (20, 1), // V4:  80 data
    (26, 1), // V5:  108 data
    (18, 2), // V6:  136 data
    (20, 2), // V7:  156 data
    (24, 2), // V8:  194 data
    (30, 2), // V9:  232 data
    (18, 4), // V10: 274 data
    (20, 4), // V11: 324 data
    (24, 4), // V12: 370 data
    (26, 4), // V13: 428 data
    (30, 4), // V14: 461 data
    (22, 6), // V15: 523 data
    (24, 6), // V16: 589 data
    (28, 6), // V17: 647 data
    (30, 6), // V18: 721 data
    (28, 7), // V19: 795 data
    (28, 8), // V20: 861 data
];

impl QrCode {
    /// Encodes `data` in ISO/IEC 18004 Byte mode.
    ///
    /// Automatically chooses the smallest Version (1–20) at EC Level M, falling back
    /// to EC Level L if `data` exceeds Version 20-M capacity (666 bytes).
    pub fn encode(data: &str) -> Result<Self, String> {
        let bytes = data.as_bytes();
        if let Some(version) = select_version(bytes.len(), ErrorCorrectionLevel::Medium) {
            return Ok(Self::encode_with(bytes, version, ErrorCorrectionLevel::Medium));
        }
        if let Some(version) = select_version(bytes.len(), ErrorCorrectionLevel::Low) {
            return Ok(Self::encode_with(bytes, version, ErrorCorrectionLevel::Low));
        }
        Err(format!(
            "Text is too long for QR code ({} bytes; maximum supported is {} bytes).",
            bytes.len(),
            MAX_QR_BYTES
        ))
    }

    /// Encodes `bytes` with explicit `version` (1..=20) and error correction level.
    fn encode_with(bytes: &[u8], version: usize, ec: ErrorCorrectionLevel) -> Self {
        let size = version * 4 + 17;
        let data_codewords = build_byte_mode_codewords(bytes, version, ec);
        let interleaved = add_ec_and_interleave(&data_codewords, version, ec);

        // Place all non-data function patterns and mark their coordinates.
        let mut base_modules = vec![false; size * size];
        let mut is_function = vec![false; size * size];
        draw_function_patterns(&mut base_modules, &mut is_function, size, version);

        // Place interleaved data + EC bitstream into the remaining modules.
        draw_codewords(&mut base_modules, &is_function, size, &interleaved);

        // Evaluate all 8 ISO/IEC 18004 masks and pick the lowest-penalty pattern.
        let mut best_penalty = u32::MAX;
        let mut best_modules = Vec::new();

        for mask in 0u8..8 {
            let mut candidate = base_modules.clone();
            apply_mask(&mut candidate, &is_function, size, mask);
            draw_format_bits(&mut candidate, size, ec, mask);
            let penalty = compute_penalty(&candidate, size);
            if penalty < best_penalty {
                best_penalty = penalty;
                best_modules = candidate;
            }
        }

        Self {
            size,
            modules: best_modules,
        }
    }

    /// Returns `true` if the module at `(x, y)` is dark. Returns `false` if out of bounds.
    pub fn get(&self, x: usize, y: usize) -> bool {
        if x < self.size && y < self.size {
            self.modules[y * self.size + x]
        } else {
            false
        }
    }

    /// Returns the QR version (`1..=20`) corresponding to `self.size`.
    pub fn version(&self) -> usize {
        self.size.saturating_sub(17) / 4
    }

    /// Paints the QR code centered inside `rect` with a crisp 4-module quiet zone.
    pub fn paint(&self, painter: &Painter, rect: Rect, fg: Color32, bg: Color32) {
        painter.rect_filled(rect, CornerRadius::ZERO, bg);
        if self.size == 0 {
            return;
        }
        let quiet = 4usize;
        let total = (self.size + quiet * 2) as f32;
        let side = rect.width().min(rect.height());
        let cell = side / total;
        let origin_x = rect.center().x - side * 0.5;
        let origin_y = rect.center().y - side * 0.5;

        for y in 0..self.size {
            let y0 = origin_y + (y + quiet) as f32 * cell;
            let y1 = origin_y + (y + quiet + 1) as f32 * cell;
            // Coalesce horizontal runs of dark modules into fewer rectangles for sharp edges
            // and smaller egui tessellation meshes.
            let mut x = 0;
            while x < self.size {
                if !self.get(x, y) {
                    x += 1;
                    continue;
                }
                let start_x = x;
                while x < self.size && self.get(x, y) {
                    x += 1;
                }
                let x0 = origin_x + (start_x + quiet) as f32 * cell;
                let x1 = origin_x + (x + quiet) as f32 * cell;
                painter.rect_filled(
                    Rect::from_min_max(pos2(x0, y0), pos2(x1, y1)),
                    CornerRadius::ZERO,
                    fg,
                );
            }
        }
    }

    /// Renders the QR code to an RGB PNG image with `scale` pixels per module and
    /// `quiet_modules` white border on all four sides.
    pub fn to_png_bytes(&self, scale: u32, quiet_modules: u32) -> Result<Vec<u8>, String> {
        let scale = scale.max(1);
        let total_modules = self.size as u32 + quiet_modules.saturating_mul(2);
        let img_dim = total_modules
            .checked_mul(scale)
            .ok_or_else(|| "QR image dimensions overflow".to_string())?;
        let mut img = RgbImage::from_pixel(img_dim, img_dim, Rgb([255, 255, 255]));
        let black = Rgb([0, 0, 0]);

        for my in 0..self.size {
            for mx in 0..self.size {
                if self.get(mx, my) {
                    let px0 = (mx as u32 + quiet_modules) * scale;
                    let py0 = (my as u32 + quiet_modules) * scale;
                    for dy in 0..scale {
                        for dx in 0..scale {
                            img.put_pixel(px0 + dx, py0 + dy, black);
                        }
                    }
                }
            }
        }

        let mut buf = Vec::new();
        img.write_to(&mut Cursor::new(&mut buf), ImageFormat::Png)
            .map_err(|e| format!("Failed to encode QR PNG: {e}"))?;
        Ok(buf)
    }
}

/// Returns total raw data + EC codewords available in `version` (`1..=20`).
fn total_codewords_for_version(version: usize) -> usize {
    let size = version * 4 + 17;
    let align_n = ALIGNMENT_CENTERS[version - 1].len();
    let finder_and_sep = 192; // 3 × 8×8
    let format_and_dark = 31; // 15 + 15 + 1 dark module
    let timing = 2 * (size - 16);
    let version_info = if version >= 7 { 36 } else { 0 };
    let alignment = if align_n >= 2 {
        (align_n * align_n - 3) * 25 - 2 * (align_n - 2) * 5
    } else {
        0
    };
    let raw_bits = size * size - (finder_and_sep + format_and_dark + timing + version_info + alignment);
    raw_bits / 8
}

fn ec_params(version: usize, ec: ErrorCorrectionLevel) -> (usize, usize) {
    match ec {
        ErrorCorrectionLevel::Medium => EC_TABLE_M[version - 1],
        ErrorCorrectionLevel::Low => EC_TABLE_L[version - 1],
    }
}

fn data_codewords_capacity(version: usize, ec: ErrorCorrectionLevel) -> usize {
    let total = total_codewords_for_version(version);
    let (ec_per_block, num_blocks) = ec_params(version, ec);
    total - ec_per_block * num_blocks
}

fn byte_count_bits(version: usize) -> usize {
    if version <= 9 { 8 } else { 16 }
}

fn select_version(byte_len: usize, ec: ErrorCorrectionLevel) -> Option<usize> {
    for version in 1..=MAX_VERSION {
        let cap_bits = data_codewords_capacity(version, ec) * 8;
        let needed_bits = 4 + byte_count_bits(version) + byte_len * 8;
        if needed_bits <= cap_bits {
            return Some(version);
        }
    }
    None
}

fn build_byte_mode_codewords(bytes: &[u8], version: usize, ec: ErrorCorrectionLevel) -> Vec<u8> {
    let data_cap_bytes = data_codewords_capacity(version, ec);
    let data_cap_bits = data_cap_bytes * 8;

    let mut bits: Vec<bool> = Vec::with_capacity(data_cap_bits);
    // Mode indicator: Byte mode = 0100
    push_bits(&mut bits, 0b0100, 4);
    // Character count indicator: 8 bits (V1–9) or 16 bits (V10–20)
    push_bits(&mut bits, bytes.len() as u32, byte_count_bits(version));
    // Payload bytes
    for &b in bytes {
        push_bits(&mut bits, u32::from(b), 8);
    }
    // Terminator (up to 4 zero bits)
    let term_len = (data_cap_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, term_len);
    // Pad to byte boundary
    while !bits.len().is_multiple_of(8) {
        bits.push(false);
    }

    let mut codewords = Vec::with_capacity(data_cap_bytes);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        codewords.push(byte);
    }

    // Pad with alternating 0xEC, 0x11 codewords.
    let mut pad_toggle = false;
    while codewords.len() < data_cap_bytes {
        codewords.push(if pad_toggle { 0x11 } else { 0xEC });
        pad_toggle = !pad_toggle;
    }
    codewords
}

fn push_bits(out: &mut Vec<bool>, val: u32, len: usize) {
    for i in (0..len).rev() {
        out.push(((val >> i) & 1) != 0);
    }
}

/// Multiplies two elements in GF(256) modulo `x^8 + x^4 + x^3 + x^2 + 1` (`0x11D`).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut result = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            result ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D;
        }
        b >>= 1;
    }
    result
}

/// Computes the monic Reed-Solomon generator polynomial of degree `degree`
/// (returning coefficients of `x^{degree-1} .. x^0`, omitting the leading `1`).
fn rs_generator_poly(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    poly
}

fn rs_compute_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let ec_len = generator.len();
    let mut rem = vec![0u8; ec_len];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.copy_within(1.., 0);
        rem[ec_len - 1] = 0;
        for j in 0..ec_len {
            rem[j] ^= gf_mul(generator[j], factor);
        }
    }
    rem
}

fn add_ec_and_interleave(data: &[u8], version: usize, ec: ErrorCorrectionLevel) -> Vec<u8> {
    let total_cw = total_codewords_for_version(version);
    let (ec_per_block, num_blocks) = ec_params(version, ec);
    let total_data = total_cw - ec_per_block * num_blocks;
    debug_assert_eq!(data.len(), total_data);

    let short_block_data = total_data / num_blocks;
    let num_long_blocks = total_data % num_blocks;
    let num_short_blocks = num_blocks - num_long_blocks;
    let max_block_data = if num_long_blocks > 0 {
        short_block_data + 1
    } else {
        short_block_data
    };

    let generator = rs_generator_poly(ec_per_block);
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(num_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(num_blocks);

    let mut offset = 0;
    for i in 0..num_blocks {
        let len = if i < num_short_blocks {
            short_block_data
        } else {
            short_block_data + 1
        };
        let slice = &data[offset..offset + len];
        offset += len;
        ec_blocks.push(rs_compute_remainder(slice, &generator));
        data_blocks.push(slice);
    }

    let mut result = Vec::with_capacity(total_cw);
    // Interleave data codewords column-by-column.
    for col in 0..max_block_data {
        for block in &data_blocks {
            if col < block.len() {
                result.push(block[col]);
            }
        }
    }
    // Interleave EC codewords column-by-column.
    for col in 0..ec_per_block {
        for block in &ec_blocks {
            result.push(block[col]);
        }
    }
    debug_assert_eq!(result.len(), total_cw);
    result
}

fn set_function_module(
    modules: &mut [bool],
    is_function: &mut [bool],
    size: usize,
    x: usize,
    y: usize,
    dark: bool,
) {
    let idx = y * size + x;
    modules[idx] = dark;
    is_function[idx] = true;
}

fn draw_function_patterns(
    modules: &mut [bool],
    is_function: &mut [bool],
    size: usize,
    version: usize,
) {
    // 1. Timing patterns (row 6 and col 6).
    for i in 0..size {
        set_function_module(modules, is_function, size, 6, i, i.is_multiple_of(2));
        set_function_module(modules, is_function, size, i, 6, i.is_multiple_of(2));
    }

    // 2. Three finder patterns + 1-module white separators.
    draw_finder_pattern(modules, is_function, size, 3, 3);
    draw_finder_pattern(modules, is_function, size, size - 4, 3);
    draw_finder_pattern(modules, is_function, size, 3, size - 4);

    // 3. Alignment patterns (V2–V20).
    let centers = ALIGNMENT_CENTERS[version - 1];
    let n = centers.len();
    for (iy, &cy) in centers.iter().enumerate() {
        for (ix, &cx) in centers.iter().enumerate() {
            let overlaps_finder = (ix == 0 && iy == 0)
                || (ix == n - 1 && iy == 0)
                || (ix == 0 && iy == n - 1);
            if !overlaps_finder {
                draw_alignment_pattern(modules, is_function, size, cx, cy);
            }
        }
    }

    // 4. Reserve format information areas (values written per mask later) + dark module.
    reserve_format_bits(modules, is_function, size);

    // 5. Version information (V7–V20).
    if version >= 7 {
        draw_version_bits(modules, is_function, size, version);
    }
}

fn draw_finder_pattern(
    modules: &mut [bool],
    is_function: &mut [bool],
    size: usize,
    cx: usize,
    cy: usize,
) {
    for dy in -4isize..=4 {
        for dx in -4isize..=4 {
            let xx = cx as isize + dx;
            let yy = cy as isize + dy;
            if xx >= 0 && xx < size as isize && yy >= 0 && yy < size as isize {
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 2 && dist != 4;
                set_function_module(modules, is_function, size, xx as usize, yy as usize, dark);
            }
        }
    }
}

fn draw_alignment_pattern(
    modules: &mut [bool],
    is_function: &mut [bool],
    size: usize,
    cx: usize,
    cy: usize,
) {
    for dy in -2isize..=2 {
        for dx in -2isize..=2 {
            let dist = dx.abs().max(dy.abs());
            let dark = dist != 1;
            set_function_module(
                modules,
                is_function,
                size,
                (cx as isize + dx) as usize,
                (cy as isize + dy) as usize,
                dark,
            );
        }
    }
}

fn reserve_format_bits(modules: &mut [bool], is_function: &mut [bool], size: usize) {
    for i in 0..=5 {
        set_function_module(modules, is_function, size, 8, i, false);
    }
    set_function_module(modules, is_function, size, 8, 7, false);
    set_function_module(modules, is_function, size, 8, 8, false);
    set_function_module(modules, is_function, size, 7, 8, false);
    for i in 9..15 {
        set_function_module(modules, is_function, size, 14 - i, 8, false);
    }

    for i in 0..8 {
        set_function_module(modules, is_function, size, size - 1 - i, 8, false);
    }
    for i in 8..15 {
        set_function_module(modules, is_function, size, 8, size - 15 + i, false);
    }
    // Always-dark fixed module at (8, size - 8).
    set_function_module(modules, is_function, size, 8, size - 8, true);
}

/// Computes the 15-bit BCH(15, 5) masked format information word.
pub(crate) fn compute_format_bits(ec: ErrorCorrectionLevel, mask: u8) -> u32 {
    let data = (ec.format_bits() << 3) | u32::from(mask & 0x07);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    ((data << 10) | rem) ^ 0x5412
}

fn draw_format_bits(modules: &mut [bool], size: usize, ec: ErrorCorrectionLevel, mask: u8) {
    let bits = compute_format_bits(ec, mask);
    let bit = |i: usize| ((bits >> i) & 1) != 0;

    // Copy 1: around top-left finder
    for i in 0..=5 {
        modules[i * size + 8] = bit(i);
    }
    modules[7 * size + 8] = bit(6);
    modules[8 * size + 8] = bit(7);
    modules[8 * size + 7] = bit(8);
    for i in 9..15 {
        modules[8 * size + (14 - i)] = bit(i);
    }

    // Copy 2: top-right and bottom-left strips
    for i in 0..8 {
        modules[8 * size + (size - 1 - i)] = bit(i);
    }
    for i in 8..15 {
        modules[(size - 15 + i) * size + 8] = bit(i);
    }
    // Fixed dark module
    modules[(size - 8) * size + 8] = true;
}

/// Computes the 18-bit Golay(18, 6) version information word for versions 7–40.
pub(crate) fn compute_version_bits(version: usize) -> u32 {
    let mut rem = version as u32;
    for _ in 0..12 {
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
    }
    ((version as u32) << 12) | rem
}

fn draw_version_bits(
    modules: &mut [bool],
    is_function: &mut [bool],
    size: usize,
    version: usize,
) {
    let bits = compute_version_bits(version);
    for i in 0..18 {
        let dark = ((bits >> i) & 1) != 0;
        let a = size - 11 + (i % 3);
        let b = i / 3;
        set_function_module(modules, is_function, size, a, b, dark);
        set_function_module(modules, is_function, size, b, a, dark);
    }
}

fn draw_codewords(modules: &mut [bool], is_function: &[bool], size: usize, codewords: &[u8]) {
    let total_bits = codewords.len() * 8;
    let mut bit_idx = 0usize;
    let mut upward = true;
    let mut right = (size - 1) as isize;

    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in 0..2 {
                let x = (right - dx) as usize;
                let idx = y * size + x;
                if !is_function[idx] {
                    let dark = if bit_idx < total_bits {
                        ((codewords[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) != 0
                    } else {
                        false
                    };
                    modules[idx] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
}

fn mask_predicate(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (x + y).is_multiple_of(3),
        4 => ((y / 2) + (x / 3)).is_multiple_of(2),
        5 => ((x * y) % 2) + ((x * y) % 3) == 0,
        6 => (((x * y) % 2) + ((x * y) % 3)).is_multiple_of(2),
        7 => (((x + y) % 2) + ((x * y) % 3)).is_multiple_of(2),
        _ => false,
    }
}

fn apply_mask(modules: &mut [bool], is_function: &[bool], size: usize, mask: u8) {
    for y in 0..size {
        for x in 0..size {
            let idx = y * size + x;
            if !is_function[idx] && mask_predicate(mask, x, y) {
                modules[idx] = !modules[idx];
            }
        }
    }
}

/// Evaluates ISO/IEC 18004 Section 7.8.3.1 4-rule mask penalty score.
fn compute_penalty(modules: &[bool], size: usize) -> u32 {
    let mut penalty = 0u32;

    // Rule 1 & Rule 3 along rows.
    for y in 0..size {
        let row = &modules[y * size..(y + 1) * size];
        penalty += line_run_and_finder_penalty(row.iter().copied());
    }
    // Rule 1 & Rule 3 along columns.
    for x in 0..size {
        penalty += line_run_and_finder_penalty((0..size).map(|y| modules[y * size + x]));
    }

    // Rule 2: 2×2 blocks of identical color (+3 each).
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let c = modules[y * size + x];
            if c == modules[y * size + x + 1]
                && c == modules[(y + 1) * size + x]
                && c == modules[(y + 1) * size + x + 1]
            {
                penalty += 3;
            }
        }
    }

    // Rule 4: balance of dark vs light modules.
    let dark = modules.iter().filter(|&&m| m).count() as i64;
    let total = (size * size) as i64;
    let k = ((dark * 20 - total * 10).abs() / total) as u32;
    penalty += k * 10;

    penalty
}

fn line_run_and_finder_penalty(iter: impl Iterator<Item = bool>) -> u32 {
    let mut penalty = 0u32;
    let mut prev: Option<bool> = None;
    let mut run_len = 0u32;
    let mut window: u32 = 0;
    let mut count = 0usize;

    for dark in iter {
        if prev == Some(dark) {
            run_len += 1;
            if run_len == 5 {
                penalty += 3;
            } else if run_len > 5 {
                penalty += 1;
            }
        } else {
            prev = Some(dark);
            run_len = 1;
        }

        // Track sliding 11-bit window for Rule 3 (`10111010000` or `00001011101`).
        window = ((window << 1) | u32::from(dark)) & 0x7FF;
        count += 1;
        if count >= 11 && (window == 0b10111010000 || window == 0b00001011101) {
            penalty += 40;
        }
    }

    penalty
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies that our geometry formula matches the actual unreserved module count
    /// for EVERY version 1..=20.
    #[test]
    fn geometry_and_ec_tables_match_across_all_20_versions() {
        for version in 1..=MAX_VERSION {
            let size = version * 4 + 17;
            let mut mods = vec![false; size * size];
            let mut is_fn = vec![false; size * size];
            draw_function_patterns(&mut mods, &mut is_fn, size, version);

            let free_bits = is_fn.iter().filter(|&&f| !f).count();
            let total_cw = total_codewords_for_version(version);
            assert_eq!(
                free_bits / 8,
                total_cw,
                "free_bits/8 mismatch for version {version}"
            );

            // Check both EC-M and EC-L tables yield valid positive data capacities.
            let m_cap = data_codewords_capacity(version, ErrorCorrectionLevel::Medium);
            let l_cap = data_codewords_capacity(version, ErrorCorrectionLevel::Low);
            assert!(m_cap > 0 && l_cap > m_cap, "invalid capacity for V{version}");
        }
    }

    #[test]
    fn encodes_finder_timing_and_format_patterns_correctly() {
        let qr = QrCode::encode("https://example.com").expect("encode example.com");
        assert_eq!(qr.version(), 2); // 19 bytes > V1-M (14 bytes), fits V2-M (26 bytes)
        assert_eq!(qr.size, 25);

        // Verify all 3 finder patterns (7x7 outer ring dark, 5x5 ring light, 3x3 center dark).
        for (ox, oy) in [(0, 0), (qr.size - 7, 0), (0, qr.size - 7)] {
            for dy in 0..7 {
                for dx in 0..7 {
                    let on_outer = dx == 0 || dx == 6 || dy == 0 || dy == 6;
                    let on_inner = (2..=4).contains(&dx) && (2..=4).contains(&dy);
                    let expected = on_outer || on_inner;
                    assert_eq!(
                        qr.get(ox + dx, oy + dy),
                        expected,
                        "finder mismatch at ({}, {})",
                        ox + dx,
                        oy + dy
                    );
                }
            }
        }

        // Verify timing patterns along row 6 and col 6 between separators.
        for i in 8..(qr.size - 8) {
            let expected = i.is_multiple_of(2);
            assert_eq!(qr.get(i, 6), expected, "horizontal timing mismatch at x={i}");
            assert_eq!(qr.get(6, i), expected, "vertical timing mismatch at y={i}");
        }

        // Verify always-dark module at (8, size - 8).
        assert!(qr.get(8, qr.size - 8));

        // Verify format bits copy 1 matches copy 2 bit-for-bit.
        let mut copy1 = 0u32;
        for i in 0..=5 {
            copy1 |= u32::from(qr.get(8, i)) << i;
        }
        copy1 |= u32::from(qr.get(8, 7)) << 6;
        copy1 |= u32::from(qr.get(8, 8)) << 7;
        copy1 |= u32::from(qr.get(7, 8)) << 8;
        for i in 9..15 {
            copy1 |= u32::from(qr.get(14 - i, 8)) << i;
        }

        let mut copy2 = 0u32;
        for i in 0..8 {
            copy2 |= u32::from(qr.get(qr.size - 1 - i, 8)) << i;
        }
        for i in 8..15 {
            copy2 |= u32::from(qr.get(8, qr.size - 15 + i)) << i;
        }
        assert_eq!(copy1, copy2, "format info copies must match");
    }

    #[test]
    fn golay_version_info_matches_iso_annex_d() {
        // ISO/IEC 18004 Annex D known version bitstrings:
        assert_eq!(compute_version_bits(7), 0x07C94);
        assert_eq!(compute_version_bits(10), 0x0A4D3);
        assert_eq!(compute_version_bits(20), 0x149A6);
    }

    #[test]
    fn round_trip_unmask_and_decode_verifies_payload_and_rs_syndromes() {
        let test_cases = [
            "",
            "Hello",
            "https://servo.org/",
            "https://browserbench.org/Speedometer3.1/?iterationCount=10&suite=TodoMVC",
            &format!("https://example.com/path/{}", "a".repeat(160)), // V9-M / V10-M boundary
            &format!("https://example.com/long/{}", "x".repeat(720)), // triggers EC-L fallback
        ];

        for &payload in &test_cases {
            let qr = QrCode::encode(payload).expect("encode payload");
            let version = qr.version();
            let size = qr.size;
            assert!((1..=MAX_VERSION).contains(&version));

            // Read format info copy 1.
            let mut fmt_bits = 0u32;
            for i in 0..=5 {
                fmt_bits |= u32::from(qr.get(8, i)) << i;
            }
            fmt_bits |= u32::from(qr.get(8, 7)) << 6;
            fmt_bits |= u32::from(qr.get(8, 8)) << 7;
            fmt_bits |= u32::from(qr.get(7, 8)) << 8;
            for i in 9..15 {
                fmt_bits |= u32::from(qr.get(14 - i, 8)) << i;
            }

            // Unmask format info and verify BCH remainder is zero.
            let unmasked_fmt = fmt_bits ^ 0x5412;
            let ec_bits = (unmasked_fmt >> 13) & 0b11;
            let mask = ((unmasked_fmt >> 10) & 0b111) as u8;
            let ec = match ec_bits {
                0b00 => ErrorCorrectionLevel::Medium,
                0b01 => ErrorCorrectionLevel::Low,
                other => panic!("unexpected EC indicator bits {other:#b}"),
            };
            assert_eq!(compute_format_bits(ec, mask), fmt_bits);

            // Recompute function mask and unmask data modules.
            let mut dummy = vec![false; size * size];
            let mut is_fn = vec![false; size * size];
            draw_function_patterns(&mut dummy, &mut is_fn, size, version);

            let mut unmasked = qr.modules.clone();
            apply_mask(&mut unmasked, &is_fn, size, mask);

            // Read zigzag bits back into codewords.
            let total_cw = total_codewords_for_version(version);
            let mut raw_cw = vec![0u8; total_cw];
            let mut bit_idx = 0usize;
            let mut upward = true;
            let mut right = (size - 1) as isize;
            while right >= 1 {
                if right == 6 {
                    right -= 1;
                }
                for step in 0..size {
                    let y = if upward { size - 1 - step } else { step };
                    for dx in 0..2 {
                        let x = (right - dx) as usize;
                        let idx = y * size + x;
                        if !is_fn[idx] {
                            if bit_idx < total_cw * 8 && unmasked[idx] {
                                raw_cw[bit_idx >> 3] |= 1 << (7 - (bit_idx & 7));
                            }
                            bit_idx += 1;
                        }
                    }
                }
                upward = !upward;
                right -= 2;
            }

            // De-interleave data & EC blocks and verify RS remainder == 0 on every block.
            let (ec_per_block, num_blocks) = ec_params(version, ec);
            let total_data = total_cw - ec_per_block * num_blocks;
            let short_len = total_data / num_blocks;
            let num_long = total_data % num_blocks;
            let num_short = num_blocks - num_long;
            let max_len = if num_long > 0 { short_len + 1 } else { short_len };

            let mut data_blocks: Vec<Vec<u8>> = (0..num_blocks)
                .map(|i| Vec::with_capacity(if i < num_short { short_len } else { short_len + 1 }))
                .collect();
            let mut pos = 0usize;
            for col in 0..max_len {
                for (b_idx, blk) in data_blocks.iter_mut().enumerate() {
                    let target_len = if b_idx < num_short { short_len } else { short_len + 1 };
                    if col < target_len {
                        blk.push(raw_cw[pos]);
                        pos += 1;
                    }
                }
            }
            let mut ec_blocks: Vec<Vec<u8>> = (0..num_blocks)
                .map(|_| Vec::with_capacity(ec_per_block))
                .collect();
            for _ in 0..ec_per_block {
                for blk in &mut ec_blocks {
                    blk.push(raw_cw[pos]);
                    pos += 1;
                }
            }

            let generator = rs_generator_poly(ec_per_block);
            let mut flat_data = Vec::with_capacity(total_data);
            for (d_blk, e_blk) in data_blocks.iter().zip(ec_blocks.iter()) {
                assert_eq!(rs_compute_remainder(d_blk, &generator), *e_blk);
                flat_data.extend_from_slice(d_blk);
            }

            // Decode Byte-mode header & payload back to exact original UTF-8 string.
            let mode = flat_data[0] >> 4;
            assert_eq!(mode, 0b0100, "expected Byte mode indicator");
            let (decoded_len, payload_bit_start) = if version <= 9 {
                let len = (((flat_data[0] & 0x0F) as usize) << 4) | ((flat_data[1] >> 4) as usize);
                (len, 12usize)
            } else {
                let len = (((flat_data[0] & 0x0F) as usize) << 12)
                    | ((flat_data[1] as usize) << 4)
                    | ((flat_data[2] >> 4) as usize);
                (len, 20usize)
            };
            assert_eq!(decoded_len, payload.len());

            let mut decoded_bytes = Vec::with_capacity(decoded_len);
            for i in 0..decoded_len {
                let b_pos = payload_bit_start + i * 8;
                let hi = flat_data[b_pos >> 3] << 4;
                let lo = flat_data[(b_pos >> 3) + 1] >> 4;
                decoded_bytes.push(hi | lo);
            }
            assert_eq!(decoded_bytes, payload.as_bytes());
        }
    }

    #[test]
    fn encodes_versions_1_through_10_and_rejects_oversized_input() {
        // Test progressively longer inputs hitting versions 1 through 10+.
        for len in [5, 20, 35, 55, 75, 95, 115, 140, 170, 200, 350, 700, 858] {
            let input = "a".repeat(len);
            let qr = QrCode::encode(&input).unwrap_or_else(|e| panic!("failed len {len}: {e}"));
            assert!(qr.size >= 21 && qr.size <= 97);
        }
        let too_long = "a".repeat(MAX_QR_BYTES + 1);
        assert!(QrCode::encode(&too_long).is_err());
    }

    #[test]
    fn exports_valid_png_and_paints_in_egui() {
        let qr = QrCode::encode("https://astralis.dev").expect("encode");
        let png = qr.to_png_bytes(6, 4).expect("png bytes");
        assert!(png.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));
        let decoded = image::load_from_memory(&png).expect("decode generated PNG");
        let expected_dim = (qr.size as u32 + 8) * 6;
        assert_eq!(decoded.width(), expected_dim);
        assert_eq!(decoded.height(), expected_dim);

        let ctx = egui::Context::default();
        let out = ctx.run_ui(egui::RawInput::default(), |ui| {
            let rect = Rect::from_min_size(pos2(10.0, 10.0), egui::vec2(200.0, 200.0));
            qr.paint(ui.painter(), rect, Color32::BLACK, Color32::WHITE);
        });
        assert!(!out.shapes.is_empty());
    }
}

//! Pure-Rust Baseline 4:4:4 JPEG encoder ported from `backend/windows-agent/tiny_jpeg.hpp`.
//! Zero external crate dependencies, fast AA&N 8x8 FDCT, unit-testable on Linux.

use std::sync::OnceLock;

const ZIGZAG: [usize; 64] = [
    0, 1, 5, 6, 14, 15, 27, 28, 2, 4, 7, 13, 16, 26, 29, 42, 3, 8, 12, 17, 25, 30, 41, 43, 9, 11,
    18, 24, 31, 40, 44, 53, 10, 19, 23, 32, 39, 45, 52, 54, 20, 22, 33, 38, 46, 51, 55, 60, 21,
    34, 37, 47, 50, 56, 59, 61, 35, 36, 48, 49, 57, 58, 62, 63,
];

const STD_LUM_QUANT: [i32; 64] = [
    16, 11, 10, 16, 24, 40, 51, 61, 12, 12, 14, 19, 26, 58, 60, 55, 14, 13, 16, 24, 40, 57, 69,
    56, 14, 17, 22, 29, 51, 87, 80, 62, 18, 22, 37, 56, 68, 109, 103, 77, 24, 35, 55, 64, 81, 104,
    113, 92, 49, 64, 78, 87, 103, 121, 120, 101, 72, 92, 95, 98, 112, 100, 103, 99,
];

const STD_CHR_QUANT: [i32; 64] = [
    17, 18, 24, 47, 99, 99, 99, 99, 18, 21, 26, 66, 99, 99, 99, 99, 24, 26, 56, 99, 99, 99, 99,
    99, 47, 66, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
    99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99, 99,
];

const DC_LUM_BITS: [u8; 16] = [0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0];
const DC_LUM_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];
const DC_CHR_BITS: [u8; 16] = [0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0];
const DC_CHR_VALS: [u8; 12] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11];

const AC_LUM_BITS: [u8; 16] = [0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125];
const AC_LUM_VALS: [u8; 162] = [
    0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
    0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xa1, 0x08, 0x23, 0x42, 0xb1, 0xc1, 0x15, 0x52, 0xd1, 0xf0,
    0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0a, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x25, 0x26, 0x27, 0x28,
    0x29, 0x2a, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
    0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
    0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
    0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
    0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3, 0xc4, 0xc5,
    0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xe1, 0xe2,
    0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];

const AC_CHR_BITS: [u8; 16] = [0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119];
const AC_CHR_VALS: [u8; 162] = [
    0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
    0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xa1, 0xb1, 0xc1, 0x09, 0x23, 0x33, 0x52, 0xf0,
    0x15, 0x62, 0x72, 0xd1, 0x0a, 0x16, 0x24, 0x34, 0xe1, 0x25, 0xf1, 0x17, 0x18, 0x19, 0x1a, 0x26,
    0x27, 0x28, 0x29, 0x2a, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x49, 0x4a, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
    0x88, 0x89, 0x8a, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0xa2, 0xa3, 0xa4, 0xa5,
    0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xc2, 0xc3,
    0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda,
    0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8,
    0xf9, 0xfa,
];

#[derive(Clone, Copy, Default)]
struct HuffCode {
    code: u16,
    bits: u8,
}

struct StaticHuffTables {
    dc_y: [HuffCode; 256],
    ac_y: [HuffCode; 256],
    dc_uv: [HuffCode; 256],
    ac_uv: [HuffCode; 256],
}

fn build_huff_table(bits: &[u8; 16], vals: &[u8]) -> [HuffCode; 256] {
    let mut table = [HuffCode::default(); 256];
    let mut code: u16 = 0;
    let mut idx = 0usize;
    for (len_idx, &count) in bits.iter().enumerate() {
        let len = (len_idx + 1) as u8;
        for _ in 0..count {
            if idx >= vals.len() {
                break;
            }
            let sym = vals[idx] as usize;
            idx += 1;
            table[sym] = HuffCode { code, bits: len };
            code = code.wrapping_add(1);
        }
        code <<= 1;
    }
    table
}

fn huff_tables() -> &'static StaticHuffTables {
    static TABLES: OnceLock<StaticHuffTables> = OnceLock::new();
    TABLES.get_or_init(|| StaticHuffTables {
        dc_y: build_huff_table(&DC_LUM_BITS, &DC_LUM_VALS),
        ac_y: build_huff_table(&AC_LUM_BITS, &AC_LUM_VALS),
        dc_uv: build_huff_table(&DC_CHR_BITS, &DC_CHR_VALS),
        ac_uv: build_huff_table(&AC_CHR_BITS, &AC_CHR_VALS),
    })
}

struct BitWriter<'a> {
    out: &'a mut Vec<u8>,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitWriter<'a> {
    fn new(out: &'a mut Vec<u8>) -> Self {
        Self {
            out,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn write_bits(&mut self, code: u32, size: u8) {
        if size == 0 {
            return;
        }
        self.bit_buf = (self.bit_buf << size) | (code & ((1u32 << size) - 1));
        self.bit_count += size;
        while self.bit_count >= 8 {
            self.bit_count -= 8;
            let b = ((self.bit_buf >> self.bit_count) & 0xFF) as u8;
            self.out.push(b);
            if b == 0xFF {
                self.out.push(0x00);
            }
        }
    }

    fn flush(&mut self) {
        if self.bit_count > 0 {
            let pad = 8 - self.bit_count;
            self.write_bits((1u32 << pad) - 1, pad);
        }
    }
}

fn fdct8x8(data: &mut [f32; 64], fdtbl: &[f32; 64]) -> [i32; 64] {
    const A1: f32 = 0.707_106_77;
    const A2: f32 = 0.541_196_1;
    const A3: f32 = 0.707_106_77;
    const A4: f32 = 1.306_563;
    const A5: f32 = 0.382_683_43;

    for row in 0..8 {
        let base = row * 8;
        let t0 = data[base] + data[base + 7];
        let t7 = data[base] - data[base + 7];
        let t1 = data[base + 1] + data[base + 6];
        let t6 = data[base + 1] - data[base + 6];
        let t2 = data[base + 2] + data[base + 5];
        let t5 = data[base + 2] - data[base + 5];
        let t3 = data[base + 3] + data[base + 4];
        let t4 = data[base + 3] - data[base + 4];

        let t10 = t0 + t3;
        let t13 = t0 - t3;
        let t11 = t1 + t2;
        let t12 = t1 - t2;

        data[base] = t10 + t11;
        data[base + 4] = t10 - t11;
        let z1 = (t12 + t13) * A1;
        data[base + 2] = t13 + z1;
        data[base + 6] = t13 - z1;

        let u10 = t4 + t5;
        let u11 = t5 + t6;
        let u12 = t6 + t7;
        let z5 = (u10 - u12) * A5;
        let z2 = A2 * u10 + z5;
        let z4 = A4 * u12 + z5;
        let z3 = u11 * A3;
        let z11 = t7 + z3;
        let z13 = t7 - z3;
        data[base + 5] = z13 + z2;
        data[base + 3] = z13 - z2;
        data[base + 1] = z11 + z4;
        data[base + 7] = z11 - z4;
    }

    for col in 0..8 {
        let t0 = data[col] + data[col + 56];
        let t7 = data[col] - data[col + 56];
        let t1 = data[col + 8] + data[col + 48];
        let t6 = data[col + 8] - data[col + 48];
        let t2 = data[col + 16] + data[col + 40];
        let t5 = data[col + 16] - data[col + 40];
        let t3 = data[col + 24] + data[col + 32];
        let t4 = data[col + 24] - data[col + 32];

        let t10 = t0 + t3;
        let t13 = t0 - t3;
        let t11 = t1 + t2;
        let t12 = t1 - t2;

        data[col] = t10 + t11;
        data[col + 32] = t10 - t11;
        let z1 = (t12 + t13) * A1;
        data[col + 16] = t13 + z1;
        data[col + 48] = t13 - z1;

        let u10 = t4 + t5;
        let u11 = t5 + t6;
        let u12 = t6 + t7;
        let z5 = (u10 - u12) * A5;
        let z2 = A2 * u10 + z5;
        let z4 = A4 * u12 + z5;
        let z3 = u11 * A3;
        let z11 = t7 + z3;
        let z13 = t7 - z3;
        data[col + 40] = z13 + z2;
        data[col + 24] = z13 - z2;
        data[col + 8] = z11 + z4;
        data[col + 56] = z11 - z4;
    }

    let mut out = [0i32; 64];
    for i in 0..64 {
        let v = data[i] * fdtbl[i];
        out[ZIGZAG[i]] = if v >= 0.0 { (v + 0.5) as i32 } else { (v - 0.5) as i32 };
    }
    out
}

fn mag_bits(val: i32) -> (u32, u8) {
    let abs_val = val.unsigned_abs();
    let len = (32 - abs_val.leading_zeros()) as u8;
    let code = if val < 0 {
        ((1u32 << len) - 1) - abs_val
    } else {
        abs_val
    };
    (code, len)
}

fn encode_du(
    bw: &mut BitWriter<'_>,
    data: &mut [f32; 64],
    fdtbl: &[f32; 64],
    prev_dc: i32,
    dc_huff: &[HuffCode; 256],
    ac_huff: &[HuffCode; 256],
) -> i32 {
    let du = fdct8x8(data, fdtbl);
    let diff = (du[0] - prev_dc).clamp(-2047, 2047);
    if diff == 0 {
        bw.write_bits(u32::from(dc_huff[0].code), dc_huff[0].bits);
    } else {
        let (c, l) = mag_bits(diff);
        bw.write_bits(u32::from(dc_huff[l as usize].code), dc_huff[l as usize].bits);
        bw.write_bits(c, l);
    }

    let mut end0 = 63usize;
    while end0 > 0 && du[end0] == 0 {
        end0 -= 1;
    }
    if end0 == 0 {
        bw.write_bits(u32::from(ac_huff[0].code), ac_huff[0].bits);
        return du[0];
    }

    let mut i = 1usize;
    while i <= end0 {
        let start_zero = i;
        while i <= end0 && du[i] == 0 {
            i += 1;
        }
        let mut nr_zero = i - start_zero;
        while nr_zero >= 16 {
            bw.write_bits(u32::from(ac_huff[0xF0].code), ac_huff[0xF0].bits);
            nr_zero -= 16;
        }
        let ac_val = du[i].clamp(-1023, 1023);
        let (c, l) = mag_bits(ac_val);
        let sym = ((nr_zero as u8) << 4) | l;
        bw.write_bits(
            u32::from(ac_huff[sym as usize].code),
            ac_huff[sym as usize].bits,
        );
        bw.write_bits(c, l);
        i += 1;
    }

    if end0 != 63 {
        bw.write_bits(u32::from(ac_huff[0].code), ac_huff[0].bits);
    }
    du[0]
}

fn write_marker(out: &mut Vec<u8>, m: u16) {
    out.push((m >> 8) as u8);
    out.push((m & 0xFF) as u8);
}

fn write_dht(out: &mut Vec<u8>, info: u8, bits: &[u8; 16], vals: &[u8]) {
    write_marker(out, 0xFFC4);
    let len = (2 + 1 + 16 + vals.len()) as u16;
    out.push((len >> 8) as u8);
    out.push((len & 0xFF) as u8);
    out.push(info);
    out.extend_from_slice(bits);
    out.extend_from_slice(vals);
}

/// Encodes a BGRA/RGBA/RGB pixel buffer into a baseline JFIF JPEG stream.
#[allow(clippy::too_many_arguments)]
pub fn encode_pixels_to_jpeg(
    pixels: &[u8],
    width: usize,
    height: usize,
    stride_bytes: usize,
    bytes_per_pixel: usize,
    is_bgr: bool,
    flip_vertical: bool,
    quality: u8,
) -> Option<Vec<u8>> {
    if width == 0
        || height == 0
        || width > 65535
        || height > 65535
        || !(3..=8).contains(&bytes_per_pixel)
    {
        return None;
    }
    let min_stride = width.checked_mul(bytes_per_pixel)?;
    if stride_bytes < min_stride {
        return None;
    }
    let needed = (height - 1)
        .checked_mul(stride_bytes)?
        .checked_add(min_stride)?;
    if pixels.len() < needed {
        return None;
    }

    let q = i32::from(quality.clamp(1, 100));
    let scale = if q < 50 { 5000 / q } else { 200 - q * 2 };

    let mut lum_q = [0u8; 64];
    let mut chr_q = [0u8; 64];
    for i in 0..64 {
        let lq = ((STD_LUM_QUANT[i] * scale + 50) / 100).clamp(1, 255) as u8;
        let cq = ((STD_CHR_QUANT[i] * scale + 50) / 100).clamp(1, 255) as u8;
        lum_q[ZIGZAG[i]] = lq;
        chr_q[ZIGZAG[i]] = cq;
    }

    const AANSF: [f32; 8] = [
        1.0,
        1.387_039_9,
        1.306_563,
        1.175_875_6,
        1.0,
        0.785_694_96,
        0.541_196_1,
        0.275_899_38,
    ];
    let mut fdtbl_y = [0.0f32; 64];
    let mut fdtbl_uv = [0.0f32; 64];
    for (r, &ar) in AANSF.iter().enumerate() {
        for (c, &ac) in AANSF.iter().enumerate() {
            let k = r * 8 + c;
            let denom = 8.0 * ar * ac;
            fdtbl_y[k] = 1.0 / (f32::from(lum_q[ZIGZAG[k]]) * denom);
            fdtbl_uv[k] = 1.0 / (f32::from(chr_q[ZIGZAG[k]]) * denom);
        }
    }

    let mut out = Vec::with_capacity((width * height) / 6 + 1024);
    write_marker(&mut out, 0xFFD8);
    write_marker(&mut out, 0xFFE0);
    out.extend_from_slice(&[0, 16, b'J', b'F', b'I', b'F', 0, 1, 1, 0, 0, 1, 0, 1, 0, 0]);

    write_marker(&mut out, 0xFFDB);
    out.extend_from_slice(&[0, 67, 0]);
    out.extend_from_slice(&lum_q);
    write_marker(&mut out, 0xFFDB);
    out.extend_from_slice(&[0, 67, 1]);
    out.extend_from_slice(&chr_q);

    write_marker(&mut out, 0xFFC0);
    out.extend_from_slice(&[
        0,
        17,
        8,
        (height >> 8) as u8,
        (height & 0xFF) as u8,
        (width >> 8) as u8,
        (width & 0xFF) as u8,
        3,
        1,
        0x11,
        0,
        2,
        0x11,
        1,
        3,
        0x11,
        1,
    ]);

    write_dht(&mut out, 0x00, &DC_LUM_BITS, &DC_LUM_VALS);
    write_dht(&mut out, 0x10, &AC_LUM_BITS, &AC_LUM_VALS);
    write_dht(&mut out, 0x01, &DC_CHR_BITS, &DC_CHR_VALS);
    write_dht(&mut out, 0x11, &AC_CHR_BITS, &AC_CHR_VALS);

    write_marker(&mut out, 0xFFDA);
    out.extend_from_slice(&[0, 12, 3, 1, 0x00, 2, 0x11, 3, 0x11, 0, 63, 0]);

    let huff = huff_tables();
    let mut bw = BitWriter::new(&mut out);
    let (mut prev_y, mut prev_cb, mut prev_cr) = (0i32, 0i32, 0i32);
    let mut y_blk = [0.0f32; 64];
    let mut cb_blk = [0.0f32; 64];
    let mut cr_blk = [0.0f32; 64];

    for by in (0..height).step_by(8) {
        for bx in (0..width).step_by(8) {
            for row in 0..8 {
                let py = (by + row).min(height - 1);
                let src_y = if flip_vertical { height - 1 - py } else { py };
                let line_off = src_y * stride_bytes;
                for col in 0..8 {
                    let px = (bx + col).min(width - 1);
                    let pix_off = line_off + px * bytes_per_pixel;
                    let r = f32::from(if is_bgr {
                        pixels[pix_off + 2]
                    } else {
                        pixels[pix_off]
                    });
                    let g = f32::from(pixels[pix_off + 1]);
                    let b = f32::from(if is_bgr {
                        pixels[pix_off]
                    } else {
                        pixels[pix_off + 2]
                    });
                    let idx = (row << 3) + col;
                    y_blk[idx] = (0.299 * r + 0.587 * g + 0.114 * b) - 128.0;
                    cb_blk[idx] = -0.16874 * r - 0.33126 * g + 0.5 * b;
                    cr_blk[idx] = 0.5 * r - 0.41869 * g - 0.08131 * b;
                }
            }
            prev_y = encode_du(&mut bw, &mut y_blk, &fdtbl_y, prev_y, &huff.dc_y, &huff.ac_y);
            prev_cb = encode_du(
                &mut bw,
                &mut cb_blk,
                &fdtbl_uv,
                prev_cb,
                &huff.dc_uv,
                &huff.ac_uv,
            );
            prev_cr = encode_du(
                &mut bw,
                &mut cr_blk,
                &fdtbl_uv,
                prev_cr,
                &huff.dc_uv,
                &huff.ac_uv,
            );
        }
    }

    bw.flush();
    write_marker(&mut out, 0xFFD9);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_jfif_soi_and_eoi() {
        let w = 16;
        let h = 16;
        let mut bgra = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let off = (y * w + x) * 4;
                bgra[off] = (x * 16) as u8;
                bgra[off + 1] = (y * 16) as u8;
                bgra[off + 2] = 0x80;
                bgra[off + 3] = 0xFF;
            }
        }
        let jpeg = encode_pixels_to_jpeg(&bgra, w, h, w * 4, 4, true, false, 75).unwrap();
        assert_eq!(&jpeg[0..2], &[0xFF, 0xD8]);
        assert_eq!(&jpeg[jpeg.len() - 2..], &[0xFF, 0xD9]);
        assert!(jpeg.len() > 200);
    }
}

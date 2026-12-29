// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include <cstdint>
#include <cstring>
#include <vector>

namespace vitrine_posix_jpeg {

static const uint8_t kZigZag[64] = {
   0,  1,  5,  6, 14, 15, 27, 28,
   2,  4,  7, 13, 16, 26, 29, 42,
   3,  8, 12, 17, 25, 30, 41, 43,
   9, 11, 18, 24, 31, 40, 44, 53,
  10, 19, 23, 32, 39, 45, 52, 54,
  20, 22, 33, 38, 46, 51, 55, 60,
  21, 34, 37, 47, 50, 56, 59, 61,
  35, 36, 48, 49, 57, 58, 62, 63
};

static const uint8_t kStdLumQuant[64] = {
  16, 11, 10, 16, 24, 40, 51, 61,
  12, 12, 14, 19, 26, 58, 60, 55,
  14, 13, 16, 24, 40, 57, 69, 56,
  14, 17, 22, 29, 51, 87, 80, 62,
  18, 22, 37, 56, 68,109,103, 77,
  24, 35, 55, 64, 81,104,113, 92,
  49, 64, 78, 87,103,121,120,101,
  72, 92, 95, 98,112,100,103, 99
};

static const uint8_t kStdChrQuant[64] = {
  17, 18, 24, 47, 99, 99, 99, 99,
  18, 21, 26, 66, 99, 99, 99, 99,
  24, 26, 56, 99, 99, 99, 99, 99,
  47, 66, 99, 99, 99, 99, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99,
  99, 99, 99, 99, 99, 99, 99, 99
};

static const uint8_t kDcLumBits[16] = { 0,1,5,1,1,1,1,1,1,0,0,0,0,0,0,0 };
static const uint8_t kDcLumVals[12] = { 0,1,2,3,4,5,6,7,8,9,10,11 };
static const uint8_t kDcChrBits[16] = { 0,3,1,1,1,1,1,1,1,1,1,0,0,0,0,0 };
static const uint8_t kDcChrVals[12] = { 0,1,2,3,4,5,6,7,8,9,10,11 };

static const uint8_t kAcLumBits[16] = { 0,2,1,3,3,2,4,3,5,5,4,4,0,0,1,125 };
static const uint8_t kAcLumVals[162] = {
  0x01,0x02,0x03,0x00,0x04,0x11,0x05,0x12,0x21,0x31,0x41,0x06,0x13,0x51,0x61,0x07,
  0x22,0x71,0x14,0x32,0x81,0x91,0xa1,0x08,0x23,0x42,0xb1,0xc1,0x15,0x52,0xd1,0xf0,
  0x24,0x33,0x62,0x72,0x82,0x09,0x0a,0x16,0x17,0x18,0x19,0x1a,0x25,0x26,0x27,0x28,
  0x29,0x2a,0x34,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,0x49,
  0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,0x69,
  0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x83,0x84,0x85,0x86,0x87,0x88,0x89,
  0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,0xa6,0xa7,
  0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,0xc4,0xc5,
  0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,0xe1,0xe2,
  0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf1,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,
  0xf9,0xfa
};

static const uint8_t kAcChrBits[16] = { 0,2,1,2,4,4,3,4,7,5,4,4,0,1,2,119 };
static const uint8_t kAcChrVals[162] = {
  0x00,0x01,0x02,0x03,0x11,0x04,0x05,0x21,0x31,0x06,0x12,0x41,0x51,0x07,0x61,0x71,
  0x13,0x22,0x32,0x81,0x08,0x14,0x42,0x91,0xa1,0xb1,0xc1,0x09,0x23,0x33,0x52,0xf0,
  0x15,0x62,0x72,0xd1,0x0a,0x16,0x24,0x34,0xe1,0x25,0xf1,0x17,0x18,0x19,0x1a,0x26,
  0x27,0x28,0x29,0x2a,0x35,0x36,0x37,0x38,0x39,0x3a,0x43,0x44,0x45,0x46,0x47,0x48,
  0x49,0x4a,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5a,0x63,0x64,0x65,0x66,0x67,0x68,
  0x69,0x6a,0x73,0x74,0x75,0x76,0x77,0x78,0x79,0x7a,0x82,0x83,0x84,0x85,0x86,0x87,
  0x88,0x89,0x8a,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0xa2,0xa3,0xa4,0xa5,
  0xa6,0xa7,0xa8,0xa9,0xaa,0xb2,0xb3,0xb4,0xb5,0xb6,0xb7,0xb8,0xb9,0xba,0xc2,0xc3,
  0xc4,0xc5,0xc6,0xc7,0xc8,0xc9,0xca,0xd2,0xd3,0xd4,0xd5,0xd6,0xd7,0xd8,0xd9,0xda,
  0xe2,0xe3,0xe4,0xe5,0xe6,0xe7,0xe8,0xe9,0xea,0xf2,0xf3,0xf4,0xf5,0xf6,0xf7,0xf8,
  0xf9,0xfa
};

struct HuffCode {
  uint16_t code;
  uint8_t bits;
};

struct BitWriter {
  std::vector<uint8_t>& out;
  uint32_t bitBuf = 0;
  int bitCount = 0;

  explicit BitWriter(std::vector<uint8_t>& o) : out(o) {}

  void writeBits(uint32_t code, int size) {
    bitBuf = (bitBuf << size) | (code & ((1u << size) - 1u));
    bitCount += size;
    while (bitCount >= 8) {
      bitCount -= 8;
      uint8_t byteVal = static_cast<uint8_t>((bitBuf >> bitCount) & 0xFF);
      out.push_back(byteVal);
      if (byteVal == 0xFF) out.push_back(0x00);
    }
  }

  void flush() {
    if (bitCount > 0) {
      int pad = 8 - bitCount;
      writeBits((1u << pad) - 1u, pad);
    }
  }
};

inline void buildHuffTable(const uint8_t* bits, const uint8_t* vals, int numVals, HuffCode* table) {
  std::memset(table, 0, sizeof(HuffCode) * 256);
  uint16_t code = 0;
  int idx = 0;
  for (int len = 1; len <= 16; ++len) {
    int count = bits[len - 1];
    for (int j = 0; j < count && idx < numVals; ++j) {
      uint8_t sym = vals[idx++];
      table[sym].code = code++;
      table[sym].bits = static_cast<uint8_t>(len);
    }
    code <<= 1;
  }
}

inline void fdct8x8(float* data, const float* fdtbl, int* outQuant) {
  static const float kA1 = 0.707106781f;
  static const float kA2 = 0.541196100f;
  static const float kA3 = 0.707106781f;
  static const float kA4 = 1.306562965f;
  static const float kA5 = 0.382683433f;

  float* p = data;
  for (int i = 0; i < 8; ++i, p += 8) {
    float t0 = p[0] + p[7], t7 = p[0] - p[7];
    float t1 = p[1] + p[6], t6 = p[1] - p[6];
    float t2 = p[2] + p[5], t5 = p[2] - p[5];
    float t3 = p[3] + p[4], t4 = p[3] - p[4];
    float t10 = t0 + t3, t13 = t0 - t3;
    float t11 = t1 + t2, t12 = t1 - t2;
    p[0] = t10 + t11;
    p[4] = t10 - t11;
    float z1 = (t12 + t13) * kA1;
    p[2] = t13 + z1;
    p[6] = t13 - z1;
    t10 = t4 + t5; t11 = t5 + t6; t12 = t6 + t7;
    float z5 = (t10 - t12) * kA5;
    float z2 = kA2 * t10 + z5;
    float z4 = kA4 * t12 + z5;
    float z3 = t11 * kA3;
    float z11 = t7 + z3;
    float z13 = t7 - z3;
    p[5] = z13 + z2; p[3] = z13 - z2; p[1] = z11 + z4; p[7] = z11 - z4;
  }

  p = data;
  for (int i = 0; i < 8; ++i, ++p) {
    float t0 = p[0] + p[56], t7 = p[0] - p[56];
    float t1 = p[8] + p[48], t6 = p[8] - p[48];
    float t2 = p[16] + p[40], t5 = p[16] - p[40];
    float t3 = p[24] + p[32], t4 = p[24] - p[32];
    float t10 = t0 + t3, t13 = t0 - t3;
    float t11 = t1 + t2, t12 = t1 - t2;
    p[0] = t10 + t11; p[32] = t10 - t11;
    float z1 = (t12 + t13) * kA1;
    p[16] = t13 + z1; p[48] = t13 - z1;
    t10 = t4 + t5; t11 = t5 + t6; t12 = t6 + t7;
    float z5 = (t10 - t12) * kA5;
    float z2 = kA2 * t10 + z5;
    float z4 = kA4 * t12 + z5;
    float z3 = t11 * kA3;
    float z11 = t7 + z3; float z13 = t7 - z3;
    p[40] = z13 + z2; p[24] = z13 - z2; p[8] = z11 + z4; p[56] = z11 - z4;
  }

  for (int i = 0; i < 64; ++i) {
    float v = data[i] * fdtbl[i];
    outQuant[kZigZag[i]] = static_cast<int>(v >= 0.0f ? (v + 0.5f) : (v - 0.5f));
  }
}

inline int encodeDU(
    BitWriter& bw,
    float* data,
    const float* fdtbl,
    int prevDC,
    const HuffCode* dcHuff,
    const HuffCode* acHuff) {
  int du[64];
  fdct8x8(data, fdtbl, du);

  auto magBits = [](int val, uint16_t& code, uint8_t& len) {
    int absVal = val < 0 ? -val : val;
    len = 0;
    int t = absVal;
    while (t > 0) { ++len; t >>= 1; }
    code = static_cast<uint16_t>(val < 0 ? ((1 << len) - 1 - absVal) : val);
  };

  int diff = du[0] - prevDC;
  if (diff < -2047) diff = -2047;
  if (diff > 2047) diff = 2047;
  if (diff == 0) {
    bw.writeBits(dcHuff[0].code, dcHuff[0].bits);
  } else {
    uint16_t c = 0; uint8_t l = 0;
    magBits(diff, c, l);
    bw.writeBits(dcHuff[l].code, dcHuff[l].bits);
    bw.writeBits(c, l);
  }

  int end0 = 63;
  while (end0 > 0 && du[end0] == 0) --end0;
  if (end0 == 0) {
    bw.writeBits(acHuff[0x00].code, acHuff[0x00].bits);
    return du[0];
  }

  int i = 1;
  while (i <= end0) {
    int startZero = i;
    while (du[i] == 0 && i <= end0) ++i;
    int nrZero = i - startZero;
    while (nrZero >= 16) {
      bw.writeBits(acHuff[0xF0].code, acHuff[0xF0].bits);
      nrZero -= 16;
    }
    int acVal = du[i];
    if (acVal < -1023) acVal = -1023;
    if (acVal > 1023) acVal = 1023;
    uint16_t c = 0; uint8_t l = 0;
    magBits(acVal, c, l);
    uint8_t sym = static_cast<uint8_t>((nrZero << 4) | l);
    bw.writeBits(acHuff[sym].code, acHuff[sym].bits);
    bw.writeBits(c, l);
    ++i;
  }

  if (end0 != 63) bw.writeBits(acHuff[0x00].code, acHuff[0x00].bits);
  return du[0];
}

inline void writeMarker(std::vector<uint8_t>& out, uint16_t m) {
  out.push_back(static_cast<uint8_t>((m >> 8) & 0xFF));
  out.push_back(static_cast<uint8_t>(m & 0xFF));
}

inline void writeDht(std::vector<uint8_t>& out, uint8_t info, const uint8_t* bits, const uint8_t* vals, int numVals) {
  writeMarker(out, 0xFFC4);
  uint16_t len = static_cast<uint16_t>(2 + 1 + 16 + numVals);
  out.push_back(static_cast<uint8_t>(len >> 8));
  out.push_back(static_cast<uint8_t>(len & 0xFF));
  out.push_back(info);
  for (int i = 0; i < 16; ++i) out.push_back(bits[i]);
  for (int i = 0; i < numVals; ++i) out.push_back(vals[i]);
}

struct StaticPosixHuffTables {
  HuffCode dcY[256]{};
  HuffCode acY[256]{};
  HuffCode dcUV[256]{};
  HuffCode acUV[256]{};
  StaticPosixHuffTables() {
    buildHuffTable(kDcLumBits, kDcLumVals, 12, dcY);
    buildHuffTable(kAcLumBits, kAcLumVals, 162, acY);
    buildHuffTable(kDcChrBits, kDcChrVals, 12, dcUV);
    buildHuffTable(kAcChrBits, kAcChrVals, 162, acUV);
  }
};

inline const StaticPosixHuffTables& getStaticPosixHuffTables() {
  static const StaticPosixHuffTables kTables;
  return kTables;
}

inline bool encodePixelBufferToJpeg(
    const uint8_t* pixels,
    int width,
    int height,
    int strideBytes,
    int bytesPerPixel,
    bool isBgr,
    int quality,
    std::vector<uint8_t>& out) {
  if (!pixels || width <= 0 || height <= 0 || width > 65535 || height > 65535) return false;
  if (bytesPerPixel < 3 || bytesPerPixel > 8) return false;
  const uint64_t rowMinBytes = static_cast<uint64_t>(width) * static_cast<uint64_t>(bytesPerPixel);
  if (strideBytes <= 0 || static_cast<uint64_t>(strideBytes) < rowMinBytes) return false;
  const uint64_t maxSpan = static_cast<uint64_t>(height - 1) * static_cast<uint64_t>(strideBytes) + rowMinBytes;
  if (maxSpan > 512ULL * 1024ULL * 1024ULL) return false;

  out.clear();
  out.reserve(static_cast<size_t>((static_cast<uint64_t>(width) * static_cast<uint64_t>(height)) / 6 + 1024));

  int q = quality < 1 ? 1 : (quality > 100 ? 100 : quality);
  int scale = (q < 50) ? (5000 / q) : (200 - q * 2);

  uint8_t lumQ[64], chrQ[64];
  for (int i = 0; i < 64; ++i) {
    int lq = (kStdLumQuant[i] * scale + 50) / 100;
    int cq = (kStdChrQuant[i] * scale + 50) / 100;
    lumQ[kZigZag[i]] = static_cast<uint8_t>(lq < 1 ? 1 : (lq > 255 ? 255 : lq));
    chrQ[kZigZag[i]] = static_cast<uint8_t>(cq < 1 ? 1 : (cq > 255 ? 255 : cq));
  }

  static const float kAansf[8] = {
    1.0f, 1.387039845f, 1.306562965f, 1.175875602f,
    1.0f, 0.785694958f, 0.541196100f, 0.275899379f
  };
  float fdtblY[64], fdtblUV[64];
  int k = 0;
  for (int r = 0; r < 8; ++r) {
    for (int c = 0; c < 8; ++c) {
      float denom = 8.0f * kAansf[r] * kAansf[c];
      fdtblY[k] = 1.0f / (lumQ[kZigZag[k]] * denom);
      fdtblUV[k] = 1.0f / (chrQ[kZigZag[k]] * denom);
      ++k;
    }
  }

  writeMarker(out, 0xFFD8);
  writeMarker(out, 0xFFE0);
  const uint8_t jfif[] = { 0,16,'J','F','I','F',0,1,1,0,0,1,0,1,0,0 };
  out.insert(out.end(), jfif, jfif + sizeof(jfif));

  writeMarker(out, 0xFFDB);
  out.push_back(0); out.push_back(67); out.push_back(0);
  out.insert(out.end(), lumQ, lumQ + 64);

  writeMarker(out, 0xFFDB);
  out.push_back(0); out.push_back(67); out.push_back(1);
  out.insert(out.end(), chrQ, chrQ + 64);

  writeMarker(out, 0xFFC0);
  out.push_back(0); out.push_back(17); out.push_back(8);
  out.push_back(static_cast<uint8_t>(height >> 8));
  out.push_back(static_cast<uint8_t>(height & 0xFF));
  out.push_back(static_cast<uint8_t>(width >> 8));
  out.push_back(static_cast<uint8_t>(width & 0xFF));
  out.push_back(3);
  out.push_back(1); out.push_back(0x22); out.push_back(0);
  out.push_back(2); out.push_back(0x11); out.push_back(1);
  out.push_back(3); out.push_back(0x11); out.push_back(1);

  writeDht(out, 0x00, kDcLumBits, kDcLumVals, 12);
  writeDht(out, 0x10, kAcLumBits, kAcLumVals, 162);
  writeDht(out, 0x01, kDcChrBits, kDcChrVals, 12);
  writeDht(out, 0x11, kAcChrBits, kAcChrVals, 162);

  writeMarker(out, 0xFFDA);
  const uint8_t sos[] = { 0,12,3,1,0x00,2,0x11,3,0x11,0,63,0 };
  out.insert(out.end(), sos, sos + sizeof(sos));

  const StaticPosixHuffTables& ht = getStaticPosixHuffTables();

  BitWriter bw(out);
  int prevY = 0, prevCb = 0, prevCr = 0;
  float yBlks[4][64];
  float cbBlk[64], crBlk[64];
  uint16_t rSum[64], gSum[64], bSum[64];

  for (int by = 0; by < height; by += 16) {
    for (int bx = 0; bx < width; bx += 16) {
      std::memset(rSum, 0, sizeof(rSum));
      std::memset(gSum, 0, sizeof(gSum));
      std::memset(bSum, 0, sizeof(bSum));

      for (int ry = 0; ry < 16; ++ry) {
        int py = by + ry;
        if (py >= height) py = height - 1;
        const uint8_t* line = pixels + static_cast<size_t>(py) * static_cast<size_t>(strideBytes);
        const int blkRowBase = (ry >= 8) ? 2 : 0;
        const int yRowOff = (ry & 7) << 3;
        const int cRowOff = (ry >> 1) << 3;
        for (int rx = 0; rx < 16; ++rx) {
          int px = bx + rx;
          if (px >= width) px = width - 1;
          const uint8_t* pix = line + static_cast<size_t>(px) * static_cast<size_t>(bytesPerPixel);
          uint8_t r = isBgr ? pix[2] : pix[0];
          uint8_t g = pix[1];
          uint8_t b = isBgr ? pix[0] : pix[2];
          int blkIdx = blkRowBase + (rx >= 8 ? 1 : 0);
          yBlks[blkIdx][yRowOff + (rx & 7)] = (0.299f * r + 0.587f * g + 0.114f * b) - 128.0f;
          int cIdx = cRowOff + (rx >> 1);
          rSum[cIdx] += r;
          gSum[cIdx] += g;
          bSum[cIdx] += b;
        }
      }

      for (int blk = 0; blk < 4; ++blk) {
        prevY = encodeDU(bw, yBlks[blk], fdtblY, prevY, ht.dcY, ht.acY);
      }
      for (int i = 0; i < 64; ++i) {
        float rAvg = static_cast<float>(rSum[i]) * 0.25f;
        float gAvg = static_cast<float>(gSum[i]) * 0.25f;
        float bAvg = static_cast<float>(bSum[i]) * 0.25f;
        cbBlk[i] = -0.16874f * rAvg - 0.33126f * gAvg + 0.5f * bAvg;
        crBlk[i] = 0.5f * rAvg - 0.41869f * gAvg - 0.08131f * bAvg;
      }
      prevCb = encodeDU(bw, cbBlk, fdtblUV, prevCb, ht.dcUV, ht.acUV);
      prevCr = encodeDU(bw, crBlk, fdtblUV, prevCr, ht.dcUV, ht.acUV);
    }
  }

  bw.flush();
  writeMarker(out, 0xFFD9);
  return true;
}

}  // namespace vitrine_posix_jpeg

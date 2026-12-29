// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace vitrine {
namespace ed25519 {

namespace detail {

inline uint64_t rotr64(uint64_t x, unsigned n) {
  return (x >> n) | (x << (64U - n));
}

inline uint64_t loadBe64(const uint8_t* p) {
  return (static_cast<uint64_t>(p[0]) << 56) | (static_cast<uint64_t>(p[1]) << 48) |
         (static_cast<uint64_t>(p[2]) << 40) | (static_cast<uint64_t>(p[3]) << 32) |
         (static_cast<uint64_t>(p[4]) << 24) | (static_cast<uint64_t>(p[5]) << 16) |
         (static_cast<uint64_t>(p[6]) << 8) | static_cast<uint64_t>(p[7]);
}

inline void storeBe64(uint8_t* p, uint64_t v) {
  p[0] = static_cast<uint8_t>((v >> 56) & 0xffU);
  p[1] = static_cast<uint8_t>((v >> 48) & 0xffU);
  p[2] = static_cast<uint8_t>((v >> 40) & 0xffU);
  p[3] = static_cast<uint8_t>((v >> 32) & 0xffU);
  p[4] = static_cast<uint8_t>((v >> 24) & 0xffU);
  p[5] = static_cast<uint8_t>((v >> 16) & 0xffU);
  p[6] = static_cast<uint8_t>((v >> 8) & 0xffU);
  p[7] = static_cast<uint8_t>(v & 0xffU);
}

struct Sha512 {
  uint64_t state[8];
  uint64_t bitsLow = 0;
  uint64_t bitsHigh = 0;
  uint8_t buf[128];
  size_t bufLen = 0;

  Sha512() { reset(); }

  void reset() {
    state[0] = 0x6a09e667f3bcc908ULL;
    state[1] = 0xbb67ae8584caa73bULL;
    state[2] = 0x3c6ef372fe94f82bULL;
    state[3] = 0xa54ff53a5f1d36f1ULL;
    state[4] = 0x510e527fade682d1ULL;
    state[5] = 0x9b05688c2b3e6c1fULL;
    state[6] = 0x1f83d9abfb41bd6bULL;
    state[7] = 0x5be0cd19137e2179ULL;
    bitsLow = 0;
    bitsHigh = 0;
    bufLen = 0;
  }

  void compress(const uint8_t block[128]) {
    static constexpr uint64_t K[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL};

    uint64_t w[80];
    for (int i = 0; i < 16; ++i) w[i] = loadBe64(block + i * 8);
    for (int i = 16; i < 80; ++i) {
      uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
      uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 80; ++i) {
      uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
      uint64_t ch = (e & f) ^ ((~e) & g);
      uint64_t temp1 = h + S1 + ch + K[i] + w[i];
      uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
      uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint64_t temp2 = S0 + maj;
      h = g;
      g = f;
      f = e;
      e = d + temp1;
      d = c;
      c = b;
      b = a;
      a = temp1 + temp2;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
  }

  void update(const uint8_t* data, size_t len) {
    if (!data || len == 0) return;
    uint64_t addBits = static_cast<uint64_t>(len) << 3;
    uint64_t prevLow = bitsLow;
    bitsLow += addBits;
    if (bitsLow < prevLow) bitsHigh += 1;
    bitsHigh += static_cast<uint64_t>(len) >> 61;

    size_t off = 0;
    if (bufLen > 0) {
      size_t take = 128 - bufLen;
      if (take > len) take = len;
      std::memcpy(buf + bufLen, data, take);
      bufLen += take;
      off += take;
      if (bufLen == 128) {
        compress(buf);
        bufLen = 0;
      }
    }
    while (off + 128 <= len) {
      compress(data + off);
      off += 128;
    }
    if (off < len) {
      std::memcpy(buf, data + off, len - off);
      bufLen = len - off;
    }
  }

  void finalize(uint8_t out[64]) {
    uint8_t pad[128]{};
    pad[0] = 0x80;
    uint8_t lenBytes[16];
    storeBe64(lenBytes, bitsHigh);
    storeBe64(lenBytes + 8, bitsLow);

    size_t padLen = (bufLen < 112) ? (112 - bufLen) : (240 - bufLen);
    buf[bufLen++] = 0x80;
    if (bufLen > 112) {
      std::memset(buf + bufLen, 0, 128 - bufLen);
      compress(buf);
      bufLen = 0;
      padLen = 112;
    } else {
      padLen = 112 - bufLen;
    }
    if (padLen > 0) std::memset(buf + bufLen, 0, padLen);
    std::memcpy(buf + 112, lenBytes, 16);
    compress(buf);
    (void)pad;
    for (int i = 0; i < 8; ++i) storeBe64(out + i * 8, state[i]);
  }
};

using Gf = int64_t[16];

inline int64_t asr16(int64_t x) {
  return x >= 0 ? (x >> 16) : -(((-x - 1) >> 16) + 1);
}

inline void gfSet(Gf o, const Gf a) {
  for (int i = 0; i < 16; ++i) o[i] = a[i];
}

inline void gfAdd(Gf o, const Gf a, const Gf b) {
  for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

inline void gfSub(Gf o, const Gf a, const Gf b) {
  for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

inline void car25519(Gf o) {
  for (int pass = 0; pass < 3; ++pass) {
    for (int i = 0; i < 16; ++i) {
      int64_t c = asr16(o[i]);
      o[i] -= c * 65536LL;
      if (i < 15) {
        o[i + 1] += c;
      } else {
        o[0] += c * 38LL;
      }
    }
  }
}

inline void sel25519(Gf p, Gf q, int64_t b) {
  int64_t c = ~(b - 1LL);
  for (int i = 0; i < 16; ++i) {
    int64_t t = c & (p[i] ^ q[i]);
    p[i] ^= t;
    q[i] ^= t;
  }
}

inline void pack25519(uint8_t o[32], const Gf n) {
  Gf m, t;
  gfSet(t, n);
  car25519(t);
  car25519(t);
  for (int j = 0; j < 2; ++j) {
    m[0] = t[0] - 0xffedLL;
    for (int i = 1; i < 15; ++i) {
      m[i] = t[i] - 0xffffLL - ((m[i - 1] >> 16) & 1LL);
      m[i - 1] &= 0xffffLL;
    }
    m[15] = t[15] - 0x7fffLL - ((m[14] >> 16) & 1LL);
    int64_t b = (m[15] >> 16) & 1LL;
    m[14] &= 0xffffLL;
    sel25519(t, m, 1LL - b);
  }
  for (int i = 0; i < 16; ++i) {
    o[2 * i] = static_cast<uint8_t>(t[i] & 0xffLL);
    o[2 * i + 1] = static_cast<uint8_t>((t[i] >> 8) & 0xffLL);
  }
}

inline bool isCanonicalFieldLe32(const uint8_t nClearTop[32]) {
  static constexpr uint8_t P_BYTES[32] = {
      0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f};
  for (int i = 31; i >= 0; --i) {
    if (nClearTop[i] < P_BYTES[i]) return true;
    if (nClearTop[i] > P_BYTES[i]) return false;
  }
  return false; // Equal to p -> non-canonical
}

inline bool isCanonicalScalarS(const uint8_t s[32]) {
  // L = 2^252 + 27742317777372353535851937790883648493 (little-endian)
  static constexpr uint8_t L_BYTES[32] = {
      0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};
  for (int i = 31; i >= 0; --i) {
    if (s[i] < L_BYTES[i]) return true;
    if (s[i] > L_BYTES[i]) return false;
  }
  return false; // Equal to L -> reject
}

inline void unpack25519(Gf o, const uint8_t n[32]) {
  for (int i = 0; i < 16; ++i) {
    o[i] = static_cast<int64_t>(n[2 * i]) + (static_cast<int64_t>(n[2 * i + 1]) << 8);
  }
  o[15] &= 0x7fffLL;
}

inline void gfMul(Gf o, const Gf a, const Gf b) {
  int64_t t[31]{};
  for (int i = 0; i < 16; ++i) {
    for (int j = 0; j < 16; ++j) {
      t[i + j] += a[i] * b[j];
    }
  }
  for (int i = 0; i < 15; ++i) t[i] += 38LL * t[i + 16];
  for (int i = 0; i < 16; ++i) o[i] = t[i];
  car25519(o);
  car25519(o);
}

inline void gfSqr(Gf o, const Gf a) {
  gfMul(o, a, a);
}

inline void inv25519(Gf o, const Gf i) {
  Gf c;
  gfSet(c, i);
  for (int a = 253; a >= 0; --a) {
    gfSqr(c, c);
    if (a != 2 && a != 4) gfMul(c, c, i);
  }
  gfSet(o, c);
}

inline void pow2523(Gf o, const Gf i) {
  Gf c;
  gfSet(c, i);
  for (int a = 250; a >= 0; --a) {
    gfSqr(c, c);
    if (a != 1) gfMul(c, c, i);
  }
  gfSet(o, c);
}

inline bool neq25519(const Gf a, const Gf b) {
  uint8_t c[32], d[32];
  pack25519(c, a);
  pack25519(d, b);
  uint8_t diff = 0;
  for (int i = 0; i < 32; ++i) diff |= static_cast<uint8_t>(c[i] ^ d[i]);
  return diff != 0;
}

inline int par25519(const Gf a) {
  uint8_t d[32];
  pack25519(d, a);
  return d[0] & 1;
}

inline const Gf& gfZeroConst() {
  static constexpr Gf kZero = {0};
  return kZero;
}

inline const Gf& gfOneConst() {
  static constexpr Gf kOne = {1};
  return kOne;
}

// d = -121665 / 121666 mod p
inline const Gf& gfD() {
  static constexpr Gf kD = {0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
                            0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203};
  return kD;
}

// 2*d mod p
inline const Gf& gfD2() {
  static constexpr Gf kD2 = {0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
                             0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406};
  return kD2;
}

// sqrt(-1) mod p = 2^((p-1)/4) mod p
inline const Gf& gfSqrtM1() {
  static constexpr Gf kI = {0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
                            0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83};
  return kI;
}

// Base point X, Y
inline const Gf& baseX() {
  static constexpr Gf kX = {0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
                            0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169};
  return kX;
}

inline const Gf& baseY() {
  static constexpr Gf kY = {0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
                            0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666};
  return kY;
}

struct ExtPoint {
  Gf x;
  Gf y;
  Gf z;
  Gf t;
};

inline void ptAdd(ExtPoint& p, const ExtPoint& q) {
  Gf a, b, c, d, t, e, f, g, h;
  gfSub(a, p.y, p.x);
  gfSub(t, q.y, q.x);
  gfMul(a, a, t);
  gfAdd(b, p.x, p.y);
  gfAdd(t, q.x, q.y);
  gfMul(b, b, t);
  gfMul(c, p.t, q.t);
  gfMul(c, c, gfD2());
  gfMul(d, p.z, q.z);
  gfAdd(d, d, d);
  gfSub(e, b, a);
  gfSub(f, d, c);
  gfAdd(g, d, c);
  gfAdd(h, b, a);
  gfMul(p.x, e, f);
  gfMul(p.y, h, g);
  gfMul(p.z, g, f);
  gfMul(p.t, e, h);
}

inline void ptCswap(ExtPoint& p, ExtPoint& q, int64_t b) {
  sel25519(p.x, q.x, b);
  sel25519(p.y, q.y, b);
  sel25519(p.z, q.z, b);
  sel25519(p.t, q.t, b);
}

inline void ptSetIdentity(ExtPoint& r) {
  gfSet(r.x, gfZeroConst());
  gfSet(r.y, gfOneConst());
  gfSet(r.z, gfOneConst());
  gfSet(r.t, gfZeroConst());
}

inline void ptPack(uint8_t r[32], const ExtPoint& p) {
  Gf tx, ty, zi;
  inv25519(zi, p.z);
  gfMul(tx, p.x, zi);
  gfMul(ty, p.y, zi);
  pack25519(r, ty);
  r[31] ^= static_cast<uint8_t>(par25519(tx) << 7);
}

inline bool ptUnpackNeg(ExtPoint& r, const uint8_t p[32]) {
  uint8_t yLe[32];
  std::memcpy(yLe, p, 32);
  yLe[31] &= 0x7f;
  if (!isCanonicalFieldLe32(yLe)) return false;

  Gf t, chk, num, den, den2, den4, den6;
  gfSet(r.z, gfOneConst());
  unpack25519(r.y, p);
  gfSqr(num, r.y);
  gfMul(den, num, gfD());
  gfSub(num, num, r.z); // y^2 - 1
  gfAdd(den, r.z, den); // d*y^2 + 1

  gfSqr(den2, den);
  gfSqr(den4, den2);
  gfMul(den6, den4, den2);
  gfMul(t, den6, den);    // v^7
  gfMul(t, t, num);       // u * v^7
  pow2523(t, t);          // (u * v^7)^((p-5)/8)
  gfMul(t, t, num);
  gfMul(t, t, den);
  gfMul(t, t, den);
  gfMul(r.x, t, den);     // u * v^3 * (...)

  gfSqr(chk, r.x);
  gfMul(chk, chk, den);
  if (neq25519(chk, num)) {
    gfMul(r.x, r.x, gfSqrtM1());
    gfSqr(chk, r.x);
    gfMul(chk, chk, den);
    if (neq25519(chk, num)) return false;
  }

  // RFC 8032 5.1.3: if x == 0 and sign bit == 1, decoding fails.
  if (!neq25519(r.x, gfZeroConst()) && ((p[31] >> 7) != 0)) return false;

  if (par25519(r.x) == (p[31] >> 7)) {
    gfSub(r.x, gfZeroConst(), r.x);
  }
  gfMul(r.t, r.x, r.y);
  return true;
}

inline void scalarMult(ExtPoint& p, const ExtPoint& qIn, const uint8_t s[32]) {
  ExtPoint q = qIn;
  ptSetIdentity(p);
  for (int i = 255; i >= 0; --i) {
    int64_t b = (s[i / 8] >> (i & 7)) & 1;
    ptCswap(p, q, b);
    ptAdd(q, p);
    ptAdd(p, p);
    ptCswap(p, q, b);
  }
}

inline void scalarMultBase(ExtPoint& p, const uint8_t s[32]) {
  ExtPoint q;
  gfSet(q.x, baseX());
  gfSet(q.y, baseY());
  gfSet(q.z, gfOneConst());
  gfMul(q.t, baseX(), baseY());
  scalarMult(p, q, s);
}

inline void reduceScalarModL(uint8_t r[64]) {
  static constexpr int64_t L[32] = {
      0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10};
  int64_t x[64];
  for (int i = 0; i < 64; ++i) x[i] = r[i];
  for (int i = 63; i >= 32; --i) {
    int64_t carry = 0;
    for (int j = i - 32, k = i - 12; j < k; ++j) {
      x[j] += carry - 16 * x[i] * L[j - (i - 32)];
      carry = (x[j] + 128) >> 8;
      x[j] -= carry * 256;
    }
    x[i - 12] += carry;
    x[i] = 0;
  }
  int64_t carry = 0;
  for (int j = 0; j < 32; ++j) {
    x[j] += carry - (x[31] >> 4) * L[j];
    carry = x[j] >> 8;
    x[j] &= 255;
  }
  for (int j = 0; j < 32; ++j) x[j] -= carry * L[j];
  for (int i = 0; i < 32; ++i) {
    x[i + 1] += x[i] >> 8;
    r[i] = static_cast<uint8_t>(x[i] & 255);
  }
}

} // namespace detail

inline bool base64DecodeBytes(const std::string& b64, std::vector<uint8_t>& out) {
  out.clear();
  uint32_t buf = 0;
  int bits = 0;
  bool seenPad = false;
  int padCount = 0;
  for (char ch : b64) {
    if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') continue;
    if (ch == '=') {
      seenPad = true;
      padCount++;
      if (padCount > 2) return false;
      continue;
    }
    if (seenPad) return false;
    int val = -1;
    if (ch >= 'A' && ch <= 'Z') val = ch - 'A';
    else if (ch >= 'a' && ch <= 'z') val = ch - 'a' + 26;
    else if (ch >= '0' && ch <= '9') val = ch - '0' + 52;
    else if (ch == '+') val = 62;
    else if (ch == '/') val = 63;
    else return false;
    buf = (buf << 6) | static_cast<uint32_t>(val);
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.push_back(static_cast<uint8_t>((buf >> bits) & 0xffU));
    }
  }
  return !out.empty() && bits < 6;
}

inline bool verifyEd25519Raw(const uint8_t pub[32], const uint8_t sig[64], const uint8_t* msg, size_t msgLen) {
  if (!pub || !sig) return false;
  if (!detail::isCanonicalScalarS(sig + 32)) return false;

  detail::ExtPoint negA, kNegA, sb;
  if (!detail::ptUnpackNeg(negA, pub)) return false;

  // Reject non-canonical R in sig[0..32] up front as well.
  detail::ExtPoint rCheck;
  if (!detail::ptUnpackNeg(rCheck, sig)) return false;

  uint8_t h[64];
  detail::Sha512 hasher;
  hasher.update(sig, 32);
  hasher.update(pub, 32);
  if (msg && msgLen > 0) hasher.update(msg, msgLen);
  hasher.finalize(h);
  detail::reduceScalarModL(h);

  // Q = [S]B + [h](-A) = [S]B - [h]A; accept iff Q == R
  detail::scalarMult(kNegA, negA, h);
  detail::scalarMultBase(sb, sig + 32);
  detail::ptAdd(sb, kNegA);

  uint8_t computedR[32];
  detail::ptPack(computedR, sb);
  uint8_t diff = 0;
  for (int i = 0; i < 32; ++i) diff |= static_cast<uint8_t>(computedR[i] ^ sig[i]);
  return diff == 0;
}

inline bool verifyEd25519Base64(const std::string& pubB64, const std::string& sigB64, const std::string& message) {
  std::vector<uint8_t> pubBytes, sigBytes;
  if (!base64DecodeBytes(pubB64, pubBytes) || pubBytes.size() != 32) return false;
  if (!base64DecodeBytes(sigB64, sigBytes) || sigBytes.size() != 64) return false;
  return verifyEd25519Raw(
      pubBytes.data(),
      sigBytes.data(),
      reinterpret_cast<const uint8_t*>(message.data()),
      message.size());
}

inline std::string buildOtaSignedMessage(const std::string& sha256Hex, const std::string& targetVersion, bool authenticodeSigned) {
  std::string shaLow;
  shaLow.reserve(sha256Hex.size());
  for (char c : sha256Hex) {
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
    shaLow.push_back((c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c);
  }
  size_t vStart = 0;
  size_t vEnd = targetVersion.size();
  while (vStart < vEnd && (targetVersion[vStart] == ' ' || targetVersion[vStart] == '\t' || targetVersion[vStart] == '\r' || targetVersion[vStart] == '\n')) vStart++;
  while (vEnd > vStart && (targetVersion[vEnd - 1] == ' ' || targetVersion[vEnd - 1] == '\t' || targetVersion[vEnd - 1] == '\r' || targetVersion[vEnd - 1] == '\n')) vEnd--;
  return "vitrine-ota-v1\n" + shaLow + "\n" + targetVersion.substr(vStart, vEnd - vStart) + "\n" + (authenticodeSigned ? "1" : "0");
}

} // namespace ed25519
} // namespace vitrine

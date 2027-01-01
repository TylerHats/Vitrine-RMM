// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#ifdef __APPLE__
#include <CommonCrypto/CommonDigest.h>
#include <crt_externs.h>
#endif

namespace vitrine_posix {

inline void secureZeroString(std::string& s) {
  if (!s.empty()) {
    volatile char* p = &s[0];
    for (size_t i = 0; i < s.size(); ++i) p[i] = 0;
  }
  s.clear();
}

inline char** getPosixEnviron() {
#ifdef __APPLE__
  char*** p = _NSGetEnviron();
  return p ? *p : nullptr;
#else
  return ::environ;
#endif
}

inline void buildMergedEnv(
    const std::map<std::string, std::string>& overrides,
    std::vector<std::string>& outStorage,
    std::vector<char*>& outEnvp,
    const std::vector<std::string>& unsetKeys = {}) {
  outStorage.clear();
  outEnvp.clear();
  char** env = getPosixEnviron();
  if (env) {
    for (int i = 0; env[i]; ++i) {
      std::string entry(env[i]);
      size_t eq = entry.find('=');
      if (eq == std::string::npos || eq == 0) continue;
      std::string key = entry.substr(0, eq);
      if (overrides.find(key) != overrides.end()) continue;
      bool shouldUnset = false;
      for (const auto& uk : unsetKeys) {
        if (uk == key) { shouldUnset = true; break; }
      }
      if (shouldUnset) continue;
      outStorage.push_back(std::move(entry));
    }
  }
  for (const auto& kv : overrides) {
    outStorage.push_back(kv.first + "=" + kv.second);
  }
  outEnvp.reserve(outStorage.size() + 1);
  for (auto& s : outStorage) {
    outEnvp.push_back(&s[0]);
  }
  outEnvp.push_back(nullptr);
}

inline std::string fmtDoublePosix(double v) {
  if (!std::isfinite(v)) return "0";
  if (v >= -9007199254740991.0 && v <= 9007199254740991.0) {
    int64_t iv = static_cast<int64_t>(v);
    if (static_cast<double>(iv) == v) {
      char buf[32];
      std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(iv));
      return std::string(buf);
    }
  }
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.15g", v);
  return std::string(buf);
}

inline int64_t getMonotonicMs() {
  struct timespec ts{};
  if (::clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + static_cast<int64_t>(ts.tv_nsec / 1000000LL);
  }
  return static_cast<int64_t>(std::time(nullptr)) * 1000LL;
}

inline void setFdCloexec(int fd) {
  if (fd >= 0) {
    int flags = ::fcntl(fd, F_GETFD, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
  }
}

inline void closeAllFdsFrom(int minFd) {
#if defined(__linux__) && defined(SYS_close_range)
  if (::syscall(SYS_close_range, static_cast<unsigned int>(minFd), ~0U, 0U) == 0) {
    return;
  }
#endif
  long maxFd = ::sysconf(_SC_OPEN_MAX);
  if (maxFd <= minFd) maxFd = 1024;
  if (maxFd > 65536) maxFd = 65536;
  for (int fd = minFd; fd < static_cast<int>(maxFd); ++fd) {
    ::close(fd);
  }
}

inline bool fillCsprngBytes(uint8_t* dst, size_t len) {
  if (!dst || len == 0) return false;
#ifdef __APPLE__
  ::arc4random_buf(dst, len);
  return true;
#else
#if defined(__linux__) && defined(SYS_getrandom)
  size_t grOff = 0;
  while (grOff < len) {
    long r = ::syscall(SYS_getrandom, dst + grOff, len - grOff, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      break;  // Fall back to cached /dev/urandom fd on ENOSYS
    }
    if (r == 0) break;
    grOff += static_cast<size_t>(r);
  }
  if (grOff == len) return true;
#endif
  static std::mutex sUrandomMtx;
  static int sUrandomFd = -1;
  std::lock_guard<std::mutex> lk(sUrandomMtx);
  if (sUrandomFd < 0) {
    sUrandomFd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (sUrandomFd < 0) return false;
  }
  size_t off = 0;
  while (off < len) {
    ssize_t r = ::read(sUrandomFd, dst + off, len - off);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    off += static_cast<size_t>(r);
  }
  return true;
#endif
}

inline void sha1DigestFallback(const uint8_t* data, size_t len, uint8_t out[20]) {
  auto rol = [](uint32_t v, int bits) -> uint32_t { return (v << bits) | (v >> (32 - bits)); };
  uint32_t h0 = 0x67452301u, h1 = 0xEFCDAB89u, h2 = 0x98BADCFEu, h3 = 0x10325476u, h4 = 0xC3D2E1F0u;
  std::vector<uint8_t> msg(data, data + len);
  uint64_t bitLen = static_cast<uint64_t>(len) * 8ULL;
  msg.push_back(0x80);
  while ((msg.size() % 64) != 56) msg.push_back(0x00);
  for (int s = 56; s >= 0; s -= 8) msg.push_back(static_cast<uint8_t>((bitLen >> s) & 0xFF));

  for (size_t off = 0; off < msg.size(); off += 64) {
    uint32_t w[80]{};
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(msg[off + i * 4]) << 24) |
             (static_cast<uint32_t>(msg[off + i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(msg[off + i * 4 + 2]) << 8) |
             static_cast<uint32_t>(msg[off + i * 4 + 3]);
    }
    for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
    for (int i = 0; i < 80; ++i) {
      uint32_t f = 0, k = 0;
      if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
      else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
      uint32_t temp = rol(a, 5) + f + e + k + w[i];
      e = d; d = c; c = rol(b, 30); b = a; a = temp;
    }
    h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
  }
  uint32_t hs[5] = {h0, h1, h2, h3, h4};
  for (int i = 0; i < 5; ++i) {
    out[i * 4 + 0] = static_cast<uint8_t>((hs[i] >> 24) & 0xFF);
    out[i * 4 + 1] = static_cast<uint8_t>((hs[i] >> 16) & 0xFF);
    out[i * 4 + 2] = static_cast<uint8_t>((hs[i] >> 8) & 0xFF);
    out[i * 4 + 3] = static_cast<uint8_t>(hs[i] & 0xFF);
  }
}

inline std::string trimStr(const std::string& s) {
  size_t a = 0;
  while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
  size_t b = s.size();
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
  return s.substr(a, b - a);
}

inline std::string toLowerAscii(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

inline std::string sanitizeId(const std::string& raw, const std::string& fallback, size_t maxLen = 64) {
  std::string out;
  out.reserve(std::min(raw.size(), maxLen));
  for (char c : raw) {
    unsigned char uc = static_cast<unsigned char>(c);
    if (std::isalnum(uc) || c == '_' || c == '-' || c == '.') {
      out.push_back(c);
      if (out.size() >= maxLen) break;
    }
  }
  return out.empty() ? fallback : out;
}

inline std::string jsonEscape(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 16);
  for (unsigned char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\b': out += "\\b"; break;
      case '\f': out += "\\f"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

struct JsonVal {
  enum Kind { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } type = J_NULL;
  bool boolVal = false;
  double numVal = 0.0;
  std::string strVal;
  std::vector<JsonVal> arrVal;
  std::vector<std::pair<std::string, JsonVal>> objVal;

  const JsonVal* get(const std::string& key) const {
    if (type != J_OBJ) return nullptr;
    for (const auto& kv : objVal) {
      if (kv.first == key) return &kv.second;
    }
    return nullptr;
  }

  std::string getStr(const std::string& key, const std::string& def = "") const {
    const JsonVal* v = get(key);
    if (!v) return def;
    if (v->type == J_STR) return v->strVal;
    if (v->type == J_NUM) {
      return fmtDoublePosix(v->numVal);
    }
    if (v->type == J_BOOL) return v->boolVal ? "true" : "false";
    return def;
  }

  int64_t getInt(const std::string& key, int64_t def = 0) const {
    const JsonVal* v = get(key);
    if (!v) return def;
    if (v->type == J_NUM) return static_cast<int64_t>(v->numVal);
    if (v->type == J_BOOL) return v->boolVal ? 1 : 0;
    if (v->type == J_STR && !v->strVal.empty()) return std::strtoll(v->strVal.c_str(), nullptr, 10);
    return def;
  }

  bool getBool(const std::string& key, bool def = false) const {
    const JsonVal* v = get(key);
    if (!v) return def;
    if (v->type == J_BOOL) return v->boolVal;
    if (v->type == J_NUM) return v->numVal != 0.0;
    if (v->type == J_STR) {
      std::string lo = toLowerAscii(v->strVal);
      if (lo == "true" || lo == "1") return true;
      if (lo == "false" || lo == "0") return false;
    }
    return def;
  }

  void setObj(const std::string& key, JsonVal val) {
    if (type != J_OBJ) {
      type = J_OBJ;
      objVal.clear();
    }
    for (auto& kv : objVal) {
      if (kv.first == key) {
        kv.second = std::move(val);
        return;
      }
    }
    objVal.emplace_back(key, std::move(val));
  }

  void removeObj(const std::string& key) {
    if (type != J_OBJ) return;
    objVal.erase(
        std::remove_if(objVal.begin(), objVal.end(),
            [&](const std::pair<std::string, JsonVal>& kv) { return kv.first == key; }),
        objVal.end());
  }
};

inline std::string serializeJson(const JsonVal& v) {
  switch (v.type) {
    case JsonVal::J_NULL: return "null";
    case JsonVal::J_BOOL: return v.boolVal ? "true" : "false";
    case JsonVal::J_NUM: {
      return fmtDoublePosix(v.numVal);
    }
    case JsonVal::J_STR: return "\"" + jsonEscape(v.strVal) + "\"";
    case JsonVal::J_ARR: {
      std::string out = "[";
      for (size_t i = 0; i < v.arrVal.size(); i++) {
        if (i > 0) out += ",";
        out += serializeJson(v.arrVal[i]);
      }
      out += "]";
      return out;
    }
    case JsonVal::J_OBJ: {
      std::string out = "{";
      for (size_t i = 0; i < v.objVal.size(); i++) {
        if (i > 0) out += ",";
        out += "\"" + jsonEscape(v.objVal[i].first) + "\":" + serializeJson(v.objVal[i].second);
      }
      out += "}";
      return out;
    }
  }
  return "null";
}

class JsonParser {
 public:
  explicit JsonParser(const std::string& src) : s_(src), pos_(0) {}
  bool parse(JsonVal& out) {
    skipWs();
    if (!parseValue(out, 0)) return false;
    skipWs();
    return true;
  }

 private:
  const std::string& s_;
  size_t pos_;

  void skipWs() {
    while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) pos_++;
  }

  bool parseString(std::string& out) {
    if (pos_ >= s_.size() || s_[pos_] != '"') return false;
    pos_++;
    out.clear();
    while (pos_ < s_.size()) {
      char c = s_[pos_++];
      if (c == '"') return true;
      if (c == '\\') {
        if (pos_ >= s_.size()) return false;
        char e = s_[pos_++];
        switch (e) {
          case '"': out.push_back('"'); break;
          case '\\': out.push_back('\\'); break;
          case '/': out.push_back('/'); break;
          case 'b': out.push_back('\b'); break;
          case 'f': out.push_back('\f'); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          case 'u': {
            auto parseHex4 = [&](unsigned int& val) -> bool {
              if (pos_ + 4 > s_.size()) return false;
              val = 0;
              for (int i = 0; i < 4; i++) {
                char h = s_[pos_++];
                val <<= 4;
                if (h >= '0' && h <= '9') val |= static_cast<unsigned int>(h - '0');
                else if (h >= 'a' && h <= 'f') val |= static_cast<unsigned int>(10 + h - 'a');
                else if (h >= 'A' && h <= 'F') val |= static_cast<unsigned int>(10 + h - 'A');
                else return false;
              }
              return true;
            };
            unsigned int cp = 0;
            if (!parseHex4(cp)) return false;
            if (cp >= 0xD800u && cp <= 0xDBFFu) {
              if (pos_ + 2 <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
                size_t saved = pos_;
                pos_ += 2;
                unsigned int lo = 0;
                if (parseHex4(lo) && lo >= 0xDC00u && lo <= 0xDFFFu) {
                  cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                } else {
                  pos_ = saved;
                  cp = 0xFFFDu;
                }
              } else {
                cp = 0xFFFDu;
              }
            } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
              cp = 0xFFFDu;
            }
            if (cp < 0x80u) {
              out.push_back(static_cast<char>(cp));
            } else if (cp < 0x800u) {
              out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
              out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            } else if (cp < 0x10000u) {
              out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
              out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
              out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            } else {
              out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
              out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
              out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
              out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            }
            break;
          }
          default: out.push_back(e); break;
        }
      } else {
        out.push_back(c);
      }
    }
    return false;
  }

  bool parseValue(JsonVal& out, int depth) {
    if (depth > 64) return false;
    skipWs();
    if (pos_ >= s_.size()) return false;
    char c = s_[pos_];
    if (c == '"') {
      out.type = JsonVal::J_STR;
      return parseString(out.strVal);
    }
    if (c == '{') {
      pos_++;
      out.type = JsonVal::J_OBJ;
      out.objVal.clear();
      skipWs();
      if (pos_ < s_.size() && s_[pos_] == '}') { pos_++; return true; }
      while (pos_ < s_.size()) {
        skipWs();
        std::string key;
        if (!parseString(key)) return false;
        skipWs();
        if (pos_ >= s_.size() || s_[pos_] != ':') return false;
        pos_++;
        JsonVal val;
        if (!parseValue(val, depth + 1)) return false;
        out.objVal.emplace_back(std::move(key), std::move(val));
        skipWs();
        if (pos_ >= s_.size()) return false;
        if (s_[pos_] == '}') { pos_++; return true; }
        if (s_[pos_] != ',') return false;
        pos_++;
      }
      return false;
    }
    if (c == '[') {
      pos_++;
      out.type = JsonVal::J_ARR;
      out.arrVal.clear();
      skipWs();
      if (pos_ < s_.size() && s_[pos_] == ']') { pos_++; return true; }
      while (pos_ < s_.size()) {
        JsonVal elem;
        if (!parseValue(elem, depth + 1)) return false;
        out.arrVal.push_back(std::move(elem));
        skipWs();
        if (pos_ >= s_.size()) return false;
        if (s_[pos_] == ']') { pos_++; return true; }
        if (s_[pos_] != ',') return false;
        pos_++;
      }
      return false;
    }
    if (s_.compare(pos_, 4, "true") == 0) {
      pos_ += 4;
      out.type = JsonVal::J_BOOL;
      out.boolVal = true;
      return true;
    }
    if (s_.compare(pos_, 5, "false") == 0) {
      pos_ += 5;
      out.type = JsonVal::J_BOOL;
      out.boolVal = false;
      return true;
    }
    if (s_.compare(pos_, 4, "null") == 0) {
      pos_ += 4;
      out.type = JsonVal::J_NULL;
      return true;
    }
    if (c == '-' || std::isdigit(static_cast<unsigned char>(c))) {
      char* endPtr = nullptr;
      double n = std::strtod(s_.c_str() + pos_, &endPtr);
      if (endPtr == s_.c_str() + pos_) return false;
      pos_ = static_cast<size_t>(endPtr - s_.c_str());
      out.type = JsonVal::J_NUM;
      out.numVal = n;
      return true;
    }
    return false;
  }
};

inline bool parseJson(const std::string& src, JsonVal& out) {
  JsonParser p(src);
  return p.parse(out);
}

inline std::string readTextFile(const std::string& path) {
  std::ifstream ifs(path, std::ios::in | std::ios::binary);
  if (!ifs.is_open()) return "";
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

inline bool writeTextFileAtomic(const std::string& path, const std::string& content, mode_t mode = 0644) {
  static std::atomic<uint64_t> tmpSeq{0};
  int fd = -1;
  std::string tmp;
  for (int attempt = 0; attempt < 8; ++attempt) {
    uint64_t seq = tmpSeq.fetch_add(1, std::memory_order_relaxed);
    tmp = path + ".tmp." + std::to_string(::getpid()) + "." + std::to_string(seq);
    int flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    fd = ::open(tmp.c_str(), flags, mode);
    if (fd >= 0) break;
    if (errno != EEXIST) return false;
  }
  if (fd < 0) return false;
  setFdCloexec(fd);
  size_t off = 0;
  while (off < content.size()) {
    ssize_t w = ::write(fd, content.data() + off, content.size() - off);
    if (w <= 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      ::unlink(tmp.c_str());
      return false;
    }
    off += static_cast<size_t>(w);
  }
  ::fchmod(fd, mode);
  ::close(fd);
  if (::rename(tmp.c_str(), path.c_str()) != 0) {
    ::unlink(tmp.c_str());
    return false;
  }
  return true;
}

inline void removeTreeNoFollow(const std::string& path) {
  struct stat st{};
  if (::lstat(path.c_str(), &st) != 0) return;
  if (S_ISLNK(st.st_mode) || !S_ISDIR(st.st_mode)) {
    ::unlink(path.c_str());
    return;
  }
  DIR* d = ::opendir(path.c_str());
  if (d) {
    struct dirent* ent = nullptr;
    while ((ent = ::readdir(d)) != nullptr) {
      if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
      removeTreeNoFollow(path + "/" + ent->d_name);
    }
    ::closedir(d);
  }
  ::rmdir(path.c_str());
}

inline void ensureDir(const std::string& dirPath, mode_t mode = 0755) {
  std::string cur;
  for (size_t i = 0; i < dirPath.size(); i++) {
    cur.push_back(dirPath[i]);
    if (dirPath[i] == '/' || i + 1 == dirPath.size()) {
      if (!cur.empty() && cur != "/") {
        ::mkdir(cur.c_str(), mode);
      }
    }
  }
}

inline std::string base64Encode(const uint8_t* data, size_t len) {
  static const char* kTbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  for (size_t i = 0; i < len; i += 3) {
    uint32_t b = static_cast<uint32_t>(data[i]) << 16;
    if (i + 1 < len) b |= static_cast<uint32_t>(data[i + 1]) << 8;
    if (i + 2 < len) b |= static_cast<uint32_t>(data[i + 2]);
    out.push_back(kTbl[(b >> 18) & 0x3F]);
    out.push_back(kTbl[(b >> 12) & 0x3F]);
    out.push_back((i + 1 < len) ? kTbl[(b >> 6) & 0x3F] : '=');
    out.push_back((i + 2 < len) ? kTbl[b & 0x3F] : '=');
  }
  return out;
}

inline bool base64DecodeStrict(const std::string& in, std::string& out) {
  out.clear();
  if (in.empty() || in.size() % 4 != 0) return false;
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  for (size_t i = 0; i < in.size(); i += 4) {
    int a = val(in[i]), b = val(in[i + 1]);
    bool lastQuad = i + 4 == in.size();
    int c = (lastQuad && in[i + 2] == '=') ? -2 : val(in[i + 2]);
    int d = (lastQuad && in[i + 3] == '=') ? -2 : val(in[i + 3]);
    if (a < 0 || b < 0 || c == -1 || d == -1 || (c == -2 && d != -2)) return false;
    out.push_back(static_cast<char>((a << 2) | (b >> 4)));
    if (c >= 0) out.push_back(static_cast<char>(((b & 15) << 4) | (c >> 2)));
    if (d >= 0) out.push_back(static_cast<char>(((c & 3) << 6) | d));
  }
  return true;
}

inline std::string urlEncodeParam(const std::string& v) {
  std::ostringstream oss;
  for (unsigned char c : v) {
    if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
      oss << static_cast<char>(c);
    } else {
      char buf[4];
      std::snprintf(buf, sizeof(buf), "%%%02X", c);
      oss << buf;
    }
  }
  return oss.str();
}

struct ParsedUrl {
  bool valid = false;
  bool useTls = false;
  bool isWs = false;
  std::string host;
  uint16_t port = 80;
  std::string path = "/";
};

inline ParsedUrl parseUrl(const std::string& rawUrl) {
  ParsedUrl res;
  std::string u = trimStr(rawUrl);
  size_t pos = 0;
  if (u.compare(0, 8, "https://") == 0) {
    res.useTls = true;
    res.port = 443;
    pos = 8;
  } else if (u.compare(0, 7, "http://") == 0) {
    res.useTls = false;
    res.port = 80;
    pos = 7;
  } else if (u.compare(0, 6, "wss://") == 0) {
    res.useTls = true;
    res.isWs = true;
    res.port = 443;
    pos = 6;
  } else if (u.compare(0, 5, "ws://") == 0) {
    res.useTls = false;
    res.isWs = true;
    res.port = 80;
    pos = 5;
  } else {
    return res;
  }

  for (unsigned char ch : u) {
    if (ch <= 0x20 || ch == 0x7f) return res;
  }
  size_t slashPos = u.find('/', pos);
  std::string hostPort = (slashPos == std::string::npos) ? u.substr(pos) : u.substr(pos, slashPos - pos);
  res.path = (slashPos == std::string::npos) ? "/" : u.substr(slashPos);
  if (!hostPort.empty() && hostPort[0] == '[') {
    size_t closeBr = hostPort.find(']');
    if (closeBr == std::string::npos) return res;
    res.host = hostPort.substr(1, closeBr - 1);
    if (closeBr + 1 < hostPort.size() && hostPort[closeBr + 1] == ':') {
      res.port = static_cast<uint16_t>(std::atoi(hostPort.substr(closeBr + 2).c_str()));
    }
  } else {
    size_t colonPos = hostPort.rfind(':');
    if (colonPos != std::string::npos) {
      res.host = hostPort.substr(0, colonPos);
      res.port = static_cast<uint16_t>(std::atoi(hostPort.substr(colonPos + 1).c_str()));
    } else {
      res.host = hostPort;
    }
  }
  res.valid = !res.host.empty() && res.port > 0;
  return res;
}

inline bool isTrustedRootLibPath(const std::string& path, int depth = 0) {
  if (depth > 4 || path.empty() || path[0] != '/') return false;
  struct stat lst{};
  if (::lstat(path.c_str(), &lst) != 0) {
#ifdef __APPLE__
    if (path.rfind("/usr/lib/", 0) == 0 || path.rfind("/System/Library/", 0) == 0) {
      struct stat rootUsr{};
      return ::stat("/usr/lib", &rootUsr) == 0 && rootUsr.st_uid == 0 && (rootUsr.st_mode & 022) == 0;
    }
#endif
    return false;
  }
  if (lst.st_uid != 0) return false;
  if (!S_ISLNK(lst.st_mode) && (lst.st_mode & 022) != 0) return false;

  for (size_t pos = 1; pos < path.size(); ++pos) {
    if (path[pos] == '/') {
      std::string dir = path.substr(0, pos);
      struct stat dst{};
      if (::lstat(dir.c_str(), &dst) != 0 || dst.st_uid != 0) return false;
      if (!S_ISLNK(dst.st_mode)) {
        if ((dst.st_mode & 022) != 0) return false;
      } else {
        struct stat rdst{};
        if (::stat(dir.c_str(), &rdst) != 0 || rdst.st_uid != 0 || (rdst.st_mode & 022) != 0) return false;
      }
    }
  }

  struct stat fst{};
  if (::stat(path.c_str(), &fst) != 0 || fst.st_uid != 0 || (fst.st_mode & 022) != 0) {
    return false;
  }

  char realBuf[PATH_MAX]{};
  if (::realpath(path.c_str(), realBuf) && path != realBuf) {
    return isTrustedRootLibPath(std::string(realBuf), depth + 1);
  }
  return true;
}

inline std::string formatHttpHostHeader(const ParsedUrl& u) {
  std::string h = (u.host.find(':') != std::string::npos) ? ("[" + u.host + "]") : u.host;
  bool defaultPort = (u.useTls && u.port == 443) || (!u.useTls && u.port == 80);
  if (!defaultPort) {
    h += ":" + std::to_string(u.port);
  }
  return h;
}

class OpenSslLoader {
 public:
  using FnTlsClientMethod = const void* (*)();
  using FnCtxNew = void* (*)(const void*);
  using FnCtxFree = void (*)(void*);
  using FnCtxSetVerify = void (*)(void*, int, void*);
  using FnCtxSetDefPaths = int (*)(void*);
  using FnCtxCtrl = long (*)(void*, int, long, void*);
  using FnSslNew = void* (*)(void*);
  using FnSslFree = void (*)(void*);
  using FnSslSetFd = int (*)(void*, int);
  using FnSslCtrl = long (*)(void*, int, long, void*);
  using FnSslSet1Host = int (*)(void*, const char*);
  using FnSslGet0Param = void* (*)(void*);
  using FnVerifyParamSetIpAsc = int (*)(void*, const char*);
  using FnVerifyParamSetHost = int (*)(void*, const char*, size_t);
  using FnSslConnect = int (*)(void*);
  using FnSslRead = int (*)(void*, void*, int);
  using FnSslWrite = int (*)(void*, const void*, int);
  using FnSslShutdown = int (*)(void*);
  using FnSslPending = int (*)(const void*);
  using FnSslGetError = int (*)(const void*, int);
  using FnSslGetVerifyResult = long (*)(const void*);
  using FnSslGetPeerCert = void* (*)(const void*);
  using FnX509Free = void (*)(void*);
  using FnEvpMd = const void* (*)();
  using FnEvpDigest = int (*)(const void*, size_t, unsigned char*, unsigned int*, const void*, void*);
  using FnMdCtxNew = void* (*)();
  using FnMdCtxFree = void (*)(void*);
  using FnDigestInitEx = int (*)(void*, const void*, void*);
  using FnDigestUpdate = int (*)(void*, const void*, size_t);
  using FnDigestFinalEx = int (*)(void*, unsigned char*, unsigned int*);
  using FnPkeyNewRawPub = void* (*)(int, void*, const unsigned char*, size_t);
  using FnPkeyFree = void (*)(void*);
  using FnDigestVerifyInit = int (*)(void*, void**, const void*, void*, void*);
  using FnDigestVerify = int (*)(void*, const unsigned char*, size_t, const unsigned char*, size_t);

  bool loaded = false;
  FnTlsClientMethod TLS_client_method = nullptr;
  FnCtxNew SSL_CTX_new = nullptr;
  FnCtxFree SSL_CTX_free = nullptr;
  FnCtxSetVerify SSL_CTX_set_verify = nullptr;
  FnCtxSetDefPaths SSL_CTX_set_default_verify_paths = nullptr;
  FnCtxCtrl SSL_CTX_ctrl = nullptr;
  FnSslNew SSL_new = nullptr;
  FnSslFree SSL_free = nullptr;
  FnSslSetFd SSL_set_fd = nullptr;
  FnSslCtrl SSL_ctrl = nullptr;
  FnSslSet1Host SSL_set1_host = nullptr;
  FnSslGet0Param SSL_get0_param = nullptr;
  FnVerifyParamSetIpAsc X509_VERIFY_PARAM_set1_ip_asc = nullptr;
  FnVerifyParamSetHost X509_VERIFY_PARAM_set1_host = nullptr;
  FnSslConnect SSL_connect = nullptr;
  FnSslRead SSL_read = nullptr;
  FnSslWrite SSL_write = nullptr;
  FnSslShutdown SSL_shutdown = nullptr;
  FnSslPending SSL_pending = nullptr;
  FnSslGetError SSL_get_error = nullptr;
  FnSslGetVerifyResult SSL_get_verify_result = nullptr;
  FnSslGetPeerCert SSL_get_peer_cert = nullptr;
  FnX509Free X509_free = nullptr;
  FnEvpMd EVP_sha1 = nullptr;
  FnEvpMd EVP_sha256 = nullptr;
  FnEvpDigest EVP_Digest = nullptr;
  FnMdCtxNew EVP_MD_CTX_new = nullptr;
  FnMdCtxFree EVP_MD_CTX_free = nullptr;
  FnDigestInitEx EVP_DigestInit_ex = nullptr;
  FnPkeyNewRawPub EVP_PKEY_new_raw_public_key = nullptr;
  FnPkeyFree EVP_PKEY_free = nullptr;
  FnDigestVerifyInit EVP_DigestVerifyInit = nullptr;
  FnDigestVerify EVP_DigestVerify = nullptr;
  FnDigestUpdate EVP_DigestUpdate = nullptr;
  FnDigestFinalEx EVP_DigestFinal_ex = nullptr;

  static OpenSslLoader& instance() {
    static OpenSslLoader inst;
    return inst;
  }

 private:
  static bool verifyLoadedSymOrigin(void* handle, const char* symName) {
    void* sym = ::dlsym(handle, symName);
    if (!sym) return false;
    Dl_info dli{};
    if (::dladdr(sym, &dli) == 0 || !dli.dli_fname) return false;
    return isTrustedRootLibPath(dli.dli_fname);
  }

  OpenSslLoader() {
    void* cryptoHandle = nullptr;
    void* sslHandle = nullptr;

#ifdef __APPLE__
    // Never dlopen unversioned libcrypto.dylib / libssl.dylib on macOS 11+ (dyld aborts).
    struct DylibPair {
      const char* crypto;
      const char* ssl;
    };
    const DylibPair applePairs[] = {
      {"/usr/lib/libcrypto.55.dylib", "/usr/lib/libssl.56.dylib"},
      {"/usr/lib/libcrypto.53.dylib", "/usr/lib/libssl.55.dylib"},
      {"/usr/lib/libcrypto.52.dylib", "/usr/lib/libssl.55.dylib"},
      {"/usr/lib/libcrypto.50.dylib", "/usr/lib/libssl.52.dylib"},
      {"/usr/lib/libcrypto.48.dylib", "/usr/lib/libssl.50.dylib"},
      {"/usr/lib/libcrypto.46.dylib", "/usr/lib/libssl.48.dylib"},
      {"/usr/lib/libcrypto.44.dylib", "/usr/lib/libssl.46.dylib"},
      {"/usr/lib/libcrypto.42.dylib", "/usr/lib/libssl.44.dylib"},
      {nullptr, nullptr}
    };
    for (int i = 0; applePairs[i].crypto && applePairs[i].ssl; i++) {
      if (!isTrustedRootLibPath(applePairs[i].crypto) || !isTrustedRootLibPath(applePairs[i].ssl)) {
        continue;
      }
      void* ch = ::dlopen(applePairs[i].crypto, RTLD_LAZY | RTLD_GLOBAL);
      if (!ch) continue;
      if (!verifyLoadedSymOrigin(ch, "EVP_Digest")) {
        ::dlclose(ch);
        continue;
      }
      void* sh = ::dlopen(applePairs[i].ssl, RTLD_LAZY | RTLD_LOCAL);
      if (!sh) {
        ::dlclose(ch);
        continue;
      }
      const char* probeSym = ::dlsym(sh, "TLS_client_method") ? "TLS_client_method" : "SSLv23_client_method";
      if (!verifyLoadedSymOrigin(sh, probeSym)) {
        ::dlclose(sh);
        ::dlclose(ch);
        continue;
      }
      cryptoHandle = ch;
      sslHandle = sh;
      break;
    }
#else
    const char* cryptoLibs[] = {
      "libcrypto.so.3", "libcrypto.so.1.1", "libcrypto.so",
      nullptr
    };
    const char* sslLibs[] = {
      "libssl.so.3", "libssl.so.1.1", "libssl.so",
      nullptr
    };

    for (int i = 0; cryptoLibs[i]; i++) {
      if (std::strchr(cryptoLibs[i], '/') && !isTrustedRootLibPath(cryptoLibs[i])) continue;
      void* h = ::dlopen(cryptoLibs[i], RTLD_LAZY | RTLD_GLOBAL);
      if (h) {
        if (verifyLoadedSymOrigin(h, "EVP_Digest")) {
          cryptoHandle = h;
          break;
        }
        ::dlclose(h);
      }
    }

    for (int i = 0; sslLibs[i]; i++) {
      if (std::strchr(sslLibs[i], '/') && !isTrustedRootLibPath(sslLibs[i])) continue;
      void* h = ::dlopen(sslLibs[i], RTLD_LAZY | RTLD_LOCAL);
      if (h) {
        const char* probeSym = ::dlsym(h, "TLS_client_method") ? "TLS_client_method" : "SSLv23_client_method";
        if (verifyLoadedSymOrigin(h, probeSym)) {
          sslHandle = h;
          break;
        }
        ::dlclose(h);
      }
    }
#endif
    if (!sslHandle) {
      if (cryptoHandle) ::dlclose(cryptoHandle);
      return;
    }

    TLS_client_method = reinterpret_cast<FnTlsClientMethod>(::dlsym(sslHandle, "TLS_client_method"));
    if (!TLS_client_method) {
      TLS_client_method = reinterpret_cast<FnTlsClientMethod>(::dlsym(sslHandle, "SSLv23_client_method"));
    }
    SSL_CTX_new = reinterpret_cast<FnCtxNew>(::dlsym(sslHandle, "SSL_CTX_new"));
    SSL_CTX_free = reinterpret_cast<FnCtxFree>(::dlsym(sslHandle, "SSL_CTX_free"));
    SSL_CTX_set_verify = reinterpret_cast<FnCtxSetVerify>(::dlsym(sslHandle, "SSL_CTX_set_verify"));
    SSL_CTX_set_default_verify_paths = reinterpret_cast<FnCtxSetDefPaths>(::dlsym(sslHandle, "SSL_CTX_set_default_verify_paths"));
    SSL_CTX_ctrl = reinterpret_cast<FnCtxCtrl>(::dlsym(sslHandle, "SSL_CTX_ctrl"));
    SSL_new = reinterpret_cast<FnSslNew>(::dlsym(sslHandle, "SSL_new"));
    SSL_free = reinterpret_cast<FnSslFree>(::dlsym(sslHandle, "SSL_free"));
    SSL_set_fd = reinterpret_cast<FnSslSetFd>(::dlsym(sslHandle, "SSL_set_fd"));
    SSL_ctrl = reinterpret_cast<FnSslCtrl>(::dlsym(sslHandle, "SSL_ctrl"));
    SSL_set1_host = reinterpret_cast<FnSslSet1Host>(::dlsym(sslHandle, "SSL_set1_host"));
    SSL_get0_param = reinterpret_cast<FnSslGet0Param>(::dlsym(sslHandle, "SSL_get0_param"));
    SSL_connect = reinterpret_cast<FnSslConnect>(::dlsym(sslHandle, "SSL_connect"));
    SSL_read = reinterpret_cast<FnSslRead>(::dlsym(sslHandle, "SSL_read"));
    SSL_write = reinterpret_cast<FnSslWrite>(::dlsym(sslHandle, "SSL_write"));
    SSL_shutdown = reinterpret_cast<FnSslShutdown>(::dlsym(sslHandle, "SSL_shutdown"));
    SSL_pending = reinterpret_cast<FnSslPending>(::dlsym(sslHandle, "SSL_pending"));
    SSL_get_error = reinterpret_cast<FnSslGetError>(::dlsym(sslHandle, "SSL_get_error"));
    SSL_get_verify_result = reinterpret_cast<FnSslGetVerifyResult>(::dlsym(sslHandle, "SSL_get_verify_result"));
    SSL_get_peer_cert = reinterpret_cast<FnSslGetPeerCert>(::dlsym(sslHandle, "SSL_get1_peer_certificate"));
    if (!SSL_get_peer_cert) {
      SSL_get_peer_cert = reinterpret_cast<FnSslGetPeerCert>(::dlsym(sslHandle, "SSL_get_peer_certificate"));
    }

    void* cSrc = cryptoHandle ? cryptoHandle : sslHandle;
    X509_VERIFY_PARAM_set1_ip_asc = reinterpret_cast<FnVerifyParamSetIpAsc>(::dlsym(cSrc, "X509_VERIFY_PARAM_set1_ip_asc"));
    if (!X509_VERIFY_PARAM_set1_ip_asc) {
      X509_VERIFY_PARAM_set1_ip_asc = reinterpret_cast<FnVerifyParamSetIpAsc>(::dlsym(sslHandle, "X509_VERIFY_PARAM_set1_ip_asc"));
    }
    X509_VERIFY_PARAM_set1_host = reinterpret_cast<FnVerifyParamSetHost>(::dlsym(cSrc, "X509_VERIFY_PARAM_set1_host"));
    if (!X509_VERIFY_PARAM_set1_host) {
      X509_VERIFY_PARAM_set1_host = reinterpret_cast<FnVerifyParamSetHost>(::dlsym(sslHandle, "X509_VERIFY_PARAM_set1_host"));
    }
    X509_free = reinterpret_cast<FnX509Free>(::dlsym(cSrc, "X509_free"));
    if (!X509_free) X509_free = reinterpret_cast<FnX509Free>(::dlsym(sslHandle, "X509_free"));
    EVP_sha1 = reinterpret_cast<FnEvpMd>(::dlsym(cSrc, "EVP_sha1"));
    EVP_sha256 = reinterpret_cast<FnEvpMd>(::dlsym(cSrc, "EVP_sha256"));
    EVP_Digest = reinterpret_cast<FnEvpDigest>(::dlsym(cSrc, "EVP_Digest"));
    EVP_MD_CTX_new = reinterpret_cast<FnMdCtxNew>(::dlsym(cSrc, "EVP_MD_CTX_new"));
    if (!EVP_MD_CTX_new) EVP_MD_CTX_new = reinterpret_cast<FnMdCtxNew>(::dlsym(cSrc, "EVP_MD_CTX_create"));
    EVP_MD_CTX_free = reinterpret_cast<FnMdCtxFree>(::dlsym(cSrc, "EVP_MD_CTX_free"));
    if (!EVP_MD_CTX_free) EVP_MD_CTX_free = reinterpret_cast<FnMdCtxFree>(::dlsym(cSrc, "EVP_MD_CTX_destroy"));
    EVP_DigestInit_ex = reinterpret_cast<FnDigestInitEx>(::dlsym(cSrc, "EVP_DigestInit_ex"));
    EVP_DigestUpdate = reinterpret_cast<FnDigestUpdate>(::dlsym(cSrc, "EVP_DigestUpdate"));
    EVP_DigestFinal_ex = reinterpret_cast<FnDigestFinalEx>(::dlsym(cSrc, "EVP_DigestFinal_ex"));
    // Ed25519 (OpenSSL 1.1.1+) for verifying signed agent updates.
    EVP_PKEY_new_raw_public_key = reinterpret_cast<FnPkeyNewRawPub>(::dlsym(cSrc, "EVP_PKEY_new_raw_public_key"));
    EVP_PKEY_free = reinterpret_cast<FnPkeyFree>(::dlsym(cSrc, "EVP_PKEY_free"));
    EVP_DigestVerifyInit = reinterpret_cast<FnDigestVerifyInit>(::dlsym(cSrc, "EVP_DigestVerifyInit"));
    EVP_DigestVerify = reinterpret_cast<FnDigestVerify>(::dlsym(cSrc, "EVP_DigestVerify"));

    loaded = TLS_client_method && SSL_CTX_new && SSL_CTX_free && SSL_new && SSL_free && SSL_set_fd &&
             SSL_connect && SSL_read && SSL_write;
  }
};

class Sha256Hasher {
 public:
  Sha256Hasher() { reset(); }
  ~Sha256Hasher() { releaseEvp(); }
  Sha256Hasher(const Sha256Hasher&) = delete;
  Sha256Hasher& operator=(const Sha256Hasher&) = delete;

  void reset() {
    releaseEvp();
    finalized_ = false;
#ifdef __APPLE__
    ::CC_SHA256_Init(&ccCtx_);
    useFallback_ = false;
#else
    auto& ossl = OpenSslLoader::instance();
    if (ossl.EVP_MD_CTX_new && ossl.EVP_MD_CTX_free && ossl.EVP_DigestInit_ex &&
        ossl.EVP_DigestUpdate && ossl.EVP_DigestFinal_ex && ossl.EVP_sha256) {
      const void* md = ossl.EVP_sha256();
      void* ctx = md ? ossl.EVP_MD_CTX_new() : nullptr;
      if (ctx && ossl.EVP_DigestInit_ex(ctx, md, nullptr) == 1) {
        evpCtx_ = ctx;
        useFallback_ = false;
        return;
      }
      if (ctx) ossl.EVP_MD_CTX_free(ctx);
    }
    useFallback_ = true;
    fbInit();
#endif
  }

  void update(const uint8_t* data, size_t len) {
    if (!data || len == 0 || finalized_) return;
#ifdef __APPLE__
    size_t off = 0;
    while (off < len) {
      CC_LONG chunk = static_cast<CC_LONG>(std::min<size_t>(len - off, 0x40000000u));
      ::CC_SHA256_Update(&ccCtx_, data + off, chunk);
      off += chunk;
    }
#else
    if (!useFallback_ && evpCtx_) {
      OpenSslLoader::instance().EVP_DigestUpdate(evpCtx_, data, len);
    } else {
      fbUpdate(data, len);
    }
#endif
  }

  std::string finalHex() {
    uint8_t digest[32]{};
    if (!finalized_) {
      finalized_ = true;
#ifdef __APPLE__
      ::CC_SHA256_Final(digest, &ccCtx_);
#else
      if (!useFallback_ && evpCtx_) {
        unsigned int hlen = 0;
        OpenSslLoader::instance().EVP_DigestFinal_ex(evpCtx_, digest, &hlen);
      } else {
        fbFinal(digest);
      }
#endif
      std::memcpy(cachedDigest_, digest, 32);
    } else {
      std::memcpy(digest, cachedDigest_, 32);
    }
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (int i = 0; i < 32; ++i) {
      out.push_back(kHex[(digest[i] >> 4) & 0xF]);
      out.push_back(kHex[digest[i] & 0xF]);
    }
    return out;
  }

 private:
  void releaseEvp() {
#ifndef __APPLE__
    if (evpCtx_) {
      auto& ossl = OpenSslLoader::instance();
      if (ossl.EVP_MD_CTX_free) ossl.EVP_MD_CTX_free(evpCtx_);
      evpCtx_ = nullptr;
    }
#endif
  }

#ifdef __APPLE__
  CC_SHA256_CTX ccCtx_{};
#else
  void* evpCtx_ = nullptr;
  uint32_t fbState_[8]{};
  uint64_t fbBits_ = 0;
  uint8_t fbBuf_[64]{};
  size_t fbBufLen_ = 0;

  static inline uint32_t rotr32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

  void fbInit() {
    static const uint32_t kIv[8] = {
      0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    std::memcpy(fbState_, kIv, sizeof(fbState_));
    fbBits_ = 0;
    fbBufLen_ = 0;
  }

  void fbTransform(const uint8_t block[64]) {
    static const uint32_t kK[64] = {
      0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
      0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
      0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
      0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
      0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
      0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
      0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
      0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64]{};
    for (int i = 0; i < 16; ++i) {
      w[i] = (static_cast<uint32_t>(block[i * 4]) << 24) |
             (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
             (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
             static_cast<uint32_t>(block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
      uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
      uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = fbState_[0], b = fbState_[1], c = fbState_[2], d = fbState_[3];
    uint32_t e = fbState_[4], f = fbState_[5], g = fbState_[6], h = fbState_[7];
    for (int i = 0; i < 64; ++i) {
      uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
      uint32_t ch = (e & f) ^ ((~e) & g);
      uint32_t t1 = h + S1 + ch + kK[i] + w[i];
      uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
      uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
      uint32_t t2 = S0 + maj;
      h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    fbState_[0] += a; fbState_[1] += b; fbState_[2] += c; fbState_[3] += d;
    fbState_[4] += e; fbState_[5] += f; fbState_[6] += g; fbState_[7] += h;
  }

  void fbUpdate(const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
      fbBuf_[fbBufLen_++] = data[i];
      if (fbBufLen_ == 64) {
        fbTransform(fbBuf_);
        fbBits_ += 512;
        fbBufLen_ = 0;
      }
    }
  }

  void fbFinal(uint8_t out[32]) {
    fbBits_ += static_cast<uint64_t>(fbBufLen_) * 8ULL;
    fbBuf_[fbBufLen_++] = 0x80;
    if (fbBufLen_ > 56) {
      while (fbBufLen_ < 64) fbBuf_[fbBufLen_++] = 0x00;
      fbTransform(fbBuf_);
      fbBufLen_ = 0;
    }
    while (fbBufLen_ < 56) fbBuf_[fbBufLen_++] = 0x00;
    for (int s = 56; s >= 0; s -= 8) {
      fbBuf_[fbBufLen_++] = static_cast<uint8_t>((fbBits_ >> s) & 0xFF);
    }
    fbTransform(fbBuf_);
    for (int i = 0; i < 8; ++i) {
      out[i * 4 + 0] = static_cast<uint8_t>((fbState_[i] >> 24) & 0xFF);
      out[i * 4 + 1] = static_cast<uint8_t>((fbState_[i] >> 16) & 0xFF);
      out[i * 4 + 2] = static_cast<uint8_t>((fbState_[i] >> 8) & 0xFF);
      out[i * 4 + 3] = static_cast<uint8_t>(fbState_[i] & 0xFF);
    }
  }
#endif

  bool useFallback_ = false;
  bool finalized_ = false;
  uint8_t cachedDigest_[32]{};
};

inline bool sha256DigestHex(const uint8_t* data, size_t len, std::string& outHex) {
  Sha256Hasher h;
  h.update(data, len);
  outHex = h.finalHex();
  return outHex.size() == 64;
}

class SocketStream {
 public:
  std::atomic<int> fd{-1};
  void* ctx = nullptr;
  void* ssl = nullptr;
  mutable std::mutex sslMtx;

  ~SocketStream() { close(); }

  void close() {
    std::lock_guard<std::mutex> lk(sslMtx);
    if (ssl || ctx) {
      auto& ossl = OpenSslLoader::instance();
      if (ssl && ossl.loaded) {
        if (ossl.SSL_shutdown) ossl.SSL_shutdown(ssl);
        ossl.SSL_free(ssl);
        ssl = nullptr;
      }
      if (ctx && ossl.loaded) {
        ossl.SSL_CTX_free(ctx);
        ctx = nullptr;
      }
    }
    int curFd = fd.exchange(-1);
    if (curFd >= 0) {
      ::close(curFd);
    }
  }

  bool connectTo(const std::string& host, uint16_t port, bool useTls, bool allowSelfSigned, int timeoutMs = 10000) {
    close();
    struct addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    std::string portStr = std::to_string(port);
    if (::getaddrinfo(host.c_str(), portStr.c_str(), &hints, &res) != 0 || !res) {
      return false;
    }

    int connectedFd = -1;
    // Try IPv4 first on dual-stack hosts so server logs public IPv4 natively when reachable, then fall back to IPv6
    for (int pass = 0; pass < 2 && connectedFd < 0; ++pass) {
    for (struct addrinfo* p = res; p; p = p->ai_next) {
      if (pass == 0 && p->ai_family != AF_INET) continue;
      if (pass == 1 && p->ai_family == AF_INET) continue;
      int sockType = p->ai_socktype;
#ifdef SOCK_CLOEXEC
      sockType |= SOCK_CLOEXEC;
#endif
      int s = ::socket(p->ai_family, sockType, p->ai_protocol);
      if (s < 0) continue;
      setFdCloexec(s);

      int flags = ::fcntl(s, F_GETFL, 0);
      if (flags < 0) flags = 0;
      ::fcntl(s, F_SETFL, flags | O_NONBLOCK);
      int rc = ::connect(s, p->ai_addr, p->ai_addrlen);
      if (rc != 0 && errno != EINPROGRESS) {
        ::close(s);
        continue;
      }
      if (rc != 0) {
        struct pollfd pfd{s, POLLOUT, 0};
        int pr = ::poll(&pfd, 1, timeoutMs);
        int soErr = 0;
        socklen_t soLen = sizeof(soErr);
        if (pr <= 0 || ::getsockopt(s, SOL_SOCKET, SO_ERROR, &soErr, &soLen) != 0 || soErr != 0) {
          ::close(s);
          continue;
        }
      }
      int one = 1;
      ::setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
      connectedFd = s;
      break;
    }
    }
    ::freeaddrinfo(res);
    if (connectedFd < 0) return false;
    fd.store(connectedFd);

    if (useTls) {
      auto& ossl = OpenSslLoader::instance();
      if (!ossl.loaded) {
        close();
        return false;
      }
      void* newCtx = ossl.SSL_CTX_new(ossl.TLS_client_method());
      if (!newCtx) {
        close();
        return false;
      }
      if (ossl.SSL_CTX_ctrl) {
        ossl.SSL_CTX_ctrl(newCtx, 123 /* SSL_CTRL_SET_MIN_PROTO_VERSION */, 0x0303 /* TLS1_2_VERSION */, nullptr);
        ossl.SSL_CTX_ctrl(newCtx, 33 /* SSL_CTRL_MODE */, 0x1L | 0x2L /* SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER */, nullptr);
      }

      if (!allowSelfSigned) {
        if (!ossl.SSL_CTX_set_verify || !ossl.SSL_CTX_set_default_verify_paths ||
            !ossl.SSL_get_verify_result || !ossl.SSL_get_peer_cert || !ossl.X509_free) {
          ossl.SSL_CTX_free(newCtx);
          close();
          return false;
        }
        if (ossl.SSL_CTX_set_default_verify_paths(newCtx) != 1) {
          ossl.SSL_CTX_free(newCtx);
          close();
          return false;
        }
        ossl.SSL_CTX_set_verify(newCtx, 1 /* SSL_VERIFY_PEER */, nullptr);
      } else if (ossl.SSL_CTX_set_verify) {
        ossl.SSL_CTX_set_verify(newCtx, 0 /* SSL_VERIFY_NONE */, nullptr);
      }

      void* newSsl = ossl.SSL_new(newCtx);
      if (!newSsl) {
        ossl.SSL_CTX_free(newCtx);
        close();
        return false;
      }
      {
        std::lock_guard<std::mutex> lk(sslMtx);
        ctx = newCtx;
        ssl = newSsl;
        ossl.SSL_set_fd(ssl, connectedFd);
      }

      struct in_addr ipv4{};
      struct in6_addr ipv6{};
      bool isIpLit = (::inet_pton(AF_INET, host.c_str(), &ipv4) == 1) ||
                     (::inet_pton(AF_INET6, host.c_str(), &ipv6) == 1);
      if (!isIpLit && ossl.SSL_ctrl) {
        std::lock_guard<std::mutex> lk(sslMtx);
        ossl.SSL_ctrl(ssl, 55 /* SSL_CTRL_SET_TLSEXT_HOSTNAME */, 0, const_cast<char*>(host.c_str()));
      }
      if (!allowSelfSigned) {
        std::lock_guard<std::mutex> lk(sslMtx);
        if (isIpLit) {
          if (!ossl.SSL_get0_param || !ossl.X509_VERIFY_PARAM_set1_ip_asc) {
            // Release lock before close()
          } else {
            void* vparam = ossl.SSL_get0_param(ssl);
            if (!vparam || ossl.X509_VERIFY_PARAM_set1_ip_asc(vparam, host.c_str()) != 1) {
              vparam = nullptr;
            }
            if (vparam) goto verify_configured;
          }
        } else if (ossl.SSL_set1_host && ossl.SSL_set1_host(ssl, host.c_str()) == 1) {
          goto verify_configured;
        } else if (ossl.SSL_get0_param && ossl.X509_VERIFY_PARAM_set1_host) {
          void* vparam = ossl.SSL_get0_param(ssl);
          if (vparam && ossl.X509_VERIFY_PARAM_set1_host(vparam, host.c_str(), host.size()) == 1) {
            goto verify_configured;
          }
        }
      }
      if (!allowSelfSigned) {
        close();
        return false;
      }

verify_configured:
      int64_t deadline = getMonotonicMs() + timeoutMs;
      while (true) {
        int rc = 0;
        int err = 0;
        bool missingSsl = false;
        {
          std::lock_guard<std::mutex> lk(sslMtx);
          if (!ssl) {
            missingSsl = true;
          } else {
            rc = ossl.SSL_connect(ssl);
            if (rc != 1 && ossl.SSL_get_error) err = ossl.SSL_get_error(ssl, rc);
          }
        }
        if (missingSsl) { close(); return false; }
        if (rc == 1) break;
        if (err != 2 /* SSL_ERROR_WANT_READ */ && err != 3 /* SSL_ERROR_WANT_WRITE */) {
          close();
          return false;
        }
        int64_t rem = deadline - getMonotonicMs();
        if (rem <= 0) {
          close();
          return false;
        }
        struct pollfd pfd{connectedFd, static_cast<short>(err == 3 ? POLLOUT : POLLIN), 0};
        int pr = ::poll(&pfd, 1, static_cast<int>(rem));
        if (pr <= 0) {
          close();
          return false;
        }
      }

      if (!allowSelfSigned) {
        std::lock_guard<std::mutex> lk(sslMtx);
        if (!ssl || ossl.SSL_get_verify_result(ssl) != 0) {
          // Unlock before calling close()
        } else {
          void* peerCert = ossl.SSL_get_peer_cert(ssl);
          if (peerCert) {
            ossl.X509_free(peerCert);
            return true;
          }
        }
        // fall through to close()
      } else {
        return true;
      }
      close();
      return false;
    }
    return true;
  }

  bool sendAll(const void* buf, size_t len, int timeoutMs = 10000) {
    const uint8_t* ptr = static_cast<const uint8_t*>(buf);
    size_t off = 0;
    int64_t deadline = getMonotonicMs() + timeoutMs;
    while (off < len) {
      int curFd = -1;
      ssize_t w = 0;
      bool usedSsl = false;
      int sslErr = 0;
      int savedErrno = 0;
      {
        std::lock_guard<std::mutex> lk(sslMtx);
        curFd = fd.load();
        if (curFd < 0) return false;
        if (ssl) {
          usedSsl = true;
          auto& ossl = OpenSslLoader::instance();
          w = ossl.SSL_write(ssl, ptr + off, static_cast<int>(len - off));
          if (w <= 0 && ossl.SSL_get_error) {
            sslErr = ossl.SSL_get_error(ssl, static_cast<int>(w));
          }
        } else {
#ifdef MSG_NOSIGNAL
          w = ::send(curFd, ptr + off, len - off, MSG_NOSIGNAL);
#else
          w = ::send(curFd, ptr + off, len - off, 0);
#endif
          savedErrno = errno;
        }
      }
      if (w > 0) {
        off += static_cast<size_t>(w);
        continue;
      }
      short waitEv = 0;
      if (usedSsl) {
        if (sslErr == 3 /* SSL_ERROR_WANT_WRITE */) waitEv = POLLOUT;
        else if (sslErr == 2 /* SSL_ERROR_WANT_READ */) waitEv = POLLIN;
        else return false;
      } else {
        if (savedErrno == EINTR) continue;
        if (savedErrno == EAGAIN || savedErrno == EWOULDBLOCK) waitEv = POLLOUT;
        else return false;
      }
      int64_t rem = deadline - getMonotonicMs();
      if (rem <= 0) return false;
      struct pollfd pfd{curFd, waitEv, 0};
      int pr = ::poll(&pfd, 1, static_cast<int>(rem));
      if (pr < 0 && errno == EINTR) continue;
      if (pr <= 0) return false;
    }
    return true;
  }

  bool hasBufferedTlsData() const {
    std::lock_guard<std::mutex> lk(sslMtx);
    if (!ssl) return false;
    auto& ossl = OpenSslLoader::instance();
    return ossl.SSL_pending && ossl.SSL_pending(ssl) > 0;
  }

  int waitReadable(int timeoutMs) const {
    if (hasBufferedTlsData()) return 1;
    int curFd = fd.load();
    if (curFd < 0) return -1;
    struct pollfd pfd{curFd, POLLIN, 0};
    int r = ::poll(&pfd, 1, timeoutMs);
    if (r < 0) return (errno == EINTR) ? 0 : -1;
    if (r == 0) return 0;
    return (pfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) ? 1 : 0;
  }

  ssize_t recvSome(void* buf, size_t cap, bool* outWouldBlock = nullptr) {
    if (outWouldBlock) *outWouldBlock = false;
    std::lock_guard<std::mutex> lk(sslMtx);
    int curFd = fd.load();
    if (curFd < 0) return -1;
    if (ssl) {
      auto& ossl = OpenSslLoader::instance();
      int r = ossl.SSL_read(ssl, buf, static_cast<int>(cap));
      if (r > 0) return r;
      int err = ossl.SSL_get_error ? ossl.SSL_get_error(ssl, r) : 0;
      if (err == 2 /* SSL_ERROR_WANT_READ */ || err == 3 /* SSL_ERROR_WANT_WRITE */) {
        if (outWouldBlock) *outWouldBlock = true;
        return 0;
      }
      return (r == 0 || err == 6 /* SSL_ERROR_ZERO_RETURN */) ? 0 : -1;
    }
    ssize_t r = ::recv(curFd, buf, cap, 0);
    if (r < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        if (outWouldBlock) *outWouldBlock = true;
        return 0;
      }
      return -1;
    }
    return r;
  }
};

struct HttpResponse {
  int statusCode = 0;
  std::string body;
};

inline HttpResponse readHttpResponseNonBlocking(SocketStream& sock, size_t maxBytes, int timeoutMs) {
  HttpResponse resp;
  std::string raw;
  char buf[8192];
  int64_t deadline = getMonotonicMs() + timeoutMs;
  bool eof = false;
  while (raw.size() < maxBytes) {
    int64_t rem = deadline - getMonotonicMs();
    if (rem <= 0) return resp;
    int wr = sock.waitReadable(static_cast<int>(rem));
    if (wr <= 0) return resp;
    bool wouldBlock = false;
    size_t want = std::min<size_t>(sizeof(buf), maxBytes - raw.size());
    ssize_t n = sock.recvSome(buf, want, &wouldBlock);
    if (n > 0) {
      raw.append(buf, static_cast<size_t>(n));
      continue;
    }
    if (n == 0 && wouldBlock) continue;
    if (n < 0) return resp;
    eof = true;
    break;
  }
  if (!eof) {
    // Check whether more bytes remain past maxBytes; fail closed on truncation
    bool wouldBlock = false;
    char extra = 0;
    ssize_t chk = sock.recvSome(&extra, 1, &wouldBlock);
    if (chk > 0 || wouldBlock) return resp;
  }

  size_t hdrEnd = raw.find("\r\n\r\n");
  if (hdrEnd == std::string::npos) return resp;
  std::string hdrs = raw.substr(0, hdrEnd);
  std::string body = raw.substr(hdrEnd + 4);

  size_t lineEnd = hdrs.find("\r\n");
  std::string statusLine = (lineEnd == std::string::npos) ? hdrs : hdrs.substr(0, lineEnd);
  size_t sp1 = statusLine.find(' ');
  int parsedStatus = (sp1 != std::string::npos) ? std::atoi(statusLine.c_str() + sp1 + 1) : 0;

  std::string loHdrs = toLowerAscii(hdrs);
  if (loHdrs.find("transfer-encoding: chunked") != std::string::npos) {
    std::string decoded;
    size_t p = 0;
    bool sawZeroChunk = false;
    while (p < body.size()) {
      size_t crlf = body.find("\r\n", p);
      if (crlf == std::string::npos) return resp;
      errno = 0;
      char* endPtr = nullptr;
      std::string szLine = body.substr(p, crlf - p);
      unsigned long long parsedChunk = std::strtoull(szLine.c_str(), &endPtr, 16);
      if (errno == ERANGE || endPtr == szLine.c_str() || parsedChunk > 64ULL * 1024ULL * 1024ULL) {
        return resp;
      }
      size_t chunkSz = static_cast<size_t>(parsedChunk);
      p = crlf + 2;
      if (chunkSz == 0) {
        sawZeroChunk = true;
        break;
      }
      if (chunkSz > body.size() - p || decoded.size() + chunkSz > 64U * 1024U * 1024U) return resp;
      decoded.append(body, p, chunkSz);
      if (body.size() - p - chunkSz < 2) return resp;
      p += chunkSz + 2;
    }
    if (!sawZeroChunk) return resp;
    resp.body = std::move(decoded);
  } else {
    size_t clPos = loHdrs.find("\r\ncontent-length:");
    if (clPos != std::string::npos) {
      size_t expectedLen = static_cast<size_t>(std::strtoull(loHdrs.c_str() + clPos + 17, nullptr, 10));
      if (body.size() < expectedLen) return resp;
      if (body.size() > expectedLen) body.resize(expectedLen);
    }
    resp.body = std::move(body);
  }
  resp.statusCode = parsedStatus;
  return resp;
}

inline HttpResponse httpGetBinary(
    const std::string& urlStr,
    const std::map<std::string, std::string>& extraHeaders,
    bool allowSelfSigned,
    int timeoutMs = 45000) {
  HttpResponse resp;
  ParsedUrl u = parseUrl(urlStr);
  if (!u.valid) return resp;

  SocketStream sock;
  if (!sock.connectTo(u.host, u.port, u.useTls, allowSelfSigned, timeoutMs)) {
    return resp;
  }

  std::ostringstream req;
  req << "GET " << u.path << " HTTP/1.1\r\n"
      << "Host: " << formatHttpHostHeader(u) << "\r\n"
      << "User-Agent: VitrinePosixAgent/3.0\r\n"
      << "Connection: close\r\n";
  for (const auto& kv : extraHeaders) {
    req << kv.first << ": " << kv.second << "\r\n";
  }
  req << "\r\n";
  std::string rawReq = req.str();
  if (!sock.sendAll(rawReq.data(), rawReq.size(), timeoutMs)) {
    return resp;
  }

  return readHttpResponseNonBlocking(sock, 64 * 1024 * 1024, timeoutMs);
}

inline HttpResponse httpPostJson(
    const std::string& urlStr,
    const std::string& jsonBody,
    const std::map<std::string, std::string>& extraHeaders,
    bool allowSelfSigned,
    int timeoutMs = 15000) {
  HttpResponse resp;
  ParsedUrl u = parseUrl(urlStr);
  if (!u.valid) return resp;

  SocketStream sock;
  if (!sock.connectTo(u.host, u.port, u.useTls, allowSelfSigned, timeoutMs)) {
    return resp;
  }

  std::ostringstream req;
  req << "POST " << u.path << " HTTP/1.1\r\n"
      << "Host: " << formatHttpHostHeader(u) << "\r\n"
      << "User-Agent: VitrinePosixAgent/3.0\r\n"
      << "Connection: close\r\n"
      << "Content-Type: application/json\r\n"
      << "Content-Length: " << jsonBody.size() << "\r\n";
  for (const auto& kv : extraHeaders) {
    req << kv.first << ": " << kv.second << "\r\n";
  }
  req << "\r\n" << jsonBody;
  std::string rawReq = req.str();
  if (!sock.sendAll(rawReq.data(), rawReq.size(), timeoutMs)) {
    return resp;
  }

  return readHttpResponseNonBlocking(sock, 4 * 1024 * 1024, timeoutMs);
}

class WsClient {
 public:
  SocketStream stream;
  std::string rxBuf;
  std::string assembled;
  int assembledOpcode = 0;
  std::mutex sendMtx;
  std::atomic<bool> connected{false};

  void close() {
    if (connected.exchange(false)) {
      sendFrame(0x8, "\x03\xe8");
    }
    stream.close();
    rxBuf.clear();
    assembled.clear();
    assembledOpcode = 0;
  }

  bool connect(
      const std::string& wsUrl,
      const std::map<std::string, std::string>& extraHeaders,
      bool allowSelfSigned,
      int timeoutMs = 10000) {
    close();
    ParsedUrl u = parseUrl(wsUrl);
    if (!u.valid) return false;

    if (!stream.connectTo(u.host, u.port, u.useTls, allowSelfSigned, timeoutMs)) {
      return false;
    }

    uint8_t nonce[16]{};
    if (!fillCsprngBytes(nonce, sizeof(nonce))) {
      close();
      return false;
    }
    std::string wsKey = base64Encode(nonce, sizeof(nonce));

    std::ostringstream req;
    req << "GET " << u.path << " HTTP/1.1\r\n"
        << "Host: " << formatHttpHostHeader(u) << "\r\n"
        << "Upgrade: websocket\r\n"
        << "Connection: Upgrade\r\n"
        << "Sec-WebSocket-Key: " << wsKey << "\r\n"
        << "Sec-WebSocket-Version: 13\r\n";
    for (const auto& kv : extraHeaders) {
      req << kv.first << ": " << kv.second << "\r\n";
    }
    req << "\r\n";

    std::string rawReq = req.str();
    if (!stream.sendAll(rawReq.data(), rawReq.size(), timeoutMs)) {
      close();
      return false;
    }

    char tmp[2048];
    size_t hdrEnd = std::string::npos;
    int64_t deadline = getMonotonicMs() + timeoutMs;
    while (rxBuf.size() < 32768) {
      int64_t rem = deadline - getMonotonicMs();
      if (rem <= 0) {
        close();
        return false;
      }
      int wr = stream.waitReadable(static_cast<int>(rem));
      if (wr <= 0) {
        close();
        return false;
      }
      bool wouldBlock = false;
      ssize_t n = stream.recvSome(tmp, sizeof(tmp), &wouldBlock);
      if (n == 0 && wouldBlock) continue;
      if (n <= 0) {
        close();
        return false;
      }
      rxBuf.append(tmp, static_cast<size_t>(n));
      hdrEnd = rxBuf.find("\r\n\r\n");
      if (hdrEnd != std::string::npos) break;
    }
    if (hdrEnd == std::string::npos) {
      close();
      return false;
    }

    std::string hdrs = rxBuf.substr(0, hdrEnd);
    rxBuf.erase(0, hdrEnd + 4);

    size_t firstCr = hdrs.find("\r\n");
    std::string statusLine = (firstCr == std::string::npos) ? hdrs : hdrs.substr(0, firstCr);
    if (statusLine.rfind("HTTP/1.1 101", 0) != 0) {
      close();
      return false;
    }

    // Verify Sec-WebSocket-Accept = Base64(SHA-1(wsKey + magic))
    std::string acceptSrc = wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    uint8_t digest[20]{};
#ifdef __APPLE__
    CC_SHA1(acceptSrc.data(), static_cast<CC_LONG>(acceptSrc.size()), digest);
#else
    auto& ossl = OpenSslLoader::instance();
    if (ossl.EVP_Digest && ossl.EVP_sha1) {
      const void* md = ossl.EVP_sha1();
      unsigned int dlen = 0;
      if (!md || ossl.EVP_Digest(acceptSrc.data(), acceptSrc.size(), digest, &dlen, md, nullptr) != 1 || dlen != 20) {
        sha1DigestFallback(reinterpret_cast<const uint8_t*>(acceptSrc.data()), acceptSrc.size(), digest);
      }
    } else {
      sha1DigestFallback(reinterpret_cast<const uint8_t*>(acceptSrc.data()), acceptSrc.size(), digest);
    }
#endif
    std::string expectedAccept = base64Encode(digest, 20);

    std::string gotAccept;
    size_t pos = (firstCr == std::string::npos) ? hdrs.size() : (firstCr + 2);
    while (pos < hdrs.size()) {
      size_t nl = hdrs.find("\r\n", pos);
      std::string line = (nl == std::string::npos) ? hdrs.substr(pos) : hdrs.substr(pos, nl - pos);
      size_t col = line.find(':');
      if (col != std::string::npos) {
        std::string k = toLowerAscii(trimStr(line.substr(0, col)));
        if (k == "sec-websocket-accept") {
          gotAccept = trimStr(line.substr(col + 1));
          break;
        }
      }
      if (nl == std::string::npos) break;
      pos = nl + 2;
    }
    if (gotAccept != expectedAccept) {
      close();
      return false;
    }

    connected.store(true);
    return true;
  }

  bool sendFrame(uint8_t opcode, const uint8_t* data, size_t plen) {
    std::lock_guard<std::mutex> lk(sendMtx);
    if (stream.fd.load() < 0) return false;
    std::vector<uint8_t> frame;
    frame.reserve(plen + 16);
    frame.push_back(static_cast<uint8_t>(0x80 | (opcode & 0x0F)));

    if (plen <= 125) {
      frame.push_back(static_cast<uint8_t>(0x80 | plen));
    } else if (plen <= 65535) {
      frame.push_back(static_cast<uint8_t>(0x80 | 126));
      frame.push_back(static_cast<uint8_t>((plen >> 8) & 0xFF));
      frame.push_back(static_cast<uint8_t>(plen & 0xFF));
    } else {
      frame.push_back(static_cast<uint8_t>(0x80 | 127));
      for (int s = 56; s >= 0; s -= 8) {
        frame.push_back(static_cast<uint8_t>((static_cast<uint64_t>(plen) >> s) & 0xFF));
      }
    }

    uint8_t mask[4]{};
    if (!fillCsprngBytes(mask, sizeof(mask))) {
      return false;
    }
    frame.insert(frame.end(), mask, mask + 4);

    if (data && plen > 0) {
      size_t baseOff = frame.size();
      frame.resize(baseOff + plen);
      for (size_t i = 0; i < plen; i++) {
        frame[baseOff + i] = data[i] ^ mask[i & 3];
      }
    }
    return stream.sendAll(frame.data(), frame.size());
  }

  bool sendFrame(uint8_t opcode, const std::string& payload) {
    return sendFrame(opcode, reinterpret_cast<const uint8_t*>(payload.data()), payload.size());
  }

  bool sendText(const std::string& text) {
    return connected.load() && sendFrame(0x1, text);
  }

  bool sendBinary(const uint8_t* data, size_t len) {
    if (!connected.load() || !data || len == 0) return false;
    return sendFrame(0x2, data, len);
  }

  // Returns 1 if message decoded, 0 on timeout, -1 on close/error
  int pollMessage(int timeoutMs, std::string& outPayload, bool& outIsBinary) {
    outPayload.clear();
    outIsBinary = false;
    if (!connected.load()) return -1;

    int64_t deadline = getMonotonicMs() + timeoutMs;
    while (true) {
      while (rxBuf.size() >= 2) {
        const uint8_t b0 = static_cast<uint8_t>(rxBuf[0]);
        const uint8_t b1 = static_cast<uint8_t>(rxBuf[1]);
        const bool fin = (b0 & 0x80) != 0;
        const uint8_t opcode = b0 & 0x0F;
        const bool masked = (b1 & 0x80) != 0;
        uint64_t plen = b1 & 0x7F;
        size_t hdrLen = 2;
        if (plen == 126) {
          if (rxBuf.size() < 4) break;
          plen = (static_cast<uint64_t>(static_cast<uint8_t>(rxBuf[2])) << 8) |
                 static_cast<uint64_t>(static_cast<uint8_t>(rxBuf[3]));
          hdrLen = 4;
        } else if (plen == 127) {
          if (rxBuf.size() < 10) break;
          plen = 0;
          for (int i = 0; i < 8; i++) {
            plen = (plen << 8) | static_cast<uint64_t>(static_cast<uint8_t>(rxBuf[2 + i]));
          }
          hdrLen = 10;
        }
        if (masked) hdrLen += 4;
        if (plen > 4 * 1024 * 1024) {
          close();
          return -1;
        }
        if (rxBuf.size() < hdrLen + plen) break;

        std::string payload = rxBuf.substr(hdrLen, static_cast<size_t>(plen));
        if (masked) {
          const uint8_t* m = reinterpret_cast<const uint8_t*>(rxBuf.data() + hdrLen - 4);
          for (size_t i = 0; i < payload.size(); i++) {
            payload[i] = static_cast<char>(static_cast<uint8_t>(payload[i]) ^ m[i & 3]);
          }
        }
        rxBuf.erase(0, hdrLen + static_cast<size_t>(plen));

        if (opcode == 0x8) {
          connected.store(false);
          stream.close();
          return -1;
        }
        if (opcode == 0x9) {
          sendFrame(0xA, payload);
          continue;
        }
        if (opcode == 0xA) {
          continue;
        }
        if (opcode != 0x0) {
          assembledOpcode = opcode;
          assembled = std::move(payload);
        } else {
          if (assembled.size() + payload.size() > 4 * 1024 * 1024) {
            close();
            return -1;
          }
          assembled += payload;
        }
        if (fin && (assembledOpcode == 0x1 || assembledOpcode == 0x2)) {
          outIsBinary = (assembledOpcode == 0x2);
          outPayload = std::move(assembled);
          assembled.clear();
          assembledOpcode = 0;
          return 1;
        }
      }

      int64_t rem = deadline - getMonotonicMs();
      if (rem < 0) rem = 0;
      int wr = stream.waitReadable(static_cast<int>(rem));
      if (wr < 0) {
        close();
        return -1;
      }
      if (wr == 0) {
        return 0;
      }
      char tmp[8192];
      bool wouldBlock = false;
      ssize_t n = stream.recvSome(tmp, sizeof(tmp), &wouldBlock);
      if (n == 0 && wouldBlock) {
        if (getMonotonicMs() >= deadline) return 0;
        continue;
      }
      if (n <= 0) {
        close();
        return -1;
      }
      if (rxBuf.size() + static_cast<size_t>(n) > 8 * 1024 * 1024) {
        close();
        return -1;
      }
      rxBuf.append(tmp, static_cast<size_t>(n));
    }
  }

  int pollMessage(int timeoutMs, std::string& outText) {
    bool isBin = false;
    return pollMessage(timeoutMs, outText, isBin);
  }
};

}  // namespace vitrine_posix


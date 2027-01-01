// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <wintrust.h>
#include <softpub.h>
#include <sddl.h>
#include <aclapi.h>
#include <lm.h>
#include <iphlpapi.h>
#include <wtsapi32.h>
#include <tlhelp32.h>
#include <shellapi.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <map>
#include <string>
#include <utility>
#include <vector>

#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 0x00000800
#endif
#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3 0x00002000
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif
#ifndef ERROR_ELEVATION_REQUIRED
#define ERROR_ELEVATION_REQUIRED 740L
#endif

namespace vitrine {

inline std::wstring utf8ToWide(const std::string& str) {
  if (str.empty()) return L"";
  int len = MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), nullptr, 0);
  if (len <= 0) return L"";
  std::wstring out(static_cast<size_t>(len), L'\0');
  MultiByteToWideChar(CP_UTF8, 0, str.data(), static_cast<int>(str.size()), &out[0], len);
  return out;
}

inline std::string wideToUtf8(const std::wstring& wstr) {
  if (wstr.empty()) return "";
  int len = WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), nullptr, 0, nullptr, nullptr);
  if (len <= 0) return "";
  std::string out(static_cast<size_t>(len), '\0');
  WideCharToMultiByte(CP_UTF8, 0, wstr.data(), static_cast<int>(wstr.size()), &out[0], len, nullptr, nullptr);
  return out;
}

inline std::string trimAscii(const std::string& s) {
  size_t a = 0;
  while (a < s.size() && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) a++;
  size_t b = s.size();
  while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) b--;
  return s.substr(a, b - a);
}

inline std::string toLowerAscii(const std::string& s) {
  std::string out = s;
  for (char& ch : out) {
    ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  }
  return out;
}

inline std::string sanitizeIdentifier(const std::string& raw, const std::string& fallback, size_t maxLen = 48) {
  std::string out;
  for (unsigned char ch : raw) {
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-') {
      out.push_back(static_cast<char>(ch));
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
          std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

inline std::string fmtInt(int64_t v) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%lld", static_cast<long long>(v));
  return std::string(buf);
}

inline std::string fmtUint64(uint64_t v) {
  char buf[32];
  std::snprintf(buf, sizeof(buf), "%llu", static_cast<unsigned long long>(v));
  return std::string(buf);
}

inline std::string fmtDouble(double v) {
  if (!std::isfinite(v)) return "0";
  if (v >= -9007199254740991.0 && v <= 9007199254740991.0) {
    int64_t iv = static_cast<int64_t>(v);
    if (static_cast<double>(iv) == v) {
      return fmtInt(iv);
    }
  }
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%.15g", v);
  return std::string(buf);
}

inline std::string urlEncodeAscii(const std::string& raw) {
  std::string out;
  out.reserve(raw.size() + 16);
  for (unsigned char c : raw) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
      out.push_back(static_cast<char>(c));
    } else {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "%%%02X", static_cast<unsigned int>(c));
      out += buf;
    }
  }
  return out;
}

// ============================================================================
// Recursive-Descent Lightweight JSON Value Parser & Serializer Helpers
// ============================================================================
struct JsonVal {
  enum Type { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ };
  Type type = J_NULL;
  bool boolVal = false;
  double numVal = 0.0;
  std::string strVal;
  std::vector<JsonVal> arrVal;
  std::vector<std::pair<std::string, JsonVal>> objVal;

  const JsonVal* get(const std::string& k) const {
    if (type != J_OBJ) return nullptr;
    for (const auto& kv : objVal) {
      if (kv.first == k) return &kv.second;
    }
    return nullptr;
  }

  void setObj(const std::string& k, JsonVal v) {
    type = J_OBJ;
    for (auto& kv : objVal) {
      if (kv.first == k) {
        kv.second = std::move(v);
        return;
      }
    }
    objVal.emplace_back(k, std::move(v));
  }

  std::string getStr(const std::string& k, const std::string& def = "") const {
    const JsonVal* v = get(k);
    if (!v) return def;
    if (v->type == J_STR) return v->strVal;
    if (v->type == J_NUM) return fmtDouble(v->numVal);
    return def;
  }

  bool getBool(const std::string& k, bool def = false) const {
    const JsonVal* v = get(k);
    if (!v) return def;
    if (v->type == J_BOOL) return v->boolVal;
    if (v->type == J_NUM) return v->numVal != 0.0;
    if (v->type == J_STR) return v->strVal == "true" || v->strVal == "1";
    return def;
  }

  int64_t getInt(const std::string& k, int64_t def = 0) const {
    const JsonVal* v = get(k);
    if (!v) return def;
    if (v->type == J_NUM) return static_cast<int64_t>(v->numVal);
    if (v->type == J_BOOL) return v->boolVal ? 1 : 0;
    if (v->type == J_STR && !v->strVal.empty()) return std::strtoll(v->strVal.c_str(), nullptr, 10);
    return def;
  }
};

class JsonParser {
 public:
  explicit JsonParser(const std::string& src) : s_(src), pos_(0) {}

  bool parse(JsonVal& out) {
    skipWs();
    if (pos_ >= s_.size()) return false;
    return parseValue(out, 0);
  }

 private:
  const std::string& s_;
  size_t pos_;

  void skipWs() {
    while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
      pos_++;
    }
  }

  static void appendUtf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
      out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
      out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
      out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
  }

  bool parseHex4(uint32_t& out) {
    if (pos_ + 4 > s_.size()) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
      char c = s_[pos_++];
      v <<= 4;
      if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
      else return false;
    }
    out = v;
    return true;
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
            uint32_t cp = 0;
            if (!parseHex4(cp)) return false;
            if (cp >= 0xD800 && cp <= 0xDBFF && pos_ + 2 <= s_.size() && s_[pos_] == '\\' && s_[pos_ + 1] == 'u') {
              size_t save = pos_;
              pos_ += 2;
              uint32_t low = 0;
              if (parseHex4(low) && low >= 0xDC00 && low <= 0xDFFF) {
                cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
              } else {
                pos_ = save;
              }
            }
            appendUtf8(out, cp);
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
    if (c == '{') {
      out = JsonVal{};
      out.type = JsonVal::J_OBJ;
      pos_++;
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
        out.setObj(key, std::move(val));
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == ',') { pos_++; continue; }
        if (pos_ < s_.size() && s_[pos_] == '}') { pos_++; return true; }
        return false;
      }
      return false;
    }
    if (c == '[') {
      out = JsonVal{};
      out.type = JsonVal::J_ARR;
      pos_++;
      skipWs();
      if (pos_ < s_.size() && s_[pos_] == ']') { pos_++; return true; }
      while (pos_ < s_.size()) {
        JsonVal elem;
        if (!parseValue(elem, depth + 1)) return false;
        out.arrVal.push_back(std::move(elem));
        skipWs();
        if (pos_ < s_.size() && s_[pos_] == ',') { pos_++; continue; }
        if (pos_ < s_.size() && s_[pos_] == ']') { pos_++; return true; }
        return false;
      }
      return false;
    }
    if (c == '"') {
      out = JsonVal{};
      out.type = JsonVal::J_STR;
      return parseString(out.strVal);
    }
    if (s_.compare(pos_, 4, "true") == 0) {
      out = JsonVal{}; out.type = JsonVal::J_BOOL; out.boolVal = true; pos_ += 4; return true;
    }
    if (s_.compare(pos_, 5, "false") == 0) {
      out = JsonVal{}; out.type = JsonVal::J_BOOL; out.boolVal = false; pos_ += 5; return true;
    }
    if (s_.compare(pos_, 4, "null") == 0) {
      out = JsonVal{}; out.type = JsonVal::J_NULL; pos_ += 4; return true;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      char* endPtr = nullptr;
      double val = std::strtod(s_.c_str() + pos_, &endPtr);
      if (endPtr == s_.c_str() + pos_) return false;
      out = JsonVal{};
      out.type = JsonVal::J_NUM;
      out.numVal = val;
      pos_ = static_cast<size_t>(endPtr - s_.c_str());
      return true;
    }
    return false;
  }
};

inline bool parseJson(const std::string& text, JsonVal& out) {
  std::string s = text;
  if (s.size() >= 3 && static_cast<unsigned char>(s[0]) == 0xEF && static_cast<unsigned char>(s[1]) == 0xBB && static_cast<unsigned char>(s[2]) == 0xBF) {
    s = s.substr(3);
  }
  JsonParser p(s);
  return p.parse(out);
}

inline std::string serializeJson(const JsonVal& v) {
  switch (v.type) {
    case JsonVal::J_NULL: return "null";
    case JsonVal::J_BOOL: return v.boolVal ? "true" : "false";
    case JsonVal::J_NUM: return fmtDouble(v.numVal);
    case JsonVal::J_STR: return "\"" + jsonEscape(v.strVal) + "\"";
    case JsonVal::J_ARR: {
      std::string out = "[";
      for (size_t i = 0; i < v.arrVal.size(); i++) {
        if (i > 0) out += ",";
        out += serializeJson(v.arrVal[i]);
      }
      return out + "]";
    }
    case JsonVal::J_OBJ: {
      std::string out = "{";
      for (size_t i = 0; i < v.objVal.size(); i++) {
        if (i > 0) out += ",";
        out += "\"" + jsonEscape(v.objVal[i].first) + "\":" + serializeJson(v.objVal[i].second);
      }
      return out + "}";
    }
  }
  return "null";
}

// ============================================================================
// Filesystem & PE Embedded Resource Config Helpers
// ============================================================================
inline std::wstring getSelfExePath() {
  std::vector<wchar_t> buf(32768, L'\0');
  DWORD len = GetModuleFileNameW(nullptr, buf.data(), static_cast<DWORD>(buf.size()));
  return std::wstring(buf.data(), len);
}

inline std::wstring getSelfDir() {
  std::wstring p = getSelfExePath();
  size_t pos = p.find_last_of(L"\\/");
  return (pos == std::wstring::npos) ? L"." : p.substr(0, pos);
}

inline std::wstring joinPath(const std::wstring& a, const std::wstring& b) {
  if (a.empty()) return b;
  if (a.back() == L'\\' || a.back() == L'/') return a + b;
  return a + L"\\" + b;
}

inline bool fileExists(const std::wstring& path) {
  DWORD attr = GetFileAttributesW(path.c_str());
  return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

inline bool dirExists(const std::wstring& path) {
  DWORD attr = GetFileAttributesW(path.c_str());
  return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY);
}

inline bool ensureDirRecursive(const std::wstring& path) {
  if (path.empty()) return false;
  if (dirExists(path)) return true;
  size_t start = 0;
  if (path.size() >= 2 && path[1] == L':') start = 2;
  for (size_t i = start; i <= path.size(); i++) {
    if (i == path.size() || path[i] == L'\\' || path[i] == L'/') {
      std::wstring sub = path.substr(0, i);
      if (!sub.empty() && sub.back() != L':') {
        CreateDirectoryW(sub.c_str(), nullptr);
      }
    }
  }
  return dirExists(path);
}

inline std::wstring getSystemBinaryPath(const wchar_t* relPath) {
  wchar_t sysDir[MAX_PATH]{};
  UINT len = GetSystemDirectoryW(sysDir, MAX_PATH);
  if (len > 0 && len < MAX_PATH) {
    return joinPath(std::wstring(sysDir, len), relPath);
  }
  return std::wstring(L"C:\\Windows\\System32\\") + relPath;
}

inline HMODULE loadSystemLibrary(const wchar_t* dllName) {
  HMODULE h = GetModuleHandleW(dllName);
  if (!h) {
    h = LoadLibraryExW(dllName, nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  }
  return h;
}

inline void deleteDirectoryTreeNative(const std::wstring& dirPath, bool scheduleLockedOnReboot = true) {
  if (dirPath.empty()) return;
  DWORD attr = GetFileAttributesW(dirPath.c_str());
  if (attr == INVALID_FILE_ATTRIBUTES) return;
  if (!(attr & FILE_ATTRIBUTE_DIRECTORY)) {
    if (attr & FILE_ATTRIBUTE_READONLY) SetFileAttributesW(dirPath.c_str(), FILE_ATTRIBUTE_NORMAL);
    if (!DeleteFileW(dirPath.c_str()) && scheduleLockedOnReboot) {
      MoveFileExW(dirPath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    return;
  }
  // Never recurse into a directory reparse point / junction / symlink
  if ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    if (!RemoveDirectoryW(dirPath.c_str()) && scheduleLockedOnReboot) {
      MoveFileExW(dirPath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
    return;
  }
  WIN32_FIND_DATAW ffd{};
  std::wstring pattern = joinPath(dirPath, L"*");
  HANDLE hFind = FindFirstFileW(pattern.c_str(), &ffd);
  if (hFind != INVALID_HANDLE_VALUE) {
    do {
      if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0) continue;
      std::wstring child = joinPath(dirPath, ffd.cFileName);
      if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
          if (!RemoveDirectoryW(child.c_str()) && scheduleLockedOnReboot) {
            MoveFileExW(child.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
          }
        } else {
          if (!DeleteFileW(child.c_str()) && scheduleLockedOnReboot) {
            MoveFileExW(child.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
          }
        }
      } else if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
        deleteDirectoryTreeNative(child, scheduleLockedOnReboot);
      } else {
        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) {
          SetFileAttributesW(child.c_str(), FILE_ATTRIBUTE_NORMAL);
        }
        if (!DeleteFileW(child.c_str()) && scheduleLockedOnReboot) {
          MoveFileExW(child.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
        }
      }
    } while (FindNextFileW(hFind, &ffd));
    FindClose(hFind);
  }
  if (!RemoveDirectoryW(dirPath.c_str()) && scheduleLockedOnReboot) {
    MoveFileExW(dirPath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
  }
}

inline std::string readTextFile(const std::wstring& path) {
  HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return "";
  LARGE_INTEGER sz{};
  if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 32 * 1024 * 1024) {
    CloseHandle(h);
    return "";
  }
  std::string out(static_cast<size_t>(sz.QuadPart), '\0');
  DWORD total = 0;
  while (total < static_cast<DWORD>(sz.QuadPart)) {
    DWORD chunk = 0;
    if (!ReadFile(h, &out[total], static_cast<DWORD>(sz.QuadPart) - total, &chunk, nullptr) || chunk == 0) break;
    total += chunk;
  }
  CloseHandle(h);
  out.resize(total);
  return out;
}

inline bool readTrayIpcFileBounded(const std::wstring& path, std::string& outRaw, DWORD maxBytes = 65536) {
  outRaw.clear();
  HANDLE h = CreateFileW(
      path.c_str(),
      GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_DELETE,
      nullptr,
      OPEN_EXISTING,
      FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
      nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  BY_HANDLE_FILE_INFORMATION bhfi{};
  LARGE_INTEGER sz{};
  if (!GetFileInformationByHandle(h, &bhfi) ||
      (bhfi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
      !GetFileSizeEx(h, &sz) ||
      sz.QuadPart <= 0 ||
      sz.QuadPart > static_cast<LONGLONG>(maxBytes)) {
    CloseHandle(h);
    return false;
  }
  outRaw.resize(static_cast<size_t>(sz.QuadPart));
  DWORD total = 0;
  while (total < static_cast<DWORD>(sz.QuadPart)) {
    DWORD chunk = 0;
    if (!ReadFile(h, &outRaw[total], static_cast<DWORD>(sz.QuadPart) - total, &chunk, nullptr) || chunk == 0) break;
    total += chunk;
  }
  CloseHandle(h);
  outRaw.resize(total);
  return total > 0;
}

inline bool fillRandomBytes(void* buf, size_t len) {
  if (!buf || len == 0) return false;
  typedef LONG (WINAPI *PFN_BCryptGenRandom)(PVOID, PUCHAR, ULONG, ULONG);
  static HMODULE s_bc = nullptr;
  static PFN_BCryptGenRandom s_fn = nullptr;
  static bool s_init = false;
  if (!s_init) {
    s_bc = loadSystemLibrary(L"bcrypt.dll");
    if (s_bc) {
      s_fn = reinterpret_cast<PFN_BCryptGenRandom>(
          reinterpret_cast<void*>(GetProcAddress(s_bc, "BCryptGenRandom")));
    }
    s_init = true;
  }
  if (s_fn && s_fn(nullptr, static_cast<PUCHAR>(buf), static_cast<ULONG>(len), 0x00000002 /* BCRYPT_USE_SYSTEM_PREFERRED_RNG */) == 0) {
    return true;
  }
  return false;
}

inline std::string randomHexStr(size_t numBytes = 8) {
  std::vector<uint8_t> rnd(numBytes, 0);
  fillRandomBytes(rnd.data(), rnd.size());
  std::string out(numBytes * 2, '0');
  for (size_t i = 0; i < numBytes; ++i) {
    char pair[3]{};
    std::snprintf(pair, sizeof(pair), "%02x", static_cast<unsigned int>(rnd[i]));
    out[i * 2] = pair[0];
    out[i * 2 + 1] = pair[1];
  }
  return out;
}

inline bool writeBytesWithHandle(HANDLE h, const void* data, size_t len) {
  size_t written = 0;
  const uint8_t* ptr = static_cast<const uint8_t*>(data);
  while (written < len) {
    DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - written, 65536));
    DWORD got = 0;
    if (!WriteFile(h, ptr + written, chunk, &got, nullptr) || got == 0) {
      return false;
    }
    written += got;
  }
  return true;
}

inline bool writeBytesFile(const std::wstring& path, const void* data, size_t len) {
  HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  bool ok = writeBytesWithHandle(h, data, len);
  CloseHandle(h);
  return ok;
}

inline bool writeTextFileExclusive(const std::wstring& path, const std::string& content) {
  HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  bool ok = writeBytesWithHandle(h, content.data(), content.size());
  CloseHandle(h);
  if (!ok) DeleteFileW(path.c_str());
  return ok;
}

inline bool writeTextFileAtomic(const std::wstring& path, const std::string& content) {
  DWORD existingAttr = GetFileAttributesW(path.c_str());
  if (existingAttr != INVALID_FILE_ATTRIBUTES && (existingAttr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return false;
  }
  std::wstring tmp = path + L".tmp." + utf8ToWide(fmtUint64(GetCurrentProcessId())) + L"." + utf8ToWide(randomHexStr(8));
  HANDLE h = CreateFileW(
      tmp.c_str(),
      GENERIC_WRITE,
      0,
      nullptr,
      CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  bool ok = writeBytesWithHandle(h, content.data(), content.size());
  if (ok) FlushFileBuffers(h);
  CloseHandle(h);
  if (!ok) {
    DeleteFileW(tmp.c_str());
    return false;
  }
  if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    DeleteFileW(tmp.c_str());
    return false;
  }
  return true;
}

inline bool writeAdminOnlyTextFileAtomic(const std::wstring& path, const std::string& content) {
  DWORD existingAttr = GetFileAttributesW(path.c_str());
  if (existingAttr != INVALID_FILE_ATTRIBUTES && (existingAttr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    return false;
  }
  PSECURITY_DESCRIPTOR pSd = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          L"D:P(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &pSd, nullptr) ||
      !pSd) {
    return false;
  }
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = pSd;
  sa.bInheritHandle = FALSE;

  std::wstring tmp = path + L".tmp." + utf8ToWide(fmtUint64(GetCurrentProcessId())) + L"." + utf8ToWide(randomHexStr(8));
  HANDLE h = CreateFileW(
      tmp.c_str(),
      GENERIC_WRITE,
      0,
      &sa,
      CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr);
  LocalFree(pSd);
  if (h == INVALID_HANDLE_VALUE) return false;

  bool ok = writeBytesWithHandle(h, content.data(), content.size());
  if (ok) FlushFileBuffers(h);
  CloseHandle(h);
  if (!ok) {
    DeleteFileW(tmp.c_str());
    return false;
  }
  if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    DeleteFileW(tmp.c_str());
    return false;
  }
  return true;
}

inline int64_t getCurrentUnixEpochSec() {
  FILETIME ft{};
  GetSystemTimeAsFileTime(&ft);
  ULARGE_INTEGER ui{};
  ui.LowPart = ft.dwLowDateTime;
  ui.HighPart = ft.dwHighDateTime;
  constexpr uint64_t kEpochDiff100ns = 116444736000000000ULL;
  if (ui.QuadPart < kEpochDiff100ns) return 0;
  return static_cast<int64_t>((ui.QuadPart - kEpochDiff100ns) / 10000000ULL);
}

inline std::wstring getEnvVar(const wchar_t* name) {
  DWORD len = GetEnvironmentVariableW(name, nullptr, 0);
  if (len == 0) return L"";
  std::wstring buf(len, L'\0');
  DWORD got = GetEnvironmentVariableW(name, &buf[0], len);
  buf.resize(got);
  return buf;
}

inline std::string readEmbeddedConfigJson() {
  HMODULE mod = GetModuleHandleW(nullptr);
  HRSRC res = FindResourceExW(mod, RT_RCDATA, MAKEINTRESOURCEW(101), MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US));
  if (!res) res = FindResourceW(mod, MAKEINTRESOURCEW(101), RT_RCDATA);
  if (!res) return "";
  DWORD sz = SizeofResource(mod, res);
  if (sz == 0 || sz > 4 * 1024 * 1024) return "";
  HGLOBAL hData = LoadResource(mod, res);
  if (!hData) return "";
  const char* ptr = static_cast<const char*>(LockResource(hData));
  if (!ptr) return "";
  return std::string(ptr, sz);
}

// ============================================================================
// Native WinHTTP Client (No curl / Invoke-WebRequest)
// ============================================================================
struct HttpResponse {
  int statusCode = 0;
  std::string body;
  std::string error;
};

struct ParsedUrl {
  bool valid = false;
  bool isHttps = false;
  std::wstring host;
  INTERNET_PORT port = 0;
  std::wstring pathAndQuery;
};

inline ParsedUrl crackHttpUrl(const std::string& url) {
  ParsedUrl out;
  std::wstring wurl = utf8ToWide(url);
  if (wurl.empty()) return out;
  URL_COMPONENTS uc{};
  uc.dwStructSize = sizeof(uc);
  wchar_t hostBuf[512]{};
  wchar_t pathBuf[2048]{};
  wchar_t extraBuf[2048]{};
  uc.lpszHostName = hostBuf;
  uc.dwHostNameLength = 512;
  uc.lpszUrlPath = pathBuf;
  uc.dwUrlPathLength = 2048;
  uc.lpszExtraInfo = extraBuf;
  uc.dwExtraInfoLength = 2048;
  if (!WinHttpCrackUrl(wurl.c_str(), static_cast<DWORD>(wurl.size()), 0, &uc)) return out;
  if (uc.nScheme != INTERNET_SCHEME_HTTPS && uc.nScheme != INTERNET_SCHEME_HTTP) return out;
  out.valid = true;
  out.isHttps = (uc.nScheme == INTERNET_SCHEME_HTTPS);
  out.host = std::wstring(hostBuf, uc.dwHostNameLength);
  out.port = uc.nPort;
  out.pathAndQuery = std::wstring(pathBuf, uc.dwUrlPathLength) + std::wstring(extraBuf, uc.dwExtraInfoLength);
  if (out.pathAndQuery.empty()) out.pathAndQuery = L"/";
  return out;
}

struct WinHttpCancelCtx {
  CRITICAL_SECTION cs{};
  volatile LONG cancelled = 0;
  volatile LONG closingReq = 0;
  HINTERNET hReq = nullptr;
  bool csInit = false;

  WinHttpCancelCtx() {
    InitializeCriticalSection(&cs);
    csInit = true;
  }
  ~WinHttpCancelCtx() {
    cancel();
    if (csInit) {
      DeleteCriticalSection(&cs);
      csInit = false;
    }
  }
  WinHttpCancelCtx(const WinHttpCancelCtx&) = delete;
  WinHttpCancelCtx& operator=(const WinHttpCancelCtx&) = delete;

  void reset() {
    if (csInit) EnterCriticalSection(&cs);
    InterlockedExchange(&cancelled, 0);
    hReq = nullptr;
    if (csInit) LeaveCriticalSection(&cs);
  }

  bool attachRequest(HINTERNET req) {
    if (!req) return false;
    if (csInit) EnterCriticalSection(&cs);
    bool ok = (InterlockedCompareExchange(&cancelled, 0, 0) == 0);
    if (ok) hReq = req;
    if (csInit) LeaveCriticalSection(&cs);
    return ok;
  }

  HINTERNET detachRequest() {
    if (csInit) EnterCriticalSection(&cs);
    HINTERNET r = hReq;
    hReq = nullptr;
    if (csInit) LeaveCriticalSection(&cs);
    return r;
  }

  void waitForPendingCancelClose() {
    while (InterlockedCompareExchange(&closingReq, 0, 0) != 0) {
      Sleep(1);
    }
  }

  void cancel() {
    InterlockedExchange(&cancelled, 1);
    HINTERNET r = nullptr;
    if (csInit) EnterCriticalSection(&cs);
    r = hReq;
    hReq = nullptr;
    if (r) InterlockedIncrement(&closingReq);
    if (csInit) LeaveCriticalSection(&cs);
    if (r) {
      WinHttpCloseHandle(r);
      InterlockedDecrement(&closingReq);
    }
  }

  bool isCancelled() const {
    return InterlockedCompareExchange(const_cast<LONG*>(&cancelled), 0, 0) != 0;
  }
};

#ifndef WINHTTP_OPTION_REDIRECT_POLICY
#define WINHTTP_OPTION_REDIRECT_POLICY 88
#define WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP 1
#endif

inline HttpResponse httpRequest(
    const std::string& url,
    const std::string& method,
    const std::string& body,
    const std::vector<std::pair<std::string, std::string>>& headers,
    bool allowSelfSignedTls,
    DWORD timeoutMs = 15000,
    WinHttpCancelCtx* cancelCtx = nullptr) {
  HttpResponse resp;
  if (cancelCtx && cancelCtx->isCancelled()) {
    resp.error = "Request cancelled";
    return resp;
  }
  ParsedUrl u = crackHttpUrl(url);
  if (!u.valid) {
    resp.error = "Invalid URL: " + url;
    return resp;
  }

  HINTERNET hSession = WinHttpOpen(L"VitrineRMM-Agent/3.8.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
  if (!hSession) hSession = WinHttpOpen(L"VitrineRMM-Agent/3.8.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
  if (!hSession) {
    resp.error = "WinHttpOpen failed";
    return resp;
  }

  WinHttpSetTimeouts(hSession, timeoutMs, timeoutMs, timeoutMs, timeoutMs);
  DWORD secProto = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
  WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &secProto, sizeof(secProto));
  DWORD redirPolicy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
  WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redirPolicy, sizeof(redirPolicy));

  HINTERNET hConn = WinHttpConnect(hSession, u.host.c_str(), u.port, 0);
  if (!hConn) {
    resp.error = "WinHttpConnect failed";
    WinHttpCloseHandle(hSession);
    return resp;
  }

  std::wstring wMethod = utf8ToWide(method);
  DWORD flags = u.isHttps ? WINHTTP_FLAG_SECURE : 0;
  HINTERNET hReq = WinHttpOpenRequest(hConn, wMethod.c_str(), u.pathAndQuery.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
  if (!hReq) {
    resp.error = "WinHttpOpenRequest failed";
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSession);
    return resp;
  }

  if (u.isHttps && allowSelfSignedTls) {
    DWORD secFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
    WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));
  }

  std::wstring hdrBlock;
  for (const auto& kv : headers) {
    hdrBlock += utf8ToWide(kv.first) + L": " + utf8ToWide(kv.second) + L"\r\n";
  }

  if (cancelCtx) {
    if (!cancelCtx->attachRequest(hReq)) {
      WinHttpCloseHandle(hReq);
      WinHttpCloseHandle(hConn);
      WinHttpCloseHandle(hSession);
      resp.error = "Request cancelled";
      return resp;
    }
  }

  BOOL ok = WinHttpSendRequest(
      hReq,
      hdrBlock.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdrBlock.c_str(),
      hdrBlock.empty() ? 0 : static_cast<DWORD>(hdrBlock.size()),
      body.empty() ? WINHTTP_NO_REQUEST_DATA : const_cast<char*>(body.data()),
      static_cast<DWORD>(body.size()),
      static_cast<DWORD>(body.size()),
      0);

  if (ok && (!cancelCtx || !cancelCtx->isCancelled()) && WinHttpReceiveResponse(hReq, nullptr)) {
    DWORD code = 0, codeSz = sizeof(code);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &codeSz, WINHTTP_NO_HEADER_INDEX);
    resp.statusCode = static_cast<int>(code);

    DWORD avail = 0;
    const size_t kMaxBytes = 64 * 1024 * 1024;
    while ((!cancelCtx || !cancelCtx->isCancelled()) && WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
      if (resp.body.size() + avail > kMaxBytes) {
        resp.statusCode = 0;
        resp.body.clear();
        resp.error = "Response exceeded maximum allowed size";
        break;
      }
      size_t cur = resp.body.size();
      resp.body.resize(cur + avail);
      DWORD readGot = 0;
      if (!WinHttpReadData(hReq, &resp.body[cur], avail, &readGot) || readGot == 0) {
        resp.body.resize(cur);
        break;
      }
      resp.body.resize(cur + readGot);
    }
  } else {
    resp.error = (cancelCtx && cancelCtx->isCancelled())
        ? "Request cancelled"
        : ("WinHttp request failed (err=" + fmtInt(GetLastError()) + ")");
  }

  if (cancelCtx) {
    HINTERNET owned = cancelCtx->detachRequest();
    if (owned) WinHttpCloseHandle(owned);
    cancelCtx->waitForPendingCancelClose();
  } else {
    WinHttpCloseHandle(hReq);
  }
  WinHttpCloseHandle(hConn);
  WinHttpCloseHandle(hSession);
  return resp;
}

inline bool httpDownloadToFile(
    const std::string& url,
    const std::wstring& destPath,
    bool allowSelfSignedTls,
    std::string& outErr,
    DWORD timeoutMs = 30000,
    const std::vector<std::pair<std::string, std::string>>& headers = {},
    WinHttpCancelCtx* cancelCtx = nullptr) {
  HttpResponse res = httpRequest(url, "GET", "", headers, allowSelfSignedTls, timeoutMs, cancelCtx);
  if (cancelCtx && cancelCtx->isCancelled()) {
    outErr = "Download cancelled";
    return false;
  }
  if (res.statusCode < 200 || res.statusCode >= 300 || res.body.empty()) {
    outErr = res.error.empty() ? ("HTTP " + fmtInt(res.statusCode) + " downloading " + url) : res.error;
    return false;
  }
  std::wstring tmp = destPath + L".tmp";
  if (!writeBytesFile(tmp, res.body.data(), res.body.size())) {
    DeleteFileW(tmp.c_str());
    outErr = "Failed to write temporary download file";
    return false;
  }
  if (cancelCtx && cancelCtx->isCancelled()) {
    DeleteFileW(tmp.c_str());
    outErr = "Download cancelled";
    return false;
  }
  if (!MoveFileExW(tmp.c_str(), destPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
    DeleteFileW(tmp.c_str());
    outErr = "Failed to finalize downloaded file";
    return false;
  }
  return true;
}

inline bool httpStreamDownloadToFile(
    const std::string& url,
    const std::wstring& destPath,
    bool allowSelfSignedTls,
    std::string& outErr,
    std::string& outSha256Hex,
    std::string* outHeaderSha256 = nullptr,
    size_t maxBytes = 256u * 1024u * 1024u,
    DWORD timeoutMs = 120000,
    const std::vector<std::pair<std::string, std::string>>& headers = {},
    WinHttpCancelCtx* cancelCtx = nullptr) {
  outErr.clear();
  outSha256Hex.clear();
  if (outHeaderSha256) outHeaderSha256->clear();
  if (cancelCtx && cancelCtx->isCancelled()) {
    outErr = "Download cancelled";
    return false;
  }
  ParsedUrl u = crackHttpUrl(url);
  if (!u.valid) {
    outErr = "Invalid URL: " + url;
    return false;
  }

  HINTERNET hSession = WinHttpOpen(L"VitrineRMM-Agent/3.8.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
  if (!hSession) hSession = WinHttpOpen(L"VitrineRMM-Agent/3.8.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
  if (!hSession) {
    outErr = "WinHttpOpen failed";
    return false;
  }

  WinHttpSetTimeouts(hSession, 15000, 15000, timeoutMs, timeoutMs);
  DWORD secProto = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
  WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &secProto, sizeof(secProto));
  DWORD redirPolicy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
  WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redirPolicy, sizeof(redirPolicy));

  HINTERNET hConn = WinHttpConnect(hSession, u.host.c_str(), u.port, 0);
  if (!hConn) {
    outErr = "WinHttpConnect failed";
    WinHttpCloseHandle(hSession);
    return false;
  }

  DWORD flags = u.isHttps ? WINHTTP_FLAG_SECURE : 0;
  HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", u.pathAndQuery.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
  if (!hReq) {
    outErr = "WinHttpOpenRequest failed";
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSession);
    return false;
  }

  if (u.isHttps && allowSelfSignedTls) {
    DWORD secFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
    WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));
  }

  std::wstring hdrBlock;
  for (const auto& kv : headers) {
    hdrBlock += utf8ToWide(kv.first) + L": " + utf8ToWide(kv.second) + L"\r\n";
  }
  if (cancelCtx && !cancelCtx->attachRequest(hReq)) {
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSession);
    outErr = "Download cancelled";
    return false;
  }

  typedef LONG(WINAPI *PFN_BCryptOpenAlg)(PVOID*, LPCWSTR, LPCWSTR, ULONG);
  typedef LONG(WINAPI *PFN_BCryptCloseAlg)(PVOID, ULONG);
  typedef LONG(WINAPI *PFN_BCryptCreateHash)(PVOID, PVOID*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
  typedef LONG(WINAPI *PFN_BCryptHashData)(PVOID, PUCHAR, ULONG, ULONG);
  typedef LONG(WINAPI *PFN_BCryptFinishHash)(PVOID, PUCHAR, ULONG, ULONG);
  typedef LONG(WINAPI *PFN_BCryptDestroyHash)(PVOID);
  HMODULE hBc = loadSystemLibrary(L"bcrypt.dll");
  auto fnOpen = hBc ? reinterpret_cast<PFN_BCryptOpenAlg>(reinterpret_cast<void*>(GetProcAddress(hBc, "BCryptOpenAlgorithmProvider"))) : nullptr;
  auto fnClose = hBc ? reinterpret_cast<PFN_BCryptCloseAlg>(reinterpret_cast<void*>(GetProcAddress(hBc, "BCryptCloseAlgorithmProvider"))) : nullptr;
  auto fnCreate = hBc ? reinterpret_cast<PFN_BCryptCreateHash>(reinterpret_cast<void*>(GetProcAddress(hBc, "BCryptCreateHash"))) : nullptr;
  auto fnData = hBc ? reinterpret_cast<PFN_BCryptHashData>(reinterpret_cast<void*>(GetProcAddress(hBc, "BCryptHashData"))) : nullptr;
  auto fnFinish = hBc ? reinterpret_cast<PFN_BCryptFinishHash>(reinterpret_cast<void*>(GetProcAddress(hBc, "BCryptFinishHash"))) : nullptr;
  auto fnDestroy = hBc ? reinterpret_cast<PFN_BCryptDestroyHash>(reinterpret_cast<void*>(GetProcAddress(hBc, "BCryptDestroyHash"))) : nullptr;

  std::wstring tmpPath = destPath + L".tmp." + utf8ToWide(randomHexStr(4));
  HANDLE hOut = INVALID_HANDLE_VALUE;
  PVOID hAlg = nullptr;
  PVOID hHash = nullptr;
  bool success = false;

  BOOL ok = WinHttpSendRequest(
      hReq,
      hdrBlock.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdrBlock.c_str(),
      hdrBlock.empty() ? 0 : static_cast<DWORD>(hdrBlock.size()),
      WINHTTP_NO_REQUEST_DATA, 0, 0, 0);

  if (ok && (!cancelCtx || !cancelCtx->isCancelled()) && WinHttpReceiveResponse(hReq, nullptr)) {
    DWORD code = 0, codeSz = sizeof(code);
    WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &code, &codeSz, WINHTTP_NO_HEADER_INDEX);
    if (code >= 200 && code < 300) {
      if (outHeaderSha256) {
        wchar_t shaHdr[128]{};
        DWORD shaHdrBytes = sizeof(shaHdr);
        if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_CUSTOM, L"X-Vitrine-Codec-Sha256", shaHdr, &shaHdrBytes, WINHTTP_NO_HEADER_INDEX)) {
          *outHeaderSha256 = toLowerAscii(trimAscii(wideToUtf8(shaHdr)));
        }
      }
      hOut = CreateFileW(tmpPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
      if (hOut != INVALID_HANDLE_VALUE) {
        if (fnOpen && fnCreate && fnData && fnFinish && fnDestroy && fnClose) {
          if (fnOpen(&hAlg, L"SHA256", nullptr, 0) == 0) {
            if (fnCreate(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) != 0) {
              fnClose(hAlg, 0);
              hAlg = nullptr;
            }
          }
        }
        size_t totalBytes = 0;
        DWORD avail = 0;
        bool writeOk = true;
        std::vector<uint8_t> chunkBuf;
        while ((!cancelCtx || !cancelCtx->isCancelled()) && WinHttpQueryDataAvailable(hReq, &avail) && avail > 0) {
          if (totalBytes + avail > maxBytes) {
            outErr = "Streamed download exceeded maximum allowed size";
            writeOk = false;
            break;
          }
          chunkBuf.resize(avail);
          DWORD readGot = 0;
          if (!WinHttpReadData(hReq, chunkBuf.data(), avail, &readGot) || readGot == 0) break;
          if (!writeBytesWithHandle(hOut, chunkBuf.data(), readGot)) {
            outErr = "Disk write failed during download";
            writeOk = false;
            break;
          }
          if (hHash) fnData(hHash, chunkBuf.data(), readGot, 0);
          totalBytes += readGot;
        }
        FlushFileBuffers(hOut);
        CloseHandle(hOut);
        hOut = INVALID_HANDLE_VALUE;

        if (writeOk && totalBytes > 0 && (!cancelCtx || !cancelCtx->isCancelled())) {
          if (hHash) {
            BYTE digest[32]{};
            if (fnFinish(hHash, digest, sizeof(digest), 0) == 0) {
              char hex[65]{};
              for (int i = 0; i < 32; ++i) std::snprintf(hex + i * 2, 3, "%02x", digest[i]);
              outSha256Hex = hex;
            }
          }
          if (MoveFileExW(tmpPath.c_str(), destPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            success = true;
          } else {
            outErr = "Failed finalizing streamed download";
          }
        } else if (outErr.empty()) {
          outErr = (cancelCtx && cancelCtx->isCancelled()) ? "Download cancelled" : "Empty download response";
        }
      } else {
        outErr = "Failed creating temporary download file";
      }
    } else {
      outErr = "HTTP " + fmtInt(static_cast<int>(code)) + " downloading " + url;
    }
  } else {
    outErr = (cancelCtx && cancelCtx->isCancelled())
        ? "Download cancelled"
        : ("WinHttp request failed (err=" + fmtInt(GetLastError()) + ")");
  }

  if (hOut != INVALID_HANDLE_VALUE) CloseHandle(hOut);
  if (!success) DeleteFileW(tmpPath.c_str());
  if (hHash && fnDestroy) fnDestroy(hHash);
  if (hAlg && fnClose) fnClose(hAlg, 0);

  if (cancelCtx) {
    HINTERNET owned = cancelCtx->detachRequest();
    if (owned) WinHttpCloseHandle(owned);
    cancelCtx->waitForPendingCancelClose();
  } else {
    WinHttpCloseHandle(hReq);
  }
  WinHttpCloseHandle(hConn);
  WinHttpCloseHandle(hSession);
  return success;
}

// ============================================================================
// Dynamic WinHTTP WebSocket Client (WSS/WS with runtime Win8+ API resolution)
// ============================================================================
#ifndef WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET
#define WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET 114
#endif

enum VitrineWsBufferType : DWORD {
  VWS_BINARY_MESSAGE = 0,
  VWS_BINARY_FRAGMENT = 1,
  VWS_UTF8_MESSAGE = 2,
  VWS_UTF8_FRAGMENT = 3,
  VWS_CLOSE = 4
};

class WinHttpWsClient {
 public:
  struct WsMessage {
    bool isBinary = false;
    std::string data;
  };

  static constexpr size_t kMaxRxQueueSize = 4096;

  HINTERNET hSession = nullptr;
  HINTERNET hConn = nullptr;
  HINTERNET hWs = nullptr;
  HANDLE hReaderThread = nullptr;
  HANDLE msgEvent = nullptr;
  CRITICAL_SECTION queueCs{};
  CRITICAL_SECTION sendCs{};
  CRITICAL_SECTION handleCs{};
  bool csInitialized = false;
  volatile LONG closedFlag = 1;
  std::deque<WsMessage> rxQueue;

  typedef HINTERNET(WINAPI * FnCompleteUpgrade)(HINTERNET, DWORD_PTR);
  typedef DWORD(WINAPI * FnWsSend)(HINTERNET, DWORD, PVOID, DWORD);
  typedef DWORD(WINAPI * FnWsReceive)(HINTERNET, PVOID, DWORD, DWORD*, DWORD*);
  typedef DWORD(WINAPI * FnWsClose)(HINTERNET, USHORT, PVOID, DWORD);

  FnWsSend fnSend = nullptr;
  FnWsReceive fnReceive = nullptr;
  FnWsClose fnClose = nullptr;
  FnWsClose fnShutdown = nullptr;

  WinHttpWsClient() {
    InitializeCriticalSection(&queueCs);
    InitializeCriticalSection(&sendCs);
    InitializeCriticalSection(&handleCs);
    csInitialized = true;
    msgEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
  }

  ~WinHttpWsClient() {
    close();
    if (msgEvent) {
      CloseHandle(msgEvent);
      msgEvent = nullptr;
    }
    if (csInitialized) {
      DeleteCriticalSection(&queueCs);
      DeleteCriticalSection(&sendCs);
      DeleteCriticalSection(&handleCs);
      csInitialized = false;
    }
  }

  bool isConnected() const {
    return InterlockedCompareExchange(const_cast<LONG*>(&closedFlag), 0, 0) == 0 && hWs != nullptr;
  }

  static DWORD WINAPI readerThreadProc(LPVOID param) {
    auto* self = static_cast<WinHttpWsClient*>(param);
    std::string accum;
    bool inFragment = false;
    bool msgIsBinary = false;
    std::vector<char> buf(65536);
    for (;;) {
      HINTERNET wsHandle = nullptr;
      EnterCriticalSection(&self->handleCs);
      if (InterlockedCompareExchange(&self->closedFlag, 0, 0) == 0 && self->hWs != nullptr) {
        wsHandle = self->hWs;
      }
      LeaveCriticalSection(&self->handleCs);
      if (!wsHandle) break;

      DWORD bytesRead = 0;
      DWORD bufType = 0;
      DWORD err = self->fnReceive(wsHandle, buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, &bufType);
      if (err != ERROR_SUCCESS) break;
      if (bufType == VWS_CLOSE) break;
      if (bufType == VWS_UTF8_FRAGMENT || bufType == VWS_UTF8_MESSAGE ||
          bufType == VWS_BINARY_FRAGMENT || bufType == VWS_BINARY_MESSAGE) {
        if (!inFragment) {
          msgIsBinary = (bufType == VWS_BINARY_FRAGMENT || bufType == VWS_BINARY_MESSAGE);
        }
        if (bytesRead > 0) {
          if (accum.size() + bytesRead > 8 * 1024 * 1024) break;
          accum.append(buf.data(), bytesRead);
        }
        if (bufType == VWS_UTF8_FRAGMENT || bufType == VWS_BINARY_FRAGMENT) {
          inFragment = true;
        } else {
          EnterCriticalSection(&self->queueCs);
          if (self->rxQueue.size() >= kMaxRxQueueSize) {
            self->rxQueue.pop_front();
          }
          self->rxQueue.push_back(WsMessage{msgIsBinary, std::move(accum)});
          LeaveCriticalSection(&self->queueCs);
          accum.clear();
          inFragment = false;
          msgIsBinary = false;
          if (self->msgEvent) SetEvent(self->msgEvent);
        }
      }
    }
    InterlockedExchange(&self->closedFlag, 1);
    if (self->msgEvent) SetEvent(self->msgEvent);
    return 0;
  }

  bool connect(
      const std::string& wsUrl,
      const std::vector<std::pair<std::string, std::string>>& headers,
      bool allowSelfSignedTls,
      DWORD timeoutMs = 10000) {
    close();

    HMODULE hWinHttp = loadSystemLibrary(L"winhttp.dll");
    if (!hWinHttp) return false;

    auto fnUpgrade = reinterpret_cast<FnCompleteUpgrade>(
        reinterpret_cast<void*>(GetProcAddress(hWinHttp, "WinHttpWebSocketCompleteUpgrade")));
    fnSend = reinterpret_cast<FnWsSend>(
        reinterpret_cast<void*>(GetProcAddress(hWinHttp, "WinHttpWebSocketSend")));
    fnReceive = reinterpret_cast<FnWsReceive>(
        reinterpret_cast<void*>(GetProcAddress(hWinHttp, "WinHttpWebSocketReceive")));
    fnClose = reinterpret_cast<FnWsClose>(
        reinterpret_cast<void*>(GetProcAddress(hWinHttp, "WinHttpWebSocketClose")));
    fnShutdown = reinterpret_cast<FnWsClose>(
        reinterpret_cast<void*>(GetProcAddress(hWinHttp, "WinHttpWebSocketShutdown")));
    if (!fnUpgrade || !fnSend || !fnReceive || !fnClose) return false;

    std::string httpEquiv = wsUrl;
    if (httpEquiv.rfind("wss://", 0) == 0) httpEquiv = "https://" + httpEquiv.substr(6);
    else if (httpEquiv.rfind("ws://", 0) == 0) httpEquiv = "http://" + httpEquiv.substr(5);

    ParsedUrl u = crackHttpUrl(httpEquiv);
    if (!u.valid) return false;

    hSession = WinHttpOpen(L"VitrineRMM-Agent/3.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) hSession = WinHttpOpen(L"VitrineRMM-Agent/3.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return false;

    WinHttpSetTimeouts(hSession, timeoutMs, timeoutMs, timeoutMs, 0);
    DWORD secProto = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    WinHttpSetOption(hSession, WINHTTP_OPTION_SECURE_PROTOCOLS, &secProto, sizeof(secProto));
    DWORD redirPolicy = WINHTTP_OPTION_REDIRECT_POLICY_DISALLOW_HTTPS_TO_HTTP;
    WinHttpSetOption(hSession, WINHTTP_OPTION_REDIRECT_POLICY, &redirPolicy, sizeof(redirPolicy));

    hConn = WinHttpConnect(hSession, u.host.c_str(), u.port, 0);
    if (!hConn) { close(); return false; }

    DWORD flags = u.isHttps ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", u.pathAndQuery.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!hReq) { close(); return false; }

    if (u.isHttps && allowSelfSignedTls) {
      DWORD secFlags = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
      WinHttpSetOption(hReq, WINHTTP_OPTION_SECURITY_FLAGS, &secFlags, sizeof(secFlags));
    }

    if (!WinHttpSetOption(hReq, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, nullptr, 0)) {
      WinHttpCloseHandle(hReq);
      close();
      return false;
    }

    // Bound the HTTP 101 upgrade handshake cleanly; hWs inherits the infinite receive timeout from hSession.
    WinHttpSetTimeouts(hReq, timeoutMs, timeoutMs, timeoutMs, timeoutMs);

    std::wstring hdrBlock;
    for (const auto& kv : headers) {
      hdrBlock += utf8ToWide(kv.first) + L": " + utf8ToWide(kv.second) + L"\r\n";
    }

    BOOL ok = WinHttpSendRequest(
        hReq,
        hdrBlock.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : hdrBlock.c_str(),
        hdrBlock.empty() ? 0 : static_cast<DWORD>(hdrBlock.size()),
        WINHTTP_NO_REQUEST_DATA, 0, 0, 0);
    if (!ok || !WinHttpReceiveResponse(hReq, nullptr)) {
      WinHttpCloseHandle(hReq);
      close();
      return false;
    }

    HINTERNET newWs = fnUpgrade(hReq, 0);
    WinHttpCloseHandle(hReq);
    if (!newWs) {
      close();
      return false;
    }
    EnterCriticalSection(&handleCs);
    hWs = newWs;
    LeaveCriticalSection(&handleCs);

    EnterCriticalSection(&queueCs);
    rxQueue.clear();
    LeaveCriticalSection(&queueCs);
    if (msgEvent) ResetEvent(msgEvent);
    InterlockedExchange(&closedFlag, 0);
    hReaderThread = CreateThread(nullptr, 0, readerThreadProc, this, 0, nullptr);
    if (!hReaderThread) {
      close();
      return false;
    }
    return true;
  }

  bool sendText(const std::string& utf8Text) {
    if (!fnSend) return false;
    EnterCriticalSection(&sendCs);
    if (InterlockedCompareExchange(&closedFlag, 0, 0) != 0 || !hWs) {
      LeaveCriticalSection(&sendCs);
      return false;
    }
    DWORD err = fnSend(hWs, VWS_UTF8_MESSAGE,
        utf8Text.empty() ? nullptr : const_cast<char*>(utf8Text.data()),
        static_cast<DWORD>(utf8Text.size()));
    LeaveCriticalSection(&sendCs);
    if (err != ERROR_SUCCESS) {
      InterlockedExchange(&closedFlag, 1);
      return false;
    }
    return true;
  }

  bool sendBinary(const void* data, size_t len) {
    if (!fnSend) return false;
    EnterCriticalSection(&sendCs);
    if (InterlockedCompareExchange(&closedFlag, 0, 0) != 0 || !hWs) {
      LeaveCriticalSection(&sendCs);
      return false;
    }
    DWORD err = fnSend(hWs, VWS_BINARY_MESSAGE,
        (data && len > 0) ? const_cast<void*>(data) : nullptr,
        static_cast<DWORD>(len));
    LeaveCriticalSection(&sendCs);
    if (err != ERROR_SUCCESS) {
      InterlockedExchange(&closedFlag, 1);
      return false;
    }
    return true;
  }

  bool popMessage(WsMessage& outMsg) {
    EnterCriticalSection(&queueCs);
    if (rxQueue.empty()) {
      LeaveCriticalSection(&queueCs);
      return false;
    }
    outMsg = std::move(rxQueue.front());
    rxQueue.pop_front();
    LeaveCriticalSection(&queueCs);
    return true;
  }

  bool popMessage(std::string& outMsg) {
    WsMessage m;
    if (!popMessage(m)) return false;
    outMsg = std::move(m.data);
    return true;
  }

  void close() {
    InterlockedExchange(&closedFlag, 1);
    EnterCriticalSection(&sendCs);
    if (hWs) {
      if (fnShutdown) {
        fnShutdown(hWs, 1000 /* WINHTTP_WEB_SOCKET_SUCCESS_CLOSE_STATUS */, nullptr, 0);
      } else if (fnClose) {
        fnClose(hWs, 1000, nullptr, 0);
      }
    }
    LeaveCriticalSection(&sendCs);

    if (hReaderThread) {
      DWORD waitRes = WaitForSingleObject(hReaderThread, 5000);
      if (waitRes == WAIT_TIMEOUT) {
        // Force reader exit before closing handles to prevent use-after-close on HINTERNET
        EnterCriticalSection(&sendCs);
        if (hWs) {
          if (fnClose) fnClose(hWs, 1000, nullptr, 0);
        }
        LeaveCriticalSection(&sendCs);
        WaitForSingleObject(hReaderThread, 3000);
      }
    }

    EnterCriticalSection(&sendCs);
    EnterCriticalSection(&handleCs);
    HINTERNET wsToClose = hWs;
    hWs = nullptr;
    HINTERNET connToClose = hConn;
    hConn = nullptr;
    HINTERNET sessToClose = hSession;
    hSession = nullptr;
    LeaveCriticalSection(&handleCs);
    LeaveCriticalSection(&sendCs);

    if (wsToClose) WinHttpCloseHandle(wsToClose);
    if (connToClose) WinHttpCloseHandle(connToClose);
    if (sessToClose) WinHttpCloseHandle(sessToClose);

    if (hReaderThread) {
      WaitForSingleObject(hReaderThread, 5000);
      CloseHandle(hReaderThread);
      hReaderThread = nullptr;
    }
  }
};

// ============================================================================
// Native Authenticode Verification via WinVerifyTrust (wintrust.dll)
// ============================================================================
inline bool verifyAuthenticodeSignature(const std::wstring& filePath, std::string& outStatusMsg, bool checkRevocation = false) {
  WINTRUST_FILE_INFO fileInfo{};
  fileInfo.cbStruct = sizeof(fileInfo);
  fileInfo.pcwszFilePath = filePath.c_str();

  GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  WINTRUST_DATA wt{};
  wt.cbStruct = sizeof(wt);
  wt.dwUIChoice = WTD_UI_NONE;
  wt.fdwRevocationChecks = checkRevocation ? WTD_REVOKE_WHOLECHAIN : WTD_REVOKE_NONE;
  wt.dwUnionChoice = WTD_CHOICE_FILE;
  wt.pFile = &fileInfo;
  wt.dwStateAction = WTD_STATEACTION_VERIFY;
  wt.dwProvFlags = WTD_SAFER_FLAG | (checkRevocation ? WTD_REVOCATION_CHECK_CHAIN : 0);

  LONG st = WinVerifyTrust(nullptr, &policyGuid, &wt);
  wt.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(nullptr, &policyGuid, &wt);

  if (st == ERROR_SUCCESS) {
    outStatusMsg = "Valid";
    return true;
  }
  char hex[32];
  std::snprintf(hex, sizeof(hex), "0x%08lX", static_cast<unsigned long>(st));
  outStatusMsg = std::string("WinVerifyTrust failed (") + hex + ")";
  return false;
}

// ============================================================================
// Native NTFS ACL, Process, Registry, Service & LAPS Helpers
// ============================================================================
inline std::wstring normalizeWinDosPathForCompare(const std::wstring& p) {
  std::wstring s = p;
  if (s.rfind(L"\\\\?\\UNC\\", 0) == 0) {
    s = L"\\\\" + s.substr(8);
  } else if (s.rfind(L"\\\\?\\", 0) == 0) {
    s = s.substr(4);
  }
  while (s.size() > 3 && (s.back() == L'\\' || s.back() == L'/')) {
    s.pop_back();
  }
  return s;
}

inline bool applySddlToPath(const std::wstring& path, const wchar_t* sddl) {
  if (path.empty() || !sddl) return false;
  PSECURITY_DESCRIPTOR pSd = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &pSd, nullptr) || !pSd) {
    return false;
  }
  PACL pDacl = nullptr;
  BOOL daclPresent = FALSE;
  BOOL daclDefaulted = FALSE;
  bool ok = false;
  if (GetSecurityDescriptorDacl(pSd, &daclPresent, &pDacl, &daclDefaulted) && daclPresent && pDacl) {
    DWORD fullLen = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    std::wstring expectedPath;
    if (fullLen > 0) {
      std::wstring fullBuf(fullLen, L'\0');
      DWORD gotFull = GetFullPathNameW(path.c_str(), fullLen, &fullBuf[0], nullptr);
      if (gotFull > 0 && gotFull < fullLen) {
        fullBuf.resize(gotFull);
        DWORD longLen = GetLongPathNameW(fullBuf.c_str(), nullptr, 0);
        if (longLen > 0) {
          std::wstring longBuf(longLen, L'\0');
          DWORD gotLong = GetLongPathNameW(fullBuf.c_str(), &longBuf[0], longLen);
          if (gotLong > 0 && gotLong < longLen) {
            longBuf.resize(gotLong);
            expectedPath = normalizeWinDosPathForCompare(longBuf);
          }
        }
        if (expectedPath.empty()) {
          expectedPath = normalizeWinDosPathForCompare(fullBuf);
        }
      }
    }

    HANDLE hFile = CreateFileW(
        path.c_str(),
        WRITE_DAC | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        nullptr);
    if (hFile != INVALID_HANDLE_VALUE) {
      BY_HANDLE_FILE_INFORMATION bhfi{};
      bool safeTarget = GetFileInformationByHandle(hFile, &bhfi) &&
                        (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
      if (safeTarget && !expectedPath.empty()) {
        DWORD finalLen = GetFinalPathNameByHandleW(hFile, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (finalLen == 0) {
          safeTarget = false;
        } else {
          std::wstring finalBuf(finalLen, L'\0');
          DWORD gotFinal = GetFinalPathNameByHandleW(hFile, &finalBuf[0], finalLen, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
          if (gotFinal == 0 || gotFinal >= finalLen) {
            safeTarget = false;
          } else {
            finalBuf.resize(gotFinal);
            std::wstring finalNorm = normalizeWinDosPathForCompare(finalBuf);
            if (_wcsicmp(finalNorm.c_str(), expectedPath.c_str()) != 0) {
              safeTarget = false;
            }
          }
        }
      } else if (expectedPath.empty()) {
        safeTarget = false;
      }

      if (safeTarget) {
        DWORD res = SetSecurityInfo(
            hFile,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, pDacl, nullptr);
        ok = (res == ERROR_SUCCESS);
      }
      CloseHandle(hFile);
    }
  }
  LocalFree(pSd);
  return ok;
}

inline bool isSafeDirectoryNoReparse(const std::wstring& path) {
  if (path.empty()) return false;
  DWORD fullLen = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
  if (fullLen == 0) return false;
  std::wstring fullBuf(fullLen, L'\0');
  DWORD gotFull = GetFullPathNameW(path.c_str(), fullLen, &fullBuf[0], nullptr);
  if (gotFull == 0 || gotFull >= fullLen) return false;
  fullBuf.resize(gotFull);
  std::wstring expectedPath = normalizeWinDosPathForCompare(fullBuf);
  DWORD longLen = GetLongPathNameW(fullBuf.c_str(), nullptr, 0);
  if (longLen > 0) {
    std::wstring longBuf(longLen, L'\0');
    DWORD gotLong = GetLongPathNameW(fullBuf.c_str(), &longBuf[0], longLen);
    if (gotLong > 0 && gotLong < longLen) {
      longBuf.resize(gotLong);
      expectedPath = normalizeWinDosPathForCompare(longBuf);
    }
  }
  HANDLE hDir = CreateFileW(
      path.c_str(),
      FILE_READ_ATTRIBUTES,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr,
      OPEN_EXISTING,
      FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
      nullptr);
  if (hDir == INVALID_HANDLE_VALUE) return false;
  BY_HANDLE_FILE_INFORMATION bhfi{};
  bool ok = false;
  if (GetFileInformationByHandle(hDir, &bhfi) &&
      (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
      (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
    DWORD finalLen = GetFinalPathNameByHandleW(hDir, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (finalLen > 0) {
      std::wstring finalBuf(finalLen, L'\0');
      DWORD gotFinal = GetFinalPathNameByHandleW(hDir, &finalBuf[0], finalLen, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
      if (gotFinal > 0 && gotFinal < finalLen) {
        finalBuf.resize(gotFinal);
        std::wstring actualPath = normalizeWinDosPathForCompare(finalBuf);
        ok = (!actualPath.empty() && _wcsicmp(actualPath.c_str(), expectedPath.c_str()) == 0);
      }
    }
  }
  CloseHandle(hDir);
  return ok;
}

inline bool isSafeWinSidString(const std::wstring& sid) {
  if (sid.size() < 5 || sid[0] != L'S' || sid[1] != L'-') return false;
  for (wchar_t ch : sid) {
    if (!((ch >= L'0' && ch <= L'9') || ch == L'S' || ch == L'-')) return false;
  }
  return true;
}

inline bool hardenAdminOnlyAcl(const std::wstring& path) {
  return applySddlToPath(path, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
}

inline bool grantUsersReadExecAcl(const std::wstring& path) {
  return applySddlToPath(path, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200A9;;;BU)");
}

inline bool grantUsersModifyAcl(const std::wstring& path) {
  return applySddlToPath(path, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301BF;;;BU)");
}

inline bool grantUserSidReadExecAcl(const std::wstring& path, const std::wstring& userSidStr) {
  if (!isSafeWinSidString(userSidStr)) return false;
  // Protected DACL: SYSTEM & Administrators Full Control (FA), target userSidStr Read+Execute only (0x1200A9 = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)
  std::wstring sddl = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200A9;;;" + userSidStr + L")";
  return applySddlToPath(path, sddl.c_str());
}

inline bool ensureHardenedTrayDirs(
    const std::wstring& trayBaseDir,
    bool isUserLocalMode,
    std::wstring& outInboxDir,
    std::wstring& outOutboxDir) {
  outInboxDir.clear();
  outOutboxDir.clear();
  if (trayBaseDir.empty()) return false;
  ensureDirRecursive(trayBaseDir);
  if (!isSafeDirectoryNoReparse(trayBaseDir)) return false;
  if (!isUserLocalMode) {
    if (!grantUsersReadExecAcl(trayBaseDir)) return false;
  }
  std::wstring inbox = joinPath(trayBaseDir, L"inbox");
  std::wstring outbox = joinPath(trayBaseDir, L"outbox");
  ensureDirRecursive(inbox);
  ensureDirRecursive(outbox);
  if (!isSafeDirectoryNoReparse(inbox) || !isSafeDirectoryNoReparse(outbox)) return false;
  if (!isUserLocalMode) {
    if (!grantUsersReadExecAcl(inbox) || !grantUsersModifyAcl(outbox)) return false;
  }
  outInboxDir = std::move(inbox);
  outOutboxDir = std::move(outbox);
  return true;
}

inline void killProcessesByExeName(const std::wstring& exeName) {
  DWORD selfPid = GetCurrentProcessId();
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) return;
  PROCESSENTRY32W pe{};
  pe.dwSize = sizeof(pe);
  if (Process32FirstW(snap, &pe)) {
    do {
      if (pe.th32ProcessID != selfPid && _wcsicmp(pe.szExeFile, exeName.c_str()) == 0) {
        HANDLE hp = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pe.th32ProcessID);
        if (hp) {
          TerminateProcess(hp, 0);
          WaitForSingleObject(hp, 3000);
          CloseHandle(hp);
        }
      }
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
}

inline bool setRegistryRunValue(const std::wstring& name, const std::wstring& cmdLine) {
  HKEY hKey = nullptr;
  if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hKey, nullptr) != ERROR_SUCCESS) {
    return false;
  }
  LONG r = RegSetValueExW(hKey, name.c_str(), 0, REG_SZ, reinterpret_cast<const BYTE*>(cmdLine.c_str()), static_cast<DWORD>((cmdLine.size() + 1) * sizeof(wchar_t)));
  RegCloseKey(hKey);
  return r == ERROR_SUCCESS;
}

inline void deleteRegistryRunValue(const std::wstring& name) {
  HKEY hKey = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run", 0, KEY_SET_VALUE, &hKey) == ERROR_SUCCESS) {
    RegDeleteValueW(hKey, name.c_str());
    RegCloseKey(hKey);
  }
}

inline void registerUninstallEntry(const std::wstring& keyName, const std::wstring& displayName, const std::wstring& publisher, const std::wstring& uninstallCmd, const std::wstring& installDir, const std::wstring& iconPath) {
  std::wstring subKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + keyName;
  HKEY hKey = nullptr;
  if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, subKey.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &hKey, nullptr) != ERROR_SUCCESS) return;
  auto putSz = [&](const wchar_t* valName, const std::wstring& val) {
    RegSetValueExW(hKey, valName, 0, REG_SZ, reinterpret_cast<const BYTE*>(val.c_str()), static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t)));
  };
  putSz(L"DisplayName", displayName);
  putSz(L"Publisher", publisher);
  putSz(L"DisplayVersion", L"3.8.0");
  putSz(L"UninstallString", uninstallCmd);
  putSz(L"QuietUninstallString", uninstallCmd);
  putSz(L"InstallLocation", installDir);
  putSz(L"DisplayIcon", iconPath);
  DWORD one = 1;
  RegSetValueExW(hKey, L"NoModify", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof(one));
  RegSetValueExW(hKey, L"NoRepair", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&one), sizeof(one));
  RegCloseKey(hKey);
}

inline void deleteUninstallEntry(const std::wstring& keyName) {
  std::wstring subKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\" + keyName;
  RegDeleteKeyW(HKEY_LOCAL_MACHINE, subKey.c_str());
}

inline bool stopAndDeleteServiceNative(const std::wstring& svcName) {
  SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (!scm) return false;
  SC_HANDLE svc = OpenServiceW(scm, svcName.c_str(), SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
  if (!svc) {
    CloseServiceHandle(scm);
    return false;
  }
  SERVICE_STATUS_PROCESS ssp{};
  DWORD bytesNeeded = 0;
  ControlService(svc, SERVICE_CONTROL_STOP, reinterpret_cast<LPSERVICE_STATUS>(&ssp));
  for (int i = 0; i < 20; i++) {
    if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bytesNeeded)) break;
    if (ssp.dwCurrentState == SERVICE_STOPPED) break;
    Sleep(250);
  }
  BOOL delOk = DeleteService(svc);
  CloseServiceHandle(svc);
  CloseServiceHandle(scm);
  return delOk != FALSE;
}

inline bool installAndStartServiceNative(const std::wstring& svcName, const std::wstring& displayName, const std::wstring& desc, const std::wstring& binPath, std::string& outErr) {
  SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE | SC_MANAGER_CONNECT);
  if (!scm) {
    outErr = "OpenSCManagerW failed (err=" + fmtInt(GetLastError()) + ")";
    return false;
  }
  std::wstring quotedPath = L"\"" + binPath + L"\"";
  SC_HANDLE svc = OpenServiceW(scm, svcName.c_str(), SERVICE_ALL_ACCESS);
  if (svc) {
    SERVICE_STATUS_PROCESS ssp{};
    DWORD bn = 0;
    ControlService(svc, SERVICE_CONTROL_STOP, reinterpret_cast<LPSERVICE_STATUS>(&ssp));
    for (int i = 0; i < 20; i++) {
      if (!QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, reinterpret_cast<LPBYTE>(&ssp), sizeof(ssp), &bn)) break;
      if (ssp.dwCurrentState == SERVICE_STOPPED) break;
      Sleep(250);
    }
    ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, quotedPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, displayName.c_str());
  } else {
    svc = CreateServiceW(
        scm, svcName.c_str(), displayName.c_str(), SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        quotedPath.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
  }
  if (!svc) {
    outErr = "CreateServiceW failed (err=" + fmtInt(GetLastError()) + ")";
    CloseServiceHandle(scm);
    return false;
  }

  SERVICE_DESCRIPTIONW sd{};
  sd.lpDescription = const_cast<LPWSTR>(desc.c_str());
  ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &sd);

  SC_ACTION actions[3]{};
  for (int i = 0; i < 3; i++) {
    actions[i].Type = SC_ACTION_RESTART;
    actions[i].Delay = 5000;
  }
  SERVICE_FAILURE_ACTIONSW sfa{};
  sfa.dwResetPeriod = 86400;
  sfa.cActions = 3;
  sfa.lpsaActions = actions;
  ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &sfa);

  BOOL startOk = StartServiceW(svc, 0, nullptr);
  DWORD startErr = startOk ? 0 : GetLastError();
  CloseServiceHandle(svc);
  CloseServiceHandle(scm);
  if (!startOk && startErr != ERROR_SERVICE_ALREADY_RUNNING) {
    outErr = "StartServiceW failed (err=" + fmtInt(startErr) + ")";
    return false;
  }
  return true;
}

inline bool createOrUpdateLocalAdminAccount(const std::wstring& username, const std::wstring& password) {
  if (username.empty() || password.empty()) return false;
  USER_INFO_1 ui{};
  ui.usri1_name = const_cast<LPWSTR>(username.c_str());
  ui.usri1_password = const_cast<LPWSTR>(password.c_str());
  ui.usri1_priv = USER_PRIV_USER;
  ui.usri1_flags = UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;

  DWORD parmErr = 0;
  NET_API_STATUS st = NetUserAdd(nullptr, 1, reinterpret_cast<LPBYTE>(&ui), &parmErr);
  if (st == NERR_UserExists) {
    USER_INFO_1003 pwInfo{};
    pwInfo.usri1003_password = const_cast<LPWSTR>(password.c_str());
    st = NetUserSetInfo(nullptr, username.c_str(), 1003, reinterpret_cast<LPBYTE>(&pwInfo), &parmErr);
    if (st != NERR_Success) return false;

    PUSER_INFO_1 curInfo = nullptr;
    if (NetUserGetInfo(nullptr, username.c_str(), 1, reinterpret_cast<LPBYTE*>(&curInfo)) != NERR_Success || !curInfo) {
      return false;
    }
    DWORD nextFlags = (curInfo->usri1_flags & ~static_cast<DWORD>(UF_ACCOUNTDISABLE)) | UF_SCRIPT | UF_DONT_EXPIRE_PASSWD;
    NetApiBufferFree(curInfo);
    USER_INFO_1008 uf{};
    uf.usri1008_flags = nextFlags;
    st = NetUserSetInfo(nullptr, username.c_str(), 1008, reinterpret_cast<LPBYTE>(&uf), &parmErr);
  }
  if (st != NERR_Success) return false;

  PSID pAdminSid = nullptr;
  if (!ConvertStringSidToSidW(L"S-1-5-32-544", &pAdminSid) || !pAdminSid) {
    return false;
  }
  wchar_t grpName[256]{};
  DWORD grpLen = 256;
  wchar_t domName[256]{};
  DWORD domLen = 256;
  SID_NAME_USE snu{};
  BOOL lookupOk = LookupAccountSidW(nullptr, pAdminSid, grpName, &grpLen, domName, &domLen, &snu);
  LocalFree(pAdminSid);
  if (!lookupOk) return false;

  LOCALGROUP_MEMBERS_INFO_3 mem{};
  mem.lgrmi3_domainandname = const_cast<LPWSTR>(username.c_str());
  NET_API_STATUS gs = NetLocalGroupAddMembers(nullptr, grpName, 3, reinterpret_cast<LPBYTE>(&mem), 1);
  if (gs != NERR_Success && gs != ERROR_MEMBER_IN_ALIAS) return false;

  // Verify membership in Administrators local group
  PLOCALGROUP_USERS_INFO_0 pGroups = nullptr;
  DWORD entriesRead = 0, totalEntries = 0;
  NET_API_STATUS lgSt = NetUserGetLocalGroups(
      nullptr,
      username.c_str(),
      0,
      LG_INCLUDE_INDIRECT,
      reinterpret_cast<LPBYTE*>(&pGroups),
      MAX_PREFERRED_LENGTH,
      &entriesRead,
      &totalEntries);
  bool verified = false;
  if (lgSt == NERR_Success && pGroups) {
    for (DWORD i = 0; i < entriesRead; ++i) {
      if (pGroups[i].lgrui0_name && _wcsicmp(pGroups[i].lgrui0_name, grpName) == 0) {
        verified = true;
        break;
      }
    }
    NetApiBufferFree(pGroups);
  }
  return verified;
}

inline bool lookupWinAdminsGroupName(wchar_t* grpNameOut, DWORD grpCap) {
  if (!grpNameOut || grpCap == 0) return false;
  PSID pAdminSid = nullptr;
  if (!ConvertStringSidToSidW(L"S-1-5-32-544", &pAdminSid) || !pAdminSid) return false;
  wchar_t domName[256]{};
  DWORD domLen = 256;
  DWORD grpLen = grpCap;
  SID_NAME_USE snu{};
  BOOL ok = LookupAccountSidW(nullptr, pAdminSid, grpNameOut, &grpLen, domName, &domLen, &snu);
  LocalFree(pAdminSid);
  return ok != FALSE;
}

inline bool isUserInWinAdminsGroup(const std::wstring& username, bool& inGroupOut) {
  inGroupOut = false;
  if (username.empty()) return false;
  wchar_t grpName[256]{};
  if (!lookupWinAdminsGroupName(grpName, 256)) return false;

  PLOCALGROUP_USERS_INFO_0 pGroups = nullptr;
  DWORD entriesRead = 0, totalEntries = 0;
  NET_API_STATUS st = NetUserGetLocalGroups(
      nullptr,
      username.c_str(),
      0,
      LG_INCLUDE_INDIRECT,
      reinterpret_cast<LPBYTE*>(&pGroups),
      MAX_PREFERRED_LENGTH,
      &entriesRead,
      &totalEntries);
  if (st != NERR_Success) return false;
  if (pGroups) {
    for (DWORD i = 0; i < entriesRead; ++i) {
      if (pGroups[i].lgrui0_name && _wcsicmp(pGroups[i].lgrui0_name, grpName) == 0) {
        inGroupOut = true;
        break;
      }
    }
    NetApiBufferFree(pGroups);
  }
  return true;
}

inline bool addUserToWinAdminsGroup(const std::wstring& username, bool& wasAlreadyAdminOut, std::string& errOut) {
  wasAlreadyAdminOut = false;
  errOut.clear();
  if (username.empty()) { errOut = "Empty username"; return false; }

  PUSER_INFO_0 pUser = nullptr;
  if (NetUserGetInfo(nullptr, username.c_str(), 0, reinterpret_cast<LPBYTE*>(&pUser)) != NERR_Success) {
    errOut = "Local user account not found on endpoint";
    return false;
  }
  if (pUser) NetApiBufferFree(pUser);

  if (isUserInWinAdminsGroup(username, wasAlreadyAdminOut) && wasAlreadyAdminOut) {
    return true;
  }

  wchar_t grpName[256]{};
  if (!lookupWinAdminsGroupName(grpName, 256)) {
    errOut = "Unable to resolve localized Administrators group";
    return false;
  }
  LOCALGROUP_MEMBERS_INFO_3 mem{};
  mem.lgrmi3_domainandname = const_cast<LPWSTR>(username.c_str());
  NET_API_STATUS gs = NetLocalGroupAddMembers(nullptr, grpName, 3, reinterpret_cast<LPBYTE>(&mem), 1);
  if (gs != NERR_Success && gs != ERROR_MEMBER_IN_ALIAS) {
    errOut = "NetLocalGroupAddMembers failed (" + std::to_string(gs) + ")";
    return false;
  }
  return true;
}

inline bool removeUserFromWinAdminsGroup(const std::wstring& username, std::string& errOut) {
  errOut.clear();
  if (username.empty()) return true;
  wchar_t grpName[256]{};
  if (!lookupWinAdminsGroupName(grpName, 256)) {
    errOut = "Unable to resolve localized Administrators group";
    return false;
  }
  LOCALGROUP_MEMBERS_INFO_3 mem{};
  mem.lgrmi3_domainandname = const_cast<LPWSTR>(username.c_str());
  NET_API_STATUS gs = NetLocalGroupDelMembers(nullptr, grpName, 3, reinterpret_cast<LPBYTE>(&mem), 1);
  if (gs != NERR_Success && gs != ERROR_MEMBER_NOT_IN_ALIAS && gs != NERR_UserNotFound) {
    errOut = "NetLocalGroupDelMembers failed (" + std::to_string(gs) + ")";
    return false;
  }
  return true;
}

// ============================================================================
// Subprocess & Native Architecture / Telemetry Helpers
// ============================================================================
inline std::string detectWindowsArch() {
  typedef BOOL(WINAPI * LPFN_ISWOW64PROCESS2)(HANDLE, USHORT*, USHORT*);
  auto fn2 = reinterpret_cast<LPFN_ISWOW64PROCESS2>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2")));
  if (fn2) {
    USHORT pm = 0, nm = 0;
    if (fn2(GetCurrentProcess(), &pm, &nm)) {
      if (nm == 0xAA64) return "arm64";
      if (nm == 0x8664) return "x64";
      if (nm == 0x014c) return "x86";
    }
  }
  SYSTEM_INFO si{};
  GetNativeSystemInfo(&si);
  if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) return "arm64";
  if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) return "x64";
  return "x86";
}

struct ExecResult {
  DWORD exitCode = 1;
  std::string output;
  bool launched = false;
};

/**
 * Merges base double-NUL-terminated Unicode environment strings with envOverrides
 * into a sorted double-NUL-terminated block suitable for CreateProcessW/CreateProcessAsUserW.
 */
inline void buildMergedEnvBlock(
    const wchar_t* baseEnv,
    const std::vector<std::pair<std::wstring, std::wstring>>& envOverrides,
    std::wstring& outEnvBlock) {
  outEnvBlock.clear();
  std::vector<std::wstring> drivePrefixes;
  std::vector<std::pair<std::wstring, std::wstring>> mergedVars;
  if (baseEnv) {
    const wchar_t* p = baseEnv;
    while (*p) {
      std::wstring entry(p);
      p += entry.size() + 1;
      size_t eq = entry.find(L'=');
      if (eq == std::wstring::npos || eq == 0) {
        drivePrefixes.push_back(std::move(entry));
        continue;
      }
      std::wstring key = entry.substr(0, eq);
      std::wstring val = entry.substr(eq + 1);
      bool overridden = false;
      for (const auto& kv : envOverrides) {
        if (_wcsicmp(kv.first.c_str(), key.c_str()) == 0) {
          overridden = true;
          break;
        }
      }
      if (!overridden) {
        mergedVars.emplace_back(std::move(key), std::move(val));
      }
    }
  }
  for (const auto& kv : envOverrides) {
    if (kv.first.empty() || kv.first.find(L'=') != std::wstring::npos || kv.first.find(L'\0') != std::wstring::npos) {
      continue;
    }
    bool replaced = false;
    for (auto& existing : mergedVars) {
      if (_wcsicmp(existing.first.c_str(), kv.first.c_str()) == 0) {
        existing.second = kv.second;
        replaced = true;
        break;
      }
    }
    if (!replaced) {
      mergedVars.emplace_back(kv.first, kv.second);
    }
  }
  std::sort(mergedVars.begin(), mergedVars.end(),
      [](const std::pair<std::wstring, std::wstring>& a, const std::pair<std::wstring, std::wstring>& b) {
        return _wcsicmp(a.first.c_str(), b.first.c_str()) < 0;
      });
  for (const auto& d : drivePrefixes) {
    outEnvBlock += d;
    outEnvBlock.push_back(L'\0');
  }
  for (auto& kv : mergedVars) {
    outEnvBlock += kv.first + L"=" + kv.second;
    outEnvBlock.push_back(L'\0');
    if (!kv.second.empty()) {
      SecureZeroMemory(&kv.second[0], kv.second.size() * sizeof(wchar_t));
    }
  }
  outEnvBlock.push_back(L'\0');
  if (outEnvBlock.size() < 2) {
    outEnvBlock.push_back(L'\0');
  }
}

/**
 * Resolves an executable filename against the PATH variable inside a double-NUL-terminated
 * Unicode environment block (e.g., a target user's CreateEnvironmentBlock output).
 */
inline std::wstring resolveExeInEnvBlockPath(const void* pEnvBlock, const wchar_t* exeName) {
  if (!pEnvBlock || !exeName || !*exeName) return L"";
  const wchar_t* p = static_cast<const wchar_t*>(pEnvBlock);
  std::wstring pathVal;
  while (*p) {
    std::wstring entry(p);
    p += entry.size() + 1;
    if (entry.size() > 5 && _wcsnicmp(entry.c_str(), L"PATH=", 5) == 0) {
      pathVal = entry.substr(5);
      break;
    }
  }
  if (pathVal.empty()) return L"";
  size_t start = 0;
  while (start <= pathVal.size()) {
    size_t semi = pathVal.find(L';', start);
    std::wstring dir = (semi == std::wstring::npos)
        ? pathVal.substr(start)
        : pathVal.substr(start, semi - start);
    while (!dir.empty() && (dir.front() == L' ' || dir.front() == L'"')) dir.erase(dir.begin());
    while (!dir.empty() && (dir.back() == L' ' || dir.back() == L'"')) dir.pop_back();
    if (!dir.empty() && dir != L".") {
      std::wstring cand = joinPath(dir, exeName);
      if (fileExists(cand)) return cand;
    }
    if (semi == std::wstring::npos) break;
    start = semi + 1;
  }
  return L"";
}

/**
 * Assigns a suspended child process to an optional Job Object, resumes it,
 * drains its redirected output pipe up to timeoutMs, and closes all process/pipe/job handles.
 */
inline void normalizeCapturedOutputToUtf8(std::string& raw) {
  if (raw.empty()) return;
  if (raw.size() >= 3 &&
      static_cast<unsigned char>(raw[0]) == 0xEF &&
      static_cast<unsigned char>(raw[1]) == 0xBB &&
      static_cast<unsigned char>(raw[2]) == 0xBF) {
    raw.erase(0, 3);
  }
  if (raw.empty()) return;
  // Validate strict UTF-8; if invalid, transcode from Windows ANSI/OEM codepage -> UTF-8
  int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
  if (wlen > 0) return;

  UINT fallbackCp = CP_ACP;
  wlen = MultiByteToWideChar(fallbackCp, 0, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
  if (wlen <= 0) {
    fallbackCp = GetOEMCP();
    wlen = MultiByteToWideChar(fallbackCp, 0, raw.data(), static_cast<int>(raw.size()), nullptr, 0);
  }
  if (wlen <= 0) return;
  std::wstring wide(static_cast<size_t>(wlen), L'\0');
  MultiByteToWideChar(fallbackCp, 0, raw.data(), static_cast<int>(raw.size()), &wide[0], wlen);
  std::string converted = wideToUtf8(wide);
  if (!converted.empty()) raw = std::move(converted);
}

inline void waitAndCaptureProcess(
    PROCESS_INFORMATION& pi,
    HANDLE hJob,
    HANDLE hRead,
    DWORD timeoutMs,
    ExecResult& r) {
  if (hJob) {
    AssignProcessToJobObject(hJob, pi.hProcess);
    ResumeThread(pi.hThread);
  }

  r.launched = true;
  uint64_t startTick = GetTickCount64();
  constexpr size_t kMaxCaptureBytes = 4u * 1024u * 1024u;
  char buf[4096];
  auto drainPipe = [&](DWORD maxReads) {
    DWORD avail = 0;
    DWORD reads = 0;
    while (reads < maxReads && PeekNamedPipe(hRead, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
      DWORD got = 0;
      if (!ReadFile(hRead, buf, sizeof(buf), &got, nullptr) || got == 0) break;
      if (r.output.size() < kMaxCaptureBytes) {
        size_t take = std::min<size_t>(got, kMaxCaptureBytes - r.output.size());
        r.output.append(buf, take);
      }
      ++reads;
    }
  };

  while (true) {
    drainPipe(64);
    DWORD waitRes = WaitForSingleObject(pi.hProcess, 50);
    if (waitRes == WAIT_OBJECT_0) {
      drainPipe(0xFFFFFFFFu);
      break;
    }
    if (GetTickCount64() - startTick > timeoutMs) {
      if (hJob) {
        TerminateJobObject(hJob, 124);
        CloseHandle(hJob);
        hJob = nullptr;
      }
      TerminateProcess(pi.hProcess, 124);
      WaitForSingleObject(pi.hProcess, 1000);
      normalizeCapturedOutputToUtf8(r.output);
      r.output += "\n[Command timed out]";
      r.exitCode = 124;
      CloseHandle(hRead);
      CloseHandle(pi.hThread);
      CloseHandle(pi.hProcess);
      return;
    }
  }

  if (hJob) CloseHandle(hJob);
  DWORD code = 0;
  GetExitCodeProcess(pi.hProcess, &code);
  r.exitCode = code;
  CloseHandle(hRead);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  normalizeCapturedOutputToUtf8(r.output);
}

inline ExecResult runProcessCapture(
    const std::wstring& cmdLine,
    bool wait = true,
    DWORD timeoutMs = 60000,
    const std::wstring& workDir = L"",
    const std::vector<std::pair<std::wstring, std::wstring>>& envOverrides = {}) {
  ExecResult r;
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;

  HANDLE hRead = nullptr, hWrite = nullptr;
  if (wait && !CreatePipe(&hRead, &hWrite, &sa, 0)) {
    return r;
  }
  if (hRead) SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

  std::wstring envBlock;
  LPVOID pEnv = nullptr;
  DWORD creationFlags = CREATE_NO_WINDOW;
  if (!envOverrides.empty()) {
    LPWCH baseEnv = GetEnvironmentStringsW();
    buildMergedEnvBlock(baseEnv, envOverrides, envBlock);
    if (baseEnv) FreeEnvironmentStringsW(baseEnv);
    pEnv = &envBlock[0];
    creationFlags |= CREATE_UNICODE_ENVIRONMENT;
  }

  HANDLE hJob = nullptr;
  if (wait) {
    hJob = CreateJobObjectW(nullptr, nullptr);
    if (hJob) {
      creationFlags |= CREATE_SUSPENDED;
    }
  }

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESHOWWINDOW | (wait ? STARTF_USESTDHANDLES : 0);
  si.wShowWindow = SW_HIDE;
  si.hStdOutput = wait ? hWrite : nullptr;
  si.hStdError = wait ? hWrite : nullptr;
  si.hStdInput = nullptr;

  PROCESS_INFORMATION pi{};
  std::wstring mutableCmd = cmdLine;
  BOOL ok = CreateProcessW(
      nullptr, &mutableCmd[0], nullptr, nullptr, wait ? TRUE : FALSE,
      creationFlags, pEnv, workDir.empty() ? nullptr : workDir.c_str(), &si, &pi);

  if (!envBlock.empty()) {
    SecureZeroMemory(&envBlock[0], envBlock.size() * sizeof(wchar_t));
    envBlock.clear();
  }
  if (hWrite) CloseHandle(hWrite);
  if (!ok) {
    if (hJob) CloseHandle(hJob);
    if (hRead) CloseHandle(hRead);
    r.exitCode = GetLastError();
    return r;
  }

  if (!wait) {
    r.launched = true;
    r.exitCode = 0;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return r;
  }

  waitAndCaptureProcess(pi, hJob, hRead, timeoutMs, r);
  return r;
}

/**
 * Spawns a headless command under an acquired non-elevated user primary token with
 * an isolated user environment block, SID-restricted redirected output pipe, and
 * JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE enforcement.
 */
inline ExecResult runProcessAsUserCapture(
    HANDLE hUserTok,
    const std::wstring& userSidStr,
    void* pUserEnv,
    const std::wstring& workDir,
    const std::wstring& cmdLine,
    DWORD timeoutMs = 60000,
    const std::vector<std::pair<std::wstring, std::wstring>>& envOverrides = {}) {
  ExecResult r;
  if (!hUserTok || !isSafeWinSidString(userSidStr) || cmdLine.empty()) {
    r.exitCode = ERROR_ACCESS_DENIED;
    r.output = "Invalid non-elevated user token context";
    return r;
  }

  std::wstring pipeSddl = L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + userSidStr + L")";
  PSECURITY_DESCRIPTOR pPipeSd = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          pipeSddl.c_str(), SDDL_REVISION_1, &pPipeSd, nullptr) ||
      !pPipeSd) {
    r.exitCode = ERROR_ACCESS_DENIED;
    r.output = "Failed constructing secure user pipe ACL";
    return r;
  }

  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = pPipeSd;
  sa.bInheritHandle = TRUE;

  HANDLE hRead = nullptr, hWrite = nullptr;
  if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
    DWORD err = GetLastError();
    LocalFree(pPipeSd);
    r.exitCode = err ? err : ERROR_GEN_FAILURE;
    return r;
  }
  LocalFree(pPipeSd);
  pPipeSd = nullptr;
  SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

  std::wstring envBlock;
  LPVOID pEnv = pUserEnv;
  if (!envOverrides.empty()) {
    buildMergedEnvBlock(static_cast<const wchar_t*>(pUserEnv), envOverrides, envBlock);
    pEnv = &envBlock[0];
  } else if (!pEnv) {
    // Never pass nullptr to CreateProcessAsUserW, which would inherit LocalSystem's environment
    envBlock.assign(2, L'\0');
    pEnv = &envBlock[0];
  }

  HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
  if (hJob) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
      CloseHandle(hJob);
      hJob = nullptr;
    }
  }

  DWORD creationFlags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
  if (hJob) creationFlags |= CREATE_SUSPENDED;

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
  si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
  si.wShowWindow = SW_HIDE;
  si.hStdOutput = hWrite;
  si.hStdError = hWrite;
  si.hStdInput = nullptr;

  PROCESS_INFORMATION pi{};
  std::vector<wchar_t> mutableCmd(cmdLine.begin(), cmdLine.end());
  mutableCmd.push_back(L'\0');

  BOOL ok = CreateProcessAsUserW(
      hUserTok,
      nullptr,
      mutableCmd.data(),
      nullptr,
      nullptr,
      TRUE,
      creationFlags,
      pEnv,
      workDir.empty() ? nullptr : workDir.c_str(),
      &si,
      &pi);

  if (!envBlock.empty()) {
    SecureZeroMemory(&envBlock[0], envBlock.size() * sizeof(wchar_t));
    envBlock.clear();
  }
  CloseHandle(hWrite);
  if (!ok) {
    DWORD err = GetLastError();
    if (hJob) CloseHandle(hJob);
    CloseHandle(hRead);
    r.exitCode = err ? err : ERROR_GEN_FAILURE;
    return r;
  }

  waitAndCaptureProcess(pi, hJob, hRead, timeoutMs, r);
  return r;
}

inline std::string getHostnameStr() {
  wchar_t buf[256]{};
  DWORD sz = 256;
  if (GetComputerNameExW(ComputerNameDnsHostname, buf, &sz) || GetComputerNameW(buf, &sz)) {
    return wideToUtf8(std::wstring(buf, sz));
  }
  return "WINDOWS-ENDPOINT";
}

inline std::string getWindowsVersionCaption() {
  typedef LONG(WINAPI * RtlGetVersionFn)(OSVERSIONINFOEXW*);
  auto fn = reinterpret_cast<RtlGetVersionFn>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion")));
  if (fn) {
    OSVERSIONINFOEXW ov{};
    ov.dwOSVersionInfoSize = sizeof(ov);
    if (fn(&ov) == 0) {
      std::string label = (ov.wProductType == VER_NT_WORKSTATION)
          ? (ov.dwBuildNumber >= 22000 ? "Windows 11" : "Windows 10")
          : (ov.dwBuildNumber >= 26100 ? "Windows Server 2025" : ov.dwBuildNumber >= 20348 ? "Windows Server 2022" : "Windows Server");
      return label + " (Build " + fmtInt(ov.dwBuildNumber) + ")";
    }
  }
  return "Windows";
}

inline bool isCgnatIpv4Str(const std::string& ip) {
  unsigned int octets[4]{};
  int part = 0;
  unsigned int val = 0;
  bool hasDigit = false;
  for (size_t i = 0; i <= ip.size(); ++i) {
    char c = (i < ip.size()) ? ip[i] : '.';
    if (c >= '0' && c <= '9') {
      val = val * 10u + static_cast<unsigned int>(c - '0');
      if (val > 255u) return false;
      hasDigit = true;
    } else if (c == '.') {
      if (!hasDigit || part >= 4) return false;
      octets[part++] = val;
      val = 0;
      hasDigit = false;
    } else {
      return false;
    }
  }
  return part == 4 && octets[0] == 100 && octets[1] >= 64 && octets[1] <= 127;
}

inline bool isVirtualWinAdapterHint(const std::string& s) {
  std::string lo = toLowerAscii(s);
  static const char* kHints[] = {
    "tailscale", "wireguard", "wintun", "zerotier", "openvpn", "tap-windows",
    "tap-", "tun", "utun", "vpn", "vethernet", "hyper-v", "wsl", "docker",
    "virtualbox", "vbox", "vmware", "vmnet", "teredo", "isatap", "6to4",
    "loopback", "km-test", "pseudo", nullptr
  };
  for (int i = 0; kHints[i]; ++i) {
    if (lo.find(kHints[i]) != std::string::npos) return true;
  }
  return false;
}

inline std::string getPrimaryIpv4AndMac(std::string& outMac) {
  outMac.clear();
  ULONG sz = 16384;
  std::vector<uint8_t> buf(sz);
  DWORD flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
  DWORD ret = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &sz);
  if (ret == ERROR_BUFFER_OVERFLOW) {
    buf.resize(sz);
    ret = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &sz);
  }
  if (ret != NO_ERROR) return "127.0.0.1";

  int bestScore = -100000;
  std::string bestIp;
  std::string bestMac;
  std::string fallbackMac;

  for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a != nullptr; a = a->Next) {
    if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;

    std::string mac;
    bool hasRealMac = false;
    if (a->PhysicalAddressLength >= 6) {
      bool allZero = true;
      for (ULONG i = 0; i < 6; ++i) {
        if (a->PhysicalAddress[i] != 0) { allZero = false; break; }
      }
      if (!allZero) {
        hasRealMac = true;
        char macBuf[32];
        std::snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
            a->PhysicalAddress[0], a->PhysicalAddress[1], a->PhysicalAddress[2],
            a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
        mac = macBuf;
        if (fallbackMac.empty()) fallbackMac = mac;
      }
    }

    bool hasGateway = false;
    for (auto* gw = a->FirstGatewayAddress; gw != nullptr; gw = gw->Next) {
      if (gw->Address.lpSockaddr && gw->Address.lpSockaddr->sa_family == AF_INET) {
        hasGateway = true;
        break;
      }
    }

    std::string friendly = a->FriendlyName ? wideToUtf8(std::wstring(a->FriendlyName)) : "";
    std::string desc = a->Description ? wideToUtf8(std::wstring(a->Description)) : "";
    bool virtualName = isVirtualWinAdapterHint(friendly) || isVirtualWinAdapterHint(desc);
    bool tunnelType = (a->IfType == IF_TYPE_TUNNEL || a->IfType == IF_TYPE_PPP || a->IfType == IF_TYPE_PROP_VIRTUAL);

    for (auto* ua = a->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
      if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
        char ipStr[64]{};
        auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
        if (InetNtopA(AF_INET, &sin->sin_addr, ipStr, sizeof(ipStr))) {
          std::string ip(ipStr);
          if (ip.rfind("127.", 0) == 0 || ip.rfind("169.254.", 0) == 0) continue;

          int score = 0;
          if (hasRealMac) score += 100;
          if (hasGateway) score += 80;
          if (a->IfType == IF_TYPE_ETHERNET_CSMACD) score += 60;
          else if (a->IfType == IF_TYPE_IEEE80211) score += 50;
          if (!tunnelType) score += 50;
          else score -= 60;
          if (!isCgnatIpv4Str(ip)) score += 40;
          else score -= 40;
          if (!virtualName) score += 30;
          else score -= 30;

          if (score > bestScore) {
            bestScore = score;
            bestIp = ip;
            bestMac = mac;
          }
          break;
        }
      }
    }
  }

  if (!bestIp.empty()) {
    outMac = !bestMac.empty() ? bestMac : fallbackMac;
    return bestIp;
  }
  if (!fallbackMac.empty()) {
    outMac = fallbackMac;
  }
  return "127.0.0.1";
}

struct MemoryModuleInfo {
  std::string slot;
  double capacityGb = 0.0;
  uint32_t speedMhz = 0;
  std::string manufacturer;
  std::string partNumber;
};

struct SmbiosInfo {
  uint8_t chassisType = 0;
  std::string manufacturer;
  std::string model;
  std::string serialNumber;
  std::string uuid;
  std::string motherboardVendor;
  std::string motherboardName;
  std::string motherboardSerial;
  std::string biosVendor;
  std::string biosVersion;
  std::string biosDate;
  std::vector<MemoryModuleInfo> modules;
};

inline std::string cleanSmbiosString(const std::string& raw) {
  std::string s = trimAscii(raw);
  if (s.empty() || s == "To Be Filled By O.E.M." || s == "Default string" || s == "Not Specified" ||
      s == "None" || s == "System Serial Number" || s == "System Product Name" || s == "System Manufacturer") {
    return "";
  }
  return s;
}

inline std::string resolveRamManufacturer(const std::string& rawMfg, const std::string& rawPart, uint16_t smbiosMfgId = 0) {
  auto toUpper = [](std::string s) {
    for (char& c : s) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    return s;
  };
  auto toLower = [](std::string s) {
    for (char& c : s) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return s;
  };
  auto lookupHex = [](const std::string& hex4) -> const char* {
    static const struct { const char* code; const char* name; } kJedec[] = {
      {"00CE", "Samsung"}, {"80CE", "Samsung"}, {"04CE", "Samsung"},
      {"00AD", "SK Hynix"}, {"80AD", "SK Hynix"},
      {"002C", "Micron"}, {"802C", "Micron"}, {"01BA", "Micron"}, {"81BA", "Micron"},
      {"059B", "Crucial"}, {"859B", "Crucial"}, {"0B9B", "Crucial"}, {"8B9B", "Crucial"},
      {"0198", "Kingston"}, {"8198", "Kingston"}, {"0763", "Kingston"}, {"8763", "Kingston"},
      {"029E", "Corsair"}, {"829E", "Corsair"},
      {"04CD", "G.Skill"}, {"84CD", "G.Skill"}, {"0420", "G.Skill"}, {"8420", "G.Skill"},
      {"04CB", "ADATA"}, {"84CB", "ADATA"}, {"0132", "ADATA"}, {"8132", "ADATA"},
      {"030B", "Nanya"}, {"830B", "Nanya"}, {"000B", "Nanya"}, {"800B", "Nanya"},
      {"02FE", "Elpida"}, {"82FE", "Elpida"},
      {"04EF", "TeamGroup"}, {"84EF", "TeamGroup"},
      {"0502", "Patriot"}, {"8502", "Patriot"},
      {"014F", "Transcend"}, {"814F", "Transcend"},
      {"00C1", "Infineon"}, {"80C1", "Infineon"},
      {"0098", "Toshiba"}, {"8098", "Toshiba"},
      {"017A", "Apacer"}, {"817A", "Apacer"},
      {"0634", "Mushkin"}, {"8634", "Mushkin"},
      {"0443", "Ramaxel"}, {"8443", "Ramaxel"},
      {"0194", "Smart Modular"}, {"8194", "Smart Modular"}, {"0707", "Smart Modular"}, {"8707", "Smart Modular"},
      {"00B5", "SpecTek"}, {"80B5", "SpecTek"},
      {"06F1", "Innodisk"}, {"86F1", "Innodisk"},
      {"02BA", "Qimonda"}, {"82BA", "Qimonda"}, {"0551", "Qimonda"}
    };
    for (const auto& entry : kJedec) {
      if (hex4 == entry.code) return entry.name;
    }
    return nullptr;
  };
  std::string mfg = trimAscii(rawMfg);
  std::string mLow = toLower(mfg);
  bool isUnknown = mfg.empty() || mLow == "unknown" || mLow == "undefined" || mLow == "not specified" ||
                   mLow == "to be filled by o.e.m." || mLow == "default string" || mLow == "none" ||
                   mLow == "n/a" || mLow == "0" || mLow == "0000" || mLow == "0x0000" || mLow == "ffff" ||
                   mLow == "0xffff" || mLow == "manufacturer0" || mLow == "manufacturer1" ||
                   mLow == "manufacturer2" || mLow == "manufacturer3" || mLow == "manufacturer";
  if (!isUnknown) {
    std::string hx = toUpper(mfg);
    if (hx.size() == 6 && hx[0] == '0' && hx[1] == 'X') hx = hx.substr(2);
    if (hx.size() == 4) {
      if (const char* name = lookupHex(hx)) return name;
    }
    return mfg;
  }
  if (smbiosMfgId != 0 && smbiosMfgId != 0xFFFF) {
    char idBuf[8];
    // SMBIOS 3.2+ stores bank continuation count in LSB and JEDEC ID in MSB (swap for big-endian hex)
    std::snprintf(idBuf, sizeof(idBuf), "%02X%02X", (smbiosMfgId & 0xFF), ((smbiosMfgId >> 8) & 0xFF));
    if (const char* name = lookupHex(idBuf)) return name;
    std::snprintf(idBuf, sizeof(idBuf), "%04X", smbiosMfgId);
    if (const char* name = lookupHex(idBuf)) return name;
  }
  std::string part = toUpper(trimAscii(rawPart));
  if (!part.empty()) {
    static const struct { const char* pfx; const char* name; } kParts[] = {
      {"M393", "Samsung"}, {"M378", "Samsung"}, {"M471", "Samsung"}, {"M323", "Samsung"}, {"M324", "Samsung"}, {"M391", "Samsung"},
      {"HMAA", "SK Hynix"}, {"HMCG", "SK Hynix"}, {"HMA", "SK Hynix"}, {"HMC", "SK Hynix"}, {"HMT", "SK Hynix"},
      {"MTA", "Micron"}, {"MTC", "Micron"}, {"MT18", "Micron"}, {"MT36", "Micron"}, {"MT16", "Micron"}, {"MT8", "Micron"},
      {"CP2K", "Crucial"}, {"BLS", "Crucial"}, {"BLT", "Crucial"}, {"CT", "Crucial"}, {"BL", "Crucial"},
      {"KVR", "Kingston"}, {"KHX", "Kingston"}, {"KSM", "Kingston"}, {"KTD", "Kingston"}, {"KTH", "Kingston"}, {"KCP", "Kingston"}, {"KF", "Kingston"}, {"CBD", "Kingston"},
      {"CMK", "Corsair"}, {"CMW", "Corsair"}, {"CMH", "Corsair"}, {"CMT", "Corsair"}, {"CMS", "Corsair"}, {"CMV", "Corsair"}, {"CMP", "Corsair"},
      {"F3-", "G.Skill"}, {"F4-", "G.Skill"}, {"F5-", "G.Skill"},
      {"AD4", "ADATA"}, {"AD5", "ADATA"}, {"AX4", "ADATA"}, {"AX5", "ADATA"},
      {"FF3D", "TeamGroup"}, {"FF4D", "TeamGroup"}, {"TED", "TeamGroup"}, {"TLZ", "TeamGroup"}, {"TPD", "TeamGroup"}, {"TF", "TeamGroup"},
      {"PSD", "Patriot"}, {"PVS", "Patriot"}, {"PVB", "Patriot"}, {"PV", "Patriot"},
      {"NMUD", "Nanya"}, {"NT", "Nanya"}, {"TS", "Transcend"}, {"JM", "Transcend"}, {"SQR", "Advantech"}, {"SNP", "Dell"}
    };
    for (const auto& entry : kParts) {
      if (part.rfind(entry.pfx, 0) == 0) return entry.name;
    }
  }
  return "Unknown";
}

inline std::string getSmbiosString(const std::vector<std::string>& strings, uint8_t idx1Based) {
  if (idx1Based == 0 || static_cast<size_t>(idx1Based - 1) >= strings.size()) return "";
  return cleanSmbiosString(strings[idx1Based - 1]);
}

inline SmbiosInfo readSmbiosInfo() {
  SmbiosInfo info;
  constexpr DWORD kRsmb = 0x52534D42;
  UINT sz = GetSystemFirmwareTable(kRsmb, 0, nullptr, 0);
  if (sz < 8 || sz > 256 * 1024) return info;
  std::vector<uint8_t> buf(sz);
  if (GetSystemFirmwareTable(kRsmb, 0, buf.data(), sz) != sz) return info;
  size_t off = 8;
  while (off + 4 <= buf.size()) {
    uint8_t tblType = buf[off];
    uint8_t tblLen = buf[off + 1];
    if (tblLen < 4 || off + tblLen > buf.size()) break;
    size_t strBase = off + tblLen;
    size_t next = strBase;
    std::vector<std::string> strings;
    while (next + 1 < buf.size()) {
      if (buf[next] == 0 && buf[next + 1] == 0) {
        next += 2;
        break;
      }
      if (buf[next] == 0) {
        next++;
        continue;
      }
      size_t end = next;
      while (end < buf.size() && buf[end] != 0) end++;
      strings.emplace_back(reinterpret_cast<const char*>(&buf[next]), end - next);
      next = end + 1;
      if (next < buf.size() && buf[next] == 0) {
        next++;
        break;
      }
    }

    if (tblType == 0 && tblLen >= 6) {
      info.biosVendor = getSmbiosString(strings, buf[off + 4]);
      info.biosVersion = getSmbiosString(strings, buf[off + 5]);
      info.biosDate = (tblLen > 8) ? getSmbiosString(strings, buf[off + 8]) : "";
    } else if (tblType == 1 && tblLen >= 8) {
      info.manufacturer = getSmbiosString(strings, buf[off + 4]);
      info.model = getSmbiosString(strings, buf[off + 5]);
      info.serialNumber = getSmbiosString(strings, buf[off + 7]);
      if (tblLen >= 24) {
        bool allZero = true, allFF = true;
        for (int b = 0; b < 16; b++) {
          uint8_t v = buf[off + 8 + b];
          if (v != 0x00) allZero = false;
          if (v != 0xFF) allFF = false;
        }
        if (!allZero && !allFF) {
          const uint8_t* u = &buf[off + 8];
          char uBuf[48];
          // SMBIOS UUID uses little-endian first 3 fields per RFC 4122 SMBIOS 2.6+ convention
          std::snprintf(uBuf, sizeof(uBuf),
              "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
              u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
              u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
          info.uuid = uBuf;
        }
      }
    } else if (tblType == 2 && tblLen >= 8) {
      info.motherboardVendor = getSmbiosString(strings, buf[off + 4]);
      info.motherboardName = getSmbiosString(strings, buf[off + 5]);
      info.motherboardSerial = getSmbiosString(strings, buf[off + 7]);
    } else if (tblType == 3 && tblLen >= 6) {
      info.chassisType = buf[off + 5] & 0x7F;
    } else if (tblType == 17 && tblLen >= 27 && info.modules.size() < 32) {
      uint16_t memSizeRaw = static_cast<uint16_t>(buf[off + 12]) | (static_cast<uint16_t>(buf[off + 13]) << 8);
      if (memSizeRaw != 0 && memSizeRaw != 0xFFFF) {
        MemoryModuleInfo m;
        uint64_t sizeMb = 0;
        if (memSizeRaw == 0x7FFF && tblLen >= 32) {
          uint32_t extMb = static_cast<uint32_t>(buf[off + 28]) |
                           (static_cast<uint32_t>(buf[off + 29]) << 8) |
                           (static_cast<uint32_t>(buf[off + 30]) << 16) |
                           (static_cast<uint32_t>(buf[off + 31]) << 24);
          sizeMb = extMb & 0x7FFFFFFFU;
        } else if (memSizeRaw & 0x8000) {
          sizeMb = (memSizeRaw & 0x7FFF) / 1024;
        } else {
          sizeMb = memSizeRaw;
        }
        if (sizeMb > 0) {
          m.capacityGb = std::round((static_cast<double>(sizeMb) / 1024.0) * 100.0) / 100.0;
          m.slot = getSmbiosString(strings, buf[off + 16]);
          if (m.slot.empty() && tblLen >= 18) m.slot = getSmbiosString(strings, buf[off + 17]);
          uint16_t spd = static_cast<uint16_t>(buf[off + 21]) | (static_cast<uint16_t>(buf[off + 22]) << 8);
          m.speedMhz = spd;
          std::string rawMfg = getSmbiosString(strings, buf[off + 23]);
          m.partNumber = getSmbiosString(strings, buf[off + 26]);
          uint16_t modMfgId = 0;
          if (tblLen >= 52) {
            modMfgId = static_cast<uint16_t>(buf[off + 50]) | (static_cast<uint16_t>(buf[off + 51]) << 8);
          }
          m.manufacturer = resolveRamManufacturer(rawMfg, m.partNumber, modMfgId);
          info.modules.push_back(std::move(m));
        }
      }
    }
    if (tblType == 127) break;
    off = next;
  }
  return info;
}

inline std::string readSmbiosSerialNumber() {
  return readSmbiosInfo().serialNumber;
}

inline void readCpuRegistryInfo(std::string& outModel, uint32_t& outMhz) {
  outModel.clear();
  outMhz = 0;
  HKEY hk = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
    wchar_t nameBuf[256]{};
    DWORD sz = sizeof(nameBuf);
    DWORD ty = 0;
    if (RegQueryValueExW(hk, L"ProcessorNameString", nullptr, &ty, reinterpret_cast<LPBYTE>(nameBuf), &sz) == ERROR_SUCCESS &&
        (ty == REG_SZ || ty == REG_EXPAND_SZ) && sz >= sizeof(wchar_t)) {
      nameBuf[(sizeof(nameBuf) / sizeof(wchar_t)) - 1] = L'\0';
      outModel = trimAscii(wideToUtf8(std::wstring(nameBuf)));
    }
    DWORD mhz = 0, mhzSz = sizeof(mhz);
    if (RegQueryValueExW(hk, L"~MHz", nullptr, &ty, reinterpret_cast<LPBYTE>(&mhz), &mhzSz) == ERROR_SUCCESS && ty == REG_DWORD) {
      outMhz = mhz;
    }
    RegCloseKey(hk);
  }
}

inline std::string readBitLockerStatusStr() {
  HKEY hk = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\BitLocker\\Status", 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
    DWORD bootSt = 0, sz = sizeof(bootSt), ty = 0;
    LONG r = RegQueryValueExW(hk, L"BootStatus", nullptr, &ty, reinterpret_cast<LPBYTE>(&bootSt), &sz);
    RegCloseKey(hk);
    if (r == ERROR_SUCCESS) {
      if (bootSt == 1 || bootSt == 2) return "Encrypted (BitLocker)";
      return "Unencrypted";
    }
  }
  return "Unencrypted";
}

inline std::string collectVolumesJson() {
  wchar_t drives[512]{};
  DWORD len = GetLogicalDriveStringsW(511, drives);
  std::string out = "[";
  bool first = true;
  if (len > 0 && len < 512) {
    for (const wchar_t* p = drives; *p; p += wcslen(p) + 1) {
      if (GetDriveTypeW(p) != DRIVE_FIXED) continue;
      ULARGE_INTEGER avail{}, total{}, freeB{};
      if (!GetDiskFreeSpaceExW(p, &avail, &total, &freeB) || total.QuadPart == 0) continue;
      wchar_t volLabel[128]{};
      wchar_t fsName[64]{};
      GetVolumeInformationW(p, volLabel, 127, nullptr, nullptr, nullptr, fsName, 63);
      double totalGb = std::round((static_cast<double>(total.QuadPart) / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
      double freeGb = std::round((static_cast<double>(avail.QuadPart) / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
      double usedPct = totalGb > 0.0 ? std::round(((totalGb - freeGb) / totalGb) * 1000.0) / 10.0 : 0.0;
      std::string mount = wideToUtf8(std::wstring(p));
      if (!mount.empty() && mount.back() == '\\') mount.pop_back();
      if (!first) out += ",";
      first = false;
      out += "{\"mount\":\"" + jsonEscape(mount) + "\","
             "\"label\":\"" + jsonEscape(wideToUtf8(std::wstring(volLabel))) + "\","
             "\"filesystem\":\"" + jsonEscape(wideToUtf8(std::wstring(fsName))) + "\","
             "\"totalGb\":" + fmtDouble(totalGb) + ","
             "\"freeGb\":" + fmtDouble(freeGb) + ","
             "\"usedPct\":" + fmtDouble(usedPct) + "}";
    }
  }
  out += "]";
  return out;
}

inline std::string collectNetworkAdaptersJson(std::string& outPrimaryIp, std::string& outPrimaryMac) {
  outPrimaryIp = getPrimaryIpv4AndMac(outPrimaryMac);
  std::string out = "[";
  ULONG sz = 16384;
  std::vector<uint8_t> buf(sz);
  DWORD ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &sz);
  if (ret == ERROR_BUFFER_OVERFLOW) {
    buf.resize(sz);
    ret = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &sz);
  }
  bool first = true;
  if (ret == NO_ERROR) {
    for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a != nullptr; a = a->Next) {
      if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
      std::string ipv4;
      for (auto* ua = a->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
        if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
          char ipStr[64]{};
          auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
          if (InetNtopA(AF_INET, &sin->sin_addr, ipStr, sizeof(ipStr))) {
            std::string ip(ipStr);
            if (ip.rfind("127.", 0) == 0 || ip.rfind("169.254.", 0) == 0) continue;
            ipv4 = ip;
            break;
          }
        }
      }
      std::string mac;
      if (a->PhysicalAddressLength >= 6) {
        bool allZero = true;
        for (ULONG i = 0; i < 6; ++i) {
          if (a->PhysicalAddress[i] != 0) { allZero = false; break; }
        }
        if (!allZero) {
          char macBuf[32];
          std::snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
              a->PhysicalAddress[0], a->PhysicalAddress[1], a->PhysicalAddress[2],
              a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
          mac = macBuf;
        }
      }
      if (ipv4.empty() && mac.empty()) continue;
      std::string friendly = a->FriendlyName ? wideToUtf8(std::wstring(a->FriendlyName)) : "Adapter";
      if (!first) out += ",";
      first = false;
      out += "{\"name\":\"" + jsonEscape(friendly) + "\","
             "\"mac\":\"" + jsonEscape(mac) + "\","
             "\"ipv4\":\"" + jsonEscape(ipv4) + "\"}";
    }
  }
  out += "]";
  return out;
}

inline std::string regReadStringValue(HKEY hKey, const wchar_t* valName) {
  wchar_t buf[512]{};
  DWORD sz = sizeof(buf);
  DWORD ty = 0;
  if (RegQueryValueExW(hKey, valName, nullptr, &ty, reinterpret_cast<LPBYTE>(buf), &sz) == ERROR_SUCCESS &&
      (ty == REG_SZ || ty == REG_EXPAND_SZ) && sz >= sizeof(wchar_t)) {
    buf[(sizeof(buf) / sizeof(wchar_t)) - 1] = L'\0';
    return trimAscii(wideToUtf8(std::wstring(buf)));
  }
  return "";
}

inline std::string regReadDwordOrStr(HKEY hKey, const wchar_t* valName, DWORD& outDword, bool& hasDword) {
  hasDword = false;
  outDword = 0;
  DWORD sz = sizeof(outDword);
  DWORD ty = 0;
  if (RegQueryValueExW(hKey, valName, nullptr, &ty, reinterpret_cast<LPBYTE>(&outDword), &sz) == ERROR_SUCCESS && ty == REG_DWORD) {
    hasDword = true;
    return "";
  }
  return regReadStringValue(hKey, valName);
}

inline bool isMsiGuidString(const std::string& s) {
  if (s.size() != 38 || s.front() != '{' || s.back() != '}') return false;
  for (size_t i = 1; i + 1 < s.size(); ++i) {
    char c = s[i];
    if (i == 9 || i == 14 || i == 19 || i == 24) {
      if (c != '-') return false;
    } else if (!std::isxdigit(static_cast<unsigned char>(c))) {
      return false;
    }
  }
  return true;
}

inline std::string collectInstalledSoftwareJson(
    const std::vector<std::pair<std::string, std::string>>& wingetUpdates = {}) {
  const REGSAM views[2] = {KEY_READ | KEY_WOW64_64KEY, KEY_READ | KEY_WOW64_32KEY};
  const HKEY roots[2] = {HKEY_LOCAL_MACHINE, HKEY_LOCAL_MACHINE};
  const wchar_t* subKey = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
  std::vector<std::string> seenNames;
  std::string out = "[";
  bool first = true;
  size_t count = 0;
  constexpr size_t kMaxSw = 1500;

  for (int v = 0; v < 2 && count < kMaxSw; v++) {
    HKEY hkParent = nullptr;
    if (RegOpenKeyExW(roots[v], subKey, 0, views[v], &hkParent) != ERROR_SUCCESS) continue;
    for (DWORD idx = 0; count < kMaxSw; idx++) {
      wchar_t keyName[256]{};
      DWORD keyLen = 255;
      if (RegEnumKeyExW(hkParent, idx, keyName, &keyLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
      HKEY hkItem = nullptr;
      if (RegOpenKeyExW(hkParent, keyName, 0, views[v], &hkItem) != ERROR_SUCCESS) continue;

      DWORD sysComp = 0, scSz = sizeof(sysComp), scTy = 0;
      bool skip = (RegQueryValueExW(hkItem, L"SystemComponent", nullptr, &scTy, reinterpret_cast<LPBYTE>(&sysComp), &scSz) == ERROR_SUCCESS && sysComp == 1);
      if (!skip && !regReadStringValue(hkItem, L"ParentKeyName").empty()) skip = true;

      std::string dispName = skip ? "" : regReadStringValue(hkItem, L"DisplayName");
      std::string dispVer = skip ? "" : regReadStringValue(hkItem, L"DisplayVersion");
      std::string publisher = skip ? "" : regReadStringValue(hkItem, L"Publisher");
      std::string quietUninst = skip ? "" : regReadStringValue(hkItem, L"QuietUninstallString");
      std::string rawUninst = skip ? "" : regReadStringValue(hkItem, L"UninstallString");
      DWORD winInst = 0;
      bool hasWinInst = false;
      if (!skip) regReadDwordOrStr(hkItem, L"WindowsInstaller", winInst, hasWinInst);
      RegCloseKey(hkItem);

      if (dispName.empty()) continue;
      bool dup = false;
      for (const auto& s : seenNames) {
        if (_stricmp(s.c_str(), dispName.c_str()) == 0) {
          dup = true;
          break;
        }
      }
      if (dup) continue;
      seenNames.push_back(dispName);

      std::string keyNameUtf8 = wideToUtf8(std::wstring(keyName, keyLen));
      bool isMsiGuid = isMsiGuidString(keyNameUtf8);
      std::string rawLow = toLowerAscii(rawUninst);
      std::string quietLow = toLowerAscii(quietUninst);
      bool isMsi = (hasWinInst && winInst == 1) || isMsiGuid ||
                   rawLow.find("msiexec") != std::string::npos ||
                   quietLow.find("msiexec") != std::string::npos;

      bool hasSilentFlag =
          rawLow.find(" /s") != std::string::npos ||
          rawLow.find(" /silent") != std::string::npos ||
          rawLow.find(" /verysilent") != std::string::npos ||
          rawLow.find(" /quiet") != std::string::npos ||
          rawLow.find(" /qn") != std::string::npos ||
          rawLow.find(" --uninstall") != std::string::npos;
      bool isInnoUnins = rawLow.find("unins0") != std::string::npos && rawLow.find(".exe") != std::string::npos;
      bool silentSupported = !quietUninst.empty() || isMsi || hasSilentFlag || isInnoUnins;

      std::string finalUninst;
      if (!quietUninst.empty()) {
        finalUninst = quietUninst;
      } else if (isMsi && isMsiGuid) {
        finalUninst = "msiexec.exe /x " + keyNameUtf8 + " /qn /norestart";
      } else if (!rawUninst.empty()) {
        finalUninst = rawUninst;
        if (isInnoUnins && !hasSilentFlag) {
          finalUninst += " /VERYSILENT /NORESTART";
        }
      }

      std::string pkgMgr = isMsi ? "msi" : "win32";
      std::string availVer;
      std::string updProvider;
      std::string dispLow = toLowerAscii(dispName);
      for (const auto& wu : wingetUpdates) {
        std::string wLow = toLowerAscii(wu.first);
        if (!wLow.empty() && (dispLow == wLow || dispLow.find(wLow) != std::string::npos || wLow.find(dispLow) != std::string::npos)) {
          availVer = wu.second;
          updProvider = "winget";
          break;
        }
      }

      if (!first) out += ",";
      first = false;
      out += "{\"name\":\"" + jsonEscape(dispName) + "\","
             "\"version\":\"" + jsonEscape(dispVer.empty() ? "unknown" : dispVer) + "\","
             "\"publisher\":\"" + jsonEscape(publisher.empty() ? "Installed Application" : publisher) + "\","
             "\"packageManager\":\"" + pkgMgr + "\","
             "\"silentUninstallSupported\":" + std::string(silentSupported ? "true" : "false");
      if (!finalUninst.empty()) {
        out += ",\"uninstallCommand\":\"" + jsonEscape(finalUninst) + "\"";
      }
      if (!availVer.empty()) {
        out += ",\"availableVersion\":\"" + jsonEscape(availVer) + "\","
               "\"updateProvider\":\"" + jsonEscape(updProvider) + "\","
               "\"autoPatchable\":true";
      }
      out += "}";
      count++;
    }
    RegCloseKey(hkParent);
  }
  out += "]";
  return out;
}

struct NicTelemetrySample {
  std::string name;
  std::string mac;
  bool connected = false;
  double rxMbps = 0.0;
  double txMbps = 0.0;
};

struct TelemetrySample {
  double cpuUsage = 0.0;
  double ramUsedGb = 0.0;
  double ramTotalGb = 0.0;
  double diskFreeGb = 0.0;
  double diskTotalGb = 0.0;
  bool diskValid = false;
  double rxMbps = 0.0;
  double txMbps = 0.0;
  std::vector<NicTelemetrySample> nics;
  uint64_t uptimeSeconds = 0;
  std::string loggedInUser;
};

struct TelemetrySampler {
  uint64_t prevIdle = 0;
  uint64_t prevKernel = 0;
  uint64_t prevUser = 0;
  uint64_t prevNetRx = 0;
  uint64_t prevNetTx = 0;
  uint64_t prevTick = 0;
  std::map<std::string, std::pair<uint64_t, uint64_t>> prevNicOctets;

  static uint64_t ftToU64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
  }

  static std::string formatMacBytes(const UCHAR* addr, ULONG len) {
    if (!addr || len != 6) return "";
    char buf[24]{};
    snprintf(buf, sizeof(buf), "%02X:%02X:%02X:%02X:%02X:%02X",
             addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);
    return std::string(buf);
  }

  bool readIfOctetsPerNic(
      uint64_t& outRxSum,
      uint64_t& outTxSum,
      double dtSec,
      std::vector<NicTelemetrySample>& outNics) {
    outRxSum = 0;
    outTxSum = 0;
    outNics.clear();
    typedef DWORD (WINAPI *PFN_GetIfTable2)(PMIB_IF_TABLE2*);
    typedef VOID (WINAPI *PFN_FreeMibTable)(PVOID);
    static HMODULE s_iphlp = nullptr;
    static PFN_GetIfTable2 s_getIfTable2 = nullptr;
    static PFN_FreeMibTable s_freeMib = nullptr;
    static bool s_resolved = false;
    if (!s_resolved) {
      s_iphlp = loadSystemLibrary(L"iphlpapi.dll");
      if (s_iphlp) {
        s_getIfTable2 = reinterpret_cast<PFN_GetIfTable2>(reinterpret_cast<void*>(GetProcAddress(s_iphlp, "GetIfTable2")));
        s_freeMib = reinterpret_cast<PFN_FreeMibTable>(reinterpret_cast<void*>(GetProcAddress(s_iphlp, "FreeMibTable")));
      }
      s_resolved = true;
    }

    if (s_getIfTable2 && s_freeMib) {
      PMIB_IF_TABLE2 tbl2 = nullptr;
      if (s_getIfTable2(&tbl2) == NO_ERROR && tbl2) {
        std::map<std::string, std::pair<uint64_t, uint64_t>> nextNicOctets;
        for (ULONG i = 0; i < tbl2->NumEntries; ++i) {
          const MIB_IF_ROW2& row = tbl2->Table[i];
          if (row.Type == IF_TYPE_SOFTWARE_LOOPBACK) continue;
          if (row.InterfaceAndOperStatusFlags.FilterInterface) continue;
          std::string name = wideToUtf8(row.Alias);
          if (name.empty()) name = wideToUtf8(row.Description);
          if (name.empty()) continue;
          std::string nameLow = toLowerAscii(name);
          if (row.Type == IF_TYPE_TUNNEL &&
              nameLow.find("vpn") == std::string::npos &&
              nameLow.find("wireguard") == std::string::npos &&
              nameLow.find("tailscale") == std::string::npos) {
            continue;
          }
          bool connected = (row.OperStatus == IfOperStatusUp);
          NicTelemetrySample ns;
          ns.name = name;
          ns.mac = formatMacBytes(row.PhysicalAddress, row.PhysicalAddressLength);
          ns.connected = connected;
          if (connected) {
            outRxSum += row.InOctets;
            outTxSum += row.OutOctets;
            auto it = prevNicOctets.find(name);
            if (it != prevNicOctets.end() && dtSec > 0.1) {
              if (row.InOctets >= it->second.first) {
                ns.rxMbps = std::round((((row.InOctets - it->second.first) * 8.0) / (dtSec * 1e6)) * 100.0) / 100.0;
              }
              if (row.OutOctets >= it->second.second) {
                ns.txMbps = std::round((((row.OutOctets - it->second.second) * 8.0) / (dtSec * 1e6)) * 100.0) / 100.0;
              }
            }
            nextNicOctets[name] = {static_cast<uint64_t>(row.InOctets), static_cast<uint64_t>(row.OutOctets)};
          }
          if (outNics.size() < 16) outNics.push_back(std::move(ns));
        }
        prevNicOctets.swap(nextNicOctets);
        s_freeMib(tbl2);
        return true;
      }
    }

    ULONG ifSz = 0;
    if (GetIfTable(nullptr, &ifSz, FALSE) == ERROR_INSUFFICIENT_BUFFER && ifSz > 0) {
      std::vector<uint8_t> ifBuf(ifSz);
      auto* tbl = reinterpret_cast<PMIB_IFTABLE>(ifBuf.data());
      if (GetIfTable(tbl, &ifSz, FALSE) == NO_ERROR) {
        for (DWORD i = 0; i < tbl->dwNumEntries; i++) {
          if (tbl->table[i].dwType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
          if (tbl->table[i].dwOperStatus != IF_OPER_STATUS_OPERATIONAL) continue;
          outRxSum += tbl->table[i].dwInOctets;
          outTxSum += tbl->table[i].dwOutOctets;
        }
        return true;
      }
    }
    return false;
  }

  void sample(TelemetrySample& out) {
    out = TelemetrySample{};
    FILETIME fIdle{}, fKern{}, fUser{};
    if (GetSystemTimes(&fIdle, &fKern, &fUser)) {
      uint64_t idle = ftToU64(fIdle), kern = ftToU64(fKern), usr = ftToU64(fUser);
      if (prevTick != 0 && (kern + usr) > (prevKernel + prevUser)) {
        uint64_t dTotal = (kern + usr) - (prevKernel + prevUser);
        uint64_t dIdle = idle >= prevIdle ? (idle - prevIdle) : 0;
        if (dTotal > 0 && dIdle <= dTotal) {
          out.cpuUsage = std::round(((static_cast<double>(dTotal - dIdle) / static_cast<double>(dTotal)) * 100.0) * 10.0) / 10.0;
        }
      }
      prevIdle = idle; prevKernel = kern; prevUser = usr;
    }

    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
      out.ramTotalGb = std::round((static_cast<double>(ms.ullTotalPhys) / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
      uint64_t used = ms.ullTotalPhys > ms.ullAvailPhys ? (ms.ullTotalPhys - ms.ullAvailPhys) : 0;
      out.ramUsedGb = std::round((static_cast<double>(used) / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
    }

    ULARGE_INTEGER freeBytes{}, totalBytes{}, availBytes{};
    std::wstring sysDrive = getEnvVar(L"SystemDrive");
    if (sysDrive.empty()) sysDrive = L"C:";
    if (sysDrive.back() != L'\\') sysDrive.push_back(L'\\');
    if (GetDiskFreeSpaceExW(sysDrive.c_str(), &availBytes, &totalBytes, &freeBytes) && totalBytes.QuadPart > 0) {
      out.diskTotalGb = std::round((static_cast<double>(totalBytes.QuadPart) / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
      out.diskFreeGb = std::round((static_cast<double>(availBytes.QuadPart) / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
      out.diskValid = true;
    }

    uint64_t nowTick = GetTickCount64();
    double dtSec = (prevTick != 0 && nowTick > prevTick) ? (static_cast<double>(nowTick - prevTick) / 1000.0) : 0.0;
    uint64_t rxSum = 0, txSum = 0;
    if (readIfOctetsPerNic(rxSum, txSum, dtSec, out.nics)) {
      if (dtSec > 0.1) {
        if (rxSum >= prevNetRx) out.rxMbps = std::round((((rxSum - prevNetRx) * 8.0) / (dtSec * 1e6)) * 100.0) / 100.0;
        if (txSum >= prevNetTx) out.txMbps = std::round((((txSum - prevNetTx) * 8.0) / (dtSec * 1e6)) * 100.0) / 100.0;
      }
      prevNetRx = rxSum; prevNetTx = txSum;
    }
    prevTick = nowTick;

    out.uptimeSeconds = nowTick / 1000ULL;
    DWORD sessId = WTSGetActiveConsoleSessionId();
    if (sessId != 0xFFFFFFFF) {
      LPWSTR pUser = nullptr;
      DWORD bytes = 0;
      if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, sessId, WTSUserName, &pUser, &bytes) && pUser) {
        out.loggedInUser = wideToUtf8(std::wstring(pUser));
        WTSFreeMemory(pUser);
      }
    }
  }

  std::string sampleJson() {
    TelemetrySample s;
    sample(s);
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    std::string sn = readSmbiosSerialNumber();

    std::string json = "{";
    json += "\"cpuUsage\":" + fmtDouble(s.cpuUsage) + ",";
    json += "\"ramUsedGb\":" + fmtDouble(s.ramUsedGb) + ",";
    json += "\"ramTotalGb\":" + fmtDouble(s.ramTotalGb) + ",";
    if (s.diskValid && s.diskTotalGb > 0.0) {
      json += "\"diskFreeGb\":" + fmtDouble(s.diskFreeGb) + ",";
      json += "\"diskTotalGb\":" + fmtDouble(s.diskTotalGb) + ",";
    }
    json += "\"netRxMbps\":" + fmtDouble(s.rxMbps) + ",";
    json += "\"netTxMbps\":" + fmtDouble(s.txMbps) + ",";
    if (!s.nics.empty()) {
      json += "\"nics\":[";
      for (size_t i = 0; i < s.nics.size(); ++i) {
        if (i > 0) json += ",";
        const auto& n = s.nics[i];
        json += "{\"name\":\"" + jsonEscape(n.name) + "\",\"mac\":\"" + jsonEscape(n.mac) +
                "\",\"connected\":" + std::string(n.connected ? "true" : "false") +
                ",\"rxMbps\":" + fmtDouble(n.rxMbps) + ",\"txMbps\":" + fmtDouble(n.txMbps) + "}";
      }
      json += "],";
    }
    json += "\"uptimeSeconds\":" + fmtUint64(s.uptimeSeconds) + ",";
    json += "\"loggedInUser\":\"" + jsonEscape(s.loggedInUser) + "\",";
    json += "\"hardwareDetails\":{";
    json += "\"cpu\":{\"logicalCores\":" + fmtInt(si.dwNumberOfProcessors) + "},";
    json += "\"system\":{\"serialNumber\":\"" + jsonEscape(sn) + "\"}";
    json += "}}";
    return json;
  }
};

inline bool disableLocalUserAccount(const std::wstring& username) {
  if (username.empty()) return false;
  PUSER_INFO_1 info = nullptr;
  if (NetUserGetInfo(nullptr, username.c_str(), 1, reinterpret_cast<LPBYTE*>(&info)) != NERR_Success || !info) {
    return false;
  }
  DWORD newFlags = info->usri1_flags | UF_ACCOUNTDISABLE;
  NetApiBufferFree(info);
  USER_INFO_1008 uf{};
  uf.usri1008_flags = newFlags;
  return NetUserSetInfo(nullptr, username.c_str(), 1008, reinterpret_cast<LPBYTE>(&uf), nullptr) == NERR_Success;
}

inline bool removeLocalUserAccount(const std::wstring& username) {
  if (username.empty()) return false;
  return NetUserDel(nullptr, username.c_str()) == NERR_Success;
}

inline bool regKeyExistsHklm(const wchar_t* subKey) {
  HKEY hk = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subKey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
    RegCloseKey(hk);
    return true;
  }
  return false;
}

inline bool isDefenderRealtimeActive() {
  HKEY hk = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", 0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
    DWORD val = 0, sz = sizeof(val), ty = 0;
    LONG r = RegQueryValueExW(hk, L"DisableRealtimeMonitoring", nullptr, &ty, reinterpret_cast<LPBYTE>(&val), &sz);
    RegCloseKey(hk);
    if (r == ERROR_SUCCESS && val == 1) return false;
    return true;
  }
  return true;
}

// ============================================================================
// Device Role / Form-Factor & Hypervisor Detection
// ============================================================================
inline std::string getSmbiosChassisLabel(uint8_t chassisType) {
  switch (chassisType) {
    case 3: return "Desktop";
    case 4: return "Low Profile Desktop";
    case 5: return "Pizza Box";
    case 6: return "Mini Tower";
    case 7: return "Tower";
    case 8: return "Portable";
    case 9: return "Laptop";
    case 10: return "Notebook";
    case 11: return "Hand Held";
    case 12: return "Docking Station";
    case 13: return "All-in-One";
    case 14: return "Sub Notebook";
    case 15: return "Space-saving";
    case 16: return "Lunch Box";
    case 17: return "Main Server Chassis";
    case 23: return "Rack Mount Chassis";
    case 24: return "Sealed-case PC";
    case 25: return "Multi-system Chassis";
    case 28: return "Blade";
    case 29: return "Blade Enclosure";
    case 30: return "Tablet";
    case 31: return "Convertible";
    case 32: return "Detachable";
    case 33: return "IoT Gateway";
    case 34: return "Embedded PC";
    case 35: return "Mini PC";
    case 36: return "Stick PC";
    default: return "";
  }
}

inline void queryCpuid(uint32_t leaf, uint32_t subleaf, uint32_t& eax, uint32_t& ebx, uint32_t& ecx, uint32_t& edx) {
#if defined(__x86_64__)
  uint32_t a = 0, b = 0, c = 0, d = 0;
  __asm__ __volatile__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(leaf), "c"(subleaf));
  eax = a;
  ebx = b;
  ecx = c;
  edx = d;
#else
  eax = 0;
  ebx = 0;
  ecx = 0;
  edx = 0;
#endif
}

struct WindowsFormFactor {
  uint8_t chassisType = 0;
  std::string chassisLabel;
  bool hasBattery = false;
  std::string osProductType = "workstation";
  std::string hypervisorVendor;
  bool isVirtualMachine = false;
  bool isHypervisorHost = false;
  std::string inferredRole = "Workstation";
};

inline WindowsFormFactor collectWindowsFormFactor(const SmbiosInfo& smbios) {
  WindowsFormFactor ff;
  ff.chassisType = smbios.chassisType;
  ff.chassisLabel = getSmbiosChassisLabel(smbios.chassisType);

  SYSTEM_POWER_STATUS sps{};
  if (GetSystemPowerStatus(&sps)) {
    ff.hasBattery = (sps.BatteryFlag != 128 && sps.BatteryFlag != 255);
  }

  typedef LONG(WINAPI * RtlGetVersionFn)(OSVERSIONINFOEXW*);
  auto fnVer = reinterpret_cast<RtlGetVersionFn>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion")));
  if (fnVer) {
    OSVERSIONINFOEXW ov{};
    ov.dwOSVersionInfoSize = sizeof(ov);
    if (fnVer(&ov) == 0) {
      if (ov.wProductType == VER_NT_DOMAIN_CONTROLLER) ff.osProductType = "domain_controller";
      else if (ov.wProductType == VER_NT_SERVER) ff.osProductType = "server";
      else ff.osProductType = "workstation";
    }
  }

  uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
  queryCpuid(1, 0, eax, ebx, ecx, edx);
  bool cpuidHvBit = (ecx & (1u << 31)) != 0;
  if (cpuidHvBit) {
    queryCpuid(0x40000000u, 0, eax, ebx, ecx, edx);
    char raw[13]{};
    std::memcpy(raw + 0, &ebx, 4);
    std::memcpy(raw + 4, &ecx, 4);
    std::memcpy(raw + 8, &edx, 4);
    std::string hv;
    for (int i = 0; i < 12; i++) {
      unsigned char ch = static_cast<unsigned char>(raw[i]);
      if (ch >= 0x20 && ch <= 0x7E) hv.push_back(static_cast<char>(ch));
    }
    ff.hypervisorVendor = trimAscii(hv);
  }

  std::string mfg = toLowerAscii(smbios.manufacturer);
  std::string mdl = toLowerAscii(smbios.model);
  std::string mb = toLowerAscii(smbios.motherboardVendor + " " + smbios.motherboardName);
  std::string bios = toLowerAscii(smbios.biosVendor + " " + smbios.biosVersion);
  std::string hv = toLowerAscii(ff.hypervisorVendor);

  bool explicitNonMsHvCpuid =
      hv.find("kvm") != std::string::npos ||
      hv.find("vmware") != std::string::npos ||
      hv.find("vbox") != std::string::npos ||
      hv.find("xenvmm") != std::string::npos ||
      hv.find("tcgtcg") != std::string::npos ||
      hv.find("prl hyperv") != std::string::npos ||
      hv.find("bhyve") != std::string::npos ||
      hv.find("qnx") != std::string::npos;

  std::string dmi = mfg + " | " + mdl + " | " + mb + " | " + bios;
  bool dmiVm =
      mfg.find("qemu") != std::string::npos ||
      mdl.find("standard pc (q35") != std::string::npos ||
      mdl.find("standard pc (i440fx") != std::string::npos ||
      dmi.find("vmware") != std::string::npos ||
      dmi.find("virtualbox") != std::string::npos ||
      dmi.find("innotek") != std::string::npos ||
      dmi.find("virtual machine") != std::string::npos ||
      dmi.find("parallels") != std::string::npos ||
      dmi.find("bochs") != std::string::npos ||
      dmi.find("seabios") != std::string::npos ||
      dmi.find("ovmf") != std::string::npos ||
      dmi.find("proxmox") != std::string::npos ||
      dmi.find("ovirt") != std::string::npos ||
      dmi.find("openstack") != std::string::npos ||
      dmi.find("amazon ec2") != std::string::npos ||
      dmi.find("google compute") != std::string::npos ||
      dmi.find("digitalocean") != std::string::npos ||
      dmi.find("vultr") != std::string::npos ||
      dmi.find("nutanix") != std::string::npos ||
      dmi.find("bhyve") != std::string::npos ||
      (dmi.find("xen") != std::string::npos && (dmi.find("hvm") != std::string::npos || mfg.find("xen") != std::string::npos)) ||
      (mfg.find("red hat") != std::string::npos && mdl.find("kvm") != std::string::npos);

  ff.isVirtualMachine = explicitNonMsHvCpuid || dmiVm;
  ff.isHypervisorHost = (!ff.isVirtualMachine && ff.osProductType == "server" &&
      regKeyExistsHklm(L"SYSTEM\\CurrentControlSet\\Services\\vmms"));

  bool mobileChassis = (ff.chassisType == 8 || ff.chassisType == 9 || ff.chassisType == 10 ||
      ff.chassisType == 11 || ff.chassisType == 14 || ff.chassisType == 30 ||
      ff.chassisType == 31 || ff.chassisType == 32);
  bool serverChassis = (ff.chassisType == 17 || ff.chassisType == 23 || ff.chassisType == 25 ||
      ff.chassisType == 28 || ff.chassisType == 29);
  bool desktopChassis = (ff.chassisType == 3 || ff.chassisType == 4 || ff.chassisType == 5 ||
      ff.chassisType == 6 || ff.chassisType == 7 || ff.chassisType == 13 ||
      ff.chassisType == 15 || ff.chassisType == 16 || ff.chassisType == 24 ||
      ff.chassisType == 34 || ff.chassisType == 35 || ff.chassisType == 36);

  if (ff.osProductType == "domain_controller") {
    ff.inferredRole = "Domain Controller";
  } else if (ff.isHypervisorHost) {
    ff.inferredRole = "Hypervisor";
  } else if (ff.isVirtualMachine) {
    ff.inferredRole = (ff.osProductType == "server" || serverChassis) ? "Virtual Server" : "Virtual Machine";
  } else if (ff.osProductType == "server" || serverChassis) {
    ff.inferredRole = "Server";
  } else if (mobileChassis) {
    ff.inferredRole = "Laptop";
  } else if (desktopChassis) {
    ff.inferredRole = "Desktop";
  } else if (ff.hasBattery) {
    ff.inferredRole = "Laptop";
  } else {
    ff.inferredRole = "Desktop";
  }
  return ff;
}

// ============================================================================
// Native Win32 Light / Dark Theme Engine (Zero Non-OS Static Imports)
// ============================================================================
struct WinThemePalette {
  bool isDark = true;
  COLORREF bg = 0;
  COLORREF surface = 0;
  COLORREF border = 0;
  COLORREF text = 0;
  COLORREF muted = 0;
  COLORREF accent = 0;
  COLORREF accentHover = 0;
  COLORREF accentText = 0;
  COLORREF btnBg = 0;
  COLORREF btnHover = 0;
  COLORREF btnBorder = 0;
  COLORREF btnText = 0;
  COLORREF menuBg = 0;
  COLORREF menuHover = 0;
  COLORREF menuSep = 0;
  COLORREF inputBg = 0;
  COLORREF progressTrack = 0;
  COLORREF progressFill = 0;
  COLORREF danger = 0;
  COLORREF dangerHover = 0;
};

inline bool readWindowsPersonalizeLightValue(const wchar_t* valueName, bool& outUsesDark) {
  HKEY hk = nullptr;
  if (RegOpenKeyExW(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize", 0, KEY_READ, &hk) == ERROR_SUCCESS) {
    DWORD val = 1;
    DWORD sz = sizeof(val);
    DWORD ty = 0;
    LONG r = RegQueryValueExW(hk, valueName, nullptr, &ty, reinterpret_cast<LPBYTE>(&val), &sz);
    RegCloseKey(hk);
    if (r == ERROR_SUCCESS && ty == REG_DWORD) {
      outUsesDark = (val == 0);
      return true;
    }
  }
  return false;
}

inline bool readWindowsSystemUsesDarkTheme() {
  bool dark = false;
  if (readWindowsPersonalizeLightValue(L"AppsUseLightTheme", dark)) return dark;
  return false;
}

inline bool readWindowsTaskbarUsesDarkTheme() {
  bool dark = false;
  if (readWindowsPersonalizeLightValue(L"SystemUsesLightTheme", dark)) return dark;
  if (readWindowsPersonalizeLightValue(L"AppsUseLightTheme", dark)) return dark;
  return false;
}

inline bool resolveUseDarkTheme(const std::string& themeMode, bool systemDark) {
  std::string m = toLowerAscii(trimAscii(themeMode));
  if (m == "dark") return true;
  if (m == "light") return false;
  return systemDark;
}

inline bool resolveUseDarkTheme(const std::string& themeMode) {
  return resolveUseDarkTheme(themeMode, readWindowsSystemUsesDarkTheme());
}

inline void applyDarkMenuBarAndContextSupport(bool dark) {
  static HMODULE s_ux = nullptr;
  static bool s_init = false;
  typedef int (WINAPI *PFN_SetPreferredAppMode)(int);
  typedef void (WINAPI *PFN_FlushMenuThemes)();
  static PFN_SetPreferredAppMode s_setMode = nullptr;
  static PFN_FlushMenuThemes s_flushMenus = nullptr;
  static DWORD s_buildNum = 0;
  if (!s_init) {
    s_ux = loadSystemLibrary(L"uxtheme.dll");
    if (s_ux) {
      s_setMode = reinterpret_cast<PFN_SetPreferredAppMode>(
          reinterpret_cast<void*>(GetProcAddress(s_ux, MAKEINTRESOURCEA(135))));
      s_flushMenus = reinterpret_cast<PFN_FlushMenuThemes>(
          reinterpret_cast<void*>(GetProcAddress(s_ux, MAKEINTRESOURCEA(136))));
    }
    typedef LONG(WINAPI * RtlGetVersionFn)(OSVERSIONINFOEXW*);
    auto fnVer = reinterpret_cast<RtlGetVersionFn>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion")));
    if (fnVer) {
      OSVERSIONINFOEXW ov{};
      ov.dwOSVersionInfoSize = sizeof(ov);
      if (fnVer(&ov) == 0) s_buildNum = ov.dwBuildNumber;
    }
    s_init = true;
  }
  if (s_setMode) {
    int modeVal = (s_buildNum >= 18362) ? (dark ? 2 /* ForceDark */ : 3 /* ForceLight */) : (dark ? 1 : 0);
    s_setMode(modeVal);
  }
  if (s_flushMenus) {
    s_flushMenus();
  }
}

inline HRESULT applyControlTheme(HWND hwnd, LPCWSTR subApp) {
  if (!hwnd || !IsWindow(hwnd)) return E_INVALIDARG;
  static HMODULE s_ux = nullptr;
  static bool s_init = false;
  typedef HRESULT (WINAPI *PFN_SetWindowTheme)(HWND, LPCWSTR, LPCWSTR);
  static PFN_SetWindowTheme s_setTheme = nullptr;
  if (!s_init) {
    s_ux = loadSystemLibrary(L"uxtheme.dll");
    if (s_ux) {
      s_setTheme = reinterpret_cast<PFN_SetWindowTheme>(
          reinterpret_cast<void*>(GetProcAddress(s_ux, "SetWindowTheme")));
    }
    s_init = true;
  }
  if (!s_setTheme) return E_NOTIMPL;
  return s_setTheme(hwnd, subApp, nullptr);
}

inline bool isThemeSettingChange(LPARAM lp) {
  if (lp == 0) return true;
  const wchar_t* s = reinterpret_cast<const wchar_t*>(lp);
  return _wcsicmp(s, L"ImmersiveColorSet") == 0 || _wcsicmp(s, L"WindowsThemeElement") == 0;
}

inline WinThemePalette getWinThemePalette(bool isDark) {
  WinThemePalette p{};
  p.isDark = isDark;
  if (isDark) {
    p.bg = RGB(15, 23, 42);
    p.surface = RGB(30, 41, 59);
    p.border = RGB(51, 65, 85);
    p.text = RGB(241, 245, 249);
    p.muted = RGB(148, 163, 184);
    p.accent = RGB(14, 165, 233);
    p.accentHover = RGB(56, 189, 248);
    p.accentText = RGB(255, 255, 255);
    p.btnBg = RGB(30, 41, 59);
    p.btnHover = RGB(51, 65, 85);
    p.btnBorder = RGB(71, 85, 105);
    p.btnText = RGB(241, 245, 249);
    p.menuBg = RGB(24, 33, 50);
    p.menuHover = RGB(38, 52, 77);
    p.menuSep = RGB(51, 65, 85);
    p.inputBg = RGB(15, 23, 42);
    p.progressTrack = RGB(30, 41, 59);
    p.progressFill = RGB(14, 165, 233);
    p.danger = RGB(220, 38, 38);
    p.dangerHover = RGB(239, 68, 68);
  } else {
    p.bg = RGB(248, 250, 252);
    p.surface = RGB(255, 255, 255);
    p.border = RGB(203, 213, 225);
    p.text = RGB(15, 23, 42);
    p.muted = RGB(71, 85, 105);
    p.accent = RGB(2, 132, 199);
    p.accentHover = RGB(3, 105, 161);
    p.accentText = RGB(255, 255, 255);
    p.btnBg = RGB(241, 245, 249);
    p.btnHover = RGB(226, 232, 240);
    p.btnBorder = RGB(203, 213, 225);
    p.btnText = RGB(15, 23, 42);
    p.menuBg = RGB(255, 255, 255);
    p.menuHover = RGB(226, 232, 240);
    p.menuSep = RGB(226, 232, 240);
    p.inputBg = RGB(255, 255, 255);
    p.progressTrack = RGB(226, 232, 240);
    p.progressFill = RGB(2, 132, 199);
    p.danger = RGB(220, 38, 38);
    p.dangerHover = RGB(185, 28, 28);
  }
  return p;
}

inline void applyWindowTitleBarTheme(HWND hWnd, bool isDark) {
  if (!hWnd || !IsWindow(hWnd)) return;
  typedef HRESULT(WINAPI * DwmSetWindowAttributeFn)(HWND, DWORD, LPCVOID, DWORD);
  static HMODULE s_dwm = nullptr;
  static DwmSetWindowAttributeFn s_fn = nullptr;
  if (!s_dwm) {
    s_dwm = loadSystemLibrary(L"dwmapi.dll");
    if (s_dwm) {
      s_fn = reinterpret_cast<DwmSetWindowAttributeFn>(reinterpret_cast<void*>(GetProcAddress(s_dwm, "DwmSetWindowAttribute")));
    }
  }
  if (s_fn) {
    BOOL darkVal = isDark ? TRUE : FALSE;
    HRESULT hr = s_fn(hWnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &darkVal, sizeof(darkVal));
    if (FAILED(hr)) {
      s_fn(hWnd, 19, &darkVal, sizeof(darkVal));
    }
  }
  SetWindowPos(hWnd, nullptr, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED);
  RedrawWindow(hWnd, nullptr, nullptr, RDW_FRAME | RDW_INVALIDATE | RDW_UPDATENOW);
}

inline void drawThemedButton(const DRAWITEMSTRUCT* dis, const WinThemePalette& pal, bool primary, bool danger = false) {
  if (!dis || !dis->hDC) return;
  HDC hdc = dis->hDC;
  RECT rc = dis->rcItem;
  bool disabled = (dis->itemState & ODS_DISABLED) != 0;
  bool selected = (dis->itemState & ODS_SELECTED) != 0;
  bool focused = (dis->itemState & ODS_FOCUS) != 0;

  COLORREF fill = pal.btnBg;
  COLORREF border = pal.btnBorder;
  COLORREF fg = pal.btnText;
  if (danger) {
    fill = selected ? pal.dangerHover : pal.danger;
    border = fill;
    fg = pal.accentText;
  } else if (primary) {
    if (disabled) {
      fill = pal.surface;
      border = pal.border;
      fg = pal.muted;
    } else {
      fill = selected ? pal.accentHover : pal.accent;
      border = fill;
      fg = pal.accentText;
    }
  } else {
    if (disabled) {
      fill = pal.surface;
      border = pal.border;
      fg = pal.muted;
    } else if (selected) {
      fill = pal.btnHover;
    }
  }

  HBRUSH bgFill = CreateSolidBrush(pal.bg);
  FillRect(hdc, &rc, bgFill);
  DeleteObject(bgFill);

  HBRUSH br = CreateSolidBrush(fill);
  HPEN pen = CreatePen(PS_SOLID, 1, focused && !disabled ? pal.accentHover : border);
  HGDIOBJ oldBr = SelectObject(hdc, br);
  HGDIOBJ oldPen = SelectObject(hdc, pen);
  RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 8, 8);
  SelectObject(hdc, oldBr);
  SelectObject(hdc, oldPen);
  DeleteObject(br);
  DeleteObject(pen);

  wchar_t textBuf[128]{};
  GetWindowTextW(dis->hwndItem, textBuf, 127);
  SetBkMode(hdc, TRANSPARENT);
  SetTextColor(hdc, fg);
  RECT textRc = rc;
  if (selected && !disabled) {
    OffsetRect(&textRc, 0, 1);
  }
  DrawTextW(hdc, textBuf, -1, &textRc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
}

inline void drawThemedProgressBar(HDC hdc, const RECT& rc, int pct, const WinThemePalette& pal) {
  int clamped = std::max(0, std::min(100, pct));
  HBRUSH trackBr = CreateSolidBrush(pal.progressTrack);
  HPEN borderPen = CreatePen(PS_SOLID, 1, pal.border);
  HGDIOBJ oldBr = SelectObject(hdc, trackBr);
  HGDIOBJ oldPen = SelectObject(hdc, borderPen);
  RoundRect(hdc, rc.left, rc.top, rc.right, rc.bottom, 8, 8);
  SelectObject(hdc, oldBr);
  SelectObject(hdc, oldPen);
  DeleteObject(trackBr);
  DeleteObject(borderPen);

  int innerW = (rc.right - rc.left) - 4;
  int fillW = (innerW * clamped) / 100;
  if (fillW > 0) {
    RECT fillRc{rc.left + 2, rc.top + 2, rc.left + 2 + fillW, rc.bottom - 2};
    HBRUSH fillBr = CreateSolidBrush(pal.progressFill);
    HPEN nullPen = CreatePen(PS_NULL, 0, 0);
    oldBr = SelectObject(hdc, fillBr);
    oldPen = SelectObject(hdc, nullPen);
    RoundRect(hdc, fillRc.left, fillRc.top, fillRc.right, fillRc.bottom, 6, 6);
    SelectObject(hdc, oldBr);
    SelectObject(hdc, oldPen);
    DeleteObject(fillBr);
    DeleteObject(nullPen);
  }
}

inline bool isWinProcessElevated() {
  HANDLE hTok = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) return false;
  TOKEN_ELEVATION elev{};
  DWORD cb = sizeof(elev);
  BOOL ok = GetTokenInformation(hTok, TokenElevation, &elev, sizeof(elev), &cb);
  CloseHandle(hTok);
  return ok && elev.TokenIsElevated != 0;
}

struct alignas(8) VitrineWtsInfoExLevel1W {
  ULONG SessionId;
  int SessionState;
  LONG SessionFlags;
  WCHAR WinStationName[33];
  WCHAR UserName[21];
  WCHAR DomainName[18];
  LARGE_INTEGER LogonTime;
  LARGE_INTEGER ConnectTime;
  LARGE_INTEGER DisconnectTime;
  LARGE_INTEGER LastInputTime;
  LARGE_INTEGER CurrentTime;
  DWORD IncomingBytes;
  DWORD OutgoingBytes;
  DWORD IncomingFrames;
  DWORD OutgoingFrames;
  DWORD IncomingCompressedBytes;
  DWORD OutgoingCompressedBytes;
};

struct VitrineWtsInfoExW {
  DWORD Level;
  VitrineWtsInfoExLevel1W Data;
};

inline void detectWinSessionLockState(const std::string& luser, bool& outScreenLocked, bool& outAtLoginScreen) {
  outScreenLocked = false;
  outAtLoginScreen = false;

  // 1. Check active input desktop name ("Winlogon" indicates lock screen, Ctrl+Alt+Del SAS, UAC, or sign-in screen)
  bool onWinlogonDesktop = false;
  HDESK hDesk = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
  if (hDesk) {
    wchar_t dname[128]{};
    DWORD need = 0;
    if (GetUserObjectInformationW(hDesk, UOI_NAME, dname, sizeof(dname), &need)) {
      if (_wcsicmp(dname, L"Winlogon") == 0) {
        onWinlogonDesktop = true;
      }
    }
    CloseDesktop(hDesk);
  }

  // 2. Check active console session lock state via WTSQuerySessionInformationW (WTSSessionInfoEx = 25)
  DWORD consoleSess = WTSGetActiveConsoleSessionId();
  if (consoleSess != 0xFFFFFFFF) {
    typedef BOOL (WINAPI *PFN_WTSQSIW)(HANDLE, DWORD, WTS_INFO_CLASS, LPWSTR*, DWORD*);
    HMODULE hWts = loadSystemLibrary(L"wtsapi32.dll");
    if (hWts) {
      auto pQuery = reinterpret_cast<PFN_WTSQSIW>(reinterpret_cast<void*>(GetProcAddress(hWts, "WTSQuerySessionInformationW")));
      if (pQuery) {
        LPWSTR pBuf = nullptr;
        DWORD cbBytes = 0;
        if (pQuery(WTS_CURRENT_SERVER_HANDLE, consoleSess, static_cast<WTS_INFO_CLASS>(25), &pBuf, &cbBytes) && pBuf) {
          if (cbBytes >= offsetof(VitrineWtsInfoExW, Data) + offsetof(VitrineWtsInfoExLevel1W, WinStationName)) {
            const auto* infoEx = reinterpret_cast<const VitrineWtsInfoExW*>(pBuf);
            if (infoEx->Level == 1 && infoEx->Data.SessionFlags == 0) {
              outScreenLocked = true; // WTS_SESSIONSTATE_LOCK == 0
            }
          }
          WTSFreeMemory(pBuf);
        }
      }
    }
  }

  std::string trimmedUser = trimAscii(luser);
  if (trimmedUser.empty()) {
    outAtLoginScreen = true;
    outScreenLocked = false;
  } else if (onWinlogonDesktop) {
    outScreenLocked = true;
  }
}

inline std::string collectRecentWinEventAlertsJson() {
  std::string arr = "[";
  int count = 0;
  time_t nowSec = 0;
  FILETIME ftNow{};
  GetSystemTimeAsFileTime(&ftNow);
  ULARGE_INTEGER uiNow{};
  uiNow.LowPart = ftNow.dwLowDateTime;
  uiNow.HighPart = ftNow.dwHighDateTime;
  if (uiNow.QuadPart > 116444736000000000ULL) {
    nowSec = static_cast<time_t>((uiNow.QuadPart - 116444736000000000ULL) / 10000000ULL);
  }
  const time_t cutoffSec = nowSec > 900 ? (nowSec - 900) : 0;

  const wchar_t* channels[2] = {L"System", L"Application"};
  const char* channelNames[2] = {"System", "Application"};
  std::vector<BYTE> buf(65536);

  for (int ch = 0; ch < 2 && count < 15; ch++) {
    HANDLE hLog = OpenEventLogW(nullptr, channels[ch]);
    if (!hLog) continue;
    DWORD bytesRead = 0;
    DWORD minNeed = 0;
    int scanned = 0;
    while (count < 15 && scanned < 200 &&
           ReadEventLogW(hLog, EVENTLOG_BACKWARDS_READ | EVENTLOG_SEQUENTIAL_READ, 0,
                         buf.data(), static_cast<DWORD>(buf.size()), &bytesRead, &minNeed)) {
      DWORD offset = 0;
      while (offset + sizeof(EVENTLOGRECORD) <= bytesRead && count < 15 && scanned < 200) {
        auto* rec = reinterpret_cast<const EVENTLOGRECORD*>(buf.data() + offset);
        if (rec->Length < sizeof(EVENTLOGRECORD) || rec->Length > bytesRead - offset) break;
        scanned++;
        if (static_cast<time_t>(rec->TimeGenerated) < cutoffSec) {
          scanned = 9999;
          break;
        }
        if (rec->EventType == EVENTLOG_ERROR_TYPE || rec->EventType == EVENTLOG_AUDIT_FAILURE) {
          DWORD evId = rec->EventID & 0xFFFF;
          const BYTE* recBase = buf.data() + offset;
          size_t availWchars = (rec->Length - sizeof(EVENTLOGRECORD)) / sizeof(wchar_t);
          const wchar_t* srcW = reinterpret_cast<const wchar_t*>(recBase + sizeof(EVENTLOGRECORD));
          size_t srcLen = 0;
          while (srcLen < availWchars && srcW[srcLen] != L'\0') {
            srcLen++;
          }
          std::string srcStr = (srcLen > 0) ? wideToUtf8(std::wstring(srcW, srcLen)) : std::string("System");
          if (srcStr.empty()) srcStr = "System";
          std::string lvl = (rec->EventType == EVENTLOG_AUDIT_FAILURE) ? "AuditFailure" : "Error";
          if (count > 0) arr += ",";
          arr += "{\"log\":\"" + std::string(channelNames[ch]) + "\","
                 "\"eventId\":" + fmtInt(static_cast<int>(evId)) + ","
                 "\"source\":\"" + jsonEscape(srcStr) + "\","
                 "\"level\":\"" + lvl + "\","
                 "\"message\":\"Windows " + lvl + " Event ID " + fmtInt(static_cast<int>(evId)) + " from " + jsonEscape(srcStr) + "\"}";
          count++;
        }
        offset += rec->Length;
      }
    }
    CloseEventLog(hLog);
  }
  arr += "]";
  return arr;
}

struct PrimaryNetworkTelemetry {
  std::string interfaceName;
  std::string localIp;
  std::string mac;
  std::string gatewayIp;
  std::string gatewayMac;
  std::string subnet;
  std::string ssid;
  std::string connectionType = "ethernet";
};

inline std::string resolveGatewayMacFromArp(const std::string& gatewayIp) {
  if (gatewayIp.empty()) return "";
  IN_ADDR gwIn{};
  if (InetPtonA(AF_INET, gatewayIp.c_str(), &gwIn) != 1) return "";
  DWORD targetAddr = gwIn.S_un.S_addr;

  ULONG tblSz = 0;
  if (GetIpNetTable(nullptr, &tblSz, FALSE) == ERROR_INSUFFICIENT_BUFFER && tblSz > 0) {
    std::vector<uint8_t> netBuf(tblSz);
    auto* nt = reinterpret_cast<PMIB_IPNETTABLE>(netBuf.data());
    if (GetIpNetTable(nt, &tblSz, FALSE) == NO_ERROR) {
      for (DWORD i = 0; i < nt->dwNumEntries; ++i) {
        if (nt->table[i].dwAddr == targetAddr && nt->table[i].dwPhysAddrLen >= 6) {
          bool allZero = true;
          for (DWORD b = 0; b < 6; ++b) {
            if (nt->table[i].bPhysAddr[b] != 0) { allZero = false; break; }
          }
          if (!allZero) {
            char macBuf[24]{};
            std::snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
                nt->table[i].bPhysAddr[0], nt->table[i].bPhysAddr[1], nt->table[i].bPhysAddr[2],
                nt->table[i].bPhysAddr[3], nt->table[i].bPhysAddr[4], nt->table[i].bPhysAddr[5]);
            return std::string(macBuf);
          }
        }
      }
    }
  }

  ULONG macAddr[2]{};
  ULONG macLen = 6;
  if (SendARP(targetAddr, 0, macAddr, &macLen) == NO_ERROR && macLen >= 6) {
    const uint8_t* p = reinterpret_cast<const uint8_t*>(macAddr);
    char macBuf[24]{};
    std::snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
        p[0], p[1], p[2], p[3], p[4], p[5]);
    return std::string(macBuf);
  }
  return "";
}

inline std::string queryActiveWifiSsid() {
  // Dynamic wlanapi.dll load preserves Windows Server Core compatibility without -lwlanapi
  HMODULE hWlan = loadSystemLibrary(L"wlanapi.dll");
  if (hWlan) {
    struct VitrineDot11Ssid {
      ULONG uSSIDLength;
      UCHAR ucSSID[32];
    };
    struct VitrineWlanIfInfo {
      GUID InterfaceGuid;
      WCHAR strInterfaceDescription[256];
      DWORD isState;
    };
    struct VitrineWlanIfList {
      DWORD dwNumberOfItems;
      DWORD dwIndex;
      VitrineWlanIfInfo InterfaceInfo[1];
    };
    struct VitrineWlanAssocAttrs {
      VitrineDot11Ssid dot11Ssid;
      DWORD dot11BssType;
      UCHAR dot11Bssid[6];
      DWORD dot11PhyType;
      ULONG uDot11PhyIndex;
      ULONG wlanSignalQuality;
      ULONG ulRxRate;
      ULONG ulTxRate;
    };
    struct VitrineWlanConnAttrs {
      DWORD isState;
      DWORD wlanConnectionMode;
      WCHAR strProfileName[256];
      VitrineWlanAssocAttrs wlanAssociationAttributes;
      BYTE rest[128];
    };
    typedef DWORD(WINAPI *PFN_WlanOpenHandle)(DWORD, PVOID, PDWORD, PHANDLE);
    typedef DWORD(WINAPI *PFN_WlanCloseHandle)(HANDLE, PVOID);
    typedef DWORD(WINAPI *PFN_WlanEnumInterfaces)(HANDLE, PVOID, VitrineWlanIfList**);
    typedef DWORD(WINAPI *PFN_WlanQueryInterface)(HANDLE, const GUID*, DWORD, PVOID, PDWORD, PVOID*, PVOID);
    typedef VOID(WINAPI *PFN_WlanFreeMemory)(PVOID);

    auto fnOpen = reinterpret_cast<PFN_WlanOpenHandle>(reinterpret_cast<void*>(GetProcAddress(hWlan, "WlanOpenHandle")));
    auto fnClose = reinterpret_cast<PFN_WlanCloseHandle>(reinterpret_cast<void*>(GetProcAddress(hWlan, "WlanCloseHandle")));
    auto fnEnum = reinterpret_cast<PFN_WlanEnumInterfaces>(reinterpret_cast<void*>(GetProcAddress(hWlan, "WlanEnumInterfaces")));
    auto fnQuery = reinterpret_cast<PFN_WlanQueryInterface>(reinterpret_cast<void*>(GetProcAddress(hWlan, "WlanQueryInterface")));
    auto fnFree = reinterpret_cast<PFN_WlanFreeMemory>(reinterpret_cast<void*>(GetProcAddress(hWlan, "WlanFreeMemory")));
    if (fnOpen && fnClose && fnEnum && fnQuery && fnFree) {
      DWORD negVer = 0;
      HANDLE hClient = nullptr;
      if (fnOpen(2, nullptr, &negVer, &hClient) == ERROR_SUCCESS && hClient) {
        VitrineWlanIfList* pList = nullptr;
        std::string ssid;
        if (fnEnum(hClient, nullptr, &pList) == ERROR_SUCCESS && pList) {
          for (DWORD i = 0; i < pList->dwNumberOfItems; ++i) {
            if (pList->InterfaceInfo[i].isState != 1 /* wlan_interface_state_connected */) continue;
            DWORD dataSz = 0;
            VitrineWlanConnAttrs* pConn = nullptr;
            if (fnQuery(hClient, &pList->InterfaceInfo[i].InterfaceGuid, 7 /* wlan_intf_opcode_current_connection */,
                        nullptr, &dataSz, reinterpret_cast<PVOID*>(&pConn), nullptr) == ERROR_SUCCESS && pConn) {
              ULONG sl = std::min<ULONG>(32, pConn->wlanAssociationAttributes.dot11Ssid.uSSIDLength);
              if (sl > 0) {
                ssid.assign(reinterpret_cast<const char*>(pConn->wlanAssociationAttributes.dot11Ssid.ucSSID), sl);
                ssid = trimAscii(ssid);
              }
              fnFree(pConn);
              if (!ssid.empty()) break;
            }
          }
          fnFree(pList);
        }
        fnClose(hClient, nullptr);
        if (!ssid.empty()) return ssid;
      }
    }
  }

  std::wstring netshExe = getSystemBinaryPath(L"netsh.exe");
  if (netshExe.empty()) netshExe = L"netsh.exe";
  ExecResult er = runProcessCapture(L"\"" + netshExe + L"\" wlan show interfaces", true, 3000);
  if (er.launched && er.exitCode == 0 && !er.output.empty()) {
    size_t pos = 0;
    while (pos < er.output.size()) {
      size_t nl = er.output.find('\n', pos);
      if (nl == std::string::npos) nl = er.output.size();
      std::string line = trimAscii(er.output.substr(pos, nl - pos));
      if (line.rfind("SSID", 0) == 0 && line.rfind("BSSID", 0) != 0) {
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
          std::string val = trimAscii(line.substr(colon + 1));
          if (!val.empty()) return val;
        }
      }
      pos = nl + 1;
    }
  }
  return "";
}

inline PrimaryNetworkTelemetry collectPrimaryNetworkTelemetry() {
  PrimaryNetworkTelemetry net;
  ULONG sz = 16384;
  std::vector<uint8_t> buf(sz);
  DWORD flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
  DWORD ret = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &sz);
  if (ret == ERROR_BUFFER_OVERFLOW) {
    buf.resize(sz);
    ret = GetAdaptersAddresses(AF_INET, flags, nullptr, reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()), &sz);
  }
  if (ret != NO_ERROR) return net;

  int bestScore = -100000;
  for (auto* a = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()); a != nullptr; a = a->Next) {
    if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
    std::string mac;
    bool hasRealMac = false;
    if (a->PhysicalAddressLength >= 6) {
      bool allZero = true;
      for (ULONG i = 0; i < 6; ++i) {
        if (a->PhysicalAddress[i] != 0) { allZero = false; break; }
      }
      if (!allZero) {
        hasRealMac = true;
        char macBuf[32];
        std::snprintf(macBuf, sizeof(macBuf), "%02X:%02X:%02X:%02X:%02X:%02X",
            a->PhysicalAddress[0], a->PhysicalAddress[1], a->PhysicalAddress[2],
            a->PhysicalAddress[3], a->PhysicalAddress[4], a->PhysicalAddress[5]);
        mac = macBuf;
      }
    }
    std::string gwIp;
    for (auto* gw = a->FirstGatewayAddress; gw != nullptr; gw = gw->Next) {
      if (gw->Address.lpSockaddr && gw->Address.lpSockaddr->sa_family == AF_INET) {
        char gwStr[64]{};
        auto* gsin = reinterpret_cast<sockaddr_in*>(gw->Address.lpSockaddr);
        if (InetNtopA(AF_INET, &gsin->sin_addr, gwStr, sizeof(gwStr))) {
          gwIp = gwStr;
          if (!gwIp.empty() && gwIp != "0.0.0.0") break;
        }
      }
    }
    bool hasGateway = !gwIp.empty() && gwIp != "0.0.0.0";
    std::string friendly = a->FriendlyName ? wideToUtf8(std::wstring(a->FriendlyName)) : "Adapter";
    std::string desc = a->Description ? wideToUtf8(std::wstring(a->Description)) : "";
    bool virtualName = isVirtualWinAdapterHint(friendly) || isVirtualWinAdapterHint(desc);
    bool tunnelType = (a->IfType == IF_TYPE_TUNNEL || a->IfType == IF_TYPE_PPP || a->IfType == IF_TYPE_PROP_VIRTUAL);

    for (auto* ua = a->FirstUnicastAddress; ua != nullptr; ua = ua->Next) {
      if (ua->Address.lpSockaddr && ua->Address.lpSockaddr->sa_family == AF_INET) {
        char ipStr[64]{};
        auto* sin = reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
        if (InetNtopA(AF_INET, &sin->sin_addr, ipStr, sizeof(ipStr))) {
          std::string ip(ipStr);
          if (ip.rfind("127.", 0) == 0 || ip.rfind("169.254.", 0) == 0) continue;
          int score = 0;
          if (hasRealMac) score += 100;
          if (hasGateway) score += 80;
          if (a->IfType == IF_TYPE_ETHERNET_CSMACD) score += 60;
          else if (a->IfType == IF_TYPE_IEEE80211) score += 50;
          if (!tunnelType) score += 50;
          else score -= 60;
          if (!isCgnatIpv4Str(ip)) score += 40;
          else score -= 40;
          if (!virtualName) score += 30;
          else score -= 30;

          if (score > bestScore) {
            bestScore = score;
            net.interfaceName = friendly;
            net.localIp = ip;
            net.mac = mac;
            net.gatewayIp = hasGateway ? gwIp : "";
            net.connectionType = (a->IfType == IF_TYPE_IEEE80211) ? "wifi" : "ethernet";
            uint8_t plen = ua->OnLinkPrefixLength;
            if (plen >= 1 && plen <= 32) {
              uint32_t ipHost = ntohl(sin->sin_addr.S_un.S_addr);
              uint32_t mask = (plen == 32) ? 0xFFFFFFFFu : (0xFFFFFFFFu << (32 - plen));
              uint32_t netHost = ipHost & mask;
              IN_ADDR netAddr{};
              netAddr.S_un.S_addr = htonl(netHost);
              char netStr[64]{};
              if (InetNtopA(AF_INET, &netAddr, netStr, sizeof(netStr))) {
                net.subnet = std::string(netStr) + "/" + fmtInt(plen);
              }
            }
          }
          break;
        }
      }
    }
  }

  if (!net.gatewayIp.empty()) {
    net.gatewayMac = resolveGatewayMacFromArp(net.gatewayIp);
  }
  if (net.connectionType == "wifi") {
    net.ssid = queryActiveWifiSsid();
  }
  return net;
}

inline std::string readWindowsOsProductKey() {
  constexpr DWORD kMsdm = 0x4D53444D;
  UINT sz = GetSystemFirmwareTable(kMsdm, 0, nullptr, 0);
  if (sz >= 85 && sz <= 4096) {
    std::vector<uint8_t> msdm(sz);
    if (GetSystemFirmwareTable(kMsdm, 0, msdm.data(), sz) == sz) {
      uint32_t keyLen = static_cast<uint32_t>(msdm[52]) |
                        (static_cast<uint32_t>(msdm[53]) << 8) |
                        (static_cast<uint32_t>(msdm[54]) << 16) |
                        (static_cast<uint32_t>(msdm[55]) << 24);
      if (keyLen >= 20 && keyLen <= 64 && 56u + keyLen <= sz) {
        std::string oa3(reinterpret_cast<const char*>(&msdm[56]), keyLen);
        oa3 = trimAscii(oa3);
        if (oa3.size() >= 25) return oa3;
      }
    }
  }

  HKEY hk = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                    0, KEY_READ | KEY_WOW64_64KEY, &hk) == ERROR_SUCCESS) {
    BYTE buf[512]{};
    DWORD bSz = sizeof(buf);
    DWORD ty = 0;
    if (RegQueryValueExW(hk, L"DigitalProductId", nullptr, &ty, buf, &bSz) == ERROR_SUCCESS &&
        ty == REG_BINARY && bSz >= 67) {
      const char* chars = "BCDFGHJKMPQRTVWXY2346789";
      bool isWin8 = ((buf[66] / 6) & 1) != 0;
      buf[66] = static_cast<BYTE>((buf[66] & 0xF7) | ((isWin8 ? 1 : 0) << 2));
      std::string key;
      for (int i = 24; i >= 0; --i) {
        int cur = 0;
        for (int j = 14; j >= 0; --j) {
          cur = cur * 256 + buf[j + 52];
          buf[j + 52] = static_cast<BYTE>(cur / 24);
          cur = cur % 24;
        }
        key.insert(key.begin(), chars[cur]);
      }
      if (isWin8 && !key.empty()) {
        const char* p = std::strchr(chars, key[0]);
        if (p) {
          size_t last = static_cast<size_t>(p - chars);
          key = key.substr(1, last) + "N" + key.substr(last + 1);
        }
      }
      std::string formatted;
      for (size_t i = 0; i < key.size(); ++i) {
        if (i > 0 && (i % 5) == 0) formatted.push_back('-');
        formatted.push_back(key[i]);
      }
      RegCloseKey(hk);
      return formatted;
    }
    RegCloseKey(hk);
  }
  return "";
}

inline std::string collectPendingRebootReasonsJson() {
  std::string out = "[";
  bool first = true;
  auto pushReason = [&](const std::string& r) {
    if (r.empty()) return;
    if (!first) out += ",";
    first = false;
    out += "\"" + jsonEscape(r) + "\"";
  };
  if (regKeyExistsHklm(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending")) {
    pushReason("CBS Component RebootPending");
  }
  if (regKeyExistsHklm(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired")) {
    pushReason("Windows Update RebootRequired");
  }
  HKEY hkSm = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, KEY_READ | KEY_WOW64_64KEY, &hkSm) == ERROR_SUCCESS) {
    DWORD sz = 0, ty = 0;
    if (RegQueryValueExW(hkSm, L"PendingFileRenameOperations", nullptr, &ty, nullptr, &sz) == ERROR_SUCCESS && sz > 4) {
      pushReason("PendingFileRenameOperations queued");
    }
    RegCloseKey(hkSm);
  }
  std::string actName, pendName;
  HKEY hkAct = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName", 0, KEY_READ, &hkAct) == ERROR_SUCCESS) {
    actName = regReadStringValue(hkAct, L"ComputerName");
    RegCloseKey(hkAct);
  }
  HKEY hkPend = nullptr;
  if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ComputerName", 0, KEY_READ, &hkPend) == ERROR_SUCCESS) {
    pendName = regReadStringValue(hkPend, L"ComputerName");
    RegCloseKey(hkPend);
  }
  if (!actName.empty() && !pendName.empty() && _stricmp(actName.c_str(), pendName.c_str()) != 0) {
    pushReason("Pending Computer Rename (" + actName + " -> " + pendName + ")");
  }
  out += "]";
  return out;
}

inline void collectDeepInventoryDetails(
    std::string& outSmartJson,
    std::string& outDriversJson,
    std::string& outAvJson,
    std::string& outGpusJson,
    std::vector<std::pair<std::string, std::string>>& outWingetUpdates) {
  outSmartJson = "[]";
  outDriversJson = "[]";
  outAvJson = "[]";
  outGpusJson = "[]";
  outWingetUpdates.clear();

  std::wstring psExe = getSystemBinaryPath(L"WindowsPowerShell\\v1.0\\powershell.exe");
  if (psExe.empty() || !fileExists(psExe)) psExe = L"powershell.exe";

  std::wstring cmd = L"\"" + psExe + L"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \""
      L"$ProgressPreference='SilentlyContinue';$ErrorActionPreference='SilentlyContinue';"
      L"[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;$OutputEncoding=[System.Text.Encoding]::UTF8;"
      L"$smart=@();try{Get-PhysicalDisk|ForEach-Object{$r=$_ |Get-StorageReliabilityCounter;$smart+=@{model=[string]$_.FriendlyName;mediaType=[string]$_.MediaType;busType=[string]$_.BusType;health=[string]$_.HealthStatus;sizeGb=[math]::Round(($_.Size/1GB),1);temperatureC=if($r){$r.Temperature}else{$null};wearPct=if($r){$r.Wear}else{$null};powerOnHours=if($r){$r.PowerOnHours}else{$null}}}}catch{};"
      L"$drv=@();try{$drv=@(Get-CimInstance Win32_PnPSignedDriver|Where-Object{$_.DeviceName -and $_.DriverProviderName -and $_.DriverProviderName -ne 'Microsoft'}|Select-Object -First 80|ForEach-Object{$dt='';try{if($_.DriverDate){$dt=([datetime]$_.DriverDate).ToString('yyyy-MM-dd')}}catch{};@{device=[string]$_.DeviceName;provider=[string]$_.DriverProviderName;version=[string]$_.DriverVersion;date=$dt;deviceClass=[string]$_.DeviceClass}})}catch{};"
      L"$av=@();try{Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct|ForEach-Object{$av+=@{name=[string]$_.displayName;enabled=(($_.productState -band 0x1000) -ne 0);upToDate=(($_.productState -band 0x10) -eq 0);stateHex=('0x{0:X}' -f $_.productState)}}}catch{};"
      L"try{$mp=Get-MpComputerStatus;if($mp){$av+=@{name='Microsoft Defender Antivirus';enabled=[bool]$mp.RealTimeProtectionEnabled;upToDate=(-not $mp.AntivirusSignatureAge -or $mp.AntivirusSignatureAge -le 3);signatureVersion=[string]$mp.AntivirusSignatureVersion}}}catch{};"
      L"$regV=@{};try{Get-ChildItem 'HKLM:\\SYSTEM\\ControlSet001\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}'|Where-Object{$_.PSChildName -match '^\\d{4}$'}|ForEach-Object{$p=Get-ItemProperty $_.PSPath;if($p -and $p.DriverDesc){$rm=if($p.'HardwareInformation.qwMemorySize' -ne $null){$p.'HardwareInformation.qwMemorySize'}else{$p.'HardwareInformation.MemorySize'};if($rm -ne $null){$mb=0;if($rm -is [byte[]] -and $rm.Length -ge 8){$mb=[double][BitConverter]::ToUInt64($rm,0)}elseif($rm -is [byte[]] -and $rm.Length -ge 4){$mb=[double][BitConverter]::ToUInt32($rm,0)}else{try{$mb=[double]$rm}catch{}};if($mb -gt 0){$regV[[string]$p.DriverDesc]=[math]::Round($mb/1MB,0)}}}}}catch{};"
      L"$gpus=@(Get-CimInstance Win32_VideoController|ForEach-Object{$gn=[string]$_.Name;$gl=$gn.ToLower();$vn=if($gl -match 'nvidia|geforce|quadro|rtx|gtx'){'nvidia'}elseif($gl -match 'amd|radeon|ati'){'amd'}elseif($gl -match 'intel|arc|iris|uhd'){'intel'}else{'other'};$vm=if($regV.ContainsKey($gn)){$regV[$gn]}elseif($_.AdapterRAM){[math]::Round([double]$_.AdapterRAM/1MB,0)}else{$null};@{name=$gn;vendor=$vn;vramMb=$vm;driverVersion=[string]$_.DriverVersion;status=[string]$_.Status}});"
      L"$wu=@();try{$wg=$null;$wc=Get-Command winget -ErrorAction SilentlyContinue;if($wc){$wg=$wc.Source}else{$wg=(Get-Item 'C:\\Program Files\\WindowsApps\\Microsoft.DesktopAppInstaller_*\\winget.exe'|Select-Object -First 1).FullName};if($wg){$lines=& $wg upgrade --accept-source-agreements --disable-interactivity 2>$null;$inTbl=$false;foreach($l in $lines){$s=[string]$l;if($s -match '^-+$'){$inTbl=$true;continue};if($inTbl -and $s.Trim() -and $s -notmatch 'upgrades available'){$cols=$s.Trim() -split '\\s{2,}';if($cols.Count -ge 4){$wu+=@{name=$cols[0].Trim();availableVersion=$cols[3].Trim()}}}}}}catch{};"
      L"Write-Output ('__VDEEP__' + (@{smart=$smart;drivers=$drv;avProducts=$av;gpus=$gpus;wingetUpdates=$wu}|ConvertTo-Json -Depth 5 -Compress) + '__VDEEP_END__')\"";

  ExecResult er = runProcessCapture(cmd, true, 30000);
  if (!er.launched || er.output.empty()) return;
  size_t sPos = er.output.find("__VDEEP__");
  if (sPos == std::string::npos) return;
  sPos += 9;
  size_t ePos = er.output.find("__VDEEP_END__", sPos);
  if (ePos == std::string::npos || ePos <= sPos) return;
  std::string rawJson = er.output.substr(sPos, ePos - sPos);
  JsonVal parsed;
  if (!parseJson(rawJson, parsed) || parsed.type != JsonVal::J_OBJ) return;

  if (const JsonVal* v = parsed.get("smart"); v && v->type == JsonVal::J_ARR) {
    outSmartJson = serializeJson(*v);
  }
  if (const JsonVal* v = parsed.get("drivers"); v && v->type == JsonVal::J_ARR) {
    outDriversJson = serializeJson(*v);
  }
  if (const JsonVal* v = parsed.get("avProducts"); v && v->type == JsonVal::J_ARR) {
    outAvJson = serializeJson(*v);
  }
  if (const JsonVal* v = parsed.get("gpus"); v && v->type == JsonVal::J_ARR) {
    outGpusJson = serializeJson(*v);
  }
  if (const JsonVal* v = parsed.get("wingetUpdates"); v && v->type == JsonVal::J_ARR) {
    for (const auto& item : v->arrVal) {
      std::string nm = trimAscii(item.getStr("name"));
      std::string av = trimAscii(item.getStr("availableVersion"));
      if (!nm.empty() && !av.empty()) {
        outWingetUpdates.emplace_back(nm, av);
      }
    }
  }
}

inline ExecResult executeWindowsEnableWol() {
  std::wstring psExe = getSystemBinaryPath(L"WindowsPowerShell\\v1.0\\powershell.exe");
  if (psExe.empty() || !fileExists(psExe)) psExe = L"powershell.exe";
  std::wstring cmd = L"\"" + psExe + L"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \""
      L"$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Continue';"
      L"[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;$OutputEncoding=[System.Text.Encoding]::UTF8;"
      L"$okCount=0;$logs=@();"
      L"$nics=@(Get-NetAdapter -Physical -ErrorAction SilentlyContinue|Where-Object{$_.Status -eq 'Up' -or $_.MediaConnectionState -eq 'Connected'});"
      L"if($nics.Count -eq 0){$nics=@(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)};"
      L"if($nics.Count -eq 0){Write-Error 'No physical network adapters found for Wake-on-LAN';exit 1};"
      L"foreach($n in $nics){"
        L"$logs+=('Configuring NIC: ' + $n.Name + ' (' + $n.InterfaceDescription + ')');"
        L"try{Set-NetAdapterPowerManagement -Name $n.Name -WakeOnMagicPacket Enabled -ErrorAction Stop;$logs+='  Set-NetAdapterPowerManagement WakeOnMagicPacket=Enabled';$okCount++}catch{$logs+=('  Set-NetAdapterPowerManagement: ' + $_.Exception.Message)};"
        L"foreach($prop in @('*WakeOnMagicPacket','WakeOnMagicPacket','ShutdownWakeOnLan')){"
          L"$ap=Get-NetAdapterAdvancedProperty -Name $n.Name -RegistryKeyword $prop -ErrorAction SilentlyContinue;"
          L"if($ap){try{Set-NetAdapterAdvancedProperty -Name $n.Name -RegistryKeyword $prop -RegistryValue 1 -ErrorAction Stop;$logs+=('  AdvancedProperty ' + $prop + '=1');$okCount++}catch{try{Set-NetAdapterAdvancedProperty -Name $n.Name -RegistryKeyword $prop -DisplayValue 'Enabled' -ErrorAction Stop;$logs+=('  AdvancedProperty ' + $prop + '=Enabled');$okCount++}catch{}}}"
        L"};"
        L"try{$pc=& powercfg /deviceenablewake $n.InterfaceDescription 2>&1;$logs+=('  powercfg /deviceenablewake: ' + ($pc -join ' '));if($LASTEXITCODE -eq 0){$okCount++}}catch{};"
        L"try{Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}' -ErrorAction SilentlyContinue|Where-Object{$_.PSChildName -match '^\\d{4}$'}|ForEach-Object{$p=Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue;if($p -and $p.NetCfgInstanceId -eq $n.InterfaceGuid){Set-ItemProperty -Path $_.PSPath -Name 'PnPCapabilities' -Value 256 -Type DWord -ErrorAction SilentlyContinue;$logs+='  Registry PnPCapabilities=256'}}}catch{}"
      L"};"
      L"$armed=(powercfg /devicequery wake_armed 2>&1|Out-String).Trim();"
      L"$logs+=('wake_armed: ' + $armed);"
      L"$logs|ForEach-Object{Write-Output $_};"
      L"if($okCount -gt 0){exit 0}else{Write-Error 'Unable to enable Wake-on-LAN on any physical adapter';exit 1}\"";
  return runProcessCapture(cmd, true, 30000);
}

inline bool isValidPeBinaryFile(const std::wstring& path, uint64_t minBytes = 65536) {
  HANDLE hf = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (hf == INVALID_HANDLE_VALUE) return false;
  LARGE_INTEGER sz{};
  bool ok = false;
  if (GetFileSizeEx(hf, &sz) && static_cast<uint64_t>(sz.QuadPart) >= minBytes) {
    IMAGE_DOS_HEADER dos{};
    DWORD rd = 0;
    if (ReadFile(hf, &dos, sizeof(dos), &rd, nullptr) && rd == sizeof(dos) &&
        dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 &&
        static_cast<uint64_t>(dos.e_lfanew) + sizeof(DWORD) <= static_cast<uint64_t>(sz.QuadPart)) {
      LARGE_INTEGER off{};
      off.QuadPart = dos.e_lfanew;
      DWORD ntSig = 0;
      if (SetFilePointerEx(hf, off, nullptr, FILE_BEGIN) &&
          ReadFile(hf, &ntSig, sizeof(ntSig), &rd, nullptr) && rd == sizeof(ntSig) &&
          ntSig == IMAGE_NT_SIGNATURE) {
        ok = true;
      }
    }
  }
  CloseHandle(hf);
  return ok;
}

inline bool parseExpectedSha256FromText(const std::string& raw, const std::string& targetFilename, std::string& outHex) {
  outHex.clear();
  auto isHex64 = [](const std::string& s) -> bool {
    if (s.size() != 64) return false;
    for (char c : s) {
      if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
  };
  std::string trimmed = trimAscii(raw);
  if (isHex64(trimmed)) {
    outHex = toLowerAscii(trimmed);
    return true;
  }
  size_t pos = 0;
  std::string targetLow = toLowerAscii(targetFilename);
  while (pos < raw.size()) {
    size_t nl = raw.find('\n', pos);
    if (nl == std::string::npos) nl = raw.size();
    std::string line = trimAscii(raw.substr(pos, nl - pos));
    if (line.size() >= 64) {
      std::string cand = line.substr(0, 64);
      if (isHex64(cand)) {
        if (targetLow.empty() || toLowerAscii(line).find(targetLow) != std::string::npos || line.size() == 64) {
          outHex = toLowerAscii(cand);
          return true;
        }
      }
    }
    pos = nl + 1;
  }
  return false;
}

inline bool ensureWindowsFfmpegInstalled(
    const std::wstring& selfDir,
    const std::string& serverUrl,
    const std::string& authHeaderName,
    const std::string& authHeaderVal,
    bool allowSelfSignedTls,
    std::string& outStatus,
    WinHttpCancelCtx* cancelCtx = nullptr) {
  outStatus.clear();
  if (selfDir.empty() || !isSafeDirectoryNoReparse(selfDir)) {
    outStatus = "unsafe_self_dir";
    return false;
  }
  HANDLE hSetupMtx = CreateMutexW(nullptr, FALSE, L"Global\\VitrineFfmpegSetupLock");
  if (!hSetupMtx) hSetupMtx = CreateMutexW(nullptr, FALSE, L"Local\\VitrineFfmpegSetupLock");
  struct ScopedMtx {
    HANDLE h;
    bool locked;
    ~ScopedMtx() {
      if (h) {
        if (locked) ReleaseMutex(h);
        CloseHandle(h);
      }
    }
  } mtxGuard{hSetupMtx, false};
  if (hSetupMtx) {
    DWORD wr = WaitForSingleObject(hSetupMtx, 180000);
    if (wr == WAIT_OBJECT_0 || wr == WAIT_ABANDONED) {
      mtxGuard.locked = true;
    } else {
      outStatus = "lock_timeout";
      return false;
    }
  }
  std::wstring codecsDir = joinPath(selfDir, L"codecs");
  std::wstring finalPath = joinPath(codecsDir, L"ffmpeg.exe");
  if (fileExists(finalPath) && isValidPeBinaryFile(finalPath, 1024 * 1024)) {
    outStatus = "already_installed";
    return true;
  }
  if (!ensureDirRecursive(codecsDir) || !isSafeDirectoryNoReparse(codecsDir)) {
    outStatus = "codecs_dir_failed";
    return false;
  }
  if (isWinProcessElevated()) {
    grantUsersReadExecAcl(codecsDir);
  }

  std::string arch = detectWindowsArch();
  if (!serverUrl.empty() && !authHeaderVal.empty()) {
    std::string srvBase = serverUrl;
    while (!srvBase.empty() && srvBase.back() == '/') srvBase.pop_back();
    std::string packUrl = srvBase + "/api/agent/codec-pack?os=windows&arch=" + urlEncodeAscii(arch);
    std::wstring stagePath = joinPath(codecsDir, L"ffmpeg.exe.stage." + utf8ToWide(randomHexStr(4)));
    std::string dlErr, actualSha, hdrSha;
    std::vector<std::pair<std::string, std::string>> hdrs = {{authHeaderName, authHeaderVal}};
    if (httpStreamDownloadToFile(packUrl, stagePath, allowSelfSignedTls, dlErr, actualSha, &hdrSha, 160u * 1024u * 1024u, 60000, hdrs, cancelCtx)) {
      bool shaOk = hdrSha.empty() || actualSha == hdrSha;
      if (shaOk && isValidPeBinaryFile(stagePath, 1024 * 1024)) {
        if (MoveFileExW(stagePath.c_str(), finalPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
          if (isWinProcessElevated()) grantUsersReadExecAcl(finalPath);
          outStatus = "installed_from_server";
          return true;
        }
      }
      DeleteFileW(stagePath.c_str());
    }
  }

  if (cancelCtx && cancelCtx->isCancelled()) {
    outStatus = "cancelled";
    return false;
  }

  struct FfmpegReleaseSource {
    const char* zipUrl;
    const char* shaUrl;
    const char* zipFilename;
  };
  std::vector<FfmpegReleaseSource> sources;
  if (arch == "arm64") {
    sources.push_back({
        "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/ffmpeg-master-latest-winarm64-gpl.zip",
        "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/checksums.sha256",
        "ffmpeg-master-latest-winarm64-gpl.zip"});
  } else {
    sources.push_back({
        "https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip",
        "https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip.sha256",
        "ffmpeg-release-essentials.zip"});
    sources.push_back({
        "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/ffmpeg-master-latest-win64-gpl.zip",
        "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/checksums.sha256",
        "ffmpeg-master-latest-win64-gpl.zip"});
  }

  for (const auto& src : sources) {
    if (cancelCtx && cancelCtx->isCancelled()) {
      outStatus = "cancelled";
      return false;
    }
    HttpResponse shaRes = httpRequest(src.shaUrl, "GET", "", {}, false, 15000, cancelCtx);
    std::string expectedSha;
    if (shaRes.statusCode < 200 || shaRes.statusCode >= 300 ||
        !parseExpectedSha256FromText(shaRes.body, src.zipFilename, expectedSha)) {
      continue;
    }

    std::wstring stageDir = joinPath(codecsDir, L"stage-" + utf8ToWide(randomHexStr(6)));
    if (!ensureDirRecursive(stageDir) || !isSafeDirectoryNoReparse(stageDir)) continue;
    std::wstring zipPath = joinPath(stageDir, L"ffmpeg.zip");
    std::wstring unpackDir = joinPath(stageDir, L"unpacked");
    ensureDirRecursive(unpackDir);

    std::string dlErr, actualSha;
    bool dlOk = httpStreamDownloadToFile(
        src.zipUrl, zipPath, false, dlErr, actualSha, nullptr,
        240u * 1024u * 1024u, 180000, {}, cancelCtx);
    if (!dlOk || actualSha.empty() || actualSha != expectedSha) {
      deleteDirectoryTreeNative(stageDir, false);
      continue;
    }

    WIN32_FILE_ATTRIBUTE_DATA zfad{};
    uint64_t zipSize = 0;
    if (GetFileAttributesExW(zipPath.c_str(), GetFileExInfoStandard, &zfad)) {
      zipSize = (static_cast<uint64_t>(zfad.nFileSizeHigh) << 32) | zfad.nFileSizeLow;
    }
    if (zipSize < 10ULL * 1024ULL * 1024ULL) {
      deleteDirectoryTreeNative(stageDir, false);
      continue;
    }

    std::wstring psExe = getSystemBinaryPath(L"WindowsPowerShell\\v1.0\\powershell.exe");
    if (psExe.empty() || !fileExists(psExe)) psExe = L"powershell.exe";
    std::wstring expandCmd = L"\"" + psExe + L"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \""
        L"$ProgressPreference='SilentlyContinue';Expand-Archive -LiteralPath '" + zipPath + L"' -DestinationPath '" + unpackDir + L"' -Force\"";
    ExecResult ex = runProcessCapture(expandCmd, true, 120000);
    std::wstring extractedFfmpeg;
    if (ex.launched && ex.exitCode == 0) {
      WIN32_FIND_DATAW ffd{};
      HANDLE hFind = FindFirstFileW(joinPath(unpackDir, L"*").c_str(), &ffd);
      if (hFind != INVALID_HANDLE_VALUE) {
        do {
          if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0) continue;
          if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            std::wstring cand = joinPath(joinPath(joinPath(unpackDir, ffd.cFileName), L"bin"), L"ffmpeg.exe");
            if (fileExists(cand)) { extractedFfmpeg = cand; break; }
            std::wstring candRoot = joinPath(joinPath(unpackDir, ffd.cFileName), L"ffmpeg.exe");
            if (fileExists(candRoot)) { extractedFfmpeg = candRoot; break; }
          } else if (_wcsicmp(ffd.cFileName, L"ffmpeg.exe") == 0) {
            extractedFfmpeg = joinPath(unpackDir, ffd.cFileName);
            break;
          }
        } while (FindNextFileW(hFind, &ffd));
        FindClose(hFind);
      }
    }

    if (!extractedFfmpeg.empty() && isValidPeBinaryFile(extractedFfmpeg, 10ULL * 1024ULL * 1024ULL)) {
      ExecResult ver = runProcessCapture(L"\"" + extractedFfmpeg + L"\" -hide_banner -version", true, 5000);
      if (ver.launched && ver.exitCode == 0) {
        std::wstring stageExe = joinPath(codecsDir, L"ffmpeg.exe.stage");
        if (CopyFileW(extractedFfmpeg.c_str(), stageExe.c_str(), FALSE) &&
            MoveFileExW(stageExe.c_str(), finalPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
          if (isWinProcessElevated()) grantUsersReadExecAcl(finalPath);
          deleteDirectoryTreeNative(stageDir, false);
          outStatus = "installed_from_official_https";
          return true;
        }
        DeleteFileW(stageExe.c_str());
      }
    }
    deleteDirectoryTreeNative(stageDir, false);
  }

  outStatus = "download_or_verify_failed";
  return false;
}

struct CachedWinHostInfo {
  SmbiosInfo smbios;
  WindowsFormFactor ff;
  std::string cpuModel;
  uint32_t cpuMhz = 0;
  DWORD logicalCores = 1;
  std::string osVer;
  std::string hostname;
  std::string dimmsJson;
};

inline const CachedWinHostInfo& getCachedWinHostInfo() {
  static const CachedWinHostInfo kCached = []() {
    CachedWinHostInfo info;
    info.smbios = readSmbiosInfo();
    info.ff = collectWindowsFormFactor(info.smbios);
    readCpuRegistryInfo(info.cpuModel, info.cpuMhz);
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    info.logicalCores = si.dwNumberOfProcessors > 0 ? si.dwNumberOfProcessors : 1;
    info.osVer = getWindowsVersionCaption();
    info.hostname = getHostnameStr();

    std::string dimms = "[";
    for (size_t i = 0; i < info.smbios.modules.size(); i++) {
      const auto& m = info.smbios.modules[i];
      if (i > 0) dimms += ",";
      dimms += "{\"slot\":\"" + jsonEscape(m.slot) + "\","
               "\"capacityGb\":" + fmtDouble(m.capacityGb) + ","
               "\"speedMhz\":" + fmtInt(m.speedMhz) + ","
               "\"manufacturer\":\"" + jsonEscape(m.manufacturer) + "\","
               "\"partNumber\":\"" + jsonEscape(m.partNumber) + "\"}";
    }
    dimms += "]";
    info.dimmsJson = std::move(dimms);
    return info;
  }();
  return kCached;
}

inline bool isPublicIpv4Addr(const std::string& ip) {
  unsigned int oct[4]{0, 0, 0, 0};
  int part = 0;
  int digits = 0;
  for (size_t i = 0; i < ip.size(); ++i) {
    char ch = ip[i];
    if (ch >= '0' && ch <= '9') {
      oct[part] = oct[part] * 10u + static_cast<unsigned int>(ch - '0');
      if (oct[part] > 255u) return false;
      if (++digits > 3) return false;
    } else if (ch == '.') {
      if (digits == 0 || part >= 3) return false;
      part++;
      digits = 0;
    } else {
      return false;
    }
  }
  if (part != 3 || digits == 0) return false;
  unsigned int a = oct[0], b = oct[1];
  if (a == 0 || a == 10 || a == 127) return false;
  if (a == 100 && b >= 64 && b <= 127) return false;
  if (a == 169 && b == 254) return false;
  if (a == 172 && b >= 16 && b <= 31) return false;
  if (a == 192 && b == 168) return false;
  if (a >= 224) return false;
  return true;
}

inline std::string probePublicIpv4Cached(const std::string& serverUrl, bool allowSelfSigned) {
  static std::string cachedIp;
  static uint64_t lastProbeTick = 0;
  uint64_t now = GetTickCount64();
  if (lastProbeTick > 0) {
    uint64_t ttl = cachedIp.empty() ? 60000ULL : 600000ULL;
    if (now - lastProbeTick < ttl) return cachedIp;
  }
  lastProbeTick = now;
  if (serverUrl.empty()) return cachedIp;
  std::string base = serverUrl;
  while (!base.empty() && base.back() == '/') base.pop_back();
  std::string url = base + "/api/agent/my-ip";
  std::wstring wCurl = getSystemBinaryPath(L"curl.exe");
  if (!fileExists(wCurl)) return cachedIp;
  std::wstring wCmd = L"\"" + wCurl + L"\" -4 -sS --max-time 4 " +
      (allowSelfSigned ? L"-k " : L"") + L"\"" + utf8ToWide(url) + L"\"";
  std::vector<wchar_t> cmdBuf(wCmd.begin(), wCmd.end());
  cmdBuf.push_back(L'\0');
  SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
  HANDLE hRead = nullptr, hWrite = nullptr;
  if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return cachedIp;
  SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  si.hStdOutput = hWrite;
  si.hStdError = nullptr;
  PROCESS_INFORMATION pi{};
  BOOL ok = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
  CloseHandle(hWrite);
  std::string body;
  if (ok) {
    char buf[512]{};
    DWORD nRead = 0;
    WaitForSingleObject(pi.hProcess, 5000);
    while (ReadFile(hRead, buf, sizeof(buf) - 1, &nRead, nullptr) && nRead > 0) {
      buf[nRead] = '\0';
      body += buf;
      if (body.size() > 2048) break;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
  }
  CloseHandle(hRead);
  size_t pos = body.find("\"ip\"");
  if (pos != std::string::npos) {
    size_t col = body.find(':', pos);
    size_t q1 = col != std::string::npos ? body.find('"', col + 1) : std::string::npos;
    size_t q2 = q1 != std::string::npos ? body.find('"', q1 + 1) : std::string::npos;
    if (q1 != std::string::npos && q2 != std::string::npos && q2 > q1 + 1) {
      std::string cand = body.substr(q1 + 1, q2 - q1 - 1);
      if (isPublicIpv4Addr(cand)) {
        cachedIp = cand;
      }
    }
  }
  return cachedIp;
}

inline std::string& cachedAgentServerUrl() {
  static std::string s;
  return s;
}
inline bool& cachedAgentAllowSelfSigned() {
  static bool b = false;
  return b;
}

inline std::string collectCheckinPayloadJson(const std::string& deviceId, TelemetrySampler& sampler, bool includeFullInventory = true, const std::string& serverUrl = "", bool allowSelfSignedTls = false) {
  if (!serverUrl.empty()) {
    cachedAgentServerUrl() = serverUrl;
    cachedAgentAllowSelfSigned() = allowSelfSignedTls;
  }
  TelemetrySample ts;
  sampler.sample(ts);
  double cpuUsage = ts.cpuUsage;
  double ramUsedGb = ts.ramUsedGb;
  double ramTotalGb = ts.ramTotalGb;
  double diskFreeGb = ts.diskFreeGb;
  double diskTotalGb = ts.diskTotalGb;
  double rxMbps = ts.rxMbps;
  double txMbps = ts.txMbps;
  uint64_t upSec = ts.uptimeSeconds;
  const std::string& luser = ts.loggedInUser;

  int ramPct = ramTotalGb > 0.0 ? static_cast<int>(std::round((ramUsedGb / ramTotalGb) * 100.0)) : 0;
  int diskPct = diskTotalGb > 0.0 ? static_cast<int>(std::round(((diskTotalGb - diskFreeGb) / diskTotalGb) * 100.0)) : 0;
  bool rebootPending =
      regKeyExistsHklm(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending") ||
      regKeyExistsHklm(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired");
  std::string edrState = isDefenderRealtimeActive() ? "Healthy" : "Warning";
  std::string bitlockerState = readBitLockerStatusStr();

  std::string primaryIp, primaryMac;
  std::string adaptersJson = collectNetworkAdaptersJson(primaryIp, primaryMac);
  PrimaryNetworkTelemetry netInfo = collectPrimaryNetworkTelemetry();
  if (primaryIp.empty() || primaryIp == "127.0.0.1") {
    if (!netInfo.localIp.empty()) primaryIp = netInfo.localIp;
  }
  if (primaryMac.empty() && !netInfo.mac.empty()) primaryMac = netInfo.mac;

  std::string smartJson, driversJson, avProductsJson, gpusJson, osProdKey, rebootReasonsJson, softwareJson;
  if (includeFullInventory) {
    std::vector<std::pair<std::string, std::string>> wingetUpdates;
    collectDeepInventoryDetails(smartJson, driversJson, avProductsJson, gpusJson, wingetUpdates);
    osProdKey = readWindowsOsProductKey();
    rebootReasonsJson = collectPendingRebootReasonsJson();
    softwareJson = collectInstalledSoftwareJson(wingetUpdates);
  }

  const CachedWinHostInfo& hostInfo = getCachedWinHostInfo();
  const SmbiosInfo& smbios = hostInfo.smbios;
  const WindowsFormFactor& ff = hostInfo.ff;
  const std::string& cpuModel = hostInfo.cpuModel;
  uint32_t cpuMhz = hostInfo.cpuMhz;
  const std::string& dimmsJson = hostInfo.dimmsJson;
  std::string volumesJson = collectVolumesJson();

  // Native ARP neighbor table via GetIpNetTable
  std::string arp = "[";
  ULONG tblSz = 0;
  if (GetIpNetTable(nullptr, &tblSz, FALSE) == ERROR_INSUFFICIENT_BUFFER && tblSz > 0) {
    std::vector<uint8_t> netBuf(tblSz);
    auto* nt = reinterpret_cast<PMIB_IPNETTABLE>(netBuf.data());
    if (GetIpNetTable(nt, &tblSz, FALSE) == NO_ERROR) {
      int added = 0;
      for (DWORD i = 0; i < nt->dwNumEntries && added < 64; i++) {
        if (nt->table[i].dwPhysAddrLen != 6) continue;
        bool allZero = true;
        for (DWORD b = 0; b < 6; b++) if (nt->table[i].bPhysAddr[b] != 0) { allZero = false; break; }
        if (allZero) continue;
        IN_ADDR ia{};
        ia.S_un.S_addr = nt->table[i].dwAddr;
        char ipStr[32]{};
        if (!InetNtopA(AF_INET, &ia, ipStr, sizeof(ipStr))) continue;
        std::string ip(ipStr);
        if (ip.rfind("127.", 0) == 0 || ip.rfind("169.254.", 0) == 0 || ip.rfind("224.", 0) == 0 || ip == "255.255.255.255") continue;
        char macBuf[24];
        std::snprintf(macBuf, sizeof(macBuf), "%02x:%02x:%02x:%02x:%02x:%02x",
            nt->table[i].bPhysAddr[0], nt->table[i].bPhysAddr[1], nt->table[i].bPhysAddr[2],
            nt->table[i].bPhysAddr[3], nt->table[i].bPhysAddr[4], nt->table[i].bPhysAddr[5]);
        if (added > 0) arp += ",";
        arp += "{\"ip\":\"" + jsonEscape(ip) + "\",\"mac\":\"" + macBuf + "\"}";
        added++;
      }
    }
  }
  arp += "]";

  const std::string& osVer = hostInfo.osVer;
  std::string out = "{";
  out += "\"deviceId\":\"" + jsonEscape(deviceId) + "\",";
  out += "\"companionVersion\":\"3.8.0\",";
  out += "\"trayVersion\":\"3.8.0\",";
  out += "\"protocolVersion\":3,";
  out += std::string("\"fullInventory\":") + (includeFullInventory ? "true" : "false") + ",";
  out += "\"hostname\":\"" + jsonEscape(hostInfo.hostname) + "\",";
  out += "\"osType\":\"windows\",";
  out += "\"osVersion\":\"" + jsonEscape(osVer) + "\",";
  out += "\"deviceRole\":\"" + jsonEscape(ff.inferredRole) + "\",";
  out += "\"ipAddress\":\"" + jsonEscape(primaryIp) + "\",";
  out += "\"localIp\":\"" + jsonEscape(netInfo.localIp.empty() ? primaryIp : netInfo.localIp) + "\",";
  {
    std::string effUrl = !serverUrl.empty() ? serverUrl : cachedAgentServerUrl();
    bool effInsecure = !serverUrl.empty() ? allowSelfSignedTls : cachedAgentAllowSelfSigned();
    std::string pubV4 = probePublicIpv4Cached(effUrl, effInsecure);
    if (!pubV4.empty()) {
      out += "\"publicIp\":\"" + jsonEscape(pubV4) + "\",";
    }
  }
  out += "\"macAddress\":\"" + jsonEscape(primaryMac) + "\",";
  out += "\"interfaceName\":\"" + jsonEscape(netInfo.interfaceName) + "\",";
  out += "\"gatewayIp\":\"" + jsonEscape(netInfo.gatewayIp) + "\",";
  out += "\"gatewayMac\":\"" + jsonEscape(netInfo.gatewayMac) + "\",";
  out += "\"subnet\":\"" + jsonEscape(netInfo.subnet) + "\",";
  out += "\"ssid\":\"" + jsonEscape(netInfo.ssid) + "\",";
  out += "\"connectionType\":\"" + jsonEscape(netInfo.connectionType) + "\",";
  out += "\"serialNumber\":\"" + jsonEscape(smbios.serialNumber) + "\",";
  out += "\"cpuUsage\":" + fmtDouble(cpuUsage) + ",";
  out += "\"ramUsage\":" + fmtInt(ramPct) + ",";
  out += "\"ramUsedGb\":" + fmtDouble(ramUsedGb) + ",";
  out += "\"ramTotalGb\":" + fmtDouble(ramTotalGb) + ",";
  out += "\"diskUsage\":" + fmtInt(diskPct) + ",";
  out += "\"diskFreeGb\":" + fmtDouble(diskFreeGb) + ",";
  out += "\"diskTotalGb\":" + fmtDouble(diskTotalGb) + ",";
  out += "\"netRxMbps\":" + fmtDouble(rxMbps) + ",";
  out += "\"netTxMbps\":" + fmtDouble(txMbps) + ",";
  out += "\"uptimeSeconds\":" + fmtUint64(upSec) + ",";
  out += "\"loggedInUser\":\"" + jsonEscape(luser) + "\",";
  bool screenLocked = false;
  bool atLoginScreen = false;
  detectWinSessionLockState(luser, screenLocked, atLoginScreen);
  out += std::string("\"screenLocked\":") + (screenLocked ? "true" : "false") + ",";
  out += std::string("\"atLoginScreen\":") + (atLoginScreen ? "true" : "false") + ",";
  out += std::string("\"isElevated\":") + (isWinProcessElevated() ? "true" : "false") + ",";
  out += "\"eventLogAlerts\":" + collectRecentWinEventAlertsJson() + ",";
  out += std::string("\"rebootPending\":") + (rebootPending ? "true" : "false") + ",";
  out += std::string("\"rebootRequired\":") + (rebootPending ? "true" : "false") + ",";
  out += "\"avStatus\":\"" + edrState + "\",";
  out += "\"edrStatus\":\"" + edrState + "\",";
  out += "\"bitlockerStatus\":\"" + jsonEscape(bitlockerState) + "\",";
  out += "\"arpNeighbors\":" + arp + ",";
  out += "\"hardwareDetails\":{";
  out += "\"system\":{\"manufacturer\":\"" + jsonEscape(smbios.manufacturer) + "\","
         "\"model\":\"" + jsonEscape(smbios.model) + "\","
         "\"serialNumber\":\"" + jsonEscape(smbios.serialNumber) + "\","
         "\"uuid\":\"" + jsonEscape(smbios.uuid) + "\","
         "\"motherboardVendor\":\"" + jsonEscape(smbios.motherboardVendor) + "\","
         "\"motherboardName\":\"" + jsonEscape(smbios.motherboardName) + "\","
         "\"motherboardSerial\":\"" + jsonEscape(smbios.motherboardSerial) + "\","
         "\"biosVendor\":\"" + jsonEscape(smbios.biosVendor) + "\","
         "\"biosVersion\":\"" + jsonEscape(smbios.biosVersion) + "\","
         "\"biosDate\":\"" + jsonEscape(smbios.biosDate) + "\","
         "\"chassisType\":" + fmtInt(ff.chassisType) + ","
         "\"chassisLabel\":\"" + jsonEscape(ff.chassisLabel) + "\","
         "\"hasBattery\":" + std::string(ff.hasBattery ? "true" : "false") + ","
         "\"isVirtualMachine\":" + std::string(ff.isVirtualMachine ? "true" : "false") + ","
         "\"isHypervisorHost\":" + std::string(ff.isHypervisorHost ? "true" : "false") + ","
         "\"hypervisorVendor\":\"" + jsonEscape(ff.hypervisorVendor) + "\","
         "\"osProductType\":\"" + jsonEscape(ff.osProductType) + "\"},";
  out += "\"cpu\":{\"model\":\"" + jsonEscape(cpuModel) + "\","
         "\"logicalCores\":" + fmtInt(hostInfo.logicalCores) + ","
         "\"maxClockMhz\":" + fmtInt(cpuMhz) + ","
         "\"usagePct\":" + fmtDouble(cpuUsage) + "},";
  out += "\"memory\":{\"totalGb\":" + fmtDouble(ramTotalGb) + ","
         "\"usedGb\":" + fmtDouble(ramUsedGb) + ","
         "\"modules\":" + dimmsJson + "},";
  out += "\"storage\":{\"totalGb\":" + fmtDouble(diskTotalGb) + ","
         "\"freeGb\":" + fmtDouble(diskFreeGb) + ","
         "\"encryptionStatus\":\"" + jsonEscape(bitlockerState) + "\","
         "\"volumes\":" + volumesJson + "},";
  out += "\"network\":{\"primaryIp\":\"" + jsonEscape(primaryIp) + "\","
         "\"primaryMac\":\"" + jsonEscape(primaryMac) + "\","
         "\"interfaceName\":\"" + jsonEscape(netInfo.interfaceName) + "\","
         "\"gatewayIp\":\"" + jsonEscape(netInfo.gatewayIp) + "\","
         "\"gatewayMac\":\"" + jsonEscape(netInfo.gatewayMac) + "\","
         "\"subnet\":\"" + jsonEscape(netInfo.subnet) + "\","
         "\"ssid\":\"" + jsonEscape(netInfo.ssid) + "\","
         "\"connectionType\":\"" + jsonEscape(netInfo.connectionType) + "\","
         "\"netRxMbps\":" + fmtDouble(rxMbps) + ","
         "\"netTxMbps\":" + fmtDouble(txMbps) + ","
         "\"adapters\":" + adaptersJson + "},";
  if (includeFullInventory && !gpusJson.empty()) {
    out += "\"gpus\":" + gpusJson + ",";
  }
  out += "\"os\":{\"osType\":\"windows\",\"osVersion\":\"" + jsonEscape(osVer) + "\",\"uptimeSeconds\":" + fmtUint64(upSec) + "}";
  out += "}";
  if (includeFullInventory) {
    if (!osProdKey.empty()) out += ",\"osProductKey\":\"" + jsonEscape(osProdKey) + "\"";
    if (!rebootReasonsJson.empty()) out += ",\"rebootReasons\":" + rebootReasonsJson;
    if (!smartJson.empty()) out += ",\"smartDetails\":" + smartJson;
    if (!driversJson.empty()) out += ",\"oemDrivers\":" + driversJson;
    if (!avProductsJson.empty()) out += ",\"avProducts\":" + avProductsJson;
    out += ",\"installedSoftware\":" + (softwareJson.empty() ? collectInstalledSoftwareJson() : softwareJson);
  }
  out += "}";
  return out;
}

inline bool enableWinProcessPrivilege(HANDLE hTok, LPCWSTR privName) {
  LUID luid{};
  if (!LookupPrivilegeValueW(nullptr, privName, &luid)) return false;
  TOKEN_PRIVILEGES tp{};
  tp.PrivilegeCount = 1;
  tp.Privileges[0].Luid = luid;
  tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
  return AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
         GetLastError() == ERROR_SUCCESS;
}

inline void destroyUserEnvBlock(void* pEnv) {
  if (!pEnv) return;
  HMODULE hUenv = loadSystemLibrary(L"userenv.dll");
  if (hUenv) {
    typedef BOOL (WINAPI *PFN_DestroyEnv)(LPVOID);
    auto fnDestroy = reinterpret_cast<PFN_DestroyEnv>(reinterpret_cast<void*>(GetProcAddress(hUenv, "DestroyEnvironmentBlock")));
    if (fnDestroy) fnDestroy(pEnv);
  }
}

inline std::vector<DWORD> collectActiveUserSessionIds() {
  std::vector<DWORD> out;
  auto pushUnique = [&](DWORD sid) {
    if (sid == 0 || sid == 0xFFFFFFFF) return;
    for (DWORD existing : out) {
      if (existing == sid) return;
    }
    out.push_back(sid);
  };

  DWORD consoleSess = WTSGetActiveConsoleSessionId();
  pushUnique(consoleSess);

  HMODULE hWts = loadSystemLibrary(L"wtsapi32.dll");
  if (hWts) {
    typedef BOOL (WINAPI *PFN_WTSEnumerateSessionsW)(HANDLE, DWORD, DWORD, PWTS_SESSION_INFOW*, DWORD*);
    typedef void (WINAPI *PFN_WTSFreeMemory)(PVOID);
    auto fnEnum = reinterpret_cast<PFN_WTSEnumerateSessionsW>(
        reinterpret_cast<void*>(GetProcAddress(hWts, "WTSEnumerateSessionsW")));
    auto fnFree = reinterpret_cast<PFN_WTSFreeMemory>(
        reinterpret_cast<void*>(GetProcAddress(hWts, "WTSFreeMemory")));
    if (fnEnum && fnFree) {
      PWTS_SESSION_INFOW pSess = nullptr;
      DWORD count = 0;
      if (fnEnum(WTS_CURRENT_SERVER_HANDLE, 0, 1, &pSess, &count) && pSess) {
        for (DWORD i = 0; i < count; ++i) {
          if (pSess[i].SessionId != 0 && pSess[i].State == WTSActive) {
            pushUnique(pSess[i].SessionId);
          }
        }
        fnFree(pSess);
      }
    }
  }
  return out;
}

inline bool acquireShellProcessTokenForSession(DWORD sessId, HANDLE& outPrimaryTok) {
  outPrimaryTok = nullptr;
  if (sessId == 0 || sessId == 0xFFFFFFFF) return false;
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) return false;
  PROCESSENTRY32W pe{};
  pe.dwSize = sizeof(pe);
  DWORD targetPid = 0;
  if (Process32FirstW(snap, &pe)) {
    do {
      if (_wcsicmp(pe.szExeFile, L"explorer.exe") == 0) {
        DWORD pSess = 0;
        if (ProcessIdToSessionId(pe.th32ProcessID, &pSess) && pSess == sessId) {
          targetPid = pe.th32ProcessID;
          break;
        }
      }
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
  if (targetPid == 0) return false;

  HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, targetPid);
  if (!hProc) return false;
  HANDLE hTok = nullptr;
  bool ok = false;
  if (OpenProcessToken(hProc, TOKEN_DUPLICATE | TOKEN_QUERY, &hTok) && hTok) {
    HANDLE hPrimary = nullptr;
    if (DuplicateTokenEx(hTok, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &hPrimary) && hPrimary) {
      outPrimaryTok = hPrimary;
      ok = true;
    }
    CloseHandle(hTok);
  }
  CloseHandle(hProc);
  return ok;
}

inline void populateUserTokenProfileAndEnv(
    HANDLE hPrimary,
    std::wstring& outProfileDir,
    void*& outEnv,
    std::wstring& outUserSidStr) {
  outProfileDir.clear();
  outEnv = nullptr;
  outUserSidStr.clear();

  DWORD retLen = 0;
  GetTokenInformation(hPrimary, TokenUser, nullptr, 0, &retLen);
  if (retLen > 0) {
    std::vector<BYTE> tokBuf(retLen);
    if (GetTokenInformation(hPrimary, TokenUser, tokBuf.data(), retLen, &retLen)) {
      const auto* tu = reinterpret_cast<const TOKEN_USER*>(tokBuf.data());
      LPWSTR sidStr = nullptr;
      if (tu->User.Sid && ConvertSidToStringSidW(tu->User.Sid, &sidStr) && sidStr) {
        outUserSidStr = sidStr;
        LocalFree(sidStr);
      }
    }
  }

  HMODULE hUenv = loadSystemLibrary(L"userenv.dll");
  if (hUenv) {
    typedef BOOL (WINAPI *PFN_CreateEnv)(LPVOID*, HANDLE, BOOL);
    typedef BOOL (WINAPI *PFN_GetUserProf)(HANDLE, LPWSTR, LPDWORD);
    auto fnCreateEnv = reinterpret_cast<PFN_CreateEnv>(reinterpret_cast<void*>(GetProcAddress(hUenv, "CreateEnvironmentBlock")));
    auto fnGetProf = reinterpret_cast<PFN_GetUserProf>(reinterpret_cast<void*>(GetProcAddress(hUenv, "GetUserProfileDirectoryW")));
    if (fnCreateEnv) {
      fnCreateEnv(&outEnv, hPrimary, FALSE);
    }
    if (fnGetProf) {
      wchar_t profBuf[MAX_PATH]{};
      DWORD profLen = MAX_PATH;
      if (fnGetProf(hPrimary, profBuf, &profLen) && profBuf[0]) {
        outProfileDir = profBuf;
      }
    }
  }
}

inline bool acquireSessionUserPrimaryToken(
    DWORD sessId,
    HANDLE& outTok,
    std::wstring& outProfileDir,
    void*& outEnv,
    std::wstring& outUserSidStr) {
  outTok = nullptr;
  outProfileDir.clear();
  outEnv = nullptr;
  outUserSidStr.clear();
  if (sessId == 0xFFFFFFFF || sessId == 0) return false;

  HANDLE hSelfTok = nullptr;
  if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hSelfTok)) {
    enableWinProcessPrivilege(hSelfTok, SE_ASSIGNPRIMARYTOKEN_NAME);
    enableWinProcessPrivilege(hSelfTok, SE_INCREASE_QUOTA_NAME);
    enableWinProcessPrivilege(hSelfTok, SE_TCB_NAME);
    enableWinProcessPrivilege(hSelfTok, SE_IMPERSONATE_NAME);
    enableWinProcessPrivilege(hSelfTok, SE_DEBUG_NAME);
    CloseHandle(hSelfTok);
  }

  HANDLE hPrimary = nullptr;
  HMODULE hWts = loadSystemLibrary(L"wtsapi32.dll");
  if (hWts) {
    typedef BOOL (WINAPI *PFN_WTSQueryUserToken)(ULONG, PHANDLE);
    auto fnWtsQuery = reinterpret_cast<PFN_WTSQueryUserToken>(
        reinterpret_cast<void*>(GetProcAddress(hWts, "WTSQueryUserToken")));
    if (fnWtsQuery) {
      HANDLE hRawTok = nullptr;
      if (fnWtsQuery(sessId, &hRawTok) && hRawTok) {
        if (!DuplicateTokenEx(hRawTok, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &hPrimary)) {
          hPrimary = hRawTok;
        } else {
          CloseHandle(hRawTok);
        }
      }
    }
  }

  if (!hPrimary) {
    if (!acquireShellProcessTokenForSession(sessId, hPrimary)) {
      return false;
    }
  }

  populateUserTokenProfileAndEnv(hPrimary, outProfileDir, outEnv, outUserSidStr);
  outTok = hPrimary;
  return true;
}

inline bool acquireActiveConsoleUserPrimaryToken(
    HANDLE& outTok,
    std::wstring& outProfileDir,
    void*& outEnv,
    std::wstring& outUserSidStr) {
  std::vector<DWORD> sessions = collectActiveUserSessionIds();
  for (DWORD sid : sessions) {
    if (acquireSessionUserPrimaryToken(sid, outTok, outProfileDir, outEnv, outUserSidStr)) {
      return true;
    }
  }
  outTok = nullptr;
  outProfileDir.clear();
  outEnv = nullptr;
  outUserSidStr.clear();
  return false;
}

inline bool launchProcessInSession(DWORD sessId, const std::wstring& exePath, const std::wstring& workDir = L"") {
  HANDLE hUserTok = nullptr;
  std::wstring profileDir;
  void* pEnv = nullptr;
  std::wstring sidStr;
  if (!acquireSessionUserPrimaryToken(sessId, hUserTok, profileDir, pEnv, sidStr)) {
    return false;
  }
  const std::wstring& effectiveDir = !workDir.empty() ? workDir : profileDir;
  std::wstring cmd = L"\"" + exePath + L"\"";
  std::vector<wchar_t> cmdMut(cmd.begin(), cmd.end());
  cmdMut.push_back(L'\0');
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
  PROCESS_INFORMATION pi{};
  BOOL ok = CreateProcessAsUserW(
      hUserTok,
      exePath.c_str(),
      cmdMut.data(),
      nullptr,
      nullptr,
      FALSE,
      pEnv ? CREATE_UNICODE_ENVIRONMENT : 0,
      pEnv,
      effectiveDir.empty() ? nullptr : effectiveDir.c_str(),
      &si,
      &pi);
  if (!ok) {
    typedef BOOL (WINAPI *PFN_CPWTW)(HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
    HMODULE hAdv = GetModuleHandleW(L"advapi32.dll");
    if (!hAdv) hAdv = loadSystemLibrary(L"advapi32.dll");
    auto pCreateWithTok = hAdv
        ? reinterpret_cast<PFN_CPWTW>(reinterpret_cast<void*>(GetProcAddress(hAdv, "CreateProcessWithTokenW")))
        : nullptr;
    if (pCreateWithTok) {
      std::vector<wchar_t> cmdMut2(cmd.begin(), cmd.end());
      cmdMut2.push_back(L'\0');
      ok = pCreateWithTok(
          hUserTok,
          LOGON_WITH_PROFILE,
          exePath.c_str(),
          cmdMut2.data(),
          pEnv ? CREATE_UNICODE_ENVIRONMENT : 0,
          pEnv,
          effectiveDir.empty() ? nullptr : effectiveDir.c_str(),
          &si,
          &pi);
    }
  }
  if (ok) {
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
  }
  destroyUserEnvBlock(pEnv);
  CloseHandle(hUserTok);
  return ok != FALSE;
}

inline bool launchProcessInActiveConsoleSession(const std::wstring& exePath, const std::wstring& workDir = L"") {
  std::vector<DWORD> sessions = collectActiveUserSessionIds();
  for (DWORD sid : sessions) {
    if (launchProcessInSession(sid, exePath, workDir)) {
      return true;
    }
  }
  return false;
}

inline bool launchTrayInUserSession(const std::wstring& trayExe, const std::wstring& workDir = L"") {
  if (!isWinProcessElevated()) {
    return runProcessCapture(L"\"" + trayExe + L"\"", false, 1000, workDir).launched;
  }

  HWND hShell = GetShellWindow();
  if (hShell) {
    DWORD shellPid = 0;
    GetWindowThreadProcessId(hShell, &shellPid);
    if (shellPid != 0) {
      HANDLE hShellProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellPid);
      if (hShellProc) {
        HANDLE hShellTok = nullptr;
        if (OpenProcessToken(hShellProc, TOKEN_DUPLICATE, &hShellTok) && hShellTok) {
          HANDLE hPrimary = nullptr;
          if (DuplicateTokenEx(hShellTok, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &hPrimary) && hPrimary) {
            typedef BOOL (WINAPI *PFN_CPWTW)(HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
            HMODULE hAdv = GetModuleHandleW(L"advapi32.dll");
            if (!hAdv) hAdv = loadSystemLibrary(L"advapi32.dll");
            auto pCreateWithTok = hAdv
                ? reinterpret_cast<PFN_CPWTW>(reinterpret_cast<void*>(GetProcAddress(hAdv, "CreateProcessWithTokenW")))
                : nullptr;
            if (pCreateWithTok) {
              std::wstring cmd = L"\"" + trayExe + L"\"";
              std::vector<wchar_t> cmdMut(cmd.begin(), cmd.end());
              cmdMut.push_back(L'\0');
              STARTUPINFOW si{};
              si.cb = sizeof(si);
              si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
              PROCESS_INFORMATION pi{};
              BOOL launched = pCreateWithTok(
                  hPrimary, 0, nullptr, cmdMut.data(), 0, nullptr,
                  workDir.empty() ? nullptr : workDir.c_str(), &si, &pi);
              if (launched) {
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                CloseHandle(hPrimary);
                CloseHandle(hShellTok);
                CloseHandle(hShellProc);
                return true;
              }
            }
            CloseHandle(hPrimary);
          }
          CloseHandle(hShellTok);
        }
        CloseHandle(hShellProc);
      }
    }
  }
  return launchProcessInActiveConsoleSession(trayExe, workDir);
}

}  // namespace vitrine

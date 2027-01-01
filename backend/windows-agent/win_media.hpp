// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include "vitrine-common.hpp"
#include "tiny_jpeg.hpp"
#include "win_h264.hpp"
#include "win_privacy.hpp"
#include "win_ghost_apps.hpp"
#include <dxgi1_2.h>
#include <uiautomation.h>
#include <climits>
#include <unordered_map>
#include <unordered_set>

#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002
#endif
#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif
#ifndef CWP_SKIPINVISIBLE
#define CWP_SKIPINVISIBLE 0x0001
#endif
#ifndef CWP_SKIPDISABLED
#define CWP_SKIPDISABLED 0x0002
#endif
#ifndef MOUSEEVENTF_VIRTUALDESK
#define MOUSEEVENTF_VIRTUALDESK 0x4000
#endif

namespace vitrine {

struct WinHighResTimerGuard {
  using FnPeriod = UINT(WINAPI*)(UINT);
  HMODULE hWinmm = nullptr;
  FnPeriod pEnd = nullptr;
  bool active = false;
  WinHighResTimerGuard() {
    hWinmm = LoadLibraryExW(L"winmm.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!hWinmm) return;
    auto pBegin = reinterpret_cast<FnPeriod>(reinterpret_cast<void*>(GetProcAddress(hWinmm, "timeBeginPeriod")));
    pEnd = reinterpret_cast<FnPeriod>(reinterpret_cast<void*>(GetProcAddress(hWinmm, "timeEndPeriod")));
    if (pBegin && pBegin(1) == 0) active = true;
  }
  ~WinHighResTimerGuard() {
    if (active && pEnd) pEnd(1);
    if (hWinmm) FreeLibrary(hWinmm);
  }
};

inline uint64_t nowMonotonicUs() {
  static LARGE_INTEGER s_freq{};
  if (s_freq.QuadPart == 0) QueryPerformanceFrequency(&s_freq);
  LARGE_INTEGER cnt{};
  QueryPerformanceCounter(&cnt);
  if (s_freq.QuadPart <= 0) return GetTickCount64() * 1000ULL;
  return static_cast<uint64_t>((static_cast<long double>(cnt.QuadPart) * 1000000.0L) / static_cast<long double>(s_freq.QuadPart));
}

class WinDxgiDuplicator {
 public:
  enum class Status { CapturedNew, Unchanged, Failed };

  WinDxgiDuplicator() = default;
  ~WinDxgiDuplicator() { release(); }
  WinDxgiDuplicator(const WinDxgiDuplicator&) = delete;
  WinDxgiDuplicator& operator=(const WinDxgiDuplicator&) = delete;

  void release() {
    if (dup) { dup->Release(); dup = nullptr; }
    if (staging) { staging->Release(); staging = nullptr; }
    if (ctx) { ctx->Release(); ctx = nullptr; }
    if (dev) { dev->Release(); dev = nullptr; }
    dupLeft = 0; dupTop = 0; dupW = 0; dupH = 0;
    stagingW = 0; stagingH = 0;
    hasCached = false;
    ptrVisible = false;
    ptrX = 0;
    ptrY = 0;
    hasPtrPos = false;
    ptrShapeBuf.clear();
    ptrShapeInfo = {};
    hasPtrShape = false;
  }

  Status capture(int srcLeft, int srcTop, int srcW, int srcH, int outW, int outH, std::vector<uint8_t>& outBuf) {
    static const GUID kIidDxgiDevice = {0x54ec77fa, 0x1377, 0x44e6, {0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c}};
    static const GUID kIidDxgiOutput1 = {0x00cddea8, 0x939b, 0x4b83, {0xa3, 0x40, 0xa6, 0x85, 0x22, 0x66, 0x66, 0xcc}};
    static const GUID kIidD3d11Tex2d = {0x6f15aaf2, 0xd208, 0x4e89, {0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c}};

    if (!dup || dupLeft != srcLeft || dupTop != srcTop || dupW != srcW || dupH != srcH) {
      if (!init(srcLeft, srcTop, srcW, srcH, kIidDxgiDevice, kIidDxgiOutput1)) {
        release();
        return Status::Failed;
      }
    }

    DXGI_OUTDUPL_FRAME_INFO fi{};
    IDXGIResource* res = nullptr;
    HRESULT hr = dup->AcquireNextFrame(0, &fi, &res);
    if (hr == DXGI_ERROR_WAIT_TIMEOUT) {
      if (hasCached && cachedW == outW && cachedH == outH && outBuf.size() == static_cast<size_t>(outW) * static_cast<size_t>(outH) * 4u) {
        return Status::Unchanged;
      }
      return Status::Unchanged;
    }
    if (FAILED(hr) || !res) {
      release();
      return Status::Failed;
    }

    if (fi.LastMouseUpdateTime.QuadPart != 0) {
      ptrVisible = (fi.PointerPosition.Visible != FALSE);
      ptrX = fi.PointerPosition.Position.x;
      ptrY = fi.PointerPosition.Position.y;
      hasPtrPos = true;
      if (fi.PointerShapeBufferSize > 0 && fi.PointerShapeBufferSize <= 4u * 1024u * 1024u) {
        ptrShapeBuf.resize(fi.PointerShapeBufferSize);
        UINT reqSize = 0;
        DXGI_OUTDUPL_POINTER_SHAPE_INFO nextInfo{};
        if (SUCCEEDED(dup->GetFramePointerShape(fi.PointerShapeBufferSize, ptrShapeBuf.data(), &reqSize, &nextInfo))) {
          ptrShapeInfo = nextInfo;
          ptrShapeBuf.resize(reqSize);
          hasPtrShape = true;
          ++ptrShapeGen;
        }
      }
    }

    if (fi.LastPresentTime.QuadPart == 0 &&
        hasCached && cachedW == outW && cachedH == outH &&
        outBuf.size() == static_cast<size_t>(outW) * static_cast<size_t>(outH) * 4u) {
      res->Release();
      dup->ReleaseFrame();
      return Status::Unchanged;
    }

    ID3D11Texture2D* tex = nullptr;
    hr = res->QueryInterface(kIidD3d11Tex2d, reinterpret_cast<void**>(&tex));
    res->Release();
    if (FAILED(hr) || !tex) {
      dup->ReleaseFrame();
      release();
      return Status::Failed;
    }

    D3D11_TEXTURE2D_DESC desc{};
    tex->GetDesc(&desc);
    if (!staging || stagingW != static_cast<int>(desc.Width) || stagingH != static_cast<int>(desc.Height)) {
      if (staging) { staging->Release(); staging = nullptr; }
      D3D11_TEXTURE2D_DESC sd = desc;
      sd.Usage = D3D11_USAGE_STAGING;
      sd.BindFlags = 0;
      sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
      sd.MiscFlags = 0;
      sd.MipLevels = 1;
      sd.ArraySize = 1;
      sd.SampleDesc.Count = 1;
      sd.SampleDesc.Quality = 0;
      if (FAILED(dev->CreateTexture2D(&sd, nullptr, &staging)) || !staging) {
        tex->Release();
        dup->ReleaseFrame();
        release();
        return Status::Failed;
      }
      stagingW = static_cast<int>(desc.Width);
      stagingH = static_cast<int>(desc.Height);
    }

    ctx->CopyResource(staging, tex);
    tex->Release();

    D3D11_MAPPED_SUBRESOURCE mapped{};
    hr = ctx->Map(staging, 0, D3D11_MAP_READ, 0, &mapped);
    if (FAILED(hr) || !mapped.pData) {
      dup->ReleaseFrame();
      release();
      return Status::Failed;
    }

    const size_t dstStride = static_cast<size_t>(outW) * 4u;
    outBuf.resize(dstStride * static_cast<size_t>(outH));
    const uint8_t* srcBase = static_cast<const uint8_t*>(mapped.pData);
    if (outW == stagingW && outH == stagingH) {
      for (int y = 0; y < outH; ++y) {
        std::memcpy(outBuf.data() + static_cast<size_t>(y) * dstStride,
                    srcBase + static_cast<size_t>(y) * mapped.RowPitch,
                    dstStride);
      }
    } else {
      for (int y = 0; y < outH; ++y) {
        int sy = (y * stagingH) / std::max(1, outH);
        const uint32_t* sRow = reinterpret_cast<const uint32_t*>(srcBase + static_cast<size_t>(sy) * mapped.RowPitch);
        uint32_t* dRow = reinterpret_cast<uint32_t*>(outBuf.data() + static_cast<size_t>(y) * dstStride);
        for (int x = 0; x < outW; ++x) {
          int sx = (x * stagingW) / std::max(1, outW);
          dRow[x] = sRow[sx];
        }
      }
    }
    ctx->Unmap(staging, 0);
    dup->ReleaseFrame();
    cachedW = outW;
    cachedH = outH;
    hasCached = true;
    return Status::CapturedNew;
  }

  bool hasCachedFrame(int outW, int outH) const {
    return hasCached && cachedW == outW && cachedH == outH;
  }

  bool isPointerVisible() const { return ptrVisible; }
  bool hasPointerPosition() const { return hasPtrPos; }
  int pointerX() const { return ptrX; }
  int pointerY() const { return ptrY; }
  bool hasPointerShape() const { return hasPtrShape && !ptrShapeBuf.empty(); }
  uint64_t pointerShapeGen() const { return ptrShapeGen; }

  bool drawPointerOntoBgra(uint8_t* bgra, int outW, int outH, int srcW, int srcH) const {
    if (!bgra || outW <= 0 || outH <= 0 || srcW <= 0 || srcH <= 0) return false;
    if (!ptrVisible || !hasPtrPos || !hasPtrShape || ptrShapeBuf.empty()) return false;
    const int shapeW = static_cast<int>(ptrShapeInfo.Width);
    const int rawH = static_cast<int>(ptrShapeInfo.Height);
    const int pitch = static_cast<int>(ptrShapeInfo.Pitch);
    if (shapeW <= 0 || rawH <= 0 || pitch <= 0) return false;

    const double scaleX = static_cast<double>(outW) / static_cast<double>(std::max(1, srcW));
    const double scaleY = static_cast<double>(outH) / static_cast<double>(std::max(1, srcH));
    const int baseX = static_cast<int>(std::llround(static_cast<double>(ptrX) * scaleX));
    const int baseY = static_cast<int>(std::llround(static_cast<double>(ptrY) * scaleY));

    auto putMonochrome = [&]() -> bool {
      const int shapeH = rawH / 2;
      if (shapeH <= 0) return false;
      const size_t needed = static_cast<size_t>(pitch) * static_cast<size_t>(shapeH) * 2u;
      if (ptrShapeBuf.size() < needed) return false;
      const int drawW = std::max(1, static_cast<int>(std::llround(static_cast<double>(shapeW) * scaleX)));
      const int drawH = std::max(1, static_cast<int>(std::llround(static_cast<double>(shapeH) * scaleY)));
      const uint8_t* andPlane = ptrShapeBuf.data();
      const uint8_t* xorPlane = ptrShapeBuf.data() + static_cast<size_t>(pitch) * static_cast<size_t>(shapeH);
      for (int dy = 0; dy < drawH; ++dy) {
        int py = baseY + dy;
        if (py < 0 || py >= outH) continue;
        int sy = (dy * shapeH) / drawH;
        const uint8_t* andRow = andPlane + static_cast<size_t>(sy) * static_cast<size_t>(pitch);
        const uint8_t* xorRow = xorPlane + static_cast<size_t>(sy) * static_cast<size_t>(pitch);
        uint32_t* dstRow = reinterpret_cast<uint32_t*>(bgra + static_cast<size_t>(py) * static_cast<size_t>(outW) * 4u);
        for (int dx = 0; dx < drawW; ++dx) {
          int px = baseX + dx;
          if (px < 0 || px >= outW) continue;
          int sx = (dx * shapeW) / drawW;
          uint8_t mask = static_cast<uint8_t>(0x80u >> (sx & 7));
          bool andBit = (andRow[sx >> 3] & mask) != 0;
          bool xorBit = (xorRow[sx >> 3] & mask) != 0;
          if (!andBit) {
            dstRow[px] = xorBit ? 0xFFFFFFFFu : 0xFF000000u;
          } else if (xorBit) {
            dstRow[px] = (dstRow[px] ^ 0x00FFFFFFu) | 0xFF000000u;
          }
        }
      }
      return true;
    };

    if (ptrShapeInfo.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MONOCHROME) {
      return putMonochrome();
    }

    const size_t needed = static_cast<size_t>(pitch) * static_cast<size_t>(rawH);
    if (ptrShapeBuf.size() < needed) return false;
    const int drawW = std::max(1, static_cast<int>(std::llround(static_cast<double>(shapeW) * scaleX)));
    const int drawH = std::max(1, static_cast<int>(std::llround(static_cast<double>(rawH) * scaleY)));

    if (ptrShapeInfo.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_COLOR) {
      for (int dy = 0; dy < drawH; ++dy) {
        int py = baseY + dy;
        if (py < 0 || py >= outH) continue;
        int sy = (dy * rawH) / drawH;
        const uint8_t* srcRow = ptrShapeBuf.data() + static_cast<size_t>(sy) * static_cast<size_t>(pitch);
        uint8_t* dstRow = bgra + static_cast<size_t>(py) * static_cast<size_t>(outW) * 4u;
        for (int dx = 0; dx < drawW; ++dx) {
          int px = baseX + dx;
          if (px < 0 || px >= outW) continue;
          int sx = (dx * shapeW) / drawW;
          const uint8_t* sp = srcRow + static_cast<size_t>(sx) * 4u;
          uint8_t a = sp[3];
          if (a == 0) continue;
          uint8_t* dp = dstRow + static_cast<size_t>(px) * 4u;
          if (a == 255) {
            dp[0] = sp[0];
            dp[1] = sp[1];
            dp[2] = sp[2];
            dp[3] = 255;
          } else {
            uint32_t invA = 255u - a;
            bool premul = (sp[0] <= a && sp[1] <= a && sp[2] <= a);
            if (premul) {
              dp[0] = static_cast<uint8_t>(std::min<uint32_t>(255u, sp[0] + (dp[0] * invA + 127u) / 255u));
              dp[1] = static_cast<uint8_t>(std::min<uint32_t>(255u, sp[1] + (dp[1] * invA + 127u) / 255u));
              dp[2] = static_cast<uint8_t>(std::min<uint32_t>(255u, sp[2] + (dp[2] * invA + 127u) / 255u));
            } else {
              dp[0] = static_cast<uint8_t>((sp[0] * a + dp[0] * invA + 127u) / 255u);
              dp[1] = static_cast<uint8_t>((sp[1] * a + dp[1] * invA + 127u) / 255u);
              dp[2] = static_cast<uint8_t>((sp[2] * a + dp[2] * invA + 127u) / 255u);
            }
            dp[3] = 255;
          }
        }
      }
      return true;
    }

    if (ptrShapeInfo.Type == DXGI_OUTDUPL_POINTER_SHAPE_TYPE_MASKED_COLOR) {
      for (int dy = 0; dy < drawH; ++dy) {
        int py = baseY + dy;
        if (py < 0 || py >= outH) continue;
        int sy = (dy * rawH) / drawH;
        const uint8_t* srcRow = ptrShapeBuf.data() + static_cast<size_t>(sy) * static_cast<size_t>(pitch);
        uint8_t* dstRow = bgra + static_cast<size_t>(py) * static_cast<size_t>(outW) * 4u;
        for (int dx = 0; dx < drawW; ++dx) {
          int px = baseX + dx;
          if (px < 0 || px >= outW) continue;
          int sx = (dx * shapeW) / drawW;
          const uint8_t* sp = srcRow + static_cast<size_t>(sx) * 4u;
          uint8_t* dp = dstRow + static_cast<size_t>(px) * 4u;
          if (sp[3] == 0) {
            dp[0] = sp[0];
            dp[1] = sp[1];
            dp[2] = sp[2];
            dp[3] = 255;
          } else {
            dp[0] ^= sp[0];
            dp[1] ^= sp[1];
            dp[2] ^= sp[2];
            dp[3] = 255;
          }
        }
      }
      return true;
    }

    return false;
  }

 private:
  ID3D11Device* dev = nullptr;
  ID3D11DeviceContext* ctx = nullptr;
  IDXGIOutputDuplication* dup = nullptr;
  ID3D11Texture2D* staging = nullptr;
  int dupLeft = 0, dupTop = 0, dupW = 0, dupH = 0;
  int stagingW = 0, stagingH = 0;
  int cachedW = 0, cachedH = 0;
  bool hasCached = false;
  bool ptrVisible = false;
  int ptrX = 0;
  int ptrY = 0;
  bool hasPtrPos = false;
  std::vector<uint8_t> ptrShapeBuf;
  DXGI_OUTDUPL_POINTER_SHAPE_INFO ptrShapeInfo{};
  bool hasPtrShape = false;
  uint64_t ptrShapeGen = 0;

  bool init(int srcLeft, int srcTop, int srcW, int srcH, const GUID& iidDxgiDev, const GUID& iidDxgiOut1) {
    release();
    vitrine_h264::DynamicMfApi& api = vitrine_h264::getDynamicMfApi();
    if (!api.load() || !api.pD3D11CreateDevice) return false;
    const D3D_FEATURE_LEVEL lvls[] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_1, D3D_FEATURE_LEVEL_10_0};
    D3D_FEATURE_LEVEL got = D3D_FEATURE_LEVEL_11_0;
    HRESULT hr = api.pD3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, lvls, 3, D3D11_SDK_VERSION, &dev, &got, &ctx);
    if (FAILED(hr) || !dev || !ctx) return false;
    IDXGIDevice* dxDev = nullptr;
    if (FAILED(dev->QueryInterface(iidDxgiDev, reinterpret_cast<void**>(&dxDev))) || !dxDev) return false;
    IDXGIAdapter* ad = nullptr;
    hr = dxDev->GetAdapter(&ad);
    dxDev->Release();
    if (FAILED(hr) || !ad) return false;
    IDXGIOutput* bestOut = nullptr;
    for (UINT idx = 0; idx < 16; ++idx) {
      IDXGIOutput* out = nullptr;
      if (FAILED(ad->EnumOutputs(idx, &out)) || !out) break;
      DXGI_OUTPUT_DESC od{};
      if (SUCCEEDED(out->GetDesc(&od))) {
        int ow = od.DesktopCoordinates.right - od.DesktopCoordinates.left;
        int oh = od.DesktopCoordinates.bottom - od.DesktopCoordinates.top;
        if (od.DesktopCoordinates.left == srcLeft && od.DesktopCoordinates.top == srcTop && ow == srcW && oh == srcH) {
          bestOut = out;
          break;
        }
      }
      out->Release();
    }
    ad->Release();
    if (!bestOut) return false;
    IDXGIOutput1* out1 = nullptr;
    hr = bestOut->QueryInterface(iidDxgiOut1, reinterpret_cast<void**>(&out1));
    bestOut->Release();
    if (FAILED(hr) || !out1) return false;
    hr = out1->DuplicateOutput(dev, &dup);
    out1->Release();
    if (FAILED(hr) || !dup) return false;
    dupLeft = srcLeft; dupTop = srcTop; dupW = srcW; dupH = srcH;
    return true;
  }
};

class WinMediaSessionManager {
 public:
  struct GhostChildInfo {
    DWORD pid = 0;
    HANDLE hProc = nullptr;
  };

  struct MonitorInfo {
    int index = 0;
    std::string name;
    int left = 0;
    int top = 0;
    int width = 0;
    int height = 0;
    bool primary = false;
  };

  WinHttpWsClient* wsPtr = nullptr;
  CRITICAL_SECTION cs{};
  CRITICAL_SECTION pipeWriteCs{};
  CRITICAL_SECTION proxyCs{};
  CRITICAL_SECTION inputGeomCs{};
  bool csInit = false;
  HANDLE hThread = nullptr;
  HANDLE hInputThread = nullptr;
  HANDLE hStopEvent = nullptr;
  HANDLE hWakeEvent = nullptr;
  HANDLE hInputEvent = nullptr;
  volatile LONG inputDeskDirty = 1;
  int sharedOutW = 1920;
  int sharedOutH = 1080;
  int sharedSrcLeft = 0;
  int sharedSrcTop = 0;
  int sharedSrcW = 1920;
  int sharedSrcH = 1080;
  static constexpr DWORD kHelperDesktopSwitchExitCode = 42;
  static constexpr DWORD kHelperFatalExitCode = 43;
  volatile LONG stopFlag = 0;
  volatile LONG pipeClosedFlag = 0;
  volatile LONG forceKeyFrame = 0;
  volatile LONG desktopSwitchRespawn = 0;
  volatile LONG fatalErrorFlag = 0;

  bool isSessionProxy = false;
  HANDLE hPipeUp = INVALID_HANDLE_VALUE;
  HANDLE hPipeDn = INVALID_HANDLE_VALUE;
  HANDLE hHelperProc = nullptr;
  HANDLE hHelperJob = nullptr;
  HANDLE hDirectPipeUp = INVALID_HANDLE_VALUE;
  HANDLE hDirectPipeDn = INVALID_HANDLE_VALUE;

  std::string activeSessionId;
  std::string mode = "interactive";
  volatile LONG targetFps = 30;
  volatile LONG targetMaxWidth = 1920;
  volatile LONG jpegQuality = 75;
  volatile LONG activeMonitorIndex = 0;
  volatile LONG monitorStatusDirty = 0;
  volatile LONG useH264 = 0; // 0=jpeg, 1=h264, 2=vp9, 3=av1
  static LONG parseCodecId(const std::string& raw) {
    std::string c = toLowerAscii(trimAscii(raw));
    if (c == "h264" || c == "1") return 1;
    if (c == "vp9" || c == "2") return 2;
    if (c == "av1" || c == "3") return 3;
    return 0;
  }
  static const char* codecIdToName(LONG id) {
    if (id == 1) return "h264";
    if (id == 2) return "vp9";
    if (id == 3) return "av1";
    return "jpeg";
  }
  volatile LONG lockFps = 0;
  volatile LONG forceH264Keyframe = 0;
  volatile LONG showRemoteCursor = 1;
  vitrine_h264::WinH264Encoder h264Enc;
  vitrine_privacy::WinPrivacyController privacyCtl;

  struct AnnotationItem {
    std::string id;
    std::string tool; // pen, arrow, rect, circle
    COLORREF color = RGB(239, 68, 68);
    int width = 4;
    std::vector<std::pair<double, double>> points;
  };
  CRITICAL_SECTION annCs{};
  bool annCsInit = false;
  std::vector<AnnotationItem> annotations;
  HWND hAnnWnd = nullptr;
  HANDLE hAnnThread = nullptr;
  volatile LONG annStopFlag = 0;
  int annLeft = 0, annTop = 0, annW = 1920, annH = 1080;

  static COLORREF parseHexColor(const std::string& hex) {
    auto hexNib = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    if (hex.size() == 7 && hex[0] == '#') {
      int r1 = hexNib(hex[1]), r2 = hexNib(hex[2]);
      int g1 = hexNib(hex[3]), g2 = hexNib(hex[4]);
      int b1 = hexNib(hex[5]), b2 = hexNib(hex[6]);
      if (r1 >= 0 && r2 >= 0 && g1 >= 0 && g2 >= 0 && b1 >= 0 && b2 >= 0) {
        unsigned int r = static_cast<unsigned int>((r1 << 4) | r2);
        unsigned int g = static_cast<unsigned int>((g1 << 4) | g2);
        unsigned int b = static_cast<unsigned int>((b1 << 4) | b2);
        if (r == 1 && g == 2 && b == 3) b = 4; // avoid chroma-key collision
        return RGB(r, g, b);
      }
    }
    return RGB(239, 68, 68);
  }

  static LRESULT CALLBACK annWndProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_PAINT) {
      auto* self = reinterpret_cast<WinMediaSessionManager*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
      PAINTSTRUCT ps{};
      HDC hdc = BeginPaint(hWnd, &ps);
      RECT rc{};
      GetClientRect(hWnd, &rc);
      HBRUSH keyBrush = CreateSolidBrush(RGB(1, 2, 3));
      FillRect(hdc, &rc, keyBrush);
      DeleteObject(keyBrush);
      if (self && self->annCsInit) {
        int cw = std::max(1, static_cast<int>(rc.right - rc.left));
        int ch = std::max(1, static_cast<int>(rc.bottom - rc.top));
        EnterCriticalSection(&self->annCs);
        for (const auto& item : self->annotations) {
          if (item.points.empty()) continue;
          HPEN pen = CreatePen(PS_SOLID, std::max(1, item.width), item.color);
          HGDIOBJ oldPen = SelectObject(hdc, pen);
          HGDIOBJ oldBrush = SelectObject(hdc, GetStockObject(HOLLOW_BRUSH));
          int x1 = static_cast<int>(item.points.front().first * cw);
          int y1 = static_cast<int>(item.points.front().second * ch);
          int x2 = static_cast<int>(item.points.back().first * cw);
          int y2 = static_cast<int>(item.points.back().second * ch);
          if (item.tool == "rect") {
            Rectangle(hdc, std::min(x1, x2), std::min(y1, y2), std::max(x1, x2), std::max(y1, y2));
          } else if (item.tool == "circle") {
            Ellipse(hdc, std::min(x1, x2), std::min(y1, y2), std::max(x1, x2), std::max(y1, y2));
          } else if (item.tool == "arrow") {
            MoveToEx(hdc, x1, y1, nullptr);
            LineTo(hdc, x2, y2);
            double dx = static_cast<double>(x2 - x1);
            double dy = static_cast<double>(y2 - y1);
            double d2 = dx * dx + dy * dy;
            if (d2 > 1.0) {
              double len = d2;
              for (int k = 0; k < 8; ++k) len = 0.5 * (len + d2 / len);
              double ux = dx / len;
              double uy = dy / len;
              double headLen = std::max(14.0, item.width * 3.5);
              double side = headLen * 0.5;
              double bx = x2 - ux * headLen;
              double by = y2 - uy * headLen;
              POINT tri[3];
              tri[0] = { x2, y2 };
              tri[1] = { static_cast<LONG>(bx - uy * side), static_cast<LONG>(by + ux * side) };
              tri[2] = { static_cast<LONG>(bx + uy * side), static_cast<LONG>(by - ux * side) };
              HBRUSH fbr = CreateSolidBrush(item.color);
              HGDIOBJ prevB = SelectObject(hdc, fbr);
              Polygon(hdc, tri, 3);
              SelectObject(hdc, prevB);
              DeleteObject(fbr);
            }
          } else {
            MoveToEx(hdc, x1, y1, nullptr);
            for (size_t i = 1; i < item.points.size(); ++i) {
              LineTo(hdc, static_cast<int>(item.points[i].first * cw), static_cast<int>(item.points[i].second * ch));
            }
          }
          SelectObject(hdc, oldBrush);
          SelectObject(hdc, oldPen);
          DeleteObject(pen);
        }
        LeaveCriticalSection(&self->annCs);
      }
      EndPaint(hWnd, &ps);
      return 0;
    }
    return DefWindowProcW(hWnd, msg, wp, lp);
  }

  static DWORD WINAPI annThreadProc(LPVOID param) {
    auto* self = static_cast<WinMediaSessionManager*>(param);
    if (!self) return 0;
    WNDCLASSW wc{};
    wc.lpfnWndProc = annWndProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"VitrineAnnotateOverlay";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(
        WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
        wc.lpszClassName, L"", WS_POPUP,
        self->annLeft, self->annTop, self->annW, self->annH,
        nullptr, nullptr, wc.hInstance, nullptr);
    if (!hw) return 0;
    SetWindowLongPtrW(hw, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    SetLayeredWindowAttributes(hw, RGB(1, 2, 3), 0, LWA_COLORKEY);
    // Exclude overlay from DXGI/GDI screen capture so annotations are shown on the user's
    // screen without being baked back into the tech's video stream (where canvas renders them).
    if (HMODULE hUser = GetModuleHandleW(L"user32.dll")) {
      using FnSetAffinity = BOOL(WINAPI*)(HWND, DWORD);
      auto pSetAffinity = reinterpret_cast<FnSetAffinity>(reinterpret_cast<void*>(GetProcAddress(hUser, "SetWindowDisplayAffinity")));
      if (pSetAffinity) pSetAffinity(hw, 0x00000011 /* WDA_EXCLUDEFROMCAPTURE */);
    }
    self->hAnnWnd = hw;
    ShowWindow(hw, SW_SHOWNOACTIVATE);
    MSG m{};
    while (InterlockedCompareExchange(&self->annStopFlag, 0, 0) == 0) {
      while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) {
        if (m.message == WM_QUIT) break;
        TranslateMessage(&m);
        DispatchMessageW(&m);
      }
      if (m.message == WM_QUIT) break;
      Sleep(16);
    }
    self->hAnnWnd = nullptr;
    DestroyWindow(hw);
    return 0;
  }

  void ensureAnnOverlay() {
    if (!annCsInit) {
      InitializeCriticalSection(&annCs);
      annCsInit = true;
    }
    if (hAnnThread && hAnnWnd && IsWindow(hAnnWnd)) return;
    if (hAnnThread) {
      InterlockedExchange(&annStopFlag, 1);
      WaitForSingleObject(hAnnThread, 1000);
      CloseHandle(hAnnThread);
      hAnnThread = nullptr;
    }
    InterlockedExchange(&annStopFlag, 0);
    EnterCriticalSection(&inputGeomCs);
    annLeft = sharedSrcLeft;
    annTop = sharedSrcTop;
    annW = std::max(64, sharedSrcW);
    annH = std::max(64, sharedSrcH);
    LeaveCriticalSection(&inputGeomCs);
    hAnnThread = CreateThread(nullptr, 0, annThreadProc, this, 0, nullptr);
  }

  void stopAnnOverlay() {
    if (hAnnThread) {
      InterlockedExchange(&annStopFlag, 1);
      WaitForSingleObject(hAnnThread, 1500);
      CloseHandle(hAnnThread);
      hAnnThread = nullptr;
    }
    hAnnWnd = nullptr;
    if (annCsInit) {
      EnterCriticalSection(&annCs);
      annotations.clear();
      LeaveCriticalSection(&annCs);
    }
  }

  void handleAnnotateMsg(const JsonVal& msg) {
    if (!annCsInit) {
      InitializeCriticalSection(&annCs);
      annCsInit = true;
    }
    std::string act = toLowerAscii(msg.getStr("action"));
    if (act == "clear") {
      EnterCriticalSection(&annCs);
      annotations.clear();
      LeaveCriticalSection(&annCs);
      stopAnnOverlay();
      return;
    }
    if (act == "undo") {
      EnterCriticalSection(&annCs);
      if (!annotations.empty()) annotations.pop_back();
      bool empty = annotations.empty();
      LeaveCriticalSection(&annCs);
      if (empty) {
        stopAnnOverlay();
      } else if (hAnnWnd && IsWindow(hAnnWnd)) {
        InvalidateRect(hAnnWnd, nullptr, TRUE);
      }
      return;
    }
    if (act == "stroke" || act == "shape") {
      const JsonVal* pts = msg.get("points");
      if (!pts || pts->type != JsonVal::J_ARR || pts->arrVal.empty()) return;
      AnnotationItem item;
      item.id = msg.getStr("id");
      item.tool = toLowerAscii(msg.getStr("tool", "pen"));
      item.color = parseHexColor(msg.getStr("color", "#ef4444"));
      item.width = static_cast<int>(std::max<int64_t>(1, std::min<int64_t>(24, msg.getInt("width", 4))));
      for (const auto& pv : pts->arrVal) {
        if (pv.type != JsonVal::J_ARR || pv.arrVal.size() < 2) continue;
        double x = (pv.arrVal[0].type == JsonVal::J_NUM) ? pv.arrVal[0].numVal : 0.0;
        double y = (pv.arrVal[1].type == JsonVal::J_NUM) ? pv.arrVal[1].numVal : 0.0;
        item.points.emplace_back(std::clamp(x, 0.0, 1.0), std::clamp(y, 0.0, 1.0));
      }
      if (item.points.empty()) return;
      EnterCriticalSection(&annCs);
      bool replaced = false;
      for (auto& ex : annotations) {
        if (!item.id.empty() && ex.id == item.id) {
          ex = item;
          replaced = true;
          break;
        }
      }
      if (!replaced) {
        annotations.push_back(std::move(item));
        if (annotations.size() > 200) annotations.erase(annotations.begin());
      }
      LeaveCriticalSection(&annCs);
      ensureAnnOverlay();
      if (hAnnWnd && IsWindow(hAnnWnd)) {
        InvalidateRect(hAnnWnd, nullptr, TRUE);
      }
    }
  }

  HDESK hGhostDesk = nullptr;
  HANDLE hGhostJob = nullptr;
  std::wstring ghostDeskShortName;
  std::wstring ghostDeskFullName;
  std::vector<GhostChildInfo> ghostChildren;
  HWND ghostFocusHwnd = nullptr;
  HWND ghostActiveTopHwnd = nullptr;
  bool ghostDragging = false;
  HWND ghostDragHwnd = nullptr;
  int ghostDragStartMouseX = 0;
  int ghostDragStartMouseY = 0;
  RECT ghostDragStartWinRc{};
  int ghostCursorX = -1;
  int ghostCursorY = -1;
  volatile LONG hasInjectedMouse = 0;
  volatile LONG lastInjectedScrX = 0;
  volatile LONG lastInjectedScrY = 0;
  uint64_t lastGhostLClickTick = 0;
  int lastGhostLClickX = -1000;
  int lastGhostLClickY = -1000;
  HWND lastGhostLClickHwnd = nullptr;
  uint64_t lastGhostRClickTick = 0;
  int lastGhostRClickX = -1000;
  int lastGhostRClickY = -1000;
  HWND lastGhostRClickOwner = nullptr;
  uint64_t lastGhostInputTick = 0;
  std::unordered_set<HWND> ghostRepositionedMenus;
  volatile LONG ghostClearPending = 0;
  int lastHoveredMenuIdx = -1;
  struct GhostUiaClickReq {
    bool pending = false;
    int px = 0;
    int py = 0;
    HWND topHit = nullptr;
    HWND child = nullptr;
    int cx = 0;
    int cy = 0;
    bool sendWin32Fallback = false;
  };
  CRITICAL_SECTION ghostUiaCs{};
  bool ghostUiaCsInit = false;
  HANDLE hGhostUiaEvent = nullptr;
  HANDLE hGhostUiaThread = nullptr;
  volatile LONG ghostUiaStopFlag = 0;
  GhostUiaClickReq ghostUiaPending{};
  IUIAutomation* ghostUia = nullptr;
  bool ghostComInit = false;
  struct GhostWindowAction {
    std::string action;
    std::string windowId;
  };
  std::vector<GhostWindowAction> pendingGhostWindowActions;

  int lastCaptureW = 0;
  int lastCaptureH = 0;
  uint64_t lastFrameHash = 0;
  int lastHashW = 0;
  int lastHashH = 0;
  uint64_t lastFrameSentTick = 0;
  bool launchDefaultPending = false;
  std::vector<std::string> pendingLaunches;

  struct InboundMediaEvent {
    std::string kind;
    int x = 0;
    int y = 0;
    bool hasCoords = false;
    std::string button;
    int deltaY = 0;
    std::string key;
    int vk = 0;
    bool ctrl = false;
    bool alt = false;
    bool shift = false;
    bool meta = false;
    std::string text;
  };
  std::vector<InboundMediaEvent> inputQueue;

  WinMediaSessionManager() {
    InitializeCriticalSection(&cs);
    InitializeCriticalSection(&pipeWriteCs);
    InitializeCriticalSection(&proxyCs);
    InitializeCriticalSection(&inputGeomCs);
    hStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    hWakeEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    hInputEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    csInit = true;
  }

  WinMediaSessionManager(const WinMediaSessionManager&) = delete;
  WinMediaSessionManager& operator=(const WinMediaSessionManager&) = delete;

  ~WinMediaSessionManager() {
    stop();
    if (hInputEvent) {
      CloseHandle(hInputEvent);
      hInputEvent = nullptr;
    }
    if (hWakeEvent) {
      CloseHandle(hWakeEvent);
      hWakeEvent = nullptr;
    }
    if (hStopEvent) {
      CloseHandle(hStopEvent);
      hStopEvent = nullptr;
    }
    if (csInit) {
      DeleteCriticalSection(&inputGeomCs);
      DeleteCriticalSection(&proxyCs);
      DeleteCriticalSection(&pipeWriteCs);
      DeleteCriticalSection(&cs);
      csInit = false;
    }
  }

  bool isActive() const {
    return !activeSessionId.empty() && InterlockedCompareExchange(const_cast<LONG*>(&stopFlag), 0, 0) == 0;
  }

  static HANDLE createKillOnCloseJob() {
    HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
    if (hJob) {
      JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
      jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
      SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
    }
    return hJob;
  }

  static void setWinClipboardUtf8(const std::string& utf8Text) {
    if (utf8Text.empty()) return;
    std::wstring wText = utf8ToWide(utf8Text);
    if (wText.empty() && !utf8Text.empty()) return;
    if (!OpenClipboard(nullptr)) return;
    EmptyClipboard();
    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, (wText.size() + 1) * sizeof(wchar_t));
    if (hMem) {
      void* p = GlobalLock(hMem);
      if (p) {
        std::memcpy(p, wText.c_str(), (wText.size() + 1) * sizeof(wchar_t));
        GlobalUnlock(hMem);
        if (!SetClipboardData(CF_UNICODETEXT, hMem)) {
          GlobalFree(hMem);
        }
      } else {
        GlobalFree(hMem);
      }
    }
    CloseClipboard();
  }

  static std::string getWinClipboardUtf8() {
    if (!OpenClipboard(nullptr)) return "";
    std::string out;
    HANDLE hData = GetClipboardData(CF_UNICODETEXT);
    if (hData) {
      const wchar_t* w = static_cast<const wchar_t*>(GlobalLock(hData));
      if (w) {
        out = wideToUtf8(std::wstring(w));
        GlobalUnlock(hData);
      }
    }
    CloseClipboard();
    if (out.size() > 65536) out.resize(65536);
    return out;
  }

  static DWORD WINAPI ghostUiaWorkerProc(LPVOID param) {
    auto* self = static_cast<WinMediaSessionManager*>(param);
    if (!self || !self->hGhostDesk) return 0;
    SetThreadDesktop(self->hGhostDesk);
    HRESULT hrCom = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    bool comOk = SUCCEEDED(hrCom);
    IUIAutomation* uia = nullptr;
    if (hrCom == S_OK || hrCom == S_FALSE || hrCom == RPC_E_CHANGED_MODE) {
      CoCreateInstance(__uuidof(CUIAutomation), nullptr, CLSCTX_INPROC_SERVER, IID_IUIAutomation, reinterpret_cast<void**>(&uia));
    }
    auto invokeAt = [&](int px, int py) -> bool {
      if (!uia) return false;
      POINT pt{ px, py };
      IUIAutomationElement* elem = nullptr;
      if (FAILED(uia->ElementFromPoint(pt, &elem)) || !elem) return false;
      CONTROLTYPEID ctype = 0;
      if (SUCCEEDED(elem->get_CurrentControlType(&ctype))) {
        if (ctype == UIA_EditControlTypeId || ctype == UIA_DocumentControlTypeId) {
          elem->Release();
          return false;
        }
      }
      IUIAutomationTreeWalker* walker = nullptr;
      uia->get_ControlViewWalker(&walker);
      bool handled = false;
      IUIAutomationElement* cur = elem;
      cur->AddRef();
      for (int depth = 0; depth < 5 && cur && !handled; ++depth) {
        CONTROLTYPEID curType = 0;
        cur->get_CurrentControlType(&curType);
        if (curType == UIA_EditControlTypeId || curType == UIA_DocumentControlTypeId) break;
        IUIAutomationExpandCollapsePattern* ec = nullptr;
        if (SUCCEEDED(cur->GetCurrentPatternAs(UIA_ExpandCollapsePatternId, IID_IUIAutomationExpandCollapsePattern, reinterpret_cast<void**>(&ec))) && ec) {
          ExpandCollapseState st = ExpandCollapseState_Collapsed;
          if (SUCCEEDED(ec->get_CurrentExpandCollapseState(&st))) {
            handled = (st == ExpandCollapseState_Expanded) ? SUCCEEDED(ec->Collapse()) : SUCCEEDED(ec->Expand());
          }
          ec->Release();
          if (handled) break;
        }
        IUIAutomationInvokePattern* inv = nullptr;
        if (SUCCEEDED(cur->GetCurrentPatternAs(UIA_InvokePatternId, IID_IUIAutomationInvokePattern, reinterpret_cast<void**>(&inv))) && inv) {
          handled = SUCCEEDED(inv->Invoke());
          inv->Release();
          if (handled) break;
        }
        IUIAutomationSelectionItemPattern* sel = nullptr;
        if (SUCCEEDED(cur->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_IUIAutomationSelectionItemPattern, reinterpret_cast<void**>(&sel))) && sel) {
          if (curType == UIA_TabItemControlTypeId || curType == UIA_ListItemControlTypeId || curType == UIA_TreeItemControlTypeId) {
            handled = SUCCEEDED(sel->Select());
          }
          sel->Release();
          if (handled) break;
        }
        IUIAutomationTogglePattern* tog = nullptr;
        if (SUCCEEDED(cur->GetCurrentPatternAs(UIA_TogglePatternId, IID_IUIAutomationTogglePattern, reinterpret_cast<void**>(&tog))) && tog) {
          handled = SUCCEEDED(tog->Toggle());
          tog->Release();
          if (handled) break;
        }
        if (!walker) break;
        IUIAutomationElement* parent = nullptr;
        if (FAILED(walker->GetParentElement(cur, &parent)) || !parent) break;
        cur->Release();
        cur = parent;
      }
      if (cur) cur->Release();
      if (walker) walker->Release();
      elem->Release();
      return handled;
    };
    while (InterlockedCompareExchange(&self->ghostUiaStopFlag, 0, 0) == 0) {
      if (self->hGhostUiaEvent) WaitForSingleObject(self->hGhostUiaEvent, 250);
      if (InterlockedCompareExchange(&self->ghostUiaStopFlag, 0, 0) != 0) break;
      GhostUiaClickReq req{};
      if (!self->ghostUiaCsInit) continue;
      EnterCriticalSection(&self->ghostUiaCs);
      if (self->ghostUiaPending.pending) {
        req = self->ghostUiaPending;
        self->ghostUiaPending.pending = false;
      }
      LeaveCriticalSection(&self->ghostUiaCs);
      if (!req.pending) continue;
      bool didUia = invokeAt(req.px, req.py);
      if (!didUia && req.sendWin32Fallback && req.child && IsWindow(req.child)) {
        LPARAM lp = MAKELPARAM(req.cx, req.cy);
        PostMessageW(req.child, WM_MOUSEMOVE, 0, lp);
        PostMessageW(req.child, WM_LBUTTONDOWN, MK_LBUTTON, lp);
        PostMessageW(req.child, WM_LBUTTONUP, 0, lp);
      }
    }
    if (uia) uia->Release();
    if (comOk) CoUninitialize();
    return 0;
  }

  static bool pipeWriteAll(HANDLE h, HANDLE stopEv, const void* data, DWORD len, DWORD timeoutMs = 1500) {
    if (h == INVALID_HANDLE_VALUE) return false;
    if (len == 0) return true;
    HANDLE hEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEv) return false;
    const uint8_t* ptr = static_cast<const uint8_t*>(data);
    DWORD sent = 0;
    while (sent < len) {
      if (stopEv && WaitForSingleObject(stopEv, 0) == WAIT_OBJECT_0) {
        CloseHandle(hEv);
        return false;
      }
      ResetEvent(hEv);
      OVERLAPPED ov{};
      ov.hEvent = hEv;
      DWORD chunk = 0;
      BOOL ok = WriteFile(h, ptr + sent, len - sent, &chunk, &ov);
      if (!ok) {
        DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) {
          CloseHandle(hEv);
          return false;
        }
        DWORD wr = WAIT_FAILED;
        if (stopEv) {
          HANDLE waits[2] = {stopEv, hEv};
          wr = WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
          if (wr != WAIT_OBJECT_0 + 1) {
            CancelIo(h);
            DWORD dummy = 0;
            GetOverlappedResult(h, &ov, &dummy, TRUE);
            CloseHandle(hEv);
            return false;
          }
        } else {
          wr = WaitForSingleObject(hEv, timeoutMs);
          if (wr != WAIT_OBJECT_0) {
            CancelIo(h);
            DWORD dummy = 0;
            GetOverlappedResult(h, &ov, &dummy, TRUE);
            CloseHandle(hEv);
            return false;
          }
        }
        if (!GetOverlappedResult(h, &ov, &chunk, TRUE)) {
          CloseHandle(hEv);
          return false;
        }
      }
      if (chunk == 0) {
        CloseHandle(hEv);
        return false;
      }
      sent += chunk;
    }
    CloseHandle(hEv);
    return true;
  }

  static bool pipeReadAll(HANDLE h, HANDLE stopEv, HANDLE ioEv, void* data, DWORD len) {
    if (h == INVALID_HANDLE_VALUE || !ioEv) return false;
    uint8_t* ptr = static_cast<uint8_t*>(data);
    DWORD recvd = 0;
    while (recvd < len) {
      if (stopEv && WaitForSingleObject(stopEv, 0) == WAIT_OBJECT_0) return false;
      ResetEvent(ioEv);
      OVERLAPPED ov{};
      ov.hEvent = ioEv;
      DWORD chunk = 0;
      BOOL ok = ReadFile(h, ptr + recvd, len - recvd, &chunk, &ov);
      if (!ok) {
        DWORD err = GetLastError();
        if (err != ERROR_IO_PENDING) return false;
        if (stopEv) {
          HANDLE waits[2] = {stopEv, ioEv};
          DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
          if (wr != WAIT_OBJECT_0 + 1) {
            CancelIo(h);
            DWORD dummy = 0;
            GetOverlappedResult(h, &ov, &dummy, TRUE);
            return false;
          }
        } else {
          if (WaitForSingleObject(ioEv, INFINITE) != WAIT_OBJECT_0) {
            CancelIo(h);
            DWORD dummy = 0;
            GetOverlappedResult(h, &ov, &dummy, TRUE);
            return false;
          }
        }
        if (!GetOverlappedResult(h, &ov, &chunk, TRUE)) return false;
      }
      if (chunk == 0) return false;
      recvd += chunk;
    }
    return true;
  }

  bool pipeSendPacket(
      HANDLE& h,
      uint8_t pktType,
      const void* data,
      uint32_t len,
      DWORD timeoutMs = 1500,
      bool abortOnStop = true) {
    if (len > 16u * 1024u * 1024u) return false;
    uint8_t stackBuf[512];
    std::vector<uint8_t> heapBuf;
    uint8_t* framePtr = stackBuf;
    const size_t totalLen = 5u + static_cast<size_t>(len);
    if (totalLen > sizeof(stackBuf)) {
      heapBuf.resize(totalLen);
      framePtr = heapBuf.data();
    }
    framePtr[0] = pktType;
    framePtr[1] = static_cast<uint8_t>(len & 0xFF);
    framePtr[2] = static_cast<uint8_t>((len >> 8) & 0xFF);
    framePtr[3] = static_cast<uint8_t>((len >> 16) & 0xFF);
    framePtr[4] = static_cast<uint8_t>((len >> 24) & 0xFF);
    if (len > 0 && data) {
      std::memcpy(framePtr + 5, data, len);
    }
    EnterCriticalSection(&pipeWriteCs);
    bool ok = false;
    if (h != INVALID_HANDLE_VALUE) {
      ok = pipeWriteAll(h, abortOnStop ? hStopEvent : nullptr, framePtr, static_cast<DWORD>(totalLen), timeoutMs);
    }
    LeaveCriticalSection(&pipeWriteCs);
    return ok;
  }

  static bool pipeRecvPacket(HANDLE h, HANDLE stopEv, HANDLE ioEv, uint8_t& pktType, std::vector<uint8_t>& payload) {
    if (h == INVALID_HANDLE_VALUE) return false;
    uint8_t hdr[5]{};
    if (!pipeReadAll(h, stopEv, ioEv, hdr, 5)) return false;
    pktType = hdr[0];
    uint32_t len = static_cast<uint32_t>(hdr[1]) |
                   (static_cast<uint32_t>(hdr[2]) << 8) |
                   (static_cast<uint32_t>(hdr[3]) << 16) |
                   (static_cast<uint32_t>(hdr[4]) << 24);
    if (len > 16u * 1024u * 1024u) return false;
    payload.resize(len);
    if (len > 0) {
      if (!pipeReadAll(h, stopEv, ioEv, payload.data(), len)) return false;
    }
    return true;
  }

  static bool connectNamedPipeInterruptible(HANDLE hPipe, HANDLE stopEv, HANDLE hHelperProc, DWORD timeoutMs = 5000) {
    if (hPipe == INVALID_HANDLE_VALUE) return false;
    HANDLE hEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hEv) return false;
    OVERLAPPED ov{};
    ov.hEvent = hEv;
    BOOL ok = ConnectNamedPipe(hPipe, &ov);
    if (ok) {
      CloseHandle(hEv);
      return true;
    }
    DWORD err = GetLastError();
    if (err == ERROR_PIPE_CONNECTED) {
      CloseHandle(hEv);
      return true;
    }
    if (err != ERROR_IO_PENDING) {
      CloseHandle(hEv);
      return false;
    }
    HANDLE waits[3]{};
    DWORD count = 0;
    DWORD evIndex = 0;
    if (stopEv) {
      waits[count++] = stopEv;
    }
    evIndex = count;
    waits[count++] = hEv;
    if (hHelperProc) {
      waits[count++] = hHelperProc;
    }
    DWORD wr = WaitForMultipleObjects(count, waits, FALSE, timeoutMs);
    if (wr == WAIT_OBJECT_0 + evIndex) {
      DWORD dummy = 0;
      BOOL res = GetOverlappedResult(hPipe, &ov, &dummy, TRUE);
      CloseHandle(hEv);
      return res != FALSE;
    }
    CancelIo(hPipe);
    DWORD dummy = 0;
    GetOverlappedResult(hPipe, &ov, &dummy, TRUE);
    CloseHandle(hEv);
    return false;
  }

  static void enablePrivilege(HANDLE hTok, LPCWSTR privName) {
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, privName, &luid)) return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
  }

  static DWORD findTargetInteractiveSessionId() {
    DWORD sessId = WTSGetActiveConsoleSessionId();
    if (sessId != 0xFFFFFFFFu && sessId != 0) return sessId;
    PWTS_SESSION_INFOW pInfo = nullptr;
    DWORD count = 0;
    if (WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &pInfo, &count) && pInfo) {
      DWORD found = 0;
      for (DWORD i = 0; i < count; ++i) {
        if (pInfo[i].SessionId != 0 && pInfo[i].State == WTSActive) {
          found = pInfo[i].SessionId;
          break;
        }
      }
      if (found == 0) {
        for (DWORD i = 0; i < count; ++i) {
          if (pInfo[i].SessionId != 0 && pInfo[i].State == WTSConnected) {
            found = pInfo[i].SessionId;
            break;
          }
        }
      }
      WTSFreeMemory(pInfo);
      if (found != 0) return found;
    }
    return 1;
  }

  static void enableDpiAwareness() {
    HMODULE hUser = GetModuleHandleW(L"user32.dll");
    if (hUser) {
      typedef BOOL(WINAPI * FnSetDpiCtx)(HANDLE);
      auto fnCtx = reinterpret_cast<FnSetDpiCtx>(reinterpret_cast<void*>(GetProcAddress(hUser, "SetProcessDpiAwarenessContext")));
      if (fnCtx && fnCtx(reinterpret_cast<HANDLE>(static_cast<intptr_t>(-4)))) {
        return;
      }
      typedef BOOL(WINAPI * FnSetDpiAware)();
      auto fnAware = reinterpret_cast<FnSetDpiAware>(reinterpret_cast<void*>(GetProcAddress(hUser, "SetProcessDPIAware")));
      if (fnAware) fnAware();
    }
  }

  void closePipeHandleSafe(HANDLE& h, bool isServerPipe) {
    EnterCriticalSection(&pipeWriteCs);
    if (h != INVALID_HANDLE_VALUE) {
      if (isServerPipe) DisconnectNamedPipe(h);
      CloseHandle(h);
      h = INVALID_HANDLE_VALUE;
    }
    LeaveCriticalSection(&pipeWriteCs);
  }

  static BOOL CALLBACK enumMonitorProc(HMONITOR hMon, HDC, LPRECT, LPARAM lp) {
    auto* out = reinterpret_cast<std::vector<MonitorInfo>*>(lp);
    MONITORINFOEXW mi{};
    mi.cbSize = sizeof(mi);
    if (GetMonitorInfoW(hMon, &mi)) {
      MonitorInfo info;
      info.index = static_cast<int>(out->size());
      info.name = wideToUtf8(std::wstring(mi.szDevice));
      if (info.name.empty()) info.name = "Display " + fmtInt(info.index + 1);
      info.left = mi.rcMonitor.left;
      info.top = mi.rcMonitor.top;
      info.width = mi.rcMonitor.right - mi.rcMonitor.left;
      info.height = mi.rcMonitor.bottom - mi.rcMonitor.top;
      info.primary = (mi.dwFlags & MONITORINFOF_PRIMARY) != 0;
      if (info.width > 0 && info.height > 0) {
        out->push_back(std::move(info));
      }
    }
    return TRUE;
  }

  static std::vector<MonitorInfo> enumerateMonitors() {
    std::vector<MonitorInfo> list;
    EnumDisplayMonitors(nullptr, nullptr, enumMonitorProc, reinterpret_cast<LPARAM>(&list));
    if (list.empty()) {
      int w = GetSystemMetrics(SM_CXSCREEN);
      int h = GetSystemMetrics(SM_CYSCREEN);
      if (w <= 0) w = 1920;
      if (h <= 0) h = 1080;
      list.push_back(MonitorInfo{0, "Primary Display", 0, 0, w, h, true});
    }
    return list;
  }

  static std::string serializeMonitorsJson(const std::vector<MonitorInfo>& monitors) {
    std::string out = "[";
    for (size_t i = 0; i < monitors.size(); ++i) {
      if (i > 0) out += ",";
      const auto& m = monitors[i];
      out += "{\"index\":" + fmtInt(m.index) +
             ",\"name\":\"" + jsonEscape(m.name) + "\"" +
             ",\"width\":" + fmtInt(m.width) +
             ",\"height\":" + fmtInt(m.height) +
             ",\"left\":" + fmtInt(m.left) +
             ",\"top\":" + fmtInt(m.top) +
             ",\"primary\":" + std::string(m.primary ? "true" : "false") + "}";
    }
    out += "]";
    return out;
  }

  void sendControlJson(const std::string& json) {
    if (hDirectPipeUp != INVALID_HANDLE_VALUE) {
      if (!pipeSendPacket(hDirectPipeUp, 2, json.data(), static_cast<uint32_t>(json.size()))) {
        InterlockedExchange(&pipeClosedFlag, 1);
      }
      return;
    }
    if (wsPtr && wsPtr->isConnected()) {
      wsPtr->sendText(json);
    }
  }

  void postStatus(
      const std::string& sid,
      const std::string& state,
      const std::string& detail,
      const std::string& ghostName = "",
      const std::string& displaysJson = "",
      int monIndex = -2,
      const std::string& windowsJson = "") {
    std::string json = "{\"type\":\"media_status\",\"sessionId\":\"" + jsonEscape(sid) +
        "\",\"state\":\"" + jsonEscape(state) + "\",\"detail\":\"" + jsonEscape(detail) + "\"";
    if (!ghostName.empty()) {
      json += ",\"ghostDesktop\":\"" + jsonEscape(ghostName) + "\"";
    }
    if (!displaysJson.empty()) {
      json += ",\"displays\":" + displaysJson;
    }
    if (!windowsJson.empty()) {
      json += ",\"windows\":" + windowsJson;
    }
    if (monIndex >= -1) {
      json += ",\"activeMonitorIndex\":" + fmtInt(monIndex);
    }
    json += "}";
    if (hDirectPipeUp != INVALID_HANDLE_VALUE) {
      if (!pipeSendPacket(hDirectPipeUp, 2, json.data(), static_cast<uint32_t>(json.size()))) {
        InterlockedExchange(&pipeClosedFlag, 1);
      }
      return;
    }
    if (wsPtr && wsPtr->isConnected()) {
      wsPtr->sendText(json);
    }
  }

  void start(WinHttpWsClient* ws, const JsonVal& msg) {
    stop();
    wsPtr = ws;
    activeSessionId = msg.getStr("sessionId");
    if (activeSessionId.empty()) return;

    mode = msg.getStr("mode", "interactive");
    InterlockedExchange(&targetFps, static_cast<LONG>(std::max<int64_t>(2, std::min<int64_t>(60, msg.getInt("fps", 30)))));
    InterlockedExchange(&targetMaxWidth, static_cast<LONG>(std::max<int64_t>(640, std::min<int64_t>(3840, msg.getInt("maxWidth", 1920)))));
    InterlockedExchange(&jpegQuality, static_cast<LONG>(std::max<int64_t>(30, std::min<int64_t>(95, msg.getInt("quality", 75)))));
    InterlockedExchange(&lockFps, msg.getBool("lockFps", false) ? 1L : 0L);
    InterlockedExchange(&activeMonitorIndex, static_cast<LONG>(std::max<int64_t>(-1, std::min<int64_t>(32, msg.getInt("monitorIndex", 0)))));
    InterlockedExchange(&showRemoteCursor, msg.getBool("showRemoteCursor", true) ? 1L : 0L);
    InterlockedExchange(&hasInjectedMouse, 0L);
    InterlockedExchange(&monitorStatusDirty, 0);
    LONG reqCodecId = parseCodecId(msg.getStr("codec", "jpeg"));
    InterlockedExchange(&useH264, reqCodecId);
    InterlockedExchange(&forceH264Keyframe, (reqCodecId != 0) ? 1 : 0);

    lastFrameHash = 0;
    lastHashW = 0;
    lastHashH = 0;
    lastFrameSentTick = 0;

    EnterCriticalSection(&cs);
    inputQueue.clear();
    pendingLaunches.clear();
    launchDefaultPending = (mode == "ghost");
    LeaveCriticalSection(&cs);

    InterlockedExchange(&stopFlag, 0);
    InterlockedExchange(&pipeClosedFlag, 0);
    InterlockedExchange(&forceKeyFrame, 0);
    if (hStopEvent) ResetEvent(hStopEvent);

    DWORD mySess = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &mySess);
    if (mySess == 0) {
      isSessionProxy = true;
      hThread = CreateThread(nullptr, 0, proxyThreadProc, this, 0, nullptr);
    } else {
      isSessionProxy = false;
      enableDpiAwareness();
      hThread = CreateThread(nullptr, 0, workerProc, this, 0, nullptr);
    }
    if (!hThread) {
      std::string failedSid = activeSessionId;
      isSessionProxy = false;
      activeSessionId.clear();
      postStatus(failedSid, "error", "Failed spawning media capture thread");
    }
  }

  void cleanupSessionProxyResources() {
    EnterCriticalSection(&proxyCs);
    HANDLE hProc = hHelperProc;
    hHelperProc = nullptr;
    HANDLE hJob = hHelperJob;
    hHelperJob = nullptr;
    closePipeHandleSafe(hPipeDn, true);
    closePipeHandleSafe(hPipeUp, true);
    LeaveCriticalSection(&proxyCs);

    if (hProc) {
      if (WaitForSingleObject(hProc, 200) == WAIT_TIMEOUT) {
        if (hJob && mode != "ghost") TerminateJobObject(hJob, 0);
        TerminateProcess(hProc, 0);
      }
      CloseHandle(hProc);
    }
    if (hJob) {
      if (mode != "ghost") TerminateJobObject(hJob, 0);
      CloseHandle(hJob);
    }
  }

  void stop() {
    InterlockedExchange(&stopFlag, 1);
    if (hStopEvent) SetEvent(hStopEvent);

    if (isSessionProxy) {
      const std::string stopJson = "{\"type\":\"media_stop\"}";
      pipeSendPacket(hPipeDn, 3, stopJson.data(), static_cast<uint32_t>(stopJson.size()), 300, false);

      HANDLE hProcDup = nullptr;
      HANDLE hJobDup = nullptr;
      EnterCriticalSection(&proxyCs);
      if (hHelperProc) {
        DuplicateHandle(GetCurrentProcess(), hHelperProc, GetCurrentProcess(), &hProcDup,
            SYNCHRONIZE | PROCESS_TERMINATE, FALSE, 0);
      }
      if (hHelperJob) {
        DuplicateHandle(GetCurrentProcess(), hHelperJob, GetCurrentProcess(), &hJobDup,
            JOB_OBJECT_TERMINATE, FALSE, 0);
      }
      LeaveCriticalSection(&proxyCs);

      if (hProcDup) {
        if (WaitForSingleObject(hProcDup, 1500) == WAIT_TIMEOUT) {
          if (hJobDup && mode != "ghost") TerminateJobObject(hJobDup, 0);
          TerminateProcess(hProcDup, 0);
        }
        CloseHandle(hProcDup);
      }
      if (hJobDup) {
        if (mode != "ghost") TerminateJobObject(hJobDup, 0);
        CloseHandle(hJobDup);
      }

      if (hThread) {
        WaitForSingleObject(hThread, INFINITE);
        CloseHandle(hThread);
        hThread = nullptr;
      }
      cleanupSessionProxyResources();
      isSessionProxy = false;
    } else {
      if (hThread) {
        if (WaitForSingleObject(hThread, 3000) == WAIT_TIMEOUT) {
          // Persistent Ghost apps must survive session disconnect; keep waiting cleanly without killing them.
          WaitForSingleObject(hThread, 5000);
        }
        CloseHandle(hThread);
        hThread = nullptr;
      }
      cleanupGhostDesktop();
    }
    privacyCtl.reset();
    activeSessionId.clear();
    wsPtr = nullptr;
  }

  void handleControlMessage(const JsonVal& msg, const std::string& mtype) {
    if (activeSessionId.empty()) return;

    // Intercept SAS / Ctrl+Alt+Del inside the Session 0 LocalSystem service directly
    if (mtype == "send_sas") {
      triggerSendSas();
      return;
    }
    if (mtype == "send_combo") {
      std::string combo = toLowerAscii(trimAscii(msg.getStr("combo")));
      if (combo == "ctrl_alt_del") {
        triggerSendSas();
        return;
      }
    }
    if (mtype == "media_input") {
      bool ctrl = msg.getBool("ctrl", false);
      bool alt = msg.getBool("alt", false);
      std::string key = msg.getStr("key");
      int vk = static_cast<int>(msg.getInt("keyCode", 0));
      if (ctrl && alt && (key == "Delete" || vk == 46)) {
        triggerSendSas();
        return;
      }
    }

    if (isSessionProxy) {
      if (mtype == "media_stop") {
        std::string stopSid = msg.getStr("sessionId");
        if (!stopSid.empty() && stopSid != activeSessionId) return;
        stop();
        return;
      }
      if (mtype == "set_quality") {
        LONG curQ = InterlockedCompareExchange(&jpegQuality, 0, 0);
        LONG curFps = InterlockedCompareExchange(&targetFps, 0, 0);
        LONG curMaxW = InterlockedCompareExchange(&targetMaxWidth, 0, 0);
        InterlockedExchange(&jpegQuality, static_cast<LONG>(std::max<int64_t>(30, std::min<int64_t>(95, msg.getInt("quality", curQ)))));
        InterlockedExchange(&targetFps, static_cast<LONG>(std::max<int64_t>(2, std::min<int64_t>(60, msg.getInt("fps", curFps)))));
        InterlockedExchange(&targetMaxWidth, static_cast<LONG>(std::max<int64_t>(640, std::min<int64_t>(3840, msg.getInt("maxWidth", curMaxW)))));
        if (msg.get("lockFps")) InterlockedExchange(&lockFps, msg.getBool("lockFps", false) ? 1L : 0L);
      } else if (mtype == "select_monitor") {
        int monIdx = static_cast<int>(std::max<int64_t>(-1, std::min<int64_t>(32, msg.getInt("monitorIndex", 0))));
        InterlockedExchange(&activeMonitorIndex, static_cast<LONG>(monIdx));
      } else if (mtype == "set_codec") {
        LONG cid = parseCodecId(msg.getStr("codec", "jpeg"));
        InterlockedExchange(&useH264, cid);
        InterlockedExchange(&forceH264Keyframe, 1);
      } else if (mtype == "request_keyframe") {
        InterlockedExchange(&forceKeyFrame, 1);
        InterlockedExchange(&forceH264Keyframe, 1);
      } else if (mtype == "set_cursor_options") {
        InterlockedExchange(&showRemoteCursor, msg.getBool("showRemoteCursor", true) ? 1L : 0L);
        InterlockedExchange(&forceKeyFrame, 1);
      } else if (mtype == "set_privacy_mode" || mtype == "media_annotate") {
        // Forwarded intact to Session 1 helper over hPipeDn
      }
      std::string fwd = serializeJson(msg);
      pipeSendPacket(hPipeDn, 3, fwd.data(), static_cast<uint32_t>(fwd.size()));
      return;
    }

    if (mtype == "media_stop") {
      std::string stopSid = msg.getStr("sessionId");
      if (!stopSid.empty() && stopSid != activeSessionId) return;
      if (hDirectPipeUp == INVALID_HANDLE_VALUE) {
        stop();
      } else {
        InterlockedExchange(&stopFlag, 1);
        if (hStopEvent) SetEvent(hStopEvent);
      }
      return;
    }
    if (mtype == "set_codec") {
      LONG cid = parseCodecId(msg.getStr("codec", "jpeg"));
      InterlockedExchange(&useH264, cid);
      InterlockedExchange(&forceKeyFrame, 1);
      InterlockedExchange(&forceH264Keyframe, 1);
      if (hWakeEvent) SetEvent(hWakeEvent);
      return;
    }
    if (mtype == "request_keyframe") {
      InterlockedExchange(&forceKeyFrame, 1);
      InterlockedExchange(&forceH264Keyframe, 1);
      if (hWakeEvent) SetEvent(hWakeEvent);
      return;
    }
    if (mtype == "set_cursor_options") {
      InterlockedExchange(&showRemoteCursor, msg.getBool("showRemoteCursor", true) ? 1L : 0L);
      InterlockedExchange(&forceKeyFrame, 1);
      if (hWakeEvent) SetEvent(hWakeEvent);
      return;
    }
    if (mtype == "set_privacy_mode") {
      if (mode == "ghost") return;
      bool blockIn = msg.getBool("blockInput", false);
      bool blankScr = msg.getBool("blankScreen", false);
      vitrine_privacy::HoldThemeConfig theme = vitrine_privacy::parseHoldThemeConfig(msg.get("holdTheme"));
      privacyCtl.applyState(blockIn, blankScr, theme);
      InterlockedExchange(&forceKeyFrame, 1);
      if (hWakeEvent) SetEvent(hWakeEvent);
      return;
    }
    if (mtype == "ghost_launch") {
      std::string cmd = msg.getStr("command");
      if (cmd.empty()) cmd = msg.getStr("app", "cmd.exe");
      EnterCriticalSection(&cs);
      pendingLaunches.push_back(cmd);
      LeaveCriticalSection(&cs);
      if (hWakeEvent) SetEvent(hWakeEvent);
      return;
    }
    if (mtype == "ghost_clear") {
      vitrine_ghost_apps::signalGhostClearEvent();
      InterlockedExchange(&ghostClearPending, 1L);
      if (hWakeEvent) SetEvent(hWakeEvent);
      return;
    }
    if (mtype == "media_clipboard_pull") {
      InboundMediaEvent ev;
      ev.kind = "clipboard_pull";
      EnterCriticalSection(&cs);
      if (inputQueue.size() < 256) inputQueue.push_back(std::move(ev));
      LeaveCriticalSection(&cs);
      if (mode != "ghost" && hInputEvent) SetEvent(hInputEvent);
      if (hWakeEvent) SetEvent(hWakeEvent);
      return;
    }
    if (mtype == "ghost_focus_window" || mtype == "ghost_close_window") {
      std::string winId = msg.getStr("windowId");
      if (!winId.empty()) {
        EnterCriticalSection(&cs);
        if (pendingGhostWindowActions.size() < 64) {
          pendingGhostWindowActions.push_back(GhostWindowAction{mtype, std::move(winId)});
        }
        LeaveCriticalSection(&cs);
        if (hWakeEvent) SetEvent(hWakeEvent);
      }
      return;
    }
    if (mtype == "set_quality") {
      LONG curQ = InterlockedCompareExchange(&jpegQuality, 0, 0);
      LONG curFps = InterlockedCompareExchange(&targetFps, 0, 0);
      LONG curMaxW = InterlockedCompareExchange(&targetMaxWidth, 0, 0);
      int q = static_cast<int>(msg.getInt("quality", curQ));
      int fps = static_cast<int>(msg.getInt("fps", curFps));
      int mw = static_cast<int>(msg.getInt("maxWidth", curMaxW));
      InterlockedExchange(&jpegQuality, static_cast<LONG>(std::max(30, std::min(95, q))));
      InterlockedExchange(&targetFps, static_cast<LONG>(std::max(2, std::min(60, fps))));
      InterlockedExchange(&targetMaxWidth, static_cast<LONG>(std::max(640, std::min(3840, mw))));
      if (msg.get("lockFps")) InterlockedExchange(&lockFps, msg.getBool("lockFps", false) ? 1L : 0L);
      InterlockedExchange(&forceKeyFrame, 1);
      if (hWakeEvent) SetEvent(hWakeEvent);
      return;
    }
    if (mtype == "media_annotate") {
      handleAnnotateMsg(msg);
      return;
    }
    if (mtype == "select_monitor") {
      int monIdx = static_cast<int>(std::max<int64_t>(-1, std::min<int64_t>(32, msg.getInt("monitorIndex", 0))));
      InterlockedExchange(&activeMonitorIndex, static_cast<LONG>(monIdx));
      InterlockedExchange(&monitorStatusDirty, 1);
      InterlockedExchange(&forceKeyFrame, 1);
      if (hWakeEvent) SetEvent(hWakeEvent);
      return;
    }
    if (mtype == "send_combo") {
      std::string combo = toLowerAscii(trimAscii(msg.getStr("combo")));
      if (!combo.empty()) {
        InboundMediaEvent ev;
        ev.kind = "combo";
        ev.key = std::move(combo);
        EnterCriticalSection(&cs);
        if (inputQueue.size() < 256) inputQueue.push_back(std::move(ev));
        LeaveCriticalSection(&cs);
        if (mode != "ghost" && hInputEvent) SetEvent(hInputEvent);
        if (hWakeEvent) SetEvent(hWakeEvent);
      }
      return;
    }
    if (mtype == "media_clipboard") {
      std::string txt = msg.getStr("text");
      if (!txt.empty()) {
        InboundMediaEvent ev;
        ev.kind = "clipboard";
        ev.text = std::move(txt);
        EnterCriticalSection(&cs);
        if (inputQueue.size() < 256) inputQueue.push_back(std::move(ev));
        LeaveCriticalSection(&cs);
        if (mode != "ghost" && hInputEvent) SetEvent(hInputEvent);
        if (hWakeEvent) SetEvent(hWakeEvent);
      }
      return;
    }
    if (mtype == "media_input") {
      InboundMediaEvent ev;
      ev.kind = msg.getStr("event");
      ev.hasCoords = (msg.get("x") != nullptr && msg.get("y") != nullptr);
      ev.x = static_cast<int>(msg.getInt("x", 0));
      ev.y = static_cast<int>(msg.getInt("y", 0));
      ev.button = msg.getStr("button", "left");
      ev.deltaY = static_cast<int>(msg.getInt("deltaY", 0));
      ev.key = msg.getStr("key");
      ev.vk = static_cast<int>(msg.getInt("keyCode", 0));
      ev.ctrl = msg.getBool("ctrl", false);
      ev.alt = msg.getBool("alt", false);
      ev.shift = msg.getBool("shift", false);
      ev.meta = msg.getBool("meta", false);
      ev.text = msg.getStr("text");

      bool wakeCapture = (mode == "ghost") || (ev.kind != "mouse_move");
      EnterCriticalSection(&cs);
      if (ev.kind == "mouse_move" && !inputQueue.empty() && inputQueue.back().kind == "mouse_move") {
        // Coalesce consecutive queued mouse_move samples to cut lag/jitter
        inputQueue.back().x = ev.x;
        inputQueue.back().y = ev.y;
        inputQueue.back().hasCoords = ev.hasCoords;
      } else if (inputQueue.size() < 256) {
        inputQueue.push_back(std::move(ev));
      }
      LeaveCriticalSection(&cs);
      if (mode != "ghost" && hInputEvent) SetEvent(hInputEvent);
      if (wakeCapture && hWakeEvent) SetEvent(hWakeEvent);
    }
  }

  static void ensureSoftwareSasPolicyEnabled() {
    HKEY hk = nullptr;
    DWORD disp = 0;
    if (RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System",
            0, nullptr, 0,
            KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY,
            nullptr, &hk, &disp) == ERROR_SUCCESS) {
      DWORD cur = 0;
      DWORD sz = sizeof(cur);
      DWORD ty = 0;
      LONG q = RegQueryValueExW(hk, L"SoftwareSASGeneration", nullptr, &ty, reinterpret_cast<LPBYTE>(&cur), &sz);
      if (q != ERROR_SUCCESS || ty != REG_DWORD || (cur != 1 && cur != 3)) {
        DWORD val = (q == ERROR_SUCCESS && ty == REG_DWORD && cur == 2) ? 3 : 1;
        RegSetValueExW(hk, L"SoftwareSASGeneration", 0, REG_DWORD, reinterpret_cast<const BYTE*>(&val), sizeof(val));
      }
      RegCloseKey(hk);
    }
  }

  static void triggerSendSas() {
    if (isWinProcessElevated()) {
      ensureSoftwareSasPolicyEnabled();
    }
    HMODULE hSas = LoadLibraryExW(L"sas.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!hSas) return;
    typedef VOID(WINAPI * FnSendSas)(BOOL);
    auto fn = reinterpret_cast<FnSendSas>(reinterpret_cast<void*>(GetProcAddress(hSas, "SendSAS")));
    if (fn) {
      fn(FALSE);
    }
    FreeLibrary(hSas);
  }

 private:
  void sleepInterruptible(DWORD ms) const {
    if (hStopEvent) {
      WaitForSingleObject(hStopEvent, ms);
    } else {
      Sleep(ms);
    }
  }

  // Returns true if woken early by input/control event, false on timeout or stop.
  bool waitForStopOrWake(DWORD ms) const {
    if (hStopEvent && hWakeEvent) {
      HANDLE waits[2] = {hStopEvent, hWakeEvent};
      DWORD wr = WaitForMultipleObjects(2, waits, FALSE, ms);
      return (wr == WAIT_OBJECT_0 + 1);
    }
    sleepInterruptible(ms);
    return false;
  }

  struct GhostCombinedEnumCtx {
    std::vector<HWND> renderHwnds;
    std::vector<HWND> taskbarHwnds;
  };

  static bool isGhostShellOrPopupHost(HWND hwnd, const wchar_t* cls) {
    if (_wcsicmp(cls, L"Progman") == 0 ||
        _wcsicmp(cls, L"WorkerW") == 0 ||
        _wcsicmp(cls, L"Shell_TrayWnd") == 0 ||
        _wcsicmp(cls, L"Shell_SecondaryTrayWnd") == 0 ||
        _wcsicmp(cls, L"Xaml_WindowedPopupClass") == 0 ||
        _wcsicmp(cls, L"Microsoft.UI.Content.PopupWindowSiteBridge") == 0 ||
        _wcsicmp(cls, L"Windows.UI.Core.CoreWindow") == 0) {
      return true;
    }
    wchar_t titleBuf[64]{};
    if (GetWindowTextW(hwnd, titleBuf, 63) > 0 && _wcsicmp(titleBuf, L"PopupHost") == 0) {
      return true;
    }
    return false;
  }

  static BOOL CALLBACK collectGhostAllWindowsProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<GhostCombinedEnumCtx*>(lParam);
    if (!IsWindowVisible(hwnd)) return TRUE;
    wchar_t cls[64]{};
    GetClassNameW(hwnd, cls, 64);
    if (isGhostIgnoredHelperClass(cls)) return TRUE;

    LONG_PTR exStyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    bool isPopupOrMenu = isGhostPopupOrMenuClass(cls);
    int tLen = GetWindowTextLengthW(hwnd);
    bool iconic = (IsIconic(hwnd) != FALSE);
    bool isShellOrPopupHost = isGhostShellOrPopupHost(hwnd, cls);
    bool isDialog = (_wcsicmp(cls, L"#32770") == 0);
    bool hasOwner = (GetWindow(hwnd, GW_OWNER) != nullptr);

    if (!isShellOrPopupHost &&
        (!isPopupOrMenu || isDialog) &&
        !(exStyle & WS_EX_TOOLWINDOW) &&
        (!hasOwner || isDialog) &&
        (tLen > 0 || iconic)) {
      ctx->taskbarHwnds.push_back(hwnd);
    }

    if (!iconic && _wcsicmp(cls, L"Progman") != 0 && _wcsicmp(cls, L"WorkerW") != 0) {
      if (!(exStyle & WS_EX_TOOLWINDOW) || isPopupOrMenu || tLen > 0) {
        RECT rc{};
        if (GetWindowRect(hwnd, &rc) && rc.right > rc.left && rc.bottom > rc.top) {
          ctx->renderHwnds.push_back(hwnd);
        }
      }
    }
    return TRUE;
  }

  static BOOL CALLBACK collectGhostTaskbarProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<GhostEnumCtx*>(lParam);
    if (!IsWindowVisible(hwnd)) return TRUE;
    wchar_t cls[64]{};
    GetClassNameW(hwnd, cls, 64);
    if (isGhostIgnoredHelperClass(cls)) return TRUE;
    if (isGhostPopupOrMenuClass(cls) && _wcsicmp(cls, L"#32770") != 0) return TRUE;
    LONG_PTR exStyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    if (exStyle & WS_EX_TOOLWINDOW) return TRUE;
    int tLen = GetWindowTextLengthW(hwnd);
    if (tLen <= 0 && !IsIconic(hwnd)) return TRUE;
    ctx->hwnds.push_back(hwnd);
    return TRUE;
  }

  std::string serializeGhostTaskbarWindows(const std::vector<HWND>& taskbarHwnds) const {
    std::string out = "[";
    bool first = true;
    for (HWND hw : taskbarHwnds) {
      if (!IsWindow(hw)) continue;
      wchar_t titleBuf[256]{};
      GetWindowTextW(hw, titleBuf, 255);
      std::string title = wideToUtf8(titleBuf);
      if (title.empty()) title = "Window";
      char idBuf[32]{};
      std::snprintf(idBuf, sizeof(idBuf), "0x%llX", static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(hw)));
      if (!first) out += ",";
      first = false;
      bool active = (hw == ghostActiveTopHwnd && !IsIconic(hw));
      bool minimized = (IsIconic(hw) != FALSE);
      out += "{\"id\":\"" + std::string(idBuf) + "\",\"title\":\"" + jsonEscape(title) +
             "\",\"active\":" + (active ? "true" : "false") +
             ",\"minimized\":" + (minimized ? "true" : "false") + "}";
    }
    out += "]";
    return out;
  }

  static uintptr_t parseHexWindowId(const std::string& raw) {
    if (raw.size() < 3 || raw[0] != '0' || (raw[1] != 'x' && raw[1] != 'X')) return 0;
    uintptr_t val = 0;
    for (size_t i = 2; i < raw.size(); ++i) {
      char c = raw[i];
      int d = -1;
      if (c >= '0' && c <= '9') d = c - '0';
      else if (c >= 'a' && c <= 'f') d = 10 + (c - 'a');
      else if (c >= 'A' && c <= 'F') d = 10 + (c - 'A');
      else return 0;
      val = (val << 4) | static_cast<uintptr_t>(d);
    }
    return val;
  }

  void cleanupGhostDesktop() {
    ghostFocusHwnd = nullptr;
    ghostActiveTopHwnd = nullptr;
    ghostDragging = false;
    ghostDragHwnd = nullptr;
    EnterCriticalSection(&cs);
    HANDLE jobToClose = hGhostJob;
    hGhostJob = nullptr;
    std::vector<GhostChildInfo> childrenToClose;
    childrenToClose.swap(ghostChildren);
    LeaveCriticalSection(&cs);

    // Keep persistent Ghost desktop processes alive across reconnects; only close handles.
    if (jobToClose) {
      CloseHandle(jobToClose);
    }
    for (auto& ch : childrenToClose) {
      if (ch.hProc) {
        CloseHandle(ch.hProc);
      }
    }
    if (hGhostDesk) {
      CloseDesktop(hGhostDesk);
      hGhostDesk = nullptr;
    }
    ghostDeskShortName.clear();
    ghostDeskFullName.clear();
  }

  static bool isUnsafeGhostCmd(const std::string& c) {
    if (c.size() > 260) return true;
    for (unsigned char ch : c) {
      if (ch < 0x20 || ch == 0x7F) return true;
      switch (ch) {
        case ';': case '&': case '|': case '`': case '$':
        case '<': case '>': case '!': case '{': case '}':
        case '(': case ')': case '*': case '?': case '~':
        case '\'': case '"':
          return true;
        default:
          break;
      }
    }
    if (c.find("..") != std::string::npos) return true;
    return false;
  }

  static bool endsWithAsciiInsensitive(const std::string& s, const std::string& suffix) {
    if (s.size() < suffix.size()) return false;
    std::string tail = toLowerAscii(s.substr(s.size() - suffix.size()));
    return tail == toLowerAscii(suffix);
  }

  static std::wstring sanitizeGhostAppCmd(const std::string& rawCmd) {
    std::string c = trimAscii(rawCmd);
    if (isUnsafeGhostCmd(c)) return L"";
    std::string cLow = toLowerAscii(c);
    std::wstring conhost = getSystemBinaryPath(L"conhost.exe");

    if (cLow == "powershell" || cLow == "powershell.exe") {
      return L"\"" + conhost + L"\" \"" + getSystemBinaryPath(L"WindowsPowerShell\\v1.0\\powershell.exe") + L"\"";
    }
    if (cLow == "pwsh" || cLow == "pwsh.exe") {
      return L"\"" + conhost + L"\" pwsh.exe";
    }
    if (cLow == "cmd" || cLow == "cmd.exe" || cLow.empty()) {
      return L"\"" + conhost + L"\" \"" + getSystemBinaryPath(L"cmd.exe") + L"\"";
    }
    if (cLow == "notepad" || cLow == "notepad.exe") return L"\"" + getSystemBinaryPath(L"notepad.exe") + L"\"";
    if (cLow == "taskmgr" || cLow == "taskmgr.exe") return L"\"" + getSystemBinaryPath(L"Taskmgr.exe") + L"\"";
    if (cLow == "regedit" || cLow == "regedit.exe") {
      wchar_t winDir[MAX_PATH]{};
      UINT wLen = GetWindowsDirectoryW(winDir, MAX_PATH);
      std::wstring baseWin = (wLen > 0 && wLen < MAX_PATH) ? std::wstring(winDir, wLen) : L"C:\\Windows";
      return L"\"" + joinPath(baseWin, L"regedit.exe") + L"\"";
    }
    if (cLow == "explorer" || cLow == "explorer.exe") {
      wchar_t selfExe[MAX_PATH]{};
      if (GetModuleFileNameW(nullptr, selfExe, MAX_PATH) > 0) {
        return L"\"" + std::wstring(selfExe) + L"\" --ghost-file-explorer";
      }
      wchar_t winDir[MAX_PATH]{};
      UINT wLen = GetWindowsDirectoryW(winDir, MAX_PATH);
      std::wstring baseWin = (wLen > 0 && wLen < MAX_PATH) ? std::wstring(winDir, wLen) : L"C:\\Windows";
      return L"\"" + joinPath(baseWin, L"explorer.exe") + L"\" /separate C:\\";
    }
    if (cLow == "mmc" || cLow == "mmc.exe") {
      return L"\"" + getSystemBinaryPath(L"mmc.exe") + L"\"";
    }
    if (cLow == "control" || cLow == "control.exe") {
      wchar_t selfExe[MAX_PATH]{};
      if (GetModuleFileNameW(nullptr, selfExe, MAX_PATH) > 0) {
        return L"\"" + std::wstring(selfExe) + L"\" --ghost-control-panel";
      }
      return L"\"" + getSystemBinaryPath(L"control.exe") + L"\"";
    }
    if (cLow == "msiexec" || cLow == "msiexec.exe") {
      return L"\"" + getSystemBinaryPath(L"msiexec.exe") + L"\"";
    }

    if (endsWithAsciiInsensitive(cLow, ".msc")) {
      std::wstring wTarget = utf8ToWide(c);
      if (c.find('\\') == std::string::npos && c.find('/') == std::string::npos) {
        std::wstring sysMsc = getSystemBinaryPath(wTarget.c_str());
        if (fileExists(sysMsc)) wTarget = sysMsc;
      }
      return L"\"" + getSystemBinaryPath(L"mmc.exe") + L"\" \"" + wTarget + L"\"";
    }
    if (endsWithAsciiInsensitive(cLow, ".cpl")) {
      std::wstring wTarget = utf8ToWide(c);
      if (c.find('\\') == std::string::npos && c.find('/') == std::string::npos) {
        std::wstring sysCpl = getSystemBinaryPath(wTarget.c_str());
        if (fileExists(sysCpl)) wTarget = sysCpl;
      }
      return L"\"" + getSystemBinaryPath(L"rundll32.exe") + L"\" \"" + getSystemBinaryPath(L"shell32.dll") + L"\",Control_RunDLL " + wTarget;
    }
    if (endsWithAsciiInsensitive(cLow, ".msi")) {
      return L"\"" + getSystemBinaryPath(L"msiexec.exe") + L"\" /i \"" + utf8ToWide(c) + L"\"";
    }
    if (endsWithAsciiInsensitive(cLow, ".exe")) {
      std::wstring wTarget = utf8ToWide(c);
      if (c.find('\\') == std::string::npos && c.find('/') == std::string::npos) {
        std::wstring sysExe = getSystemBinaryPath(wTarget.c_str());
        if (fileExists(sysExe)) wTarget = sysExe;
      }
      return L"\"" + wTarget + L"\"";
    }
    return L"";
  }

  static DWORD findGhostTargetSessionId() {
    PWTS_SESSION_INFOW pInfo = nullptr;
    DWORD count = 0;
    if (WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &pInfo, &count) && pInfo) {
      DWORD foundAnchorSess = 0;
      for (DWORD i = 0; i < count; ++i) {
        DWORD sid = pInfo[i].SessionId;
        if (sid == 0) continue;
        if (pInfo[i].State == WTSDown || pInfo[i].State == WTSInit) continue;
        if (vitrine_ghost_apps::hasGhostAnchorInSession(sid)) {
          foundAnchorSess = sid;
          break;
        }
      }
      WTSFreeMemory(pInfo);
      if (foundAnchorSess != 0) return foundAnchorSess;
    }
    DWORD consoleSess = WTSGetActiveConsoleSessionId();
    if (consoleSess != 0xFFFFFFFFu && consoleSess != 0) return consoleSess;
    return findTargetInteractiveSessionId();
  }

  void launchGhostApp(const std::string& cmd) {
    if (ghostDeskFullName.empty() || InterlockedCompareExchange(&stopFlag, 0, 0) != 0) return;
    if (mode == "ghost") {
      wchar_t selfExe[MAX_PATH]{};
      if (GetModuleFileNameW(nullptr, selfExe, MAX_PATH) > 0) {
        vitrine_ghost_apps::ensureGhostAnchorRunning(selfExe);
      }
    }
    std::wstring wCmd = sanitizeGhostAppCmd(cmd);
    if (wCmd.empty()) return;
    std::vector<wchar_t> cmdBuf(wCmd.begin(), wCmd.end());
    cmdBuf.push_back(L'\0');

    wchar_t sysDir[MAX_PATH]{};
    UINT sysLen = GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring sysDirStr = (sysLen > 0 && sysLen < MAX_PATH) ? std::wstring(sysDir, sysLen) : L"C:\\Windows\\System32";

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.lpDesktop = const_cast<LPWSTR>(ghostDeskFullName.c_str());
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;
    PROCESS_INFORMATION pi{};
    DWORD baseFlags = CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP;
    BOOL ok = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, baseFlags | CREATE_BREAKAWAY_FROM_JOB, nullptr, sysDirStr.c_str(), &si, &pi);
    if (!ok && GetLastError() == ERROR_ACCESS_DENIED) {
      ok = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, baseFlags, nullptr, sysDirStr.c_str(), &si, &pi);
    }
    if (ok) {
      CloseHandle(pi.hThread);
      CloseHandle(pi.hProcess);
    }
  }

  struct GhostEnumCtx {
    std::vector<HWND> hwnds;
  };

  static bool isGhostPopupOrMenuClass(const wchar_t* cls) {
    return _wcsicmp(cls, L"#32768") == 0 ||
           _wcsicmp(cls, L"ComboLBox") == 0 ||
           _wcsicmp(cls, L"ListBox") == 0 ||
           _wcsicmp(cls, L"#32770") == 0;
  }

  static bool isGhostIgnoredHelperClass(const wchar_t* cls) {
    return _wcsicmp(cls, L"IME") == 0 ||
           _wcsicmp(cls, L"MSCTFIME UI") == 0 ||
           _wcsicmp(cls, L"CiceroUIWndFrame") == 0;
  }

  static BOOL CALLBACK collectGhostWindowProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<GhostEnumCtx*>(lParam);
    if (!IsWindowVisible(hwnd) || IsIconic(hwnd)) return TRUE;
    wchar_t cls[64]{};
    GetClassNameW(hwnd, cls, 64);
    if (isGhostIgnoredHelperClass(cls)) return TRUE;

    LONG_PTR exStyle = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
    if (exStyle & WS_EX_TOOLWINDOW) {
      if (!isGhostPopupOrMenuClass(cls) && GetWindowTextLengthW(hwnd) <= 0) {
        return TRUE;
      }
    }
    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) return TRUE;
    if (rc.right <= rc.left || rc.bottom <= rc.top) return TRUE;
    ctx->hwnds.push_back(hwnd);
    return TRUE;
  }

  static bool isExtendedVirtualKey(int vk) {
    switch (vk) {
      case VK_INSERT: case VK_DELETE: case VK_HOME: case VK_END:
      case VK_PRIOR: case VK_NEXT: case VK_LEFT: case VK_RIGHT:
      case VK_UP: case VK_DOWN: case VK_LWIN: case VK_RWIN:
      case VK_APPS: case VK_SNAPSHOT: case VK_RCONTROL: case VK_RMENU:
      case VK_DIVIDE: case VK_NUMLOCK:
        return true;
      default:
        return false;
    }
  }

  static int resolveVirtualKey(const InboundMediaEvent& ev) {
    const std::string& k = ev.key;
    if (k == "Enter") return VK_RETURN;
    if (k == "Backspace") return VK_BACK;
    if (k == "Tab") return VK_TAB;
    if (k == "Escape" || k == "Esc") return VK_ESCAPE;
    if (k == " " || k == "Space" || k == "Spacebar") return VK_SPACE;
    if (k == "ArrowUp" || k == "Up") return VK_UP;
    if (k == "ArrowDown" || k == "Down") return VK_DOWN;
    if (k == "ArrowLeft" || k == "Left") return VK_LEFT;
    if (k == "ArrowRight" || k == "Right") return VK_RIGHT;
    if (k == "Insert") return VK_INSERT;
    if (k == "Delete" || k == "Del") return VK_DELETE;
    if (k == "Home") return VK_HOME;
    if (k == "End") return VK_END;
    if (k == "PageUp") return VK_PRIOR;
    if (k == "PageDown") return VK_NEXT;
    if (k == "CapsLock") return VK_CAPITAL;
    if (k == "NumLock") return VK_NUMLOCK;
    if (k == "ScrollLock") return VK_SCROLL;
    if (k == "PrintScreen") return VK_SNAPSHOT;
    if (k == "Pause") return VK_PAUSE;
    if (k == "ContextMenu") return VK_APPS;
    if (k == "Control" || k == "ControlLeft") return VK_LCONTROL;
    if (k == "ControlRight") return VK_RCONTROL;
    if (k == "Alt" || k == "Menu" || k == "AltLeft") return VK_LMENU;
    if (k == "AltRight") return VK_RMENU;
    if (k == "Shift" || k == "ShiftLeft") return VK_LSHIFT;
    if (k == "ShiftRight") return VK_RSHIFT;
    if (k == "Meta" || k == "OS" || k == "Super" || k == "Win" || k == "MetaLeft") return VK_LWIN;
    if (k == "MetaRight") return VK_RWIN;
    if (k.size() >= 2 && (k[0] == 'F' || k[0] == 'f')) {
      bool allDigits = true;
      for (size_t i = 1; i < k.size(); ++i) {
        if (k[i] < '0' || k[i] > '9') { allDigits = false; break; }
      }
      if (allDigits) {
        int fn = atoi(k.c_str() + 1);
        if (fn >= 1 && fn <= 24) return VK_F1 + (fn - 1);
      }
    }
    if (!k.empty()) {
      std::wstring wk = utf8ToWide(k);
      if (wk.size() == 1) {
        SHORT vkScan = VkKeyScanW(wk[0]);
        if (vkScan != -1) return vkScan & 0xFF;
      }
    }
    if (ev.vk > 6 && ev.vk < 255 && ev.vk != 0xE7 /* VK_PACKET */) return ev.vk;
    return 0;
  }

  static void sendInteractiveKeyChord(const WORD* vks, size_t count) {
    if (!vks || count == 0 || count > 8) return;
    std::vector<INPUT> seq;
    seq.reserve(count * 2);
    for (size_t i = 0; i < count; ++i) {
      INPUT inp{};
      inp.type = INPUT_KEYBOARD;
      inp.ki.wVk = vks[i];
      inp.ki.wScan = static_cast<WORD>(MapVirtualKeyW(vks[i], MAPVK_VK_TO_VSC));
      inp.ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
      if (isExtendedVirtualKey(vks[i])) inp.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
      seq.push_back(inp);
    }
    for (size_t i = count; i > 0; --i) {
      INPUT inp{};
      inp.type = INPUT_KEYBOARD;
      WORD vk = vks[i - 1];
      inp.ki.wVk = vk;
      inp.ki.wScan = static_cast<WORD>(MapVirtualKeyW(vk, MAPVK_VK_TO_VSC));
      inp.ki.dwFlags = KEYEVENTF_KEYUP | (isExtendedVirtualKey(vk) ? KEYEVENTF_EXTENDEDKEY : 0);
      inp.ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
      seq.push_back(inp);
    }
    SendInput(static_cast<UINT>(seq.size()), seq.data(), sizeof(INPUT));
  }

  static void sendInteractiveVkTap(WORD vk) {
    INPUT inps[2]{};
    WORD sc = static_cast<WORD>(MapVirtualKeyW(vk, MAPVK_VK_TO_VSC));
    DWORD ext = isExtendedVirtualKey(vk) ? KEYEVENTF_EXTENDEDKEY : 0;
    inps[0].type = INPUT_KEYBOARD;
    inps[0].ki.wVk = vk;
    inps[0].ki.wScan = sc;
    inps[0].ki.dwFlags = ext;
    inps[0].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
    inps[1].type = INPUT_KEYBOARD;
    inps[1].ki.wVk = vk;
    inps[1].ki.wScan = sc;
    inps[1].ki.dwFlags = KEYEVENTF_KEYUP | ext;
    inps[1].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
    SendInput(2, inps, sizeof(INPUT));
  }

  void applyInteractiveInput(
      const InboundMediaEvent& ev,
      int outW,
      int outH,
      int srcLeft,
      int srcTop,
      int srcW,
      int srcH) {
    if (ev.kind == "clipboard" && !ev.text.empty()) {
      setWinClipboardUtf8(ev.text);
      return;
    }
    if (ev.kind == "clipboard_pull") {
      std::string clip = getWinClipboardUtf8();
      sendControlJson(
          "{\"type\":\"media_clipboard\",\"sessionId\":\"" + jsonEscape(activeSessionId) +
          "\",\"explicitPull\":true,\"text\":\"" + jsonEscape(clip) + "\"}");
      return;
    }
    if (ev.kind == "combo") {
      if (ev.key == "alt_tab") {
        const WORD k[] = {VK_MENU, VK_TAB};
        sendInteractiveKeyChord(k, 2);
      } else if (ev.key == "alt_f4") {
        const WORD k[] = {VK_MENU, VK_F4};
        sendInteractiveKeyChord(k, 2);
      } else if (ev.key == "win") {
        const WORD k[] = {VK_LWIN};
        sendInteractiveKeyChord(k, 1);
      } else if (ev.key == "ctrl_shift_esc") {
        const WORD k[] = {VK_CONTROL, VK_SHIFT, VK_ESCAPE};
        sendInteractiveKeyChord(k, 3);
      } else if (ev.key == "print_screen") {
        const WORD k[] = {VK_SNAPSHOT};
        sendInteractiveKeyChord(k, 1);
      }
      return;
    }

    if (outW <= 0 || outH <= 0 || srcW <= 0 || srcH <= 0) return;

    auto mapFrameToVirtualDesk = [&](int fx, int fy, LONG& outDx, LONG& outDy) {
      int cx = std::max(0, std::min(outW - 1, fx));
      int cy = std::max(0, std::min(outH - 1, fy));
      int absX = srcLeft + static_cast<int>(std::llround(
          (static_cast<double>(cx) / static_cast<double>(std::max(1, outW - 1))) *
          static_cast<double>(std::max(1, srcW - 1))));
      int absY = srcTop + static_cast<int>(std::llround(
          (static_cast<double>(cy) / static_cast<double>(std::max(1, outH - 1))) *
          static_cast<double>(std::max(1, srcH - 1))));

      InterlockedExchange(&lastInjectedScrX, static_cast<LONG>(absX));
      InterlockedExchange(&lastInjectedScrY, static_cast<LONG>(absY));
      InterlockedExchange(&hasInjectedMouse, 1L);

      int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
      int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
      int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
      int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
      if (vw <= 1 || vh <= 1) {
        vx = 0;
        vy = 0;
        vw = std::max(1, GetSystemMetrics(SM_CXSCREEN));
        vh = std::max(1, GetSystemMetrics(SM_CYSCREEN));
      }
      int64_t relX = std::max<int64_t>(0, std::min<int64_t>(vw - 1, static_cast<int64_t>(absX) - vx));
      int64_t relY = std::max<int64_t>(0, std::min<int64_t>(vh - 1, static_cast<int64_t>(absY) - vy));
      outDx = static_cast<LONG>((relX * 65535 + (vw / 2)) / std::max(1, vw - 1));
      outDy = static_cast<LONG>((relY * 65535 + (vh / 2)) / std::max(1, vh - 1));
    };

    if (ev.kind == "mouse_move" || ev.kind == "mouse_down" || ev.kind == "mouse_up") {
      INPUT inp{};
      inp.type = INPUT_MOUSE;
      mapFrameToVirtualDesk(ev.x, ev.y, inp.mi.dx, inp.mi.dy);
      DWORD flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
      if (ev.kind == "mouse_down") {
        if (ev.button == "right") flags |= MOUSEEVENTF_RIGHTDOWN;
        else if (ev.button == "middle") flags |= MOUSEEVENTF_MIDDLEDOWN;
        else flags |= MOUSEEVENTF_LEFTDOWN;
      } else if (ev.kind == "mouse_up") {
        if (ev.button == "right") flags |= MOUSEEVENTF_RIGHTUP;
        else if (ev.button == "middle") flags |= MOUSEEVENTF_MIDDLEUP;
        else flags |= MOUSEEVENTF_LEFTUP;
      }
      inp.mi.dwFlags = flags;
      inp.mi.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
      SendInput(1, &inp, sizeof(INPUT));
      return;
    }

    if (ev.kind == "mouse_wheel") {
      INPUT inp{};
      inp.type = INPUT_MOUSE;
      DWORD flags = MOUSEEVENTF_WHEEL;
      if (ev.hasCoords) {
        mapFrameToVirtualDesk(ev.x, ev.y, inp.mi.dx, inp.mi.dy);
        flags |= MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK;
      }
      inp.mi.dwFlags = flags;
      inp.mi.mouseData = static_cast<DWORD>(ev.deltaY < 0 ? WHEEL_DELTA : -WHEEL_DELTA);
      inp.mi.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
      SendInput(1, &inp, sizeof(INPUT));
      return;
    }

    if (ev.kind == "text_input" && !ev.text.empty()) {
      // Ensure no lingering modifier (e.g. Ctrl from Ctrl+V auto-type) mangles typed characters
      const WORD relMods[] = { VK_LCONTROL, VK_RCONTROL, VK_LMENU, VK_RMENU, VK_LWIN };
      for (WORD mvk : relMods) {
        if ((GetAsyncKeyState(mvk) & 0x8000) != 0) {
          INPUT mu{};
          mu.type = INPUT_KEYBOARD;
          mu.ki.wVk = mvk;
          mu.ki.wScan = static_cast<WORD>(MapVirtualKeyW(mvk, MAPVK_VK_TO_VSC));
          mu.ki.dwFlags = KEYEVENTF_KEYUP | (isExtendedVirtualKey(mvk) ? KEYEVENTF_EXTENDEDKEY : 0);
          mu.ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
          SendInput(1, &mu, sizeof(INPUT));
        }
      }
      std::wstring w = utf8ToWide(ev.text);
      HWND fg = GetForegroundWindow();
      DWORD fgTid = fg ? GetWindowThreadProcessId(fg, nullptr) : 0;
      HKL hkl = GetKeyboardLayout(fgTid);
      if (!hkl) hkl = GetKeyboardLayout(0);
      bool capsOn = (GetKeyState(VK_CAPITAL) & 1) != 0;
      for (size_t i = 0; i < w.size(); ++i) {
        if (InterlockedCompareExchange(&stopFlag, 0, 0) != 0) break;
        wchar_t ch = w[i];
        if (ch == L'\r') {
          if (i + 1 < w.size() && w[i + 1] == L'\n') ++i;
          sendInteractiveVkTap(VK_RETURN);
          sleepInterruptible(10);
          continue;
        }
        if (ch == L'\n') {
          sendInteractiveVkTap(VK_RETURN);
          sleepInterruptible(10);
          continue;
        }
        if (ch == L'\t') {
          sendInteractiveVkTap(VK_TAB);
          sleepInterruptible(4);
          continue;
        }
        SHORT vks = VkKeyScanExW(ch, hkl);
        if (vks != -1) {
          WORD vk = static_cast<WORD>(vks & 0xFF);
          BYTE mods = static_cast<BYTE>((vks >> 8) & 0xFF);
          if (vk != 0 && vk != VK_PACKET && (mods & ~0x01) == 0) {
            WORD sc = static_cast<WORD>(MapVirtualKeyExW(vk, MAPVK_VK_TO_VSC, hkl));
            BYTE ks[256]{};
            if (mods & 0x01) ks[VK_SHIFT] = 0x80;
            wchar_t checkBuf[4]{};
            int tr = ToUnicodeEx(vk, sc, ks, checkBuf, 4, 0x04, hkl);
            if (tr == 1 && checkBuf[0] == ch) {
              bool shiftAlreadyDown = (GetAsyncKeyState(VK_SHIFT) & 0x8000) != 0;
              bool needShift = (mods & 0x01) != 0;
              if (capsOn && vk >= 'A' && vk <= 'Z') needShift = !needShift;
              bool pressShift = needShift && !shiftAlreadyDown;
              INPUT seq[4]{};
              UINT n = 0;
              WORD lshiftSc = pressShift ? static_cast<WORD>(MapVirtualKeyExW(VK_LSHIFT, MAPVK_VK_TO_VSC, hkl)) : 0;
              DWORD ext = isExtendedVirtualKey(vk) ? KEYEVENTF_EXTENDEDKEY : 0;
              if (pressShift) {
                seq[n].type = INPUT_KEYBOARD;
                seq[n].ki.wVk = VK_LSHIFT;
                seq[n].ki.wScan = lshiftSc;
                seq[n].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
                ++n;
              }
              seq[n].type = INPUT_KEYBOARD;
              seq[n].ki.wVk = vk;
              seq[n].ki.wScan = sc;
              seq[n].ki.dwFlags = ext;
              seq[n].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
              ++n;
              seq[n].type = INPUT_KEYBOARD;
              seq[n].ki.wVk = vk;
              seq[n].ki.wScan = sc;
              seq[n].ki.dwFlags = KEYEVENTF_KEYUP | ext;
              seq[n].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
              ++n;
              if (pressShift) {
                seq[n].type = INPUT_KEYBOARD;
                seq[n].ki.wVk = VK_LSHIFT;
                seq[n].ki.wScan = lshiftSc;
                seq[n].ki.dwFlags = KEYEVENTF_KEYUP;
                seq[n].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
                ++n;
              }
              SendInput(n, seq, sizeof(INPUT));
              sleepInterruptible(w.size() > 512 ? 1 : 2);
              continue;
            }
          }
        }
        INPUT inps[2]{};
        inps[0].type = INPUT_KEYBOARD;
        inps[0].ki.wScan = ch;
        inps[0].ki.dwFlags = KEYEVENTF_UNICODE;
        inps[0].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
        inps[1].type = INPUT_KEYBOARD;
        inps[1].ki.wScan = ch;
        inps[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        inps[1].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
        SendInput(2, inps, sizeof(INPUT));
        sleepInterruptible(12);
      }
      return;
    }

    if (ev.kind == "key_tap") {
      // Preserve any already-held modifier state while pressing only requested modifiers not currently down
      std::vector<WORD> pressedMods;
      auto ensureMod = [&](bool want, int queryVk, WORD pressVk) {
        if (want && (GetAsyncKeyState(queryVk) & 0x8000) == 0) {
          INPUT m{};
          m.type = INPUT_KEYBOARD;
          m.ki.wVk = pressVk;
          m.ki.wScan = static_cast<WORD>(MapVirtualKeyW(pressVk, MAPVK_VK_TO_VSC));
          if (isExtendedVirtualKey(pressVk)) m.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
          m.ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
          SendInput(1, &m, sizeof(INPUT));
          pressedMods.push_back(pressVk);
        }
      };
      ensureMod(ev.ctrl, VK_CONTROL, VK_LCONTROL);
      ensureMod(ev.alt, VK_MENU, VK_LMENU);
      ensureMod(ev.shift, VK_SHIFT, VK_LSHIFT);
      ensureMod(ev.meta, VK_LWIN, VK_LWIN);

      int vk = resolveVirtualKey(ev);
      if (vk > 0) {
        sendInteractiveVkTap(static_cast<WORD>(vk));
      } else if (!ev.ctrl && !ev.alt && !ev.meta) {
        std::wstring wk = utf8ToWide(ev.key);
        if (wk.size() == 1 && wk[0] >= 0x20) {
          INPUT inps[2]{};
          inps[0].type = INPUT_KEYBOARD;
          inps[0].ki.wScan = wk[0];
          inps[0].ki.dwFlags = KEYEVENTF_UNICODE;
          inps[0].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
          inps[1].type = INPUT_KEYBOARD;
          inps[1].ki.wScan = wk[0];
          inps[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
          inps[1].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
          SendInput(2, inps, sizeof(INPUT));
        }
      }

      for (size_t i = pressedMods.size(); i > 0; --i) {
        WORD modVk = pressedMods[i - 1];
        INPUT m{};
        m.type = INPUT_KEYBOARD;
        m.ki.wVk = modVk;
        m.ki.wScan = static_cast<WORD>(MapVirtualKeyW(modVk, MAPVK_VK_TO_VSC));
        m.ki.dwFlags = KEYEVENTF_KEYUP | (isExtendedVirtualKey(modVk) ? KEYEVENTF_EXTENDEDKEY : 0);
        m.ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
        SendInput(1, &m, sizeof(INPUT));
      }
      return;
    }

    if (ev.kind == "key_down" || ev.kind == "key_up") {
      int vk = resolveVirtualKey(ev);
      if (vk <= 0) {
        if (ev.kind == "key_down" && !ev.ctrl && !ev.alt) {
          std::wstring wk = utf8ToWide(ev.key);
          if (wk.size() == 1 && wk[0] >= 0x20) {
            INPUT inps[2]{};
            inps[0].type = INPUT_KEYBOARD;
            inps[0].ki.wScan = wk[0];
            inps[0].ki.dwFlags = KEYEVENTF_UNICODE;
            inps[0].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
            inps[1].type = INPUT_KEYBOARD;
            inps[1].ki.wScan = wk[0];
            inps[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
            inps[1].ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
            SendInput(2, inps, sizeof(INPUT));
          }
        }
        return;
      }
      INPUT inp{};
      inp.type = INPUT_KEYBOARD;
      inp.ki.wVk = static_cast<WORD>(vk);
      inp.ki.wScan = static_cast<WORD>(MapVirtualKeyW(static_cast<UINT>(vk), MAPVK_VK_TO_VSC));
      inp.ki.dwFlags = (ev.kind == "key_up") ? KEYEVENTF_KEYUP : 0;
      if (isExtendedVirtualKey(vk)) {
        inp.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
      }
      inp.ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
      SendInput(1, &inp, sizeof(INPUT));
    }
  }

  static HWND resolveDeepestChildAtPoint(HWND topHwnd, POINT screenPt) {
    HWND cur = topHwnd;
    for (int depth = 0; depth < 32 && cur; ++depth) {
      POINT cpt = screenPt;
      ScreenToClient(cur, &cpt);
      HWND next = RealChildWindowFromPoint(cur, cpt);
      if (next && next != cur) {
        LONG_PTR ex = GetWindowLongPtrW(next, GWL_EXSTYLE);
        if (ex & WS_EX_TRANSPARENT) {
          next = nullptr;
        } else {
          DWORD_PTR ht = HTCLIENT;
          SendMessageTimeoutW(next, WM_NCHITTEST, 0, MAKELPARAM(screenPt.x, screenPt.y), SMTO_ABORTIFHUNG, 40, &ht);
          if (static_cast<LRESULT>(ht) == HTTRANSPARENT) next = nullptr;
        }
      }
      if (!next || next == cur || !IsWindowVisible(next) || !IsWindowEnabled(next)) {
        HWND fallback = ChildWindowFromPointEx(cur, cpt, CWP_SKIPINVISIBLE | CWP_SKIPDISABLED | CWP_SKIPTRANSPARENT);
        if (fallback && fallback != cur) {
          next = fallback;
        } else {
          break;
        }
      }
      if (!next || next == cur) break;
      cur = next;
    }
    return cur ? cur : topHwnd;
  }

  void activateGhostWindowAndFocus(HWND topHwnd, HWND focusChild) {
    if (!topHwnd || !IsWindow(topHwnd)) return;
    DWORD myTid = GetCurrentThreadId();
    DWORD targetTid = GetWindowThreadProcessId(focusChild ? focusChild : topHwnd, nullptr);
    bool attached = (targetTid != 0 && targetTid != myTid && AttachThreadInput(myTid, targetTid, TRUE) != FALSE);
    if (topHwnd != ghostActiveTopHwnd) {
      if (ghostActiveTopHwnd && IsWindow(ghostActiveTopHwnd)) {
        PostMessageW(ghostActiveTopHwnd, WM_ACTIVATE, WA_INACTIVE, reinterpret_cast<LPARAM>(topHwnd));
      }
      PostMessageW(topHwnd, WM_ACTIVATE, WA_ACTIVE, reinterpret_cast<LPARAM>(ghostActiveTopHwnd));
      BringWindowToTop(topHwnd);
      SetForegroundWindow(topHwnd);
      ghostActiveTopHwnd = topHwnd;
    }
    if (focusChild && IsWindow(focusChild)) {
      SetFocus(focusChild);
      ghostFocusHwnd = focusChild;
    } else {
      ghostFocusHwnd = topHwnd;
    }
    if (attached) {
      AttachThreadInput(myTid, targetTid, FALSE);
    }
  }

  static void getGhostVisibleFrameRect(HWND hw, RECT& outWrc, RECT& outVisRc) {
    GetWindowRect(hw, &outWrc);
    outVisRc = outWrc;
    if (!hw || !IsWindow(hw)) return;
    using FnDwmGetAttr = HRESULT (WINAPI *)(HWND, DWORD, PVOID, DWORD);
    static FnDwmGetAttr s_dwmGetAttr = []() -> FnDwmGetAttr {
      HMODULE hDwm = LoadLibraryW(L"dwmapi.dll");
      if (!hDwm) return nullptr;
      return reinterpret_cast<FnDwmGetAttr>(reinterpret_cast<void*>(GetProcAddress(hDwm, "DwmGetWindowAttribute")));
    }();
    if (!s_dwmGetAttr) return;
    RECT ext{};
    // DWMWA_EXTENDED_FRAME_BOUNDS == 9
    if (SUCCEEDED(s_dwmGetAttr(hw, 9, &ext, sizeof(ext))) && ext.right > ext.left && ext.bottom > ext.top) {
      int cropL = ext.left - outWrc.left;
      int cropT = ext.top - outWrc.top;
      int cropR = outWrc.right - ext.right;
      int cropB = outWrc.bottom - ext.bottom;
      if (cropL >= 0 && cropL <= 24 && cropT >= 0 && cropT <= 24 &&
          cropR >= 0 && cropR <= 24 && cropB >= 0 && cropB <= 24) {
        outVisRc = ext;
      }
    }
  }

  static int findGhostMenuItemAtPoint(HWND menuHwnd, POINT screenPt, HMENU& outMenu) {
    outMenu = nullptr;
    if (!menuHwnd || !IsWindow(menuHwnd)) return -1;
    // MN_GETHMENU == 0x01E1
    DWORD_PTR hMenuRes = 0;
    if (SendMessageTimeoutW(menuHwnd, 0x01E1, 0, 0, SMTO_ABORTIFHUNG, 50, &hMenuRes) && hMenuRes) {
      HMENU hMenu = reinterpret_cast<HMENU>(hMenuRes);
      outMenu = hMenu;
      int count = GetMenuItemCount(hMenu);
      if (count > 0 && count <= 256) {
        for (int i = 0; i < count; ++i) {
          RECT irc{};
          if (GetMenuItemRect(nullptr, hMenu, static_cast<UINT>(i), &irc) &&
              irc.right > irc.left && irc.bottom > irc.top && PtInRect(&irc, screenPt)) {
            return i;
          }
        }
        // Fallback when GetMenuItemRect returns zeros after repositioning an inactive-desktop menu
        RECT mrc{};
        if (GetWindowRect(menuHwnd, &mrc) && mrc.bottom > mrc.top + 6) {
          int relY = screenPt.y - (mrc.top + 3);
          int innerH = std::max(1, static_cast<int>((mrc.bottom - mrc.top) - 6));
          if (relY >= 0 && relY < innerH) {
            int idx = (relY * count) / innerH;
            return std::max(0, std::min(count - 1, idx));
          }
        }
      }
    }
    return -1;
  }

  static bool isGhostUiaCandidateClass(const wchar_t* cls) {
    if (!cls || !cls[0]) return false;
    return _wcsicmp(cls, L"DesktopWindowXamlSource") == 0 ||
           _wcsicmp(cls, L"Windows.UI.Input.InputSite.WindowClass") == 0 ||
           _wcsicmp(cls, L"Windows.UI.Composition.DesktopWindowContentBridge") == 0 ||
           _wcsicmp(cls, L"DirectUIHWND") == 0 ||
           _wcsicmp(cls, L"ApplicationFrameWindow") == 0 ||
           _wcsicmp(cls, L"TaskManagerWindow") == 0 ||
           _wcsicmp(cls, L"Notepad") == 0 ||
           _wcsicmp(cls, L"CabinetWClass") == 0;
  }

  bool tryGhostUiaInvokeAtPoint(int px, int py) {
    if (!ghostUia) return false;
    POINT pt{ px, py };
    IUIAutomationElement* elem = nullptr;
    if (FAILED(ghostUia->ElementFromPoint(pt, &elem)) || !elem) return false;

    CONTROLTYPEID ctype = 0;
    if (SUCCEEDED(elem->get_CurrentControlType(&ctype))) {
      // Leave Edit / Document clicks to native Win32 focus & caret handling
      if (ctype == UIA_EditControlTypeId || ctype == UIA_DocumentControlTypeId) {
        elem->Release();
        return false;
      }
    }

    IUIAutomationTreeWalker* walker = nullptr;
    ghostUia->get_ControlViewWalker(&walker);

    bool handled = false;
    IUIAutomationElement* cur = elem;
    cur->AddRef();
    for (int depth = 0; depth < 4 && cur && !handled; ++depth) {
      CONTROLTYPEID curType = 0;
      cur->get_CurrentControlType(&curType);
      if (curType == UIA_EditControlTypeId || curType == UIA_DocumentControlTypeId) {
        break;
      }

      IUIAutomationExpandCollapsePattern* ec = nullptr;
      if (SUCCEEDED(cur->GetCurrentPatternAs(UIA_ExpandCollapsePatternId, IID_IUIAutomationExpandCollapsePattern, reinterpret_cast<void**>(&ec))) && ec) {
        ExpandCollapseState st = ExpandCollapseState_Collapsed;
        if (SUCCEEDED(ec->get_CurrentExpandCollapseState(&st))) {
          if (st == ExpandCollapseState_Collapsed || st == ExpandCollapseState_PartiallyExpanded) {
            handled = SUCCEEDED(ec->Expand());
          } else if (st == ExpandCollapseState_Expanded) {
            handled = SUCCEEDED(ec->Collapse());
          }
        }
        ec->Release();
        if (handled) break;
      }

      IUIAutomationInvokePattern* inv = nullptr;
      if (SUCCEEDED(cur->GetCurrentPatternAs(UIA_InvokePatternId, IID_IUIAutomationInvokePattern, reinterpret_cast<void**>(&inv))) && inv) {
        handled = SUCCEEDED(inv->Invoke());
        inv->Release();
        if (handled) break;
      }

      IUIAutomationSelectionItemPattern* sel = nullptr;
      if (SUCCEEDED(cur->GetCurrentPatternAs(UIA_SelectionItemPatternId, IID_IUIAutomationSelectionItemPattern, reinterpret_cast<void**>(&sel))) && sel) {
        if (curType == UIA_TabItemControlTypeId || curType == UIA_ListItemControlTypeId || curType == UIA_TreeItemControlTypeId) {
          handled = SUCCEEDED(sel->Select());
        }
        sel->Release();
        if (handled) break;
      }

      IUIAutomationTogglePattern* tog = nullptr;
      if (SUCCEEDED(cur->GetCurrentPatternAs(UIA_TogglePatternId, IID_IUIAutomationTogglePattern, reinterpret_cast<void**>(&tog))) && tog) {
        handled = SUCCEEDED(tog->Toggle());
        tog->Release();
        if (handled) break;
      }

      if (!walker) break;
      IUIAutomationElement* parent = nullptr;
      if (FAILED(walker->GetParentElement(cur, &parent)) || !parent) break;
      cur->Release();
      cur = parent;
    }

    if (cur) cur->Release();
    if (walker) walker->Release();
    elem->Release();
    return handled;
  }

  static bool isGhostMultilineEditControl(HWND hw) {
    if (!hw || !IsWindow(hw)) return false;
    wchar_t cls[64]{};
    GetClassNameW(hw, cls, 64);
    if (_wcsicmp(cls, L"Edit") == 0 || _wcsnicmp(cls, L"RichEdit", 8) == 0) {
      LONG_PTR st = GetWindowLongPtrW(hw, GWL_STYLE);
      return (st & ES_MULTILINE) != 0;
    }
    return false;
  }

  void applyGhostInput(
      const InboundMediaEvent& ev,
      const std::vector<HWND>& hwnds,
      int outW,
      int outH,
      int canvasW,
      int canvasH) {
    if (ev.kind == "clipboard" && !ev.text.empty()) {
      setWinClipboardUtf8(ev.text);
      return;
    }
    if (ev.kind == "clipboard_pull") {
      std::string clip = getWinClipboardUtf8();
      sendControlJson(
          "{\"type\":\"media_clipboard\",\"sessionId\":\"" + jsonEscape(activeSessionId) +
          "\",\"explicitPull\":true,\"text\":\"" + jsonEscape(clip) + "\"}");
      return;
    }

    int px = (outW > 0 && canvasW > 0) ? (ev.x * canvasW) / outW : ev.x;
    int py = (outH > 0 && canvasH > 0) ? (ev.y * canvasH) / outH : ev.y;
    POINT screenPt{ px, py };

    // Always track cursor position even when zero Ghost windows are open
    if (ev.kind == "mouse_move" || ev.kind == "mouse_down" || ev.kind == "mouse_up" || ev.kind == "mouse_wheel") {
      ghostCursorX = px;
      ghostCursorY = py;
    }

    if (hwnds.empty()) return;

    if (ev.kind == "combo") {
      HWND topTarget = (ghostActiveTopHwnd && IsWindow(ghostActiveTopHwnd)) ? ghostActiveTopHwnd : hwnds.front();
      if (ev.key == "alt_f4") {
        PostMessageW(topTarget, WM_SYSCOMMAND, SC_CLOSE, 0);
      } else if (ev.key == "ctrl_shift_esc") {
        launchGhostApp("taskmgr.exe");
      } else if (ev.key == "alt_tab" && hwnds.size() > 1) {
        size_t nextIdx = 1;
        for (size_t i = 0; i < hwnds.size(); ++i) {
          if (hwnds[i] == topTarget) {
            nextIdx = (i + 1) % hwnds.size();
            break;
          }
        }
        activateGhostWindowAndFocus(hwnds[nextIdx], hwnds[nextIdx]);
      }
      return;
    }

    if (ghostDragging) {
      if (ev.kind == "mouse_move") {
        if (ghostDragHwnd && IsWindow(ghostDragHwnd)) {
          int dx = px - ghostDragStartMouseX;
          int dy = py - ghostDragStartMouseY;
          SetWindowPos(
              ghostDragHwnd, nullptr,
              ghostDragStartWinRc.left + dx, ghostDragStartWinRc.top + dy,
              0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        } else {
          ghostDragging = false;
          ghostDragHwnd = nullptr;
        }
        return;
      }
      if (ev.kind == "mouse_up" && ev.button != "right") {
        ghostDragging = false;
        ghostDragHwnd = nullptr;
        return;
      }
    }

    HWND topHit = nullptr;
    for (HWND h : hwnds) {
      RECT rc{};
      if (GetWindowRect(h, &rc) && PtInRect(&rc, screenPt)) {
        topHit = h;
        break;
      }
    }

    if (ev.kind != "mouse_move") {
      lastGhostInputTick = GetTickCount64();
    }

    if (ev.kind == "mouse_move" || ev.kind == "mouse_down" || ev.kind == "mouse_up" || ev.kind == "mouse_wheel") {
      ghostCursorX = px;
      ghostCursorY = py;
      if (!topHit) {
        if (ev.kind == "mouse_wheel" && ghostFocusHwnd && IsWindow(ghostFocusHwnd)) {
          short delta = static_cast<short>(ev.deltaY < 0 ? WHEEL_DELTA : -WHEEL_DELTA);
          PostMessageW(ghostFocusHwnd, WM_MOUSEWHEEL, MAKEWPARAM(0, delta), MAKELPARAM(px, py));
        }
        return;
      }

      wchar_t topCls[64]{};
      GetClassNameW(topHit, topCls, 63);
      bool isMenuHit = (_wcsicmp(topCls, L"#32768") == 0);
      bool isPopupHit = isMenuHit || isGhostPopupOrMenuClass(topCls);

      SetCursorPos(px, py);

      // Handle classic Win32 context menus (#32768) without deactivating their owner window
      if (isMenuHit) {
        HMENU hMenu = nullptr;
        int itemIdx = findGhostMenuItemAtPoint(topHit, screenPt, hMenu);
        POINT mpt = screenPt;
        MapWindowPoints(HWND_DESKTOP, topHit, &mpt, 1);
        LPARAM mlp = MAKELPARAM(mpt.x, mpt.y);
        if (ev.kind == "mouse_move") {
          if (itemIdx >= 0 && itemIdx != lastHoveredMenuIdx) {
            lastHoveredMenuIdx = itemIdx;
            SendMessageTimeoutW(topHit, 0x01E5, static_cast<WPARAM>(itemIdx), 0, SMTO_ABORTIFHUNG, 40, nullptr); // MN_SELECTITEM
          }
          PostMessageW(topHit, WM_MOUSEMOVE, 0, mlp);
        } else if (ev.kind == "mouse_down" && ev.button != "right" && ev.button != "middle") {
          lastHoveredMenuIdx = -1;
          if (itemIdx >= 0) {
            SendMessageTimeoutW(topHit, 0x01E5, static_cast<WPARAM>(itemIdx), 0, SMTO_ABORTIFHUNG, 50, nullptr); // MN_SELECTITEM
            PostMessageW(topHit, WM_KEYDOWN, VK_RETURN, 1);
            PostMessageW(topHit, WM_KEYUP, VK_RETURN, 0xC0000001);
          } else {
            PostMessageW(topHit, WM_LBUTTONDOWN, MK_LBUTTON, mlp);
            PostMessageW(topHit, WM_LBUTTONUP, 0, mlp);
          }
        }
        return;
      }

      if (ev.kind == "mouse_down" && ev.button != "right" && ev.button != "middle" && !isPopupHit) {
        DWORD_PTR htRes = HTCLIENT;
        SendMessageTimeoutW(topHit, WM_NCHITTEST, 0, MAKELPARAM(px, py), SMTO_ABORTIFHUNG, 100, &htRes);

        // Fallback caption-button detection for Control Panel / custom DWM frames
        RECT wrc{}, visRc{};
        getGhostVisibleFrameRect(topHit, wrc, visRc);
        LONG_PTR topStyle = GetWindowLongPtrW(topHit, GWL_STYLE);
        bool hasCaption = (topStyle & WS_CAPTION) == WS_CAPTION || (topStyle & WS_SYSMENU) != 0;
        if (hasCaption && py >= visRc.top && py <= visRc.top + 36 && px >= visRc.right - 144 && px <= visRc.right) {
          HWND probeChild = resolveDeepestChildAtPoint(topHit, screenPt);
          wchar_t pCls[64]{};
          if (probeChild) GetClassNameW(probeChild, pCls, 63);
          bool isEditChild = (_wcsicmp(pCls, L"Edit") == 0 || _wcsnicmp(pCls, L"RichEdit", 8) == 0);
          if (htRes == HTCLOSE || htRes == HTMAXBUTTON || htRes == HTMINBUTTON ||
              (htRes == HTCAPTION) || (!isEditChild && probeChild == topHit)) {
            int fromRight = visRc.right - px;
            if (fromRight >= 0 && fromRight < 46) {
              PostMessageW(topHit, WM_SYSCOMMAND, SC_CLOSE, MAKELPARAM(px, py));
              return;
            }
            if (fromRight >= 46 && fromRight < 92 && (topStyle & WS_MAXIMIZEBOX)) {
              bool zoomed = (IsZoomed(topHit) != FALSE);
              ShowWindow(topHit, zoomed ? SW_RESTORE : SW_MAXIMIZE);
              return;
            }
            if (fromRight >= 92 && fromRight < 138 && (topStyle & WS_MINIMIZEBOX)) {
              PostMessageW(topHit, WM_SYSCOMMAND, SC_MINIMIZE, MAKELPARAM(px, py));
              return;
            }
          }
        }

        if (htRes == HTCAPTION) {
          activateGhostWindowAndFocus(topHit, topHit);
          ghostDragging = true;
          ghostDragHwnd = topHit;
          ghostDragStartMouseX = px;
          ghostDragStartMouseY = py;
          GetWindowRect(topHit, &ghostDragStartWinRc);
          return;
        }
        if (htRes == HTCLOSE) {
          PostMessageW(topHit, WM_SYSCOMMAND, SC_CLOSE, MAKELPARAM(px, py));
          return;
        }
        if (htRes == HTMINBUTTON) {
          PostMessageW(topHit, WM_SYSCOMMAND, SC_MINIMIZE, MAKELPARAM(px, py));
          return;
        }
        if (htRes == HTMAXBUTTON) {
          bool zoomed = (IsZoomed(topHit) != FALSE);
          ShowWindow(topHit, zoomed ? SW_RESTORE : SW_MAXIMIZE);
          return;
        }
        if (htRes == HTMENU || htRes == HTSYSMENU ||
            (htRes >= HTLEFT && htRes <= HTBOTTOMRIGHT)) {
          activateGhostWindowAndFocus(topHit, topHit);
          PostMessageW(topHit, WM_NCLBUTTONDOWN, htRes, MAKELPARAM(px, py));
          return;
        }
      }

      HWND child = resolveDeepestChildAtPoint(topHit, screenPt);
      POINT cpt = screenPt;
      MapWindowPoints(HWND_DESKTOP, child, &cpt, 1);
      LPARAM lp = MAKELPARAM(cpt.x, cpt.y);

      if (ev.kind == "mouse_move") {
        PostMessageW(child, WM_MOUSEMOVE, 0, lp);
      } else if (ev.kind == "mouse_down") {
        bool alreadyFocusedSame = (!isPopupHit && topHit == ghostActiveTopHwnd && child == ghostFocusHwnd);
        if (!isPopupHit && !alreadyFocusedSame) {
          activateGhostWindowAndFocus(topHit, child);
        }
        UINT msg = (ev.button == "right") ? WM_RBUTTONDOWN : (ev.button == "middle") ? WM_MBUTTONDOWN : WM_LBUTTONDOWN;
        WPARAM wp = (ev.button == "right") ? MK_RBUTTON : (ev.button == "middle") ? MK_MBUTTON : MK_LBUTTON;
        if (!isPopupHit && !alreadyFocusedSame) {
          DWORD_PTR maRes = MA_ACTIVATE;
          SendMessageTimeoutW(topHit, WM_MOUSEACTIVATE, reinterpret_cast<WPARAM>(topHit), MAKELPARAM(HTCLIENT, msg), SMTO_ABORTIFHUNG, 50, &maRes);
        }
        PostMessageW(child, WM_SETCURSOR, reinterpret_cast<WPARAM>(child), MAKELPARAM(HTCLIENT, msg));

        if (ev.button == "right") {
          lastGhostRClickX = px;
          lastGhostRClickY = py;
          lastGhostRClickTick = GetTickCount64();
          lastGhostRClickOwner = topHit;
          PostMessageW(child, msg, wp, lp);
        } else if (ev.button == "middle") {
          PostMessageW(child, msg, wp, lp);
        } else {
          // Prime hover-aware controls so single-clicking works immediately
          PostMessageW(child, WM_MOUSEMOVE, 0, lp);

          wchar_t childCls[64]{};
          GetClassNameW(child, childCls, 63);
          bool isPureXaml =
              _wcsicmp(childCls, L"DesktopWindowXamlSource") == 0 ||
              _wcsicmp(childCls, L"Windows.UI.Input.InputSite.WindowClass") == 0 ||
              _wcsicmp(childCls, L"Windows.UI.Composition.DesktopWindowContentBridge") == 0 ||
              _wcsicmp(topCls, L"TaskManagerWindow") == 0 ||
              _wcsicmp(topCls, L"Notepad") == 0;
          bool isDirectUi = (_wcsicmp(childCls, L"DirectUIHWND") == 0 || _wcsicmp(topCls, L"CabinetWClass") == 0);
          if (isPureXaml && hGhostUiaThread && ghostUiaCsInit && hGhostUiaEvent) {
            EnterCriticalSection(&ghostUiaCs);
            ghostUiaPending = GhostUiaClickReq{ true, px, py, topHit, child, cpt.x, cpt.y, true };
            LeaveCriticalSection(&ghostUiaCs);
            SetEvent(hGhostUiaEvent);
            return;
          }
          if (isDirectUi && hGhostUiaThread && ghostUiaCsInit && hGhostUiaEvent) {
            EnterCriticalSection(&ghostUiaCs);
            ghostUiaPending = GhostUiaClickReq{ true, px, py, topHit, child, cpt.x, cpt.y, false };
            LeaveCriticalSection(&ghostUiaCs);
            SetEvent(hGhostUiaEvent);
          }

          uint64_t nowTick = GetTickCount64();
          DWORD dblMs = GetDoubleClickTime();
          int dblTolX = std::max(6, GetSystemMetrics(SM_CXDOUBLECLK));
          int dblTolY = std::max(6, GetSystemMetrics(SM_CYDOUBLECLK));
          bool hasDblStyle = (GetClassLongPtrW(child, GCL_STYLE) & CS_DBLCLKS) != 0;
          if (hasDblStyle &&
              child == lastGhostLClickHwnd &&
              nowTick - lastGhostLClickTick <= dblMs &&
              std::abs(px - lastGhostLClickX) <= dblTolX &&
              std::abs(py - lastGhostLClickY) <= dblTolY) {
            PostMessageW(child, WM_LBUTTONDBLCLK, wp, lp);
            lastGhostLClickTick = 0;
          } else {
            PostMessageW(child, msg, wp, lp);
            lastGhostLClickTick = nowTick;
            lastGhostLClickX = px;
            lastGhostLClickY = py;
            lastGhostLClickHwnd = child;
          }
        }
      } else if (ev.kind == "mouse_up") {
        UINT msg = (ev.button == "right") ? WM_RBUTTONUP : (ev.button == "middle") ? WM_MBUTTONUP : WM_LBUTTONUP;
        PostMessageW(child, msg, 0, lp);
        if (ev.button == "right") {
          bool menuAlreadyOpen = false;
          for (HWND h : hwnds) {
            wchar_t hc[32]{};
            GetClassNameW(h, hc, 31);
            if (_wcsicmp(hc, L"#32768") == 0) {
              menuAlreadyOpen = true;
              break;
            }
          }
          if (!menuAlreadyOpen) {
            wchar_t cCls[64]{};
            GetClassNameW(child, cCls, 63);
            if (_wcsicmp(cCls, L"#32768") != 0) {
              PostMessageW(child, WM_CONTEXTMENU, reinterpret_cast<WPARAM>(child), MAKELPARAM(px, py));
            }
          }
        }
      } else if (ev.kind == "mouse_wheel") {
        short delta = static_cast<short>(ev.deltaY < 0 ? WHEEL_DELTA : -WHEEL_DELTA);
        PostMessageW(child, WM_MOUSEWHEEL, MAKEWPARAM(0, delta), MAKELPARAM(px, py));
      }
      return;
    }

    HWND kTarget = (ghostFocusHwnd && IsWindow(ghostFocusHwnd))
        ? ghostFocusHwnd
        : (ghostActiveTopHwnd && IsWindow(ghostActiveTopHwnd)) ? ghostActiveTopHwnd : hwnds.front();

    if (ev.kind == "text_input" && !ev.text.empty()) {
      // Ensure no lingering modifier (e.g. Ctrl from Ctrl+V auto-type) mangles typed characters
      const WORD relMods[] = { VK_LCONTROL, VK_RCONTROL, VK_LMENU, VK_RMENU, VK_LWIN };
      for (WORD mvk : relMods) {
        if ((GetAsyncKeyState(mvk) & 0x8000) != 0) {
          INPUT mu{};
          mu.type = INPUT_KEYBOARD;
          mu.ki.wVk = mvk;
          mu.ki.wScan = static_cast<WORD>(MapVirtualKeyW(mvk, MAPVK_VK_TO_VSC));
          mu.ki.dwFlags = KEYEVENTF_KEYUP | (isExtendedVirtualKey(mvk) ? KEYEVENTF_EXTENDEDKEY : 0);
          mu.ki.dwExtraInfo = vitrine_privacy::VITRINE_INJECTED_INPUT_TAG;
          SendInput(1, &mu, sizeof(INPUT));
        }
      }
      std::wstring w = utf8ToWide(ev.text);
      bool multilineEdit = isGhostMultilineEditControl(kTarget);
      for (size_t i = 0; i < w.size(); ++i) {
        if (InterlockedCompareExchange(&stopFlag, 0, 0) != 0) break;
        wchar_t ch = w[i];
        if (ch == L'\r' || ch == L'\n') {
          if (ch == L'\r' && i + 1 < w.size() && w[i + 1] == L'\n') ++i;
          PostMessageW(kTarget, WM_KEYDOWN, VK_RETURN, 1);
          if (multilineEdit) PostMessageW(kTarget, WM_CHAR, L'\r', 1);
          PostMessageW(kTarget, WM_KEYUP, VK_RETURN, 0xC0000001);
          continue;
        }
        if (ch == L'\t') {
          PostMessageW(kTarget, WM_KEYDOWN, VK_TAB, 1);
          PostMessageW(kTarget, WM_KEYUP, VK_TAB, 0xC0000001);
          continue;
        }
        PostMessageW(kTarget, WM_CHAR, static_cast<WPARAM>(ch), 1);
      }
      return;
    }

    if (ev.kind == "key_tap" || ev.kind == "key_down" || ev.kind == "key_up") {
      if ((ev.kind == "key_tap" || ev.kind == "key_down") && !ev.ctrl && !ev.alt) {
        std::wstring wk = utf8ToWide(ev.key);
        if (wk.size() == 1 && wk[0] >= 0x20) {
          // Post ONLY WM_CHAR for printable chars so apps calling TranslateMessage never double-type
          PostMessageW(kTarget, WM_CHAR, static_cast<WPARAM>(wk[0]), 1);
          return;
        }
      }
      int vk = resolveVirtualKey(ev);
      if (vk > 0) {
        DWORD myTid = GetCurrentThreadId();
        DWORD targetTid = GetWindowThreadProcessId(kTarget, nullptr);
        bool attached = (ev.ctrl || ev.alt || ev.shift) && targetTid != 0 && targetTid != myTid &&
                        AttachThreadInput(myTid, targetTid, TRUE) != FALSE;
        BYTE prevState[256]{};
        if (attached) {
          GetKeyboardState(prevState);
          BYTE nextState[256]{};
          std::memcpy(nextState, prevState, sizeof(nextState));
          nextState[VK_CONTROL] = ev.ctrl ? 0x80 : 0;
          nextState[VK_MENU] = ev.alt ? 0x80 : 0;
          nextState[VK_SHIFT] = ev.shift ? 0x80 : 0;
          SetKeyboardState(nextState);
        }
        if (ev.kind == "key_tap") {
          PostMessageW(kTarget, WM_KEYDOWN, static_cast<WPARAM>(vk), 1);
          PostMessageW(kTarget, WM_KEYUP, static_cast<WPARAM>(vk), 0xC0000001);
        } else if (ev.kind == "key_down") {
          PostMessageW(kTarget, WM_KEYDOWN, static_cast<WPARAM>(vk), 1);
        } else {
          PostMessageW(kTarget, WM_KEYUP, static_cast<WPARAM>(vk), 0xC0000001);
        }
        if (attached) {
          SetKeyboardState(prevState);
          AttachThreadInput(myTid, targetTid, FALSE);
        }
      }
    }
  }

  static uint64_t hashBgraFrameFast(const uint8_t* bgra, int w, int h, int stride) {
    if (!bgra || w <= 0 || h <= 0 || stride < w * 4) return 0;
    uint64_t hash = 14695981039346656037ULL;
    const size_t rowBytes = static_cast<size_t>(w) * 4u;
    for (int y = 0; y < h; y += 4) {
      const uint8_t* row = bgra + static_cast<size_t>(y) * static_cast<size_t>(stride);
      size_t i = 0;
      for (; i + 8 <= rowBytes; i += 16) {
        uint64_t v = 0;
        std::memcpy(&v, row + i, 8);
        hash ^= v;
        hash *= 1099511628211ULL;
      }
    }
    return hash;
  }

  void sendEncodedFrame(const uint8_t* bgra, int w, int h, int stride, bool forceSend = false) {
    if (activeSessionId.empty()) return;
    if (hDirectPipeUp == INVALID_HANDLE_VALUE && (!wsPtr || !wsPtr->isConnected())) return;

    uint64_t nowTick = GetTickCount64();
    uint64_t frameHash = hashBgraFrameFast(bgra, w, h, stride);
    bool forceKey = (InterlockedExchange(&forceKeyFrame, 0) != 0);
    bool cfrLocked = (InterlockedCompareExchange(&lockFps, 0, 0) != 0);
    if (!forceKey &&
        !forceSend &&
        !cfrLocked &&
        frameHash != 0 &&
        frameHash == lastFrameHash &&
        w == lastHashW &&
        h == lastHashH &&
        lastFrameSentTick != 0 &&
        (nowTick - lastFrameSentTick) < 1000ULL) {
      return;
    }

    int qual = static_cast<int>(InterlockedCompareExchange(&jpegQuality, 0, 0));
    int fps = static_cast<int>(InterlockedCompareExchange(&targetFps, 0, 0));
    LONG codecModeId = InterlockedCompareExchange(&useH264, 0, 0);
    bool forceH264Kf = (InterlockedExchange(&forceH264Keyframe, 0) != 0) || forceKey;

    if (codecModeId >= 1 && codecModeId <= 3) {
      h264Enc.setCodec(static_cast<vitrine_h264::VideoCodec>(codecModeId));
      double areaRatio = (static_cast<double>(w) * static_cast<double>(h)) / (1920.0 * 1080.0);
      double areaScale = areaRatio > 0.0 ? areaRatio : 1.0;
      for (int i = 0; i < 6; ++i) {
        areaScale = 0.5 * (areaScale + areaRatio / areaScale);
      }
      areaScale = std::clamp(areaScale, 0.55, 1.80);
      int baseMean = (qual <= 55) ? 950000 : (qual <= 75) ? 2000000 : (qual <= 80) ? 3000000 : 4200000;
      if (codecModeId == 2) baseMean = static_cast<int>(baseMean * 0.78); // VP9 efficiency
      if (codecModeId == 3) baseMean = static_cast<int>(baseMean * 0.65); // AV1 efficiency
      int meanBps = std::clamp(static_cast<int>(baseMean * areaScale), 350000, 7500000);
      int peakBps = std::clamp(static_cast<int>(meanBps * 2.2), meanBps + 300000, 12000000);
      std::vector<vitrine_h264::EncodedH264Sample> samples;
      if (h264Enc.encodeBgra(bgra, w, h, stride, fps, meanBps, forceH264Kf, samples, peakBps, nowTick)) {
        if (!samples.empty()) {
          lastFrameHash = frameHash;
          lastHashW = w;
          lastHashH = h;
          lastFrameSentTick = nowTick;

          uint8_t sidLen = static_cast<uint8_t>(std::min<size_t>(200, activeSessionId.size()));
          const int encW = std::max(16, w & ~1);
          const int encH = std::max(16, h & ~1);
          for (size_t sIdx = 0; sIdx < samples.size(); ++sIdx) {
            const auto& smp = samples[sIdx];
            if (smp.annexB.empty()) continue;
            uint32_t tsMs = smp.ptsMs != 0
                ? smp.ptsMs
                : static_cast<uint32_t>((nowTick + sIdx) & 0xFFFFFFFFULL);
            std::vector<uint8_t> pkt;
            pkt.reserve(15 + sidLen + smp.annexB.size());
            pkt.push_back('V'); pkt.push_back('M'); pkt.push_back('F'); pkt.push_back('2');
            pkt.push_back(sidLen);
            pkt.insert(pkt.end(), activeSessionId.data(), activeSessionId.data() + sidLen);
            pkt.push_back(static_cast<uint8_t>(smp.codec)); // 1=H.264, 2=VP9, 3=AV1
            pkt.push_back(static_cast<uint8_t>((smp.isKeyframe ? 0x01 : 0x00) | (smp.isHardware ? 0x02 : 0x00)));
            pkt.push_back(static_cast<uint8_t>((encW >> 8) & 0xFF));
            pkt.push_back(static_cast<uint8_t>(encW & 0xFF));
            pkt.push_back(static_cast<uint8_t>((encH >> 8) & 0xFF));
            pkt.push_back(static_cast<uint8_t>(encH & 0xFF));
            pkt.push_back(static_cast<uint8_t>((tsMs >> 24) & 0xFF));
            pkt.push_back(static_cast<uint8_t>((tsMs >> 16) & 0xFF));
            pkt.push_back(static_cast<uint8_t>((tsMs >> 8) & 0xFF));
            pkt.push_back(static_cast<uint8_t>(tsMs & 0xFF));
            pkt.insert(pkt.end(), smp.annexB.begin(), smp.annexB.end());
            if (hDirectPipeUp != INVALID_HANDLE_VALUE) {
              if (!pipeSendPacket(hDirectPipeUp, 1, pkt.data(), static_cast<uint32_t>(pkt.size()))) {
                InterlockedExchange(&pipeClosedFlag, 1);
                return;
              }
            } else {
              wsPtr->sendBinary(pkt.data(), pkt.size());
            }
          }
        }
        return;
      }
      // Graceful fallback to JPEG if MF encoder unavailable on this host (e.g. Server Core)
      if (!h264Enc.lastError.empty()) {
        postStatus(activeSessionId, "h264_fallback", h264Enc.lastError);
      }
      InterlockedExchange(&useH264, 0);
    }

    std::vector<uint8_t> jpeg;
    if (!vitrine_jpeg::encodePixelBufferToJpeg(bgra, w, h, stride, 4, true, false, qual, jpeg)) {
      return;
    }
    lastFrameHash = frameHash;
    lastHashW = w;
    lastHashH = h;
    lastFrameSentTick = nowTick;

    uint8_t sidLen = static_cast<uint8_t>(std::min<size_t>(200, activeSessionId.size()));
    std::vector<uint8_t> pkt;
    pkt.reserve(9 + sidLen + jpeg.size());
    pkt.push_back('V'); pkt.push_back('M'); pkt.push_back('F'); pkt.push_back('1');
    pkt.push_back(sidLen);
    pkt.insert(pkt.end(), activeSessionId.data(), activeSessionId.data() + sidLen);
    pkt.push_back(static_cast<uint8_t>((w >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(w & 0xFF));
    pkt.push_back(static_cast<uint8_t>((h >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(h & 0xFF));
    pkt.insert(pkt.end(), jpeg.begin(), jpeg.end());
    if (hDirectPipeUp != INVALID_HANDLE_VALUE) {
      if (!pipeSendPacket(hDirectPipeUp, 1, pkt.data(), static_cast<uint32_t>(pkt.size()))) {
        InterlockedExchange(&pipeClosedFlag, 1);
      }
      return;
    }
    wsPtr->sendBinary(pkt.data(), pkt.size());
  }

  void runCaptureLoop() {
    {
      wchar_t selfExeBuf[MAX_PATH]{};
      DWORD selfLen = GetModuleFileNameW(nullptr, selfExeBuf, MAX_PATH);
      if (selfLen > 0 && selfLen < MAX_PATH) {
        std::wstring full(selfExeBuf, selfLen);
        size_t slash = full.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
          h264Enc.setSelfDir(full.substr(0, slash));
        }
      }
    }
    bool isGhost = (mode == "ghost");
    std::string ghostTag = "VitrineGhost_" + sanitizeIdentifier(activeSessionId, "g", 24);
    std::string lastDisplaysJson;
    uint64_t lastMonCheckTick = 0;

    HDESK hPrevDesk = nullptr;
    std::wstring prevDeskName;
    auto openCurrentInputDesktop = []() -> HDESK {
      HDESK hDesk = OpenInputDesktop(0, FALSE, MAXIMUM_ALLOWED);
      if (!hDesk) {
        hDesk = OpenInputDesktop(
            0, FALSE,
            DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_SWITCHDESKTOP | GENERIC_READ | GENERIC_WRITE);
      }
      return hDesk;
    };

    if (isGhost) {
      ghostDeskShortName = L"VitrineGhost";
      ghostDeskFullName = L"WinSta0\\VitrineGhost";
      hGhostDesk = OpenDesktopW(ghostDeskShortName.c_str(), 0, FALSE, GENERIC_ALL);
      bool reopenedExisting = (hGhostDesk != nullptr);
      if (!hGhostDesk) {
        hGhostDesk = CreateDesktopW(ghostDeskShortName.c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
      }
      if (!hGhostDesk) {
        InterlockedExchange(&fatalErrorFlag, 1);
        postStatus(activeSessionId, "error", "Failed to create/open persistent Win32 Ghost desktop");
        return;
      }
      {
        wchar_t selfExe[MAX_PATH]{};
        if (GetModuleFileNameW(nullptr, selfExe, MAX_PATH) > 0) {
          vitrine_ghost_apps::ensureGhostAnchorRunning(selfExe);
        }
      }
      if (!SetThreadDesktop(hGhostDesk)) {
        InterlockedExchange(&fatalErrorFlag, 1);
        postStatus(activeSessionId, "error", "Failed to bind worker thread to persistent Ghost desktop");
        return;
      }
      enableDpiAwareness();
      if (reopenedExisting) {
        int anyGhostWinCount = 0;
        EnumDesktopWindows(
            hGhostDesk,
            [](HWND hwnd, LPARAM lp) -> BOOL {
              wchar_t cls[64]{};
              GetClassNameW(hwnd, cls, 64);
              if (isGhostIgnoredHelperClass(cls)) return TRUE;
              if (GetWindowTextLengthW(hwnd) > 0 || IsWindowVisible(hwnd) || IsIconic(hwnd)) {
                *reinterpret_cast<int*>(lp) += 1;
                return FALSE;
              }
              return TRUE;
            },
            reinterpret_cast<LPARAM>(&anyGhostWinCount));
        if (anyGhostWinCount > 0) {
          EnterCriticalSection(&cs);
          launchDefaultPending = false;
          LeaveCriticalSection(&cs);
        }
      }
      if (!ghostUiaCsInit) {
        InitializeCriticalSection(&ghostUiaCs);
        ghostUiaCsInit = true;
      }
      InterlockedExchange(&ghostUiaStopFlag, 0);
      if (!hGhostUiaEvent) hGhostUiaEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
      hGhostUiaThread = CreateThread(nullptr, 0, ghostUiaWorkerProc, this, 0, nullptr);
      postStatus(activeSessionId, "active", "Persistent Win32 Ghost Desktop active (VitrineGhost)", "VitrineGhost");
    } else {
      // Bind to the active input desktop BEFORE any User32/GDI/DPI call so Winlogon/Default is selected cleanly
      HDESK hInitDesk = openCurrentInputDesktop();
      if (hInitDesk) {
        if (SetThreadDesktop(hInitDesk)) {
          wchar_t dname[128]{};
          DWORD dlen = 0;
          GetUserObjectInformationW(hInitDesk, UOI_NAME, dname, sizeof(dname), &dlen);
          hPrevDesk = hInitDesk;
          prevDeskName = std::wstring(dname);
        } else {
          CloseDesktop(hInitDesk);
        }
      }
      if (prevDeskName.empty()) {
        HDESK hCurDesk = GetThreadDesktop(GetCurrentThreadId());
        if (hCurDesk) {
          wchar_t dname[128]{};
          DWORD dlen = 0;
          if (GetUserObjectInformationW(hCurDesk, UOI_NAME, dname, sizeof(dname), &dlen)) {
            prevDeskName = std::wstring(dname);
          }
        }
      }
      enableDpiAwareness();
      std::vector<MonitorInfo> initMons = enumerateMonitors();
      lastDisplaysJson = serializeMonitorsJson(initMons);
      lastMonCheckTick = GetTickCount64();
      int curMonIdx = static_cast<int>(InterlockedCompareExchange(&activeMonitorIndex, 0, 0));
      if (curMonIdx >= static_cast<int>(initMons.size())) {
        curMonIdx = 0;
        InterlockedExchange(&activeMonitorIndex, 0);
      }
      postStatus(activeSessionId, "active", "Interactive Win32 Desktop Capture active", "", lastDisplaysJson, curMonIdx);
    }

    int dibW = 0, dibH = 0;
    HDC memDc = nullptr;
    HBITMAP hBmp = nullptr;
    HGDIOBJ oldDibBmp = nullptr;
    void* pBits = nullptr;

    HDC ghostStageDc = nullptr;
    HBITMAP ghostStageBmp = nullptr;
    HGDIOBJ ghostStageOldBmp = nullptr;
    int ghostStageW = 0;
    int ghostStageH = 0;

    auto ensureDib = [&](int w, int h) -> bool {
      if (w <= 0 || h <= 0) return false;
      if (memDc && hBmp && dibW == w && dibH == h) return true;
      if (memDc && oldDibBmp) {
        SelectObject(memDc, oldDibBmp);
        oldDibBmp = nullptr;
      }
      if (hBmp) { DeleteObject(hBmp); hBmp = nullptr; }
      if (memDc) { DeleteDC(memDc); memDc = nullptr; }

      HDC screenDc = GetDC(nullptr);
      memDc = CreateCompatibleDC(screenDc);
      BITMAPINFO bmi{};
      bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
      bmi.bmiHeader.biWidth = w;
      bmi.bmiHeader.biHeight = -h;  // top-down BGRA
      bmi.bmiHeader.biPlanes = 1;
      bmi.bmiHeader.biBitCount = 32;
      bmi.bmiHeader.biCompression = BI_RGB;
      hBmp = CreateDIBSection(memDc, &bmi, DIB_RGB_COLORS, &pBits, nullptr, 0);
      if (memDc && hBmp) {
        oldDibBmp = SelectObject(memDc, hBmp);
      }
      if (screenDc) ReleaseDC(nullptr, screenDc);
      dibW = w;
      dibH = h;
      return (memDc && hBmp && pBits);
    };

    auto ensureGhostStage = [&](int cw, int ch) -> bool {
      if (cw <= 0 || ch <= 0 || !memDc) return false;
      if (!ghostStageDc) ghostStageDc = CreateCompatibleDC(memDc);
      if (!ghostStageDc) return false;
      if (ghostStageBmp && ghostStageW == cw && ghostStageH == ch) return true;
      if (ghostStageOldBmp) {
        SelectObject(ghostStageDc, ghostStageOldBmp);
        ghostStageOldBmp = nullptr;
      }
      if (ghostStageBmp) {
        DeleteObject(ghostStageBmp);
        ghostStageBmp = nullptr;
      }
      HDC screenDc = GetDC(nullptr);
      ghostStageBmp = CreateCompatibleBitmap(screenDc ? screenDc : memDc, cw, ch);
      if (screenDc) ReleaseDC(nullptr, screenDc);
      if (!ghostStageBmp) return false;
      ghostStageOldBmp = SelectObject(ghostStageDc, ghostStageBmp);
      ghostStageW = cw;
      ghostStageH = ch;
      return true;
    };

    int prevCanvasW = 1920;
    int prevCanvasH = 1080;
    HBRUSH ghostBgBrush = isGhost ? CreateSolidBrush(RGB(12, 18, 34)) : nullptr;
    std::string lastGhostWindowsJson;

    DWORD mySessionId = 0;
    ProcessIdToSessionId(GetCurrentProcessId(), &mySessionId);
    int openDeskFailStreak = 0;
    int bltFailStreak = 0;

    if (!isGhost) {
      InterlockedExchange(&inputDeskDirty, 1);
      hInputThread = CreateThread(nullptr, 0, interactiveInputThreadProc, this, 0, nullptr);
      if (hInputThread) SetThreadPriority(hInputThread, THREAD_PRIORITY_ABOVE_NORMAL);
    }

    struct GhostWinSurface {
      HDC dc = nullptr;
      HBITMAP bmp = nullptr;
      HGDIOBJ oldBmp = nullptr;
      int w = 0;
      int h = 0;
      uint64_t lastCaptureTick = 0;
      bool valid = false;
    };
    std::unordered_map<HWND, GhostWinSurface> ghostWinCache;
    size_t bgRefreshCursor = 0;

    auto releaseGhostSurface = [](GhostWinSurface& s) {
      if (s.dc && s.oldBmp) {
        SelectObject(s.dc, s.oldBmp);
        s.oldBmp = nullptr;
      }
      if (s.bmp) { DeleteObject(s.bmp); s.bmp = nullptr; }
      if (s.dc) { DeleteDC(s.dc); s.dc = nullptr; }
      s.w = 0;
      s.h = 0;
      s.valid = false;
    };

    auto ensureGhostWinSurface = [&](HWND hw, int ww, int wh) -> GhostWinSurface& {
      auto& s = ghostWinCache[hw];
      if (s.dc && s.bmp && s.w == ww && s.h == wh) return s;
      releaseGhostSurface(s);
      HDC screenDc = GetDC(nullptr);
      s.dc = CreateCompatibleDC(screenDc ? screenDc : memDc);
      s.bmp = CreateCompatibleBitmap(screenDc ? screenDc : memDc, ww, wh);
      if (screenDc) ReleaseDC(nullptr, screenDc);
      if (s.dc && s.bmp) {
        s.oldBmp = SelectObject(s.dc, s.bmp);
        s.w = ww;
        s.h = wh;
        RECT fillRc{0, 0, ww, wh};
        if (ghostBgBrush) FillRect(s.dc, &fillRc, ghostBgBrush);
      }
      return s;
    };

    HDC printScratchDc = nullptr;
    HBITMAP printScratchBmp = nullptr;
    HGDIOBJ printScratchOld = nullptr;
    int printScratchW = 0, printScratchH = 0;
    auto ensurePrintScratch = [&](int ww, int wh) -> bool {
      if (ww <= 0 || wh <= 0 || !memDc) return false;
      if (!printScratchDc) printScratchDc = CreateCompatibleDC(memDc);
      if (!printScratchDc) return false;
      if (printScratchBmp && printScratchW >= ww && printScratchH >= wh) return true;
      if (printScratchOld) { SelectObject(printScratchDc, printScratchOld); printScratchOld = nullptr; }
      if (printScratchBmp) { DeleteObject(printScratchBmp); printScratchBmp = nullptr; }
      HDC scr = GetDC(nullptr);
      printScratchBmp = CreateCompatibleBitmap(scr ? scr : memDc, ww, wh);
      if (scr) ReleaseDC(nullptr, scr);
      if (!printScratchBmp) return false;
      printScratchOld = SelectObject(printScratchDc, printScratchBmp);
      printScratchW = ww;
      printScratchH = wh;
      return true;
    };

    WinHighResTimerGuard timerGuard;
    WinDxgiDuplicator dxgiDup;
    std::vector<uint8_t> dxgiBuf;
    bool dxgiDisabled = false;
    int dxgiFailStreak = 0;
    bool pBitsValidForDxgi = false;
    int pBitsDxgiW = 0;
    int pBitsDxgiH = 0;
    bool lastCurShowOpt = true;
    bool lastCurVisible = false;
    int lastCurX = INT_MIN;
    int lastCurY = INT_MIN;
    uint64_t lastCurShapeKey = 0;
    uint64_t nextCaptureUs = 0;
    int lastPacedFps = 0;
    uint64_t lastGhostWinJsonTick = 0;

    while (InterlockedCompareExchange(&stopFlag, 0, 0) == 0 &&
           ((hDirectPipeUp != INVALID_HANDLE_VALUE) ? (InterlockedCompareExchange(&pipeClosedFlag, 0, 0) == 0)
                                                    : (wsPtr && wsPtr->isConnected()))) {
      uint64_t loopStart = GetTickCount64();
      uint64_t loopStartUs = nowMonotonicUs();

      // Launch any requested ghost apps & window actions
      bool ghostLaunchedAny = false;
      std::vector<GhostWindowAction> winActions;
      std::vector<InboundMediaEvent> evs;
      if (isGhost) {
        bool doDefault = false;
        std::vector<std::string> cmds;
        EnterCriticalSection(&cs);
        doDefault = launchDefaultPending;
        launchDefaultPending = false;
        cmds.swap(pendingLaunches);
        winActions.swap(pendingGhostWindowActions);
        evs.swap(inputQueue);
        LeaveCriticalSection(&cs);
        if (doDefault) { launchGhostApp("cmd.exe"); ghostLaunchedAny = true; }
        for (const auto& c : cmds) { launchGhostApp(c); ghostLaunchedAny = true; }
      }

      int curMaxWidth = static_cast<int>(InterlockedCompareExchange(&targetMaxWidth, 0, 0));

      if (!isGhost) {
        if (hDirectPipeUp != INVALID_HANDLE_VALUE && mySessionId != 0) {
          DWORD activeSess = WTSGetActiveConsoleSessionId();
          if (activeSess != 0xFFFFFFFFu && activeSess != 0 && activeSess != mySessionId) {
            postStatus(activeSessionId, "desktop_switched", "Console session switched; reattaching capture...");
            InterlockedExchange(&desktopSwitchRespawn, 1);
            break;
          }
          WTS_CONNECTSTATE_CLASS* pConnState = nullptr;
          DWORD cbConnState = 0;
          if (WTSQuerySessionInformationW(
                  WTS_CURRENT_SERVER_HANDLE,
                  mySessionId,
                  WTSConnectState,
                  reinterpret_cast<LPWSTR*>(&pConnState),
                  &cbConnState) &&
              pConnState) {
            WTS_CONNECTSTATE_CLASS connState = *pConnState;
            WTSFreeMemory(pConnState);
            if (connState == WTSDisconnected || connState == WTSDown) {
              postStatus(activeSessionId, "desktop_switched", "Interactive session disconnected; reattaching capture...");
              InterlockedExchange(&desktopSwitchRespawn, 1);
              break;
            }
          }
        }
        HDESK hDesk = openCurrentInputDesktop();
        if (!hDesk) {
          ++openDeskFailStreak;
          if (hDirectPipeUp != INVALID_HANDLE_VALUE && openDeskFailStreak >= 4) {
            postStatus(activeSessionId, "desktop_switched", "Reattaching capture after desktop transition...");
            InterlockedExchange(&desktopSwitchRespawn, 1);
            break;
          }
          sleepInterruptible(40);
          continue;
        }
        openDeskFailStreak = 0;
        {
          wchar_t dname[128]{};
          DWORD dlen = 0;
          GetUserObjectInformationW(hDesk, UOI_NAME, dname, sizeof(dname), &dlen);
          std::wstring curName(dname);
          if (curName != prevDeskName) {
            if (!prevDeskName.empty() && hDirectPipeUp != INVALID_HANDLE_VALUE) {
              CloseDesktop(hDesk);
              postStatus(
                  activeSessionId, "desktop_switched",
                  "Desktop switched (" + wideToUtf8(curName) + "); reattaching...");
              InterlockedExchange(&desktopSwitchRespawn, 1);
              break;
            }
            if (!prevDeskName.empty()) {
              // Release old-desktop GDI/MF handles before attempting SetThreadDesktop
              h264Enc.shutdown();
              if (memDc && oldDibBmp) {
                SelectObject(memDc, oldDibBmp);
                oldDibBmp = nullptr;
              }
              if (hBmp) { DeleteObject(hBmp); hBmp = nullptr; }
              if (memDc) { DeleteDC(memDc); memDc = nullptr; }
              pBits = nullptr;
              dibW = 0;
              dibH = 0;
            }
            if (SetThreadDesktop(hDesk)) {
              if (hPrevDesk) CloseDesktop(hPrevDesk);
              hPrevDesk = hDesk;
              prevDeskName = curName;
              hDesk = nullptr;
              lastFrameHash = 0;
              lastHashW = 0;
              lastHashH = 0;
              pBitsValidForDxgi = false;
              InterlockedExchange(&inputDeskDirty, 1);
              if (hInputEvent) SetEvent(hInputEvent);
              InterlockedExchange(&forceKeyFrame, 1);
              InterlockedExchange(&forceH264Keyframe, 1);
              InterlockedExchange(&monitorStatusDirty, 1);
            } else if (hDirectPipeUp != INVALID_HANDLE_VALUE) {
              CloseDesktop(hDesk);
              InterlockedExchange(&desktopSwitchRespawn, 1);
              break;
            }
          }
          if (hDesk) CloseDesktop(hDesk);
        }

        std::vector<MonitorInfo> monitors = enumerateMonitors();
        int monIdx = static_cast<int>(InterlockedCompareExchange(&activeMonitorIndex, 0, 0));
        if (monIdx >= static_cast<int>(monitors.size())) {
          monIdx = 0;
          InterlockedExchange(&activeMonitorIndex, 0);
        }
        bool monDirty = (InterlockedExchange(&monitorStatusDirty, 0) != 0);
        if (monDirty || (loopStart - lastMonCheckTick >= 5000ULL)) {
          lastMonCheckTick = loopStart;
          std::string curDisps = serializeMonitorsJson(monitors);
          if (monDirty || curDisps != lastDisplaysJson) {
            lastDisplaysJson = std::move(curDisps);
            postStatus(activeSessionId, "active", "Interactive Win32 Desktop Capture active", "", lastDisplaysJson, monIdx);
          }
        }

        int srcLeft = 0, srcTop = 0, srcW = 1920, srcH = 1080;
        if (monIdx == -1) {
          srcLeft = GetSystemMetrics(SM_XVIRTUALSCREEN);
          srcTop = GetSystemMetrics(SM_YVIRTUALSCREEN);
          srcW = GetSystemMetrics(SM_CXVIRTUALSCREEN);
          srcH = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        } else if (monIdx >= 0 && monIdx < static_cast<int>(monitors.size())) {
          srcLeft = monitors[monIdx].left;
          srcTop = monitors[monIdx].top;
          srcW = monitors[monIdx].width;
          srcH = monitors[monIdx].height;
        } else {
          srcW = GetSystemMetrics(SM_CXSCREEN);
          srcH = GetSystemMetrics(SM_CYSCREEN);
        }
        if (srcW <= 0) srcW = 1280;
        if (srcH <= 0) srcH = 720;
        lastCaptureW = srcW;
        lastCaptureH = srcH;

        int outW = (srcW > curMaxWidth) ? curMaxWidth : srcW;
        int outH = std::max(8, (srcH * outW) / std::max(1, srcW));
        outW = (outW + 7) & ~7;
        outH = (outH + 7) & ~7;

        EnterCriticalSection(&inputGeomCs);
        sharedOutW = outW;
        sharedOutH = outH;
        sharedSrcLeft = srcLeft;
        sharedSrcTop = srcTop;
        sharedSrcW = srcW;
        sharedSrcH = srcH;
        LeaveCriticalSection(&inputGeomCs);

        if (!hInputThread) {
          for (const auto& ev : evs) {
            applyInteractiveInput(ev, outW, outH, srcLeft, srcTop, srcW, srcH);
          }
        }

        struct CursorSnap {
          bool showOpt = true;
          bool visible = false;
          bool useDxgi = false;
          int x = 0;
          int y = 0;
          HCURSOR hCur = nullptr;
          uint64_t shapeKey = 0;
        };

        auto sampleInteractiveCursor = [&](bool allowDxgi) -> CursorSnap {
          CursorSnap snap{};
          snap.showOpt = (InterlockedCompareExchange(&showRemoteCursor, 0, 0) != 0);
          if (!snap.showOpt) return snap;

          if (allowDxgi && dxgiDup.isPointerVisible() && dxgiDup.hasPointerShape() && dxgiDup.hasPointerPosition()) {
            snap.visible = true;
            snap.useDxgi = true;
            snap.x = dxgiDup.pointerX();
            snap.y = dxgiDup.pointerY();
            snap.shapeKey = (dxgiDup.pointerShapeGen() << 1) | 1ULL;
            return snap;
          }

          CURSORINFO ci{};
          ci.cbSize = sizeof(ci);
          BOOL ciOk = GetCursorInfo(&ci);
          POINT pt{};
          BOOL ptOk = GetCursorPos(&pt);

          bool headlessOrSuppressed = (GetSystemMetrics(SM_MOUSEPRESENT) == 0) ||
                                      (ciOk && (ci.flags & 0x00000002u) != 0);
          bool injectedActive = (InterlockedCompareExchange(&hasInjectedMouse, 0, 0) != 0);
          bool shouldShow = (ciOk && (ci.flags & CURSOR_SHOWING) != 0) || headlessOrSuppressed || injectedActive;
          if (!shouldShow) return snap;

          int sx = 0, sy = 0;
          if (ciOk) {
            sx = ci.ptScreenPos.x;
            sy = ci.ptScreenPos.y;
          } else if (ptOk) {
            sx = pt.x;
            sy = pt.y;
          } else if (injectedActive) {
            sx = static_cast<int>(InterlockedCompareExchange(&lastInjectedScrX, 0, 0));
            sy = static_cast<int>(InterlockedCompareExchange(&lastInjectedScrY, 0, 0));
          } else {
            return snap;
          }

          if (sx < srcLeft || sx >= srcLeft + srcW || sy < srcTop || sy >= srcTop + srcH) {
            return snap;
          }

          static HCURSOR s_fallbackArrow = LoadCursorW(nullptr, IDC_ARROW);
          HCURSOR hCur = (ciOk && ci.hCursor != nullptr) ? ci.hCursor : s_fallbackArrow;
          if (!hCur) return snap;

          snap.visible = true;
          snap.useDxgi = false;
          snap.x = sx;
          snap.y = sy;
          snap.hCur = hCur;
          snap.shapeKey = (static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hCur)) << 1);
          return snap;
        };

        auto drawGdiCursorToMemDc = [&](const CursorSnap& snap) {
          if (!snap.visible || !snap.hCur || !memDc) return;
          int xHot = 0, yHot = 0;
          ICONINFO ii{};
          if (GetIconInfo(snap.hCur, &ii)) {
            xHot = static_cast<int>(ii.xHotspot);
            yHot = static_cast<int>(ii.yHotspot);
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
          }
          int drawX = static_cast<int>(std::llround(
              (static_cast<double>(snap.x - xHot - srcLeft) * static_cast<double>(outW)) /
              static_cast<double>(std::max(1, srcW))));
          int drawY = static_cast<int>(std::llround(
              (static_cast<double>(snap.y - yHot - srcTop) * static_cast<double>(outH)) /
              static_cast<double>(std::max(1, srcH))));
          int sysCw = std::max(16, GetSystemMetrics(SM_CXCURSOR));
          int sysCh = std::max(16, GetSystemMetrics(SM_CYCURSOR));
          int drawW = std::max(12, static_cast<int>(std::llround(
              (static_cast<double>(sysCw) * static_cast<double>(outW)) /
              static_cast<double>(std::max(1, srcW)))));
          int drawH = std::max(12, static_cast<int>(std::llround(
              (static_cast<double>(sysCh) * static_cast<double>(outH)) /
              static_cast<double>(std::max(1, srcH)))));
          if (!DrawIconEx(memDc, drawX, drawY, snap.hCur, drawW, drawH, 0, nullptr, DI_NORMAL)) {
            static HCURSOR s_fallbackArrow = LoadCursorW(nullptr, IDC_ARROW);
            if (s_fallbackArrow && snap.hCur != s_fallbackArrow) {
              DrawIconEx(memDc, drawX, drawY, s_fallbackArrow, drawW, drawH, 0, nullptr, DI_NORMAL);
            }
          }
        };

        auto isCursorChanged = [&](const CursorSnap& snap) -> bool {
          return (snap.showOpt != lastCurShowOpt) ||
                 (snap.visible != lastCurVisible) ||
                 (snap.visible && (snap.x != lastCurX || snap.y != lastCurY || snap.shapeKey != lastCurShapeKey));
        };

        auto updateLastCursor = [&](const CursorSnap& snap) {
          lastCurShowOpt = snap.showOpt;
          lastCurVisible = snap.visible;
          lastCurX = snap.visible ? snap.x : INT_MIN;
          lastCurY = snap.visible ? snap.y : INT_MIN;
          lastCurShapeKey = snap.visible ? snap.shapeKey : 0;
        };

        bool sentViaDxgi = false;
        if (monIdx >= 0 && !dxgiDisabled) {
          WinDxgiDuplicator::Status dSt = dxgiDup.capture(srcLeft, srcTop, srcW, srcH, outW, outH, dxgiBuf);
          if (dSt == WinDxgiDuplicator::Status::CapturedNew && dxgiBuf.size() == static_cast<size_t>(outW) * static_cast<size_t>(outH) * 4u) {
            dxgiFailStreak = 0;
            bltFailStreak = 0;
            CursorSnap snap = sampleInteractiveCursor(true);
            bool curChanged = isCursorChanged(snap);
            if (snap.visible && ensureDib(outW, outH)) {
              std::memcpy(pBits, dxgiBuf.data(), dxgiBuf.size());
              if (snap.useDxgi) {
                if (!dxgiDup.drawPointerOntoBgra(static_cast<uint8_t*>(pBits), outW, outH, srcW, srcH)) {
                  drawGdiCursorToMemDc(snap);
                  GdiFlush();
                }
              } else {
                drawGdiCursorToMemDc(snap);
                GdiFlush();
              }
              pBitsValidForDxgi = true;
              pBitsDxgiW = outW;
              pBitsDxgiH = outH;
              sendEncodedFrame(static_cast<const uint8_t*>(pBits), outW, outH, outW * 4, curChanged);
            } else {
              pBitsValidForDxgi = false;
              sendEncodedFrame(dxgiBuf.data(), outW, outH, outW * 4, curChanged);
            }
            updateLastCursor(snap);
            sentViaDxgi = true;
          } else if (dSt == WinDxgiDuplicator::Status::Unchanged && dxgiDup.hasCachedFrame(outW, outH)) {
            dxgiFailStreak = 0;
            bltFailStreak = 0;
            CursorSnap snap = sampleInteractiveCursor(true);
            bool curChanged = isCursorChanged(snap);
            bool cfrOn = (InterlockedCompareExchange(&lockFps, 0, 0) != 0);
            bool needKeepalive = (lastFrameSentTick != 0 && (GetTickCount64() - lastFrameSentTick) >= 1000ULL);
            bool forceKeyNow = (InterlockedCompareExchange(&forceKeyFrame, 0, 0) != 0);
            if (curChanged || cfrOn || needKeepalive || forceKeyNow) {
              if (snap.visible && ensureDib(outW, outH)) {
                if (curChanged || !pBitsValidForDxgi || pBitsDxgiW != outW || pBitsDxgiH != outH) {
                  std::memcpy(pBits, dxgiBuf.data(), dxgiBuf.size());
                  if (snap.useDxgi) {
                    if (!dxgiDup.drawPointerOntoBgra(static_cast<uint8_t*>(pBits), outW, outH, srcW, srcH)) {
                      drawGdiCursorToMemDc(snap);
                      GdiFlush();
                    }
                  } else {
                    drawGdiCursorToMemDc(snap);
                    GdiFlush();
                  }
                  pBitsValidForDxgi = true;
                  pBitsDxgiW = outW;
                  pBitsDxgiH = outH;
                }
                sendEncodedFrame(static_cast<const uint8_t*>(pBits), outW, outH, outW * 4, curChanged);
              } else {
                pBitsValidForDxgi = false;
                sendEncodedFrame(dxgiBuf.data(), outW, outH, outW * 4, curChanged);
              }
              updateLastCursor(snap);
            }
            sentViaDxgi = true;
          } else if (dSt == WinDxgiDuplicator::Status::Failed) {
            pBitsValidForDxgi = false;
            if (++dxgiFailStreak >= 5) dxgiDisabled = true;
          }
        }

        if (!sentViaDxgi) {
        pBitsValidForDxgi = false;
        HDC desktopDc = GetDC(nullptr);
        if (desktopDc && ensureDib(outW, outH)) {
          BOOL bltOk = FALSE;
          if (outW == srcW && outH == srcH) {
            bltOk = BitBlt(memDc, 0, 0, outW, outH, desktopDc, srcLeft, srcTop, SRCCOPY);
          } else {
            SetStretchBltMode(memDc, COLORONCOLOR);
            bltOk = StretchBlt(memDc, 0, 0, outW, outH, desktopDc, srcLeft, srcTop, srcW, srcH, SRCCOPY);
          }
          if (!bltOk) {
            ReleaseDC(nullptr, desktopDc);
            desktopDc = nullptr;
            ++bltFailStreak;
            if (hDirectPipeUp != INVALID_HANDLE_VALUE && bltFailStreak >= 3) {
              postStatus(activeSessionId, "desktop_switched", "Desktop capture surface changed; reattaching...");
              InterlockedExchange(&desktopSwitchRespawn, 1);
              break;
            }
            sleepInterruptible(40);
            continue;
          }
          bltFailStreak = 0;
          CursorSnap snap = sampleInteractiveCursor(false);
          bool curChanged = isCursorChanged(snap);
          if (snap.visible) {
            drawGdiCursorToMemDc(snap);
          }
          GdiFlush();
          sendEncodedFrame(static_cast<const uint8_t*>(pBits), outW, outH, outW * 4, curChanged);
          updateLastCursor(snap);
        }
        if (desktopDc) ReleaseDC(nullptr, desktopDc);
        } // end if (!sentViaDxgi)
      } else {
        int outW = (curMaxWidth >= 1920) ? 1920 : 1280;
        int outH = (curMaxWidth >= 1920) ? 1080 : 720;
        if (ensureDib(outW, outH)) {
          if (InterlockedExchange(&ghostClearPending, 0L) != 0) {
            std::unordered_set<DWORD> ghostPids;
            DWORD myPid = GetCurrentProcessId();
            GhostCombinedEnumCtx clrCtx{};
            EnumDesktopWindows(hGhostDesk, collectGhostAllWindowsProc, reinterpret_cast<LPARAM>(&clrCtx));
            for (HWND hw : clrCtx.renderHwnds) {
              DWORD wp = 0;
              GetWindowThreadProcessId(hw, &wp);
              if (wp && wp != myPid) ghostPids.insert(wp);
              PostMessageW(hw, WM_CLOSE, 0, 0);
            }
            for (HWND hw : clrCtx.taskbarHwnds) {
              DWORD wp = 0;
              GetWindowThreadProcessId(hw, &wp);
              if (wp && wp != myPid) ghostPids.insert(wp);
              PostMessageW(hw, WM_CLOSE, 0, 0);
            }
            if (!ghostPids.empty()) {
              sleepInterruptible(250);
              for (DWORD wp : ghostPids) {
                HANDLE hp = OpenProcess(PROCESS_TERMINATE, FALSE, wp);
                if (hp) {
                  TerminateProcess(hp, 0);
                  CloseHandle(hp);
                }
              }
            }
            for (auto& kv : ghostWinCache) releaseGhostSurface(kv.second);
            ghostWinCache.clear();
            ghostRepositionedMenus.clear();
            ghostFocusHwnd = nullptr;
            ghostActiveTopHwnd = nullptr;
            lastHoveredMenuIdx = -1;
            lastGhostWindowsJson = "[]";
            postStatus(activeSessionId, "active", "Persistent Win32 Ghost Desktop cleared", "VitrineGhost", "", -2, "[]");
            InterlockedExchange(&forceKeyFrame, 1);
          }

          GhostCombinedEnumCtx combinedCtx{};
          EnumDesktopWindows(hGhostDesk, collectGhostAllWindowsProc, reinterpret_cast<LPARAM>(&combinedCtx));

          if (!winActions.empty()) {
            for (const auto& act : winActions) {
              uintptr_t targetPtr = parseHexWindowId(act.windowId);
              if (!targetPtr) continue;
              HWND targetHwnd = reinterpret_cast<HWND>(targetPtr);
              bool belongsToGhost = false;
              for (HWND th : combinedCtx.taskbarHwnds) {
                if (th == targetHwnd) { belongsToGhost = true; break; }
              }
              if (!belongsToGhost || !IsWindow(targetHwnd)) continue;
              if (act.action == "ghost_focus_window") {
                if (IsIconic(targetHwnd)) {
                  ShowWindow(targetHwnd, SW_RESTORE);
                  activateGhostWindowAndFocus(targetHwnd, targetHwnd);
                } else if (targetHwnd == ghostActiveTopHwnd) {
                  ShowWindow(targetHwnd, SW_MINIMIZE);
                  ghostActiveTopHwnd = nullptr;
                  ghostFocusHwnd = nullptr;
                } else {
                  activateGhostWindowAndFocus(targetHwnd, targetHwnd);
                }
                InterlockedExchange(&forceKeyFrame, 1);
              } else if (act.action == "ghost_close_window") {
                PostMessageW(targetHwnd, WM_SYSCOMMAND, SC_CLOSE, 0);
                InterlockedExchange(&forceKeyFrame, 1);
              }
            }
          }

          bool hadNonMoveInput = ghostLaunchedAny || !winActions.empty();
          for (const auto& ev : evs) {
            if (ev.kind != "mouse_move") hadNonMoveInput = true;
            applyGhostInput(ev, combinedCtx.renderHwnds, outW, outH, prevCanvasW, prevCanvasH);
          }

          if (hadNonMoveInput) {
            // Re-collect only when click/key/combo/launch/window action may have changed Z-order or rects
            combinedCtx.renderHwnds.clear();
            combinedCtx.taskbarHwnds.clear();
            EnumDesktopWindows(hGhostDesk, collectGhostAllWindowsProc, reinterpret_cast<LPARAM>(&combinedCtx));
          }

          auto& gctxHwnds = combinedCtx.renderHwnds;
          auto& taskbarHwnds = combinedCtx.taskbarHwnds;

          if ((!ghostActiveTopHwnd || !IsWindow(ghostActiveTopHwnd) || IsIconic(ghostActiveTopHwnd)) && !gctxHwnds.empty()) {
            ghostActiveTopHwnd = gctxHwnds.front();
          }

          if (hadNonMoveInput || lastGhostWinJsonTick == 0 || (loopStart - lastGhostWinJsonTick) >= 150ULL) {
            lastGhostWinJsonTick = loopStart;
            std::string curWinJson = serializeGhostTaskbarWindows(taskbarHwnds);
            if (curWinJson != lastGhostWindowsJson) {
              lastGhostWindowsJson = std::move(curWinJson);
              postStatus(
                  activeSessionId, "active",
                  "Isolated Win32 Ghost Desktop active (CreateDesktopW)",
                  ghostTag, "", -2, lastGhostWindowsJson);
            }
          }

          int maxR = outW;
          int maxB = outH;
          for (HWND hw : gctxHwnds) {
            RECT wrc{}, visRc{};
            getGhostVisibleFrameRect(hw, wrc, visRc);
            if (IsZoomed(hw)) {
              visRc.left = std::max(0L, visRc.left);
              visRc.top = std::max(0L, visRc.top);
              visRc.right = std::min<LONG>(outW, visRc.right);
              visRc.bottom = std::min<LONG>(outH, visRc.bottom);
            }
            if (visRc.right > maxR && visRc.right <= 3840) maxR = visRc.right;
            if (visRc.bottom > maxB && visRc.bottom <= 2160) maxB = visRc.bottom;
          }
          int canvasW = outW;
          int canvasH = outH;
          if (maxR > outW || maxB > outH) {
            canvasW = std::min(3840, std::max(maxR, (maxB * outW) / std::max(1, outH)));
            canvasH = std::min(2160, std::max(maxB, (canvasW * outH) / std::max(1, outW)));
          }
          prevCanvasW = canvasW;
          prevCanvasH = canvasH;

          bool useScaledStage = (canvasW > outW || canvasH > outH) && ensureGhostStage(canvasW, canvasH);
          HDC targetDc = useScaledStage ? ghostStageDc : memDc;

          RECT bgRc{ 0, 0, canvasW, canvasH };
          if (ghostBgBrush) FillRect(targetDc, &bgRc, ghostBgBrush);

          // Prune cached surfaces & repositioned menu records for closed windows
          for (auto it = ghostWinCache.begin(); it != ghostWinCache.end(); ) {
            bool alive = false;
            for (HWND hw : gctxHwnds) {
              if (hw == it->first) { alive = true; break; }
            }
            if (!alive) {
              releaseGhostSurface(it->second);
              ghostRepositionedMenus.erase(it->first);
              it = ghostWinCache.erase(it);
            } else {
              ++it;
            }
          }

          bool inputActiveRecently = (lastGhostInputTick > 0 && loopStart >= lastGhostInputTick && (loopStart - lastGhostInputTick) < 600ULL);

          // Composite windows back-to-front using per-window cached surfaces so background
          // windows don't trigger O(N) PrintWindow calls every frame (keeps 60 FPS locked & prevents shimmer).
          bool didBgRefreshThisFrame = false;
          size_t bgStartIdx = gctxHwnds.empty() ? 0 : (bgRefreshCursor % gctxHwnds.size());
          for (int idx = static_cast<int>(gctxHwnds.size()) - 1; idx >= 0; --idx) {
            HWND hw = gctxHwnds[idx];
            RECT wrc{}, visRc{};
            getGhostVisibleFrameRect(hw, wrc, visRc);
            int ww = wrc.right - wrc.left;
            int wh = wrc.bottom - wrc.top;
            if (ww <= 0 || wh <= 0 || ww > 4096 || wh > 4096) continue;

            wchar_t cls[64]{};
            GetClassNameW(hw, cls, 63);
            bool isMenu = (_wcsicmp(cls, L"#32768") == 0);
            bool isPopup = isMenu || isGhostPopupOrMenuClass(cls);
            bool isClassicWin32 =
                isMenu ||
                _wcsicmp(cls, L"#32770") == 0 ||
                _wcsicmp(cls, L"MMCMainFrame") == 0 ||
                _wcsicmp(cls, L"RegEdit_RegEdit") == 0 ||
                _wcsicmp(cls, L"ConsoleWindowClass") == 0 ||
                _wcsicmp(cls, L"VitrineGhostExplorerWnd") == 0 ||
                _wcsicmp(cls, L"VitrineGhostControlPanelWnd") == 0;

            // Auto-reposition context menus that appeared at (0,0) on an inactive Ghost desktop
            if (isMenu && ghostRepositionedMenus.find(hw) == ghostRepositionedMenus.end() &&
                wrc.left <= 16 && wrc.top <= 16 &&
                lastGhostRClickTick > 0 && loopStart >= lastGhostRClickTick && (loopStart - lastGhostRClickTick) < 600ULL &&
                (lastGhostRClickX > 40 || lastGhostRClickY > 40)) {
              int targetX = std::max(0, std::min(canvasW - ww, lastGhostRClickX));
              int targetY = std::max(0, std::min(canvasH - wh, lastGhostRClickY));
              SetWindowPos(hw, HWND_TOPMOST, targetX, targetY, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE);
              ghostRepositionedMenus.insert(hw);
              getGhostVisibleFrameRect(hw, wrc, visRc);
              ww = wrc.right - wrc.left;
              wh = wrc.bottom - wrc.top;
              if (ww <= 0 || wh <= 0 || ww > 4096 || wh > 4096) continue;
            }

            GhostWinSurface& surf = ensureGhostWinSurface(hw, ww, wh);
            if (!surf.dc || !surf.bmp) continue;

            bool isInteractiveTop = (hw == ghostActiveTopHwnd || hw == ghostDragHwnd || isPopup);
            uint64_t ageMs = (surf.lastCaptureTick > 0 && loopStart >= surf.lastCaptureTick)
                ? (loopStart - surf.lastCaptureTick)
                : 999999ULL;

            bool shouldRefresh = false;
            if (!surf.valid) {
              shouldRefresh = true;
            } else if (hadNonMoveInput && isInteractiveTop) {
              shouldRefresh = true;
            } else if (isPopup) {
              shouldRefresh = ageMs >= (inputActiveRecently ? 80ULL : 250ULL);
            } else if (isInteractiveTop) {
              shouldRefresh = ageMs >= (inputActiveRecently ? 55ULL : 350ULL);
            } else if (!didBgRefreshThisFrame && ageMs >= 450ULL) {
              size_t uIdx = static_cast<size_t>(idx);
              if (uIdx >= bgStartIdx || gctxHwnds.size() <= 2) {
                shouldRefresh = true;
                didBgRefreshThisFrame = true;
                bgRefreshCursor = uIdx + 1;
              }
            }

            if (shouldRefresh) {
              HDC dstPrint = ensurePrintScratch(ww, wh) ? printScratchDc : surf.dc;
              if (dstPrint != surf.dc) {
                if (surf.valid) {
                  BitBlt(dstPrint, 0, 0, ww, wh, surf.dc, 0, 0, SRCCOPY);
                } else if (ghostBgBrush) {
                  RECT scratchRc{ 0, 0, ww, wh };
                  FillRect(dstPrint, &scratchRc, ghostBgBrush);
                }
              }
              bool printed = false;
              if (isClassicWin32) {
                printed = (PrintWindow(hw, dstPrint, 0) != FALSE);
                if (!printed) printed = (PrintWindow(hw, dstPrint, PW_RENDERFULLCONTENT) != FALSE);
              } else {
                printed = (PrintWindow(hw, dstPrint, PW_RENDERFULLCONTENT) != FALSE);
                if (!printed) printed = (PrintWindow(hw, dstPrint, 0) != FALSE);
              }
              if (printed) {
                if (dstPrint != surf.dc) {
                  BitBlt(surf.dc, 0, 0, ww, wh, dstPrint, 0, 0, SRCCOPY);
                }
              } else if (!surf.valid) {
                RECT clearRc{ 0, 0, ww, wh };
                if (ghostBgBrush) FillRect(surf.dc, &clearRc, ghostBgBrush);
                DWORD_PTR prRes = 0;
                SendMessageTimeoutW(
                    hw, WM_PRINT, reinterpret_cast<WPARAM>(surf.dc),
                    PRF_CLIENT | PRF_NONCLIENT | PRF_CHILDREN | PRF_ERASEBKGND | PRF_OWNED,
                    SMTO_ABORTIFHUNG, 50, &prRes);
              }
              surf.lastCaptureTick = loopStart;
              surf.valid = true;
            }

            int cropL = std::max(0, static_cast<int>(visRc.left - wrc.left));
            int cropT = std::max(0, static_cast<int>(visRc.top - wrc.top));
            int visW = std::max(1, std::min(ww - cropL, static_cast<int>(visRc.right - visRc.left)));
            int visH = std::max(1, std::min(wh - cropT, static_cast<int>(visRc.bottom - visRc.top)));
            BitBlt(targetDc, visRc.left, visRc.top, visW, visH, surf.dc, cropL, cropT, SRCCOPY);
          }
          if (!didBgRefreshThisFrame && !gctxHwnds.empty()) {
            bgRefreshCursor = 0;
          }

          if (InterlockedCompareExchange(&showRemoteCursor, 0, 0) != 0 && ghostCursorX >= 0 && ghostCursorY >= 0) {
            static HCURSOR s_ghostArrow = LoadCursorW(nullptr, IDC_ARROW);
            if (s_ghostArrow) {
              int curW = std::max(16, GetSystemMetrics(SM_CXCURSOR));
              int curH = std::max(16, GetSystemMetrics(SM_CYCURSOR));
              DrawIconEx(targetDc, ghostCursorX, ghostCursorY, s_ghostArrow, curW, curH, 0, nullptr, DI_NORMAL);
            }
          }

          if (useScaledStage) {
            SetStretchBltMode(memDc, COLORONCOLOR);
            StretchBlt(memDc, 0, 0, outW, outH, ghostStageDc, 0, 0, canvasW, canvasH, SRCCOPY);
          }

          GdiFlush();
          sendEncodedFrame(static_cast<const uint8_t*>(pBits), outW, outH, outW * 4);
        }
      }

      int fps = static_cast<int>(InterlockedCompareExchange(&targetFps, 0, 0));
      uint64_t frameUs = 1000000ULL / static_cast<uint64_t>(std::max(2, fps));
      if (nextCaptureUs == 0 || fps != lastPacedFps) {
        nextCaptureUs = loopStartUs + frameUs;
        lastPacedFps = fps;
      } else {
        nextCaptureUs += frameUs;
        uint64_t nowCheck = nowMonotonicUs();
        if (nowCheck > nextCaptureUs + frameUs * 2ULL) {
          nextCaptureUs = nowCheck + frameUs;
        }
      }
      while (InterlockedCompareExchange(&stopFlag, 0, 0) == 0) {
        uint64_t nowU = nowMonotonicUs();
        if (nowU >= nextCaptureUs) break;
        uint64_t remUs = nextCaptureUs - nowU;
        if (remUs > 2500ULL) {
          sleepInterruptible(static_cast<DWORD>((remUs - 2000ULL) / 1000ULL));
        } else {
          SwitchToThread();
        }
      }
    }

    stopAnnOverlay();

    InterlockedExchange(&stopFlag, 1);
    if (hStopEvent) SetEvent(hStopEvent);
    if (hInputThread) {
      if (hInputEvent) SetEvent(hInputEvent);
      WaitForSingleObject(hInputThread, INFINITE);
      CloseHandle(hInputThread);
      hInputThread = nullptr;
    }

    if (hGhostUiaThread) {
      InterlockedExchange(&ghostUiaStopFlag, 1);
      if (hGhostUiaEvent) SetEvent(hGhostUiaEvent);
      WaitForSingleObject(hGhostUiaThread, 1500);
      CloseHandle(hGhostUiaThread);
      hGhostUiaThread = nullptr;
    }
    if (hGhostUiaEvent) {
      CloseHandle(hGhostUiaEvent);
      hGhostUiaEvent = nullptr;
    }
    if (printScratchDc && printScratchOld) {
      SelectObject(printScratchDc, printScratchOld);
      printScratchOld = nullptr;
    }
    if (printScratchBmp) { DeleteObject(printScratchBmp); printScratchBmp = nullptr; }
    if (printScratchDc) { DeleteDC(printScratchDc); printScratchDc = nullptr; }
    for (auto& kv : ghostWinCache) {
      releaseGhostSurface(kv.second);
    }
    ghostWinCache.clear();
    ghostRepositionedMenus.clear();
    if (ghostUia) {
      ghostUia->Release();
      ghostUia = nullptr;
    }
    if (ghostComInit) {
      CoUninitialize();
      ghostComInit = false;
    }

    if (ghostBgBrush) DeleteObject(ghostBgBrush);

    if (hPrevDesk) CloseDesktop(hPrevDesk);
    if (ghostStageDc && ghostStageOldBmp) {
      SelectObject(ghostStageDc, ghostStageOldBmp);
      ghostStageOldBmp = nullptr;
    }
    if (ghostStageBmp) DeleteObject(ghostStageBmp);
    if (ghostStageDc) DeleteDC(ghostStageDc);
    if (memDc && oldDibBmp) {
      SelectObject(memDc, oldDibBmp);
      oldDibBmp = nullptr;
    }
    if (hBmp) DeleteObject(hBmp);
    if (memDc) DeleteDC(memDc);
    h264Enc.shutdown();
    privacyCtl.reset();
  }

  void runSessionProxyLoop() {
    uint64_t respawnWindowStart = GetTickCount64();
    int respawnCount = 0;
    int spawnRetryCount = 0;
    while (InterlockedCompareExchange(&stopFlag, 0, 0) == 0 && wsPtr && wsPtr->isConnected()) {
      DWORD targetSess = 0xFFFFFFFFu;
      if (mode == "ghost") {
        targetSess = findGhostTargetSessionId();
      } else {
        targetSess = WTSGetActiveConsoleSessionId();
        if (targetSess == 0xFFFFFFFFu || targetSess == 0) {
          for (int waitIdx = 0; waitIdx < 20 && InterlockedCompareExchange(&stopFlag, 0, 0) == 0; ++waitIdx) {
            sleepInterruptible(150);
            DWORD candSess = WTSGetActiveConsoleSessionId();
            if (candSess != 0xFFFFFFFFu && candSess != 0) {
              targetSess = candSess;
              break;
            }
          }
          if (targetSess == 0xFFFFFFFFu || targetSess == 0) {
            targetSess = findTargetInteractiveSessionId();
          }
        }
      }
      uint64_t pipeRand = 0;
      if (!fillRandomBytes(&pipeRand, sizeof(pipeRand))) {
        postStatus(activeSessionId, "error", "Failed generating CSPRNG identifier for Session 0->1 media IPC pipes");
        return;
      }
      std::wstring pipePrefix = L"\\\\.\\pipe\\VitrineMedia_" +
          utf8ToWide(sanitizeIdentifier(activeSessionId, "s", 24)) + L"_" +
          utf8ToWide(fmtUint64(pipeRand));
      std::wstring pipeUpName = pipePrefix + L"_up";
      std::wstring pipeDnName = pipePrefix + L"_dn";

    PSECURITY_DESCRIPTOR pPipeSd = nullptr;
    SECURITY_ATTRIBUTES pipeSa{};
    pipeSa.nLength = sizeof(pipeSa);
    pipeSa.bInheritHandle = FALSE;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;SY)", SDDL_REVISION_1, &pPipeSd, nullptr) ||
        !pPipeSd) {
      postStatus(activeSessionId, "error", "Failed to construct fail-closed DACL for media IPC pipes");
      return;
    }
    pipeSa.lpSecurityDescriptor = pPipeSd;

    HANDLE newPipeUp = CreateNamedPipeW(
        pipeUpName.c_str(),
        PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1,
        256 * 1024,
        4 * 1024 * 1024,
        5000,
        &pipeSa);
    HANDLE newPipeDn = CreateNamedPipeW(
        pipeDnName.c_str(),
        PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1,
        256 * 1024,
        64 * 1024,
        5000,
        &pipeSa);
    LocalFree(pPipeSd);
    if (newPipeUp == INVALID_HANDLE_VALUE || newPipeDn == INVALID_HANDLE_VALUE) {
      postStatus(activeSessionId, "error", "Failed to create Session 0->1 unidirectional media IPC pipes");
      if (newPipeUp != INVALID_HANDLE_VALUE) CloseHandle(newPipeUp);
      if (newPipeDn != INVALID_HANDLE_VALUE) CloseHandle(newPipeDn);
      return;
    }

    EnterCriticalSection(&proxyCs);
    EnterCriticalSection(&pipeWriteCs);
    if (InterlockedCompareExchange(&stopFlag, 0, 0) != 0) {
      LeaveCriticalSection(&pipeWriteCs);
      LeaveCriticalSection(&proxyCs);
      CloseHandle(newPipeUp);
      CloseHandle(newPipeDn);
      return;
    }
    hPipeUp = newPipeUp;
    hPipeDn = newPipeDn;
    LeaveCriticalSection(&pipeWriteCs);
    LeaveCriticalSection(&proxyCs);

    HANDLE hSelfTok = nullptr, hDupTok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), MAXIMUM_ALLOWED, &hSelfTok)) {
      enablePrivilege(hSelfTok, SE_ASSIGNPRIMARYTOKEN_NAME);
      enablePrivilege(hSelfTok, SE_INCREASE_QUOTA_NAME);
      enablePrivilege(hSelfTok, SE_TCB_NAME);
      if (DuplicateTokenEx(hSelfTok, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation, TokenPrimary, &hDupTok)) {
        SetTokenInformation(hDupTok, TokenSessionId, &targetSess, sizeof(targetSess));
        DWORD uiAccess = 1;
        SetTokenInformation(hDupTok, TokenUIAccess, &uiAccess, sizeof(uiAccess));
      }
      CloseHandle(hSelfTok);
    }
    if (!hDupTok) {
      postStatus(activeSessionId, "error", "Failed to duplicate LocalSystem token for active console session");
      cleanupSessionProxyResources();
      return;
    }

    // Keep Ghost session helper and spawned desktop apps out of a kill-on-close Job Object
    // so disconnecting or switching between Ghost and Interactive never resets VitrineGhost.
    HANDLE newJob = (mode == "ghost") ? nullptr : createKillOnCloseJob();
    EnterCriticalSection(&proxyCs);
    hHelperJob = newJob;
    LeaveCriticalSection(&proxyCs);

    wchar_t exeBuf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
    int curFps = static_cast<int>(InterlockedCompareExchange(&targetFps, 0, 0));
    int curMaxW = static_cast<int>(InterlockedCompareExchange(&targetMaxWidth, 0, 0));
    int curQual = static_cast<int>(InterlockedCompareExchange(&jpegQuality, 0, 0));
    int curMon = static_cast<int>(InterlockedCompareExchange(&activeMonitorIndex, 0, 0));
    int curCodecId = static_cast<int>(InterlockedCompareExchange(&useH264, 0, 0));
    int curShowCursor = (InterlockedCompareExchange(&showRemoteCursor, 0, 0) != 0) ? 1 : 0;
    std::wstring cmdLine = L"\"" + std::wstring(exeBuf) + L"\" --media-helper \"" + pipePrefix + L"\" \"" +
        utf8ToWide(sanitizeIdentifier(activeSessionId, "s", 64)) + L"\" \"" +
        utf8ToWide(mode) + L"\" " + utf8ToWide(fmtInt(curFps)) + L" " +
        utf8ToWide(fmtInt(curMaxW)) + L" " + utf8ToWide(fmtInt(curQual)) + L" " +
        utf8ToWide(fmtInt(curMon)) + L" " + utf8ToWide(fmtInt(curCodecId)) + L" " +
        utf8ToWide(fmtInt(curShowCursor));
    std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
    cmdBuf.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
    PROCESS_INFORMATION pi{};
    BOOL launched = CreateProcessAsUserW(
        hDupTok,
        exeBuf,
        cmdBuf.data(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_NO_WINDOW | CREATE_SUSPENDED,
        nullptr,
        nullptr,
        &si,
        &pi);
    CloseHandle(hDupTok);

    if (!launched) {
      DWORD launchErr = GetLastError();
      cleanupSessionProxyResources();
      if (InterlockedCompareExchange(&stopFlag, 0, 0) == 0 && wsPtr && wsPtr->isConnected() && ++spawnRetryCount <= 8) {
        postStatus(activeSessionId, "desktop_switched", "Waiting for desktop session to become ready...");
        sleepInterruptible(350);
        continue;
      }
      postStatus(activeSessionId, "error", "CreateProcessAsUserW failed launching session media helper (err=" + fmtInt(static_cast<int64_t>(launchErr)) + ")");
      return;
    }

    DWORD helperPid = pi.dwProcessId;
    HANDLE hProcForWait = nullptr;
    EnterCriticalSection(&proxyCs);
    if (InterlockedCompareExchange(&stopFlag, 0, 0) != 0) {
      LeaveCriticalSection(&proxyCs);
      TerminateProcess(pi.hProcess, 0);
      CloseHandle(pi.hThread);
      CloseHandle(pi.hProcess);
      cleanupSessionProxyResources();
      return;
    }
    hHelperProc = pi.hProcess;
    if (hHelperJob) AssignProcessToJobObject(hHelperJob, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    DuplicateHandle(GetCurrentProcess(), hHelperProc, GetCurrentProcess(), &hProcForWait, SYNCHRONIZE, FALSE, 0);
    LeaveCriticalSection(&proxyCs);

    bool pipesConnected =
        connectNamedPipeInterruptible(newPipeUp, hStopEvent, hProcForWait, 5000) &&
        connectNamedPipeInterruptible(newPipeDn, hStopEvent, hProcForWait, 5000);
    if (hProcForWait) CloseHandle(hProcForWait);
    if (!pipesConnected) {
      cleanupSessionProxyResources();
      if (InterlockedCompareExchange(&stopFlag, 0, 0) == 0 && wsPtr && wsPtr->isConnected() && ++spawnRetryCount <= 8) {
        postStatus(activeSessionId, "desktop_switched", "Waiting for desktop session to become ready...");
        sleepInterruptible(350);
        continue;
      }
      if (InterlockedCompareExchange(&stopFlag, 0, 0) == 0) {
        postStatus(activeSessionId, "error", "Session media helper failed to connect unidirectional IPC pipes");
      }
      return;
    }
    spawnRetryCount = 0;

    ULONG clientPidUp = 0;
    ULONG clientPidDn = 0;
    if (!GetNamedPipeClientProcessId(newPipeUp, &clientPidUp) ||
        !GetNamedPipeClientProcessId(newPipeDn, &clientPidDn) ||
        clientPidUp != helperPid ||
        clientPidDn != helperPid) {
      postStatus(activeSessionId, "error", "Session media helper client process identity verification failed");
      cleanupSessionProxyResources();
      return;
    }

    LONG curCodecAfter = InterlockedCompareExchange(&useH264, 0, 0);
    if (curCodecAfter >= 1 && curCodecAfter <= 3) {
      const std::string codecMsg = std::string("{\"type\":\"set_codec\",\"codec\":\"") + codecIdToName(curCodecAfter) + "\"}";
      pipeSendPacket(newPipeDn, 3, codecMsg.data(), static_cast<uint32_t>(codecMsg.size()));
    }
    if (InterlockedCompareExchange(&showRemoteCursor, 0, 0) == 0) {
      const std::string curMsg = "{\"type\":\"set_cursor_options\",\"showRemoteCursor\":false}";
      pipeSendPacket(newPipeDn, 3, curMsg.data(), static_cast<uint32_t>(curMsg.size()));
    }

    HANDLE hIoEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    uint8_t pktType = 0;
    std::vector<uint8_t> payload;
    while (hIoEv && InterlockedCompareExchange(&stopFlag, 0, 0) == 0 && wsPtr && wsPtr->isConnected()) {
      if (!pipeRecvPacket(newPipeUp, hStopEvent, hIoEv, pktType, payload)) break;
      if (InterlockedCompareExchange(&stopFlag, 0, 0) != 0) break;
      if (pktType == 1 && !payload.empty()) {
        wsPtr->sendBinary(payload.data(), payload.size());
      } else if (pktType == 2 && !payload.empty()) {
        wsPtr->sendText(std::string(payload.begin(), payload.end()));
      }
    }
    if (hIoEv) CloseHandle(hIoEv);

    DWORD helperExitCode = 0;
    bool shouldRespawn = false;
    if (InterlockedCompareExchange(&stopFlag, 0, 0) == 0 && wsPtr && wsPtr->isConnected()) {
      HANDLE hWaitCopy = nullptr;
      EnterCriticalSection(&proxyCs);
      // Close outbound command pipe first so the helper reader thread unblocks immediately
      closePipeHandleSafe(hPipeDn, true);
      if (hHelperProc) {
        DuplicateHandle(GetCurrentProcess(), hHelperProc, GetCurrentProcess(), &hWaitCopy,
            SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0);
      }
      LeaveCriticalSection(&proxyCs);
      if (hWaitCopy) {
        WaitForSingleObject(hWaitCopy, 2000);
        GetExitCodeProcess(hWaitCopy, &helperExitCode);
        CloseHandle(hWaitCopy);
      }
      if (helperExitCode != kHelperFatalExitCode) {
        shouldRespawn = true;
      }
    }
    cleanupSessionProxyResources();
    if (shouldRespawn) {
      uint64_t nowR = GetTickCount64();
      if (nowR - respawnWindowStart > 60000ULL) {
        respawnWindowStart = nowR;
        respawnCount = 0;
      }
      if (++respawnCount <= 30) {
        if (helperExitCode != kHelperDesktopSwitchExitCode) {
          postStatus(activeSessionId, "desktop_switched", "Reattaching capture after desktop transition...");
        }
        InterlockedExchange(&forceKeyFrame, 1);
        InterlockedExchange(&forceH264Keyframe, 1);
        sleepInterruptible(150);
        continue;
      }
    }
    break;
    }
  }

  static DWORD WINAPI helperReaderThreadProc(LPVOID param) {
    auto* mgr = static_cast<WinMediaSessionManager*>(param);
    HANDLE hIoEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!hIoEv) {
      InterlockedExchange(&mgr->pipeClosedFlag, 1);
      InterlockedExchange(&mgr->stopFlag, 1);
      if (mgr->hStopEvent) SetEvent(mgr->hStopEvent);
      return 0;
    }
    uint8_t pktType = 0;
    std::vector<uint8_t> payload;
    while (InterlockedCompareExchange(&mgr->stopFlag, 0, 0) == 0 && mgr->hDirectPipeDn != INVALID_HANDLE_VALUE) {
      if (!pipeRecvPacket(mgr->hDirectPipeDn, mgr->hStopEvent, hIoEv, pktType, payload)) {
        InterlockedExchange(&mgr->pipeClosedFlag, 1);
        InterlockedExchange(&mgr->stopFlag, 1);
        if (mgr->hStopEvent) SetEvent(mgr->hStopEvent);
        break;
      }
      if (pktType == 3 && !payload.empty()) {
        std::string raw(payload.begin(), payload.end());
        JsonVal msg;
        if (parseJson(raw, msg) && msg.type == JsonVal::J_OBJ) {
          mgr->handleControlMessage(msg, msg.getStr("type"));
        }
      }
    }
    CloseHandle(hIoEv);
    return 0;
  }

 public:
  static int runAsSessionHelper(
      const std::wstring& pipePrefix,
      const std::string& sid,
      const std::string& modeStr,
      int fps,
      int maxW,
      int qual,
      int monIdx = 0,
      int initCodecId = 0,
      bool initShowCursor = true) {
    // Do NOT call enableDpiAwareness() before SetThreadDesktop() in runCaptureLoop()
    WinMediaSessionManager mgr;
    mgr.activeSessionId = sid;
    mgr.mode = modeStr.empty() ? "interactive" : modeStr;
    InterlockedExchange(&mgr.targetFps, static_cast<LONG>(std::max(2, std::min(60, fps))));
    InterlockedExchange(&mgr.targetMaxWidth, static_cast<LONG>(std::max(640, std::min(3840, maxW))));
    InterlockedExchange(&mgr.jpegQuality, static_cast<LONG>(std::max(30, std::min(95, qual))));
    InterlockedExchange(&mgr.activeMonitorIndex, static_cast<LONG>(std::max(-1, std::min(32, monIdx))));
    InterlockedExchange(&mgr.useH264, static_cast<LONG>(std::max(0, std::min(3, initCodecId))));
    InterlockedExchange(&mgr.showRemoteCursor, initShowCursor ? 1 : 0);
    mgr.launchDefaultPending = (mgr.mode == "ghost");

    std::wstring pipeUpName = pipePrefix + L"_up";
    std::wstring pipeDnName = pipePrefix + L"_dn";

    for (int i = 0; i < 30; ++i) {
      if (mgr.hDirectPipeUp == INVALID_HANDLE_VALUE) {
        mgr.hDirectPipeUp = CreateFileW(pipeUpName.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
      }
      if (mgr.hDirectPipeDn == INVALID_HANDLE_VALUE) {
        mgr.hDirectPipeDn = CreateFileW(pipeDnName.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
      }
      if (mgr.hDirectPipeUp != INVALID_HANDLE_VALUE && mgr.hDirectPipeDn != INVALID_HANDLE_VALUE) break;
      Sleep(100);
    }
    if (mgr.hDirectPipeUp == INVALID_HANDLE_VALUE || mgr.hDirectPipeDn == INVALID_HANDLE_VALUE) {
      mgr.closePipeHandleSafe(mgr.hDirectPipeUp, false);
      mgr.closePipeHandleSafe(mgr.hDirectPipeDn, false);
      return 1;
    }

    HANDLE hReader = CreateThread(nullptr, 0, helperReaderThreadProc, &mgr, 0, nullptr);
    mgr.runCaptureLoop();

    InterlockedExchange(&mgr.stopFlag, 1);
    if (mgr.hStopEvent) SetEvent(mgr.hStopEvent);
    if (mgr.hDirectPipeDn != INVALID_HANDLE_VALUE) {
      CancelIoEx(mgr.hDirectPipeDn, nullptr);
    }
    mgr.closePipeHandleSafe(mgr.hDirectPipeUp, false);
    mgr.cleanupGhostDesktop();
    if (hReader) {
      WaitForSingleObject(hReader, 2000);
      CloseHandle(hReader);
      hReader = nullptr;
    }
    mgr.closePipeHandleSafe(mgr.hDirectPipeDn, false);
    if (InterlockedCompareExchange(&mgr.desktopSwitchRespawn, 0, 0) != 0) {
      return static_cast<int>(kHelperDesktopSwitchExitCode);
    }
    if (InterlockedCompareExchange(&mgr.fatalErrorFlag, 0, 0) != 0) {
      return static_cast<int>(kHelperFatalExitCode);
    }
    return 0;
  }

 private:
  static DWORD WINAPI proxyThreadProc(LPVOID param) {
    static_cast<WinMediaSessionManager*>(param)->runSessionProxyLoop();
    return 0;
  }

  static DWORD WINAPI interactiveInputThreadProc(LPVOID param) {
    auto* self = static_cast<WinMediaSessionManager*>(param);
    HDESK hBoundDesk = nullptr;
    auto bindDesktop = [&]() {
      HDESK hDesk = OpenInputDesktop(0, FALSE, MAXIMUM_ALLOWED);
      if (!hDesk) {
        hDesk = OpenInputDesktop(
            0, FALSE,
            DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS | DESKTOP_SWITCHDESKTOP | GENERIC_READ | GENERIC_WRITE);
      }
      if (hDesk) {
        if (SetThreadDesktop(hDesk)) {
          if (hBoundDesk) CloseDesktop(hBoundDesk);
          hBoundDesk = hDesk;
        } else {
          CloseDesktop(hDesk);
        }
      }
    };
    bindDesktop();
    InterlockedExchange(&self->inputDeskDirty, 0);

    HANDLE waits[2] = {self->hStopEvent, self->hInputEvent};
    while (InterlockedCompareExchange(&self->stopFlag, 0, 0) == 0) {
      if (InterlockedExchange(&self->inputDeskDirty, 0) != 0) {
        bindDesktop();
      }
      std::vector<InboundMediaEvent> batch;
      EnterCriticalSection(&self->cs);
      batch.swap(self->inputQueue);
      LeaveCriticalSection(&self->cs);

      if (!batch.empty()) {
        int ow = 1920, oh = 1080, sl = 0, st = 0, sw = 1920, sh = 1080;
        EnterCriticalSection(&self->inputGeomCs);
        ow = self->sharedOutW;
        oh = self->sharedOutH;
        sl = self->sharedSrcLeft;
        st = self->sharedSrcTop;
        sw = self->sharedSrcW;
        sh = self->sharedSrcH;
        LeaveCriticalSection(&self->inputGeomCs);
        for (const auto& ev : batch) {
          if (InterlockedCompareExchange(&self->stopFlag, 0, 0) != 0) break;
          self->applyInteractiveInput(ev, ow, oh, sl, st, sw, sh);
        }
        continue;
      }

      DWORD wr = WaitForMultipleObjects(2, waits, FALSE, 500);
      if (wr == WAIT_OBJECT_0) break;
    }
    if (hBoundDesk) CloseDesktop(hBoundDesk);
    return 0;
  }

  static DWORD WINAPI workerProc(LPVOID param) {
    static_cast<WinMediaSessionManager*>(param)->runCaptureLoop();
    return 0;
  }
};

}  // namespace vitrine

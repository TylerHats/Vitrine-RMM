// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include <windows.h>
#include <d3d11.h>
#include <mfapi.h>
#if defined(__SSE2__)
#include <emmintrin.h>
#endif
#include <mfidl.h>
#include <mfobjects.h>
#include <mftransform.h>
#include <mferror.h>
#include <oaidl.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

namespace vitrine_h264 {

enum class VideoCodec : int {
  H264 = 1,
  VP9 = 2,
  AV1 = 3
};

struct VideoEncoderCap {
  std::string codec;    // "h264" | "vp9" | "av1"
  bool hw = false;
  std::string backend;  // "mf_hw" | "mf_sw" | "nvenc" | "amf" | "qsv" | "ffmpeg" | "software"
};

struct VideoDecoderCap {
  std::string codec;    // "h264" | "vp9" | "av1"
  bool hw = false;
  std::string backend;  // "mf_hw" | "mf_sw" | "nvenc" | "amf" | "qsv"
};

// Inline GUID definitions avoid linking -lmfuuid or -lole32 statically, preserving headless Server Core compatibility
static const GUID kClsidCmsH264EncoderMft = {0x6ca50344, 0x051a, 0x4ded, {0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35}};
static const GUID kMftCategoryVideoDecoder = {0xd6c02d4b, 0x6833, 0x45b4, {0x97, 0x1a, 0x05, 0xa4, 0xb0, 0x4b, 0xab, 0x91}};
static const GUID kMftCategoryVideoEncoder = {0xf79eac7d, 0xe545, 0x4387, {0xbd, 0xee, 0xd6, 0x47, 0xd7, 0xbd, 0xe4, 0x2a}};
static const GUID kIidImfTransform = {0xbf94c121, 0x5b05, 0x4e6f, {0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d}};
static const GUID kIidImfMediaEventGenerator = {0x2cd0bd52, 0xbcd5, 0x4b89, {0xb6, 0x2c, 0xea, 0xdc, 0x0c, 0x03, 0x1e, 0x7d}};
static const GUID kIidICodecApi = {0x901db4c7, 0x31ce, 0x41a2, {0x85, 0xdc, 0x8f, 0xa0, 0xbf, 0x41, 0xb8, 0xda}};
static const GUID kMfMediaTypeVideo = {0x73646976, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}};
static const GUID kMfVideoFormatH264 = {0x34363248, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}};
static const GUID kMfVideoFormatVp90 = {0x30395056, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}};
static const GUID kMfVideoFormatAv1 = {0x31305641, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}};
static const GUID kMfVideoFormatNv12 = {0x3231564e, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}};
static const GUID kMfMtMajorType = {0x48eba18e, 0xf8c9, 0x4687, {0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f}};
static const GUID kMfMtSubtype = {0xf7e34c9a, 0x42e8, 0x4714, {0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5}};
static const GUID kMfMtFrameSize = {0x1652c33d, 0xd6b2, 0x4012, {0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d}};
static const GUID kMfMtFrameRate = {0xc459a2e8, 0x3d2c, 0x4e44, {0xb1, 0x32, 0xfe, 0xe5, 0x15, 0x6c, 0x7b, 0xb0}};
static const GUID kMfMtPixelAspectRatio = {0xc6376a1e, 0x8d0a, 0x4027, {0xbe, 0x45, 0x6d, 0x9a, 0x0a, 0xd3, 0x9b, 0xb6}};
static const GUID kMfMtInterlaceMode = {0xe2724bb8, 0xe676, 0x4806, {0xb4, 0xb2, 0xa8, 0xd6, 0xef, 0xb4, 0x4c, 0xcd}};
static const GUID kMfMtAvgBitrate = {0x20332624, 0xfb0d, 0x4d9e, {0xbd, 0x0d, 0xcb, 0xf6, 0x78, 0x6c, 0x10, 0x2e}};
static const GUID kMfMtDefaultStride = {0x644b4e48, 0x1e02, 0x4516, {0xb0, 0xeb, 0xc0, 0x1c, 0xa9, 0xd4, 0x9a, 0xc6}};
static const GUID kMfMtMpeg2Profile = {0xad76a80b, 0x2d5c, 0x4e0b, {0xb3, 0x75, 0x64, 0xe5, 0x20, 0x13, 0x70, 0x36}};
static const GUID kMfSaD3d11Aware = {0x206b4fc8, 0xfcf9, 0x4c51, {0xaf, 0xe3, 0x97, 0x64, 0x36, 0x9e, 0x33, 0xa0}};
static const GUID kIidId3d10Multithread = {0x9b7e4e00, 0x342c, 0x4106, {0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0}};
static const GUID kMfTransformAsync = {0xf81a699a, 0x649a, 0x497d, {0x8c, 0x73, 0x29, 0xf8, 0xfe, 0xd6, 0xad, 0x7a}};
static const GUID kMfTransformAsyncUnlock = {0xe5666d6b, 0x3422, 0x4eb6, {0xa4, 0x21, 0xda, 0x7d, 0xb1, 0xf8, 0xe2, 0x07}};
static const GUID kMftFriendlyNameAttribute = {0x314ffbae, 0x5b41, 0x4c95, {0x9c, 0x19, 0x4e, 0x7d, 0x58, 0x6f, 0xac, 0xe3}};
static const GUID kMfSampleExtensionCleanPoint = {0x9cdf01d8, 0xa0f0, 0x43ba, {0xb0, 0x77, 0xea, 0xa0, 0x6c, 0xbd, 0x72, 0x8a}};
static const GUID kCodecApiAvLowLatencyMode = {0x9c27891a, 0xed7a, 0x40e1, {0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee}};
static const GUID kCodecApiAvEncCommonRateControlMode = {0x1c0608e9, 0x370c, 0x4710, {0x8a, 0x58, 0xcb, 0x61, 0x81, 0xc4, 0x24, 0x23}};
static const GUID kCodecApiAvEncCommonLowLatency = {0x9d3ecd55, 0x89e8, 0x490a, {0x97, 0x0a, 0x0c, 0x95, 0x48, 0xd5, 0xa5, 0x6e}};
static const GUID kCodecApiAvEncCommonQualityVsSpeed = {0x98332df8, 0x03cd, 0x476b, {0x89, 0xfa, 0x3f, 0x9e, 0x44, 0x2d, 0xec, 0x9f}};
static const GUID kCodecApiAvEncCommonMeanBitRate = {0xf7222374, 0x2144, 0x4815, {0xb5, 0x50, 0xa3, 0x7f, 0x8e, 0x12, 0xee, 0x52}};
static const GUID kCodecApiAvEncCommonMaxBitRate = {0x9651eae4, 0x39b9, 0x4ebf, {0x85, 0xef, 0xd7, 0xf4, 0x44, 0xec, 0x74, 0x65}};
static const GUID kCodecApiAvEncCommonBufferSize = {0x0db96574, 0xb6a4, 0x4c8b, {0x81, 0x06, 0x37, 0x73, 0xde, 0x03, 0x10, 0xcd}};
static const GUID kCodecApiAvEncH264CabacEnable = {0xee6cad62, 0xd305, 0x4248, {0xa5, 0x0e, 0xe1, 0xb2, 0x55, 0xf7, 0xca, 0xf8}};
static const GUID kCodecApiAvEncVideoForceKeyFrame = {0x398c1b98, 0x8353, 0x475a, {0x9e, 0xf2, 0x8f, 0x26, 0x5d, 0x26, 0x03, 0x45}};
static const GUID kCodecApiAvEncMpvGopSize = {0x95f31b26, 0x95a4, 0x41aa, {0x93, 0x03, 0x24, 0x6a, 0x7f, 0xc6, 0xee, 0xf1}};
static const GUID kCodecApiAvEncMpvDefaultBPictureCount = {0x8d390ff1, 0xdc80, 0x4545, {0x9d, 0x86, 0x81, 0x40, 0xb6, 0x70, 0x20, 0x3f}};

struct EncodedH264Sample {
  std::vector<uint8_t> annexB;
  bool isKeyframe = false;
  bool isHardware = false;
  uint32_t ptsMs = 0;
  VideoCodec codec = VideoCodec::H264;
};

struct IVitrineCodecApi : public IUnknown {
  virtual HRESULT STDMETHODCALLTYPE IsSupported(const GUID* Api) = 0;
  virtual HRESULT STDMETHODCALLTYPE IsModifiable(const GUID* Api) = 0;
  virtual HRESULT STDMETHODCALLTYPE GetParameterRange(const GUID* Api, VARIANT* ValueMin, VARIANT* ValueMax, VARIANT* SteppingDelta) = 0;
  virtual HRESULT STDMETHODCALLTYPE GetParameterValues(const GUID* Api, VARIANT** Values, ULONG* ValuesCount) = 0;
  virtual HRESULT STDMETHODCALLTYPE GetDefaultValue(const GUID* Api, VARIANT* Value) = 0;
  virtual HRESULT STDMETHODCALLTYPE GetValue(const GUID* Api, VARIANT* Value) = 0;
  virtual HRESULT STDMETHODCALLTYPE SetValue(const GUID* Api, VARIANT* Value) = 0;
};

struct DynamicMfApi {
  HMODULE hMfPlat = nullptr;
  HMODULE hOle32 = nullptr;
  HMODULE hD3d11 = nullptr;
  bool loaded = false;

  HRESULT(WINAPI* pMFStartup)(ULONG, DWORD) = nullptr;
  HRESULT(WINAPI* pMFShutdown)(void) = nullptr;
  HRESULT(WINAPI* pMFCreateMediaType)(IMFMediaType**) = nullptr;
  HRESULT(WINAPI* pMFCreateSample)(IMFSample**) = nullptr;
  HRESULT(WINAPI* pMFCreateMemoryBuffer)(DWORD, IMFMediaBuffer**) = nullptr;
  HRESULT(WINAPI* pMFTEnumEx)(GUID, UINT32, const MFT_REGISTER_TYPE_INFO*, const MFT_REGISTER_TYPE_INFO*, IMFActivate***, UINT32*) = nullptr;
  HRESULT(WINAPI* pMFCreateDXGIDeviceManager)(UINT*, IMFDXGIDeviceManager**) = nullptr;
  PFN_D3D11_CREATE_DEVICE pD3D11CreateDevice = nullptr;

  HRESULT(WINAPI* pCoInitializeEx)(LPVOID, DWORD) = nullptr;
  void(WINAPI* pCoUninitialize)(void) = nullptr;
  HRESULT(WINAPI* pCoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*) = nullptr;
  void(WINAPI* pCoTaskMemFree)(LPVOID) = nullptr;

  bool load() {
    if (loaded) return true;
    hMfPlat = LoadLibraryExW(L"mfplat.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    hOle32 = LoadLibraryExW(L"ole32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!hMfPlat || !hOle32) return false;

    pMFStartup = reinterpret_cast<decltype(pMFStartup)>(reinterpret_cast<void*>(GetProcAddress(hMfPlat, "MFStartup")));
    pMFShutdown = reinterpret_cast<decltype(pMFShutdown)>(reinterpret_cast<void*>(GetProcAddress(hMfPlat, "MFShutdown")));
    pMFCreateMediaType = reinterpret_cast<decltype(pMFCreateMediaType)>(reinterpret_cast<void*>(GetProcAddress(hMfPlat, "MFCreateMediaType")));
    pMFCreateSample = reinterpret_cast<decltype(pMFCreateSample)>(reinterpret_cast<void*>(GetProcAddress(hMfPlat, "MFCreateSample")));
    pMFCreateMemoryBuffer = reinterpret_cast<decltype(pMFCreateMemoryBuffer)>(reinterpret_cast<void*>(GetProcAddress(hMfPlat, "MFCreateMemoryBuffer")));
    pMFTEnumEx = reinterpret_cast<decltype(pMFTEnumEx)>(reinterpret_cast<void*>(GetProcAddress(hMfPlat, "MFTEnumEx")));
    pMFCreateDXGIDeviceManager = reinterpret_cast<decltype(pMFCreateDXGIDeviceManager)>(reinterpret_cast<void*>(GetProcAddress(hMfPlat, "MFCreateDXGIDeviceManager")));

    hD3d11 = LoadLibraryExW(L"d3d11.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (hD3d11) {
      pD3D11CreateDevice = reinterpret_cast<PFN_D3D11_CREATE_DEVICE>(reinterpret_cast<void*>(GetProcAddress(hD3d11, "D3D11CreateDevice")));
    }

    pCoInitializeEx = reinterpret_cast<decltype(pCoInitializeEx)>(reinterpret_cast<void*>(GetProcAddress(hOle32, "CoInitializeEx")));
    pCoUninitialize = reinterpret_cast<decltype(pCoUninitialize)>(reinterpret_cast<void*>(GetProcAddress(hOle32, "CoUninitialize")));
    pCoCreateInstance = reinterpret_cast<decltype(pCoCreateInstance)>(reinterpret_cast<void*>(GetProcAddress(hOle32, "CoCreateInstance")));
    pCoTaskMemFree = reinterpret_cast<decltype(pCoTaskMemFree)>(reinterpret_cast<void*>(GetProcAddress(hOle32, "CoTaskMemFree")));

    if (!pMFStartup || !pMFShutdown || !pMFCreateMediaType || !pMFCreateSample ||
        !pMFCreateMemoryBuffer || !pCoInitializeEx || !pCoCreateInstance) {
      return false;
    }
    loaded = true;
    return true;
  }
};

inline DynamicMfApi& getDynamicMfApi() {
  static DynamicMfApi s_api;
  return s_api;
}

inline GUID codecSubtypeGuid(VideoCodec codec) {
  if (codec == VideoCodec::VP9) return kMfVideoFormatVp90;
  if (codec == VideoCodec::AV1) return kMfVideoFormatAv1;
  return kMfVideoFormatH264;
}

inline const char* codecNameFromEnum(VideoCodec codec) {
  if (codec == VideoCodec::VP9) return "vp9";
  if (codec == VideoCodec::AV1) return "av1";
  return "h264";
}

inline bool probeWindowsH264Support() {
  DynamicMfApi& api = getDynamicMfApi();
  if (!api.load()) return false;
  HRESULT coHr = api.pCoInitializeEx(nullptr, COINIT_MULTITHREADED);
  bool didCom = SUCCEEDED(coHr);
  bool ok = false;
  if (SUCCEEDED(api.pMFStartup(MF_VERSION, 1))) {
    IMFTransform* mft = nullptr;
    if (SUCCEEDED(api.pCoCreateInstance(kClsidCmsH264EncoderMft, nullptr, CLSCTX_INPROC_SERVER, kIidImfTransform, reinterpret_cast<void**>(&mft))) && mft) {
      ok = true;
      mft->Release();
    }
    api.pMFShutdown();
  }
  if (didCom && api.pCoUninitialize) api.pCoUninitialize();
  return ok;
}

inline std::string classifyHwMftBackend(IMFActivate* act, bool* outIsSoftwareName = nullptr) {
  if (outIsSoftwareName) *outIsSoftwareName = false;
  if (!act) return "mf_hw";
  wchar_t nameBuf[256]{};
  UINT32 nameLen = 0;
  if (SUCCEEDED(act->GetString(kMftFriendlyNameAttribute, nameBuf, 255, &nameLen))) {
    std::string low;
    low.reserve(nameLen);
    for (UINT32 k = 0; k < nameLen && nameBuf[k] != 0; ++k) {
      wchar_t ch = nameBuf[k];
      if (ch >= L'A' && ch <= L'Z') low.push_back(static_cast<char>(ch - L'A' + L'a'));
      else if (ch >= 0 && ch < 128) low.push_back(static_cast<char>(ch));
    }
    if (low.find("microsoft h264") != std::string::npos || low.find("microsoft h.264") != std::string::npos) {
      if (outIsSoftwareName) *outIsSoftwareName = true;
      return "mf_sw";
    }
    if (low.find("nvidia") != std::string::npos || low.find("nvenc") != std::string::npos) {
      return "nvenc";
    }
    if (low.find("amd") != std::string::npos || low.find("radeon") != std::string::npos || low.find("amf") != std::string::npos) {
      return "amf";
    }
    if (low.find("intel") != std::string::npos || low.find("quick sync") != std::string::npos || low.find("qsv") != std::string::npos) {
      return "qsv";
    }
  }
  return "mf_hw";
}

inline bool enumHardwareActivatesByCategory(
    DynamicMfApi& api,
    const GUID& category,
    UINT32 extraFlags,
    VideoCodec codec,
    IMFActivate*** outAct,
    UINT32* outCount) {
  if (!outAct || !outCount) return false;
  *outAct = nullptr;
  *outCount = 0;
  if (!api.pMFTEnumEx || !api.pCoTaskMemFree) return false;
  MFT_REGISTER_TYPE_INFO outInfo{kMfMediaTypeVideo, codecSubtypeGuid(codec)};
  IMFActivate** ppAct = nullptr;
  UINT32 count = 0;
  // Use MFT_ENUM_FLAG_HARDWARE only (omit MFT_ENUM_FLAG_ASYNCMFT so async SW MFTs are never mistaken for HW)
  HRESULT hr = api.pMFTEnumEx(
      category,
      MFT_ENUM_FLAG_HARDWARE | extraFlags | MFT_ENUM_FLAG_SORTANDFILTER,
      nullptr,
      &outInfo,
      &ppAct,
      &count);
  if (FAILED(hr) || count == 0 || !ppAct) {
    if (ppAct) {
      for (UINT32 i = 0; i < count; ++i) {
        if (ppAct[i]) ppAct[i]->Release();
      }
      api.pCoTaskMemFree(ppAct);
      ppAct = nullptr;
      count = 0;
    }
    // Retry without SORTANDFILTER in case Session 0 DXGI filtering hid registered HW MFTs
    hr = api.pMFTEnumEx(
        category,
        MFT_ENUM_FLAG_HARDWARE | extraFlags,
        nullptr,
        &outInfo,
        &ppAct,
        &count);
  }
  if (SUCCEEDED(hr) && count > 0 && ppAct) {
    *outAct = ppAct;
    *outCount = count;
    return true;
  }
  if (ppAct) {
    for (UINT32 i = 0; i < count; ++i) {
      if (ppAct[i]) ppAct[i]->Release();
    }
    api.pCoTaskMemFree(ppAct);
  }
  return false;
}

inline bool enumHardwareActivates(DynamicMfApi& api, VideoCodec codec, IMFActivate*** outAct, UINT32* outCount) {
  return enumHardwareActivatesByCategory(
      api, kMftCategoryVideoEncoder, MFT_ENUM_FLAG_TRANSCODE_ONLY, codec, outAct, outCount);
}

inline bool enumSoftwareActivates(
    DynamicMfApi& api,
    const GUID& category,
    VideoCodec codec,
    IMFActivate*** outAct,
    UINT32* outCount) {
  if (!outAct || !outCount) return false;
  *outAct = nullptr;
  *outCount = 0;
  if (!api.pMFTEnumEx || !api.pCoTaskMemFree) return false;
  MFT_REGISTER_TYPE_INFO outInfo{kMfMediaTypeVideo, codecSubtypeGuid(codec)};
  IMFActivate** ppAct = nullptr;
  UINT32 count = 0;
  const UINT32 swFlags = MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_ASYNCMFT |
                         MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_TRANSCODE_ONLY |
                         MFT_ENUM_FLAG_SORTANDFILTER;
  HRESULT hr = api.pMFTEnumEx(category, swFlags, nullptr, &outInfo, &ppAct, &count);
  if (SUCCEEDED(hr) && count > 0 && ppAct) {
    *outAct = ppAct;
    *outCount = count;
    return true;
  }
  if (ppAct) {
    for (UINT32 i = 0; i < count; ++i) {
      if (ppAct[i]) ppAct[i]->Release();
    }
    api.pCoTaskMemFree(ppAct);
  }
  return false;
}

inline bool hasHardwareMftForCodec(VideoCodec codec, std::string* outBackend = nullptr) {
  DynamicMfApi& api = getDynamicMfApi();
  if (!api.load() || !api.pMFTEnumEx || !api.pCoTaskMemFree) return false;
  IMFActivate** ppAct = nullptr;
  UINT32 count = 0;
  bool found = false;
  std::string bestBackend = "mf_hw";
  if (enumHardwareActivates(api, codec, &ppAct, &count)) {
    for (UINT32 i = 0; i < count; ++i) {
      if (!ppAct[i]) continue;
      bool isSwName = false;
      std::string candBackend = classifyHwMftBackend(ppAct[i], &isSwName);
      if (isSwName) continue;
      if (!found) {
        found = true;
        bestBackend = candBackend;
      } else if (bestBackend == "mf_hw" && candBackend != "mf_hw") {
        bestBackend = candBackend;
      }
    }
    for (UINT32 i = 0; i < count; ++i) {
      if (ppAct[i]) ppAct[i]->Release();
    }
    api.pCoTaskMemFree(ppAct);
  }
  if (outBackend) *outBackend = bestBackend;
  return found;
}

inline bool hasSoftwareMftForCodec(VideoCodec codec) {
  DynamicMfApi& api = getDynamicMfApi();
  if (!api.load() || !api.pMFTEnumEx || !api.pCoTaskMemFree) return false;
  IMFActivate** ppAct = nullptr;
  UINT32 count = 0;
  bool usable = false;
  if (enumSoftwareActivates(api, kMftCategoryVideoEncoder, codec, &ppAct, &count)) {
    for (UINT32 i = 0; i < count; ++i) {
      if (!ppAct[i]) continue;
      IMFTransform* testMft = nullptr;
      // Verify ActivateObject succeeds so inaccessible Store-packaged MFTs are not falsely advertised
      if (SUCCEEDED(ppAct[i]->ActivateObject(kIidImfTransform, reinterpret_cast<void**>(&testMft))) && testMft) {
        usable = true;
        testMft->Release();
        break;
      }
    }
    for (UINT32 i = 0; i < count; ++i) {
      if (ppAct[i]) ppAct[i]->Release();
    }
    api.pCoTaskMemFree(ppAct);
  }
  return usable;
}

inline bool hasFfmpegCodecTokenListed(const std::string& out, const char* name) {
  if (!name || !*name) return false;
  const std::string target(name);
  size_t pos = 0;
  while ((pos = out.find(target, pos)) != std::string::npos) {
    bool leftOk = (pos == 0) || out[pos - 1] == ' ' || out[pos - 1] == '\t';
    size_t endPos = pos + target.size();
    bool rightOk = (endPos >= out.size()) || out[endPos] == ' ' || out[endPos] == '\t' || out[endPos] == '\r' || out[endPos] == '\n';
    if (leftOk && rightOk) return true;
    pos = endPos;
  }
  return false;
}

inline bool hasFfmpegEncoderListed(const std::string& encOut, const char* name) {
  return hasFfmpegCodecTokenListed(encOut, name);
}

inline bool hasFfmpegDecoderListed(const std::string& decOut, const char* name) {
  return hasFfmpegCodecTokenListed(decOut, name);
}

inline std::wstring findWindowsFfmpegPath(const std::wstring& selfDir);
inline DWORD runHiddenCaptureWin(const std::wstring& cmdLine, DWORD timeoutMs, std::string& outStdout);

inline std::vector<VideoDecoderCap> enumWindowsVideoDecoders(const std::wstring& selfDir = L"") {
  std::vector<VideoDecoderCap> out;
  auto addUniqueDec = [&](const std::string& codec, bool hw, const std::string& backend) {
    for (const auto& existing : out) {
      if (existing.codec == codec && existing.hw == hw && existing.backend == backend) return;
    }
    out.push_back({codec, hw, backend});
  };
  bool hasHwH264 = false, hasHwVp9 = false, hasHwAv1 = false;
  bool hasSwH264 = false, hasSwVp9 = false, hasSwAv1 = false;

  DynamicMfApi& api = getDynamicMfApi();
  if (api.load()) {
    HRESULT coHr = api.pCoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool didCom = SUCCEEDED(coHr);
    if (SUCCEEDED(api.pMFStartup(MF_VERSION, 1))) {
      for (VideoCodec vc : {VideoCodec::H264, VideoCodec::VP9, VideoCodec::AV1}) {
        const std::string cName = codecNameFromEnum(vc);
        IMFActivate** ppHw = nullptr;
        UINT32 hwCount = 0;
        bool foundHw = false;
        std::string bestBackend = "mf_hw";
        if (enumHardwareActivatesByCategory(api, kMftCategoryVideoDecoder, 0, vc, &ppHw, &hwCount)) {
          for (UINT32 i = 0; i < hwCount; ++i) {
            if (!ppHw[i]) continue;
            bool isSwName = false;
            std::string candBackend = classifyHwMftBackend(ppHw[i], &isSwName);
            if (isSwName) continue;
            if (!foundHw) {
              foundHw = true;
              bestBackend = candBackend;
            } else if (bestBackend == "mf_hw" && candBackend != "mf_hw") {
              bestBackend = candBackend;
            }
          }
          for (UINT32 i = 0; i < hwCount; ++i) {
            if (ppHw[i]) ppHw[i]->Release();
          }
          api.pCoTaskMemFree(ppHw);
        }
        if (foundHw) {
          addUniqueDec(cName, true, bestBackend);
          if (vc == VideoCodec::H264) hasHwH264 = true;
          if (vc == VideoCodec::VP9) hasHwVp9 = true;
          if (vc == VideoCodec::AV1) hasHwAv1 = true;
        }

        IMFActivate** ppSw = nullptr;
        UINT32 swCount = 0;
        if (enumSoftwareActivates(api, kMftCategoryVideoDecoder, vc, &ppSw, &swCount)) {
          addUniqueDec(cName, false, "mf_sw");
          if (vc == VideoCodec::H264) hasSwH264 = true;
          if (vc == VideoCodec::VP9) hasSwVp9 = true;
          if (vc == VideoCodec::AV1) hasSwAv1 = true;
          for (UINT32 i = 0; i < swCount; ++i) {
            if (ppSw[i]) ppSw[i]->Release();
          }
          api.pCoTaskMemFree(ppSw);
        }
      }
      api.pMFShutdown();
    }
    if (didCom && api.pCoUninitialize) api.pCoUninitialize();
  }

  std::wstring ffPath = findWindowsFfmpegPath(selfDir);
  if (!ffPath.empty()) {
    std::string decList;
    std::wstring listCmd = L"\"" + ffPath + L"\" -hide_banner -decoders";
    if (runHiddenCaptureWin(listCmd, 3000, decList) == 0 && !decList.empty()) {
      if (!hasHwH264) {
        if (hasFfmpegDecoderListed(decList, "h264_cuvid")) addUniqueDec("h264", true, "nvdec");
        else if (hasFfmpegDecoderListed(decList, "h264_qsv")) addUniqueDec("h264", true, "qsv");
      }
      if (!hasHwVp9) {
        if (hasFfmpegDecoderListed(decList, "vp9_cuvid")) addUniqueDec("vp9", true, "nvdec");
        else if (hasFfmpegDecoderListed(decList, "vp9_qsv")) addUniqueDec("vp9", true, "qsv");
      }
      if (!hasHwAv1) {
        if (hasFfmpegDecoderListed(decList, "av1_cuvid")) addUniqueDec("av1", true, "nvdec");
        else if (hasFfmpegDecoderListed(decList, "av1_qsv")) addUniqueDec("av1", true, "qsv");
      }
      if (hasFfmpegDecoderListed(decList, "h264")) {
        addUniqueDec("h264", false, "ffmpeg");
        hasSwH264 = true;
      }
      if (hasFfmpegDecoderListed(decList, "vp9") || hasFfmpegDecoderListed(decList, "libvpx-vp9")) {
        addUniqueDec("vp9", false, "ffmpeg");
        hasSwVp9 = true;
      }
      if (hasFfmpegDecoderListed(decList, "libdav1d") || hasFfmpegDecoderListed(decList, "av1") || hasFfmpegDecoderListed(decList, "libaom-av1")) {
        addUniqueDec("av1", false, "ffmpeg");
        hasSwAv1 = true;
      }
    }
  }
  (void)hasSwH264;
  (void)hasSwVp9;
  (void)hasSwAv1;
  return out;
}

inline std::wstring findWindowsFfmpegPath(const std::wstring& selfDir) {
  auto isValidFile = [](const std::wstring& p) -> bool {
    DWORD attr = GetFileAttributesW(p.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
  };
  if (!selfDir.empty()) {
    std::wstring base = selfDir;
    while (!base.empty() && (base.back() == L'\\' || base.back() == L'/')) base.pop_back();
    std::wstring c1 = base + L"\\codecs\\ffmpeg.exe";
    if (isValidFile(c1)) return c1;
    std::wstring c2 = base + L"\\ffmpeg.exe";
    if (isValidFile(c2)) return c2;
  }
  wchar_t foundBuf[MAX_PATH]{};
  DWORD fLen = SearchPathW(nullptr, L"ffmpeg.exe", nullptr, MAX_PATH, foundBuf, nullptr);
  if (fLen > 0 && fLen < MAX_PATH && isValidFile(foundBuf)) {
    return std::wstring(foundBuf, fLen);
  }
  return L"";
}

inline DWORD runHiddenCaptureWin(const std::wstring& cmdLine, DWORD timeoutMs, std::string& outStdout) {
  outStdout.clear();
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  HANDLE hRead = nullptr, hWrite = nullptr;
  if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return 0xFFFFFFFFu;
  SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

  HANDLE hNull = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  si.hStdInput = hNull != INVALID_HANDLE_VALUE ? hNull : nullptr;
  si.hStdOutput = hWrite;
  si.hStdError = hNull != INVALID_HANDLE_VALUE ? hNull : nullptr;

  std::vector<wchar_t> cmdBuf(cmdLine.begin(), cmdLine.end());
  cmdBuf.push_back(L'\0');
  PROCESS_INFORMATION pi{};
  BOOL ok = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
  CloseHandle(hWrite);
  if (hNull != INVALID_HANDLE_VALUE) CloseHandle(hNull);
  if (!ok) {
    CloseHandle(hRead);
    return 0xFFFFFFFFu;
  }

  DWORD startTick = GetTickCount();
  char buf[4096];
  while (true) {
    DWORD avail = 0;
    if (PeekNamedPipe(hRead, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
      DWORD toRead = std::min<DWORD>(avail, sizeof(buf));
      DWORD got = 0;
      if (ReadFile(hRead, buf, toRead, &got, nullptr) && got > 0) {
        if (outStdout.size() < 262144) outStdout.append(buf, got);
      }
      continue;
    }
    if (WaitForSingleObject(pi.hProcess, 15) == WAIT_OBJECT_0) {
      while (PeekNamedPipe(hRead, nullptr, 0, nullptr, &avail, nullptr) && avail > 0) {
        DWORD toRead = std::min<DWORD>(avail, sizeof(buf));
        DWORD got = 0;
        if (!ReadFile(hRead, buf, toRead, &got, nullptr) || got == 0) break;
        if (outStdout.size() < 262144) outStdout.append(buf, got);
      }
      break;
    }
    if (GetTickCount() - startTick >= timeoutMs) {
      TerminateProcess(pi.hProcess, 1);
      WaitForSingleObject(pi.hProcess, 500);
      CloseHandle(hRead);
      CloseHandle(pi.hThread);
      CloseHandle(pi.hProcess);
      return 0xFFFFFFFFu;
    }
  }
  DWORD exitCode = 1;
  GetExitCodeProcess(pi.hProcess, &exitCode);
  CloseHandle(hRead);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return exitCode;
}

struct FfmpegWinEncSpec {
  const char* codec;
  const char* ffName;
  bool hw;
  const char* backend;
};

inline std::vector<VideoEncoderCap> enumWindowsVideoEncoders(const std::wstring& selfDir = L"") {
  std::vector<VideoEncoderCap> out;
  auto addUniqueEnc = [&](const std::string& codec, bool hw, const std::string& backend) {
    for (const auto& existing : out) {
      if (existing.codec == codec && existing.hw == hw && existing.backend == backend) return;
    }
    out.push_back({codec, hw, backend});
  };
  bool hasHwH264 = false, hasHwVp9 = false, hasHwAv1 = false;

  DynamicMfApi& api = getDynamicMfApi();
  if (api.load()) {
    HRESULT coHr = api.pCoInitializeEx(nullptr, COINIT_MULTITHREADED);
    bool didCom = SUCCEEDED(coHr);
    if (SUCCEEDED(api.pMFStartup(MF_VERSION, 1))) {
      for (VideoCodec vc : {VideoCodec::H264, VideoCodec::VP9, VideoCodec::AV1}) {
        std::string backend = "mf_hw";
        if (hasHardwareMftForCodec(vc, &backend)) {
          addUniqueEnc(codecNameFromEnum(vc), true, backend);
          if (vc == VideoCodec::H264) hasHwH264 = true;
          if (vc == VideoCodec::VP9) hasHwVp9 = true;
          if (vc == VideoCodec::AV1) hasHwAv1 = true;
        }
      }
      IMFTransform* mft = nullptr;
      if (SUCCEEDED(api.pCoCreateInstance(kClsidCmsH264EncoderMft, nullptr, CLSCTX_INPROC_SERVER, kIidImfTransform, reinterpret_cast<void**>(&mft))) && mft) {
        addUniqueEnc("h264", false, "mf_sw");
        mft->Release();
      }
      for (VideoCodec vc : {VideoCodec::VP9, VideoCodec::AV1}) {
        if (hasSoftwareMftForCodec(vc)) {
          addUniqueEnc(codecNameFromEnum(vc), false, "mf_sw");
        }
      }
      api.pMFShutdown();
    }
    if (didCom && api.pCoUninitialize) api.pCoUninitialize();
  }

  std::wstring ffPath = findWindowsFfmpegPath(selfDir);
  if (!ffPath.empty()) {
    std::string encList;
    std::wstring listCmd = L"\"" + ffPath + L"\" -hide_banner -encoders";
    if (runHiddenCaptureWin(listCmd, 3000, encList) == 0 && !encList.empty()) {
      auto testFfHw = [&](const char* ffName) -> bool {
        if (!hasFfmpegEncoderListed(encList, ffName)) return false;
        std::wstring wEnc(ffName, ffName + std::strlen(ffName));
        std::string dummy;
        std::wstring testCmd = L"\"" + ffPath + L"\" -hide_banner -loglevel error -f lavfi -i color=c=black:s=64x64:d=0.1 -frames:v 1 -pix_fmt nv12 -c:v " + wEnc + L" -f null -";
        return runHiddenCaptureWin(testCmd, 3500, dummy) == 0;
      };
      if (!hasHwH264) {
        if (testFfHw("h264_nvenc")) {
          addUniqueEnc("h264", true, "nvenc");
          hasHwH264 = true;
        } else if (testFfHw("h264_amf")) {
          addUniqueEnc("h264", true, "amf");
          hasHwH264 = true;
        } else if (testFfHw("h264_qsv")) {
          addUniqueEnc("h264", true, "qsv");
          hasHwH264 = true;
        }
      }
      if (!hasHwVp9 && testFfHw("vp9_qsv")) {
        addUniqueEnc("vp9", true, "qsv");
        hasHwVp9 = true;
      }
      if (!hasHwAv1) {
        if (testFfHw("av1_nvenc")) {
          addUniqueEnc("av1", true, "nvenc");
          hasHwAv1 = true;
        } else if (testFfHw("av1_amf")) {
          addUniqueEnc("av1", true, "amf");
          hasHwAv1 = true;
        } else if (testFfHw("av1_qsv")) {
          addUniqueEnc("av1", true, "qsv");
          hasHwAv1 = true;
        }
      }
      if (hasFfmpegEncoderListed(encList, "libx264")) {
        addUniqueEnc("h264", false, "ffmpeg");
      }
      if (hasFfmpegEncoderListed(encList, "libvpx-vp9")) {
        addUniqueEnc("vp9", false, "ffmpeg");
      }
      if (hasFfmpegEncoderListed(encList, "libsvtav1")) {
        addUniqueEnc("av1", false, "ffmpeg");
      }
    }
  }
  return out;
}

class WinFfmpegPipeEncoder {
 public:
  std::string lastError;
  WinFfmpegPipeEncoder() {
    InitializeCriticalSection(&queueCs);
    hFrameEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
  }
  ~WinFfmpegPipeEncoder() {
    shutdown();
    if (hFrameEvent) CloseHandle(hFrameEvent);
    DeleteCriticalSection(&queueCs);
  }
  WinFfmpegPipeEncoder(const WinFfmpegPipeEncoder&) = delete;
  WinFfmpegPipeEncoder& operator=(const WinFfmpegPipeEncoder&) = delete;

  bool isHardwareAccelerated() const { return activeHw; }

  bool encodeBgra(
      const std::wstring& selfDir,
      VideoCodec codec,
      const uint8_t* bgra,
      int width,
      int height,
      int stride,
      int fps,
      int bitrateBps,
      bool forceKeyframe,
      std::vector<EncodedH264Sample>& outSamples,
      bool preferSoftwareH264 = false) {
    outSamples.clear();
    if (codec != VideoCodec::H264 && codec != VideoCodec::VP9 && codec != VideoCodec::AV1) return false;
    width = std::max(16, width & ~1);
    height = std::max(16, height & ~1);
    fps = std::max(2, std::min(60, fps));
    int meanKbps = std::clamp(bitrateBps / 1000, 300, 8000);

    // Never tear down/restart running FFmpeg pipeline on periodic/keyframe requests;
    // periodic GOP intervals deliver clean IDR/keyframes without encode stalls during typing.
    (void)forceKeyframe;
    bool needRestart = !hProc || activeCodec != codec ||
                       curWidth != width || curHeight != height || curFps != fps ||
                       std::abs(curKbps - meanKbps) > 800;
    if (needRestart) {
      if (!start(selfDir, codec, width, height, fps, meanKbps, preferSoftwareH264)) return false;
    }

    const size_t rowBytes = static_cast<size_t>(width) * 4u;
    if (stride == static_cast<int>(rowBytes)) {
      DWORD written = 0;
      if (!WriteFile(hStdinWrite, bgra, static_cast<DWORD>(rowBytes * static_cast<size_t>(height)), &written, nullptr) ||
          written != static_cast<DWORD>(rowBytes * static_cast<size_t>(height))) {
        lastError = "ffmpeg stdin write failed";
        shutdown();
        return false;
      }
    } else {
      for (int y = 0; y < height; ++y) {
        DWORD written = 0;
        if (!WriteFile(hStdinWrite, bgra + static_cast<size_t>(y) * static_cast<size_t>(stride), static_cast<DWORD>(rowBytes), &written, nullptr) ||
            written != static_cast<DWORD>(rowBytes)) {
          lastError = "ffmpeg stdin row write failed";
          shutdown();
          return false;
        }
      }
    }
    ++sentFrames;

    DWORD waitMs = (sentFrames <= 2) ? 450 : 45;
    WaitForSingleObject(hFrameEvent, waitMs);
    EnterCriticalSection(&queueCs);
    while (!frameQueue.empty()) {
      outSamples.push_back(std::move(frameQueue.front()));
      frameQueue.pop_front();
    }
    LeaveCriticalSection(&queueCs);
    return true;
  }

  void shutdown() {
    InterlockedExchange(&stopReader, 1);
    if (hStdinWrite != INVALID_HANDLE_VALUE) {
      CloseHandle(hStdinWrite);
      hStdinWrite = INVALID_HANDLE_VALUE;
    }
    if (hProc) {
      if (WaitForSingleObject(hProc, 150) == WAIT_TIMEOUT) {
        TerminateProcess(hProc, 0);
        WaitForSingleObject(hProc, 300);
      }
      CloseHandle(hProc);
      hProc = nullptr;
    }
    if (hStdoutRead != INVALID_HANDLE_VALUE) {
      CloseHandle(hStdoutRead);
      hStdoutRead = INVALID_HANDLE_VALUE;
    }
    if (hReader) {
      WaitForSingleObject(hReader, 500);
      CloseHandle(hReader);
      hReader = nullptr;
    }
    EnterCriticalSection(&queueCs);
    frameQueue.clear();
    LeaveCriticalSection(&queueCs);
    activeHw = false;
    curWidth = 0;
    curHeight = 0;
    sentFrames = 0;
  }

 private:
  CRITICAL_SECTION queueCs{};
  HANDLE hFrameEvent = nullptr;
  HANDLE hProc = nullptr;
  HANDLE hStdinWrite = INVALID_HANDLE_VALUE;
  HANDLE hStdoutRead = INVALID_HANDLE_VALUE;
  HANDLE hReader = nullptr;
  volatile LONG stopReader = 0;
  std::deque<EncodedH264Sample> frameQueue;
  VideoCodec activeCodec = VideoCodec::VP9;
  bool activeHw = false;
  int curWidth = 0;
  int curHeight = 0;
  int curFps = 12;
  int curKbps = 1500;
  int curGop = 180;
  uint64_t sentFrames = 0;

  static uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
  }

  static size_t findAnnexBStartCode(const std::vector<uint8_t>& buf, size_t startAt, size_t* outScLen) {
    for (size_t i = startAt; i + 3 < buf.size(); ++i) {
      if (buf[i] == 0x00 && buf[i + 1] == 0x00) {
        if (buf[i + 2] == 0x01) {
          if (outScLen) *outScLen = 3;
          return i;
        }
        if (i + 4 <= buf.size() && buf[i + 2] == 0x00 && buf[i + 3] == 0x01) {
          if (outScLen) *outScLen = 4;
          return i;
        }
      }
    }
    return std::string::npos;
  }

  static bool checkH264Idr(const uint8_t* data, size_t len) {
    for (size_t i = 0; i + 4 < len; ++i) {
      if (data[i] == 0x00 && data[i + 1] == 0x00 &&
          ((data[i + 2] == 0x01 && (i + 3 < len) && (data[i + 3] & 0x1f) == 5) ||
           (data[i + 2] == 0x00 && data[i + 3] == 0x01 && (data[i + 4] & 0x1f) == 5))) {
        return true;
      }
    }
    return false;
  }

  static bool hasVclSliceNalu(const uint8_t* data, size_t len) {
    for (size_t i = 0; i + 4 < len; ++i) {
      if (data[i] == 0x00 && data[i + 1] == 0x00) {
        size_t hdrIdx = 0;
        if (data[i + 2] == 0x01) hdrIdx = i + 3;
        else if (i + 4 < len && data[i + 2] == 0x00 && data[i + 3] == 0x01) hdrIdx = i + 4;
        if (hdrIdx > 0 && hdrIdx < len) {
          uint8_t nt = data[hdrIdx] & 0x1f;
          if (nt >= 1 && nt <= 5) return true;
        }
      }
    }
    return false;
  }

  static DWORD WINAPI readerThreadProc(LPVOID param) {
    auto* self = static_cast<WinFfmpegPipeEncoder*>(param);
    std::vector<uint8_t> buf;
    buf.reserve(256 * 1024);
    uint8_t chunk[32768];
    bool headerRead = false;
    uint64_t frameIdx = 0;
    const bool isH264Stream = (self->activeCodec == VideoCodec::H264);

    auto pushSample = [&](const uint8_t* ptr, size_t len, bool isKey) {
      if (!ptr || len == 0) return;
      EncodedH264Sample smp;
      smp.codec = self->activeCodec;
      smp.isHardware = self->activeHw;
      smp.isKeyframe = isKey;
      smp.annexB.assign(ptr, ptr + len);
      ++frameIdx;
      EnterCriticalSection(&self->queueCs);
      while (self->frameQueue.size() >= 4) {
        bool dropped = false;
        for (auto it = self->frameQueue.begin(); it != self->frameQueue.end(); ++it) {
          if (!it->isKeyframe) {
            self->frameQueue.erase(it);
            dropped = true;
            break;
          }
        }
        if (!dropped) self->frameQueue.pop_front();
      }
      self->frameQueue.push_back(std::move(smp));
      LeaveCriticalSection(&self->queueCs);
      if (self->hFrameEvent) SetEvent(self->hFrameEvent);
    };

    while (InterlockedCompareExchange(&self->stopReader, 0, 0) == 0 && self->hStdoutRead != INVALID_HANDLE_VALUE) {
      DWORD got = 0;
      if (!ReadFile(self->hStdoutRead, chunk, sizeof(chunk), &got, nullptr) || got == 0) break;
      if (buf.size() + got > 16u * 1024u * 1024u) break;
      buf.insert(buf.end(), chunk, chunk + got);

      if (isH264Stream) {
        // Split Annex-B H.264 stream into Access Units on AUD (NAL type 9) boundaries
        while (buf.size() >= 5) {
          size_t firstScLen = 0;
          size_t firstSc = findAnnexBStartCode(buf, 0, &firstScLen);
          if (firstSc == std::string::npos) {
            buf.clear();
            break;
          }
          if (firstSc > 0) {
            buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(firstSc));
          }
          size_t searchPos = firstScLen + 1;
          size_t splitAt = std::string::npos;
          bool seenVcl = false;
          if (firstScLen < buf.size()) {
            uint8_t nt0 = buf[firstScLen] & 0x1f;
            if (nt0 >= 1 && nt0 <= 5) seenVcl = true;
          }
          while (searchPos < buf.size()) {
            size_t scLen = 0;
            size_t scPos = findAnnexBStartCode(buf, searchPos, &scLen);
            if (scPos == std::string::npos || scPos + scLen >= buf.size()) break;
            uint8_t nt = buf[scPos + scLen] & 0x1f;
            if (nt == 9 || (seenVcl && (nt == 7 || nt == 8 || nt == 6))) {
              splitAt = scPos;
              break;
            }
            if (nt >= 1 && nt <= 5) {
              if (seenVcl && scPos + scLen + 1 < buf.size() && (buf[scPos + scLen + 1] & 0x80) != 0) {
                splitAt = scPos;
                break;
              }
              seenVcl = true;
            }
            searchPos = scPos + scLen + 1;
          }
          if (splitAt != std::string::npos) {
            bool isKey = (frameIdx == 0) || checkH264Idr(buf.data(), splitAt);
            pushSample(buf.data(), splitAt, isKey);
            buf.erase(buf.begin(), buf.begin() + static_cast<ptrdiff_t>(splitAt));
            continue;
          }
          DWORD avail = 0;
          if (seenVcl && PeekNamedPipe(self->hStdoutRead, nullptr, 0, nullptr, &avail, nullptr) && avail == 0) {
            bool isKey = (frameIdx == 0) || checkH264Idr(buf.data(), buf.size());
            pushSample(buf.data(), buf.size(), isKey);
            buf.clear();
          }
          break;
        }
        continue;
      }

      if (!headerRead) {
        if (buf.size() < 32) continue;
        buf.erase(buf.begin(), buf.begin() + 32);
        headerRead = true;
      }
      while (buf.size() >= 12) {
        uint32_t frameSz = readLe32(buf.data());
        if (frameSz == 0 || frameSz > 8u * 1024u * 1024u) {
          buf.clear();
          break;
        }
        if (buf.size() < 12u + frameSz) break;
        bool isKey = (frameIdx == 0) || (self->curGop > 0 && (frameIdx % static_cast<uint64_t>(self->curGop)) == 0);
        pushSample(buf.data() + 12, frameSz, isKey);
        buf.erase(buf.begin(), buf.begin() + 12 + frameSz);
      }
    }
    if (isH264Stream && !buf.empty() && hasVclSliceNalu(buf.data(), buf.size())) {
      bool isKey = (frameIdx == 0) || checkH264Idr(buf.data(), buf.size());
      pushSample(buf.data(), buf.size(), isKey);
    }
    return 0;
  }

  bool start(const std::wstring& selfDir, VideoCodec codec, int w, int h, int fps, int kbps, bool preferSoftwareH264 = false) {
    shutdown();
    std::wstring ffPath = findWindowsFfmpegPath(selfDir);
    if (ffPath.empty()) {
      lastError = "No optional ffmpeg.exe codec pack installed";
      return false;
    }
    std::string encList;
    if (runHiddenCaptureWin(L"\"" + ffPath + L"\" -hide_banner -encoders", 3000, encList) != 0) {
      lastError = "ffmpeg -encoders failed";
      return false;
    }
    std::string chosenEnc;
    bool isHw = false;
    auto probeEnc = [&](const char* name) -> bool {
      if (!hasFfmpegEncoderListed(encList, name)) return false;
      std::wstring wEnc(name, name + std::strlen(name));
      std::string dummy;
      std::wstring cmd = L"\"" + ffPath + L"\" -hide_banner -loglevel error -f lavfi -i color=c=black:s=64x64:d=0.1 -frames:v 1 -pix_fmt nv12 -c:v " + wEnc + L" -f null -";
      return runHiddenCaptureWin(cmd, 3500, dummy) == 0;
    };
    if (codec == VideoCodec::H264) {
      if (!preferSoftwareH264 && probeEnc("h264_nvenc")) { chosenEnc = "h264_nvenc"; isHw = true; }
      else if (!preferSoftwareH264 && probeEnc("h264_amf")) { chosenEnc = "h264_amf"; isHw = true; }
      else if (!preferSoftwareH264 && probeEnc("h264_qsv")) { chosenEnc = "h264_qsv"; isHw = true; }
      else if (hasFfmpegEncoderListed(encList, "libx264")) { chosenEnc = "libx264"; }
    } else if (codec == VideoCodec::VP9) {
      if (probeEnc("vp9_qsv")) { chosenEnc = "vp9_qsv"; isHw = true; }
      else if (hasFfmpegEncoderListed(encList, "libvpx-vp9")) { chosenEnc = "libvpx-vp9"; }
    } else if (codec == VideoCodec::AV1) {
      if (probeEnc("av1_nvenc")) { chosenEnc = "av1_nvenc"; isHw = true; }
      else if (probeEnc("av1_amf")) { chosenEnc = "av1_amf"; isHw = true; }
      else if (probeEnc("av1_qsv")) { chosenEnc = "av1_qsv"; isHw = true; }
      else if (hasFfmpegEncoderListed(encList, "libsvtav1")) { chosenEnc = "libsvtav1"; }
    }
    if (chosenEnc.empty()) {
      lastError = std::string("ffmpeg codec pack lacks encoder for ") + codecNameFromEnum(codec);
      return false;
    }

    auto intToWstr = [](int v) -> std::wstring {
      char nb[32]{};
      std::snprintf(nb, sizeof(nb), "%d", v);
      std::wstring ws;
      for (const char* p = nb; *p; ++p) ws.push_back(static_cast<wchar_t>(*p));
      return ws;
    };
    int gop = std::clamp(fps * 4, 24, 180);
    std::wstring wEnc(chosenEnc.begin(), chosenEnc.end());
    std::wstring cmd = L"\"" + ffPath + L"\" -hide_banner -loglevel error"
        L" -f rawvideo -pix_fmt bgra -s " + intToWstr(w) + L"x" + intToWstr(h) +
        L" -r " + intToWstr(fps) + L" -i pipe:0";
    if (chosenEnc == "libx264") {
      cmd += L" -pix_fmt yuv420p -c:v libx264 -preset ultrafast -tune zerolatency -bf 0 -x264-params aud=1:repeat-headers=1:bframes=0 -b:v " +
             intToWstr(kbps) + L"k -maxrate " + intToWstr(kbps * 2) + L"k -bufsize " + intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -f h264 pipe:1";
    } else if (chosenEnc == "h264_nvenc") {
      cmd += L" -pix_fmt nv12 -c:v h264_nvenc -preset p1 -tune ull -bf 0 -rc-lookahead 0 -zerolatency 1 -forced-idr 1 -b:v " +
             intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -bsf:v h264_metadata=aud=insert -f h264 pipe:1";
    } else if (chosenEnc == "h264_qsv") {
      cmd += L" -pix_fmt nv12 -c:v h264_qsv -preset veryfast -bf 0 -async_depth 1 -look_ahead 0 -b:v " +
             intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -bsf:v h264_metadata=aud=insert -f h264 pipe:1";
    } else if (chosenEnc == "h264_amf") {
      cmd += L" -pix_fmt nv12 -c:v h264_amf -profile:v constrained_baseline -usage ultralowlatency -quality speed -bf 0 -b_ref_mode 0 -b:v " +
             intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -bsf:v h264_metadata=aud=insert -f h264 pipe:1";
    } else if (codec == VideoCodec::H264) {
      cmd += L" -pix_fmt nv12 -c:v " + wEnc + L" -bf 0 -b:v " + intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -bsf:v h264_metadata=aud=insert -f h264 pipe:1";
    } else if (chosenEnc == "libvpx-vp9") {
      cmd += L" -pix_fmt yuv420p -c:v libvpx-vp9 -deadline realtime -cpu-used 8 -row-mt 1 -lag-in-frames 0 -auto-alt-ref 0 -error-resilient 1 -b:v " + intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -f ivf pipe:1";
    } else if (chosenEnc == "vp9_qsv") {
      cmd += L" -pix_fmt nv12 -c:v vp9_qsv -bf 0 -async_depth 1 -b:v " + intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -f ivf pipe:1";
    } else if (chosenEnc == "libsvtav1") {
      cmd += L" -pix_fmt yuv420p -c:v libsvtav1 -preset 10 -svtav1-params lp=1:pred-struct=1 -b:v " + intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -f ivf pipe:1";
    } else if (chosenEnc == "av1_nvenc") {
      cmd += L" -pix_fmt nv12 -c:v av1_nvenc -preset p1 -tune ull -bf 0 -rc-lookahead 0 -b:v " + intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -f ivf pipe:1";
    } else if (chosenEnc == "av1_qsv") {
      cmd += L" -pix_fmt nv12 -c:v av1_qsv -bf 0 -async_depth 1 -b:v " + intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -f ivf pipe:1";
    } else if (chosenEnc == "av1_amf") {
      cmd += L" -pix_fmt nv12 -c:v av1_amf -usage ultralowlatency -quality speed -bf 0 -b:v " + intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -f ivf pipe:1";
    } else {
      cmd += L" -pix_fmt nv12 -c:v " + wEnc + L" -bf 0 -b:v " + intToWstr(kbps) + L"k -g " + intToWstr(gop) + L" -f ivf pipe:1";
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE inRd = nullptr, inWr = nullptr, outRd = nullptr, outWr = nullptr;
    if (!CreatePipe(&inRd, &inWr, &sa, 0) || !CreatePipe(&outRd, &outWr, &sa, 0)) {
      if (inRd) CloseHandle(inRd);
      if (inWr) CloseHandle(inWr);
      if (outRd) CloseHandle(outRd);
      if (outWr) CloseHandle(outWr);
      lastError = "CreatePipe failed for ffmpeg encoder";
      return false;
    }
    SetHandleInformation(inWr, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outRd, HANDLE_FLAG_INHERIT, 0);
    HANDLE hNull = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdInput = inRd;
    si.hStdOutput = outWr;
    si.hStdError = hNull != INVALID_HANDLE_VALUE ? hNull : nullptr;

    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(L'\0');
    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
    CloseHandle(inRd);
    CloseHandle(outWr);
    if (hNull != INVALID_HANDLE_VALUE) CloseHandle(hNull);
    if (!ok) {
      CloseHandle(inWr);
      CloseHandle(outRd);
      lastError = "Failed spawning ffmpeg encoder";
      return false;
    }
    CloseHandle(pi.hThread);
    hProc = pi.hProcess;
    hStdinWrite = inWr;
    hStdoutRead = outRd;
    activeCodec = codec;
    activeHw = isHw;
    curWidth = w;
    curHeight = h;
    curFps = fps;
    curKbps = kbps;
    curGop = gop;
    sentFrames = 0;
    InterlockedExchange(&stopReader, 0);
    hReader = CreateThread(nullptr, 0, readerThreadProc, this, 0, nullptr);
    return true;
  }
};

class WinH264Encoder {
 public:
  std::string lastError;
  WinH264Encoder() = default;
  ~WinH264Encoder() { shutdown(); }

  WinH264Encoder(const WinH264Encoder&) = delete;
  WinH264Encoder& operator=(const WinH264Encoder&) = delete;

  static std::string fmtHr(const char* step, HRESULT hr) {
    char buf[64]{};
    std::snprintf(buf, sizeof(buf), "%s failed hr=0x%08lX", step, static_cast<unsigned long>(hr));
    return std::string(buf);
  }

  void setSelfDir(const std::wstring& dir) { selfDir = dir; }

  void setCodec(VideoCodec codec) {
    if (requestedCodec != codec) {
      requestedCodec = codec;
      shutdown();
    }
  }

  bool isHardwareAccelerated() const { return activeHardware; }
  VideoCodec getActiveCodec() const { return activeCodec; }

  bool ensureInitialized(int width, int height, int fps, int bitrateBps, int maxBitrateBps = 0) {
    width = std::max(16, width & ~1);
    height = std::max(16, height & ~1);
    fps = std::max(2, std::min(60, fps));
    int meanBps = std::clamp(bitrateBps, 350000, 8000000);
    int peakBps = (maxBitrateBps > meanBps)
        ? std::clamp(maxBitrateBps, meanBps + 250000, 14000000)
        : std::clamp(static_cast<int>(meanBps * 2.2), meanBps + 250000, 14000000);
    if (usingFfmpegPipe && activeCodec == requestedCodec) {
      return true;
    }
    if (initialized && activeCodec == requestedCodec && curWidth == width && curHeight == height && curFps == fps &&
        std::abs(curBitrate - meanBps) < 300000 && std::abs(curMaxBitrate - peakBps) < 500000) {
      return true;
    }
    shutdown();
    lastError.clear();
    auto tryFfmpegFallback = [&](bool swH264) -> bool {
      if (findWindowsFfmpegPath(selfDir).empty()) return false;
      shutdown();
      usingFfmpegPipe = true;
      preferSwFfmpeg = swH264;
      activeCodec = requestedCodec;
      activeHardware = false;
      return true;
    };
    if (!getDynamicMfApi().load()) {
      if (tryFfmpegFallback(false)) return true;
      lastError = "mfplat/ole32 load failed";
      return false;
    }
    DynamicMfApi& api = getDynamicMfApi();

    HRESULT coHr = api.pCoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (coHr == S_OK || coHr == S_FALSE) comInitialized = true;
    else if (coHr != static_cast<HRESULT>(0x80010106L)) {
      if (tryFfmpegFallback(false)) return true;
      lastError = fmtHr("CoInitializeEx", coHr);
      return false;
    }

    HRESULT mfHr = api.pMFStartup(MF_VERSION, 1);
    if (FAILED(mfHr)) {
      if (tryFfmpegFallback(false)) return true;
      lastError = fmtHr("MFStartup", mfHr);
      shutdown();
      return false;
    }
    mfStarted = true;

    const int codecBit = 1 << static_cast<int>(requestedCodec);
    bool createdHw = false;
    // Try Intel QSV / AMD AMF / NVIDIA NVENC Hardware MFTs first
    if ((hwFailedMask & codecBit) == 0 && api.pMFTEnumEx && api.pCoTaskMemFree) {
      IMFActivate** ppAct = nullptr;
      UINT32 count = 0;
      if (enumHardwareActivates(api, requestedCodec, &ppAct, &count)) {
        for (UINT32 i = 0; i < count; ++i) {
          if (!ppAct[i]) continue;
          bool isSwName = false;
          classifyHwMftBackend(ppAct[i], &isSwName);
          if (isSwName) continue;
          IMFTransform* cand = nullptr;
          if (SUCCEEDED(ppAct[i]->ActivateObject(kIidImfTransform, reinterpret_cast<void**>(&cand))) && cand) {
            IMFAttributes* attrs = nullptr;
            bool isAsync = false;
            bool d3dAware = false;
            if (SUCCEEDED(cand->GetAttributes(&attrs)) && attrs) {
              UINT32 asyncFlag = 0;
              if (SUCCEEDED(attrs->GetUINT32(kMfTransformAsync, &asyncFlag)) && asyncFlag != 0) {
                isAsync = true;
                attrs->SetUINT32(kMfTransformAsyncUnlock, 1);
              }
              UINT32 d3dFlag = 0;
              if (SUCCEEDED(attrs->GetUINT32(kMfSaD3d11Aware, &d3dFlag)) && d3dFlag != 0) {
                d3dAware = true;
              }
              attrs->Release();
            }
            bool configured = configureTransform(api, cand, requestedCodec, width, height, fps, meanBps, peakBps);
            if (!configured && (d3dAware || api.pD3D11CreateDevice)) {
              // Retry with a D3D11 hardware device manager for drivers requiring MFT_MESSAGE_SET_D3D_MANAGER
              if (tryAttachD3dManager(api, cand)) {
                configured = configureTransform(api, cand, requestedCodec, width, height, fps, meanBps, peakBps);
                if (!configured) {
                  releaseD3dResources();
                }
              }
            }
            if (configured) {
              encoder = cand;
              activeHardware = true;
              activeCodec = requestedCodec;
              if (isAsync) {
                cand->QueryInterface(kIidImfMediaEventGenerator, reinterpret_cast<void**>(&eventGen));
              }
              createdHw = true;
              break;
            }
            releaseD3dResources();
            cand->Release();
          }
        }
        for (UINT32 i = 0; i < count; ++i) {
          if (ppAct[i]) ppAct[i]->Release();
        }
        api.pCoTaskMemFree(ppAct);
      }
      if (!createdHw) {
        hwFailedMask |= codecBit;
      }
    }

    if (!createdHw) {
      if (requestedCodec != VideoCodec::H264) {
        // Prefer FFmpeg pipe encoder (libvpx-vp9 with -lag-in-frames 0 -auto-alt-ref 0,
        // libsvtav1) over Microsoft Store software MFTs which buffer frames internally.
        if (!findWindowsFfmpegPath(selfDir).empty()) {
          shutdown();
          usingFfmpegPipe = true;
          activeCodec = requestedCodec;
          activeHardware = false;
          return true;
        }
        // Fallback: try registered software Media Foundation encoder MFT
        bool createdSwMft = false;
        if (api.pMFTEnumEx && api.pCoTaskMemFree) {
          IMFActivate** ppSw = nullptr;
          UINT32 swCount = 0;
          if (enumSoftwareActivates(api, kMftCategoryVideoEncoder, requestedCodec, &ppSw, &swCount)) {
            for (UINT32 i = 0; i < swCount; ++i) {
              if (!ppSw[i]) continue;
              IMFTransform* cand = nullptr;
              if (SUCCEEDED(ppSw[i]->ActivateObject(kIidImfTransform, reinterpret_cast<void**>(&cand))) && cand) {
                IMFAttributes* attrs = nullptr;
                bool isAsync = false;
                if (SUCCEEDED(cand->GetAttributes(&attrs)) && attrs) {
                  UINT32 asyncFlag = 0;
                  if (SUCCEEDED(attrs->GetUINT32(kMfTransformAsync, &asyncFlag)) && asyncFlag != 0) {
                    isAsync = true;
                    attrs->SetUINT32(kMfTransformAsyncUnlock, 1);
                  }
                  attrs->Release();
                }
                if (configureTransform(api, cand, requestedCodec, width, height, fps, meanBps, peakBps)) {
                  encoder = cand;
                  activeHardware = false;
                  activeCodec = requestedCodec;
                  if (isAsync) {
                    cand->QueryInterface(kIidImfMediaEventGenerator, reinterpret_cast<void**>(&eventGen));
                  }
                  createdSwMft = true;
                  break;
                }
                cand->Release();
              }
            }
            for (UINT32 i = 0; i < swCount; ++i) {
              if (ppSw[i]) ppSw[i]->Release();
            }
            api.pCoTaskMemFree(ppSw);
          }
        }
        if (!createdSwMft) {
          lastError = std::string("No encoder available for ") + codecNameFromEnum(requestedCodec);
          shutdown();
          return false;
        }
      } else {
        HRESULT coMftHr = api.pCoCreateInstance(kClsidCmsH264EncoderMft, nullptr, CLSCTX_INPROC_SERVER, kIidImfTransform, reinterpret_cast<void**>(&encoder));
        if (FAILED(coMftHr) || !encoder ||
            !configureTransform(api, encoder, VideoCodec::H264, width, height, fps, meanBps, peakBps)) {
          if (encoder) {
            encoder->Release();
            encoder = nullptr;
          }
          if (!findWindowsFfmpegPath(selfDir).empty()) {
            // Fall back to FFmpeg libx264 software H.264 encoder when MF H.264 MFT is absent (e.g., Server Core)
            shutdown();
            usingFfmpegPipe = true;
            preferSwFfmpeg = true;
            activeCodec = VideoCodec::H264;
            activeHardware = false;
            return true;
          }
          lastError = FAILED(coMftHr) ? fmtHr("CoCreateInstance", coMftHr) : "ConfigureTransform failed";
          shutdown();
          return false;
        }
        activeHardware = false;
        activeCodec = VideoCodec::H264;
      }
    }

    encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
    encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

    MFT_OUTPUT_STREAM_INFO osi{};
    if (SUCCEEDED(encoder->GetOutputStreamInfo(0, &osi))) {
      mftProvidesSamples = (osi.dwFlags & (MFT_OUTPUT_STREAM_PROVIDES_SAMPLES | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES)) != 0;
      minOutBufSize = std::max<DWORD>(256 * 1024, osi.cbSize);
    } else {
      mftProvidesSamples = false;
      minOutBufSize = 512 * 1024;
    }

    nv12Buf.resize(static_cast<size_t>(width) * static_cast<size_t>(height) * 3 / 2);
    curWidth = width;
    curHeight = height;
    curFps = fps;
    curBitrate = meanBps;
    curMaxBitrate = peakBps;
    sampleIndex = 0;
    pendingInputCredits = 0;
    emptyAsyncStreak = 0;
    initialized = true;
    return true;
  }

  void requestKeyFrame() {
    if (!initialized || !encoder) return;
    IVitrineCodecApi* codecApi = nullptr;
    if (SUCCEEDED(encoder->QueryInterface(kIidICodecApi, reinterpret_cast<void**>(&codecApi))) && codecApi) {
      VARIANT vKf{};
      vKf.vt = VT_UI4;
      vKf.ulVal = 1;
      codecApi->SetValue(&kCodecApiAvEncVideoForceKeyFrame, &vKf);
      codecApi->Release();
    }
  }

  bool encodeBgra(const uint8_t* bgra, int width, int height, int stride, int fps, int bitrateBps, bool forceKeyframe,
                  std::vector<EncodedH264Sample>& outSamples, int maxBitrateBps = 0, uint64_t captureTickMs = 0) {
    outSamples.clear();
    if (!bgra || width < 16 || height < 16 || stride < (width & ~1) * 4) return false;
    if (!ensureInitialized(width, height, fps, bitrateBps, maxBitrateBps)) return false;

    if (usingFfmpegPipe) {
      bool okFf = ffmpegPipe.encodeBgra(selfDir, requestedCodec, bgra, width, height, stride, fps, bitrateBps, forceKeyframe, outSamples, preferSwFfmpeg);
      if (!okFf) {
        lastError = ffmpegPipe.lastError;
        usingFfmpegPipe = false;
        preferSwFfmpeg = false;
        return false;
      }
      activeHardware = ffmpegPipe.isHardwareAccelerated();
      for (size_t i = 0; i < outSamples.size(); ++i) {
        if (outSamples[i].ptsMs == 0 && captureTickMs != 0) {
          outSamples[i].ptsMs = static_cast<uint32_t>((captureTickMs + i) & 0xFFFFFFFFULL);
        }
      }
      return true;
    }

    if (forceKeyframe) {
      requestKeyFrame();
    }

    bgraToNv12(bgra, curWidth, curHeight, stride, nv12Buf.data());

    DynamicMfApi& api = getDynamicMfApi();
    IMFSample* inSample = nullptr;
    IMFMediaBuffer* inBuf = nullptr;
    DWORD nv12Len = static_cast<DWORD>(nv12Buf.size());
    if (FAILED(api.pMFCreateSample(&inSample)) || !inSample) return false;
    if (FAILED(api.pMFCreateMemoryBuffer(nv12Len, &inBuf)) || !inBuf) {
      inSample->Release();
      return false;
    }

    BYTE* pDst = nullptr;
    if (FAILED(inBuf->Lock(&pDst, nullptr, nullptr)) || !pDst) {
      inBuf->Release();
      inSample->Release();
      lastError = "IMFMediaBuffer::Lock failed";
      return false;
    }
    std::memcpy(pDst, nv12Buf.data(), nv12Len);
    inBuf->Unlock();
    inBuf->SetCurrentLength(nv12Len);
    inSample->AddBuffer(inBuf);
    inBuf->Release();

    LONGLONG dur100ns = 10000000LL / std::max(1, curFps);
    LONGLONG pts100ns = (captureTickMs > 0)
        ? static_cast<LONGLONG>(captureTickMs) * 10000LL
        : sampleIndex * dur100ns;
    sampleIndex++;
    inSample->SetSampleTime(pts100ns);
    inSample->SetSampleDuration(dur100ns);

    if (eventGen) {
      bool inputSent = false;
      if (pendingInputCredits > 0) {
        HRESULT hrIn = encoder->ProcessInput(0, inSample, 0);
        if (SUCCEEDED(hrIn)) {
          --pendingInputCredits;
          inputSent = true;
        } else if (hrIn != MF_E_NOTACCEPTING) {
          inSample->Release();
          lastError = fmtHr("ProcessInput(async)", hrIn);
          hwFailedMask |= (1 << static_cast<int>(activeCodec));
          shutdown();
          return false;
        }
      }
      DWORD timeoutMs = (sampleIndex <= 2) ? 600 : 200;
      DWORD deadline = GetTickCount() + timeoutMs;
      while (GetTickCount() <= deadline) {
        IMFMediaEvent* ev = nullptr;
        HRESULT evHr = eventGen->GetEvent(MF_EVENT_FLAG_NO_WAIT, &ev);
        if (evHr == MF_E_NO_EVENTS_AVAILABLE) {
          if (inputSent && !outSamples.empty()) break;
          Sleep(1);
          continue;
        }
        if (FAILED(evHr) || !ev) {
          inSample->Release();
          lastError = fmtHr("GetEvent", evHr);
          hwFailedMask |= (1 << static_cast<int>(activeCodec));
          shutdown();
          return false;
        }
        MediaEventType met = MEUnknown;
        ev->GetType(&met);
        ev->Release();
        if (met == METransformNeedInput) {
          ++pendingInputCredits;
          if (!inputSent) {
            HRESULT hrIn = encoder->ProcessInput(0, inSample, 0);
            if (SUCCEEDED(hrIn)) {
              --pendingInputCredits;
              inputSent = true;
            } else if (hrIn != MF_E_NOTACCEPTING) {
              inSample->Release();
              lastError = fmtHr("ProcessInput(async)", hrIn);
              hwFailedMask |= (1 << static_cast<int>(activeCodec));
              shutdown();
              return false;
            }
          }
        } else if (met == METransformHaveOutput) {
          bool streamChanged = false;
          bool sawBSlice = false;
          drainSingleOutput(api, outSamples, &streamChanged, &sawBSlice);
          if (sawBSlice) {
            inSample->Release();
            lastError = "Async HW encoder emitted B-slice; switching to Baseline/SW";
            forceBaselineProfile = true;
            hwFailedMask |= (1 << static_cast<int>(activeCodec));
            shutdown();
            return false;
          }
          if (streamChanged) {
            drainSingleOutput(api, outSamples, &streamChanged, &sawBSlice);
            if (sawBSlice) {
              inSample->Release();
              lastError = "Async HW encoder emitted B-slice; switching to Baseline/SW";
              forceBaselineProfile = true;
              hwFailedMask |= (1 << static_cast<int>(activeCodec));
              shutdown();
              return false;
            }
          }
          if (inputSent && !outSamples.empty()) break;
        }
      }
      inSample->Release();
      if (!outSamples.empty()) {
        emptyAsyncStreak = 0;
      } else if (++emptyAsyncStreak >= 15) {
        lastError = "Async hardware encoder stalled (no output frames)";
        hwFailedMask |= (1 << static_cast<int>(activeCodec));
        shutdown();
        return false;
      }
      return true;
    }

    HRESULT hrProcIn = encoder->ProcessInput(0, inSample, 0);
    inSample->Release();
    if (FAILED(hrProcIn)) {
      lastError = fmtHr("ProcessInput", hrProcIn);
      if (activeHardware) {
        hwFailedMask |= (1 << static_cast<int>(activeCodec));
        shutdown();
      }
      return false;
    }

    for (int iter = 0; iter < 16; ++iter) {
      bool sawBSlice = false;
      if (!drainSingleOutput(api, outSamples, nullptr, &sawBSlice)) {
        if (sawBSlice) {
          lastError = "HW encoder emitted B-slice; switching to Baseline/SW";
          forceBaselineProfile = true;
          hwFailedMask |= (1 << static_cast<int>(activeCodec));
          shutdown();
          return false;
        }
        break;
      }
    }

    return true;
  }

  void shutdown() {
    ffmpegPipe.shutdown();
    usingFfmpegPipe = false;
    preferSwFfmpeg = false;
    DynamicMfApi& api = getDynamicMfApi();
    if (eventGen) {
      eventGen->Release();
      eventGen = nullptr;
    }
    if (encoder) {
      encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
      encoder->Release();
      encoder = nullptr;
    }
    releaseD3dResources();
    if (mfStarted) {
      if (api.pMFShutdown) api.pMFShutdown();
      mfStarted = false;
    }
    if (comInitialized) {
      if (api.pCoUninitialize) api.pCoUninitialize();
      comInitialized = false;
    }
    initialized = false;
    activeHardware = false;
    pendingInputCredits = 0;
    emptyAsyncStreak = 0;
    curWidth = 0;
    curHeight = 0;
  }

 private:
  std::wstring selfDir;
  WinFfmpegPipeEncoder ffmpegPipe;
  bool usingFfmpegPipe = false;
  bool preferSwFfmpeg = false;
  IMFTransform* encoder = nullptr;
  IMFMediaEventGenerator* eventGen = nullptr;
  ID3D11Device* d3dDevice = nullptr;
  ID3D11DeviceContext* d3dCtx = nullptr;
  IMFDXGIDeviceManager* dxgiMgr = nullptr;
  int pendingInputCredits = 0;
  int emptyAsyncStreak = 0;
  bool initialized = false;
  bool activeHardware = false;
  int hwFailedMask = 0;
  bool forceBaselineProfile = false;
  VideoCodec requestedCodec = VideoCodec::H264;
  VideoCodec activeCodec = VideoCodec::H264;
  bool mfStarted = false;
  bool comInitialized = false;
  bool mftProvidesSamples = false;
  DWORD minOutBufSize = 512 * 1024;
  int curWidth = 0;
  int curHeight = 0;
  int curFps = 12;
  int curBitrate = 2000000;
  int curMaxBitrate = 4400000;
  LONGLONG sampleIndex = 0;
  std::vector<uint8_t> nv12Buf;

  void releaseD3dResources() {
    if (dxgiMgr) {
      dxgiMgr->Release();
      dxgiMgr = nullptr;
    }
    if (d3dCtx) {
      d3dCtx->Release();
      d3dCtx = nullptr;
    }
    if (d3dDevice) {
      d3dDevice->Release();
      d3dDevice = nullptr;
    }
  }

  bool tryAttachD3dManager(DynamicMfApi& api, IMFTransform* mft) {
    releaseD3dResources();
    if (!api.pD3D11CreateDevice || !api.pMFCreateDXGIDeviceManager || !mft) return false;
    const D3D_FEATURE_LEVEL levels[] = {
      D3D_FEATURE_LEVEL_11_1,
      D3D_FEATURE_LEVEL_11_0,
      D3D_FEATURE_LEVEL_10_1,
      D3D_FEATURE_LEVEL_10_0
    };
    D3D_FEATURE_LEVEL chosen = D3D_FEATURE_LEVEL_11_0;
    HRESULT hr = api.pD3D11CreateDevice(
        nullptr,
        D3D_DRIVER_TYPE_HARDWARE,
        nullptr,
        D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
        levels,
        static_cast<UINT>(sizeof(levels) / sizeof(levels[0])),
        D3D11_SDK_VERSION,
        &d3dDevice,
        &chosen,
        &d3dCtx);
    if (FAILED(hr) || !d3dDevice) {
      releaseD3dResources();
      hr = api.pD3D11CreateDevice(
          nullptr,
          D3D_DRIVER_TYPE_HARDWARE,
          nullptr,
          0,
          levels,
          static_cast<UINT>(sizeof(levels) / sizeof(levels[0])),
          D3D11_SDK_VERSION,
          &d3dDevice,
          &chosen,
          &d3dCtx);
    }
    if (FAILED(hr) || !d3dDevice) {
      releaseD3dResources();
      return false;
    }
    ID3D10Multithread* mt = nullptr;
    if (SUCCEEDED(d3dDevice->QueryInterface(kIidId3d10Multithread, reinterpret_cast<void**>(&mt))) && mt) {
      mt->SetMultithreadProtected(TRUE);
      mt->Release();
    }
    UINT resetToken = 0;
    if (FAILED(api.pMFCreateDXGIDeviceManager(&resetToken, &dxgiMgr)) || !dxgiMgr) {
      releaseD3dResources();
      return false;
    }
    if (FAILED(dxgiMgr->ResetDevice(d3dDevice, resetToken))) {
      releaseD3dResources();
      return false;
    }
    if (FAILED(mft->ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, reinterpret_cast<ULONG_PTR>(dxgiMgr)))) {
      releaseD3dResources();
      return false;
    }
    return true;
  }

  bool configureTransform(
      DynamicMfApi& api,
      IMFTransform* mft,
      VideoCodec codec,
      int width,
      int height,
      int fps,
      int meanBps,
      int peakBps) {
    auto applySettings = [&](bool enableCabac) {
      IVitrineCodecApi* codecApi = nullptr;
      if (SUCCEEDED(mft->QueryInterface(kIidICodecApi, reinterpret_cast<void**>(&codecApi))) && codecApi) {
        VARIANT vLow{};
        vLow.vt = VT_BOOL;
        vLow.boolVal = VARIANT_TRUE;
        codecApi->SetValue(&kCodecApiAvLowLatencyMode, &vLow);
        codecApi->SetValue(&kCodecApiAvEncCommonLowLatency, &vLow);

        VARIANT vBFrames{};
        vBFrames.vt = VT_UI4;
        vBFrames.ulVal = 0;
        codecApi->SetValue(&kCodecApiAvEncMpvDefaultBPictureCount, &vBFrames);

        VARIANT vGop{};
        vGop.vt = VT_UI4;
        vGop.ulVal = static_cast<ULONG>(std::clamp(fps * 15, 60, 450));
        codecApi->SetValue(&kCodecApiAvEncMpvGopSize, &vGop);

        // eAVEncCommonRateControlMode_PeakConstrainedVBR = 1 (verified in MinGW codecapi.h)
        VARIANT vRc{};
        vRc.vt = VT_UI4;
        vRc.ulVal = 1;
        codecApi->SetValue(&kCodecApiAvEncCommonRateControlMode, &vRc);

        VARIANT vMean{};
        vMean.vt = VT_UI4;
        vMean.ulVal = static_cast<ULONG>(meanBps);
        codecApi->SetValue(&kCodecApiAvEncCommonMeanBitRate, &vMean);

        VARIANT vMax{};
        vMax.vt = VT_UI4;
        vMax.ulVal = static_cast<ULONG>(peakBps);
        codecApi->SetValue(&kCodecApiAvEncCommonMaxBitRate, &vMax);

        VARIANT vBuf{};
        vBuf.vt = VT_UI4;
        vBuf.ulVal = static_cast<ULONG>(std::max<int>(65536, meanBps / 4));
        codecApi->SetValue(&kCodecApiAvEncCommonBufferSize, &vBuf);

        VARIANT vQvs{};
        vQvs.vt = VT_UI4;
        vQvs.ulVal = 35;
        codecApi->SetValue(&kCodecApiAvEncCommonQualityVsSpeed, &vQvs);

        if (codec == VideoCodec::H264) {
          VARIANT vCabac{};
          vCabac.vt = VT_BOOL;
          vCabac.boolVal = enableCabac ? VARIANT_TRUE : VARIANT_FALSE;
          codecApi->SetValue(&kCodecApiAvEncH264CabacEnable, &vCabac);
        }
        codecApi->Release();
      }
    };

    auto buildOut = [&](UINT32 profile) -> IMFMediaType* {
      IMFMediaType* t = nullptr;
      if (FAILED(api.pMFCreateMediaType(&t)) || !t) return nullptr;
      t->SetGUID(kMfMtMajorType, kMfMediaTypeVideo);
      t->SetGUID(kMfMtSubtype, codecSubtypeGuid(codec));
      t->SetUINT32(kMfMtAvgBitrate, static_cast<UINT32>(meanBps));
      t->SetUINT32(kMfMtInterlaceMode, 2);
      t->SetUINT64(kMfMtFrameSize, (static_cast<UINT64>(width) << 32) | static_cast<UINT32>(height));
      t->SetUINT64(kMfMtFrameRate, (static_cast<UINT64>(fps) << 32) | 1ULL);
      t->SetUINT64(kMfMtPixelAspectRatio, (1ULL << 32) | 1ULL);
      if (profile > 0) t->SetUINT32(kMfMtMpeg2Profile, profile);
      return t;
    };

    auto buildIn = [&]() -> IMFMediaType* {
      IMFMediaType* t = nullptr;
      if (FAILED(api.pMFCreateMediaType(&t)) || !t) return nullptr;
      t->SetGUID(kMfMtMajorType, kMfMediaTypeVideo);
      t->SetGUID(kMfMtSubtype, kMfVideoFormatNv12);
      t->SetUINT32(kMfMtInterlaceMode, 2);
      t->SetUINT32(kMfMtDefaultStride, static_cast<UINT32>(width));
      t->SetUINT64(kMfMtFrameSize, (static_cast<UINT64>(width) << 32) | static_cast<UINT32>(height));
      t->SetUINT64(kMfMtFrameRate, (static_cast<UINT64>(fps) << 32) | 1ULL);
      t->SetUINT64(kMfMtPixelAspectRatio, (1ULL << 32) | 1ULL);
      return t;
    };

    auto trySetOutputProfiles = [&](bool* outUsedMain) -> HRESULT {
      // Constrained Baseline (66) mathematically forbids B-frames on all H.264 HW drivers
      // (AMD AMF, Intel QSV, NVIDIA NVENC, Microsoft SW MFT), eliminating frame reordering.
      const UINT32 h264Profiles[] = {66, 77, 0};
      const UINT32 otherProfiles[] = {0};
      const UINT32* profiles = (codec == VideoCodec::H264) ? h264Profiles : otherProfiles;
      const size_t profCount = (codec == VideoCodec::H264) ? 3 : 1;
      HRESULT hrLast = E_FAIL;
      for (size_t pi = 0; pi < profCount; ++pi) {
        IMFMediaType* outType = buildOut(profiles[pi]);
        if (!outType) return E_OUTOFMEMORY;
        hrLast = mft->SetOutputType(0, outType, 0);
        outType->Release();
        if (SUCCEEDED(hrLast)) {
          if (outUsedMain) *outUsedMain = (codec == VideoCodec::H264 && profiles[pi] == 77);
          return S_OK;
        }
      }
      return hrLast;
    };

    // Apply low-latency & 0 B-frames BEFORE media type negotiation so HW MFTs (QSV/NVENC/AMF)
    // latch them during SetOutputType/SetInputType, and re-apply AFTER negotiation below.
    applySettings(false);

    bool usedMainProfile = false;
    bool typesOk = false;
    HRESULT hrFirst = trySetOutputProfiles(&usedMainProfile);
    if (SUCCEEDED(hrFirst)) {
      IMFMediaType* inType = buildIn();
      if (!inType) return false;
      HRESULT hrIn = mft->SetInputType(0, inType, 0);
      inType->Release();
      if (SUCCEEDED(hrIn)) {
        typesOk = true;
      } else {
        lastError = fmtHr("SetInputType", hrIn);
      }
    }

    if (!typesOk) {
      // Fallback: Input-then-Output order (required by several AMD AMF / Intel QSV HW MFTs)
      IMFMediaType* inType = buildIn();
      if (!inType) return false;
      HRESULT hrIn = mft->SetInputType(0, inType, 0);
      inType->Release();
      if (FAILED(hrIn)) {
        lastError = SUCCEEDED(hrFirst) ? fmtHr("SetInputType", hrIn) : fmtHr("SetOutputType", hrFirst);
        return false;
      }
      HRESULT hrOut = trySetOutputProfiles(&usedMainProfile);
      if (FAILED(hrOut)) {
        lastError = fmtHr("SetOutputType", hrOut);
        return false;
      }
    }

    applySettings(usedMainProfile);
    return true;
  }

  bool drainSingleOutput(
      DynamicMfApi& api,
      std::vector<EncodedH264Sample>& outSamples,
      bool* outStreamChanged = nullptr,
      bool* outSawBSlice = nullptr) {
    if (outStreamChanged) *outStreamChanged = false;
    if (outSawBSlice) *outSawBSlice = false;
    MFT_OUTPUT_DATA_BUFFER outData{};
    IMFSample* allocSample = nullptr;
    if (!mftProvidesSamples) {
      if (FAILED(api.pMFCreateSample(&allocSample)) || !allocSample) return false;
      IMFMediaBuffer* outBuf = nullptr;
      if (FAILED(api.pMFCreateMemoryBuffer(minOutBufSize, &outBuf)) || !outBuf) {
        allocSample->Release();
        return false;
      }
      allocSample->AddBuffer(outBuf);
      outBuf->Release();
      outData.pSample = allocSample;
    }

    DWORD status = 0;
    HRESULT hrOut = encoder->ProcessOutput(0, 1, &outData, &status);
    if (outData.pEvents) outData.pEvents->Release();

    if (hrOut == MF_E_TRANSFORM_NEED_MORE_INPUT) {
      if (allocSample) allocSample->Release();
      return false;
    }
    if (hrOut == MF_E_TRANSFORM_STREAM_CHANGE) {
      if (allocSample) allocSample->Release();
      if (outStreamChanged) *outStreamChanged = true;
      IMFMediaType* availOut = nullptr;
      if (SUCCEEDED(encoder->GetOutputAvailableType(0, 0, &availOut)) && availOut) {
        encoder->SetOutputType(0, availOut, 0);
        availOut->Release();
      }
      return true;
    }
    if (FAILED(hrOut) || !outData.pSample) {
      if (allocSample) allocSample->Release();
      return false;
    }

    EncodedH264Sample sampleOut;
    sampleOut.codec = activeCodec;
    sampleOut.isHardware = activeHardware;
    UINT32 cleanPt = 0;
    if (SUCCEEDED(outData.pSample->GetUINT32(kMfSampleExtensionCleanPoint, &cleanPt)) && cleanPt != 0) {
      sampleOut.isKeyframe = true;
    }
    LONGLONG outPts100ns = 0;
    if (SUCCEEDED(outData.pSample->GetSampleTime(&outPts100ns)) && outPts100ns > 0) {
      sampleOut.ptsMs = static_cast<uint32_t>((outPts100ns / 10000LL) & 0xFFFFFFFFULL);
    }

    IMFMediaBuffer* flatBuf = nullptr;
    if (SUCCEEDED(outData.pSample->ConvertToContiguousBuffer(&flatBuf)) && flatBuf) {
      BYTE* pOut = nullptr;
      DWORD cbOut = 0;
      if (SUCCEEDED(flatBuf->Lock(&pOut, nullptr, &cbOut)) && pOut && cbOut > 0) {
        sampleOut.annexB.assign(pOut, pOut + cbOut);
        flatBuf->Unlock();
      }
      flatBuf->Release();
    }
    outData.pSample->Release();
    if (!sampleOut.annexB.empty()) {
      if (activeCodec == VideoCodec::H264 && !sampleOut.isKeyframe &&
          containsIdrNalu(sampleOut.annexB.data(), sampleOut.annexB.size())) {
        sampleOut.isKeyframe = true;
      }
      if (activeCodec == VideoCodec::H264 && containsBSliceNalu(sampleOut.annexB.data(), sampleOut.annexB.size())) {
        // Driver ignored Baseline/BFrame=0 and emitted a B-slice; signal caller to safely
        // shut down and fall back outside the event/drain loop (never call shutdown() here).
        if (outSawBSlice) *outSawBSlice = true;
        return false;
      }
      outSamples.push_back(std::move(sampleOut));
    }
    return true;
  }

  static uint32_t readUeGolomb(const uint8_t* data, size_t len, size_t& bitPos) {
    size_t zeros = 0;
    while (bitPos < len * 8) {
      uint8_t bit = (data[bitPos / 8] >> (7 - (bitPos % 8))) & 1;
      ++bitPos;
      if (bit == 1) break;
      ++zeros;
      if (zeros > 16) return 0xFFFFFFFFu;
    }
    uint32_t val = 0;
    for (size_t i = 0; i < zeros && bitPos < len * 8; ++i) {
      uint8_t bit = (data[bitPos / 8] >> (7 - (bitPos % 8))) & 1;
      ++bitPos;
      val = (val << 1) | bit;
    }
    return ((1u << zeros) - 1u) + val;
  }

  static bool containsBSliceNalu(const uint8_t* data, size_t len) {
    for (size_t i = 0; i + 5 < len; ++i) {
      size_t startLen = 0;
      if (data[i] == 0x00 && data[i + 1] == 0x00 && data[i + 2] == 0x01) {
        startLen = 3;
      } else if (data[i] == 0x00 && data[i + 1] == 0x00 && data[i + 2] == 0x00 && data[i + 3] == 0x01) {
        startLen = 4;
      }
      if (startLen == 0) continue;
      size_t hdrIdx = i + startLen;
      if (hdrIdx + 2 >= len) break;
      uint8_t naluType = data[hdrIdx] & 0x1F;
      if (naluType == 1) {
        size_t bitPos = 0;
        const uint8_t* slicePayload = data + hdrIdx + 1;
        size_t rem = std::min<size_t>(8, len - (hdrIdx + 1));
        readUeGolomb(slicePayload, rem, bitPos); // first_mb_in_slice
        uint32_t sliceType = readUeGolomb(slicePayload, rem, bitPos);
        if (sliceType != 0xFFFFFFFFu && (sliceType % 5u) == 1u) {
          return true;
        }
      }
      i = hdrIdx;
    }
    return false;
  }

  static bool containsIdrNalu(const uint8_t* data, size_t len) {
    for (size_t i = 0; i + 4 < len; ++i) {
      if (data[i] == 0x00 && data[i + 1] == 0x00 &&
          ((data[i + 2] == 0x01 && (i + 3 < len) && (data[i + 3] & 0x1f) == 5) ||
           (data[i + 2] == 0x00 && data[i + 3] == 0x01 && (data[i + 4] & 0x1f) == 5))) {
        return true;
      }
    }
    return false;
  }

  static void bgraToNv12(const uint8_t* bgra, int w, int h, int stride, uint8_t* nv12) {
    uint8_t* yPlane = nv12;
    uint8_t* uvPlane = nv12 + static_cast<size_t>(w) * static_cast<size_t>(h);
    auto clampU8 = [](int v) -> uint8_t {
      return static_cast<uint8_t>(v < 0 ? 0 : (v > 255 ? 255 : v));
    };
#if defined(__SSE2__)
    const __m128i kMaskFF = _mm_set1_epi16(0x00FF);
    const __m128i kY_B = _mm_set1_epi16(25);
    const __m128i kY_G = _mm_set1_epi16(129);
    const __m128i kY_R = _mm_set1_epi16(66);
    const __m128i kC128 = _mm_set1_epi16(128);
    const __m128i kC16 = _mm_set1_epi16(16);
    auto calcY8 = [&](const uint8_t* row, int x, uint8_t* dst) {
      __m128i p0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(row + static_cast<size_t>(x) * 4u));
      __m128i p1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(row + static_cast<size_t>(x + 4) * 4u));
      __m128i b0 = _mm_and_si128(p0, kMaskFF);
      __m128i b1 = _mm_and_si128(p1, kMaskFF);
      __m128i b16 = _mm_packs_epi32(_mm_and_si128(p0, _mm_set1_epi32(0xFF)), _mm_and_si128(p1, _mm_set1_epi32(0xFF)));
      __m128i g16 = _mm_packs_epi32(_mm_and_si128(_mm_srli_epi32(p0, 8), _mm_set1_epi32(0xFF)), _mm_and_si128(_mm_srli_epi32(p1, 8), _mm_set1_epi32(0xFF)));
      __m128i r16 = _mm_packs_epi32(_mm_and_si128(_mm_srli_epi32(p0, 16), _mm_set1_epi32(0xFF)), _mm_and_si128(_mm_srli_epi32(p1, 16), _mm_set1_epi32(0xFF)));
      (void)b0; (void)b1;
      __m128i y16 = _mm_add_epi16(_mm_mullo_epi16(r16, kY_R), _mm_add_epi16(_mm_mullo_epi16(g16, kY_G), _mm_mullo_epi16(b16, kY_B)));
      y16 = _mm_add_epi16(_mm_srli_epi16(_mm_add_epi16(y16, kC128), 8), kC16);
      __m128i y8 = _mm_packus_epi16(y16, y16);
      _mm_storel_epi64(reinterpret_cast<__m128i*>(dst + x), y8);
    };
#endif
    for (int y = 0; y < h; y += 2) {
      const uint8_t* row0 = bgra + static_cast<size_t>(y) * static_cast<size_t>(stride);
      const uint8_t* row1 = bgra + static_cast<size_t>(y + 1) * static_cast<size_t>(stride);
      uint8_t* yRow0 = yPlane + static_cast<size_t>(y) * static_cast<size_t>(w);
      uint8_t* yRow1 = yPlane + static_cast<size_t>(y + 1) * static_cast<size_t>(w);
      uint8_t* uvRow = uvPlane + static_cast<size_t>(y / 2) * static_cast<size_t>(w);
      int x = 0;
#if defined(__SSE2__)
      for (; x + 8 <= w; x += 8) {
        calcY8(row0, x, yRow0);
        calcY8(row1, x, yRow1);
        for (int k = 0; k < 8; k += 2) {
          const size_t o0 = static_cast<size_t>(x + k) * 4u;
          const size_t o1 = o0 + 4u;
          int b = (row0[o0 + 0] + row0[o1 + 0] + row1[o0 + 0] + row1[o1 + 0]) >> 2;
          int g = (row0[o0 + 1] + row0[o1 + 1] + row1[o0 + 1] + row1[o1 + 1]) >> 2;
          int r = (row0[o0 + 2] + row0[o1 + 2] + row1[o0 + 2] + row1[o1 + 2]) >> 2;
          uvRow[x + k + 0] = clampU8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
          uvRow[x + k + 1] = clampU8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
        }
      }
#endif
      for (; x < w; x += 2) {
        const size_t o0 = static_cast<size_t>(x) * 4u;
        const size_t o1 = o0 + 4u;

        int b00 = row0[o0 + 0], g00 = row0[o0 + 1], r00 = row0[o0 + 2];
        int b01 = row0[o1 + 0], g01 = row0[o1 + 1], r01 = row0[o1 + 2];
        int b10 = row1[o0 + 0], g10 = row1[o0 + 1], r10 = row1[o0 + 2];
        int b11 = row1[o1 + 0], g11 = row1[o1 + 1], r11 = row1[o1 + 2];

        yRow0[x + 0] = clampU8(((66 * r00 + 129 * g00 + 25 * b00 + 128) >> 8) + 16);
        yRow0[x + 1] = clampU8(((66 * r01 + 129 * g01 + 25 * b01 + 128) >> 8) + 16);
        yRow1[x + 0] = clampU8(((66 * r10 + 129 * g10 + 25 * b10 + 128) >> 8) + 16);
        yRow1[x + 1] = clampU8(((66 * r11 + 129 * g11 + 25 * b11 + 128) >> 8) + 16);

        int b = (b00 + b01 + b10 + b11) >> 2;
        int g = (g00 + g01 + g10 + g11) >> 2;
        int r = (r00 + r01 + r10 + r11) >> 2;
        uvRow[x + 0] = clampU8(((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128);
        uvRow[x + 1] = clampU8(((112 * r - 94 * g - 18 * b + 128) >> 8) + 128);
      }
    }
  }
};

} // namespace vitrine_h264

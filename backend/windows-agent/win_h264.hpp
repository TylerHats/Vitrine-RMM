// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfobjects.h>
#include <mftransform.h>
#include <mferror.h>
#include <oaidl.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace vitrine_h264 {

// Inline GUID definitions avoid linking -lmfuuid or -lole32 statically, preserving headless Server Core compatibility
static const GUID kClsidCmsH264EncoderMft = {0x6ca50344, 0x051a, 0x4ded, {0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35}};
static const GUID kIidImfTransform = {0xbf94c121, 0x5b05, 0x4e6f, {0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d}};
static const GUID kIidICodecApi = {0x901db4c7, 0x31ce, 0x41a2, {0x85, 0xdc, 0x8f, 0xa0, 0xbf, 0x41, 0xb8, 0xda}};
static const GUID kMfMediaTypeVideo = {0x73646976, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}};
static const GUID kMfVideoFormatH264 = {0x34363248, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}};
static const GUID kMfVideoFormatNv12 = {0x3231564e, 0x0000, 0x0010, {0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}};
static const GUID kMfMtMajorType = {0x48eba18e, 0xf8c9, 0x4687, {0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f}};
static const GUID kMfMtSubtype = {0xf7e34c9a, 0x42e8, 0x4714, {0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5}};
static const GUID kMfMtFrameSize = {0x1652c33d, 0xd6b2, 0x4012, {0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d}};
static const GUID kMfMtFrameRate = {0xc459a2e8, 0x3d2c, 0x4e44, {0xb1, 0x32, 0xfe, 0xe5, 0x15, 0x6c, 0x7b, 0xb0}};
static const GUID kMfMtPixelAspectRatio = {0xc6376a1e, 0x8d0a, 0x4027, {0xbe, 0x45, 0x6d, 0x9a, 0x0a, 0xd3, 0x9b, 0xb6}};
static const GUID kMfMtInterlaceMode = {0xe2724bb8, 0xe676, 0x4806, {0xb4, 0xb2, 0xa8, 0xd6, 0xef, 0xb4, 0x4c, 0xcd}};
static const GUID kMfMtAvgBitrate = {0x20332624, 0xfb0d, 0x4d9e, {0xbd, 0x0d, 0xcb, 0xf6, 0x78, 0x6c, 0x10, 0x2e}};
static const GUID kMfMtMpeg2Profile = {0xad76a80b, 0x2d5c, 0x4e0b, {0xb3, 0x75, 0x64, 0xe5, 0x20, 0x13, 0x70, 0x36}};
static const GUID kMfSampleExtensionCleanPoint = {0x9cdf01d8, 0xa0f0, 0x43ba, {0xb0, 0x77, 0xea, 0xa0, 0x6c, 0xbd, 0x72, 0x8a}};
static const GUID kCodecApiAvLowLatencyMode = {0x9c27891a, 0xed7a, 0x40e1, {0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee}};
static const GUID kCodecApiAvEncVideoForceKeyFrame = {0x398c1b98, 0x8353, 0x475a, {0x9e, 0xf2, 0x8f, 0x26, 0x5d, 0x26, 0x03, 0x45}};
static const GUID kCodecApiAvEncMpvGopSize = {0x95f31b26, 0x95a4, 0x41aa, {0x93, 0x03, 0x24, 0x6a, 0x7f, 0xc6, 0xee, 0xf1}};
static const GUID kCodecApiAvEncMpvDefaultBPictureCount = {0x8d390ff1, 0xdc80, 0x4545, {0x9d, 0x86, 0x81, 0x40, 0xb6, 0x70, 0x20, 0x3f}};

struct EncodedH264Sample {
  std::vector<uint8_t> annexB;
  bool isKeyframe = false;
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
  bool loaded = false;

  HRESULT(WINAPI* pMFStartup)(ULONG, DWORD) = nullptr;
  HRESULT(WINAPI* pMFShutdown)(void) = nullptr;
  HRESULT(WINAPI* pMFCreateMediaType)(IMFMediaType**) = nullptr;
  HRESULT(WINAPI* pMFCreateSample)(IMFSample**) = nullptr;
  HRESULT(WINAPI* pMFCreateMemoryBuffer)(DWORD, IMFMediaBuffer**) = nullptr;

  HRESULT(WINAPI* pCoInitializeEx)(LPVOID, DWORD) = nullptr;
  void(WINAPI* pCoUninitialize)(void) = nullptr;
  HRESULT(WINAPI* pCoCreateInstance)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID*) = nullptr;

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

    pCoInitializeEx = reinterpret_cast<decltype(pCoInitializeEx)>(reinterpret_cast<void*>(GetProcAddress(hOle32, "CoInitializeEx")));
    pCoUninitialize = reinterpret_cast<decltype(pCoUninitialize)>(reinterpret_cast<void*>(GetProcAddress(hOle32, "CoUninitialize")));
    pCoCreateInstance = reinterpret_cast<decltype(pCoCreateInstance)>(reinterpret_cast<void*>(GetProcAddress(hOle32, "CoCreateInstance")));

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

  bool ensureInitialized(int width, int height, int fps, int bitrateBps) {
    width = std::max(16, width & ~1);
    height = std::max(16, height & ~1);
    fps = std::max(2, std::min(30, fps));
    if (initialized && curWidth == width && curHeight == height && curFps == fps && std::abs(curBitrate - bitrateBps) < 250000) {
      return true;
    }
    shutdown();
    lastError.clear();
    if (!getDynamicMfApi().load()) { lastError = "mfplat/ole32 load failed"; return false; }
    DynamicMfApi& api = getDynamicMfApi();

    HRESULT coHr = api.pCoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (coHr == S_OK || coHr == S_FALSE) comInitialized = true;
    else if (coHr != static_cast<HRESULT>(0x80010106L)) { lastError = fmtHr("CoInitializeEx", coHr); return false; } // RPC_E_CHANGED_MODE allowed

    HRESULT mfHr = api.pMFStartup(MF_VERSION, 1);
    if (FAILED(mfHr)) {
      lastError = fmtHr("MFStartup", mfHr);
      shutdown();
      return false;
    }
    mfStarted = true;

    HRESULT coMftHr = api.pCoCreateInstance(kClsidCmsH264EncoderMft, nullptr, CLSCTX_INPROC_SERVER, kIidImfTransform, reinterpret_cast<void**>(&encoder));
    if (FAILED(coMftHr) || !encoder) {
      lastError = fmtHr("CoCreateInstance", coMftHr);
      shutdown();
      return false;
    }

    auto applyLowLatencyCodecSettings = [&]() {
      IVitrineCodecApi* codecApi = nullptr;
      if (SUCCEEDED(encoder->QueryInterface(kIidICodecApi, reinterpret_cast<void**>(&codecApi))) && codecApi) {
        VARIANT vLow{};
        vLow.vt = VT_BOOL;
        vLow.boolVal = VARIANT_TRUE;
        codecApi->SetValue(&kCodecApiAvLowLatencyMode, &vLow);

        VARIANT vBFrames{};
        vBFrames.vt = VT_UI4;
        vBFrames.ulVal = 0;
        codecApi->SetValue(&kCodecApiAvEncMpvDefaultBPictureCount, &vBFrames);

        VARIANT vGop{};
        vGop.vt = VT_UI4;
        vGop.ulVal = static_cast<ULONG>(std::max(10, fps * 2));
        codecApi->SetValue(&kCodecApiAvEncMpvGopSize, &vGop);
        codecApi->Release();
      }
    };

    applyLowLatencyCodecSettings();

    IMFMediaType* outType = nullptr;
    if (FAILED(api.pMFCreateMediaType(&outType)) || !outType) {
      shutdown();
      return false;
    }
    outType->SetGUID(kMfMtMajorType, kMfMediaTypeVideo);
    outType->SetGUID(kMfMtSubtype, kMfVideoFormatH264);
    outType->SetUINT32(kMfMtAvgBitrate, static_cast<UINT32>(std::max(300000, bitrateBps)));
    outType->SetUINT32(kMfMtInterlaceMode, 2); // MFVideoInterlace_Progressive
    outType->SetUINT64(kMfMtFrameSize, (static_cast<UINT64>(width) << 32) | static_cast<UINT32>(height));
    outType->SetUINT64(kMfMtFrameRate, (static_cast<UINT64>(fps) << 32) | 1ULL);
    outType->SetUINT64(kMfMtPixelAspectRatio, (1ULL << 32) | 1ULL);
    outType->SetUINT32(kMfMtMpeg2Profile, 66); // eAVEncH264VProfile_Base (Baseline)
    HRESULT hrOut = encoder->SetOutputType(0, outType, 0);
    outType->Release();
    if (FAILED(hrOut)) {
      lastError = fmtHr("SetOutputType", hrOut);
      shutdown();
      return false;
    }

    IMFMediaType* inType = nullptr;
    if (FAILED(api.pMFCreateMediaType(&inType)) || !inType) {
      lastError = "MFCreateMediaType(in) failed";
      shutdown();
      return false;
    }
    inType->SetGUID(kMfMtMajorType, kMfMediaTypeVideo);
    inType->SetGUID(kMfMtSubtype, kMfVideoFormatNv12);
    inType->SetUINT32(kMfMtInterlaceMode, 2);
    inType->SetUINT64(kMfMtFrameSize, (static_cast<UINT64>(width) << 32) | static_cast<UINT32>(height));
    inType->SetUINT64(kMfMtFrameRate, (static_cast<UINT64>(fps) << 32) | 1ULL);
    inType->SetUINT64(kMfMtPixelAspectRatio, (1ULL << 32) | 1ULL);
    HRESULT hrIn = encoder->SetInputType(0, inType, 0);
    inType->Release();
    if (FAILED(hrIn)) {
      lastError = fmtHr("SetInputType", hrIn);
      shutdown();
      return false;
    }

    // Re-apply after media type negotiation in case the MFT resets codec attributes
    applyLowLatencyCodecSettings();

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
    curBitrate = bitrateBps;
    sampleIndex = 0;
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
                  std::vector<EncodedH264Sample>& outSamples) {
    outSamples.clear();
    if (!bgra || width < 16 || height < 16 || stride < (width & ~1) * 4) return false;
    if (!ensureInitialized(width, height, fps, bitrateBps)) return false;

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
    LONGLONG pts100ns = sampleIndex * dur100ns;
    sampleIndex++;
    inSample->SetSampleTime(pts100ns);
    inSample->SetSampleDuration(dur100ns);

    HRESULT hrProcIn = encoder->ProcessInput(0, inSample, 0);
    inSample->Release();
    if (FAILED(hrProcIn)) {
      lastError = fmtHr("ProcessInput", hrProcIn);
      return false;
    }

    for (int iter = 0; iter < 16; ++iter) {
      MFT_OUTPUT_DATA_BUFFER outData{};
      IMFSample* allocSample = nullptr;
      if (!mftProvidesSamples) {
        if (FAILED(api.pMFCreateSample(&allocSample)) || !allocSample) break;
        IMFMediaBuffer* outBuf = nullptr;
        if (FAILED(api.pMFCreateMemoryBuffer(minOutBufSize, &outBuf)) || !outBuf) {
          allocSample->Release();
          break;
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
        break;
      }
      if (hrOut == MF_E_TRANSFORM_STREAM_CHANGE) {
        if (allocSample) allocSample->Release();
        IMFMediaType* availOut = nullptr;
        if (SUCCEEDED(encoder->GetOutputAvailableType(0, 0, &availOut)) && availOut) {
          encoder->SetOutputType(0, availOut, 0);
          availOut->Release();
        }
        continue;
      }
      if (FAILED(hrOut) || !outData.pSample) {
        if (allocSample) allocSample->Release();
        break;
      }

      EncodedH264Sample sampleOut;
      UINT32 cleanPt = 0;
      if (SUCCEEDED(outData.pSample->GetUINT32(kMfSampleExtensionCleanPoint, &cleanPt)) && cleanPt != 0) {
        sampleOut.isKeyframe = true;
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
        if (!sampleOut.isKeyframe && containsIdrNalu(sampleOut.annexB.data(), sampleOut.annexB.size())) {
          sampleOut.isKeyframe = true;
        }
        outSamples.push_back(std::move(sampleOut));
      }
    }

    return true;
  }

  void shutdown() {
    DynamicMfApi& api = getDynamicMfApi();
    if (encoder) {
      encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
      encoder->Release();
      encoder = nullptr;
    }
    if (mfStarted) {
      if (api.pMFShutdown) api.pMFShutdown();
      mfStarted = false;
    }
    if (comInitialized) {
      if (api.pCoUninitialize) api.pCoUninitialize();
      comInitialized = false;
    }
    initialized = false;
    curWidth = 0;
    curHeight = 0;
  }

 private:
  IMFTransform* encoder = nullptr;
  bool initialized = false;
  bool mfStarted = false;
  bool comInitialized = false;
  bool mftProvidesSamples = false;
  DWORD minOutBufSize = 512 * 1024;
  int curWidth = 0;
  int curHeight = 0;
  int curFps = 12;
  int curBitrate = 2000000;
  LONGLONG sampleIndex = 0;
  std::vector<uint8_t> nv12Buf;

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
    for (int y = 0; y < h; ++y) {
      const uint8_t* row = bgra + static_cast<size_t>(y) * static_cast<size_t>(stride);
      uint8_t* yRow = yPlane + static_cast<size_t>(y) * static_cast<size_t>(w);
      for (int x = 0; x < w; ++x) {
        int b = row[x * 4 + 0];
        int g = row[x * 4 + 1];
        int r = row[x * 4 + 2];
        int yv = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
        yRow[x] = static_cast<uint8_t>(yv < 0 ? 0 : (yv > 255 ? 255 : yv));
      }
    }
    for (int y = 0; y < h; y += 2) {
      const uint8_t* row0 = bgra + static_cast<size_t>(y) * static_cast<size_t>(stride);
      const uint8_t* row1 = bgra + static_cast<size_t>(y + 1) * static_cast<size_t>(stride);
      uint8_t* uvRow = uvPlane + static_cast<size_t>(y / 2) * static_cast<size_t>(w);
      for (int x = 0; x < w; x += 2) {
        int b = (row0[x * 4 + 0] + row0[(x + 1) * 4 + 0] + row1[x * 4 + 0] + row1[(x + 1) * 4 + 0]) >> 2;
        int g = (row0[x * 4 + 1] + row0[(x + 1) * 4 + 1] + row1[x * 4 + 1] + row1[(x + 1) * 4 + 1]) >> 2;
        int r = (row0[x * 4 + 2] + row0[(x + 1) * 4 + 2] + row1[x * 4 + 2] + row1[(x + 1) * 4 + 2]) >> 2;
        int u = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
        int v = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
        uvRow[x + 0] = static_cast<uint8_t>(u < 0 ? 0 : (u > 255 ? 255 : u));
        uvRow[x + 1] = static_cast<uint8_t>(v < 0 ? 0 : (v > 255 ? 255 : v));
      }
    }
  }
};

} // namespace vitrine_h264

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include "vitrine-common.hpp"

#include <mfplay.h>

namespace vitrine_privacy {

static constexpr ULONG_PTR VITRINE_INJECTED_INPUT_TAG = 0x56495452UL;
static constexpr UINT WM_VITRINE_APPLY_STATE = WM_APP + 101;
static constexpr UINT WM_VITRINE_REPLAY_VIDEO = WM_APP + 102;
static constexpr UINT WM_VITRINE_SHUTDOWN = WM_APP + 103;
static constexpr DWORD VITRINE_WDA_MONITOR = 0x00000001UL;
static constexpr DWORD VITRINE_WDA_EXCLUDEFROMCAPTURE = 0x00000011UL;

// Inline GUIDs so we do not depend on -lmfuuid or -lole32 static linkage.
static const GUID VITRINE_MFP_POSITIONTYPE_100NS = {
    0x00000000, 0x0000, 0x0000, {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}};
static const GUID VITRINE_IID_IUnknown = {
    0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};
static const GUID VITRINE_IID_IMFPMediaPlayerCallback = {
    0x766c8ffb, 0x5fdb, 0x4fea, {0xa2, 0x8d, 0xb9, 0x12, 0x99, 0x6f, 0x51, 0xbd}};

struct HoldThemeConfig {
  std::string mode = "black";  // "black" | "branded_message" | "video"
  std::string backgroundColor = "#0b1120";
  std::string accentColor = "#3b82f6";
  std::string textColor = "#f8fafc";
  std::string title = "Maintenance in Progress";
  std::string message = "Your IT technician is working on this device. Screen input and display are paused for privacy.";
  std::string localVideoPath;
  bool playAudio = false;
  bool loopVideo = true;
  bool showMessageOverlay = true;

  bool equalsVideoConfig(const HoldThemeConfig& o) const {
    return mode == o.mode &&
           localVideoPath == o.localVideoPath &&
           playAudio == o.playAudio &&
           loopVideo == o.loopVideo;
  }
};

inline HoldThemeConfig parseHoldThemeConfig(const vitrine::JsonVal* objPtr) {
  HoldThemeConfig cfg;
  if (!objPtr || objPtr->type != vitrine::JsonVal::J_OBJ) return cfg;
  const vitrine::JsonVal& obj = *objPtr;
  std::string m = vitrine::toLowerAscii(vitrine::trimAscii(obj.getStr("mode", "black")));
  if (m == "branded_message" || m == "video" || m == "black") cfg.mode = m;
  std::string bg = vitrine::trimAscii(obj.getStr("backgroundColor", ""));
  if (!bg.empty()) cfg.backgroundColor = bg;
  std::string ac = vitrine::trimAscii(obj.getStr("accentColor", ""));
  if (!ac.empty()) cfg.accentColor = ac;
  std::string tc = vitrine::trimAscii(obj.getStr("textColor", ""));
  if (!tc.empty()) cfg.textColor = tc;
  std::string t = obj.getStr("title", "");
  if (!t.empty()) cfg.title = t;
  std::string msg = obj.getStr("message", "");
  if (!msg.empty()) cfg.message = msg;
  cfg.localVideoPath = vitrine::trimAscii(obj.getStr("localVideoPath", ""));
  cfg.playAudio = obj.getBool("playAudio", false);
  cfg.loopVideo = obj.getBool("loopVideo", true);
  cfg.showMessageOverlay = obj.getBool("showMessageOverlay", true);
  return cfg;
}

inline COLORREF parseHexColor(const std::string& hex, COLORREF fallback) {
  std::string s = vitrine::trimAscii(hex);
  if (!s.empty() && s[0] == '#') s.erase(s.begin());
  if (s.size() == 3) {
    std::string expanded;
    for (char c : s) {
      expanded.push_back(c);
      expanded.push_back(c);
    }
    s = expanded;
  }
  if (s.size() != 6) return fallback;
  unsigned long rgb = strtoul(s.c_str(), nullptr, 16);
  BYTE r = static_cast<BYTE>((rgb >> 16) & 0xFF);
  BYTE g = static_cast<BYTE>((rgb >> 8) & 0xFF);
  BYTE b = static_cast<BYTE>(rgb & 0xFF);
  return RGB(r, g, b);
}

class MediaPlayerLoopCallback final : public IMFPMediaPlayerCallback {
 public:
  MediaPlayerLoopCallback(HWND notifyHwnd, volatile LONG* loopFlag)
      : refCount_(1), notifyHwnd_(notifyHwnd), loopFlag_(loopFlag) {
    InitializeCriticalSection(&targetCs_);
  }

  HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
    if (!ppv) return E_POINTER;
    if (memcmp(&riid, &VITRINE_IID_IUnknown, sizeof(GUID)) == 0 ||
        memcmp(&riid, &VITRINE_IID_IMFPMediaPlayerCallback, sizeof(GUID)) == 0) {
      *ppv = static_cast<IMFPMediaPlayerCallback*>(this);
      AddRef();
      return S_OK;
    }
    *ppv = nullptr;
    return E_NOINTERFACE;
  }

  ULONG STDMETHODCALLTYPE AddRef() override {
    return static_cast<ULONG>(InterlockedIncrement(&refCount_));
  }

  ULONG STDMETHODCALLTYPE Release() override {
    LONG next = InterlockedDecrement(&refCount_);
    if (next <= 0) {
      delete this;
      return 0;
    }
    return static_cast<ULONG>(next);
  }

  void STDMETHODCALLTYPE OnMediaPlayerEvent(MFP_EVENT_HEADER* pEventHeader) override {
    if (!pEventHeader) return;
    if (pEventHeader->eEventType == MFP_EVENT_TYPE_PLAYBACK_ENDED) {
      HWND targetHwnd = nullptr;
      bool shouldLoop = false;
      EnterCriticalSection(&targetCs_);
      if (loopFlag_ && InterlockedCompareExchange(loopFlag_, 0, 0) != 0 && notifyHwnd_) {
        targetHwnd = notifyHwnd_;
        shouldLoop = true;
      }
      LeaveCriticalSection(&targetCs_);
      if (shouldLoop && targetHwnd) {
        PostMessageW(targetHwnd, WM_VITRINE_REPLAY_VIDEO, 0, 0);
      }
    }
  }

  void clearTarget() {
    EnterCriticalSection(&targetCs_);
    notifyHwnd_ = nullptr;
    loopFlag_ = nullptr;
    LeaveCriticalSection(&targetCs_);
  }

 private:
  ~MediaPlayerLoopCallback() { DeleteCriticalSection(&targetCs_); }
  CRITICAL_SECTION targetCs_{};
  volatile LONG refCount_;
  HWND notifyHwnd_;
  volatile LONG* loopFlag_;
};

class WinPrivacyController {
 public:
  WinPrivacyController() {
    InitializeCriticalSection(&cs_);
    hReadyEvent_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    hAppliedEvent_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
  }

  ~WinPrivacyController() {
    shutdown();
    if (hReadyEvent_) CloseHandle(hReadyEvent_);
    if (hAppliedEvent_) CloseHandle(hAppliedEvent_);
    DeleteCriticalSection(&cs_);
  }

  WinPrivacyController(const WinPrivacyController&) = delete;
  WinPrivacyController& operator=(const WinPrivacyController&) = delete;

  void applyState(bool blockInput, bool blankScreen, const HoldThemeConfig& theme) {
    bool needThread = blockInput || blankScreen;
    bool wasThreadRunning = false;
    {
      EnterCriticalSection(&cs_);
      wantBlockInput_ = blockInput;
      wantBlankScreen_ = blankScreen;
      theme_ = theme;
      InterlockedExchange(&inputBlockActive_, blockInput ? 1L : 0L);
      InterlockedExchange(&loopVideoFlag_, theme.loopVideo ? 1L : 0L);
      wasThreadRunning = (hThread_ != nullptr);
      LeaveCriticalSection(&cs_);
    }

    if (!needThread && !wasThreadRunning) {
      return;
    }

    if (needThread && !ensureThreadStarted()) {
      return;
    }

    DWORD tid = 0;
    EnterCriticalSection(&cs_);
    tid = threadId_;
    LeaveCriticalSection(&cs_);

    if (tid != 0) {
      ResetEvent(hAppliedEvent_);
      if (PostThreadMessageW(tid, WM_VITRINE_APPLY_STATE, 0, 0)) {
        WaitForSingleObject(hAppliedEvent_, 1500);
      }
    }
  }

  void reset() {
    InterlockedExchange(&inputBlockActive_, 0L);
    HoldThemeConfig emptyTheme;
    applyState(false, false, emptyTheme);
  }

  void shutdown() {
    InterlockedExchange(&inputBlockActive_, 0L);
    HANDLE th = nullptr;
    DWORD tid = 0;
    EnterCriticalSection(&cs_);
    wantBlockInput_ = false;
    wantBlankScreen_ = false;
    th = hThread_;
    tid = threadId_;
    hThread_ = nullptr;
    threadId_ = 0;
    LeaveCriticalSection(&cs_);

    if (tid != 0) {
      PostThreadMessageW(tid, WM_VITRINE_SHUTDOWN, 0, 0);
    }
    if (th) {
      WaitForSingleObject(th, 3000);
      CloseHandle(th);
    }
  }

  bool isInputBlocked() const {
    return InterlockedCompareExchange(const_cast<volatile LONG*>(&inputBlockActive_), 0, 0) != 0;
  }

 private:
  typedef BOOL(WINAPI* PFN_SetWindowDisplayAffinity)(HWND, DWORD);
  typedef HRESULT(WINAPI* PFN_CoInitializeEx)(LPVOID, DWORD);
  typedef void(WINAPI* PFN_CoUninitialize)(void);
  typedef HRESULT(WINAPI* PFN_MFPCreateMediaPlayer)(
      LPCWSTR, BOOL, MFP_CREATION_OPTIONS, IMFPMediaPlayerCallback*, HWND, IMFPMediaPlayer**);

  static WinPrivacyController*& activeInstance() {
    static WinPrivacyController* inst = nullptr;
    return inst;
  }

  static LRESULT CALLBACK lowLevelKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION && lParam != 0) {
      WinPrivacyController* self = activeInstance();
      if (self && self->isInputBlocked()) {
        const KBDLLHOOKSTRUCT* ks = reinterpret_cast<const KBDLLHOOKSTRUCT*>(lParam);
        if (ks->dwExtraInfo != VITRINE_INJECTED_INPUT_TAG) {
          return 1;
        }
      }
    }
    return CallNextHookEx(nullptr, nCode, wParam, lParam);
  }

  static LRESULT CALLBACK lowLevelMouseProc(int nCode, WPARAM wParam, LPARAM lParam) {
    if (nCode == HC_ACTION && lParam != 0) {
      WinPrivacyController* self = activeInstance();
      if (self && self->isInputBlocked()) {
        const MSLLHOOKSTRUCT* ms = reinterpret_cast<const MSLLHOOKSTRUCT*>(lParam);
        if (ms->dwExtraInfo != VITRINE_INJECTED_INPUT_TAG) {
          return 1;
        }
      }
    }
    return CallNextHookEx(nullptr, nCode, wParam, lParam);
  }

  static LRESULT CALLBACK overlayWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    WinPrivacyController* self =
        reinterpret_cast<WinPrivacyController*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
      CREATESTRUCTW* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
      self = reinterpret_cast<WinPrivacyController*>(cs->lpCreateParams);
      SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
      return TRUE;
    }
    if (!self) return DefWindowProcW(hwnd, msg, wParam, lParam);
    return self->handleOverlayMessage(hwnd, msg, wParam, lParam);
  }

  static LRESULT CALLBACK bannerWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    WinPrivacyController* self =
        reinterpret_cast<WinPrivacyController*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (msg == WM_NCCREATE) {
      CREATESTRUCTW* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
      self = reinterpret_cast<WinPrivacyController*>(cs->lpCreateParams);
      SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
      return TRUE;
    }
    if (!self) return DefWindowProcW(hwnd, msg, wParam, lParam);
    return self->handleBannerMessage(hwnd, msg, wParam, lParam);
  }

  bool ensureThreadStarted() {
    EnterCriticalSection(&cs_);
    if (hThread_) {
      LeaveCriticalSection(&cs_);
      return true;
    }
    activeInstance() = this;
    ResetEvent(hReadyEvent_);
    DWORD tid = 0;
    HANDLE th = CreateThread(nullptr, 0, &WinPrivacyController::threadEntry, this, 0, &tid);
    if (!th) {
      LeaveCriticalSection(&cs_);
      return false;
    }
    hThread_ = th;
    threadId_ = tid;
    LeaveCriticalSection(&cs_);
    WaitForSingleObject(hReadyEvent_, 3000);
    return true;
  }

  static DWORD WINAPI threadEntry(LPVOID param) {
    WinPrivacyController* self = reinterpret_cast<WinPrivacyController*>(param);
    return self->runThreadLoop();
  }

  DWORD runThreadLoop() {
    HMODULE hUser32 = GetModuleHandleW(L"user32.dll");
    if (hUser32) {
      pfnSetDisplayAffinity_ = reinterpret_cast<PFN_SetWindowDisplayAffinity>(
          reinterpret_cast<void*>(GetProcAddress(hUser32, "SetWindowDisplayAffinity")));
    }

    HMODULE hOle32 = LoadLibraryExW(L"ole32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    PFN_CoInitializeEx pfnCoInit = nullptr;
    PFN_CoUninitialize pfnCoUninit = nullptr;
    bool comInited = false;
    if (hOle32) {
      pfnCoInit = reinterpret_cast<PFN_CoInitializeEx>(
          reinterpret_cast<void*>(GetProcAddress(hOle32, "CoInitializeEx")));
      pfnCoUninit = reinterpret_cast<PFN_CoUninitialize>(
          reinterpret_cast<void*>(GetProcAddress(hOle32, "CoUninitialize")));
      if (pfnCoInit) {
        HRESULT hr = pfnCoInit(nullptr, 0x2 /* COINIT_APARTMENTTHREADED */);
        comInited = SUCCEEDED(hr) || hr == S_FALSE;
      }
    }

    registerWindowClasses();

    // Prime message queue before signaling ready.
    MSG msg;
    PeekMessageW(&msg, nullptr, 0, 0, PM_NOREMOVE);
    SetEvent(hReadyEvent_);

    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
      if (msg.hwnd == nullptr) {
        if (msg.message == WM_VITRINE_APPLY_STATE) {
          applyStateOnThread();
          SetEvent(hAppliedEvent_);
          continue;
        }
        if (msg.message == WM_VITRINE_SHUTDOWN) {
          cleanupOnThread();
          PostQuitMessage(0);
          continue;
        }
      }
      TranslateMessage(&msg);
      DispatchMessageW(&msg);
    }

    cleanupOnThread();

    if (comInited && pfnCoUninit) pfnCoUninit();
    if (hOle32) FreeLibrary(hOle32);
    if (hMfPlay_) {
      FreeLibrary(hMfPlay_);
      hMfPlay_ = nullptr;
    }
    return 0;
  }

  void registerWindowClasses() {
    HINSTANCE hInst = GetModuleHandleW(nullptr);
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    if (!GetClassInfoExW(hInst, L"VitrinePrivacyHoldOverlay", &wc)) {
      WNDCLASSEXW ov{};
      ov.cbSize = sizeof(ov);
      ov.style = CS_HREDRAW | CS_VREDRAW;
      ov.lpfnWndProc = &WinPrivacyController::overlayWndProc;
      ov.hInstance = hInst;
      ov.hCursor = LoadCursorW(nullptr, IDC_ARROW);
      ov.lpszClassName = L"VitrinePrivacyHoldOverlay";
      RegisterClassExW(&ov);
    }
    WNDCLASSEXW wc2{};
    wc2.cbSize = sizeof(wc2);
    if (!GetClassInfoExW(hInst, L"VitrinePrivacyHoldBanner", &wc2)) {
      WNDCLASSEXW bn{};
      bn.cbSize = sizeof(bn);
      bn.style = CS_HREDRAW | CS_VREDRAW;
      bn.lpfnWndProc = &WinPrivacyController::bannerWndProc;
      bn.hInstance = hInst;
      bn.hCursor = LoadCursorW(nullptr, IDC_ARROW);
      bn.lpszClassName = L"VitrinePrivacyHoldBanner";
      RegisterClassExW(&bn);
    }
  }

  void applyCaptureExclusion(HWND hwnd) {
    if (!hwnd || !pfnSetDisplayAffinity_) return;
    if (!pfnSetDisplayAffinity_(hwnd, VITRINE_WDA_EXCLUDEFROMCAPTURE)) {
      pfnSetDisplayAffinity_(hwnd, VITRINE_WDA_MONITOR);
    }
  }

  void updateHooks(bool enableBlock) {
    if (enableBlock) {
      HINSTANCE hInst = GetModuleHandleW(nullptr);
      if (!hKeyHook_) {
        hKeyHook_ = SetWindowsHookExW(WH_KEYBOARD_LL, &WinPrivacyController::lowLevelKeyboardProc, hInst, 0);
      }
      if (!hMouseHook_) {
        hMouseHook_ = SetWindowsHookExW(WH_MOUSE_LL, &WinPrivacyController::lowLevelMouseProc, hInst, 0);
      }
    } else {
      if (hKeyHook_) {
        UnhookWindowsHookEx(hKeyHook_);
        hKeyHook_ = nullptr;
      }
      if (hMouseHook_) {
        UnhookWindowsHookEx(hMouseHook_);
        hMouseHook_ = nullptr;
      }
    }
  }

  void stopVideoPlayer() {
    // Shut down player BEFORE clearing callback pointers so no queued callback dereferences freed state
    if (pMediaPlayer_) {
      pMediaPlayer_->Stop();
      pMediaPlayer_->Shutdown();
      pMediaPlayer_->Release();
      pMediaPlayer_ = nullptr;
    }
    if (pMediaCallback_) {
      pMediaCallback_->clearTarget();
      pMediaCallback_->Release();
      pMediaCallback_ = nullptr;
    }
    activeVideoConfig_ = HoldThemeConfig();
    hasActiveVideo_ = false;
  }

  void destroyOverlayWindows() {
    stopVideoPlayer();
    if (hwndBanner_) {
      DestroyWindow(hwndBanner_);
      hwndBanner_ = nullptr;
    }
    if (hwndOverlay_) {
      DestroyWindow(hwndOverlay_);
      hwndOverlay_ = nullptr;
    }
  }

  void cleanupOnThread() {
    updateHooks(false);
    destroyOverlayWindows();
  }

  void positionOverlayToVirtualScreen() {
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw <= 0) vw = GetSystemMetrics(SM_CXSCREEN);
    if (vh <= 0) vh = GetSystemMetrics(SM_CYSCREEN);
    if (hwndOverlay_) {
      SetWindowPos(hwndOverlay_, HWND_TOPMOST, vx, vy, vw, vh,
                   SWP_NOACTIVATE | SWP_SHOWWINDOW);
    }
    if (hwndBanner_) {
      int px = GetSystemMetrics(SM_CXSCREEN);
      int bw = std::min(680, std::max(360, px - 80));
      int bh = 96;
      int bx = (px - bw) / 2;
      int by = 32;
      SetWindowPos(hwndBanner_, HWND_TOPMOST, bx, by, bw, bh,
                   SWP_NOACTIVATE | SWP_SHOWWINDOW);
    }
  }

  bool isAllowedHoldThemeVideoPath(const std::wstring& wPath) {
    if (wPath.empty() || wPath.size() >= MAX_PATH) return false;
    // Reject UNC paths and device namespaces
    if (wPath.rfind(L"\\\\", 0) == 0 || wPath.rfind(L"//", 0) == 0) return false;
    DWORD attrs = GetFileAttributesW(wPath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if ((attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) return false;
    wchar_t canonFile[MAX_PATH]{};
    DWORD nFile = GetFullPathNameW(wPath.c_str(), MAX_PATH, canonFile, nullptr);
    if (nFile == 0 || nFile >= MAX_PATH) return false;
    std::wstring selfDir = vitrine::getSelfDir();
    if (selfDir.empty()) return false;
    std::wstring expectedPrefix = vitrine::joinPath(selfDir, L"hold-themes");
    wchar_t canonDir[MAX_PATH]{};
    DWORD nDir = GetFullPathNameW(expectedPrefix.c_str(), MAX_PATH, canonDir, nullptr);
    if (nDir == 0 || nDir >= MAX_PATH) return false;
    std::string fileLow = vitrine::toLowerAscii(vitrine::wideToUtf8(canonFile));
    std::string dirLow = vitrine::toLowerAscii(vitrine::wideToUtf8(canonDir));
    for (char& c : fileLow) if (c == '/') c = '\\';
    for (char& c : dirLow) if (c == '/') c = '\\';
    if (!dirLow.empty() && dirLow.back() != '\\') dirLow.push_back('\\');
    return fileLow.rfind(dirLow, 0) == 0;
  }

  bool startVideoPlayerOnOverlay(const HoldThemeConfig& theme) {
    if (theme.mode != "video" || theme.localVideoPath.empty() || !hwndOverlay_) {
      return false;
    }
    std::wstring wPath = vitrine::utf8ToWide(theme.localVideoPath);
    if (!isAllowedHoldThemeVideoPath(wPath)) {
      return false;
    }
    if (!hMfPlay_) {
      hMfPlay_ = LoadLibraryExW(L"mfplay.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    if (!hMfPlay_) return false;
    PFN_MFPCreateMediaPlayer pfnCreate = reinterpret_cast<PFN_MFPCreateMediaPlayer>(
        reinterpret_cast<void*>(GetProcAddress(hMfPlay_, "MFPCreateMediaPlayer")));
    if (!pfnCreate) return false;

    stopVideoPlayer();
    pMediaCallback_ = new MediaPlayerLoopCallback(hwndOverlay_, &loopVideoFlag_);
    IMFPMediaPlayer* player = nullptr;
    HRESULT hr = pfnCreate(
        wPath.c_str(),
        FALSE,
        0,
        pMediaCallback_,
        hwndOverlay_,
        &player);
    if (FAILED(hr) || !player) {
      if (player) {
        player->Shutdown();
        player->Release();
      }
      if (pMediaCallback_) {
        pMediaCallback_->clearTarget();
        pMediaCallback_->Release();
        pMediaCallback_ = nullptr;
      }
      return false;
    }

    pMediaPlayer_ = player;
    pMediaPlayer_->SetMute(theme.playAudio ? FALSE : TRUE);
    pMediaPlayer_->SetBorderColor(parseHexColor(theme.backgroundColor, RGB(11, 17, 32)));
    pMediaPlayer_->UpdateVideo();
    pMediaPlayer_->Play();
    activeVideoConfig_ = theme;
    hasActiveVideo_ = true;
    return true;
  }

  void applyStateOnThread() {
    bool block = false;
    bool blank = false;
    HoldThemeConfig theme;
    EnterCriticalSection(&cs_);
    block = wantBlockInput_;
    blank = wantBlankScreen_;
    theme = theme_;
    activeRenderTheme_ = theme;
    LeaveCriticalSection(&cs_);

    updateHooks(block);

    if (!blank) {
      destroyOverlayWindows();
      return;
    }

    HINSTANCE hInst = GetModuleHandleW(nullptr);
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw <= 0) vw = GetSystemMetrics(SM_CXSCREEN);
    if (vh <= 0) vh = GetSystemMetrics(SM_CYSCREEN);

    bool createdOverlay = false;
    if (!hwndOverlay_) {
      hwndOverlay_ = CreateWindowExW(
          WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT | WS_EX_LAYERED,
          L"VitrinePrivacyHoldOverlay",
          L"",
          WS_POPUP,
          vx, vy, vw, vh,
          nullptr, nullptr, hInst, this);
      if (hwndOverlay_) {
        SetLayeredWindowAttributes(hwndOverlay_, 0, 255, LWA_ALPHA);
        applyCaptureExclusion(hwndOverlay_);
        createdOverlay = true;
      }
    }
    if (!hwndOverlay_) return;

    ShowWindow(hwndOverlay_, SW_SHOWNOACTIVATE);
    positionOverlayToVirtualScreen();
    if (createdOverlay) {
      applyCaptureExclusion(hwndOverlay_);
    }

    bool wantVideo = (theme.mode == "video" && !theme.localVideoPath.empty());
    if (wantVideo) {
      if (!hasActiveVideo_ || !activeVideoConfig_.equalsVideoConfig(theme)) {
        if (!startVideoPlayerOnOverlay(theme)) {
          stopVideoPlayer();
        }
      } else if (pMediaPlayer_) {
        pMediaPlayer_->SetMute(theme.playAudio ? FALSE : TRUE);
        pMediaPlayer_->UpdateVideo();
      }
    } else {
      stopVideoPlayer();
    }

    bool wantBanner = (hasActiveVideo_ && theme.showMessageOverlay);
    if (wantBanner) {
      if (!hwndBanner_) {
        int px = GetSystemMetrics(SM_CXSCREEN);
        int bw = std::min(680, std::max(360, px - 80));
        int bh = 96;
        int bx = (px - bw) / 2;
        int by = 32;
        hwndBanner_ = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT | WS_EX_LAYERED,
            L"VitrinePrivacyHoldBanner",
            L"",
            WS_POPUP,
            bx, by, bw, bh,
            hwndOverlay_, nullptr, hInst, this);
        if (hwndBanner_) {
          SetLayeredWindowAttributes(hwndBanner_, 0, 255, LWA_ALPHA);
          applyCaptureExclusion(hwndBanner_);
        }
      }
      if (hwndBanner_) {
        ShowWindow(hwndBanner_, SW_SHOWNOACTIVATE);
        positionOverlayToVirtualScreen();
        InvalidateRect(hwndBanner_, nullptr, TRUE);
      }
    } else if (hwndBanner_) {
      DestroyWindow(hwndBanner_);
      hwndBanner_ = nullptr;
    }

    InvalidateRect(hwndOverlay_, nullptr, TRUE);
    UpdateWindow(hwndOverlay_);
  }

  void paintBrandedCard(HDC hdc, const RECT& rc, const HoldThemeConfig& theme, bool compactBanner) {
    COLORREF bg = (theme.mode == "black")
        ? RGB(0, 0, 0)
        : parseHexColor(theme.backgroundColor, RGB(11, 17, 32));
    COLORREF accent = parseHexColor(theme.accentColor, RGB(59, 130, 246));
    COLORREF fg = parseHexColor(theme.textColor, RGB(248, 250, 252));

    HBRUSH bgBrush = CreateSolidBrush(bg);
    FillRect(hdc, &rc, bgBrush);
    DeleteObject(bgBrush);

    if (theme.mode == "black" && !compactBanner) {
      return;
    }

    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;

    if (compactBanner) {
      HBRUSH barBrush = CreateSolidBrush(accent);
      RECT topBar{rc.left, rc.top, rc.right, rc.top + 4};
      FillRect(hdc, &topBar, barBrush);
      DeleteObject(barBrush);

      HFONT titleFont = CreateFontW(-20, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                    DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                    CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
      HFONT msgFont = CreateFontW(-14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
      SetBkMode(hdc, TRANSPARENT);
      SetTextColor(hdc, fg);
      HGDIOBJ oldFont = SelectObject(hdc, titleFont);
      std::wstring wTitle = vitrine::utf8ToWide(theme.title);
      RECT tr{rc.left + 20, rc.top + 14, rc.right - 20, rc.top + 44};
      DrawTextW(hdc, wTitle.c_str(), -1, &tr, DT_CENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

      SelectObject(hdc, msgFont);
      std::wstring wMsg = vitrine::utf8ToWide(theme.message);
      RECT mr{rc.left + 20, rc.top + 48, rc.right - 20, rc.bottom - 10};
      DrawTextW(hdc, wMsg.c_str(), -1, &mr, DT_CENTER | DT_WORDBREAK | DT_END_ELLIPSIS);

      SelectObject(hdc, oldFont);
      DeleteObject(titleFont);
      DeleteObject(msgFont);
      return;
    }

    // Center card on primary monitor coordinates inside virtual desktop
    int primW = GetSystemMetrics(SM_CXSCREEN);
    int primH = GetSystemMetrics(SM_CYSCREEN);
    int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int cx = (primW > 0 ? primW / 2 : w / 2) - vx;
    int cy = (primH > 0 ? primH / 2 : h / 2) - vy;

    int cardW = std::min(720, std::max(360, primW - 120));
    int cardH = 240;
    RECT card{cx - cardW / 2, cy - cardH / 2, cx + cardW / 2, cy + cardH / 2};

    HBRUSH accentBrush = CreateSolidBrush(accent);
    RECT stripe{card.left, card.top, card.right, card.top + 6};
    FillRect(hdc, &stripe, accentBrush);
    FrameRect(hdc, &card, accentBrush);
    DeleteObject(accentBrush);

    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, fg);
    HFONT titleFont = CreateFontW(-32, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                  DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                  CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");
    HFONT msgFont = CreateFontW(-18, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

    HGDIOBJ oldFont = SelectObject(hdc, titleFont);
    std::wstring wTitle = vitrine::utf8ToWide(theme.title);
    RECT tr{card.left + 32, card.top + 38, card.right - 32, card.top + 92};
    DrawTextW(hdc, wTitle.c_str(), -1, &tr, DT_CENTER | DT_SINGLELINE | DT_END_ELLIPSIS);

    SelectObject(hdc, msgFont);
    std::wstring wMsg = vitrine::utf8ToWide(theme.message);
    RECT mr{card.left + 36, card.top + 106, card.right - 36, card.bottom - 28};
    DrawTextW(hdc, wMsg.c_str(), -1, &mr, DT_CENTER | DT_WORDBREAK);

    SelectObject(hdc, oldFont);
    DeleteObject(titleFont);
    DeleteObject(msgFont);
  }

  LRESULT handleOverlayMessage(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
      case WM_ERASEBKGND:
        return 1;
      case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        if (!hasActiveVideo_) {
          paintBrandedCard(hdc, rc, activeRenderTheme_, false);
        } else {
          HBRUSH bgBrush = CreateSolidBrush(parseHexColor(activeRenderTheme_.backgroundColor, RGB(0, 0, 0)));
          FillRect(hdc, &rc, bgBrush);
          DeleteObject(bgBrush);
        }
        EndPaint(hwnd, &ps);
        if (pMediaPlayer_) {
          pMediaPlayer_->UpdateVideo();
        }
        return 0;
      }
      case WM_SIZE:
        if (pMediaPlayer_) {
          pMediaPlayer_->UpdateVideo();
        }
        return 0;
      case WM_DISPLAYCHANGE:
        positionOverlayToVirtualScreen();
        if (pMediaPlayer_) {
          pMediaPlayer_->UpdateVideo();
        }
        InvalidateRect(hwnd, nullptr, TRUE);
        return 0;
      case WM_VITRINE_REPLAY_VIDEO:
        if (pMediaPlayer_ &&
            InterlockedCompareExchange(&loopVideoFlag_, 0, 0) != 0) {
          PROPVARIANT pos;
          memset(&pos, 0, sizeof(pos));
          pos.vt = VT_I8;
          pos.hVal.QuadPart = 0;
          pMediaPlayer_->SetPosition(VITRINE_MFP_POSITIONTYPE_100NS, &pos);
          pMediaPlayer_->Play();
        }
        return 0;
      case WM_NCHITTEST:
        return HTTRANSPARENT;
      case WM_MOUSEACTIVATE:
        return MA_NOACTIVATE;
      default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
  }

  LRESULT handleBannerMessage(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
      case WM_ERASEBKGND:
        return 1;
      case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        paintBrandedCard(hdc, rc, activeRenderTheme_, true);
        EndPaint(hwnd, &ps);
        return 0;
      }
      case WM_NCHITTEST:
        return HTTRANSPARENT;
      case WM_MOUSEACTIVATE:
        return MA_NOACTIVATE;
      default:
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
  }

  CRITICAL_SECTION cs_;
  HANDLE hReadyEvent_ = nullptr;
  HANDLE hAppliedEvent_ = nullptr;
  HANDLE hThread_ = nullptr;
  DWORD threadId_ = 0;

  bool wantBlockInput_ = false;
  bool wantBlankScreen_ = false;
  HoldThemeConfig theme_;
  HoldThemeConfig activeRenderTheme_;
  HoldThemeConfig activeVideoConfig_;

  volatile LONG inputBlockActive_ = 0;
  volatile LONG loopVideoFlag_ = 1;

  HHOOK hKeyHook_ = nullptr;
  HHOOK hMouseHook_ = nullptr;
  HWND hwndOverlay_ = nullptr;
  HWND hwndBanner_ = nullptr;
  PFN_SetWindowDisplayAffinity pfnSetDisplayAffinity_ = nullptr;
  HMODULE hMfPlay_ = nullptr;
  IMFPMediaPlayer* pMediaPlayer_ = nullptr;
  MediaPlayerLoopCallback* pMediaCallback_ = nullptr;
  bool hasActiveVideo_ = false;
};

}  // namespace vitrine_privacy

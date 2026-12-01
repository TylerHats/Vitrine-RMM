#pragma once

#include "vitrine-common.hpp"
#include "tiny_jpeg.hpp"
#include <bcrypt.h>

#ifndef PW_RENDERFULLCONTENT
#define PW_RENDERFULLCONTENT 0x00000002
#endif
#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif

namespace vitrine {

class WinMediaSessionManager {
 public:
  struct GhostChildInfo {
    DWORD pid = 0;
    HANDLE hProc = nullptr;
  };

  WinHttpWsClient* wsPtr = nullptr;
  CRITICAL_SECTION cs{};
  CRITICAL_SECTION pipeWriteCs{};
  bool csInit = false;
  HANDLE hThread = nullptr;
  volatile LONG stopFlag = 0;
  volatile LONG pipeClosedFlag = 0;

  bool isSessionProxy = false;
  HANDLE hPipeUp = INVALID_HANDLE_VALUE;
  HANDLE hPipeDn = INVALID_HANDLE_VALUE;
  HANDLE hHelperProc = nullptr;
  HANDLE hDirectPipeUp = INVALID_HANDLE_VALUE;
  HANDLE hDirectPipeDn = INVALID_HANDLE_VALUE;

  std::string activeSessionId;
  std::string mode = "interactive";
  int targetFps = 8;
  int maxWidth = 1280;
  int jpegQuality = 65;

  HDESK hGhostDesk = nullptr;
  std::wstring ghostDeskShortName;
  std::wstring ghostDeskFullName;
  std::vector<GhostChildInfo> ghostChildren;

  int lastCaptureW = 0;
  int lastCaptureH = 0;
  bool launchDefaultPending = false;
  std::vector<std::string> pendingLaunches;

  struct InboundMediaEvent {
    std::string kind;
    int x = 0;
    int y = 0;
    std::string button;
    int deltaY = 0;
    std::string key;
    int vk = 0;
    bool ctrl = false;
    bool alt = false;
    bool shift = false;
    std::string text;
  };
  std::vector<InboundMediaEvent> inputQueue;

  WinMediaSessionManager() {
    InitializeCriticalSection(&cs);
    InitializeCriticalSection(&pipeWriteCs);
    csInit = true;
  }

  ~WinMediaSessionManager() {
    stop();
    if (csInit) {
      DeleteCriticalSection(&pipeWriteCs);
      DeleteCriticalSection(&cs);
      csInit = false;
    }
  }

  static bool pipeWriteAll(HANDLE h, const void* data, DWORD len) {
    const uint8_t* ptr = static_cast<const uint8_t*>(data);
    DWORD sent = 0;
    while (sent < len) {
      DWORD chunk = 0;
      if (!WriteFile(h, ptr + sent, len - sent, &chunk, nullptr) || chunk == 0) {
        return false;
      }
      sent += chunk;
    }
    return true;
  }

  static bool pipeReadAll(HANDLE h, void* data, DWORD len) {
    uint8_t* ptr = static_cast<uint8_t*>(data);
    DWORD recvd = 0;
    while (recvd < len) {
      DWORD chunk = 0;
      if (!ReadFile(h, ptr + recvd, len - recvd, &chunk, nullptr) || chunk == 0) {
        return false;
      }
      recvd += chunk;
    }
    return true;
  }

  bool pipeSendPacket(HANDLE h, uint8_t pktType, const void* data, uint32_t len) {
    if (h == INVALID_HANDLE_VALUE) return false;
    uint8_t hdr[5];
    hdr[0] = pktType;
    hdr[1] = static_cast<uint8_t>(len & 0xFF);
    hdr[2] = static_cast<uint8_t>((len >> 8) & 0xFF);
    hdr[3] = static_cast<uint8_t>((len >> 16) & 0xFF);
    hdr[4] = static_cast<uint8_t>((len >> 24) & 0xFF);
    EnterCriticalSection(&pipeWriteCs);
    bool ok = pipeWriteAll(h, hdr, 5);
    if (ok && len > 0 && data) {
      ok = pipeWriteAll(h, data, len);
    }
    LeaveCriticalSection(&pipeWriteCs);
    return ok;
  }

  static bool pipeRecvPacket(HANDLE h, uint8_t& pktType, std::vector<uint8_t>& payload) {
    uint8_t hdr[5]{};
    if (!pipeReadAll(h, hdr, 5)) return false;
    pktType = hdr[0];
    uint32_t len = static_cast<uint32_t>(hdr[1]) |
                   (static_cast<uint32_t>(hdr[2]) << 8) |
                   (static_cast<uint32_t>(hdr[3]) << 16) |
                   (static_cast<uint32_t>(hdr[4]) << 24);
    if (len > 16u * 1024u * 1024u) return false;
    payload.resize(len);
    if (len > 0) {
      if (!pipeReadAll(h, payload.data(), len)) return false;
    }
    return true;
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

  void postStatus(const std::string& sid, const std::string& state, const std::string& detail, const std::string& ghostName = "") {
    std::string json = "{\"type\":\"media_status\",\"sessionId\":\"" + jsonEscape(sid) +
        "\",\"state\":\"" + jsonEscape(state) + "\",\"detail\":\"" + jsonEscape(detail) + "\"";
    if (!ghostName.empty()) {
      json += ",\"ghostDesktop\":\"" + jsonEscape(ghostName) + "\"";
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
    targetFps = static_cast<int>(std::max<int64_t>(2, std::min<int64_t>(15, msg.getInt("fps", 8))));
    maxWidth = static_cast<int>(std::max<int64_t>(640, std::min<int64_t>(1920, msg.getInt("maxWidth", 1280))));
    jpegQuality = static_cast<int>(std::max<int64_t>(30, std::min<int64_t>(90, msg.getInt("quality", 65))));

    EnterCriticalSection(&cs);
    inputQueue.clear();
    pendingLaunches.clear();
    launchDefaultPending = (mode == "ghost");
    LeaveCriticalSection(&cs);

    InterlockedExchange(&stopFlag, 0);
    InterlockedExchange(&pipeClosedFlag, 0);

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
  }

  void stop() {
    InterlockedExchange(&stopFlag, 1);
    if (isSessionProxy) {
      if (hPipeDn != INVALID_HANDLE_VALUE) {
        const std::string stopJson = "{\"type\":\"media_stop\"}";
        pipeSendPacket(hPipeDn, 3, stopJson.data(), static_cast<uint32_t>(stopJson.size()));
        DisconnectNamedPipe(hPipeDn);
        CloseHandle(hPipeDn);
        hPipeDn = INVALID_HANDLE_VALUE;
      }
      if (hHelperProc) {
        if (WaitForSingleObject(hHelperProc, 600) == WAIT_TIMEOUT) {
          TerminateProcess(hHelperProc, 0);
        }
        CloseHandle(hHelperProc);
        hHelperProc = nullptr;
      }
      if (hThread) {
        CancelSynchronousIo(hThread);
        WaitForSingleObject(hThread, 2000);
        CloseHandle(hThread);
        hThread = nullptr;
      }
      if (hPipeUp != INVALID_HANDLE_VALUE) {
        DisconnectNamedPipe(hPipeUp);
        CloseHandle(hPipeUp);
        hPipeUp = INVALID_HANDLE_VALUE;
      }
      isSessionProxy = false;
    } else {
      if (hThread) {
        WaitForSingleObject(hThread, 4000);
        CloseHandle(hThread);
        hThread = nullptr;
      }
      cleanupGhostDesktop();
    }
    activeSessionId.clear();
  }

  void handleControlMessage(const JsonVal& msg, const std::string& mtype) {
    if (activeSessionId.empty()) return;
    if (isSessionProxy) {
      if (mtype == "media_stop") {
        stop();
        return;
      }
      if (hPipeDn != INVALID_HANDLE_VALUE) {
        std::string fwd = serializeJson(msg);
        pipeSendPacket(hPipeDn, 3, fwd.data(), static_cast<uint32_t>(fwd.size()));
      }
      return;
    }
    if (mtype == "media_stop") {
      InterlockedExchange(&stopFlag, 1);
      return;
    }
    if (mtype == "send_sas") {
      triggerSendSas();
      return;
    }
    if (mtype == "ghost_launch") {
      std::string cmd = msg.getStr("command");
      if (cmd.empty()) cmd = msg.getStr("app", "cmd.exe");
      EnterCriticalSection(&cs);
      pendingLaunches.push_back(cmd);
      LeaveCriticalSection(&cs);
      return;
    }
    if (mtype == "set_quality") {
      int q = static_cast<int>(msg.getInt("quality", jpegQuality));
      int fps = static_cast<int>(msg.getInt("fps", targetFps));
      jpegQuality = std::max(30, std::min(90, q));
      targetFps = std::max(2, std::min(15, fps));
      return;
    }
    if (mtype == "media_input") {
      InboundMediaEvent ev;
      ev.kind = msg.getStr("event");
      ev.x = static_cast<int>(msg.getInt("x", 0));
      ev.y = static_cast<int>(msg.getInt("y", 0));
      ev.button = msg.getStr("button", "left");
      ev.deltaY = static_cast<int>(msg.getInt("deltaY", 0));
      ev.key = msg.getStr("key");
      ev.vk = static_cast<int>(msg.getInt("keyCode", 0));
      ev.ctrl = msg.getBool("ctrl", false);
      ev.alt = msg.getBool("alt", false);
      ev.shift = msg.getBool("shift", false);
      ev.text = msg.getStr("text");

      if (ev.ctrl && ev.alt && (ev.key == "Delete" || ev.vk == 46)) {
        triggerSendSas();
        return;
      }

      EnterCriticalSection(&cs);
      if (inputQueue.size() < 256) inputQueue.push_back(std::move(ev));
      LeaveCriticalSection(&cs);
    }
  }

  static void triggerSendSas() {
    HMODULE hSas = LoadLibraryW(L"sas.dll");
    if (!hSas) return;
    typedef VOID(WINAPI * FnSendSas)(BOOL);
    auto fn = reinterpret_cast<FnSendSas>(reinterpret_cast<void*>(GetProcAddress(hSas, "SendSAS")));
    if (fn) {
      fn(FALSE);
    }
    FreeLibrary(hSas);
  }

 private:
  void cleanupGhostDesktop() {
    for (auto& ch : ghostChildren) {
      if (ch.hProc) {
        TerminateProcess(ch.hProc, 0);
        CloseHandle(ch.hProc);
      }
    }
    ghostChildren.clear();
    if (hGhostDesk) {
      CloseDesktop(hGhostDesk);
      hGhostDesk = nullptr;
    }
    ghostDeskShortName.clear();
    ghostDeskFullName.clear();
  }

  static std::wstring sanitizeGhostAppCmd(const std::string& rawCmd) {
    size_t s = 0;
    while (s < rawCmd.size() && (rawCmd[s] == ' ' || rawCmd[s] == '\t' || rawCmd[s] == '\r' || rawCmd[s] == '\n')) ++s;
    size_t e = rawCmd.size();
    while (e > s && (rawCmd[e - 1] == ' ' || rawCmd[e - 1] == '\t' || rawCmd[e - 1] == '\r' || rawCmd[e - 1] == '\n')) --e;
    std::string c = rawCmd.substr(s, e - s);
    if (c == "powershell" || c == "powershell.exe") {
      return L"C:\\Windows\\System32\\conhost.exe C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    }
    if (c == "cmd" || c == "cmd.exe" || c.empty()) {
      return L"C:\\Windows\\System32\\conhost.exe C:\\Windows\\System32\\cmd.exe";
    }
    if (c == "notepad" || c == "notepad.exe") return L"C:\\Windows\\System32\\notepad.exe";
    if (c == "taskmgr" || c == "taskmgr.exe") return L"C:\\Windows\\System32\\Taskmgr.exe";
    if (c == "regedit" || c == "regedit.exe") return L"C:\\Windows\\regedit.exe";
    if (c == "control" || c == "control.exe") return L"C:\\Windows\\System32\\control.exe";
    if (c == "services" || c == "services.msc") return L"C:\\Windows\\System32\\mmc.exe C:\\Windows\\System32\\services.msc";
    return utf8ToWide(c);
  }

  void launchGhostApp(const std::string& cmd) {
    if (ghostDeskFullName.empty()) return;
    std::wstring wCmd = sanitizeGhostAppCmd(cmd);
    std::vector<wchar_t> cmdBuf(wCmd.begin(), wCmd.end());
    cmdBuf.push_back(L'\0');

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.lpDesktop = const_cast<LPWSTR>(ghostDeskFullName.c_str());
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_SHOWNORMAL;
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, cmdBuf.data(), nullptr, nullptr, FALSE, CREATE_NEW_CONSOLE, nullptr, L"C:\\Windows\\System32", &si, &pi)) {
      CloseHandle(pi.hThread);
      GhostChildInfo info;
      info.pid = pi.dwProcessId;
      info.hProc = pi.hProcess;
      ghostChildren.push_back(info);
    }
  }

  struct GhostEnumCtx {
    HDC memDc;
    int screenW;
    int screenH;
    std::vector<HWND> hwnds;
  };

  static BOOL CALLBACK collectGhostWindowProc(HWND hwnd, LPARAM lParam) {
    auto* ctx = reinterpret_cast<GhostEnumCtx*>(lParam);
    if (!IsWindowVisible(hwnd)) return TRUE;
    if (GetWindowLongPtrW(hwnd, GWL_EXSTYLE) & WS_EX_TOOLWINDOW) return TRUE;
    RECT rc{};
    if (!GetWindowRect(hwnd, &rc)) return TRUE;
    if (rc.right <= rc.left || rc.bottom <= rc.top) return TRUE;
    ctx->hwnds.push_back(hwnd);
    return TRUE;
  }

  static int resolveVirtualKey(const InboundMediaEvent& ev) {
    if (ev.vk > 0 && ev.vk < 255) return ev.vk;
    if (ev.key == "Enter") return VK_RETURN;
    if (ev.key == "Backspace") return VK_BACK;
    if (ev.key == "Tab") return VK_TAB;
    if (ev.key == "Escape") return VK_ESCAPE;
    if (ev.key == "ArrowUp") return VK_UP;
    if (ev.key == "ArrowDown") return VK_DOWN;
    if (ev.key == "ArrowLeft") return VK_LEFT;
    if (ev.key == "ArrowRight") return VK_RIGHT;
    if (ev.key == "Delete") return VK_DELETE;
    if (ev.key == "Home") return VK_HOME;
    if (ev.key == "End") return VK_END;
    if (ev.key == "Control") return VK_CONTROL;
    if (ev.key == "Alt" || ev.key == "Menu") return VK_MENU;
    if (ev.key == "Shift") return VK_SHIFT;
    if (ev.key.size() == 1) {
      SHORT vk = VkKeyScanW(static_cast<WCHAR>(ev.key[0]));
      if (vk != -1) return vk & 0xFF;
    }
    return 0;
  }

  void applyInteractiveInput(const InboundMediaEvent& ev, int screenW, int screenH) {
    if (screenW <= 0 || screenH <= 0) return;
    if (ev.kind == "mouse_move" || ev.kind == "mouse_down" || ev.kind == "mouse_up") {
      int clampedX = std::max(0, std::min(screenW - 1, ev.x));
      int clampedY = std::max(0, std::min(screenH - 1, ev.y));
      INPUT inp{};
      inp.type = INPUT_MOUSE;
      inp.mi.dx = static_cast<LONG>((static_cast<int64_t>(clampedX) * 65535) / std::max(1, screenW - 1));
      inp.mi.dy = static_cast<LONG>((static_cast<int64_t>(clampedY) * 65535) / std::max(1, screenH - 1));
      DWORD flags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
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
      SendInput(1, &inp, sizeof(INPUT));
      return;
    }

    if (ev.kind == "mouse_wheel") {
      INPUT inp{};
      inp.type = INPUT_MOUSE;
      inp.mi.dwFlags = MOUSEEVENTF_WHEEL;
      inp.mi.mouseData = static_cast<DWORD>(ev.deltaY < 0 ? WHEEL_DELTA : -WHEEL_DELTA);
      SendInput(1, &inp, sizeof(INPUT));
      return;
    }

    if (ev.kind == "text_input" && !ev.text.empty()) {
      std::wstring w = utf8ToWide(ev.text);
      for (wchar_t ch : w) {
        INPUT inps[2]{};
        inps[0].type = INPUT_KEYBOARD;
        inps[0].ki.wScan = ch;
        inps[0].ki.dwFlags = KEYEVENTF_UNICODE;
        inps[1].type = INPUT_KEYBOARD;
        inps[1].ki.wScan = ch;
        inps[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
        SendInput(2, inps, sizeof(INPUT));
      }
      return;
    }

    if (ev.kind == "key_down" || ev.kind == "key_up") {
      int vk = resolveVirtualKey(ev);
      if (vk <= 0) return;
      INPUT inp{};
      inp.type = INPUT_KEYBOARD;
      inp.ki.wVk = static_cast<WORD>(vk);
      inp.ki.wScan = static_cast<WORD>(MapVirtualKeyW(static_cast<UINT>(vk), MAPVK_VK_TO_VSC));
      inp.ki.dwFlags = (ev.kind == "key_up") ? KEYEVENTF_KEYUP : 0;
      if (vk == VK_INSERT || vk == VK_DELETE || vk == VK_HOME || vk == VK_END ||
          vk == VK_PRIOR || vk == VK_NEXT || vk == VK_LEFT || vk == VK_RIGHT || vk == VK_UP || vk == VK_DOWN) {
        inp.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
      }
      SendInput(1, &inp, sizeof(INPUT));
    }
  }

  void applyGhostInput(const InboundMediaEvent& ev, const std::vector<HWND>& hwnds) {
    if (hwnds.empty()) return;
    HWND target = hwnds.front();
    POINT pt{ ev.x, ev.y };
    for (HWND h : hwnds) {
      RECT rc{};
      if (GetWindowRect(h, &rc) && PtInRect(&rc, pt)) {
        target = h;
        break;
      }
    }

    if (ev.kind == "mouse_move" || ev.kind == "mouse_down" || ev.kind == "mouse_up") {
      RECT rc{};
      GetWindowRect(target, &rc);
      LPARAM lp = MAKELPARAM(ev.x - rc.left, ev.y - rc.top);
      if (ev.kind == "mouse_move") {
        PostMessageW(target, WM_MOUSEMOVE, 0, lp);
      } else if (ev.kind == "mouse_down") {
        SetForegroundWindow(target);
        UINT msg = (ev.button == "right") ? WM_RBUTTONDOWN : WM_LBUTTONDOWN;
        WPARAM wp = (ev.button == "right") ? MK_RBUTTON : MK_LBUTTON;
        PostMessageW(target, msg, wp, lp);
      } else {
        UINT msg = (ev.button == "right") ? WM_RBUTTONUP : WM_LBUTTONUP;
        PostMessageW(target, msg, 0, lp);
      }
      return;
    }

    if (ev.kind == "text_input" && !ev.text.empty()) {
      std::wstring w = utf8ToWide(ev.text);
      for (wchar_t ch : w) {
        PostMessageW(target, WM_CHAR, static_cast<WPARAM>(ch), 1);
      }
      return;
    }

    if (ev.kind == "key_down") {
      int vk = resolveVirtualKey(ev);
      if (vk > 0) {
        PostMessageW(target, WM_KEYDOWN, static_cast<WPARAM>(vk), 1);
        if (ev.key.size() == 1) {
          PostMessageW(target, WM_CHAR, static_cast<WPARAM>(ev.key[0]), 1);
        }
      }
    } else if (ev.kind == "key_up") {
      int vk = resolveVirtualKey(ev);
      if (vk > 0) PostMessageW(target, WM_KEYUP, static_cast<WPARAM>(vk), 0xC0000001);
    }
  }

  void sendEncodedFrame(const uint8_t* bgra, int w, int h, int stride) {
    if (activeSessionId.empty()) return;
    if (hDirectPipeUp == INVALID_HANDLE_VALUE && (!wsPtr || !wsPtr->isConnected())) return;
    std::vector<uint8_t> jpeg;
    if (!vitrine_jpeg::encodePixelBufferToJpeg(bgra, w, h, stride, 4, true, false, jpegQuality, jpeg)) {
      return;
    }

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
    bool isGhost = (mode == "ghost");
    std::string ghostTag = "VitrineGhost_" + sanitizeIdentifier(activeSessionId, "g", 24);

    if (isGhost) {
      ghostDeskShortName = utf8ToWide(ghostTag);
      ghostDeskFullName = L"WinSta0\\" + ghostDeskShortName;
      hGhostDesk = CreateDesktopW(ghostDeskShortName.c_str(), nullptr, nullptr, 0, GENERIC_ALL, nullptr);
      if (!hGhostDesk) {
        postStatus(activeSessionId, "error", "Failed to create isolated Win32 Ghost desktop (CreateDesktopW)");
        return;
      }
      if (!SetThreadDesktop(hGhostDesk)) {
        postStatus(activeSessionId, "error", "Failed to bind worker thread to isolated Ghost desktop");
        return;
      }
      postStatus(activeSessionId, "active", "Isolated Win32 Ghost Desktop active (CreateDesktopW)", ghostTag);
    } else {
      postStatus(activeSessionId, "active", "Interactive Win32 Desktop Capture active");
    }

    int dibW = 0, dibH = 0;
    HDC memDc = nullptr;
    HBITMAP hBmp = nullptr;
    void* pBits = nullptr;
    HDESK hPrevDesk = nullptr;
    std::wstring prevDeskName;

    auto ensureDib = [&](int w, int h) -> bool {
      if (w <= 0 || h <= 0) return false;
      if (memDc && hBmp && dibW == w && dibH == h) return true;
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
      if (hBmp) SelectObject(memDc, hBmp);
      ReleaseDC(nullptr, screenDc);
      dibW = w;
      dibH = h;
      return (memDc && hBmp && pBits);
    };

    while (InterlockedCompareExchange(&stopFlag, 0, 0) == 0 &&
           ((hDirectPipeUp != INVALID_HANDLE_VALUE) ? (InterlockedCompareExchange(&pipeClosedFlag, 0, 0) == 0)
                                                    : (wsPtr && wsPtr->isConnected()))) {
      DWORD loopStart = GetTickCount();

      // Launch any requested ghost apps
      if (isGhost) {
        bool doDefault = false;
        std::vector<std::string> cmds;
        EnterCriticalSection(&cs);
        doDefault = launchDefaultPending;
        launchDefaultPending = false;
        cmds.swap(pendingLaunches);
        LeaveCriticalSection(&cs);
        if (doDefault) launchGhostApp("cmd.exe");
        for (const auto& c : cmds) launchGhostApp(c);
      }

      // Grab input queue
      std::vector<InboundMediaEvent> evs;
      EnterCriticalSection(&cs);
      evs.swap(inputQueue);
      LeaveCriticalSection(&cs);

      if (!isGhost) {
        HDESK hDesk = OpenInputDesktop(0, FALSE, MAXIMUM_ALLOWED);
        if (!hDesk) hDesk = OpenDesktopW(L"Winlogon", 0, FALSE, MAXIMUM_ALLOWED);
        if (!hDesk) hDesk = OpenDesktopW(L"Default", 0, FALSE, MAXIMUM_ALLOWED);
        if (hDesk) {
          wchar_t dname[128]{};
          DWORD dlen = 0;
          GetUserObjectInformationW(hDesk, UOI_NAME, dname, sizeof(dname), &dlen);
          std::wstring curName(dname);
          if (curName != prevDeskName) {
            if (SetThreadDesktop(hDesk)) {
              if (hPrevDesk) CloseDesktop(hPrevDesk);
              hPrevDesk = hDesk;
              prevDeskName = curName;
              hDesk = nullptr;
            }
          }
          if (hDesk) CloseDesktop(hDesk);
        }

        int srcW = GetSystemMetrics(SM_CXSCREEN);
        int srcH = GetSystemMetrics(SM_CYSCREEN);
        if (srcW <= 0) srcW = 1280;
        if (srcH <= 0) srcH = 720;
        lastCaptureW = srcW;
        lastCaptureH = srcH;

        int outW = (srcW > maxWidth) ? maxWidth : srcW;
        int outH = std::max(8, (srcH * outW) / std::max(1, srcW));
        outW = (outW + 7) & ~7;
        outH = (outH + 7) & ~7;

        for (const auto& ev : evs) {
          applyInteractiveInput(ev, outW, outH);
        }

        HDC desktopDc = GetDC(nullptr);
        if (desktopDc && ensureDib(outW, outH)) {
          SetStretchBltMode(memDc, HALFTONE);
          StretchBlt(memDc, 0, 0, outW, outH, desktopDc, 0, 0, srcW, srcH, SRCCOPY | CAPTUREBLT);
          GdiFlush();
          sendEncodedFrame(static_cast<const uint8_t*>(pBits), outW, outH, outW * 4);
        }
        if (desktopDc) ReleaseDC(nullptr, desktopDc);
      } else {
        int outW = 1280;
        int outH = 720;
        if (ensureDib(outW, outH)) {
          // Dark slate background for Ghost desktop compositor
          RECT bgRc{ 0, 0, outW, outH };
          HBRUSH bgBrush = CreateSolidBrush(RGB(12, 18, 34));
          FillRect(memDc, &bgRc, bgBrush);
          DeleteObject(bgBrush);

          GhostEnumCtx gctx{ memDc, outW, outH, {} };
          EnumDesktopWindows(hGhostDesk, collectGhostWindowProc, reinterpret_cast<LPARAM>(&gctx));

          for (const auto& ev : evs) {
            applyGhostInput(ev, gctx.hwnds);
          }

          // Composite windows back-to-front
          for (int idx = static_cast<int>(gctx.hwnds.size()) - 1; idx >= 0; --idx) {
            HWND hw = gctx.hwnds[idx];
            RECT wrc{};
            if (!GetWindowRect(hw, &wrc)) continue;
            int ww = wrc.right - wrc.left;
            int wh = wrc.bottom - wrc.top;
            if (ww <= 0 || wh <= 0) continue;

            HDC wdc = CreateCompatibleDC(memDc);
            HDC screenDc = GetDC(nullptr);
            HBITMAP wbmp = CreateCompatibleBitmap(screenDc ? screenDc : memDc, ww, wh);
            if (screenDc) ReleaseDC(nullptr, screenDc);
            if (wdc && wbmp) {
              HGDIOBJ old = SelectObject(wdc, wbmp);
              if (!PrintWindow(hw, wdc, PW_RENDERFULLCONTENT)) {
                PrintWindow(hw, wdc, 0);
              }
              BitBlt(memDc, wrc.left, wrc.top, ww, wh, wdc, 0, 0, SRCCOPY);
              SelectObject(wdc, old);
            }
            if (wbmp) DeleteObject(wbmp);
            if (wdc) DeleteDC(wdc);
          }

          GdiFlush();
          sendEncodedFrame(static_cast<const uint8_t*>(pBits), outW, outH, outW * 4);
        }
      }

      DWORD frameMs = static_cast<DWORD>(1000 / std::max(2, targetFps));
      DWORD elapsed = GetTickCount() - loopStart;
      DWORD waitMs = (elapsed < frameMs) ? (frameMs - elapsed) : 10;
      Sleep(waitMs);
    }

    if (hPrevDesk) CloseDesktop(hPrevDesk);
    if (hBmp) DeleteObject(hBmp);
    if (memDc) DeleteDC(memDc);
  }

  void runSessionProxyLoop() {
    DWORD targetSess = findTargetInteractiveSessionId();
    uint64_t pipeRand = 0;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&pipeRand), sizeof(pipeRand), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
      pipeRand = GetTickCount64() ^ (static_cast<uint64_t>(GetCurrentProcessId()) << 32);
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
    LPSECURITY_ATTRIBUTES pSa = nullptr;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;;GA;;;SY)", SDDL_REVISION_1, &pPipeSd, nullptr) &&
        pPipeSd) {
      pipeSa.lpSecurityDescriptor = pPipeSd;
      pSa = &pipeSa;
    }

    hPipeUp = CreateNamedPipeW(
        pipeUpName.c_str(),
        PIPE_ACCESS_INBOUND,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1,
        256 * 1024,
        4 * 1024 * 1024,
        5000,
        pSa);
    hPipeDn = CreateNamedPipeW(
        pipeDnName.c_str(),
        PIPE_ACCESS_OUTBOUND,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1,
        256 * 1024,
        64 * 1024,
        5000,
        pSa);
    if (pPipeSd) LocalFree(pPipeSd);
    if (hPipeUp == INVALID_HANDLE_VALUE || hPipeDn == INVALID_HANDLE_VALUE) {
      postStatus(activeSessionId, "error", "Failed to create Session 0->1 unidirectional media IPC pipes");
      if (hPipeUp != INVALID_HANDLE_VALUE) { CloseHandle(hPipeUp); hPipeUp = INVALID_HANDLE_VALUE; }
      if (hPipeDn != INVALID_HANDLE_VALUE) { CloseHandle(hPipeDn); hPipeDn = INVALID_HANDLE_VALUE; }
      return;
    }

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
      CloseHandle(hPipeUp); hPipeUp = INVALID_HANDLE_VALUE;
      CloseHandle(hPipeDn); hPipeDn = INVALID_HANDLE_VALUE;
      return;
    }

    wchar_t exeBuf[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
    std::wstring cmdLine = L"\"" + std::wstring(exeBuf) + L"\" --media-helper \"" + pipePrefix + L"\" \"" +
        utf8ToWide(sanitizeIdentifier(activeSessionId, "s", 64)) + L"\" \"" +
        utf8ToWide(mode) + L"\" " + utf8ToWide(fmtInt(targetFps)) + L" " +
        utf8ToWide(fmtInt(maxWidth)) + L" " + utf8ToWide(fmtInt(jpegQuality));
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
        CREATE_NO_WINDOW,
        nullptr,
        nullptr,
        &si,
        &pi);
    CloseHandle(hDupTok);

    if (!launched) {
      postStatus(activeSessionId, "error", "CreateProcessAsUserW failed launching session media helper (err=" + fmtInt(static_cast<int64_t>(GetLastError())) + ")");
      CloseHandle(hPipeUp); hPipeUp = INVALID_HANDLE_VALUE;
      CloseHandle(hPipeDn); hPipeDn = INVALID_HANDLE_VALUE;
      return;
    }
    CloseHandle(pi.hThread);
    hHelperProc = pi.hProcess;

    if ((!ConnectNamedPipe(hPipeUp, nullptr) && GetLastError() != ERROR_PIPE_CONNECTED) ||
        (!ConnectNamedPipe(hPipeDn, nullptr) && GetLastError() != ERROR_PIPE_CONNECTED)) {
      if (InterlockedCompareExchange(&stopFlag, 0, 0) == 0) {
        postStatus(activeSessionId, "error", "Session media helper failed to connect unidirectional IPC pipes");
      }
      return;
    }

    ULONG clientPidUp = 0;
    ULONG clientPidDn = 0;
    if (!GetNamedPipeClientProcessId(hPipeUp, &clientPidUp) ||
        !GetNamedPipeClientProcessId(hPipeDn, &clientPidDn) ||
        clientPidUp != pi.dwProcessId ||
        clientPidDn != pi.dwProcessId) {
      postStatus(activeSessionId, "error", "Session media helper client process identity verification failed");
      if (hHelperProc) {
        TerminateProcess(hHelperProc, 1);
      }
      return;
    }

    uint8_t pktType = 0;
    std::vector<uint8_t> payload;
    while (InterlockedCompareExchange(&stopFlag, 0, 0) == 0 && wsPtr && wsPtr->isConnected()) {
      if (!pipeRecvPacket(hPipeUp, pktType, payload)) break;
      if (pktType == 1 && !payload.empty()) {
        wsPtr->sendBinary(payload.data(), payload.size());
      } else if (pktType == 2 && !payload.empty()) {
        wsPtr->sendText(std::string(payload.begin(), payload.end()));
      }
    }
  }

  static DWORD WINAPI helperReaderThreadProc(LPVOID param) {
    auto* mgr = static_cast<WinMediaSessionManager*>(param);
    uint8_t pktType = 0;
    std::vector<uint8_t> payload;
    while (InterlockedCompareExchange(&mgr->stopFlag, 0, 0) == 0 && mgr->hDirectPipeDn != INVALID_HANDLE_VALUE) {
      if (!pipeRecvPacket(mgr->hDirectPipeDn, pktType, payload)) {
        InterlockedExchange(&mgr->pipeClosedFlag, 1);
        InterlockedExchange(&mgr->stopFlag, 1);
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
    return 0;
  }

 public:
  static int runAsSessionHelper(
      const std::wstring& pipePrefix,
      const std::string& sid,
      const std::string& modeStr,
      int fps,
      int maxW,
      int qual) {
    enableDpiAwareness();
    WinMediaSessionManager mgr;
    mgr.activeSessionId = sid;
    mgr.mode = modeStr.empty() ? "interactive" : modeStr;
    mgr.targetFps = std::max(2, std::min(15, fps));
    mgr.maxWidth = std::max(640, std::min(1920, maxW));
    mgr.jpegQuality = std::max(30, std::min(90, qual));
    mgr.launchDefaultPending = (mgr.mode == "ghost");

    std::wstring pipeUpName = pipePrefix + L"_up";
    std::wstring pipeDnName = pipePrefix + L"_dn";

    for (int i = 0; i < 30; ++i) {
      if (mgr.hDirectPipeUp == INVALID_HANDLE_VALUE) {
        mgr.hDirectPipeUp = CreateFileW(pipeUpName.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
      }
      if (mgr.hDirectPipeDn == INVALID_HANDLE_VALUE) {
        mgr.hDirectPipeDn = CreateFileW(pipeDnName.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
      }
      if (mgr.hDirectPipeUp != INVALID_HANDLE_VALUE && mgr.hDirectPipeDn != INVALID_HANDLE_VALUE) break;
      Sleep(100);
    }
    if (mgr.hDirectPipeUp == INVALID_HANDLE_VALUE || mgr.hDirectPipeDn == INVALID_HANDLE_VALUE) {
      if (mgr.hDirectPipeUp != INVALID_HANDLE_VALUE) CloseHandle(mgr.hDirectPipeUp);
      if (mgr.hDirectPipeDn != INVALID_HANDLE_VALUE) CloseHandle(mgr.hDirectPipeDn);
      return 1;
    }

    HANDLE hReader = CreateThread(nullptr, 0, helperReaderThreadProc, &mgr, 0, nullptr);
    mgr.runCaptureLoop();

    InterlockedExchange(&mgr.stopFlag, 1);
    mgr.cleanupGhostDesktop();
    if (hReader) CancelSynchronousIo(hReader);
    if (mgr.hDirectPipeDn != INVALID_HANDLE_VALUE) {
      CloseHandle(mgr.hDirectPipeDn);
      mgr.hDirectPipeDn = INVALID_HANDLE_VALUE;
    }
    if (mgr.hDirectPipeUp != INVALID_HANDLE_VALUE) {
      CloseHandle(mgr.hDirectPipeUp);
      mgr.hDirectPipeUp = INVALID_HANDLE_VALUE;
    }
    if (hReader) {
      WaitForSingleObject(hReader, 1500);
      CloseHandle(hReader);
    }
    return 0;
  }

 private:
  static DWORD WINAPI proxyThreadProc(LPVOID param) {
    static_cast<WinMediaSessionManager*>(param)->runSessionProxyLoop();
    return 0;
  }

  static DWORD WINAPI workerProc(LPVOID param) {
    static_cast<WinMediaSessionManager*>(param)->runCaptureLoop();
    return 0;
  }
};

}  // namespace vitrine

#pragma once

#include "vitrine-common.hpp"
#include <vector>
#include <string>

#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif
#ifndef EXTENDED_STARTUPINFO_PRESENT
#define EXTENDED_STARTUPINFO_PRESENT 0x00080000
#endif

namespace vitrine {

typedef VOID* VITRINE_HPCON;
typedef HRESULT (WINAPI *PFN_CreatePseudoConsole)(COORD, HANDLE, HANDLE, DWORD, VITRINE_HPCON*);
typedef HRESULT (WINAPI *PFN_ResizePseudoConsole)(VITRINE_HPCON, COORD);
typedef VOID (WINAPI *PFN_ClosePseudoConsole)(VITRINE_HPCON);

inline std::string winBase64Encode(const uint8_t* data, size_t len) {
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

inline std::string winBase64DecodeStr(const std::string& in) {
  static const int kDec[256] = {
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
    52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
    -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
    15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
    -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
    41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
  };
  std::string out;
  int val = 0, valb = -8;
  for (unsigned char c : in) {
    if (c == '=') break;
    int d = kDec[c];
    if (d == -1) continue;
    val = (val << 6) + d;
    valb += 6;
    if (valb >= 0) {
      out.push_back(static_cast<char>((val >> valb) & 0xFF));
      valb -= 8;
    }
  }
  return out;
}

struct WinPtySession {
  std::string ptyId;
  WinHttpWsClient* ws = nullptr;
  CRITICAL_SECTION* sendLock = nullptr;
  VITRINE_HPCON hPC = nullptr;
  HANDLE hPipeInWrite = nullptr;
  HANDLE hPipeOutRead = nullptr;
  HANDLE hProcess = nullptr;
  HANDLE hThread = nullptr;
  HANDLE hReaderThread = nullptr;
  volatile LONG closed = 0;
  PFN_ResizePseudoConsole fnResize = nullptr;
  PFN_ClosePseudoConsole fnClose = nullptr;
};

inline void winPtySendTextSafe(WinPtySession* s, const std::string& jsonPayload) {
  if (!s || !s->ws || InterlockedCompareExchange(&s->closed, 0, 0) != 0) return;
  if (s->sendLock) EnterCriticalSection(s->sendLock);
  if (s->ws->isConnected()) {
    s->ws->sendText(jsonPayload);
  }
  if (s->sendLock) LeaveCriticalSection(s->sendLock);
}

inline DWORD WINAPI winPtyReaderProc(LPVOID param) {
  auto* s = reinterpret_cast<WinPtySession*>(param);
  if (!s) return 0;
  char buf[4096];
  DWORD bytesRead = 0;
  while (InterlockedCompareExchange(&s->closed, 0, 0) == 0 && s->hPipeOutRead) {
    BOOL ok = ReadFile(s->hPipeOutRead, buf, sizeof(buf), &bytesRead, nullptr);
    if (!ok || bytesRead == 0) break;
    std::string b64 = winBase64Encode(reinterpret_cast<const uint8_t*>(buf), bytesRead);
    winPtySendTextSafe(
        s,
        "{\"type\":\"pty_output\",\"ptyId\":\"" + jsonEscape(s->ptyId) +
        "\",\"dataB64\":\"" + b64 + "\"}");
  }
  winPtySendTextSafe(
      s,
      "{\"type\":\"pty_exit\",\"ptyId\":\"" + jsonEscape(s->ptyId) +
      "\",\"reason\":\"Shell process ended\"}");
  return 0;
}

class WinPtyManager {
 public:
  WinPtyManager() { InitializeCriticalSection(&sendLock_); }
  ~WinPtyManager() {
    closeAll();
    DeleteCriticalSection(&sendLock_);
  }

  void open(
      const std::string& ptyId,
      const std::string& shell,
      int cols,
      int rows,
      WinHttpWsClient* ws) {
    if (ptyId.empty() || !ws) return;
    close(ptyId);

    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    auto fnCreate = hK32 ? reinterpret_cast<PFN_CreatePseudoConsole>(reinterpret_cast<void*>(GetProcAddress(hK32, "CreatePseudoConsole"))) : nullptr;
    auto fnResize = hK32 ? reinterpret_cast<PFN_ResizePseudoConsole>(reinterpret_cast<void*>(GetProcAddress(hK32, "ResizePseudoConsole"))) : nullptr;
    auto fnClose = hK32 ? reinterpret_cast<PFN_ClosePseudoConsole>(reinterpret_cast<void*>(GetProcAddress(hK32, "ClosePseudoConsole"))) : nullptr;

    std::wstring cmdLine = (shell == "cmd" || shell == "batch")
        ? L"cmd.exe /k"
        : L"powershell.exe -NoLogo -NoExit";

    auto* sess = new WinPtySession();
    sess->ptyId = ptyId;
    sess->ws = ws;
    sess->sendLock = &sendLock_;
    sess->fnResize = fnResize;
    sess->fnClose = fnClose;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE hPipeInRead = nullptr;
    HANDLE hPipeOutWrite = nullptr;

    bool conptyOk = false;
    if (fnCreate && fnResize && fnClose) {
      if (CreatePipe(&hPipeInRead, &sess->hPipeInWrite, nullptr, 0) &&
          CreatePipe(&sess->hPipeOutRead, &hPipeOutWrite, nullptr, 0)) {
        COORD sz{static_cast<SHORT>(std::max(20, std::min(400, cols))),
                static_cast<SHORT>(std::max(10, std::min(200, rows)))};
        if (SUCCEEDED(fnCreate(sz, hPipeInRead, hPipeOutWrite, 0, &sess->hPC))) {
          CloseHandle(hPipeInRead); hPipeInRead = nullptr;
          CloseHandle(hPipeOutWrite); hPipeOutWrite = nullptr;

          STARTUPINFOEXW siEx{};
          siEx.StartupInfo.cb = sizeof(STARTUPINFOEXW);
          SIZE_T attrSize = 0;
          InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
          std::vector<BYTE> attrBuf(attrSize);
          siEx.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
          if (InitializeProcThreadAttributeList(siEx.lpAttributeList, 1, 0, &attrSize) &&
              UpdateProcThreadAttribute(siEx.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                                        sess->hPC, sizeof(sess->hPC), nullptr, nullptr)) {
            std::vector<wchar_t> cmdMut(cmdLine.begin(), cmdLine.end());
            cmdMut.push_back(L'\0');
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(nullptr, cmdMut.data(), nullptr, nullptr, FALSE,
                               EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                               nullptr, nullptr, &siEx.StartupInfo, &pi)) {
              sess->hProcess = pi.hProcess;
              sess->hThread = pi.hThread;
              conptyOk = true;
            }
          }
          if (siEx.lpAttributeList) DeleteProcThreadAttributeList(siEx.lpAttributeList);
        }
      }
      if (hPipeInRead) CloseHandle(hPipeInRead);
      if (hPipeOutWrite) CloseHandle(hPipeOutWrite);
    }

    if (!conptyOk) {
      if (sess->hPC && fnClose) { fnClose(sess->hPC); sess->hPC = nullptr; }
      if (sess->hPipeInWrite) { CloseHandle(sess->hPipeInWrite); sess->hPipeInWrite = nullptr; }
      if (sess->hPipeOutRead) { CloseHandle(sess->hPipeOutRead); sess->hPipeOutRead = nullptr; }

      // Pipe fallback for pre-1809 Windows Server
      HANDLE hInR = nullptr, hOutW = nullptr;
      if (!CreatePipe(&hInR, &sess->hPipeInWrite, &sa, 0) ||
          !CreatePipe(&sess->hPipeOutRead, &hOutW, &sa, 0)) {
        if (hInR) CloseHandle(hInR);
        if (hOutW) CloseHandle(hOutW);
        delete sess;
        return;
      }
      SetHandleInformation(sess->hPipeInWrite, HANDLE_FLAG_INHERIT, 0);
      SetHandleInformation(sess->hPipeOutRead, HANDLE_FLAG_INHERIT, 0);
      STARTUPINFOW si{};
      si.cb = sizeof(si);
      si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
      si.wShowWindow = SW_HIDE;
      si.hStdInput = hInR;
      si.hStdOutput = hOutW;
      si.hStdError = hOutW;
      PROCESS_INFORMATION pi{};
      std::vector<wchar_t> cmdMut(cmdLine.begin(), cmdLine.end());
      cmdMut.push_back(L'\0');
      BOOL created = CreateProcessW(nullptr, cmdMut.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi);
      CloseHandle(hInR);
      CloseHandle(hOutW);
      if (!created) {
        CloseHandle(sess->hPipeInWrite);
        CloseHandle(sess->hPipeOutRead);
        delete sess;
        return;
      }
      sess->hProcess = pi.hProcess;
      sess->hThread = pi.hThread;
    }

    sessions_.push_back(sess);
    winPtySendTextSafe(
        sess,
        "{\"type\":\"pty_ready\",\"ptyId\":\"" + jsonEscape(ptyId) +
        "\",\"protocol\":\"" + std::string(conptyOk ? "vitrine-win-conpty" : "vitrine-win-pipe") + "\"}");
    sess->hReaderThread = CreateThread(nullptr, 0, winPtyReaderProc, sess, 0, nullptr);
  }

  void writeInput(const std::string& ptyId, const std::string& dataB64) {
    std::string raw = winBase64DecodeStr(dataB64);
    if (raw.empty()) return;
    for (auto* s : sessions_) {
      if (s->ptyId == ptyId && s->hPipeInWrite) {
        DWORD written = 0;
        WriteFile(s->hPipeInWrite, raw.data(), static_cast<DWORD>(raw.size()), &written, nullptr);
        break;
      }
    }
  }

  void resize(const std::string& ptyId, int cols, int rows) {
    for (auto* s : sessions_) {
      if (s->ptyId == ptyId && s->hPC && s->fnResize) {
        COORD sz{static_cast<SHORT>(std::max(20, std::min(400, cols))),
                static_cast<SHORT>(std::max(10, std::min(200, rows)))};
        s->fnResize(s->hPC, sz);
        break;
      }
    }
  }

  void close(const std::string& ptyId) {
    for (size_t i = 0; i < sessions_.size(); i++) {
      if (sessions_[i]->ptyId == ptyId) {
        destroySession(sessions_[i]);
        sessions_.erase(sessions_.begin() + i);
        break;
      }
    }
  }

  void closeAll() {
    for (auto* s : sessions_) {
      destroySession(s);
    }
    sessions_.clear();
  }

 private:
  void destroySession(WinPtySession* s) {
    if (!s) return;
    InterlockedExchange(&s->closed, 1);
    if (s->hPipeInWrite) { CloseHandle(s->hPipeInWrite); s->hPipeInWrite = nullptr; }
    if (s->hPC && s->fnClose) { s->fnClose(s->hPC); s->hPC = nullptr; }
    if (s->hPipeOutRead) { CloseHandle(s->hPipeOutRead); s->hPipeOutRead = nullptr; }
    if (s->hProcess) { TerminateProcess(s->hProcess, 0); CloseHandle(s->hProcess); s->hProcess = nullptr; }
    if (s->hThread) { CloseHandle(s->hThread); s->hThread = nullptr; }
    if (s->hReaderThread) { WaitForSingleObject(s->hReaderThread, 500); CloseHandle(s->hReaderThread); s->hReaderThread = nullptr; }
    delete s;
  }

  CRITICAL_SECTION sendLock_{};
  std::vector<WinPtySession*> sessions_;
};

}  // namespace vitrine

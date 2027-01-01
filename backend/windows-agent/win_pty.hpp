// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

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

inline std::wstring findNewestWinGetDir() {
  std::wstring progFiles = getEnvVar(L"ProgramFiles");
  if (progFiles.empty()) progFiles = L"C:\\Program Files";
  std::wstring pattern = progFiles + L"\\WindowsApps\\Microsoft.DesktopAppInstaller_*";
  WIN32_FIND_DATAW ffd{};
  HANDLE hFind = FindFirstFileW(pattern.c_str(), &ffd);
  if (hFind == INVALID_HANDLE_VALUE) return L"";
  std::wstring bestDir;
  FILETIME bestTime{};
  do {
    if ((ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
    std::wstring cand = progFiles + L"\\WindowsApps\\" + ffd.cFileName;
    if (!fileExists(cand + L"\\winget.exe")) continue;
    if (bestDir.empty() || CompareFileTime(&ffd.ftLastWriteTime, &bestTime) > 0) {
      bestDir = cand;
      bestTime = ffd.ftLastWriteTime;
    }
  } while (FindNextFileW(hFind, &ffd));
  FindClose(hFind);
  return bestDir;
}

inline std::vector<wchar_t> buildEnrichedSystemEnvBlock() {
  std::vector<std::wstring> extraDirs;
  std::wstring wgDir = findNewestWinGetDir();
  if (!wgDir.empty()) extraDirs.push_back(wgDir);
  std::wstring progFiles = getEnvVar(L"ProgramFiles");
  if (progFiles.empty()) progFiles = L"C:\\Program Files";
  std::wstring progData = getEnvVar(L"ProgramData");
  if (progData.empty()) progData = L"C:\\ProgramData";
  const std::wstring candidates[] = {
    progFiles + L"\\PowerShell\\7",
    progFiles + L"\\Git\\cmd",
    progData + L"\\chocolatey\\bin"
  };
  for (const auto& c : candidates) {
    DWORD attrs = GetFileAttributesW(c.c_str());
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
      extraDirs.push_back(c);
    }
  }
  if (extraDirs.empty()) return {};

  LPWCH rawEnv = GetEnvironmentStringsW();
  if (!rawEnv) return {};
  std::vector<wchar_t> block;
  bool foundPath = false;
  for (const wchar_t* p = rawEnv; *p; p += wcslen(p) + 1) {
    std::wstring entry(p);
    if (_wcsnicmp(entry.c_str(), L"Path=", 5) == 0) {
      foundPath = true;
      std::wstring val = entry.substr(5);
      std::wstring valLow = val;
      for (auto& ch : valLow) ch = static_cast<wchar_t>(towlower(ch));
      for (const auto& d : extraDirs) {
        std::wstring dLow = d;
        for (auto& ch : dLow) ch = static_cast<wchar_t>(towlower(ch));
        if (valLow.find(dLow) == std::wstring::npos) {
          if (!val.empty() && val.back() != L';') val.push_back(L';');
          val += d;
        }
      }
      entry = L"PATH=" + val;
    }
    block.insert(block.end(), entry.begin(), entry.end());
    block.push_back(L'\0');
  }
  FreeEnvironmentStringsW(rawEnv);
  if (!foundPath) {
    std::wstring pathEntry = L"PATH=";
    for (size_t i = 0; i < extraDirs.size(); ++i) {
      if (i > 0) pathEntry.push_back(L';');
      pathEntry += extraDirs[i];
    }
    block.insert(block.end(), pathEntry.begin(), pathEntry.end());
    block.push_back(L'\0');
  }
  block.push_back(L'\0');
  return block;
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
  HANDLE hJob = nullptr;
  HANDLE hReaderThread = nullptr;
  volatile LONG closed = 0;
  PFN_ResizePseudoConsole fnResize = nullptr;
  PFN_ClosePseudoConsole fnClose = nullptr;
};

inline void winPtySendTextSafe(WinPtySession* s, const std::string& jsonPayload) {
  if (!s || !s->ws || InterlockedCompareExchange(&s->closed, 0, 0) != 0) return;
  if (s->sendLock) EnterCriticalSection(s->sendLock);
  if (InterlockedCompareExchange(&s->closed, 0, 0) == 0 && s->ws && s->ws->isConnected()) {
    s->ws->sendText(jsonPayload);
  }
  if (s->sendLock) LeaveCriticalSection(s->sendLock);
}

inline DWORD WINAPI winPtyReaderProc(LPVOID param) {
  auto* s = reinterpret_cast<WinPtySession*>(param);
  if (!s) return 0;
  HANDLE hRd = s->hPipeOutRead;
  char buf[4096];
  DWORD bytesRead = 0;
  while (InterlockedCompareExchange(&s->closed, 0, 0) == 0 && hRd) {
    BOOL ok = ReadFile(hRd, buf, sizeof(buf), &bytesRead, nullptr);
    if (!ok || bytesRead == 0) break;
    std::string b64 = winBase64Encode(reinterpret_cast<const uint8_t*>(buf), bytesRead);
    winPtySendTextSafe(
        s,
        "{\"type\":\"pty_output\",\"ptyId\":\"" + jsonEscape(s->ptyId) +
        "\",\"dataB64\":\"" + b64 + "\"}");
  }
  if (InterlockedCompareExchange(&s->closed, 0, 0) == 0) {
    winPtySendTextSafe(
        s,
        "{\"type\":\"pty_exit\",\"ptyId\":\"" + jsonEscape(s->ptyId) +
        "\",\"reason\":\"Shell process ended\"}");
  }
  return 0;
}

class WinPtyManager {
 public:
  WinPtyManager() {
    InitializeCriticalSection(&sendLock_);
    InitializeCriticalSection(&sessLock_);
  }
  ~WinPtyManager() {
    closeAll();
    DeleteCriticalSection(&sessLock_);
    DeleteCriticalSection(&sendLock_);
  }

  void open(
      const std::string& ptyId,
      const std::string& shell,
      const std::string& runAs,
      int cols,
      int rows,
      WinHttpWsClient* ws) {
    if (ptyId.empty() || !ws) return;
    close(ptyId);

    HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
    auto fnCreate = hK32 ? reinterpret_cast<PFN_CreatePseudoConsole>(reinterpret_cast<void*>(GetProcAddress(hK32, "CreatePseudoConsole"))) : nullptr;
    auto fnResize = hK32 ? reinterpret_cast<PFN_ResizePseudoConsole>(reinterpret_cast<void*>(GetProcAddress(hK32, "ResizePseudoConsole"))) : nullptr;
    auto fnClose = hK32 ? reinterpret_cast<PFN_ClosePseudoConsole>(reinterpret_cast<void*>(GetProcAddress(hK32, "ClosePseudoConsole"))) : nullptr;

    bool isCmd = (shell == "cmd" || shell == "batch");
    std::wstring cmdExe = getSystemBinaryPath(L"cmd.exe");
    std::wstring psExe = getSystemBinaryPath(L"WindowsPowerShell\\v1.0\\powershell.exe");
    std::wstring cmdLine = isCmd
        ? (L"\"" + cmdExe + L"\" /k")
        : (L"\"" + psExe + L"\" -NoLogo -NoExit");

    bool wantUser = (toLowerAscii(trimAscii(runAs)) == "user");
    DWORD curSess = 0;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &curSess)) {
      curSess = 0;
    }
    HANDLE hUserTok = nullptr;
    std::wstring userCwd;
    void* pUserEnv = nullptr;
    std::wstring userSidStr;
    bool useUserToken = false;

    auto sendDirectPtyErrAndExit = [&](const std::string& msgText) {
      EnterCriticalSection(&sendLock_);
      if (ws->isConnected()) {
        ws->sendText("{\"type\":\"pty_ready\",\"ptyId\":\"" + jsonEscape(ptyId) + "\",\"protocol\":\"vitrine-win-error\"}");
        std::string b64 = winBase64Encode(reinterpret_cast<const uint8_t*>(msgText.data()), msgText.size());
        ws->sendText("{\"type\":\"pty_output\",\"ptyId\":\"" + jsonEscape(ptyId) + "\",\"dataB64\":\"" + b64 + "\"}");
        ws->sendText("{\"type\":\"pty_exit\",\"ptyId\":\"" + jsonEscape(ptyId) + "\",\"reason\":\"User session unavailable\"}");
      }
      LeaveCriticalSection(&sendLock_);
    };

    if (wantUser && (isWinProcessElevated() || curSess == 0)) {
      if (!acquireActiveConsoleUserPrimaryToken(hUserTok, userCwd, pUserEnv, userSidStr)) {
        sendDirectPtyErrAndExit("\r\n[Vitrine PTY] No active desktop user session is logged on for User-context terminal.\r\n");
        return;
      }
      useUserToken = true;
    }

    auto* sess = new WinPtySession();
    sess->ptyId = ptyId;
    sess->ws = ws;
    sess->sendLock = &sendLock_;
    sess->fnResize = fnResize;
    sess->fnClose = fnClose;

    sess->hJob = CreateJobObjectW(nullptr, nullptr);
    if (sess->hJob) {
      JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
      jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
      SetInformationJobObject(sess->hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
    }

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    PSECURITY_DESCRIPTOR pPipeSd = nullptr;
    if (useUserToken) {
      if (userSidStr.empty() || !isSafeWinSidString(userSidStr)) {
        if (sess->hJob) CloseHandle(sess->hJob);
        destroyUserEnvBlock(pUserEnv);
        if (hUserTok) CloseHandle(hUserTok);
        delete sess;
        sendDirectPtyErrAndExit("\r\n[Vitrine PTY] Unable to resolve desktop user SID.\r\n");
        return;
      }
      std::wstring sddl = L"D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + userSidStr + L")";
      if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &pPipeSd, nullptr) || !pPipeSd) {
        if (sess->hJob) CloseHandle(sess->hJob);
        destroyUserEnvBlock(pUserEnv);
        if (hUserTok) CloseHandle(hUserTok);
        delete sess;
        sendDirectPtyErrAndExit("\r\n[Vitrine PTY] Failed constructing secure pipe ACL.\r\n");
        return;
      }
      sa.lpSecurityDescriptor = pPipeSd;
    }

    HANDLE hPipeInRead = nullptr;
    HANDLE hPipeOutWrite = nullptr;
    const wchar_t* cwdPtr = userCwd.empty() ? nullptr : userCwd.c_str();

    std::vector<wchar_t> sysEnvBlock = useUserToken ? std::vector<wchar_t>{} : buildEnrichedSystemEnvBlock();
    void* pLaunchEnv = useUserToken ? pUserEnv : (sysEnvBlock.empty() ? nullptr : sysEnvBlock.data());

    bool conptyOk = false;
    if (fnCreate && fnResize && fnClose) {
      if (CreatePipe(&hPipeInRead, &sess->hPipeInWrite, useUserToken ? &sa : nullptr, 0) &&
          CreatePipe(&sess->hPipeOutRead, &hPipeOutWrite, useUserToken ? &sa : nullptr, 0)) {
        SetHandleInformation(sess->hPipeInWrite, HANDLE_FLAG_INHERIT, 0);
        SetHandleInformation(sess->hPipeOutRead, HANDLE_FLAG_INHERIT, 0);
        COORD sz{static_cast<SHORT>(std::max(20, std::min(400, cols))),
                static_cast<SHORT>(std::max(10, std::min(200, rows)))};
        if (SUCCEEDED(fnCreate(sz, hPipeInRead, hPipeOutWrite, 0, &sess->hPC))) {
          CloseHandle(hPipeInRead); hPipeInRead = nullptr;
          CloseHandle(hPipeOutWrite); hPipeOutWrite = nullptr;

          STARTUPINFOEXW siEx{};
          siEx.StartupInfo.cb = sizeof(STARTUPINFOEXW);
          if (useUserToken) {
            siEx.StartupInfo.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
          }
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
            DWORD cFlags = EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED |
                           (pLaunchEnv || !useUserToken ? CREATE_UNICODE_ENVIRONMENT : 0);
            BOOL ok = useUserToken
                ? CreateProcessAsUserW(hUserTok, nullptr, cmdMut.data(), nullptr, nullptr, FALSE,
                                       cFlags, pLaunchEnv, cwdPtr, &siEx.StartupInfo, &pi)
                : CreateProcessW(nullptr, cmdMut.data(), nullptr, nullptr, FALSE,
                                 cFlags, pLaunchEnv, nullptr, &siEx.StartupInfo, &pi);
            if (ok) {
              if (sess->hJob) AssignProcessToJobObject(sess->hJob, pi.hProcess);
              ResumeThread(pi.hThread);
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

      // Pipe fallback for pre-1809 Windows Server or cross-session user token
      HANDLE hInR = nullptr, hOutW = nullptr;
      if (!CreatePipe(&hInR, &sess->hPipeInWrite, &sa, 0) ||
          !CreatePipe(&sess->hPipeOutRead, &hOutW, &sa, 0)) {
        if (hInR) CloseHandle(hInR);
        if (hOutW) CloseHandle(hOutW);
        if (pPipeSd) LocalFree(pPipeSd);
        if (sess->hJob) CloseHandle(sess->hJob);
        destroyUserEnvBlock(pUserEnv);
        if (hUserTok) CloseHandle(hUserTok);
        delete sess;
        sendDirectPtyErrAndExit("\r\n[Vitrine PTY] Failed allocating PTY pipes.\r\n");
        return;
      }
      SetHandleInformation(sess->hPipeInWrite, HANDLE_FLAG_INHERIT, 0);
      SetHandleInformation(sess->hPipeOutRead, HANDLE_FLAG_INHERIT, 0);
      STARTUPINFOW si{};
      si.cb = sizeof(si);
      si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
      si.wShowWindow = SW_HIDE;
      if (useUserToken) si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
      si.hStdInput = hInR;
      si.hStdOutput = hOutW;
      si.hStdError = hOutW;
      PROCESS_INFORMATION pi{};
      std::wstring pipeCmdLine = isCmd
          ? (L"\"" + cmdExe + L"\" /k")
          : (L"\"" + psExe + L"\" -NoLogo -NoExit -Command -");
      std::vector<wchar_t> cmdMut(pipeCmdLine.begin(), pipeCmdLine.end());
      cmdMut.push_back(L'\0');
      DWORD pipeFlags = CREATE_NO_WINDOW | CREATE_SUSPENDED | (pLaunchEnv ? CREATE_UNICODE_ENVIRONMENT : 0);
      BOOL created = useUserToken
          ? CreateProcessAsUserW(hUserTok, nullptr, cmdMut.data(), nullptr, nullptr, TRUE,
                                 pipeFlags, pLaunchEnv, cwdPtr, &si, &pi)
          : CreateProcessW(nullptr, cmdMut.data(), nullptr, nullptr, TRUE,
                           pipeFlags, pLaunchEnv, nullptr, &si, &pi);
      CloseHandle(hInR);
      CloseHandle(hOutW);
      if (!created) {
        DWORD errCode = GetLastError();
        CloseHandle(sess->hPipeInWrite);
        CloseHandle(sess->hPipeOutRead);
        if (pPipeSd) LocalFree(pPipeSd);
        if (sess->hJob) CloseHandle(sess->hJob);
        destroyUserEnvBlock(pUserEnv);
        if (hUserTok) CloseHandle(hUserTok);
        delete sess;
        sendDirectPtyErrAndExit("\r\n[Vitrine PTY] Failed spawning shell process (err=" + fmtInt(static_cast<int64_t>(errCode)) + ").\r\n");
        return;
      }
      if (sess->hJob) AssignProcessToJobObject(sess->hJob, pi.hProcess);
      ResumeThread(pi.hThread);
      sess->hProcess = pi.hProcess;
      sess->hThread = pi.hThread;
    }

    if (pPipeSd) LocalFree(pPipeSd);
    destroyUserEnvBlock(pUserEnv);
    if (hUserTok) CloseHandle(hUserTok);

    EnterCriticalSection(&sessLock_);
    sessions_.push_back(sess);
    LeaveCriticalSection(&sessLock_);
    winPtySendTextSafe(
        sess,
        "{\"type\":\"pty_ready\",\"ptyId\":\"" + jsonEscape(ptyId) +
        "\",\"protocol\":\"" + std::string(conptyOk ? "vitrine-win-conpty" : "vitrine-win-pipe") + "\"}");
    sess->hReaderThread = CreateThread(nullptr, 0, winPtyReaderProc, sess, 0, nullptr);
  }

  void writeInput(const std::string& ptyId, const std::string& dataB64) {
    std::string raw = winBase64DecodeStr(dataB64);
    if (raw.empty()) return;
    HANDLE dupPipe = nullptr;
    std::string sendBuf;
    bool useSendBuf = false;
    EnterCriticalSection(&sessLock_);
    for (auto* s : sessions_) {
      if (s->ptyId == ptyId && s->hPipeInWrite && InterlockedCompareExchange(&s->closed, 0, 0) == 0) {
        if (!s->hPC && raw.find('\r') != std::string::npos) {
          sendBuf.reserve(raw.size() + 8);
          for (size_t i = 0; i < raw.size(); i++) {
            if (raw[i] == '\r' && (i + 1 >= raw.size() || raw[i + 1] != '\n')) {
              sendBuf.push_back('\r');
              sendBuf.push_back('\n');
            } else {
              sendBuf.push_back(raw[i]);
            }
          }
          useSendBuf = true;
        }
        DuplicateHandle(
            GetCurrentProcess(), s->hPipeInWrite,
            GetCurrentProcess(), &dupPipe,
            0, FALSE, DUPLICATE_SAME_ACCESS);
        break;
      }
    }
    LeaveCriticalSection(&sessLock_);
    if (!dupPipe) return;
    const std::string& outBuf = useSendBuf ? sendBuf : raw;
    DWORD written = 0;
    WriteFile(dupPipe, outBuf.data(), static_cast<DWORD>(outBuf.size()), &written, nullptr);
    CloseHandle(dupPipe);
  }

  void resize(const std::string& ptyId, int cols, int rows) {
    EnterCriticalSection(&sessLock_);
    for (auto* s : sessions_) {
      if (s->ptyId == ptyId && s->hPC && s->fnResize && InterlockedCompareExchange(&s->closed, 0, 0) == 0) {
        COORD sz{static_cast<SHORT>(std::max(20, std::min(400, cols))),
                static_cast<SHORT>(std::max(10, std::min(200, rows)))};
        s->fnResize(s->hPC, sz);
        break;
      }
    }
    LeaveCriticalSection(&sessLock_);
  }

  void close(const std::string& ptyId) {
    WinPtySession* target = nullptr;
    EnterCriticalSection(&sessLock_);
    for (size_t i = 0; i < sessions_.size(); i++) {
      if (sessions_[i]->ptyId == ptyId) {
        target = sessions_[i];
        sessions_.erase(sessions_.begin() + i);
        break;
      }
    }
    LeaveCriticalSection(&sessLock_);
    if (target) destroySession(target);
  }

  void closeAll() {
    std::vector<WinPtySession*> toClose;
    EnterCriticalSection(&sessLock_);
    toClose.swap(sessions_);
    LeaveCriticalSection(&sessLock_);
    for (auto* s : toClose) {
      destroySession(s);
    }
  }

 private:
  void destroySession(WinPtySession* s) {
    if (!s) return;
    InterlockedExchange(&s->closed, 1);
    if (s->hPipeInWrite) { CloseHandle(s->hPipeInWrite); s->hPipeInWrite = nullptr; }
    if (s->hJob) {
      TerminateJobObject(s->hJob, 0);
      CloseHandle(s->hJob);
      s->hJob = nullptr;
    }
    if (s->hProcess) {
      TerminateProcess(s->hProcess, 0);
      WaitForSingleObject(s->hProcess, 1000);
    }
    if (s->hPC && s->fnClose) {
      s->fnClose(s->hPC);
      s->hPC = nullptr;
    }
    bool readerExited = (s->hReaderThread == nullptr);
    if (s->hReaderThread) {
      typedef BOOL (WINAPI *PFN_CancelSyncIo)(HANDLE);
      HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
      auto fnCancel = hK32
          ? reinterpret_cast<PFN_CancelSyncIo>(reinterpret_cast<void*>(GetProcAddress(hK32, "CancelSynchronousIo")))
          : nullptr;
      for (int attempt = 0; attempt < 15; attempt++) {
        if (WaitForSingleObject(s->hReaderThread, 200) == WAIT_OBJECT_0) {
          readerExited = true;
          break;
        }
        if (fnCancel) fnCancel(s->hReaderThread);
      }
      if (!readerExited && s->hPipeOutRead) {
        CloseHandle(s->hPipeOutRead);
        s->hPipeOutRead = nullptr;
        if (fnCancel) fnCancel(s->hReaderThread);
        readerExited = (WaitForSingleObject(s->hReaderThread, 5000) == WAIT_OBJECT_0);
      }
      CloseHandle(s->hReaderThread);
      s->hReaderThread = nullptr;
    }
    if (s->hProcess) { CloseHandle(s->hProcess); s->hProcess = nullptr; }
    if (s->hThread) { CloseHandle(s->hThread); s->hThread = nullptr; }
    if (s->hPipeOutRead) { CloseHandle(s->hPipeOutRead); s->hPipeOutRead = nullptr; }
    if (readerExited) {
      delete s;
    }
  }

  CRITICAL_SECTION sendLock_{};
  CRITICAL_SECTION sessLock_{};
  std::vector<WinPtySession*> sessions_;
};

}  // namespace vitrine

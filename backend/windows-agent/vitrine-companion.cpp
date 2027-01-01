// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#include "ed25519_verify.hpp"
#include "vitrine-common.hpp"
#include "win_media.hpp"
#include "win_pty.hpp"
#include <bcrypt.h>
#include <random>

using namespace vitrine;

static SERVICE_STATUS_HANDLE g_svcStatusHandle = nullptr;
static SERVICE_STATUS g_svcStatus{};
static HANDLE g_stopEvent = nullptr;
static wchar_t g_serviceName[80] = L"VitrineAgent";
static volatile LONG g_isUserMode = 0;

static bool isSafeWinJitUser(const std::string& s) {
  if (s.empty() || s.size() > 64 || s.find("..") != std::string::npos) return false;
  std::string low = toLowerAscii(s);
  if (low == "administrator" || low == "system" || low == "nt authority\\system" ||
      low == "guest" || low == "defaultaccount" || low == "wdagutilityaccount") return false;
  for (char c : s) {
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
          c == '.' || c == '_' || c == '-' || c == '\\')) return false;
  }
  return true;
}

static bool isBlockedWinTaskEnvVar(const std::string& name) {
  std::string up;
  up.reserve(name.size());
  for (char c : name) {
    up.push_back(static_cast<char>(c >= 'a' && c <= 'z' ? c - 32 : c));
  }
  return up == "PATH" || up == "COMSPEC" || up == "PATHEXT" || up == "PSMODULEPATH" ||
         up == "SYSTEMROOT" || up == "PYTHONPATH" || up == "WINDIR" ||
         up == "TEMP" || up == "TMP" || up == "SYSTEMDRIVE" ||
         up == "APPDATA" || up == "LOCALAPPDATA" || up == "PROGRAMDATA";
}

static bool compareWinSemver(const std::string& a, const std::string& b, int& outCmp) {
  auto parse = [](const std::string& s, int out[3]) -> bool {
    size_t i = 0;
    if (!s.empty() && (s[0] == 'v' || s[0] == 'V')) i = 1;
    for (int k = 0; k < 3; ++k) {
      if (i >= s.size() || s[i] < '0' || s[i] > '9') return false;
      int val = 0;
      while (i < s.size() && s[i] >= '0' && s[i] <= '9') {
        if (val > 100000) return false;
        val = val * 10 + (s[i] - '0');
        ++i;
      }
      out[k] = val;
      if (k < 2) {
        if (i >= s.size() || s[i] != '.') return false;
        ++i;
      }
    }
    return true;
  };
  int av[3]{}, bv[3]{};
  if (!parse(trimAscii(a), av) || !parse(trimAscii(b), bv)) return false;
  for (int k = 0; k < 3; ++k) {
    if (av[k] < bv[k]) { outCmp = -1; return true; }
    if (av[k] > bv[k]) { outCmp = 1; return true; }
  }
  outCmp = 0;
  return true;
}

static void setGlobalServiceName(const std::wstring &name) {
  size_t len = name.size();
  if (len >= sizeof(g_serviceName) / sizeof(g_serviceName[0])) {
    len = (sizeof(g_serviceName) / sizeof(g_serviceName[0])) - 1;
  }
  for (size_t i = 0; i < len; ++i)
    g_serviceName[i] = name[i];
  g_serviceName[len] = L'\0';
}

static void reportServiceState(DWORD state, DWORD exitCode = NO_ERROR,
                               DWORD waitHint = 0) {
  if (!g_svcStatusHandle)
    return;
  static DWORD checkPoint = 1;
  g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
  g_svcStatus.dwCurrentState = state;
  g_svcStatus.dwWin32ExitCode = exitCode;
  g_svcStatus.dwWaitHint = waitHint;
  g_svcStatus.dwControlsAccepted =
      (state == SERVICE_START_PENDING)
          ? 0
          : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
  g_svcStatus.dwCheckPoint =
      (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkPoint++;
  SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
}

static DWORD WINAPI serviceCtrlHandler(DWORD ctrl, DWORD, LPVOID, LPVOID) {
  if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
    reportServiceState(SERVICE_STOP_PENDING, NO_ERROR, 5000);
    if (g_stopEvent)
      SetEvent(g_stopEvent);
    return NO_ERROR;
  }
  return ERROR_CALL_NOT_IMPLEMENTED;
}

static std::string getConfiguredServiceName(const std::wstring &selfDir,
                                            const std::wstring &qsDir = L"") {
  JsonVal cfg;
  std::string cfgRaw =
      readTextFile(joinPath(selfDir, L"companion-config.json"));
  if (parseJson(cfgRaw, cfg)) {
    std::string s = sanitizeIdentifier(cfg.getStr("ServiceName"), "", 40);
    if (!s.empty())
      return s;
  }
  JsonVal id;
  std::string idRaw = readTextFile(joinPath(selfDir, L"agent-identity.json"));
  if (parseJson(idRaw, id)) {
    std::string s = sanitizeIdentifier(id.getStr("serviceName"), "", 40);
    if (!s.empty())
      return s;
  }
  std::string emb = readEmbeddedConfigJson();
  if (parseJson(emb, cfg)) {
    std::string s = sanitizeIdentifier(cfg.getStr("ServiceName"), "", 40);
    if (s.empty())
      s = sanitizeIdentifier(cfg.getStr("serviceName"), "", 40);
    if (s.empty()) {
      if (const JsonVal *ecc = cfg.get("companionConfig");
          ecc && ecc->type == JsonVal::J_OBJ) {
        s = sanitizeIdentifier(ecc->getStr("ServiceName"), "", 40);
      }
    }
    if (!s.empty())
      return s;
  }
  if (!qsDir.empty()) {
    std::string qsCfgRaw;
    if (readTrayIpcFileBounded(joinPath(qsDir, L"companion-config.json"),
                               qsCfgRaw, 1024 * 1024) &&
        parseJson(qsCfgRaw, cfg)) {
      std::string s = sanitizeIdentifier(cfg.getStr("ServiceName"), "", 40);
      if (!s.empty())
        return s;
    }
    std::string qsIdRaw;
    if (readTrayIpcFileBounded(joinPath(qsDir, L"agent-identity.json"), qsIdRaw,
                               1024 * 1024) &&
        parseJson(qsIdRaw, id)) {
      std::string s = sanitizeIdentifier(id.getStr("serviceName"), "", 40);
      if (!s.empty())
        return s;
    }
  }
  return "VitrineAgent";
}

struct HardenedTrayPaths {
  std::wstring baseDir;
  std::wstring inboxDir;
  std::wstring outboxDir;
  bool isQs = false;
};

static HardenedTrayPaths getTrayDataDirs(const std::wstring &sessionDir,
                                         const std::string &svcName,
                                         bool forceQsMode = false) {
  HardenedTrayPaths out;
#ifdef VITRINE_QS_EMBEDDED
  (void)forceQsMode;
  out.isQs = true;
#else
  std::wstring localApp = getEnvVar(L"LOCALAPPDATA");
  bool underLocalApp =
      (!localApp.empty() && sessionDir.size() >= localApp.size() &&
       _wcsnicmp(sessionDir.c_str(), localApp.c_str(), localApp.size()) == 0);
  out.isQs = forceQsMode || underLocalApp;
#endif
  if (out.isQs) {
    if (!isSafeDirectoryNoReparse(sessionDir))
      return out;
    out.baseDir = joinPath(sessionDir, L"tray");
  } else {
    std::wstring progData = getEnvVar(L"ProgramData");
    if (progData.empty())
      progData = L"C:\\ProgramData";
    out.baseDir = joinPath(joinPath(progData, utf8ToWide(svcName)), L"tray");
  }
  if (!ensureHardenedTrayDirs(out.baseDir, out.isQs, out.inboxDir,
                              out.outboxDir)) {
    out.baseDir.clear();
    out.inboxDir.clear();
    out.outboxDir.clear();
  }
  return out;
}

static void performSelfUninstall(const std::wstring &selfDir,
                                 const std::string &defaultSvc,
                                 const JsonVal *payload,
                                 bool companionOnlyForced) {
  std::string svc = defaultSvc;
  if (payload) {
    std::string pSvc =
        sanitizeIdentifier(payload->getStr("serviceName"), "", 40);
    if (!pSvc.empty())
      svc = pSvc;
  }
  std::wstring wSvc = utf8ToWide(svc);

  deleteRegistryRunValue(wSvc + L"-Tray");
  deleteRegistryRunValue(L"VitrineAgent-Tray");
  deleteUninstallEntry(wSvc);
  deleteUninstallEntry(L"VitrineAgent");
  stopAndDeleteServiceNative(wSvc + L"-Companion");
  stopAndDeleteServiceNative(L"VitrineAgent-Companion");

#ifndef VITRINE_QS_EMBEDDED
  if (payload) {
    std::string lapsAcc = payload->getStr("lapsAccountName");
    std::string lapsAct = payload->getStr("lapsAction");
    if (!lapsAcc.empty() &&
        (lapsAct == "remove_account" || lapsAct == "disable_account")) {
      std::wstring wAcc = utf8ToWide(lapsAcc);
      if (lapsAct == "remove_account")
        removeLocalUserAccount(wAcc);
      else
        disableLocalUserAccount(wAcc);
    }
  }
#endif

  killProcessesByExeName(L"vitrine-tray.exe");

  std::wstring progData = getEnvVar(L"ProgramData");
  if (progData.empty())
    progData = L"C:\\ProgramData";
  std::wstring trayDir1 = joinPath(joinPath(progData, wSvc), L"tray");
  std::wstring trayDir2 = L"C:\\ProgramData\\VitrineAgent\\tray";

  if (!companionOnlyForced) {
    deleteDirectoryTreeNative(trayDir1, true);
    deleteDirectoryTreeNative(trayDir2, true);
    deleteDirectoryTreeNative(selfDir, true);
  } else {
    DeleteFileW(joinPath(selfDir, L"vitrine-tray.exe").c_str());
    DeleteFileW(joinPath(selfDir, L"agent-identity.json").c_str());
    DeleteFileW(joinPath(selfDir, L"companion-config.json").c_str());
    DeleteFileW(joinPath(selfDir, L"vitrine-companion.ps1").c_str());
    DeleteFileW(joinPath(selfDir, L"vitrine-tray.ps1").c_str());
    deleteDirectoryTreeNative(trayDir1, true);
    deleteDirectoryTreeNative(trayDir2, true);
    std::wstring compExe = joinPath(selfDir, L"vitrine-companion.exe");
    if (!DeleteFileW(compExe.c_str())) {
      MoveFileExW(compExe.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
  }
}

static bool relayWolMagicPacket(const std::string &macRaw,
                                const std::string &bcastIp, int port,
                                std::string &outErr) {
  std::string hex;
  for (char c : macRaw) {
    if (std::isxdigit(static_cast<unsigned char>(c)))
      hex.push_back(c);
  }
  if (hex.size() != 12) {
    outErr = "Invalid MAC address";
    return false;
  }
  uint8_t mac[6]{};
  for (int i = 0; i < 6; i++) {
    mac[i] = static_cast<uint8_t>(
        std::strtoul(hex.substr(i * 2, 2).c_str(), nullptr, 16));
  }
  uint8_t pkt[102]{};
  std::memset(pkt, 0xFF, 6);
  for (int i = 1; i <= 16; i++)
    std::memcpy(pkt + i * 6, mac, 6);

  WSADATA wsa{};
  if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
    outErr = "WSAStartup failed";
    return false;
  }
  SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (s == INVALID_SOCKET) {
    WSACleanup();
    outErr = "UDP socket creation failed";
    return false;
  }
  BOOL bcast = TRUE;
  setsockopt(s, SOL_SOCKET, SO_BROADCAST,
             reinterpret_cast<const char *>(&bcast), sizeof(bcast));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<u_short>(port > 0 ? port : 9));
  std::string targetIp = bcastIp.empty() ? "255.255.255.255" : bcastIp;
  if (InetPtonA(AF_INET, targetIp.c_str(), &addr.sin_addr) != 1) {
    addr.sin_addr.s_addr = INADDR_BROADCAST;
  }
  int sent = sendto(s, reinterpret_cast<const char *>(pkt), sizeof(pkt), 0,
                    reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
  closesocket(s);
  WSACleanup();
  if (sent != sizeof(pkt)) {
    outErr = "UDP WoL sendto failed";
    return false;
  }
  return true;
}

static void
postTaskResult(const std::string &serverUrl, const std::string &token,
               const std::string &deviceId, const std::string &taskId,
               int exitCode, const std::string &stdoutStr,
               const std::string &stderrStr, const std::string &backupJobId,
               bool allowSelfSigned) {
  std::string url =
      serverUrl + "/api/agent/tasks/" + urlEncodeAscii(taskId) + "/result";
  std::string body = "{\"deviceId\":\"" + jsonEscape(deviceId) +
                     "\","
                     "\"exitCode\":" +
                     fmtInt(exitCode) +
                     ","
                     "\"stdout\":\"" +
                     jsonEscape(stdoutStr) +
                     "\","
                     "\"stderr\":\"" +
                     jsonEscape(stderrStr) + "\"";
  if (!backupJobId.empty())
    body += ",\"backupJobId\":\"" + jsonEscape(backupJobId) + "\"";
  body += "}";
  httpRequest(
      url, "POST", body,
      {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}},
      allowSelfSigned, 15000);
}

static bool isSafeTrayDir(const std::wstring &trayDir) {
  return isSafeDirectoryNoReparse(trayDir);
}

static void enqueueTrayInboxItem(const std::wstring &inboxDir, uint64_t seq,
                                 const std::string &jsonPayload) {
  if (!isSafeTrayDir(inboxDir))
    return;
  std::wstring name = L"inbox-" + utf8ToWide(fmtUint64(GetTickCount64())) +
                      L"-" + utf8ToWide(fmtUint64(seq)) + L".json";
  std::wstring finalPath = joinPath(inboxDir, name);
  writeTextFileAtomic(finalPath, jsonPayload);
}

static void sendConsentResponseDual(const std::string &serverUrl,
                                    const std::string &token,
                                    const std::string &deviceId,
                                    const std::string &requestId,
                                    const std::string &decision,
                                    const std::string &autoReason,
                                    bool allowSelfSigned, WinHttpWsClient *ws) {
  if (requestId.empty())
    return;
  std::string body =
      "{\"type\":\"consent_response\",\"deviceId\":\"" + jsonEscape(deviceId) +
      "\",\"requestId\":\"" + jsonEscape(requestId) + "\",\"decision\":\"" +
      jsonEscape(decision == "approved" ? "approved" : "denied") + "\"";
  if (!autoReason.empty()) {
    body += ",\"autoReason\":\"" + jsonEscape(autoReason) + "\"";
  }
  body += "}";
  if (ws && ws->isConnected()) {
    ws->sendText(body);
    return;
  }
  httpRequest(
      serverUrl + "/api/agent/consent-response", "POST", body,
      {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}},
      allowSelfSigned, 10000);
}

static bool isWinTrayRunningInSession(DWORD sessId) {
  if (sessId == 0xFFFFFFFF)
    return false;
  HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (hSnap == INVALID_HANDLE_VALUE)
    return false;
  PROCESSENTRY32W pe{};
  pe.dwSize = sizeof(pe);
  bool found = false;
  if (Process32FirstW(hSnap, &pe)) {
    do {
      std::string exe = toLowerAscii(wideToUtf8(pe.szExeFile));
      // The QuickSupport UI is the same program as the session
      // (<svc>-QuickSupport.exe --qs-ui).
      if (exe == "vitrine-tray.exe" ||
          exe.find("vitrine-tray") != std::string::npos ||
          exe.find("-quicksupport") != std::string::npos) {
        DWORD pSess = 0;
        if (ProcessIdToSessionId(pe.th32ProcessID, &pSess) && pSess == sessId) {
          found = true;
          break;
        }
      }
    } while (Process32NextW(hSnap, &pe));
  }
  CloseHandle(hSnap);
  return found;
}

static uint64_t nextTraySeq(volatile LONG64 &seq) {
  return static_cast<uint64_t>(InterlockedIncrement64(&seq));
}

static bool applySddlDaclToPathWin(const std::wstring &path, const wchar_t *sddl) {
  if (path.empty() || !sddl) return false;
  PSECURITY_DESCRIPTOR psd = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &psd, nullptr) || !psd) {
    return false;
  }
  BOOL present = FALSE;
  BOOL defaulted = FALSE;
  PACL pDacl = nullptr;
  bool ok = false;
  if (GetSecurityDescriptorDacl(psd, &present, &pDacl, &defaulted) && present) {
    std::wstring mut(path);
    DWORD res = SetNamedSecurityInfoW(
        &mut[0], SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        nullptr, nullptr, pDacl, nullptr);
    ok = (res == ERROR_SUCCESS);
  }
  LocalFree(psd);
  return ok;
}

static void cleanupElevatedStagingDirWin(const std::wstring &stageDir) {
  if (stageDir.empty()) return;
  const wchar_t *ownerCleanupSddl = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";
  std::wstring stagedExe = joinPath(stageDir, L"VitrineAgent-QuickSupport.exe");
  applySddlDaclToPathWin(stageDir, ownerCleanupSddl);
  applySddlDaclToPathWin(stagedExe, ownerCleanupSddl);
  for (int i = 0; i < 10 && !DeleteFileW(stagedExe.c_str()); i++) {
    DWORD delErr = GetLastError();
    if (delErr == ERROR_FILE_NOT_FOUND || delErr == ERROR_ACCESS_DENIED) break;
    Sleep(500);
  }
  RemoveDirectoryW(stageDir.c_str());
}

static void sweepStaleElevateStagingDirsWin() {
  if (!isWinProcessElevated()) return;
  std::wstring progData = getEnvVar(L"ProgramData");
  if (progData.empty()) progData = L"C:\\ProgramData";
  if (!isSafeDirectoryNoReparse(progData)) return;
  FILETIME nowFt{};
  GetSystemTimeAsFileTime(&nowFt);
  ULARGE_INTEGER nowUl{};
  nowUl.LowPart = nowFt.dwLowDateTime;
  nowUl.HighPart = nowFt.dwHighDateTime;
  const uint64_t kFiveMin100Ns = 5ULL * 60ULL * 10000000ULL;

  std::wstring pat = joinPath(progData, L"VitrineQsElevate-*");
  WIN32_FIND_DATAW fd{};
  HANDLE hFind = FindFirstFileW(pat.c_str(), &fd);
  if (hFind == INVALID_HANDLE_VALUE) return;
  do {
    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
        (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
      ULARGE_INTEGER cUl{};
      cUl.LowPart = fd.ftLastWriteTime.dwLowDateTime;
      cUl.HighPart = fd.ftLastWriteTime.dwHighDateTime;
      if (nowUl.QuadPart > cUl.QuadPart + kFiveMin100Ns) {
        std::wstring d = joinPath(progData, fd.cFileName);
        std::wstring exe = joinPath(d, L"VitrineAgent-QuickSupport.exe");
        DeleteFileW(exe.c_str());
        RemoveDirectoryW(d.c_str());
      }
    }
  } while (FindNextFileW(hFind, &fd));
  FindClose(hFind);
}

static void handleRemoteConsentPrompt(const HardenedTrayPaths &trayPaths,
                                      const std::string &serverUrl,
                                      const std::string &token,
                                      const std::string &deviceId,
                                      bool allowSelfSigned, const JsonVal &pObj,
                                      volatile LONG64 &traySeq, WinHttpWsClient *ws) {
  std::string reqId = pObj.getStr("requestId");
  if (reqId.empty())
    return;
  bool skipLocked = pObj.getBool("skipWhenLocked", true);
  std::string timeoutAct =
      toLowerAscii(pObj.getStr("timeoutAction", "deny")) == "allow" ? "approved"
                                                                    : "denied";

  DWORD consoleSess = WTSGetActiveConsoleSessionId();
  std::string consoleUser;
  if (consoleSess != 0xFFFFFFFF) {
    LPWSTR pUser = nullptr;
    DWORD uBytes = 0;
    if (WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, consoleSess,
                                    WTSUserName, &pUser, &uBytes) &&
        pUser) {
      consoleUser = wideToUtf8(pUser);
      WTSFreeMemory(pUser);
    }
  }

  bool scrLocked = false;
  bool atLogin = false;
  detectWinSessionLockState(consoleUser, scrLocked, atLogin);
  if (skipLocked && (scrLocked || atLogin)) {
    sendConsentResponseDual(serverUrl, token, deviceId, reqId, "approved",
                            "login_screen_or_locked", allowSelfSigned, ws);
    return;
  }
  if (!isWinTrayRunningInSession(consoleSess)) {
    sendConsentResponseDual(serverUrl, token, deviceId, reqId, timeoutAct,
                            "tray_unavailable", allowSelfSigned, ws);
    return;
  }
  std::string wrap =
      "{\"type\":\"remote_consent_prompt\",\"payload\":" + serializeJson(pObj) +
      "}";
  enqueueTrayInboxItem(trayPaths.inboxDir, nextTraySeq(traySeq), wrap);
}

static void handleRemoteConsentDismiss(const HardenedTrayPaths &trayPaths,
                                       const JsonVal &pObj) {
  std::string reqId = sanitizeIdentifier(pObj.getStr("requestId"), "any", 64);
  if (!isSafeDirectoryNoReparse(trayPaths.inboxDir))
    return;
  std::wstring flagName = (reqId.empty() || reqId == "any")
                              ? std::wstring(L"consent-dismiss-any.flag")
                              : (L"consent-dismiss-" + utf8ToWide(reqId) + L".flag");
  writeTextFileAtomic(joinPath(trayPaths.inboxDir, flagName), "{\"dismissed\":true}");
}

static bool isSafeInboxFilename(const std::string &name) {
  if (name.rfind("inbox-", 0) != 0 || name.size() > 80)
    return false;
  for (char c : name) {
    unsigned char uc = static_cast<unsigned char>(c);
    if (!(std::isalnum(uc) || c == '-' || c == '.'))
      return false;
  }
  return name.find("..") == std::string::npos && name.size() > 5 &&
         name.compare(name.size() - 5, 5, ".json") == 0;
}

static std::string sanitizeChatFilenameWin(const std::string &raw) {
  std::string out;
  for (unsigned char c : raw) {
    if (c < 0x20 || c == '\\' || c == '/' || c == ':' || c == '*' ||
        c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
      out.push_back('_');
    } else {
      out.push_back(static_cast<char>(c));
    }
    if (out.size() >= 100) break;
  }
  while (!out.empty() && (out.back() == '.' || out.back() == ' ')) out.pop_back();
  if (out.empty() || out == "." || out == "..") return "attachment.bin";
  return out;
}

static std::string guessMimeFromFilenameWin(const std::string &name) {
  std::string lo = toLowerAscii(name);
  auto ends = [&](const char *ext) {
    size_t el = std::strlen(ext);
    return lo.size() >= el && lo.compare(lo.size() - el, el, ext) == 0;
  };
  if (ends(".png")) return "image/png";
  if (ends(".jpg") || ends(".jpeg")) return "image/jpeg";
  if (ends(".gif")) return "image/gif";
  if (ends(".webp")) return "image/webp";
  if (ends(".bmp")) return "image/bmp";
  if (ends(".pdf")) return "application/pdf";
  if (ends(".txt") || ends(".log")) return "text/plain";
  if (ends(".json")) return "application/json";
  if (ends(".zip")) return "application/zip";
  return "application/octet-stream";
}

static bool readRegularFileBytesBoundedWin(const std::wstring &path, std::string &outBytes, uint64_t maxBytes = 26ULL * 1024ULL * 1024ULL) {
  outBytes.clear();
  HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (h == INVALID_HANDLE_VALUE) return false;
  BY_HANDLE_FILE_INFORMATION bhfi{};
  LARGE_INTEGER sz{};
  if (!GetFileInformationByHandle(h, &bhfi) ||
      (bhfi.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
      !GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 ||
      static_cast<uint64_t>(sz.QuadPart) > maxBytes) {
    CloseHandle(h);
    return false;
  }
  outBytes.resize(static_cast<size_t>(sz.QuadPart));
  DWORD total = 0;
  while (total < static_cast<DWORD>(sz.QuadPart)) {
    DWORD got = 0;
    if (!ReadFile(h, &outBytes[total], static_cast<DWORD>(sz.QuadPart) - total, &got, nullptr) || got == 0) break;
    total += got;
  }
  CloseHandle(h);
  outBytes.resize(total);
  return total == static_cast<DWORD>(sz.QuadPart);
}

static std::string cacheChatAttachmentFromServerWin(
    const HardenedTrayPaths &trayPaths,
    const std::string &srv,
    const std::string &tok,
    const std::string &devId,
    bool allowSelfSigned,
    const JsonVal &attObj) {
  if (trayPaths.baseDir.empty() || !isSafeTrayDir(trayPaths.baseDir)) return "";
  std::string attId = sanitizeIdentifier(attObj.getStr("id"), "", 64);
  std::string attName = sanitizeChatFilenameWin(attObj.getStr("name", "attachment.bin"));
  std::string urlPath = attObj.getStr("url");
  if (urlPath.empty() && !attId.empty()) {
    urlPath = "/api/devices/" + urlEncodeAscii(devId) + "/chat/attachments/" + urlEncodeAscii(attId);
  }
  if (urlPath.rfind("/api/", 0) != 0 || urlPath.find("..") != std::string::npos || urlPath.find('\\') != std::string::npos) {
    return "";
  }
  std::wstring cacheDir = joinPath(trayPaths.baseDir, L"chat-cache");
  if (!ensureDirRecursive(cacheDir) || !isSafeTrayDir(cacheDir)) return "";
  if (!trayPaths.isQs) grantUsersReadExecAcl(cacheDir);

  std::string fileKey = (attId.empty() ? randomHexStr(6) : attId) + "_" + attName;
  std::wstring destPath = joinPath(cacheDir, utf8ToWide(fileKey));
  if (!fileExists(destPath)) {
    std::string fullUrl = srv;
    while (!fullUrl.empty() && fullUrl.back() == '/') fullUrl.pop_back();
    fullUrl += urlPath;
    std::string dlErr, actualSha;
    if (!httpStreamDownloadToFile(fullUrl, destPath, allowSelfSigned, dlErr, actualSha, nullptr,
                                  26u * 1024u * 1024u, 30000, {{"x-vitrine-agent-token", tok}})) {
      return "";
    }
    if (!trayPaths.isQs) grantUsersReadExecAcl(destPath);
  }
  return wideToUtf8(destPath);
}

static void appendChatHistoryEntryWin(const HardenedTrayPaths &trayPaths, const JsonVal &entry) {
  if (trayPaths.inboxDir.empty() || !isSafeTrayDir(trayPaths.inboxDir)) return;
  std::wstring histPath = joinPath(trayPaths.inboxDir, L"chat-history.json");
  JsonVal arr;
  std::string raw;
  if (readTrayIpcFileBounded(histPath, raw, 2 * 1024 * 1024)) {
    parseJson(raw, arr);
  }
  if (arr.type != JsonVal::J_ARR) {
    arr = JsonVal{};
    arr.type = JsonVal::J_ARR;
  }
  std::string eid = entry.getStr("id");
  if (!eid.empty()) {
    for (const auto &ex : arr.arrVal) {
      if (ex.type == JsonVal::J_OBJ && ex.getStr("id") == eid) return;
    }
  }
  arr.arrVal.push_back(entry);
  if (arr.arrVal.size() > 100) {
    arr.arrVal.erase(arr.arrVal.begin(), arr.arrVal.begin() + static_cast<ptrdiff_t>(arr.arrVal.size() - 100));
  }
  writeTextFileAtomic(histPath, serializeJson(arr));
  if (!trayPaths.isQs) grantUsersReadExecAcl(histPath);
}

static void writeTechTypingStateWin(const HardenedTrayPaths &trayPaths, bool active, const std::string &sender) {
  if (trayPaths.inboxDir.empty() || !isSafeTrayDir(trayPaths.inboxDir)) return;
  std::wstring typingPath = joinPath(trayPaths.inboxDir, L"tech-typing.json");
  int64_t nowMs = getCurrentUnixEpochSec() * 1000LL;
  int64_t expMs = active ? (nowMs + 5500LL) : 0LL;
  std::string json = "{\"active\":" + std::string(active ? "true" : "false") +
      ",\"sender\":\"" + jsonEscape(sender.empty() ? "IT Support" : sender) +
      "\",\"expiresAtMs\":" + fmtInt(expMs) + "}";
  writeTextFileAtomic(typingPath, json);
  if (!trayPaths.isQs) grantUsersReadExecAcl(typingPath);
}

static void deliverInboundChatMessageWin(
    const HardenedTrayPaths &trayPaths,
    volatile LONG64 &traySeq,
    const std::string &srv,
    const std::string &tok,
    const std::string &devId,
    bool allowSelfSigned,
    const JsonVal &chObj) {
  std::string msg = chObj.getStr("message");
  std::string sender = chObj.getStr("sender", "IT Support");
  std::string senderRole = chObj.getStr("senderRole", chObj.getStr("sender_role", "technician"));
  std::string cid = chObj.getStr("id");
  std::string createdAt = chObj.getStr("createdAt", chObj.getStr("created_at"));

  JsonVal attCopy;
  bool hasAtt = false;
  if (const JsonVal *av = chObj.get("attachment"); av && av->type == JsonVal::J_OBJ) {
    attCopy = *av;
    hasAtt = true;
    std::string localPath = cacheChatAttachmentFromServerWin(trayPaths, srv, tok, devId, allowSelfSigned, *av);
    if (!localPath.empty()) {
      JsonVal lpVal;
      lpVal.type = JsonVal::J_STR;
      lpVal.strVal = localPath;
      attCopy.setObj("localPath", std::move(lpVal));
    }
  }
  if (msg.empty() && !hasAtt) return;

  JsonVal histEntry;
  histEntry.type = JsonVal::J_OBJ;
  auto setStr = [&](JsonVal &obj, const char *k, const std::string &v) {
    JsonVal sv; sv.type = JsonVal::J_STR; sv.strVal = v; obj.setObj(k, std::move(sv));
  };
  setStr(histEntry, "type", "chat_message");
  if (!cid.empty()) setStr(histEntry, "id", cid);
  setStr(histEntry, "sender", sender);
  setStr(histEntry, "senderRole", senderRole);
  setStr(histEntry, "message", msg);
  if (!createdAt.empty()) setStr(histEntry, "createdAt", createdAt);
  if (hasAtt) histEntry.setObj("attachment", attCopy);

  appendChatHistoryEntryWin(trayPaths, histEntry);
  enqueueTrayInboxItem(trayPaths.inboxDir, nextTraySeq(traySeq), serializeJson(histEntry));
  // Clear technician typing indicator once a technician message lands
  if (senderRole == "technician") {
    writeTechTypingStateWin(trayPaths, false, sender);
  }
}

static HttpResponse postChatMultipartWin(
    const std::string &url,
    const std::string &token,
    const std::string &deviceId,
    const std::string &sender,
    const std::string &message,
    const std::string &attKind,
    const std::string &attName,
    const std::string &attMime,
    const std::string &attBytes,
    bool allowSelfSigned) {
  std::string boundary = "----VitrineChatBoundary" + randomHexStr(8);
  std::string body;
  body.reserve(attBytes.size() + 1024);
  auto addField = [&](const char *name, const std::string &val) {
    body += "--" + boundary + "\r\n";
    body += "Content-Disposition: form-data; name=\"" + std::string(name) + "\"\r\n\r\n";
    body += val + "\r\n";
  };
  addField("deviceId", deviceId);
  addField("sender", sender);
  addField("message", message);
  if (!attKind.empty()) addField("attachmentKind", attKind);

  body += "--" + boundary + "\r\n";
  body += "Content-Disposition: form-data; name=\"attachment\"; filename=\"" + sanitizeChatFilenameWin(attName) + "\"\r\n";
  body += "Content-Type: " + (attMime.empty() ? "application/octet-stream" : attMime) + "\r\n\r\n";
  body.append(attBytes);
  body += "\r\n--" + boundary + "--\r\n";

  return httpRequest(
      url, "POST", body,
      {{"Content-Type", "multipart/form-data; boundary=" + boundary}, {"x-vitrine-agent-token", token}},
      allowSelfSigned, 45000);
}

static void flushTrayOutbox(const HardenedTrayPaths &trayPaths,
                            const std::string &serverUrl,
                            const std::string &token,
                            const std::string &deviceId, bool allowSelfSigned,
                            WinHttpWsClient *ws = nullptr) {
  if (!isSafeTrayDir(trayPaths.outboxDir))
    return;
  const std::wstring &outboxDir = trayPaths.outboxDir;

  // 1. Live typing preview from end-user compose box
  std::wstring previewPath = joinPath(outboxDir, L"chat-typing-preview.json");
  if (fileExists(previewPath)) {
    std::string raw;
    bool readOk = readTrayIpcFileBounded(previewPath, raw, 65536);
    DeleteFileW(previewPath.c_str());
    JsonVal pj;
    if (readOk && parseJson(raw, pj) && pj.type == JsonVal::J_OBJ) {
      std::string sender = pj.getStr("sender", "Desktop User");
      std::string text = pj.getStr("text");
      bool active = pj.getBool("active", !text.empty());
      if (text.size() > 2000) text.resize(2000);
      std::string wsPayload = "{\"type\":\"chat_typing_preview\",\"deviceId\":\"" + jsonEscape(deviceId) +
          "\",\"sender\":\"" + jsonEscape(sender) +
          "\",\"text\":\"" + jsonEscape(text) +
          "\",\"active\":" + std::string(active ? "true" : "false") + "}";
      if (ws && ws->isConnected()) {
        ws->sendText(wsPayload);
      } else {
        httpRequest(serverUrl + "/api/agent/chat/typing", "POST", wsPayload,
                    {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}},
                    allowSelfSigned, 3000);
      }
    }
  }

  // 1b. Live chat window open/closed state from tray
  std::wstring winStatePath = joinPath(outboxDir, L"chat-window-state.json");
  if (fileExists(winStatePath)) {
    std::string rawWs;
    bool readWsOk = readTrayIpcFileBounded(winStatePath, rawWs, 4096);
    DeleteFileW(winStatePath.c_str());
    JsonVal wj;
    if (readWsOk && parseJson(rawWs, wj) && wj.type == JsonVal::J_OBJ) {
      bool isOpen = wj.getBool("open", false);
      std::string wsPayload = "{\"type\":\"chat_window_state\",\"deviceId\":\"" + jsonEscape(deviceId) +
          "\",\"open\":" + std::string(isOpen ? "true" : "false") + "}";
      if (ws && ws->isConnected()) {
        ws->sendText(wsPayload);
      } else {
        httpRequest(serverUrl + "/api/agent/chat/window-state", "POST", wsPayload,
                    {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}},
                    allowSelfSigned, 3000);
      }
    }
  }

  // 2. Outbound chat messages (legacy tray-outbox.json + chat-outbox-*.json with optional attachment)
  std::vector<std::wstring> chatOutboxFiles;
  std::wstring outboxPath = joinPath(outboxDir, L"tray-outbox.json");
  if (fileExists(outboxPath)) chatOutboxFiles.push_back(outboxPath);
  {
    WIN32_FIND_DATAW cfd{};
    HANDLE hC = FindFirstFileW(joinPath(outboxDir, L"chat-outbox-*.json").c_str(), &cfd);
    if (hC != INVALID_HANDLE_VALUE) {
      std::vector<std::wstring> dyn;
      do {
        if (!(cfd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
          dyn.push_back(joinPath(outboxDir, cfd.cFileName));
        }
      } while (FindNextFileW(hC, &cfd));
      FindClose(hC);
      std::sort(dyn.begin(), dyn.end());
      chatOutboxFiles.insert(chatOutboxFiles.end(), dyn.begin(), dyn.end());
    }
  }

  for (const auto &cfp : chatOutboxFiles) {
    std::string raw;
    bool readOk = readTrayIpcFileBounded(cfp, raw, 262144);
    DeleteFileW(cfp.c_str());
    JsonVal j;
    if (!readOk || !parseJson(raw, j) || j.type != JsonVal::J_OBJ) continue;
    std::string msg = j.getStr("message");
    std::string sender = j.getStr("sender", "Desktop User");
    std::string attPathUtf8 = j.getStr("attachmentPath");
    std::string attName = j.getStr("attachmentName");
    std::string attMime = j.getStr("attachmentMime");
    std::string attKind = j.getStr("attachmentKind", "file");
    bool delAfter = j.getBool("deleteAttachmentAfterSend", false);
    if (msg.empty() && attPathUtf8.empty()) continue;

    std::string attBytes;
    bool hasAtt = false;
    std::wstring wAttPath;
    if (!attPathUtf8.empty()) {
      wAttPath = utf8ToWide(attPathUtf8);
      if (readRegularFileBytesBoundedWin(wAttPath, attBytes)) {
        hasAtt = true;
        if (attName.empty()) {
          size_t sp = attPathUtf8.find_last_of("\\/");
          attName = (sp == std::string::npos) ? attPathUtf8 : attPathUtf8.substr(sp + 1);
        }
        attName = sanitizeChatFilenameWin(attName);
        if (attMime.empty()) attMime = guessMimeFromFilenameWin(attName);
      }
    }

    HttpResponse hr{};
    if (hasAtt) {
      hr = postChatMultipartWin(serverUrl + "/api/agent/chat", token, deviceId, sender, msg,
                                attKind, attName, attMime, attBytes, allowSelfSigned);
    } else {
      std::string body = "{\"deviceId\":\"" + jsonEscape(deviceId) +
          "\",\"sender\":\"" + jsonEscape(sender) +
          "\",\"message\":\"" + jsonEscape(msg) + "\"}";
      hr = httpRequest(serverUrl + "/api/agent/chat", "POST", body,
                       {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}},
                       allowSelfSigned, 10000);
    }

    std::string cachedLocalPath;
    if (hasAtt) {
      std::wstring cacheDir = joinPath(trayPaths.baseDir, L"chat-cache");
      if (ensureDirRecursive(cacheDir) && isSafeTrayDir(cacheDir)) {
        if (!trayPaths.isQs) grantUsersReadExecAcl(cacheDir);
        std::wstring dst = joinPath(cacheDir, utf8ToWide(randomHexStr(4) + "_" + attName));
        if (writeBytesFile(dst, attBytes.data(), attBytes.size())) {
          if (!trayPaths.isQs) grantUsersReadExecAcl(dst);
          cachedLocalPath = wideToUtf8(dst);
        }
      }
      if (delAfter && !wAttPath.empty()) {
        DeleteFileW(wAttPath.c_str());
      }
    }

    std::string msgId = "local-" + randomHexStr(4);
    JsonVal respJ;
    if (hr.statusCode >= 200 && hr.statusCode < 300 && parseJson(hr.body, respJ)) {
      std::string sid = respJ.getStr("id");
      if (!sid.empty()) msgId = sid;
    } else if (!hasAtt && ws && ws->isConnected()) {
      ws->sendText("{\"type\":\"chat\",\"sender\":\"" + jsonEscape(sender) +
                   "\",\"message\":\"" + jsonEscape(msg) + "\"}");
    }

    // Record sent end-user message in local chat-history.json
    JsonVal histEntry;
    histEntry.type = JsonVal::J_OBJ;
    auto setS = [&](JsonVal &o, const char *k, const std::string &v) {
      JsonVal sv; sv.type = JsonVal::J_STR; sv.strVal = v; o.setObj(k, std::move(sv));
    };
    setS(histEntry, "type", "chat_message");
    setS(histEntry, "id", msgId);
    setS(histEntry, "sender", sender);
    setS(histEntry, "senderRole", "end_user");
    setS(histEntry, "message", msg);
    if (hasAtt) {
      JsonVal attJ;
      attJ.type = JsonVal::J_OBJ;
      setS(attJ, "name", attName);
      setS(attJ, "mime", attMime);
      setS(attJ, "kind", attKind);
      if (!cachedLocalPath.empty()) setS(attJ, "localPath", cachedLocalPath);
      JsonVal szV; szV.type = JsonVal::J_NUM; szV.numVal = static_cast<double>(attBytes.size());
      attJ.setObj("size", std::move(szV));
      histEntry.setObj("attachment", std::move(attJ));
    }
    appendChatHistoryEntryWin(trayPaths, histEntry);
  }

  std::wstring ackPath = joinPath(outboxDir, L"banner-ack-outbox.json");
  if (fileExists(ackPath)) {
    std::string raw;
    bool readOk = readTrayIpcFileBounded(ackPath, raw);
    DeleteFileW(ackPath.c_str());
    JsonVal bj;
    if (readOk && parseJson(raw, bj) && bj.type == JsonVal::J_OBJ) {
      JsonVal devVal;
      devVal.type = JsonVal::J_STR;
      devVal.strVal = deviceId;
      bj.setObj("deviceId", std::move(devVal));
      httpRequest(serverUrl + "/api/agent/banner-ack", "POST",
                  serializeJson(bj),
                  {{"Content-Type", "application/json"},
                   {"x-vitrine-agent-token", token}},
                  allowSelfSigned, 10000);
    }
  }

  WIN32_FIND_DATAW fd{};
  std::wstring globPat = joinPath(outboxDir, L"consent-ack-*.json");
  HANDLE hFind = FindFirstFileW(globPat.c_str(), &fd);
  if (hFind != INVALID_HANDLE_VALUE) {
    DWORD consoleSess = WTSGetActiveConsoleSessionId();
    bool sessionReady =
        (consoleSess != 0xFFFFFFFF) && isWinTrayRunningInSession(consoleSess);
    do {
      if (fd.dwFileAttributes &
          (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
        continue;
      std::wstring fp = joinPath(outboxDir, fd.cFileName);
      std::string raw;
      bool readOk = readTrayIpcFileBounded(fp, raw);
      DeleteFileW(fp.c_str());
      if (!sessionReady || !readOk)
        continue;
      JsonVal cj;
      if (parseJson(raw, cj) && cj.type == JsonVal::J_OBJ) {
        std::string reqId = cj.getStr("requestId");
        std::string dec = cj.getStr("decision");
        std::string autoR = cj.getStr("autoReason");
        if (!reqId.empty() && (dec == "approved" || dec == "denied")) {
          sendConsentResponseDual(serverUrl, token, deviceId, reqId, dec, autoR,
                                  allowSelfSigned, ws);
        }
      }
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
  }

  // Delete consumed inbox files acknowledged by tray via outbox\ack-*
  WIN32_FIND_DATAW afd{};
  HANDLE hAckFind =
      FindFirstFileW(joinPath(outboxDir, L"ack-inbox-*").c_str(), &afd);
  if (hAckFind != INVALID_HANDLE_VALUE) {
    do {
      if (afd.dwFileAttributes &
          (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
        continue;
      std::wstring afp = joinPath(outboxDir, afd.cFileName);
      std::string raw;
      bool ok = readTrayIpcFileBounded(afp, raw, 4096);
      DeleteFileW(afp.c_str());
      JsonVal aj;
      if (ok && parseJson(raw, aj) && aj.type == JsonVal::J_OBJ) {
        std::string fname = aj.getStr("file");
        if (isSafeInboxFilename(fname) && isSafeTrayDir(trayPaths.inboxDir)) {
          DeleteFileW(joinPath(trayPaths.inboxDir, utf8ToWide(fname)).c_str());
        }
      }
    } while (FindNextFileW(hAckFind, &afd));
    FindClose(hAckFind);
  }

  // Sweep stale inbox files older than 300s
  if (isSafeTrayDir(trayPaths.inboxDir)) {
    FILETIME ftNow{};
    GetSystemTimeAsFileTime(&ftNow);
    ULARGE_INTEGER uiNow{};
    uiNow.LowPart = ftNow.dwLowDateTime;
    uiNow.HighPart = ftNow.dwHighDateTime;
    WIN32_FIND_DATAW ifd{};
    HANDLE hIn = FindFirstFileW(
        joinPath(trayPaths.inboxDir, L"inbox-*.json").c_str(), &ifd);
    if (hIn != INVALID_HANDLE_VALUE) {
      do {
        if (ifd.dwFileAttributes &
            (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
          continue;
        ULARGE_INTEGER uiWrite{};
        uiWrite.LowPart = ifd.ftLastWriteTime.dwLowDateTime;
        uiWrite.HighPart = ifd.ftLastWriteTime.dwHighDateTime;
        if (uiNow.QuadPart > uiWrite.QuadPart &&
            (uiNow.QuadPart - uiWrite.QuadPart) > 300ULL * 10000000ULL) {
          DeleteFileW(joinPath(trayPaths.inboxDir, ifd.cFileName).c_str());
        }
      } while (FindNextFileW(hIn, &ifd));
      FindClose(hIn);
    }
  }
}

static void writeAgentStatusFile(const std::wstring &inboxDir, bool online,
                                 int64_t lastOkEpoch, int64_t lastAttemptEpoch,
                                 int64_t intervalSec, int httpStatus) {
  if (!isSafeTrayDir(inboxDir))
    return;
  std::string body = "{\"online\":" + std::string(online ? "true" : "false") +
                     ",\"lastCheckinEpoch\":" + fmtInt(lastOkEpoch) +
                     ",\"lastAttemptEpoch\":" + fmtInt(lastAttemptEpoch) +
                     ",\"intervalSec\":" + fmtInt(intervalSec) +
                     ",\"httpStatus\":" + fmtInt(httpStatus) + "}";
  writeTextFileAtomic(joinPath(inboxDir, L"agent-status.json"), body);
}

static std::string buildWsUrlWin(const std::string &srvUrl,
                                 const std::string &devId) {
  std::string base = srvUrl;
  while (!base.empty() && base.back() == '/')
    base.pop_back();
  std::string wsBase;
  if (base.rfind("https://", 0) == 0)
    wsBase = "wss://" + base.substr(8);
  else if (base.rfind("http://", 0) == 0)
    wsBase = "ws://" + base.substr(7);
  else
    wsBase = "wss://" + base;
  return wsBase + "/ws/agent?deviceId=" + devId + "&variant=windows-native";
}

static bool hasSeenOrAddTaskId(std::vector<std::string> &cache,
                               const std::string &id) {
  if (id.empty())
    return false;
  for (const auto &s : cache) {
    if (s == id)
      return true;
  }
  cache.push_back(id);
  if (cache.size() > 128)
    cache.erase(cache.begin());
  return false;
}

static void
sendTaskResultDual(const std::string &serverUrl, const std::string &token,
                   const std::string &deviceId, const std::string &taskId,
                   int exitCode, const std::string &stdoutStr,
                   const std::string &stderrStr, const std::string &backupJobId,
                   bool allowSelfSigned, WinHttpWsClient *ws) {
  if (ws && ws->isConnected()) {
    std::string body = "{\"type\":\"task_result\",\"taskId\":\"" +
                       jsonEscape(taskId) +
                       "\","
                       "\"deviceId\":\"" +
                       jsonEscape(deviceId) +
                       "\","
                       "\"exitCode\":" +
                       fmtInt(exitCode) +
                       ","
                       "\"stdout\":\"" +
                       jsonEscape(stdoutStr) +
                       "\","
                       "\"stderr\":\"" +
                       jsonEscape(stderrStr) + "\"";
    if (!backupJobId.empty())
      body += ",\"backupJobId\":\"" + jsonEscape(backupJobId) + "\"";
    body += "}";
    if (ws->sendText(body))
      return;
  }
  postTaskResult(serverUrl, token, deviceId, taskId, exitCode, stdoutStr,
                 stderrStr, backupJobId, allowSelfSigned);
}

static void secureZeroString(std::string &s) {
  if (!s.empty()) {
    SecureZeroMemory(&s[0], s.size());
    s.clear();
  }
}

static void secureZeroWString(std::wstring &s) {
  if (!s.empty()) {
    SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
    s.clear();
  }
}

static std::string sanitizePackageId(const std::string &raw,
                                     size_t maxLen = 128) {
  std::string out;
  for (char c : raw) {
    unsigned char uc = static_cast<unsigned char>(c);
    if (std::isalnum(uc) || c == '.' || c == '_' || c == '+' || c == '-') {
      out.push_back(c);
      if (out.size() >= maxLen)
        break;
    }
  }
  if (out.empty() || out[0] == '-' || out[0] == '.' || out.back() == '.' ||
      out.find("..") != std::string::npos) {
    return "";
  }
  return out;
}

static ExecResult runWindowsScriptObject(const std::wstring &selfDir,
                                         const std::string &safeTaskId,
                                         const JsonVal &pObj,
                                         const std::string &body) {
  (void)safeTaskId;
  std::string lang = pObj.getStr("language");
  std::string sh = pObj.getStr("shell");
  std::string runAs = toLowerAscii(trimAscii(pObj.getStr("runAs", "system")));
  bool isPy = (sh == "python" || lang == "python");
  bool isCmd =
      (sh == "cmd" || lang == "cmd" || sh == "batch" || lang == "batch");

  DWORD curSess = 0;
  if (!ProcessIdToSessionId(GetCurrentProcessId(), &curSess)) {
    curSess = 0;
  }
  bool needUserToken =
      (runAs == "user" && (isWinProcessElevated() || curSess == 0));

  HANDLE hUserTok = nullptr;
  std::wstring userCwd;
  void *pUserEnv = nullptr;
  std::wstring userSidStr;
  std::vector<std::pair<std::wstring, std::wstring>> envOverrides;
  std::wstring stagedTmpFile;

  struct ScopedUserExecCtx {
    HANDLE &hTok;
    void *&pEnv;
    std::vector<std::pair<std::wstring, std::wstring>> &envOvr;
    std::wstring &tmpPath;
    ~ScopedUserExecCtx() {
      for (auto &kv : envOvr)
        secureZeroWString(kv.second);
      if (!tmpPath.empty())
        DeleteFileW(tmpPath.c_str());
      destroyUserEnvBlock(pEnv);
      pEnv = nullptr;
      if (hTok) {
        CloseHandle(hTok);
        hTok = nullptr;
      }
    }
  } ctx{hUserTok, pUserEnv, envOverrides, stagedTmpFile};

  if (needUserToken) {
    if (!acquireActiveConsoleUserPrimaryToken(hUserTok, userCwd, pUserEnv,
                                              userSidStr) ||
        userSidStr.empty() || !isSafeWinSidString(userSidStr) ||
        _wcsicmp(userSidStr.c_str(), L"S-1-5-18") == 0) {
      ExecResult fail{};
      fail.launched = false;
      fail.exitCode = ERROR_ACCESS_DENIED;
      fail.output = "No active non-elevated desktop user session available for "
                    "runAs=user";
      return fail;
    }
  }

  std::wstring workDir =
      joinPath(selfDir, needUserToken ? L"work-user" : L"work");
  if (!ensureDirRecursive(workDir)) {
    ExecResult fail{};
    fail.launched = false;
    fail.exitCode = ERROR_ACCESS_DENIED;
    fail.output = "Failed to prepare work directory";
    return fail;
  }
  if (!isSafeDirectoryNoReparse(workDir) ||
      (needUserToken
           ? !grantUserSidReadExecAcl(workDir, userSidStr)
           : (isWinProcessElevated() && !hardenAdminOnlyAcl(workDir)))) {
    ExecResult fail{};
    fail.launched = false;
    fail.exitCode = ERROR_ACCESS_DENIED;
    fail.output = "Work directory security verification failed";
    return fail;
  }

  uint8_t rnd[16]{};
  if (BCryptGenRandom(nullptr, rnd, sizeof(rnd),
                      BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
    ExecResult fail{};
    fail.launched = false;
    fail.exitCode = ERROR_GEN_FAILURE;
    fail.output = "CSPRNG failure staging task script";
    return fail;
  }
  char rndHex[33]{};
  for (size_t i = 0; i < sizeof(rnd); ++i) {
    std::snprintf(rndHex + i * 2, 3, "%02x", static_cast<unsigned int>(rnd[i]));
  }
  std::wstring tmpFile =
      joinPath(workDir, L"vt-" + utf8ToWide(std::string(rndHex)) +
                            (isPy    ? L".py"
                             : isCmd ? L".bat"
                                     : L".ps1"));

  if (const JsonVal *envObj = pObj.get("env")) {
    if (envObj->type == JsonVal::J_OBJ) {
      for (const auto &kv : envObj->objVal) {
        if (kv.first.empty() || kv.first.size() > 128)
          continue;
        bool validName =
            ((kv.first[0] >= 'a' && kv.first[0] <= 'z') ||
             (kv.first[0] >= 'A' && kv.first[0] <= 'Z') || kv.first[0] == '_');
        for (size_t i = 1; i < kv.first.size() && validName; ++i) {
          char c = kv.first[i];
          if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '_')) {
            validName = false;
          }
        }
        if (!validName || isBlockedWinTaskEnvVar(kv.first))
          continue;
        if (kv.second.type == JsonVal::J_STR) {
          envOverrides.emplace_back(utf8ToWide(kv.first),
                                    utf8ToWide(kv.second.strVal));
        } else if (kv.second.type == JsonVal::J_NUM) {
          envOverrides.emplace_back(utf8ToWide(kv.first),
                                    utf8ToWide(fmtDouble(kv.second.numVal)));
        } else if (kv.second.type == JsonVal::J_BOOL) {
          envOverrides.emplace_back(utf8ToWide(kv.first),
                                    kv.second.boolVal ? L"1" : L"0");
        }
      }
    }
  }

  std::string filePayload = (!isPy && !isCmd &&
                             (body.size() < 3 ||
                              static_cast<unsigned char>(body[0]) != 0xEF ||
                              static_cast<unsigned char>(body[1]) != 0xBB ||
                              static_cast<unsigned char>(body[2]) != 0xBF))
      ? (std::string("\xEF\xBB\xBF") + body)
      : body;
  if (!writeTextFileExclusive(tmpFile, filePayload)) {
    ExecResult fail{};
    fail.launched = false;
    fail.exitCode = ERROR_ACCESS_DENIED;
    fail.output = "Failed staging task script";
    return fail;
  }
  stagedTmpFile = tmpFile;

  int64_t rawTmoMs = pObj.getInt("timeoutMs", 0);
  if (rawTmoMs <= 0)
    rawTmoMs = pObj.getInt("timeoutSec", 180) * 1000;
  DWORD tOutMs = static_cast<DWORD>(
      std::max<int64_t>(2000, std::min<int64_t>(3600000, rawTmoMs)));

  auto execScriptCmd = [&](const std::wstring &cmdLine) -> ExecResult {
    if (needUserToken) {
      std::wstring safeCwd =
          (!userCwd.empty() && isSafeDirectoryNoReparse(userCwd)) ? userCwd
                                                                  : L"";
      return runProcessAsUserCapture(hUserTok, userSidStr, pUserEnv, safeCwd,
                                     cmdLine, tOutMs, envOverrides);
    }
    return runProcessCapture(cmdLine, true, tOutMs, L"", envOverrides);
  };

  ExecResult er{};
  if (isPy) {
    auto buildPyCmd = [&](const wchar_t *exeName,
                          const wchar_t *extraArg) -> std::wstring {
      std::wstring exe = exeName;
      if (needUserToken) {
        std::wstring resolved = resolveExeInEnvBlockPath(pUserEnv, exeName);
        if (!resolved.empty()) {
          exe = L"\"" + resolved + L"\"";
        } else if (_wcsicmp(exeName, L"py.exe") == 0) {
          wchar_t winDir[MAX_PATH]{};
          UINT wLen = GetWindowsDirectoryW(winDir, MAX_PATH);
          if (wLen > 0 && wLen < MAX_PATH) {
            std::wstring pyLauncher =
                joinPath(std::wstring(winDir, wLen), L"py.exe");
            if (fileExists(pyLauncher))
              exe = L"\"" + pyLauncher + L"\"";
          }
        }
      }
      return exe +
             (extraArg && *extraArg ? (std::wstring(L" ") + extraArg) : L"") +
             L" \"" + tmpFile + L"\"";
    };
    er = execScriptCmd(buildPyCmd(L"python.exe", L""));
    if (!er.launched)
      er = execScriptCmd(buildPyCmd(L"python3.exe", L""));
    if (!er.launched)
      er = execScriptCmd(buildPyCmd(L"py.exe", L"-3"));
  } else if (isCmd) {
    std::wstring cmdExe = getSystemBinaryPath(L"cmd.exe");
    if (cmdExe.empty())
      cmdExe = L"cmd.exe";
    er = execScriptCmd(L"\"" + cmdExe + L"\" /d /c \"\"" + tmpFile + L"\"\"");
  } else {
    std::wstring psExe =
        getSystemBinaryPath(L"WindowsPowerShell\\v1.0\\powershell.exe");
    if (psExe.empty() || !fileExists(psExe))
      psExe = L"powershell.exe";

    std::string execPol = pObj.getStr("executionPolicy");
    bool allowExplicitBypass = execPol.size() == 6 && execPol[0] == 'B' &&
                               execPol[1] == 'y' && execPol[2] == 'p' &&
                               execPol[3] == 'a' && execPol[4] == 's' &&
                               execPol[5] == 's';
    std::wstring wExecPol = L"RemoteSigned";
    if (execPol == "AllSigned" || execPol == "RemoteSigned" ||
        execPol == "Unrestricted" || execPol == "Default" ||
        allowExplicitBypass) {
      wExecPol = utf8ToWide(execPol);
    }
    std::wstring cmd = L"\"" + psExe +
                       L"\" -NoProfile -NonInteractive -ExecutionPolicy " +
                       wExecPol + L" -File \"" + tmpFile + L"\"";
    er = execScriptCmd(cmd);
  }
  return er;
}

static bool computeSha256HexWin(const std::string &data, std::string &outHex) {
  BCRYPT_ALG_HANDLE hAlg = nullptr;
  BCRYPT_HASH_HANDLE hHash = nullptr;
  BYTE hash[32]{};
  bool hashOk = false;
  if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) ==
      0) {
    if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
      if (BCryptHashData(
              hHash, reinterpret_cast<PUCHAR>(const_cast<char *>(data.data())),
              static_cast<ULONG>(data.size()), 0) == 0 &&
          BCryptFinishHash(hHash, hash, sizeof(hash), 0) == 0) {
        hashOk = true;
      }
      BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
  }
  if (!hashOk)
    return false;
  char hex[65]{};
  for (int i = 0; i < 32; i++)
    std::snprintf(hex + i * 2, 3, "%02x", hash[i]);
  outHex = hex;
  return true;
}

static std::wstring normalizeQsDirArgWin(const std::wstring &raw) {
  std::wstring out = raw;
  while (out.size() > 3 && (out.back() == L'\\' || out.back() == L'/')) {
    out.pop_back();
  }
  return out;
}

static bool isRegularNonReparseFileWin(const std::wstring &filePath) {
  DWORD attr = GetFileAttributesW(filePath.c_str());
  if (attr == INVALID_FILE_ATTRIBUTES)
    return false;
  return (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ==
         0;
}

static bool isValidSafeQsDirPathWin(const std::wstring &dir) {
  if (dir.empty() || dir.size() >= MAX_PATH)
    return false;
  for (wchar_t ch : dir) {
    if (ch == L'"' || ch < 0x20 || ch == L'|' || ch == L'<' || ch == L'>' ||
        ch == L'*' || ch == L'?') {
      return false;
    }
  }
  if (dir.rfind(L"\\\\", 0) == 0)
    return false;
  if (dir.find(L"..") != std::wstring::npos)
    return false;
  if (dir.size() < 3 || dir[1] != L':' || (dir[2] != L'\\' && dir[2] != L'/'))
    return false;
  return isSafeDirectoryNoReparse(dir);
}

static bool pathsEqualInsensitiveWin(const std::wstring &a,
                                     const std::wstring &b) {
  std::wstring na = normalizeQsDirArgWin(a);
  std::wstring nb = normalizeQsDirArgWin(b);
  return _wcsicmp(na.c_str(), nb.c_str()) == 0;
}

static bool computeFileSha256HexNoReparseWin(const std::wstring &filePath,
                                             std::string &outHex) {
  DWORD attr = GetFileAttributesW(filePath.c_str());
  if (attr == INVALID_FILE_ATTRIBUTES ||
      (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    return false;
  }
  HANDLE hf = CreateFileW(
      filePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (hf == INVALID_HANDLE_VALUE)
    return false;
  BY_HANDLE_FILE_INFORMATION bhfi{};
  if (!GetFileInformationByHandle(hf, &bhfi) ||
      (bhfi.dwFileAttributes &
       (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    CloseHandle(hf);
    return false;
  }
  BCRYPT_ALG_HANDLE hAlg = nullptr;
  BCRYPT_HASH_HANDLE hHash = nullptr;
  BYTE hash[32]{};
  bool ok = false;
  if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) ==
      0) {
    if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
      std::vector<uint8_t> buf(65536);
      DWORD got = 0;
      bool readOk = true;
      for (;;) {
        if (!ReadFile(hf, buf.data(), static_cast<DWORD>(buf.size()), &got,
                      nullptr)) {
          readOk = false;
          break;
        }
        if (got == 0)
          break;
        if (BCryptHashData(hHash, buf.data(), got, 0) != 0) {
          readOk = false;
          break;
        }
      }
      if (readOk && BCryptFinishHash(hHash, hash, sizeof(hash), 0) == 0)
        ok = true;
      BCryptDestroyHash(hHash);
    }
    BCryptCloseAlgorithmProvider(hAlg, 0);
  }
  CloseHandle(hf);
  if (!ok)
    return false;
  char hex[65]{};
  for (int i = 0; i < 32; i++)
    std::snprintf(hex + i * 2, 3, "%02x", hash[i]);
  outHex = hex;
  return true;
}

static void pinUpdateSigningKeyIfUnsetWin(const std::wstring &selfDir,
                                          const std::string &pubB64Raw) {
  std::string pubB64 = trimAscii(pubB64Raw);
  if (pubB64.empty() || !isSafeDirectoryNoReparse(selfDir))
    return;
  std::vector<uint8_t> pubDecoded;
  if (!vitrine::ed25519::base64DecodeBytes(pubB64, pubDecoded) ||
      pubDecoded.size() != 32)
    return;
  std::wstring pinPath = joinPath(selfDir, L"update-signing-key");
  DWORD attr = GetFileAttributesW(pinPath.c_str());
  if (attr != INVALID_FILE_ATTRIBUTES &&
      (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
    return;
  if (fileExists(pinPath) && !trimAscii(readTextFile(pinPath)).empty()) {
    return; // Trust-on-first-use: keep already-pinned server signing key
  }
  if (isWinProcessElevated()) {
    writeAdminOnlyTextFileAtomic(pinPath, pubB64);
  } else {
    writeTextFileAtomic(pinPath, pubB64);
  }
}

static bool stageAndVerifyWinOtaBinary(
    const std::string &srvUrl, const std::string &tok,
    const std::string &relOrUrl, const std::string &expectedSha256,
    const std::wstring &destTempPath, bool allowSelfSigned, bool requireSigned,
    bool checkRevocation, const std::string &targetVersion,
    const std::string &expectedEd25519SigB64, const std::string &pinnedPubB64,
    std::string &outErr) {
  std::string pathPart =
      relOrUrl.empty() ? "/api/agent/ota-binary/windows" : relOrUrl;
  std::string pathLow = toLowerAscii(pathPart);
  if (pathPart.rfind("/api/agent/ota-binary/", 0) != 0 ||
      pathPart.find("..") != std::string::npos ||
      pathLow.find("%2e") != std::string::npos ||
      pathPart.find('\\') != std::string::npos ||
      pathPart.find('\r') != std::string::npos ||
      pathPart.find('\n') != std::string::npos ||
      pathPart.find('\0') != std::string::npos) {
    outErr = "Disallowed OTA binary URL path";
    return false;
  }
  HttpResponse res =
      httpRequest(srvUrl + pathPart, "GET", "",
                  {{"x-vitrine-agent-token", tok}}, allowSelfSigned, 45000);
  if (res.statusCode < 200 || res.statusCode >= 300 || res.body.size() < 4096) {
    outErr = "OTA download failed (HTTP " + fmtInt(res.statusCode) + ")";
    return false;
  }
  if (expectedSha256.size() != 64) {
    outErr = "OTA SHA-256 checksum is required for fail-closed verification";
    return false;
  }
  std::string actualHex;
  if (!computeSha256HexWin(res.body, actualHex) ||
      toLowerAscii(actualHex) != toLowerAscii(expectedSha256)) {
    outErr = "OTA SHA-256 verification failed";
    return false;
  }
  if (!pinnedPubB64.empty()) {
    std::string cleanSig = trimAscii(expectedEd25519SigB64);
    if (cleanSig.empty()) {
      outErr = "OTA Ed25519 signature missing despite pinned server key";
      return false;
    }
    std::string signedMsg = vitrine::ed25519::buildOtaSignedMessage(
        actualHex, targetVersion, requireSigned);
    if (!vitrine::ed25519::verifyEd25519Base64(pinnedPubB64, cleanSig,
                                               signedMsg)) {
      outErr = "OTA Ed25519 signature verification failed";
      return false;
    }
  }
  HANDLE hf = CreateFileW(destTempPath.c_str(), GENERIC_WRITE, 0, nullptr,
                          CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (hf == INVALID_HANDLE_VALUE) {
    outErr = "Failed creating temp OTA file";
    return false;
  }
  DWORD wr = 0;
  BOOL wrote = WriteFile(hf, res.body.data(),
                         static_cast<DWORD>(res.body.size()), &wr, nullptr);
  CloseHandle(hf);
  if (!wrote || wr != res.body.size()) {
    DeleteFileW(destTempPath.c_str());
    outErr = "Short write";
    return false;
  }
  if (requireSigned) {
    std::string sigMsg;
    if (!verifyAuthenticodeSignature(destTempPath, sigMsg, checkRevocation)) {
      DeleteFileW(destTempPath.c_str());
      outErr = "OTA Authenticode verification failed: " + sigMsg;
      return false;
    }
  }
  return true;
}

static void triggerWindowsServiceRestart(const std::string &svcName) {
  std::wstring fullSvc = utf8ToWide(svcName) + L"-Companion";
  std::wstring psExe =
      getSystemBinaryPath(L"WindowsPowerShell\\v1.0\\powershell.exe");
  if (psExe.empty() || !fileExists(psExe))
    psExe = L"powershell.exe";
  std::wstring scExe = getSystemBinaryPath(L"sc.exe");
  if (scExe.empty())
    scExe = L"sc.exe";
  std::wstring pingExe = getSystemBinaryPath(L"ping.exe");
  if (pingExe.empty())
    pingExe = L"ping.exe";

  std::wstring restartCmd = L"\"" + psExe +
                            L"\" -NoProfile -NonInteractive -Command \""
                            L"& '" +
                            scExe + L"' stop '" + fullSvc +
                            L"' | Out-Null; "
                            L"for($i=0;$i -lt 15;$i++){ "
                            L"$q = (& '" +
                            scExe + L"' query '" + fullSvc +
                            L"' 2>&1 | Out-String); "
                            L"if($q -match 'STOPPED'){ break }; "
                            L"& '" +
                            pingExe +
                            L"' -n 2 127.0.0.1 | Out-Null }; "
                            L"& '" +
                            scExe + L"' start '" + fullSvc + L"'\"";
  runProcessCapture(restartCmd, false, 1000);
}

static void performWindowsOtaRollback(const std::wstring &selfDir,
                                      const std::string &svcName,
                                      const std::string &reason) {
  wchar_t exeBuf[MAX_PATH]{};
  DWORD len = GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
  if (len == 0 || len >= MAX_PATH)
    return;
  std::wstring curExe(exeBuf, len);
  std::wstring prevExe = curExe + L".ota.prev";
  std::wstring badExe = curExe + L".ota.failed";
  std::wstring trayExe = joinPath(selfDir, L"vitrine-tray.exe");
  std::wstring trayPrev = trayExe + L".ota.prev";
  std::wstring pendingPath = joinPath(selfDir, L"ota-pending.json");
  std::wstring reportPath = joinPath(selfDir, L"ota-rollback-report.json");

  if (!fileExists(prevExe)) {
    DeleteFileW(pendingPath.c_str());
    return;
  }

  DeleteFileW(badExe.c_str());
  if (MoveFileExW(curExe.c_str(), badExe.c_str(), MOVEFILE_REPLACE_EXISTING)) {
    if (!MoveFileExW(prevExe.c_str(), curExe.c_str(),
                     MOVEFILE_REPLACE_EXISTING)) {
      MoveFileExW(badExe.c_str(), curExe.c_str(), MOVEFILE_REPLACE_EXISTING);
      return;
    }
    DeleteFileW(badExe.c_str());
  }

  if (fileExists(trayPrev)) {
    killProcessesByExeName(L"vitrine-tray.exe");
    Sleep(350);
    MoveFileExW(trayPrev.c_str(), trayExe.c_str(), MOVEFILE_REPLACE_EXISTING);
    launchProcessInActiveConsoleSession(trayExe);
  }

  writeTextFileAtomic(reportPath, "{\"status\":\"rolled_back\",\"reason\":\"" +
                                      jsonEscape(reason) + "\"}");
  DeleteFileW(pendingPath.c_str());
  triggerWindowsServiceRestart(svcName);
}

static void appendOtaStatusFields(std::string &payloadJson,
                                  bool otaVerifiedPendingReport,
                                  const std::wstring &selfDir) {
  std::wstring reportPath = joinPath(selfDir, L"ota-rollback-report.json");
  std::string extra;
  JsonVal rep;
  if (parseJson(readTextFile(reportPath), rep)) {
    extra = ",\"otaStatus\":\"rolled_back\",\"otaRollbackReason\":\"" +
            jsonEscape(
                rep.getStr("reason", "Endpoint watchdog triggered rollback")) +
            "\"";
  } else if (otaVerifiedPendingReport) {
    extra = ",\"otaStatus\":\"verified\"";
  }
  if (!extra.empty() && payloadJson.size() > 2 && payloadJson.back() == '}') {
    payloadJson.pop_back();
    payloadJson += extra + "}";
  }
}

static bool performWindowsOtaUpdate(const std::wstring &selfDir,
                                    const std::string &srvUrl,
                                    const std::string &tok, const JsonVal &pObj,
                                    const std::string &svcName,
                                    bool allowSelfSigned, std::string &outErr) {
  wchar_t exeBuf[MAX_PATH]{};
  DWORD len = GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
  if (len == 0 || len >= MAX_PATH) {
    outErr = "Cannot resolve executable path";
    return false;
  }
  std::wstring curExe(exeBuf, len);
  std::wstring newExe = curExe + L".ota.new";
  std::wstring prevExe = curExe + L".ota.prev";
  std::wstring pendingPath = joinPath(selfDir, L"ota-pending.json");

  std::string compUrl = pObj.getStr("url", "/api/agent/ota-binary/windows");
  std::string compSha = pObj.getStr("sha256");
  std::string compSig = pObj.getStr("signature");
  bool compSigned = pObj.getBool("signed", false);
  bool checkRev = pObj.getBool("checkRevocation", false);
  bool autoRb = pObj.getBool("autoRollback", true);
  std::string targetVer = pObj.getStr("targetVersion", "3.8.0");
  std::string pinnedPubB64 =
      trimAscii(readTextFile(joinPath(selfDir, L"update-signing-key")));

  // Enforce local strictAuthenticodeVerify policy even if task payload omits signed=true
  JsonVal localCfg;
  if (parseJson(readTextFile(joinPath(selfDir, L"companion-config.json")), localCfg)) {
    if (localCfg.getBool("strictAuthenticodeVerify", false)) {
      compSigned = true;
    }
  }

  // Semver anti-downgrade check (fail closed on unparseable targetVersion unless allowDowngrade + Ed25519 signature)
  int verCmp = 0;
  bool parsedVer = compareWinSemver(targetVer, "3.8.0", verCmp);
  if (!parsedVer || verCmp < 0) {
    bool allowDowngrade = pObj.getBool("allowDowngrade", false) && !pinnedPubB64.empty() && !trimAscii(compSig).empty();
    if (!allowDowngrade) {
      outErr = "Refusing OTA downgrade from 3.8.0 to " + targetVer;
      return false;
    }
  }

  if (!stageAndVerifyWinOtaBinary(srvUrl, tok, compUrl, compSha, newExe,
                                  allowSelfSigned, compSigned, checkRev,
                                  targetVer, compSig, pinnedPubB64, outErr)) {
    return false;
  }

  // Optional Tray OTA binary update (staged with rollback copy)
  bool hasTrayPrev = false;
  std::string trayUrl = pObj.getStr("trayUrl");
  std::string traySha = pObj.getStr("traySha256");
  std::string traySig = pObj.getStr("traySignature");
  bool updateTray =
      pObj.getBool("updateTray", !trayUrl.empty() && !traySha.empty());
  if (updateTray && !trayUrl.empty() && traySha.size() == 64) {
    std::wstring trayExe = joinPath(selfDir, L"vitrine-tray.exe");
    std::wstring trayNew = trayExe + L".ota.new";
    std::wstring trayPrev = trayExe + L".ota.prev";
    std::string tErr;
    bool traySigned = pObj.getBool("traySigned", compSigned) || compSigned;
    if (!stageAndVerifyWinOtaBinary(srvUrl, tok, trayUrl, traySha, trayNew,
                                    allowSelfSigned, traySigned, checkRev,
                                    targetVer, traySig, pinnedPubB64, tErr)) {
      if (!pinnedPubB64.empty()) {
        DeleteFileW(newExe.c_str());
        outErr = "Tray OTA verification failed: " + tErr;
        return false;
      }
    } else {
      DeleteFileW(trayPrev.c_str());
      if (fileExists(trayExe)) {
        CopyFileW(trayExe.c_str(), trayPrev.c_str(), FALSE);
        hasTrayPrev = fileExists(trayPrev);
      }
      killProcessesByExeName(L"vitrine-tray.exe");
      Sleep(350);
      if (MoveFileExW(trayNew.c_str(), trayExe.c_str(),
                      MOVEFILE_REPLACE_EXISTING)) {
        launchProcessInActiveConsoleSession(trayExe);
      } else {
        DeleteFileW(trayNew.c_str());
        if (hasTrayPrev) {
          MoveFileExW(trayPrev.c_str(), trayExe.c_str(),
                      MOVEFILE_REPLACE_EXISTING);
          launchProcessInActiveConsoleSession(trayExe);
          hasTrayPrev = false;
        }
      }
    }
  }

  // Keep verified copy of running binary as .ota.prev before atomic swap
  DeleteFileW(prevExe.c_str());
  if (!CopyFileW(curExe.c_str(), prevExe.c_str(), FALSE)) {
    DeleteFileW(newExe.c_str());
    outErr = "Cannot save companion rollback snapshot";
    return false;
  }
  std::wstring oldExe = curExe + L".ota.old";
  DeleteFileW(oldExe.c_str());
  if (!MoveFileExW(curExe.c_str(), oldExe.c_str(), MOVEFILE_REPLACE_EXISTING)) {
    DeleteFileW(prevExe.c_str());
    DeleteFileW(newExe.c_str());
    outErr = "Cannot rename running companion binary";
    return false;
  }
  if (!MoveFileExW(newExe.c_str(), curExe.c_str(), MOVEFILE_REPLACE_EXISTING)) {
    MoveFileExW(oldExe.c_str(), curExe.c_str(), MOVEFILE_REPLACE_EXISTING);
    outErr = "Cannot swap new companion binary into place";
    return false;
  }
  DeleteFileW(oldExe.c_str());

  std::string pendJson =
      "{\"previousVersion\":\"3.8.0\",\"targetVersion\":\"" +
      jsonEscape(targetVer) + "\",\"attempts\":0,\"hasTrayPrev\":" +
      std::string(hasTrayPrev ? "true" : "false") +
      ",\"autoRollback\":" + std::string(autoRb ? "true" : "false") + "}";
  writeTextFileAtomic(pendingPath, pendJson);

  triggerWindowsServiceRestart(svcName);
  return true;
}

static bool promoteAndInstallPermanentService(const std::wstring &srcDir,
                                              const std::wstring &srcCompExe,
                                              const std::string &svcName,
                                              std::string &outErr) {
  if (!isWinProcessElevated() || srcCompExe.empty()) {
    outErr = "Administrative privileges required to promote permanent service";
    return false;
  }
  std::string cleanSvc = sanitizeIdentifier(svcName, "VitrineAgent", 40);
  std::wstring wSvc = utf8ToWide(cleanSvc);
  std::wstring fullSvcName = wSvc + L"-Companion";

  std::wstring progFiles = getEnvVar(L"ProgramFiles");
  if (progFiles.empty())
    progFiles = L"C:\\Program Files";
  std::wstring targetDir = joinPath(progFiles, wSvc);

  if (!ensureDirRecursive(targetDir) || !isSafeDirectoryNoReparse(targetDir)) {
    outErr = "Failed preparing Program Files installation directory";
    return false;
  }
  if (!hardenAdminOnlyAcl(targetDir)) {
    outErr =
        "Failed applying hardened ACL to Program Files installation directory";
    return false;
  }

  std::wstring targetCompExe = joinPath(targetDir, L"vitrine-companion.exe");
  std::wstring targetTrayExe = joinPath(targetDir, L"vitrine-tray.exe");
  std::wstring srcNorm = normalizeWinDosPathForCompare(srcDir);
  std::wstring dstNorm = normalizeWinDosPathForCompare(targetDir);

  if (_wcsicmp(srcNorm.c_str(), dstNorm.c_str()) != 0) {
    stopAndDeleteServiceNative(fullSvcName);
    if (!CopyFileW(srcCompExe.c_str(), targetCompExe.c_str(), FALSE)) {
      outErr = "Failed copying companion executable to Program Files (err=" +
               fmtInt(GetLastError()) + ")";
      return false;
    }
    hardenAdminOnlyAcl(targetCompExe);

    std::wstring srcTrayExe = joinPath(srcDir, L"vitrine-tray.exe");
    if (fileExists(srcTrayExe)) {
      killProcessesByExeName(L"vitrine-tray.exe");
      Sleep(250);
      if (CopyFileW(srcTrayExe.c_str(), targetTrayExe.c_str(), FALSE)) {
        grantUsersReadExecAcl(targetTrayExe);
      }
    }

    std::string idRaw = readTextFile(joinPath(srcDir, L"agent-identity.json"));
    if (!idRaw.empty()) {
      if (!writeAdminOnlyTextFileAtomic(
              joinPath(targetDir, L"agent-identity.json"), idRaw)) {
        outErr = "Failed writing hardened agent-identity.json in Program Files";
        return false;
      }
    }

    std::string cfgRaw =
        readTextFile(joinPath(srcDir, L"companion-config.json"));
    if (cfgRaw.empty())
      cfgRaw = "{}";
    std::wstring dstCfgPath = joinPath(targetDir, L"companion-config.json");
    if (writeTextFileAtomic(dstCfgPath, cfgRaw)) {
      grantUsersReadExecAcl(dstCfgPath);
    }
  } else {
    hardenAdminOnlyAcl(targetCompExe);
  }

  std::wstring progData = getEnvVar(L"ProgramData");
  if (progData.empty())
    progData = L"C:\\ProgramData";
  std::wstring trayBase = joinPath(joinPath(progData, wSvc), L"tray");
  std::wstring dummyIn, dummyOut;
  ensureHardenedTrayDirs(trayBase, false, dummyIn, dummyOut);

  if (!installAndStartServiceNative(fullSvcName, fullSvcName,
                                    L"Vitrine RMM endpoint companion service",
                                    targetCompExe, outErr)) {
    return false;
  }

  if (fileExists(targetTrayExe)) {
    setRegistryRunValue(wSvc + L"-Tray", L"\"" + targetTrayExe + L"\"");
    launchTrayInUserSession(targetTrayExe, targetDir);
  }
  registerUninstallEntry(wSvc, wSvc + L" Endpoint Agent", wSvc,
                         L"\"" + targetCompExe + L"\" --uninstall", targetDir,
                         targetCompExe);
  return true;
}

static bool executeSingleAgentTask(
    const std::wstring &selfDir, const std::wstring &sessionDir,
    const std::string &svcName, const HardenedTrayPaths &trayPaths,
    const std::string &srv, const std::string &tok, const std::string &devId,
    bool allowSelfSigned, const JsonVal &t, volatile LONG64 &traySeq,
    WinHttpWsClient *ws) {
  std::string taskId = t.getStr("id");
  std::string safeTaskId = sanitizeIdentifier(taskId, "task", 64);
  std::string ttype = t.getStr("type");
  if (ttype.empty())
    ttype = t.getStr("task_type");

  JsonVal pObj;
  if (const JsonVal *pv = t.get("payload")) {
    if (pv->type == JsonVal::J_OBJ)
      pObj = *pv;
  }
  if (pObj.type != JsonVal::J_OBJ) {
    std::string pj = t.getStr("payload_json");
    if (!pj.empty())
      parseJson(pj, pObj);
  }

  if (ttype == "tray_notify" || ttype == "show_notice" ||
      ttype == "reboot_prompt") {
    enqueueTrayInboxItem(trayPaths.inboxDir, nextTraySeq(traySeq), serializeJson(t));
    sendTaskResultDual(srv, tok, devId, taskId, 0, "Delivered to user tray", "",
                       "", allowSelfSigned, ws);
    return true;
  } else if (ttype == "qs_bar_dock") {
    // Technician moved the QuickSupport bar: hand the position to the bar via
    // the session folder.
    static const char *kDock[] = {"top",         "bottom",      "left",
                                  "right",       "top-left",    "top-right",
                                  "bottom-left", "bottom-right"};
    std::string pos = toLowerAscii(pObj.getStr("position"));
    bool valid = false;
    for (const char *d : kDock)
      if (pos == d)
        valid = true;
    if (!trayPaths.isQs || !valid || !isSafeDirectoryNoReparse(sessionDir)) {
      sendTaskResultDual(srv, tok, devId, taskId, 1, "",
                         trayPaths.isQs ? "Unknown position"
                                        : "Not a QuickSupport session",
                         "", allowSelfSigned, ws);
      return true;
    }
    bool ok = writeTextFileAtomic(joinPath(sessionDir, L"bar-dock.txt"), pos);
    sendTaskResultDual(
        srv, tok, devId, taskId, ok ? 0 : 1, ok ? ("Bar docked " + pos) : "",
        ok ? "" : "Could not write bar position", "", allowSelfSigned, ws);
    return true;
  } else if (ttype == "remote_consent_prompt") {
    handleRemoteConsentPrompt(trayPaths, srv, tok, devId, allowSelfSigned, pObj,
                              traySeq, ws);
    sendTaskResultDual(srv, tok, devId, taskId, 0, "Consent prompt dispatched",
                       "", "", allowSelfSigned, ws);
    return true;
  } else if (ttype == "remote_consent_dismiss") {
    handleRemoteConsentDismiss(trayPaths, pObj);
    sendTaskResultDual(srv, tok, devId, taskId, 0, "Consent prompt dismiss signaled",
                       "", "", allowSelfSigned, ws);
    return true;
  } else if (ttype == "wol_relay") {
    std::string wErr;
    int bPort = static_cast<int>(pObj.getInt("port", 9));
    bool ok = relayWolMagicPacket(pObj.getStr("mac"),
                                  pObj.getStr("broadcastIp"), bPort, wErr);
    sendTaskResultDual(srv, tok, devId, taskId, ok ? 0 : 1,
                       ok ? ("Magic packet relayed to " + pObj.getStr("mac"))
                          : "",
                       wErr, "", allowSelfSigned, ws);
    return true;
  } else if (ttype == "elevate_session") {
    std::string credSrc = pObj.getStr("credSource", "end_user_uac");
    std::string elevAction = pObj.getStr("elevationAction", "elevate_session");
    std::string admUser = pObj.getStr("adminUsername");
    std::string admPass = pObj.getStr("adminPassword");
    bool isPromote = (elevAction == "promote_permanent_service");
    bool hasRelocatedSessionDir =
        !sessionDir.empty() && !pathsEqualInsensitiveWin(sessionDir, selfDir);
    std::wstring cleanSessionDir = normalizeQsDirArgWin(sessionDir);

    wchar_t exePath[MAX_PATH]{};
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    std::wstring wParams = isPromote ? L"--install-service" : L"--user-mode";
    if (hasRelocatedSessionDir && isValidSafeQsDirPathWin(cleanSessionDir)) {
      wParams += L" --qs-dir \"";
      wParams += cleanSessionDir;
      wParams += L"\"";
    }

    if (credSrc == "end_user_uac") {
      SHELLEXECUTEINFOW sei{};
      sei.cbSize = sizeof(sei);
      sei.fMask = SEE_MASK_NOCLOSEPROCESS;
      sei.lpVerb = L"runas";
      sei.lpFile = exePath;
      sei.lpParameters = wParams.c_str();
      sei.nShow = SW_HIDE;
      if (ShellExecuteExW(&sei)) {
        secureZeroString(admPass);
        if (isPromote) {
          if (!sei.hProcess) {
            sendTaskResultDual(srv, tok, devId, taskId, 1, "",
                               "Permanent service promotion handle unavailable",
                               "", allowSelfSigned, ws);
            return true;
          }
          // Match qsPromoteToPermanent's 300s installer budget so slow
          // downloads never falsely report success.
          DWORD wr = WaitForSingleObject(sei.hProcess, 310000);
          DWORD exitCode = 1;
          if (wr == WAIT_OBJECT_0 &&
              GetExitCodeProcess(sei.hProcess, &exitCode)) {
            CloseHandle(sei.hProcess);
            if (exitCode == 0) {
              sendTaskResultDual(srv, tok, devId, taskId, 0,
                                 "PROMOTED_PERMANENT_SERVICE:UAC", "", "",
                                 allowSelfSigned, ws);
            } else {
              sendTaskResultDual(srv, tok, devId, taskId, 1, "",
                                 "Permanent service promotion failed (exit " +
                                     fmtInt(exitCode) + ")",
                                 "", allowSelfSigned, ws);
            }
          } else {
            CloseHandle(sei.hProcess);
            sendTaskResultDual(
                srv, tok, devId, taskId, 1, "",
                wr == WAIT_TIMEOUT
                    ? "Permanent service promotion timed out waiting for "
                      "installer completion"
                    : "Permanent service promotion status check failed",
                "", allowSelfSigned, ws);
          }
          return true;
        }
        if (sei.hProcess) {
          WaitForSingleObject(sei.hProcess, 3000);
          DWORD st = STILL_ACTIVE;
          BOOL gotSt = GetExitCodeProcess(sei.hProcess, &st);
          CloseHandle(sei.hProcess);
          if (gotSt && st != STILL_ACTIVE && st != 0) {
            sendTaskResultDual(srv, tok, devId, taskId, 1, "",
                               "Elevated companion exited immediately (code " +
                                   fmtInt(st) + ")",
                               "", allowSelfSigned, ws);
            return true;
          }
        }
        sendTaskResultDual(srv, tok, devId, taskId, 0, "UAC_PROMPT_DISPATCHED",
                           "", "", allowSelfSigned, ws);
      } else {
        DWORD err = GetLastError();
        secureZeroString(admPass);
        sendTaskResultDual(srv, tok, devId, taskId, 1, "",
                           "UAC prompt rejected or failed (Win32 " +
                               fmtInt(static_cast<int>(err)) + ")",
                           "", allowSelfSigned, ws);
      }
      return true;
    }

    if (isWinProcessElevated()) {
      secureZeroString(admPass);
      if (isPromote) {
        std::string promErr;
#ifdef VITRINE_QS_EMBEDDED
        // Inside the single QuickSupport program, promotion re-enrolls as a
        // standard device and installs the standard companion, which the
        // --install-service role of this same exe handles.
        bool promotedOk = false;
        {
          STARTUPINFOW psi{};
          psi.cb = sizeof(psi);
          PROCESS_INFORMATION ppi{};
          std::wstring pcmd =
              L"\"" + std::wstring(exePath) + L"\" --install-service";
          if (hasRelocatedSessionDir &&
              isValidSafeQsDirPathWin(cleanSessionDir)) {
            pcmd += L" --qs-dir \"";
            pcmd += cleanSessionDir;
            pcmd += L"\"";
          }
          if (CreateProcessW(nullptr, &pcmd[0], nullptr, nullptr, FALSE,
                             CREATE_NO_WINDOW, nullptr, nullptr, &psi, &ppi)) {
            CloseHandle(ppi.hThread);
            DWORD pcode = 1;
            if (WaitForSingleObject(ppi.hProcess, 300000) == WAIT_OBJECT_0)
              GetExitCodeProcess(ppi.hProcess, &pcode);
            CloseHandle(ppi.hProcess);
            promotedOk = (pcode == 0);
            if (!promotedOk)
              promErr = "Permanent install failed (exit " +
                        fmtInt(static_cast<int>(pcode)) + ")";
          } else {
            promErr = "Could not start the permanent install step";
          }
        }
        if (promotedOk) {
#else
        if (promoteAndInstallPermanentService(sessionDir, exePath, svcName,
                                              promErr)) {
#endif
          sendTaskResultDual(srv, tok, devId, taskId, 0,
                             "ELEVATED_CONTEXT_READY:" + admUser, "", "",
                             allowSelfSigned, ws);
        } else {
          sendTaskResultDual(srv, tok, devId, taskId, 1, "", promErr, "",
                             allowSelfSigned, ws);
        }
      } else {
        sendTaskResultDual(srv, tok, devId, taskId, 0,
                           "ELEVATED_CONTEXT_READY:" + admUser, "", "",
                           allowSelfSigned, ws);
      }
      return true;
    }

    if (!admUser.empty() && !admPass.empty()) {
      // Prompt-free High integrity from a standard-user QuickSupport process is
      // not possible: LogonUser(BATCH) returns a full token, but
      // CreateProcessWithTokenW needs SeImpersonatePrivilege which a standard
      // user does not have (MSDN / UAC design). Instead:
      // CreateProcessWithLogonW as the typed admin (Medium / filtered), then
      // that process ShellExecute-s "runas" on itself (--consent-elevate) so
      // the person at the PC only clicks Yes on a password-less UAC consent
      // prompt.
      std::wstring qsOrigDir = normalizeQsDirArgWin(sessionDir);
      if (!isValidSafeQsDirPathWin(qsOrigDir)) {
        secureZeroString(admPass);
        sendTaskResultDual(
            srv, tok, devId, taskId, 1, "",
            "Unsafe QuickSupport directory path; refusing elevated launch", "",
            allowSelfSigned, ws);
        return true;
      }
      std::string origSha256;
      if (!computeFileSha256HexNoReparseWin(std::wstring(exePath),
                                            origSha256)) {
        secureZeroString(admPass);
        sendTaskResultDual(srv, tok, devId, taskId, 1, "",
                           "Cannot hash QuickSupport binary prior to staging",
                           "", allowSelfSigned, ws);
        return true;
      }
      std::wstring stageDirUsed;
      HANDLE stagedLockHandle = INVALID_HANDLE_VALUE;
      {
        std::wstring progData = getEnvVar(L"ProgramData");
        if (progData.empty())
          progData = L"C:\\ProgramData";
        std::wstring stageDir = joinPath(
            progData, L"VitrineQsElevate-" + utf8ToWide(randomHexStr(16)));
        PSECURITY_DESCRIPTOR psd = nullptr;
        SECURITY_ATTRIBUTES sa{};
        sa.nLength = sizeof(sa);
        // Step 1: allow only SYSTEM, Administrators, and Creator/Owner so a standard user can stage
        // the binary and verify its SHA-256 without granting Authenticated Users write permissions.
        BOOL haveSd = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)",
            SDDL_REVISION_1, &psd, nullptr);
        sa.lpSecurityDescriptor = haveSd ? psd : nullptr;
        if (!haveSd || !isSafeDirectoryNoReparse(progData) ||
            !CreateDirectoryW(stageDir.c_str(), &sa)) {
          if (psd) LocalFree(psd);
          secureZeroString(admPass);
          sendTaskResultDual(
              srv, tok, devId, taskId, 1, "",
              "Failed to create hardened QuickSupport staging directory",
              "", allowSelfSigned, ws);
          return true;
        }
        std::wstring stagedExe =
            joinPath(stageDir, L"VitrineAgent-QuickSupport.exe");
        const wchar_t *execOnlySddl = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;AU)";
        if (!isSafeDirectoryNoReparse(stageDir) ||
            !CopyFileW(exePath, stagedExe.c_str(), TRUE)) {
          cleanupElevatedStagingDirWin(stageDir);
          if (psd) LocalFree(psd);
          secureZeroString(admPass);
          sendTaskResultDual(
              srv, tok, devId, taskId, 1, "",
              "Failed to stage QuickSupport binary for elevated launch",
              "", allowSelfSigned, ws);
          return true;
        }
        // Hold a read-only handle with FILE_SHARE_READ only so no write/delete/swap can occur
        // between SHA-256 verification and CreateProcessWithLogonW execution.
        stagedLockHandle = CreateFileW(
            stagedExe.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        std::string stagedSha256;
        if (stagedLockHandle != INVALID_HANDLE_VALUE &&
            computeFileSha256HexNoReparseWin(stagedExe, stagedSha256) &&
            stagedSha256 == origSha256 &&
            applySddlToPath(stagedExe, execOnlySddl) &&
            applySddlToPath(stageDir, execOnlySddl)) {
          wcsncpy(exePath, stagedExe.c_str(), MAX_PATH - 1);
          exePath[MAX_PATH - 1] = 0;
          stageDirUsed = stageDir;
        } else {
          if (stagedLockHandle != INVALID_HANDLE_VALUE) {
            CloseHandle(stagedLockHandle);
            stagedLockHandle = INVALID_HANDLE_VALUE;
          }
          cleanupElevatedStagingDirWin(stageDir);
          if (psd) LocalFree(psd);
          secureZeroString(admPass);
          sendTaskResultDual(
              srv, tok, devId, taskId, 1, "",
              "Staged QuickSupport binary failed integrity or ACL hardening",
              "", allowSelfSigned, ws);
          return true;
        }
        if (psd)
          LocalFree(psd);
      }
      std::wstring wUser = utf8ToWide(admUser);
      std::wstring wDomain = L".";
      bool useDomainPtr = true;
      size_t sl = wUser.find(L'\\');
      if (sl != std::wstring::npos) {
        wDomain = wUser.substr(0, sl);
        wUser = wUser.substr(sl + 1);
      } else if (wUser.find(L'@') != std::wstring::npos) {
        useDomainPtr = false;
      }
      std::wstring wPass = utf8ToWide(admPass);
      secureZeroString(admPass);

      wchar_t sysDirBuf[MAX_PATH]{};
      UINT sysLen = GetSystemDirectoryW(sysDirBuf, MAX_PATH);
      std::wstring safeCwd = (sysLen > 0 && sysLen < MAX_PATH)
                                 ? std::wstring(sysDirBuf, sysLen)
                                 : L"C:\\Windows\\System32";

      std::wstring args = L"--consent-elevate ";
      args += isPromote ? L"--install-service" : L"--user-mode";
      args += L" --qs-dir \"";
      args += qsOrigDir;
      args += L"\"";
      std::wstring cmdLine = L"\"" + std::wstring(exePath) + L"\" " + args;
      std::vector<wchar_t> cmdMut(cmdLine.begin(), cmdLine.end());
      cmdMut.push_back(L'\0');
      STARTUPINFOW si{};
      si.cb = sizeof(si);
      si.dwFlags = STARTF_USESHOWWINDOW;
      si.wShowWindow = SW_HIDE;
      PROCESS_INFORMATION pi{};
      BOOL ok = CreateProcessWithLogonW(
          wUser.c_str(), useDomainPtr ? wDomain.c_str() : nullptr,
          wPass.c_str(), LOGON_WITH_PROFILE, nullptr, cmdMut.data(),
          CREATE_NO_WINDOW, nullptr, safeCwd.c_str(), &si, &pi);
      DWORD winErr = ok ? 0 : GetLastError();
      secureZeroWString(wPass);
      if (stagedLockHandle != INVALID_HANDLE_VALUE) {
        CloseHandle(stagedLockHandle);
        stagedLockHandle = INVALID_HANDLE_VALUE;
      }
      if (!ok) {
        cleanupElevatedStagingDirWin(stageDirUsed);
        sendTaskResultDual(
            srv, tok, devId, taskId, 1, "",
            "Could not start as the typed admin (CreateProcessWithLogonW "
            "Win32 " +
                fmtInt(static_cast<int>(winErr)) +
                "). The Secondary Logon service must be running.",
            "", allowSelfSigned, ws);
        return true;
      }
      CloseHandle(pi.hThread);
      DWORD childCode = 1;
      // The child shows a Yes/No UAC consent (no password) then runs the
      // elevated step. For session elevation the elevated companion keeps
      // running, so the bridge returns quickly after launch; for permanent
      // install it returns when setup finishes.
      WaitForSingleObject(pi.hProcess, isPromote ? 300000 : 120000);
      GetExitCodeProcess(pi.hProcess, &childCode);
      CloseHandle(pi.hProcess);
      if (!stageDirUsed.empty() && (isPromote || childCode != 0)) {
        cleanupElevatedStagingDirWin(stageDirUsed);
      }
      if (childCode == 0) {
        sendTaskResultDual(srv, tok, devId, taskId, 0,
                           "ELEVATED_CONTEXT_READY:" + admUser, "", "",
                           allowSelfSigned, ws);
      } else if (childCode == 1223) {
        sendTaskResultDual(
            srv, tok, devId, taskId, 1, "",
            "The person at the PC declined the elevation prompt.", "",
            allowSelfSigned, ws);
      } else {
        sendTaskResultDual(srv, tok, devId, taskId, 1, "",
                           (isPromote ? "Permanent install" : "Elevation") +
                               std::string(" exited with code ") +
                               fmtInt(static_cast<int>(childCode)),
                           "", allowSelfSigned, ws);
      }
      return true;
    }
    secureZeroString(admPass);
    sendTaskResultDual(srv, tok, devId, taskId, 1, "",
                       "Missing credentials for elevation", "", allowSelfSigned,
                       ws);
    return true;
  } else if (ttype == "self_update") {
    if (InterlockedCompareExchange(&g_isUserMode, 0, 0) != 0) {
      sendTaskResultDual(srv, tok, devId, taskId, 1, "",
                         "Self-update is disabled in QuickSupport / user mode",
                         "", allowSelfSigned, ws);
      return true;
    }
    std::string uErr;
    bool ok = performWindowsOtaUpdate(selfDir, srv, tok, pObj, svcName,
                                      allowSelfSigned, uErr);
    sendTaskResultDual(srv, tok, devId, taskId, ok ? 0 : 1,
                       ok ? ("OTA update staged (" +
                             pObj.getStr("displayVersion",
                                         pObj.getStr("targetVersion", "latest")) +
                             "); restarting service")
                          : "",
                       uErr, "", allowSelfSigned, ws);
    return !ok;
  } else if (ttype == "self_uninstall") {
    sendTaskResultDual(srv, tok, devId, taskId, 0, "Self-uninstall initiated",
                       "", "", allowSelfSigned, ws);
    performSelfUninstall(selfDir, svcName, &pObj, false);
    return false;
  } else if (ttype == "enable_wol") {
    ExecResult er = executeWindowsEnableWol();
    sendTaskResultDual(srv, tok, devId, taskId, static_cast<int>(er.exitCode),
                       er.launched ? er.output : "",
                       er.launched ? ""
                                   : (er.output.empty() ? "Failed to launch Wake-on-LAN configuration" : er.output),
                       "", allowSelfSigned, ws);
    return true;
  } else if (ttype == "script" || ttype == "run_script" ||
             ttype == "patch_scan" || ttype == "patch_install" ||
             ttype == "software_deploy" || ttype == "backup_job") {
    std::string body = pObj.getStr("code");
    if (body.empty())
      body = pObj.getStr("command");
    if (body.empty() && ttype == "software_deploy") {
      std::string pkgId = sanitizePackageId(pObj.getStr("packageId"), 128);
      if (!pkgId.empty())
        body =
            "winget install --id " + pkgId +
            " --silent --accept-package-agreements --accept-source-agreements";
    }
    if (body.empty() && ttype == "backup_job") {
      sendTaskResultDual(srv, tok, devId, taskId, 1, "",
                         "No backup script command provided in task payload",
                         pObj.getStr("backupJobId"), allowSelfSigned, ws);
      return true;
    }
    if (body.empty())
      body = "Write-Output ok";

    ExecResult er = runWindowsScriptObject(selfDir, safeTaskId, pObj, body);
    sendTaskResultDual(srv, tok, devId, taskId, static_cast<int>(er.exitCode),
                       er.launched ? er.output : "",
                       er.launched ? ""
                                   : (er.output.empty()
                                          ? "Failed to launch script runtime"
                                          : er.output),
                       pObj.getStr("backupJobId"), allowSelfSigned, ws);
  } else if (ttype == "jit_elevate") {
    std::string grantId = pObj.getStr("jitGrantId");
    std::string uname = trimAscii(pObj.getStr("username"));
    int64_t expEpoch = pObj.getInt("expiresAtEpochSec", 0);
    if (expEpoch <= 0) {
      int64_t durMin = std::max<int64_t>(5, std::min<int64_t>(480, pObj.getInt("durationMinutes", 30)));
      expEpoch = static_cast<int64_t>(time(nullptr)) + durMin * 60;
    }
    if (!isSafeWinJitUser(uname) || grantId.empty()) {
      sendTaskResultDual(srv, tok, devId, taskId, 1, "", "Invalid JIT elevation target or grant ID", "", allowSelfSigned, ws);
      return true;
    }
    bool wasAdmin = false;
    std::string addErr;
    if (!addUserToWinAdminsGroup(utf8ToWide(uname), wasAdmin, addErr)) {
      sendTaskResultDual(srv, tok, devId, taskId, 1, "", addErr.empty() ? "Failed to elevate user" : addErr, "", allowSelfSigned, ws);
      return true;
    }
    // Persist active grant atomically so offline / reboot sweeps always revoke cleanly
    std::wstring grantsPath = joinPath(selfDir, L"jit-grants.json");
    JsonVal arr;
    parseJson(readTextFile(grantsPath), arr);
    if (arr.type != JsonVal::J_ARR) { arr = JsonVal{}; arr.type = JsonVal::J_ARR; }
    std::vector<JsonVal> nextArr;
    for (auto& g : arr.arrVal) {
      if (g.type == JsonVal::J_OBJ && g.getStr("grantId") != grantId) nextArr.push_back(g);
    }
    if (!wasAdmin) {
      JsonVal entry; entry.type = JsonVal::J_OBJ;
      JsonVal jId; jId.type = JsonVal::J_STR; jId.strVal = grantId; entry.setObj("grantId", std::move(jId));
      JsonVal jU; jU.type = JsonVal::J_STR; jU.strVal = uname; entry.setObj("username", std::move(jU));
      JsonVal jE; jE.type = JsonVal::J_NUM; jE.numVal = static_cast<double>(expEpoch); entry.setObj("expiresAtEpochSec", std::move(jE));
      nextArr.push_back(std::move(entry));
    }
    arr.arrVal = std::move(nextArr);
    writeTextFileAtomic(grantsPath, serializeJson(arr));
    std::string okJson = "{\"grantId\":\"" + jsonEscape(grantId) + "\",\"username\":\"" + jsonEscape(uname) +
                         "\",\"wasAlreadyAdmin\":" + std::string(wasAdmin ? "true" : "false") +
                         ",\"expiresAtEpochSec\":" + std::to_string(expEpoch) + "}";
    sendTaskResultDual(srv, tok, devId, taskId, 0, okJson, "", "", allowSelfSigned, ws);
  } else if (ttype == "jit_revoke") {
    std::string grantId = pObj.getStr("jitGrantId");
    std::string uname = trimAscii(pObj.getStr("username"));
    bool wasAdmin = pObj.getBool("wasAlreadyAdmin", false);
    if (!isSafeWinJitUser(uname)) {
      sendTaskResultDual(srv, tok, devId, taskId, 1, "", "Invalid JIT revoke username", "", allowSelfSigned, ws);
      return true;
    }
    std::string remErr;
    bool ok = wasAdmin ? true : removeUserFromWinAdminsGroup(utf8ToWide(uname), remErr);
    std::wstring grantsPath = joinPath(selfDir, L"jit-grants.json");
    JsonVal arr;
    if (parseJson(readTextFile(grantsPath), arr) && arr.type == JsonVal::J_ARR) {
      std::vector<JsonVal> nextArr;
      for (auto& g : arr.arrVal) {
        if (g.type == JsonVal::J_OBJ && g.getStr("grantId") != grantId &&
            toLowerAscii(g.getStr("username")) != toLowerAscii(uname)) {
          nextArr.push_back(g);
        }
      }
      arr.arrVal = std::move(nextArr);
      writeTextFileAtomic(grantsPath, serializeJson(arr));
    }
    sendTaskResultDual(srv, tok, devId, taskId, ok ? 0 : 1,
                       ok ? ("Revoked JIT elevation for " + uname) : "",
                       ok ? "" : remErr, "", allowSelfSigned, ws);
  }
  return true;
}

class WinAsyncTaskRunner {
public:
  static constexpr size_t kNumWorkers = 2;
  static constexpr size_t kMaxQueueSize = 32;

  struct WorkItem {
    std::wstring selfDir;
    std::wstring sessionDir;
    std::string svcName;
    HardenedTrayPaths trayPaths;
    std::string srv;
    std::string tok;
    std::string devId;
    bool allowSelfSigned = false;
    JsonVal taskObj;
  };

  // Heap-allocated intrusive-refcounted state (zero libstdc++ shared_ptr deps
  // for Clang+LLD+UCRT) ensures worker threads that outlive the 5s stop() wait
  // during service exit never touch destroyed stack memory.
  struct SharedState {
    volatile LONG refCount = 1;
    CRITICAL_SECTION qCs{};
    HANDLE workSem = nullptr;
    HANDLE stopEvent = nullptr;
    volatile LONG stopFlag = 0;
    volatile LONG64 traySeq = 0;
    std::deque<WorkItem> queue;
    bool initOk = false;

    SharedState() {
      InitializeCriticalSection(&qCs);
      workSem = CreateSemaphoreW(nullptr, 0, static_cast<LONG>(kMaxQueueSize + 8), nullptr);
      stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
      initOk = true;
    }

    void addRef() { InterlockedIncrement(&refCount); }
    void release() {
      if (InterlockedDecrement(&refCount) == 0) delete this;
    }

  private:
    ~SharedState() {
      if (workSem) CloseHandle(workSem);
      if (stopEvent) CloseHandle(stopEvent);
      if (initOk) DeleteCriticalSection(&qCs);
    }
  };

  struct WorkerThreadArg {
    SharedState *state = nullptr;
  };

  SharedState *state = nullptr;
  std::vector<HANDLE> threads;

  WinAsyncTaskRunner() : state(new SharedState()) {
    for (size_t i = 0; i < kNumWorkers; ++i) {
      state->addRef();
      auto *arg = new WorkerThreadArg{state};
      HANDLE h = CreateThread(nullptr, 0, workerProc, arg, 0, nullptr);
      if (h) {
        threads.push_back(h);
      } else {
        state->release();
        delete arg;
      }
    }
  }

  ~WinAsyncTaskRunner() {
    stop();
    if (state) {
      state->release();
      state = nullptr;
    }
  }

  volatile LONG64 &traySeq() {
    return state->traySeq;
  }

  bool enqueue(WorkItem item) {
    if (!state || InterlockedCompareExchange(&state->stopFlag, 0, 0) != 0) return false;
    EnterCriticalSection(&state->qCs);
    if (state->queue.size() >= kMaxQueueSize) {
      LeaveCriticalSection(&state->qCs);
      return false;
    }
    state->queue.push_back(std::move(item));
    LeaveCriticalSection(&state->qCs);
    ReleaseSemaphore(state->workSem, 1, nullptr);
    return true;
  }

  void stop() {
    if (!state) return;
    if (InterlockedExchange(&state->stopFlag, 1) == 1) return;
    if (state->stopEvent) SetEvent(state->stopEvent);
    if (state->workSem && !threads.empty()) {
      ReleaseSemaphore(state->workSem, static_cast<LONG>(threads.size()), nullptr);
    }
    if (!threads.empty()) {
      WaitForMultipleObjects(static_cast<DWORD>(threads.size()), threads.data(), TRUE, 5000);
      for (HANDLE h : threads) CloseHandle(h);
      threads.clear();
    }
  }

private:
  static DWORD WINAPI workerProc(LPVOID param) {
    auto *arg = static_cast<WorkerThreadArg *>(param);
    SharedState *self = arg ? arg->state : nullptr;
    delete arg;
    if (!self) return 0;
    HANDLE waits[2] = {self->stopEvent, self->workSem};
    for (;;) {
      DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
      if (wr == WAIT_OBJECT_0 || InterlockedCompareExchange(&self->stopFlag, 0, 0) != 0) break;
      WorkItem item;
      bool has = false;
      EnterCriticalSection(&self->qCs);
      if (!self->queue.empty()) {
        item = std::move(self->queue.front());
        self->queue.pop_front();
        has = true;
      }
      LeaveCriticalSection(&self->qCs);
      if (!has) continue;
      // Report async task results over HTTP POST so long-running scripts/elevation cannot race
      // with WS reconnects or stack-allocated WinHttpWsClient lifetime.
      executeSingleAgentTask(item.selfDir, item.sessionDir, item.svcName, item.trayPaths,
                             item.srv, item.tok, item.devId, item.allowSelfSigned,
                             item.taskObj, self->traySeq, nullptr);
    }
    self->release();
    return 0;
  }
};

static bool isImmediateOrExitTaskTypeWin(const JsonVal &t) {
  std::string tt = t.getStr("type");
  if (tt.empty()) tt = t.getStr("task_type");
  return tt == "self_update" || tt == "self_uninstall" || tt == "tray_notify" ||
         tt == "show_notice" || tt == "reboot_prompt" || tt == "qs_bar_dock" ||
         tt == "remote_consent_prompt" || tt == "remote_consent_dismiss" ||
         tt == "wol_relay" ||
         tt == "jit_elevate" || tt == "jit_revoke";
}

static bool applyCheckinResponsePayload(
    const JsonVal &rJson, JsonVal &cfg, const std::wstring &cfgPath,
    const std::wstring &selfDir, const std::wstring &sessionDir,
    const std::string &svcName, const HardenedTrayPaths &trayPaths,
    const std::string &srv, const std::string &tok, const std::string &devId,
    bool allowSelfSigned, volatile LONG64 &traySeq,
    std::vector<std::string> &seenTaskIds, WinHttpWsClient *ws,
    WinAsyncTaskRunner *taskRunner = nullptr) {
  pinUpdateSigningKeyIfUnsetWin(selfDir, rJson.getStr("updateSigningKey"));
  const JsonVal *tc = rJson.get("trayConfig");
  if (tc && tc->type == JsonVal::J_OBJ) {
    JsonVal nextCfg = (cfg.type == JsonVal::J_OBJ) ? cfg : JsonVal{};
    nextCfg.type = JsonVal::J_OBJ;
    if (!tc->getStr("brandName").empty()) {
      JsonVal bn;
      bn.type = JsonVal::J_STR;
      bn.strVal = tc->getStr("brandName");
      nextCfg.setObj("BrandName", std::move(bn));
    }
    if (nextCfg.getStr("ServiceName").empty() && !svcName.empty()) {
      JsonVal sn;
      sn.type = JsonVal::J_STR;
      sn.strVal = svcName;
      nextCfg.setObj("ServiceName", std::move(sn));
    }
    if (nextCfg.getStr("VitrineServerUrl").empty() && !srv.empty()) {
      JsonVal su;
      su.type = JsonVal::J_STR;
      su.strVal = srv;
      nextCfg.setObj("VitrineServerUrl", std::move(su));
    }
    if (const JsonVal *v = tc->get("iconUrl"))
      nextCfg.setObj("IconUrl", *v);
    if (const JsonVal *v = tc->get("themeMode"))
      nextCfg.setObj("ThemeMode", *v);
    if (const JsonVal *v = tc->get("enabled"))
      nextCfg.setObj("TrayEnabled", *v);
    if (const JsonVal *v = tc->get("tooltip"))
      nextCfg.setObj("Tooltip", *v);
    if (const JsonVal *v = tc->get("supportUrl"))
      nextCfg.setObj("SupportUrl", *v);
    if (const JsonVal *v = tc->get("supportPhone"))
      nextCfg.setObj("SupportPhone", *v);
    if (const JsonVal *v = tc->get("supportEmail"))
      nextCfg.setObj("SupportEmail", *v);
    if (const JsonVal *v = tc->get("menuItems"))
      nextCfg.setObj("MenuItems", *v);
    std::string nextStr = serializeJson(nextCfg);
    std::string curCfgRaw;
    bool readCurOk = readTrayIpcFileBounded(cfgPath, curCfgRaw, 1024 * 1024);
    if (!readCurOk || trimAscii(nextStr) != trimAscii(curCfgRaw)) {
      writeTextFileAtomic(cfgPath, nextStr);
      if (!trayPaths.isQs)
        grantUsersReadExecAcl(cfgPath);
      cfg = std::move(nextCfg);
    }
    if (!trayPaths.isQs && cfg.getBool("TrayEnabled", true)) {
      DWORD activeSess = WTSGetActiveConsoleSessionId();
      if (activeSess != 0xFFFFFFFF && activeSess != 0 && !isWinTrayRunningInSession(activeSess)) {
        std::wstring trayExe = joinPath(selfDir, L"vitrine-tray.exe");
        if (fileExists(trayExe)) {
          launchTrayInUserSession(trayExe, selfDir);
        }
      }
    }
  }

  const JsonVal *chats = rJson.get("unreadChats");
  if (chats && chats->type == JsonVal::J_ARR) {
    for (const auto &ch : chats->arrVal) {
      deliverInboundChatMessageWin(trayPaths, traySeq, srv, tok, devId, allowSelfSigned, ch);
    }
  }

  const JsonVal *tasks = rJson.get("tasks");
  if (tasks && tasks->type == JsonVal::J_ARR) {
    for (const auto &t : tasks->arrVal) {
      std::string tid = t.getStr("id");
      if (hasSeenOrAddTaskId(seenTaskIds, tid))
        continue;
      if (taskRunner && !isImmediateOrExitTaskTypeWin(t)) {
        WinAsyncTaskRunner::WorkItem wi;
        wi.selfDir = selfDir;
        wi.sessionDir = sessionDir;
        wi.svcName = svcName;
        wi.trayPaths = trayPaths;
        wi.srv = srv;
        wi.tok = tok;
        wi.devId = devId;
        wi.allowSelfSigned = allowSelfSigned;
        wi.taskObj = t;
        if (taskRunner->enqueue(std::move(wi))) {
          continue;
        }
      }
      if (!executeSingleAgentTask(selfDir, sessionDir, svcName, trayPaths, srv,
                                  tok, devId, allowSelfSigned, t, traySeq,
                                  ws)) {
        return false;
      }
    }
  }
  return true;
}

template <typename SendFn>
static void handleRpcExecWin(SendFn &&sendText, const std::wstring &selfDir,
                             const JsonVal &msg) {
  std::string reqId = msg.getStr("reqId");
  if (reqId.empty())
    reqId = msg.getStr("requestId");
  std::string cmd = msg.getStr("command");
  if (cmd.empty())
    cmd = msg.getStr("code");
  if (reqId.empty())
    return;
  ExecResult er =
      runWindowsScriptObject(selfDir, sanitizeIdentifier(reqId, "rpc", 48), msg,
                             cmd.empty() ? "Write-Output ok" : cmd);
  std::string stdoutStr = er.launched ? er.output : "";
  std::string stderrStr =
      er.launched
          ? ""
          : (er.output.empty() ? "Failed to launch script runtime" : er.output);
  std::string resp = "{\"type\":\"rpc_response\",\"reqId\":\"" +
                     jsonEscape(reqId) +
                     "\","
                     "\"exitCode\":" +
                     fmtInt(static_cast<int>(er.exitCode)) +
                     ","
                     "\"stdout\":\"" +
                     jsonEscape(stdoutStr) +
                     "\","
                     "\"stderr\":\"" +
                     jsonEscape(stderrStr) + "\"}";
  sendText(resp);
}

static std::string formatFileTimeLocal(const FILETIME &ft) {
  FILETIME localFt{};
  SYSTEMTIME st{};
  if (FileTimeToLocalFileTime(&ft, &localFt) &&
      FileTimeToSystemTime(&localFt, &st)) {
    char buf[32]{};
    std::snprintf(
        buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u",
        static_cast<unsigned>(st.wYear), static_cast<unsigned>(st.wMonth),
        static_cast<unsigned>(st.wDay), static_cast<unsigned>(st.wHour),
        static_cast<unsigned>(st.wMinute));
    return std::string(buf);
  }
  return "";
}

static std::string formatWinAttrMode(DWORD attrs) {
  std::string p(6, '-');
  if (attrs & FILE_ATTRIBUTE_DIRECTORY)
    p[0] = 'd';
  if (attrs & FILE_ATTRIBUTE_ARCHIVE)
    p[1] = 'a';
  if (attrs & FILE_ATTRIBUTE_READONLY)
    p[2] = 'r';
  if (attrs & FILE_ATTRIBUTE_HIDDEN)
    p[3] = 'h';
  if (attrs & FILE_ATTRIBUTE_SYSTEM)
    p[4] = 's';
  if (attrs & FILE_ATTRIBUTE_REPARSE_POINT)
    p[5] = 'l';
  return p;
}

static std::wstring normalizeWinFsPath(const std::string &rawUtf8) {
  std::string s = trimAscii(rawUtf8);
  if (s.empty() || s == "/") {
    std::wstring sysDrive = getEnvVar(L"SystemDrive");
    if (sysDrive.empty())
      sysDrive = L"C:";
    if (sysDrive.back() != L'\\')
      sysDrive.push_back(L'\\');
    return sysDrive;
  }
  for (char &c : s) {
    if (c == '/')
      c = '\\';
  }
  if (s.size() == 2 && s[1] == ':')
    s.push_back('\\');
  return utf8ToWide(s);
}

static bool isProtectedWinSystemPath(const std::wstring &wPath) {
  if (wPath.empty())
    return true;
  // Block UNC and device namespaces outright
  std::wstring raw = wPath;
  bool isExtendedDos = false;
  if (raw.rfind(L"\\\\?\\", 0) == 0 && raw.size() > 6 && raw[5] == L':') {
    raw = raw.substr(4);
    isExtendedDos = true;
  } else if (raw.rfind(L"\\\\.\\", 0) == 0) {
    return true;
  }
  if (!isExtendedDos && (raw.rfind(L"\\\\", 0) == 0 || raw.rfind(L"//", 0) == 0)) {
    return true;
  }
  wchar_t canonBuf[MAX_PATH]{};
  DWORD cLen = GetFullPathNameW(raw.c_str(), MAX_PATH, canonBuf, nullptr);
  std::wstring fullPath = (cLen > 0 && cLen < MAX_PATH) ? std::wstring(canonBuf, cLen) : raw;
  // Expand 8.3 short names (e.g. C:\PROGRA~1) and resolve junctions if path exists
  wchar_t longBuf[MAX_PATH]{};
  DWORD lLen = GetLongPathNameW(fullPath.c_str(), longBuf, MAX_PATH);
  if (lLen > 0 && lLen < MAX_PATH) fullPath.assign(longBuf, lLen);
  HANDLE hCheck = CreateFileW(
      fullPath.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
      nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
  if (hCheck != INVALID_HANDLE_VALUE) {
    wchar_t finalBuf[MAX_PATH]{};
    DWORD fLen = GetFinalPathNameByHandleW(hCheck, finalBuf, MAX_PATH, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(hCheck);
    if (fLen > 0 && fLen < MAX_PATH) {
      std::wstring fp(finalBuf, fLen);
      if (fp.rfind(L"\\\\?\\", 0) == 0 && fp.size() > 6 && fp[5] == L':') fp = fp.substr(4);
      fullPath = fp;
    }
  }
  std::wstring norm = normalizeWinDosPathForCompare(fullPath);
  while (norm.size() > 3 && norm.back() == L'\\')
    norm.pop_back();
  if (norm.empty())
    return true;
  if (norm.size() <= 3 && norm[1] == L':')
    return true;
  std::string low = toLowerAscii(wideToUtf8(norm));
  if (low.size() >= 3 && low[1] == ':' && low[2] == '\\') {
    std::string tail = low.substr(3);
    if (tail == "windows" || tail == "windows\\system32" ||
        tail == "windows\\syswow64" || tail == "program files" ||
        tail == "program files (x86)" || tail == "users" ||
        tail == "programdata") {
      return true;
    }
  }
  return false;
}

static bool deletePathVerifyNative(const std::wstring &targetPath,
                                   std::string &outErr) {
  DWORD attr = GetFileAttributesW(targetPath.c_str());
  if (attr == INVALID_FILE_ATTRIBUTES) {
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
      return true;
    outErr = "Cannot inspect path (Win32 " + fmtInt(err) + ")";
    return false;
  }
  deleteDirectoryTreeNative(targetPath, false);
  if (GetFileAttributesW(targetPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
    outErr = "Failed deleting path (Win32 " + fmtInt(GetLastError()) + ")";
    return false;
  }
  return true;
}

template <typename SendFn>
static void handleFsListWin(SendFn &&sendText, const JsonVal &msg) {
  std::string reqId = msg.getStr("reqId");
  if (reqId.empty())
    reqId = msg.getStr("requestId");
  if (reqId.empty())
    return;

  std::wstring wDir = normalizeWinFsPath(msg.getStr("path", "C:\\"));
  if (!dirExists(wDir)) {
    sendText("{\"type\":\"fs_list_res\",\"reqId\":\"" + jsonEscape(reqId) +
                "\",\"ok\":false,\"error\":\"Directory does not exist or is "
                "inaccessible\"}");
    return;
  }
  std::wstring pattern = (wDir.back() == L'\\' || wDir.back() == L'/')
                             ? (wDir + L"*")
                             : (wDir + L"\\*");
  WIN32_FIND_DATAW ffd{};
  HANDLE hFind = FindFirstFileW(pattern.c_str(), &ffd);
  if (hFind == INVALID_HANDLE_VALUE) {
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_NO_MORE_FILES) {
      sendText("{\"type\":\"fs_list_res\",\"reqId\":\"" + jsonEscape(reqId) +
                  "\",\"ok\":true,\"entries\":[]}");
      return;
    }
    sendText("{\"type\":\"fs_list_res\",\"reqId\":\"" + jsonEscape(reqId) +
                "\",\"ok\":false,\"error\":\"Failed listing directory (Win32 " +
                fmtInt(err) + ")\"}");
    return;
  }

  std::string entriesJson = "[";
  bool first = true;
  do {
    if (wcscmp(ffd.cFileName, L".") == 0 || wcscmp(ffd.cFileName, L"..") == 0)
      continue;
    std::wstring childW = joinPath(wDir, ffd.cFileName);
    bool isDir = (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    uint64_t sz = isDir ? 0ULL
                        : ((static_cast<uint64_t>(ffd.nFileSizeHigh) << 32) |
                           ffd.nFileSizeLow);
    std::string mod = formatFileTimeLocal(ffd.ftLastWriteTime);
    std::string perms = formatWinAttrMode(ffd.dwFileAttributes);
    if (!first)
      entriesJson += ",";
    first = false;
    entriesJson += "{\"name\":\"" + jsonEscape(wideToUtf8(ffd.cFileName)) +
                   "\","
                   "\"path\":\"" +
                   jsonEscape(wideToUtf8(childW)) +
                   "\","
                   "\"size\":" +
                   fmtUint64(sz) +
                   ","
                   "\"isDirectory\":" +
                   std::string(isDir ? "true" : "false") +
                   ","
                   "\"modified\":\"" +
                   jsonEscape(mod) +
                   "\","
                   "\"permissions\":\"" +
                   jsonEscape(perms) + "\"}";
  } while (FindNextFileW(hFind, &ffd));
  FindClose(hFind);
  entriesJson += "]";

  sendText("{\"type\":\"fs_list_res\",\"reqId\":\"" + jsonEscape(reqId) +
              "\",\"ok\":true,\"entries\":" + entriesJson + "}");
}

template <typename SendFn>
static void handleFsOpWin(SendFn &&sendText, const JsonVal &msg) {
  std::string reqId = msg.getStr("reqId");
  if (reqId.empty())
    reqId = msg.getStr("requestId");
  if (reqId.empty())
    return;

  std::string op = toLowerAscii(msg.getStr("op"));
  std::string rawPath = msg.getStr("path");
  std::wstring wPath = normalizeWinFsPath(rawPath);
  if (rawPath.empty()) {
    sendText("{\"type\":\"fs_op_res\",\"reqId\":\"" + jsonEscape(reqId) +
                "\",\"ok\":false,\"error\":\"Path is required\"}");
    return;
  }

  if (op == "mkdir") {
    bool ok = ensureDirRecursive(wPath) && dirExists(wPath);
    sendText("{\"type\":\"fs_op_res\",\"reqId\":\"" + jsonEscape(reqId) +
                "\",\"ok\":" + std::string(ok ? "true" : "false") +
                (ok ? "" : ",\"error\":\"Failed creating directory\"") + "}");
    return;
  }
  if (op == "delete") {
    if (isProtectedWinSystemPath(wPath)) {
      sendText("{\"type\":\"fs_op_res\",\"reqId\":\"" + jsonEscape(reqId) +
                  "\",\"ok\":false,\"error\":\"Refusing to delete protected "
                  "system path\"}");
      return;
    }
    std::string delErr;
    bool ok = deletePathVerifyNative(wPath, delErr);
    sendText("{\"type\":\"fs_op_res\",\"reqId\":\"" + jsonEscape(reqId) +
                "\",\"ok\":" + std::string(ok ? "true" : "false") +
                (ok ? "" : (",\"error\":\"" + jsonEscape(delErr) + "\"")) +
                "}");
    return;
  }
  if (op == "stat") {
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(wPath.c_str(), GetFileExInfoStandard, &fad)) {
      sendText("{\"type\":\"fs_op_res\",\"reqId\":\"" + jsonEscape(reqId) +
                  "\",\"ok\":false,\"error\":\"Path not found\"}");
      return;
    }
    bool isDir = (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    uint64_t sz = isDir ? 0ULL
                        : ((static_cast<uint64_t>(fad.nFileSizeHigh) << 32) |
                           fad.nFileSizeLow);
    std::string mod = formatFileTimeLocal(fad.ftLastWriteTime);
    std::string perms = formatWinAttrMode(fad.dwFileAttributes);
    sendText("{\"type\":\"fs_op_res\",\"reqId\":\"" + jsonEscape(reqId) +
                "\",\"ok\":true,\"stat\":{\"path\":\"" +
                jsonEscape(wideToUtf8(wPath)) + "\",\"size\":" + fmtUint64(sz) +
                ",\"isDirectory\":" + std::string(isDir ? "true" : "false") +
                ",\"modified\":\"" + jsonEscape(mod) + "\",\"permissions\":\"" +
                jsonEscape(perms) + "\"}}");
    return;
  }
  sendText("{\"type\":\"fs_op_res\",\"reqId\":\"" + jsonEscape(reqId) +
              "\",\"ok\":false,\"error\":\"Unsupported fs_op operation\"}");
}

// ============================================================================
// Bounded Asynchronous RPC / FS Worker Pool (Never blocks main WS heartbeat
// loop)
// ============================================================================
class WinAsyncRpcRunner {
public:
  static constexpr size_t kNumWorkers = 4;
  static constexpr size_t kMaxQueueSize = 64;

  WinHttpWsClient *ws = nullptr;
  std::wstring selfDir;
  struct SharedState {
    volatile LONG refCount = 1;
    CRITICAL_SECTION qCs{};
    CRITICAL_SECTION wsCs{};
    HANDLE workSem = nullptr;
    HANDLE stopEvent = nullptr;
    volatile LONG stopFlag = 0;
    WinHttpWsClient *ws = nullptr;
    std::wstring selfDir;
    std::deque<JsonVal> queue;

    SharedState(WinHttpWsClient *wsPtr, const std::wstring &dir)
        : ws(wsPtr), selfDir(dir) {
      InitializeCriticalSection(&qCs);
      InitializeCriticalSection(&wsCs);
      workSem = CreateSemaphoreW(nullptr, 0,
                                 static_cast<LONG>(kMaxQueueSize + 16), nullptr);
      stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }
    ~SharedState() {
      if (workSem) CloseHandle(workSem);
      if (stopEvent) CloseHandle(stopEvent);
      DeleteCriticalSection(&wsCs);
      DeleteCriticalSection(&qCs);
    }
    void addRef() { InterlockedIncrement(&refCount); }
    void release() {
      if (InterlockedDecrement(&refCount) <= 0) delete this;
    }
    bool sendTextSafe(const std::string &txt) {
      EnterCriticalSection(&wsCs);
      bool ok = (ws && InterlockedCompareExchange(&stopFlag, 0, 0) == 0 && ws->sendText(txt));
      LeaveCriticalSection(&wsCs);
      return ok;
    }
  };

  SharedState *state = nullptr;
  std::vector<HANDLE> threads;

  WinAsyncRpcRunner(WinHttpWsClient *wsPtr, const std::wstring &dir) {
    state = new SharedState(wsPtr, dir);
    for (size_t i = 0; i < kNumWorkers; ++i) {
      state->addRef();
      HANDLE h = CreateThread(nullptr, 0, workerProc, state, 0, nullptr);
      if (h) threads.push_back(h);
      else state->release();
    }
  }

  ~WinAsyncRpcRunner() {
    stop();
    if (state) {
      state->release();
      state = nullptr;
    }
  }

  bool enqueue(JsonVal msg) {
    if (!state || InterlockedCompareExchange(&state->stopFlag, 0, 0) != 0)
      return false;
    EnterCriticalSection(&state->qCs);
    if (state->queue.size() >= kMaxQueueSize) {
      LeaveCriticalSection(&state->qCs);
      return false;
    }
    state->queue.push_back(std::move(msg));
    LeaveCriticalSection(&state->qCs);
    ReleaseSemaphore(state->workSem, 1, nullptr);
    return true;
  }

  void stop() {
    if (!state || InterlockedExchange(&state->stopFlag, 1) == 1)
      return;
    if (state->stopEvent)
      SetEvent(state->stopEvent);
    if (state->workSem && !threads.empty()) {
      ReleaseSemaphore(state->workSem, static_cast<LONG>(threads.size()), nullptr);
    }
    if (!threads.empty()) {
      DWORD wr = WaitForMultipleObjects(static_cast<DWORD>(threads.size()), threads.data(),
                                        TRUE, 5000);
      if (wr == WAIT_TIMEOUT || wr == WAIT_FAILED) {
        EnterCriticalSection(&state->wsCs);
        state->ws = nullptr;
        LeaveCriticalSection(&state->wsCs);
      } else {
        EnterCriticalSection(&state->wsCs);
        state->ws = nullptr;
        LeaveCriticalSection(&state->wsCs);
      }
      for (HANDLE h : threads)
        CloseHandle(h);
      threads.clear();
    } else {
      EnterCriticalSection(&state->wsCs);
      state->ws = nullptr;
      LeaveCriticalSection(&state->wsCs);
    }
  }

private:
  static DWORD WINAPI workerProc(LPVOID param) {
    auto *st = static_cast<SharedState *>(param);
    struct StateRel {
      SharedState *s;
      ~StateRel() { if (s) s->release(); }
    } rel{st};
    HANDLE waits[2] = {st->stopEvent, st->workSem};
    for (;;) {
      DWORD wr = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
      if (wr == WAIT_OBJECT_0 ||
          InterlockedCompareExchange(&st->stopFlag, 0, 0) != 0)
        break;
      JsonVal msg;
      bool has = false;
      EnterCriticalSection(&st->qCs);
      if (!st->queue.empty()) {
        msg = std::move(st->queue.front());
        st->queue.pop_front();
        has = true;
      }
      LeaveCriticalSection(&st->qCs);
      if (!has || InterlockedCompareExchange(&st->stopFlag, 0, 0) != 0)
        continue;
      auto safeSend = [st](const std::string &txt) {
        return st->sendTextSafe(txt);
      };
      std::string mtype = msg.getStr("type");
      if (mtype == "rpc_exec") {
        handleRpcExecWin(safeSend, st->selfDir, msg);
      } else if (mtype == "fs_list") {
        handleFsListWin(safeSend, msg);
      } else if (mtype == "fs_op") {
        handleFsOpWin(safeSend, msg);
      }
    }
    return 0;
  }
};

// ============================================================================
// Native VFT1 Streaming Binary File Transfer Engine (BCrypt SHA-256 +
// Backpressure)
// ============================================================================
class WinVftManager {
public:
  static constexpr uint32_t kVftDefaultChunk = 256 * 1024;
  static constexpr size_t kMaxConcurrentTransfers = 8;
  static constexpr size_t kMaxUploadQueueChunks = 32;

  struct UploadChunk {
    uint8_t flags = 0;
    uint32_t seq = 0;
    uint64_t offset = 0;
    std::string payload;
  };

  struct SharedVftCtx {
    volatile LONG refCount = 1;
    CRITICAL_SECTION wsCs{};
    WinHttpWsClient *ws = nullptr;
    volatile LONG stopFlag = 0;

    explicit SharedVftCtx(WinHttpWsClient *wsPtr) : ws(wsPtr) {
      InitializeCriticalSection(&wsCs);
    }
    ~SharedVftCtx() { DeleteCriticalSection(&wsCs); }
    void addRef() { InterlockedIncrement(&refCount); }
    void release() {
      if (InterlockedDecrement(&refCount) <= 0) delete this;
    }
    bool isStopped() { return InterlockedCompareExchange(&stopFlag, 0, 0) != 0; }
    bool isWsConnected() {
      EnterCriticalSection(&wsCs);
      bool ok = (ws && InterlockedCompareExchange(&stopFlag, 0, 0) == 0 && ws->isConnected());
      LeaveCriticalSection(&wsCs);
      return ok;
    }
    bool sendTextSafe(const std::string &txt) {
      EnterCriticalSection(&wsCs);
      bool ok = (ws && InterlockedCompareExchange(&stopFlag, 0, 0) == 0 && ws->sendText(txt));
      LeaveCriticalSection(&wsCs);
      return ok;
    }
    bool sendBinarySafe(const uint8_t *data, size_t len) {
      EnterCriticalSection(&wsCs);
      bool ok = (ws && InterlockedCompareExchange(&stopFlag, 0, 0) == 0 && ws->sendBinary(data, len));
      LeaveCriticalSection(&wsCs);
      return ok;
    }
    void sendFtErrorSafe(const std::string &transferId, const std::string &errMsg) {
      if (!isWsConnected()) return;
      sendTextSafe("{\"type\":\"ft_error\",\"transferId\":\"" +
                   jsonEscape(transferId) + "\",\"error\":\"" +
                   jsonEscape(errMsg) + "\"}");
    }
  };

  struct UploadSession {
    volatile LONG refCount = 1;
    SharedVftCtx *ctx = nullptr;
    std::string transferId;
    std::wstring targetPath;
    std::wstring partPath;
    std::string expectedSha256;
    uint32_t chunkSize = kVftDefaultChunk;
    HANDLE hFile = INVALID_HANDLE_VALUE;
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    CRITICAL_SECTION qCs{};
    HANDLE qEvent = nullptr;
    HANDLE hThread = nullptr;
    std::deque<UploadChunk> chunks;
    bool finishReceived = false;
    bool hasFinishTotalBytes = false;
    uint64_t finishTotalBytes = 0;
    bool hasFinishTotalChunks = false;
    uint32_t finishTotalChunks = 0;
    std::string finishSha256;
    volatile LONG cancelled = 0;

    UploadSession() { InitializeCriticalSection(&qCs); }
    ~UploadSession() {
      if (qEvent) CloseHandle(qEvent);
      DeleteCriticalSection(&qCs);
      if (ctx) ctx->release();
    }
    void addRef() { InterlockedIncrement(&refCount); }
    void release() {
      if (InterlockedDecrement(&refCount) <= 0) delete this;
    }
  };

  struct DownloadSession {
    volatile LONG refCount = 1;
    SharedVftCtx *ctx = nullptr;
    std::string transferId;
    std::wstring targetPath;
    uint64_t reqOffset = 0;
    bool hasReqLength = false;
    uint64_t reqLength = 0;
    CRITICAL_SECTION crCs{};
    HANDLE crEvent = nullptr;
    HANDLE hThread = nullptr;
    uint64_t creditBytes = 0;
    uint64_t creditChunks = 0;
    bool byteCreditMode = false;
    volatile LONG cancelled = 0;

    DownloadSession() { InitializeCriticalSection(&crCs); }
    ~DownloadSession() {
      if (crEvent) CloseHandle(crEvent);
      DeleteCriticalSection(&crCs);
      if (ctx) ctx->release();
    }
    void addRef() { InterlockedIncrement(&refCount); }
    void release() {
      if (InterlockedDecrement(&refCount) <= 0) delete this;
    }
  };

  SharedVftCtx *ctx = nullptr;
  CRITICAL_SECTION mapCs{};
  std::vector<UploadSession *> uploads;
  std::vector<DownloadSession *> downloads;

  explicit WinVftManager(WinHttpWsClient *wsPtr) {
    ctx = new SharedVftCtx(wsPtr);
    InitializeCriticalSection(&mapCs);
  }

  ~WinVftManager() {
    stopAll();
    DeleteCriticalSection(&mapCs);
    if (ctx) {
      ctx->release();
      ctx = nullptr;
    }
  }

  void sendFtError(const std::string &transferId, const std::string &errMsg) {
    if (ctx) ctx->sendFtErrorSafe(transferId, errMsg);
  }

  static uint32_t readU32BE(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
  }

  static uint64_t readU64BE(const uint8_t *p) {
    return (static_cast<uint64_t>(p[0]) << 56) |
           (static_cast<uint64_t>(p[1]) << 48) |
           (static_cast<uint64_t>(p[2]) << 40) |
           (static_cast<uint64_t>(p[3]) << 32) |
           (static_cast<uint64_t>(p[4]) << 24) |
           (static_cast<uint64_t>(p[5]) << 16) |
           (static_cast<uint64_t>(p[6]) << 8) | static_cast<uint64_t>(p[7]);
  }

  static std::vector<uint8_t>
  encodeVftFrame(const std::string &transferId, uint8_t flags, uint32_t seq,
                 uint64_t offset, const uint8_t *payload, size_t payloadLen) {
    uint8_t tidLen =
        static_cast<uint8_t>(std::min<size_t>(128, transferId.size()));
    std::vector<uint8_t> out(18 + tidLen + payloadLen);
    out[0] = 'V';
    out[1] = 'F';
    out[2] = 'T';
    out[3] = '1';
    out[4] = flags;
    out[5] = tidLen;
    std::memcpy(&out[6], transferId.data(), tidLen);
    size_t pos = 6 + tidLen;
    out[pos + 0] = static_cast<uint8_t>((seq >> 24) & 0xFF);
    out[pos + 1] = static_cast<uint8_t>((seq >> 16) & 0xFF);
    out[pos + 2] = static_cast<uint8_t>((seq >> 8) & 0xFF);
    out[pos + 3] = static_cast<uint8_t>(seq & 0xFF);
    out[pos + 4] = static_cast<uint8_t>((offset >> 56) & 0xFF);
    out[pos + 5] = static_cast<uint8_t>((offset >> 48) & 0xFF);
    out[pos + 6] = static_cast<uint8_t>((offset >> 40) & 0xFF);
    out[pos + 7] = static_cast<uint8_t>((offset >> 32) & 0xFF);
    out[pos + 8] = static_cast<uint8_t>((offset >> 24) & 0xFF);
    out[pos + 9] = static_cast<uint8_t>((offset >> 16) & 0xFF);
    out[pos + 10] = static_cast<uint8_t>((offset >> 8) & 0xFF);
    out[pos + 11] = static_cast<uint8_t>(offset & 0xFF);
    if (payloadLen > 0 && payload) {
      std::memcpy(&out[18 + tidLen], payload, payloadLen);
    }
    return out;
  }

  static bool finishSha256Hex(BCRYPT_ALG_HANDLE &hAlg,
                              BCRYPT_HASH_HANDLE &hHash, std::string &outHex) {
    BYTE digest[32]{};
    bool ok =
        (hHash && BCryptFinishHash(hHash, digest, sizeof(digest), 0) == 0);
    if (hHash) {
      BCryptDestroyHash(hHash);
      hHash = nullptr;
    }
    if (hAlg) {
      BCryptCloseAlgorithmProvider(hAlg, 0);
      hAlg = nullptr;
    }
    if (!ok)
      return false;
    char hex[65]{};
    for (int i = 0; i < 32; ++i)
      std::snprintf(hex + i * 2, 3, "%02x", digest[i]);
    outHex = hex;
    return true;
  }

  void handleOpenWrite(const JsonVal &msg) {
    std::string tid = trimAscii(msg.getStr("transferId"));
    if (tid.empty())
      tid = trimAscii(msg.getStr("tid"));
    std::string rawPath = msg.getStr("path");
    if (tid.empty() || tid.size() > 128 || rawPath.empty()) {
      if (!tid.empty())
        sendFtError(tid, "Invalid ft_open_write parameters");
      return;
    }

    reapFinished();
    EnterCriticalSection(&mapCs);
    if (uploads.size() >= kMaxConcurrentTransfers) {
      LeaveCriticalSection(&mapCs);
      sendFtError(tid, "Too many concurrent VFT1 uploads");
      return;
    }
    for (auto *u : uploads) {
      if (u->transferId == tid) {
        LeaveCriticalSection(&mapCs);
        sendFtError(tid, "Duplicate VFT1 upload transferId");
        return;
      }
    }

    auto *up = new UploadSession();
    ctx->addRef();
    up->ctx = ctx;
    up->transferId = tid;
    up->targetPath = normalizeWinFsPath(rawPath);
    up->expectedSha256 = toLowerAscii(trimAscii(msg.getStr("sha256")));
    int64_t reqChunk = msg.getInt("chunkSize", kVftDefaultChunk);
    up->chunkSize = static_cast<uint32_t>(std::max<int64_t>(
        128 * 1024, std::min<int64_t>(kVftDefaultChunk, reqChunk)));
    up->qEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    uploads.push_back(up);
    LeaveCriticalSection(&mapCs);

    up->addRef();
    up->hThread = CreateThread(nullptr, 0, uploadWorkerProc, up, 0, nullptr);
    if (!up->hThread) {
      up->release();
      EnterCriticalSection(&mapCs);
      for (size_t i = 0; i < uploads.size(); ++i) {
        if (uploads[i] == up) {
          uploads.erase(uploads.begin() + i);
          break;
        }
      }
      LeaveCriticalSection(&mapCs);
      up->release();
      sendFtError(tid, "Failed starting upload worker thread");
    }
  }

  void handleInboundVftFrame(const std::string &raw) {
    if (raw.size() < 18 || std::memcmp(raw.data(), "VFT1", 4) != 0)
      return;
    const uint8_t *p = reinterpret_cast<const uint8_t *>(raw.data());
    uint8_t flags = p[4];
    uint8_t tidLen = p[5];
    if (tidLen == 0 || tidLen > 128 ||
        static_cast<size_t>(18 + tidLen) > raw.size())
      return;
    std::string tid(raw.data() + 6, tidLen);
    uint32_t seq = readU32BE(p + 6 + tidLen);
    uint64_t offset = readU64BE(p + 10 + tidLen);
    std::string payload = raw.substr(18 + tidLen);

    EnterCriticalSection(&mapCs);
    UploadSession *target = nullptr;
    for (auto *u : uploads) {
      if (u->transferId == tid) {
        target = u;
        break;
      }
    }
    if (target) {
      EnterCriticalSection(&target->qCs);
      if (target->chunks.size() < kMaxUploadQueueChunks) {
        target->chunks.push_back(
            UploadChunk{flags, seq, offset, std::move(payload)});
        SetEvent(target->qEvent);
      } else {
        InterlockedExchange(&target->cancelled, 1);
        SetEvent(target->qEvent);
      }
      LeaveCriticalSection(&target->qCs);
    }
    LeaveCriticalSection(&mapCs);
  }

  void handleFinish(const JsonVal &msg) {
    std::string tid = trimAscii(msg.getStr("transferId"));
    if (tid.empty())
      tid = trimAscii(msg.getStr("tid"));
    if (tid.empty())
      return;
    EnterCriticalSection(&mapCs);
    for (auto *u : uploads) {
      if (u->transferId == tid) {
        EnterCriticalSection(&u->qCs);
        u->finishReceived = true;
        if (const JsonVal *tb = msg.get("totalBytes");
            tb && tb->type == JsonVal::J_NUM) {
          u->hasFinishTotalBytes = true;
          u->finishTotalBytes = static_cast<uint64_t>(tb->numVal);
        }
        if (const JsonVal *tc = msg.get("totalChunks");
            tc && tc->type == JsonVal::J_NUM) {
          u->hasFinishTotalChunks = true;
          u->finishTotalChunks = static_cast<uint32_t>(tc->numVal);
        }
        u->finishSha256 = toLowerAscii(trimAscii(msg.getStr("sha256")));
        LeaveCriticalSection(&u->qCs);
        SetEvent(u->qEvent);
        break;
      }
    }
    LeaveCriticalSection(&mapCs);
  }

  void handleOpenRead(const JsonVal &msg) {
    std::string tid = trimAscii(msg.getStr("transferId"));
    if (tid.empty())
      tid = trimAscii(msg.getStr("tid"));
    std::string rawPath = msg.getStr("path");
    if (tid.empty() || tid.size() > 128 || rawPath.empty()) {
      if (!tid.empty())
        sendFtError(tid, "Invalid ft_open_read parameters");
      return;
    }

    reapFinished();
    EnterCriticalSection(&mapCs);
    if (downloads.size() >= kMaxConcurrentTransfers) {
      LeaveCriticalSection(&mapCs);
      sendFtError(tid, "Too many concurrent VFT1 downloads");
      return;
    }
    for (auto *d : downloads) {
      if (d->transferId == tid) {
        LeaveCriticalSection(&mapCs);
        sendFtError(tid, "Duplicate VFT1 download transferId");
        return;
      }
    }
    auto *dl = new DownloadSession();
    ctx->addRef();
    dl->ctx = ctx;
    dl->transferId = tid;
    dl->targetPath = normalizeWinFsPath(rawPath);
    if (const JsonVal *ov = msg.get("offset");
        ov && ov->type == JsonVal::J_NUM && ov->numVal > 0) {
      dl->reqOffset = static_cast<uint64_t>(ov->numVal);
    }
    if (const JsonVal *lv = msg.get("length");
        lv && lv->type == JsonVal::J_NUM && lv->numVal >= 0) {
      dl->hasReqLength = true;
      dl->reqLength = static_cast<uint64_t>(lv->numVal);
    }
    dl->crEvent = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    downloads.push_back(dl);
    LeaveCriticalSection(&mapCs);

    dl->addRef();
    dl->hThread = CreateThread(nullptr, 0, downloadWorkerProc, dl, 0, nullptr);
    if (!dl->hThread) {
      dl->release();
      EnterCriticalSection(&mapCs);
      for (size_t i = 0; i < downloads.size(); ++i) {
        if (downloads[i] == dl) {
          downloads.erase(downloads.begin() + i);
          break;
        }
      }
      LeaveCriticalSection(&mapCs);
      dl->release();
      sendFtError(tid, "Failed starting download worker thread");
    }
  }

  void handleCredit(const JsonVal &msg) {
    std::string tid = trimAscii(msg.getStr("transferId"));
    if (tid.empty())
      tid = trimAscii(msg.getStr("tid"));
    if (tid.empty())
      return;
    int64_t addBytes = msg.getInt("creditBytes", 0);
    int64_t addChunks = msg.getInt(
        "credits", msg.getInt("creditChunks", msg.getInt("grant", 0)));
    EnterCriticalSection(&mapCs);
    for (auto *d : downloads) {
      if (d->transferId == tid) {
        EnterCriticalSection(&d->crCs);
        if (addBytes > 0) {
          d->byteCreditMode = true;
          d->creditBytes += static_cast<uint64_t>(addBytes);
        }
        if (addChunks > 0) {
          d->creditChunks += static_cast<uint64_t>(addChunks);
        }
        LeaveCriticalSection(&d->crCs);
        SetEvent(d->crEvent);
        break;
      }
    }
    LeaveCriticalSection(&mapCs);
  }

  void handleCancel(const JsonVal &msg) {
    std::string tid = trimAscii(msg.getStr("transferId"));
    if (tid.empty())
      tid = trimAscii(msg.getStr("tid"));
    if (tid.empty())
      return;
    EnterCriticalSection(&mapCs);
    for (auto *u : uploads) {
      if (u->transferId == tid) {
        InterlockedExchange(&u->cancelled, 1);
        SetEvent(u->qEvent);
      }
    }
    for (auto *d : downloads) {
      if (d->transferId == tid) {
        InterlockedExchange(&d->cancelled, 1);
        SetEvent(d->crEvent);
      }
    }
    LeaveCriticalSection(&mapCs);
  }

  void reapFinished() {
    EnterCriticalSection(&mapCs);
    for (size_t i = 0; i < uploads.size();) {
      UploadSession *u = uploads[i];
      if (u->hThread && WaitForSingleObject(u->hThread, 0) == WAIT_OBJECT_0) {
        CloseHandle(u->hThread);
        u->hThread = nullptr;
        u->release();
        uploads.erase(uploads.begin() + i);
      } else {
        ++i;
      }
    }
    for (size_t i = 0; i < downloads.size();) {
      DownloadSession *d = downloads[i];
      if (d->hThread && WaitForSingleObject(d->hThread, 0) == WAIT_OBJECT_0) {
        CloseHandle(d->hThread);
        d->hThread = nullptr;
        d->release();
        downloads.erase(downloads.begin() + i);
      } else {
        ++i;
      }
    }
    LeaveCriticalSection(&mapCs);
  }

  void stopAll() {
    if (ctx) InterlockedExchange(&ctx->stopFlag, 1);
    std::vector<HANDLE> waitHandles;
    EnterCriticalSection(&mapCs);
    for (auto *u : uploads) {
      InterlockedExchange(&u->cancelled, 1);
      SetEvent(u->qEvent);
      if (u->hThread)
        waitHandles.push_back(u->hThread);
    }
    for (auto *d : downloads) {
      InterlockedExchange(&d->cancelled, 1);
      SetEvent(d->crEvent);
      if (d->hThread)
        waitHandles.push_back(d->hThread);
    }
    LeaveCriticalSection(&mapCs);
    if (!waitHandles.empty()) {
      DWORD wr = WaitForMultipleObjects(static_cast<DWORD>(waitHandles.size()),
                                        waitHandles.data(), TRUE, 10000);
      if (wr == WAIT_TIMEOUT && ctx) {
        EnterCriticalSection(&ctx->wsCs);
        ctx->ws = nullptr;
        LeaveCriticalSection(&ctx->wsCs);
      }
    } else if (ctx) {
      EnterCriticalSection(&ctx->wsCs);
      ctx->ws = nullptr;
      LeaveCriticalSection(&ctx->wsCs);
    }
    EnterCriticalSection(&mapCs);
    for (auto *u : uploads) {
      if (u->hThread) {
        CloseHandle(u->hThread);
        u->hThread = nullptr;
      }
      u->release();
    }
    uploads.clear();
    for (auto *d : downloads) {
      if (d->hThread) {
        CloseHandle(d->hThread);
        d->hThread = nullptr;
      }
      d->release();
    }
    downloads.clear();
    LeaveCriticalSection(&mapCs);
  }

private:
  static DWORD WINAPI uploadWorkerProc(LPVOID param) {
    auto *up = static_cast<UploadSession *>(param);
    struct UpRel {
      UploadSession *s;
      ~UpRel() { if (s) s->release(); }
    } rel{up};
    SharedVftCtx *ctx = up->ctx;

    auto cleanupPart = [&]() {
      if (up->hHash) {
        BCryptDestroyHash(up->hHash);
        up->hHash = nullptr;
      }
      if (up->hAlg) {
        BCryptCloseAlgorithmProvider(up->hAlg, 0);
        up->hAlg = nullptr;
      }
      if (up->hFile != INVALID_HANDLE_VALUE) {
        CloseHandle(up->hFile);
        up->hFile = INVALID_HANDLE_VALUE;
      }
      if (!up->partPath.empty())
        DeleteFileW(up->partPath.c_str());
    };

    DWORD tAttr = GetFileAttributesW(up->targetPath.c_str());
    if (tAttr != INVALID_FILE_ATTRIBUTES &&
        ((tAttr & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
         (tAttr & FILE_ATTRIBUTE_REPARSE_POINT) != 0)) {
      ctx->sendFtErrorSafe(up->transferId,
                       "Target path is a directory or reparse point");
      return 1;
    }
    size_t slashPos = up->targetPath.find_last_of(L"\\/");
    if (slashPos != std::wstring::npos && slashPos > 2) {
      ensureDirRecursive(up->targetPath.substr(0, slashPos));
    }

    up->partPath =
        up->targetPath + L".vitrine-" + utf8ToWide(randomHexStr(6)) + L".part";
    up->hFile = CreateFileW(
        up->partPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (up->hFile == INVALID_HANDLE_VALUE) {
      ctx->sendFtErrorSafe(up->transferId,
                       "Failed creating staging part file (Win32 " +
                           fmtInt(GetLastError()) + ")");
      return 1;
    }

    if (BCryptOpenAlgorithmProvider(&up->hAlg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                    0) != 0 ||
        BCryptCreateHash(up->hAlg, &up->hHash, nullptr, 0, nullptr, 0, 0) !=
            0) {
      cleanupPart();
      ctx->sendFtErrorSafe(up->transferId,
                       "Failed initializing SHA-256 hash provider");
      return 1;
    }

    if (!ctx->sendTextSafe(
            "{\"type\":\"ft_ack\",\"transferId\":\"" +
            jsonEscape(up->transferId) + "\",\"ok\":true,\"chunkSize\":" +
            fmtInt(up->chunkSize) + ",\"credits\":8,\"creditBytes\":" +
            fmtUint64(8ULL * up->chunkSize) + "}")) {
      cleanupPart();
      return 1;
    }

    uint32_t expectedSeq = 0;
    uint64_t expectedOffset = 0;
    uint64_t bytesWritten = 0;
    uint32_t uncreditedChunks = 0;
    uint64_t uncreditedBytes = 0;

    for (;;) {
      if (InterlockedCompareExchange(&up->cancelled, 0, 0) != 0 ||
          ctx->isStopped() || !ctx->isWsConnected()) {
        cleanupPart();
        return 1;
      }

      std::deque<UploadChunk> batch;
      bool doneFinish = false;
      uint64_t finBytes = 0;
      uint32_t finChunks = 0;
      bool hasFinBytes = false;
      bool hasFinChunks = false;
      std::string finSha;

      EnterCriticalSection(&up->qCs);
      batch.swap(up->chunks);
      if (batch.empty() && up->finishReceived) {
        doneFinish = true;
        hasFinBytes = up->hasFinishTotalBytes;
        finBytes = up->finishTotalBytes;
        hasFinChunks = up->hasFinishTotalChunks;
        finChunks = up->finishTotalChunks;
        finSha = up->finishSha256;
      }
      LeaveCriticalSection(&up->qCs);

      if (batch.empty() && !doneFinish) {
        DWORD wr = WaitForSingleObject(up->qEvent, 45000);
        if (wr == WAIT_TIMEOUT) {
          cleanupPart();
          ctx->sendFtErrorSafe(up->transferId,
                           "VFT1 upload timed out waiting for data");
          return 1;
        }
        continue;
      }

      for (const auto &ch : batch) {
        if (ch.seq != expectedSeq || ch.offset != expectedOffset) {
          cleanupPart();
          ctx->sendFtErrorSafe(up->transferId, "Out-of-order VFT1 upload chunk");
          return 1;
        }
        if (!ch.payload.empty()) {
          if (!writeBytesWithHandle(up->hFile, ch.payload.data(),
                                    ch.payload.size())) {
            cleanupPart();
            ctx->sendFtErrorSafe(up->transferId,
                             "Disk write error during VFT1 upload (Win32 " +
                                 fmtInt(GetLastError()) + ")");
            return 1;
          }
          if (BCryptHashData(up->hHash,
                             reinterpret_cast<PUCHAR>(
                                 const_cast<char *>(ch.payload.data())),
                             static_cast<ULONG>(ch.payload.size()), 0) != 0) {
            cleanupPart();
            ctx->sendFtErrorSafe(up->transferId,
                             "SHA-256 hash update failed during VFT1 upload");
            return 1;
          }
          bytesWritten += ch.payload.size();
          expectedOffset += ch.payload.size();
          uncreditedBytes += ch.payload.size();
        }
        expectedSeq += 1;
        uncreditedChunks += 1;
      }

      if (uncreditedChunks >= 2 || uncreditedBytes >= 512 * 1024) {
        ctx->sendTextSafe("{\"type\":\"ft_credit\",\"transferId\":\"" +
                          jsonEscape(up->transferId) +
                          "\",\"credits\":" + fmtInt(uncreditedChunks) +
                          ",\"creditBytes\":" + fmtUint64(uncreditedBytes) +
                          "}");
        uncreditedChunks = 0;
        uncreditedBytes = 0;
      }

      if (doneFinish) {
        if ((hasFinBytes && finBytes != bytesWritten) ||
            (hasFinChunks && finChunks != expectedSeq)) {
          cleanupPart();
          ctx->sendFtErrorSafe(
              up->transferId,
              "VFT1 upload byte/chunk count mismatch on ft_finish");
          return 1;
        }
        std::string actualSha;
        if (!finishSha256Hex(up->hAlg, up->hHash, actualSha)) {
          cleanupPart();
          ctx->sendFtErrorSafe(up->transferId,
                           "Failed finalizing VFT1 upload SHA-256");
          return 1;
        }
        if ((!up->expectedSha256.empty() && actualSha != up->expectedSha256) ||
            (!finSha.empty() && actualSha != finSha)) {
          cleanupPart();
          ctx->sendFtErrorSafe(up->transferId, "VFT1 upload SHA-256 mismatch");
          return 1;
        }
        FlushFileBuffers(up->hFile);
        CloseHandle(up->hFile);
        up->hFile = INVALID_HANDLE_VALUE;
        if (!MoveFileExW(up->partPath.c_str(), up->targetPath.c_str(),
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
          DWORD mErr = GetLastError();
          DeleteFileW(up->partPath.c_str());
          ctx->sendFtErrorSafe(up->transferId,
                           "Failed replacing destination file (Win32 " +
                               fmtInt(mErr) + ")");
          return 1;
        }
        ctx->sendTextSafe(
            "{\"type\":\"ft_complete\",\"transferId\":\"" +
            jsonEscape(up->transferId) +
            "\",\"ok\":true,\"bytesWritten\":" + fmtUint64(bytesWritten) +
            ",\"sha256\":\"" + actualSha + "\",\"verified\":true}");
        return 0;
      }
    }
  }

  static DWORD WINAPI downloadWorkerProc(LPVOID param) {
    auto *dl = static_cast<DownloadSession *>(param);
    struct DlRel {
      DownloadSession *s;
      ~DlRel() { if (s) s->release(); }
    } rel{dl};
    SharedVftCtx *ctx = dl->ctx;

    HANDLE hFile =
        CreateFileW(dl->targetPath.c_str(), GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                    FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
      ctx->sendFtErrorSafe(dl->transferId,
                       "Cannot open remote file for reading (Win32 " +
                           fmtInt(GetLastError()) + ")");
      return 1;
    }

    BY_HANDLE_FILE_INFORMATION bhfi{};
    LARGE_INTEGER fileSz{};
    if (!GetFileInformationByHandle(hFile, &bhfi) ||
        (bhfi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (bhfi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        !GetFileSizeEx(hFile, &fileSz) || fileSz.QuadPart < 0) {
      CloseHandle(hFile);
      ctx->sendFtErrorSafe(dl->transferId,
                       "Target path is not a readable regular file");
      return 1;
    }

    uint64_t totalSize = static_cast<uint64_t>(fileSz.QuadPart);
    uint64_t startOff = std::min(totalSize, dl->reqOffset);
    uint64_t maxAvail = totalSize - startOff;
    uint64_t sliceSize =
        dl->hasReqLength ? std::min(maxAvail, dl->reqLength) : maxAvail;

    if (startOff > 0) {
      LARGE_INTEGER li{};
      li.QuadPart = static_cast<LONGLONG>(startOff);
      if (!SetFilePointerEx(hFile, li, nullptr, FILE_BEGIN)) {
        CloseHandle(hFile);
        ctx->sendFtErrorSafe(dl->transferId, "Failed seeking file offset");
        return 1;
      }
    }

    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr,
                                    0) != 0 ||
        BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) != 0) {
      if (hHash)
        BCryptDestroyHash(hHash);
      if (hAlg)
        BCryptCloseAlgorithmProvider(hAlg, 0);
      CloseHandle(hFile);
      ctx->sendFtErrorSafe(dl->transferId,
                       "Failed initializing SHA-256 hash provider");
      return 1;
    }

    if (!ctx->sendTextSafe(
                        "{\"type\":\"ft_meta\",\"transferId\":\"" +
                        jsonEscape(dl->transferId) +
                        "\",\"ok\":true,\"size\":" + fmtUint64(sliceSize) +
                        ",\"totalSize\":" + fmtUint64(totalSize) +
                        ",\"chunkSize\":" + fmtInt(kVftDefaultChunk) + "}")) {
      if (hHash)
        BCryptDestroyHash(hHash);
      if (hAlg)
        BCryptCloseAlgorithmProvider(hAlg, 0);
      CloseHandle(hFile);
      return 1;
    }

    if (sliceSize == 0) {
      CloseHandle(hFile);
      std::string emptySha;
      finishSha256Hex(hAlg, hHash, emptySha);
      ctx->sendTextSafe("{\"type\":\"ft_complete\",\"transferId\":\"" +
                        jsonEscape(dl->transferId) +
                        "\",\"ok\":true,\"totalBytes\":0,\"sha256\":\"" +
                        emptySha + "\"}");
      std::vector<uint8_t> eofFrame =
          encodeVftFrame(dl->transferId, 0x01, 0, startOff, nullptr, 0);
      ctx->sendBinarySafe(eofFrame.data(), eofFrame.size());
      return 0;
    }

    std::vector<uint8_t> readBuf(kVftDefaultChunk);
    uint32_t seq = 0;
    uint64_t curOffset = startOff;
    uint64_t sentBytes = 0;

    while (sentBytes < sliceSize) {
      if (InterlockedCompareExchange(&dl->cancelled, 0, 0) != 0 ||
          ctx->isStopped() || !ctx->isWsConnected()) {
        if (hHash)
          BCryptDestroyHash(hHash);
        if (hAlg)
          BCryptCloseAlgorithmProvider(hAlg, 0);
        CloseHandle(hFile);
        return 1;
      }

      uint64_t grantBytes = 0;
      EnterCriticalSection(&dl->crCs);
      if (dl->byteCreditMode) {
        if (dl->creditBytes > 0) {
          grantBytes = std::min<uint64_t>(dl->creditBytes, kVftDefaultChunk);
        }
      } else if (dl->creditChunks > 0) {
        grantBytes = kVftDefaultChunk;
      }
      LeaveCriticalSection(&dl->crCs);

      if (grantBytes == 0) {
        DWORD wr = WaitForSingleObject(dl->crEvent, 45000);
        if (wr == WAIT_TIMEOUT) {
          if (hHash)
            BCryptDestroyHash(hHash);
          if (hAlg)
            BCryptCloseAlgorithmProvider(hAlg, 0);
          CloseHandle(hFile);
          ctx->sendFtErrorSafe(dl->transferId,
                           "VFT1 download timed out waiting for ft_credit");
          return 1;
        }
        continue;
      }

      DWORD toRead = static_cast<DWORD>(
          std::min<uint64_t>(sliceSize - sentBytes, grantBytes));
      DWORD got = 0;
      if (!ReadFile(hFile, readBuf.data(), toRead, &got, nullptr) || got == 0) {
        if (hHash)
          BCryptDestroyHash(hHash);
        if (hAlg)
          BCryptCloseAlgorithmProvider(hAlg, 0);
        CloseHandle(hFile);
        ctx->sendFtErrorSafe(dl->transferId,
                         "Unexpected read failure during VFT1 download");
        return 1;
      }

      if (BCryptHashData(hHash, readBuf.data(), got, 0) != 0) {
        if (hHash)
          BCryptDestroyHash(hHash);
        if (hAlg)
          BCryptCloseAlgorithmProvider(hAlg, 0);
        CloseHandle(hFile);
        ctx->sendFtErrorSafe(dl->transferId,
                         "SHA-256 hash update failed during VFT1 download");
        return 1;
      }

      EnterCriticalSection(&dl->crCs);
      if (dl->byteCreditMode) {
        dl->creditBytes =
            (dl->creditBytes >= got) ? (dl->creditBytes - got) : 0;
      } else if (dl->creditChunks > 0) {
        dl->creditChunks -= 1;
      }
      LeaveCriticalSection(&dl->crCs);

      std::vector<uint8_t> frame = encodeVftFrame(
          dl->transferId, 0, seq, curOffset, readBuf.data(), got);
      if (!ctx->sendBinarySafe(frame.data(), frame.size())) {
        if (hHash)
          BCryptDestroyHash(hHash);
        if (hAlg)
          BCryptCloseAlgorithmProvider(hAlg, 0);
        CloseHandle(hFile);
        return 1;
      }
      seq += 1;
      curOffset += got;
      sentBytes += got;
    }

    CloseHandle(hFile);
    std::string finalSha;
    if (!finishSha256Hex(hAlg, hHash, finalSha)) {
      ctx->sendFtErrorSafe(dl->transferId,
                       "Failed finalizing VFT1 download SHA-256");
      return 1;
    }
    ctx->sendTextSafe("{\"type\":\"ft_complete\",\"transferId\":\"" +
                      jsonEscape(dl->transferId) +
                      "\",\"ok\":true,\"totalBytes\":" + fmtUint64(sentBytes) +
                      ",\"sha256\":\"" + finalSha + "\"}");
    return 0;
  }
};

// Reconnect jitter: spread out reconnect attempts across the fleet so agents do
// not all retry in lockstep after server maintenance. Applies about +/-20%
// random jitter to a base delay, limiting the absolute shift to maxAbsShiftMs
// (0 = no limit). The result never drops below 1000 ms. When maxMs > 0 the
// result is also capped at maxMs (used for the WS backoff, capped at 72000 ms
// so no agent ever waits much longer than the existing 60 s cap). The RNG is a
// std::mt19937 seeded once from OS entropy (BCryptGenRandom) mixed with the
// current time and pid, so agents started together still get different
// sequences.
static bool isValidLowerHex64Win(const std::string &s) {
  if (s.size() != 64)
    return false;
  for (unsigned char ch : s) {
    if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
      return false;
  }
  return true;
}

static JsonVal stripLocalVideoPathFromPrivacyMsg(const JsonVal &msg) {
  const JsonVal *th = msg.get("holdTheme");
  if (!th || th->type != JsonVal::J_OBJ || !th->get("localVideoPath"))
    return msg;
  JsonVal out = msg;
  JsonVal thClean;
  thClean.type = JsonVal::J_OBJ;
  for (const auto &kv : th->objVal) {
    if (kv.first == "localVideoPath")
      continue;
    thClean.setObj(kv.first, kv.second);
  }
  out.setObj("holdTheme", std::move(thClean));
  return out;
}

static JsonVal preparePrivacyModeMessage(const JsonVal &rawMsg,
                                           const std::string &srv,
                                           const std::string &tok,
                                           const std::wstring &selfDir,
                                           bool allowSelfSigned) {
  JsonVal msg = stripLocalVideoPathFromPrivacyMsg(rawMsg);
  if (!msg.getBool("blankScreen", false))
    return msg;
  const JsonVal *th = msg.get("holdTheme");
  if (!th || th->type != JsonVal::J_OBJ)
    return msg;
  if (toLowerAscii(trimAscii(th->getStr("mode", ""))) != "video")
    return msg;

  std::string videoUrl = trimAscii(th->getStr("videoUrl", ""));
  std::string videoSha256 = toLowerAscii(trimAscii(th->getStr("videoSha256", "")));
  if (videoUrl.empty() || !isValidLowerHex64Win(videoSha256))
    return msg;

  std::string fullUrl;
  if (videoUrl.rfind("/api/", 0) == 0 &&
      videoUrl.find("..") == std::string::npos &&
      videoUrl.find('\\') == std::string::npos &&
      videoUrl.find('\r') == std::string::npos &&
      videoUrl.find('\n') == std::string::npos) {
    std::string base = srv;
    while (!base.empty() && base.back() == '/')
      base.pop_back();
    fullUrl = base + videoUrl;
  } else {
    // Reject arbitrary off-server or traversal URLs; only clean /api/ paths are permitted.
    return msg;
  }

  std::string hintName =
      toLowerAscii(trimAscii(th->getStr("videoFilename", videoUrl)));
  std::wstring ext = L".mp4";
  if (hintName.size() >= 5 &&
      hintName.compare(hintName.size() - 5, 5, ".webm") == 0) {
    ext = L".webm";
  }

  std::wstring cacheDir = selfDir;
  if (!cacheDir.empty() && cacheDir.back() != L'\\' && cacheDir.back() != L'/')
    cacheDir += L'\\';
  cacheDir += L"hold-themes";
  CreateDirectoryW(cacheDir.c_str(), nullptr);
  if (!isSafeDirectoryNoReparse(cacheDir))
    return msg;

  std::wstring targetPath =
      cacheDir + L"\\" + utf8ToWide(videoSha256) + ext;
  std::string existingHex;
  bool verified =
      isRegularNonReparseFileWin(targetPath) &&
      computeFileSha256HexNoReparseWin(targetPath, existingHex) &&
      toLowerAscii(existingHex) == videoSha256;

  if (!verified) {
    std::string dlErr;
    std::vector<std::pair<std::string, std::string>> hdrs = {
        {"x-vitrine-agent-token", tok}};
    if (httpDownloadToFile(fullUrl, targetPath, allowSelfSigned, dlErr, 25000,
                           hdrs)) {
      existingHex.clear();
      verified = isRegularNonReparseFileWin(targetPath) &&
                 computeFileSha256HexNoReparseWin(targetPath, existingHex) &&
                 toLowerAscii(existingHex) == videoSha256;
      if (!verified) {
        DeleteFileW(targetPath.c_str());
      }
    }
  }

  if (!verified)
    return msg;

  JsonVal out = msg;
  JsonVal thCopy = *th;
  JsonVal lv;
  lv.type = JsonVal::J_STR;
  lv.strVal = wideToUtf8(targetPath);
  thCopy.setObj("localVideoPath", std::move(lv));
  out.setObj("holdTheme", std::move(thCopy));
  return out;
}

static std::mt19937 &reconnectJitterRng() {
  static std::mt19937 rng = [] {
    uint8_t entropy[8] = {0};
    fillRandomBytes(entropy, sizeof(entropy));
    uint64_t e = 0;
    for (size_t i = 0; i < sizeof(entropy); ++i)
      e = (e << 8) | entropy[i];
    const uint64_t nowSec = static_cast<uint64_t>(::time(nullptr));
    std::seed_seq seq{static_cast<uint32_t>(e), static_cast<uint32_t>(e >> 32),
                      static_cast<uint32_t>(nowSec),
                      static_cast<uint32_t>(nowSec >> 32),
                      static_cast<uint32_t>(GetCurrentProcessId())};
    return std::mt19937(seq);
  }();
  return rng;
}

static uint64_t jitterReconnectDelayMs(uint64_t baseMs,
                                       uint64_t maxAbsShiftMs = 0,
                                       uint64_t maxMs = 0) {
  if (baseMs == 0)
    return baseMs;
  uint64_t shift = baseMs / 5; // 20% of the base delay
  if (maxAbsShiftMs > 0 && shift > maxAbsShiftMs)
    shift = maxAbsShiftMs;
  std::uniform_int_distribution<uint64_t> dist(0, shift * 2);
  uint64_t jittered = baseMs - shift + dist(reconnectJitterRng());
  if (jittered < 1000)
    jittered = 1000;
  if (maxMs > 0 && jittered > maxMs)
    jittered = maxMs;
  return jittered;
}

static void runWorkerLoop(const std::wstring &qsDirOverride = L"") {
  std::wstring selfDir = getSelfDir();
  if (isWinProcessElevated()) {
    sweepStaleElevateStagingDirsWin();
    std::wstring curExePath = getSelfExePath();
    if (!curExePath.empty() && selfDir.find(L"\\VitrineQsElevate-") != std::wstring::npos) {
      MoveFileExW(curExePath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
      MoveFileExW(selfDir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
  }
  bool hasQsOverride = !qsDirOverride.empty();
  std::wstring sessionDir =
      hasQsOverride ? normalizeQsDirArgWin(qsDirOverride) : selfDir;

  JsonVal embeddedCfg;
  bool hasEmbeddedCfg = parseJson(readEmbeddedConfigJson(), embeddedCfg) &&
                        embeddedCfg.type == JsonVal::J_OBJ;
  std::string embeddedSrvUrl =
      hasEmbeddedCfg ? embeddedCfg.getStr("vitrineServerUrl") : "";
  if (embeddedSrvUrl.empty() && hasEmbeddedCfg) {
    if (const JsonVal *ecc = embeddedCfg.get("companionConfig");
        ecc && ecc->type == JsonVal::J_OBJ) {
      embeddedSrvUrl = ecc->getStr("VitrineServerUrl");
    }
  }
  while (!embeddedSrvUrl.empty() && embeddedSrvUrl.back() == '/')
    embeddedSrvUrl.pop_back();
  bool embeddedAllowSelfSigned =
      hasEmbeddedCfg ? embeddedCfg.getBool("allowSelfSignedTls", false) : false;

  TelemetrySampler sampler;
  sampler.sampleJson(); // Warm CPU/network baseline counters

  uint64_t checkinCount = 0;
  int64_t lastFullInventoryEpoch = 0;
  int64_t inventoryIntervalSec = 21600;
  WinAsyncTaskRunner taskRunner;
  struct CodecPackFetchSharedState {
    volatile LONG refCount = 1;
    std::string srv;
    std::string tok;
    std::wstring selfDir;
    bool allowSelfSigned = false;
    WinHttpCancelCtx cancelCtx;
    volatile LONG state = 0; // 1=running, 2=downloaded_resend_hello, 3=done

    void addRef() { InterlockedIncrement(&refCount); }
    void release() {
      if (InterlockedDecrement(&refCount) == 0) delete this;
    }

   private:
    ~CodecPackFetchSharedState() = default;
  };
  CodecPackFetchSharedState* codecFetchState = nullptr;
  auto ensureSingleFlightCodecFetch = [&](const std::string& curSrv,
                                          const std::string& curTok,
                                          bool curAllowSelfSigned) {
    if (codecFetchState) return;
    if (fileExists(joinPath(joinPath(selfDir, L"codecs"), L"ffmpeg.exe"))) return;
    auto* st = new CodecPackFetchSharedState();
    st->srv = curSrv;
    st->tok = curTok;
    st->selfDir = selfDir;
    st->allowSelfSigned = curAllowSelfSigned;
    InterlockedExchange(&st->state, 1);
    st->addRef();
    auto codecPackFetchProc = [](LPVOID param) -> DWORD {
      auto* s = static_cast<CodecPackFetchSharedState*>(param);
      std::string ffStatus;
      bool ok = ensureWindowsFfmpegInstalled(
          s->selfDir, s->srv, "x-vitrine-agent-token", s->tok,
          s->allowSelfSigned, ffStatus, &s->cancelCtx);
      InterlockedExchange(&s->state, ok ? 2 : 3);
      s->release();
      return 0;
    };
    HANDLE hThr = CreateThread(nullptr, 0, codecPackFetchProc, st, 0, nullptr);
    if (hThr) {
      CloseHandle(hThr);
      codecFetchState = st;
    } else {
      st->release();
      st->release();
    }
  };
  auto releaseCodecFetch = [&]() {
    if (codecFetchState) {
      codecFetchState->cancelCtx.cancel();
      codecFetchState->release();
      codecFetchState = nullptr;
    }
  };
  volatile LONG64 &traySeq = taskRunner.traySeq();
  int64_t sleepSec = 25;
  int64_t lastOkEpoch = 0;
  std::wstring lastTrayInboxDir;
  int64_t lastIntervalSec = 25;
  uint64_t wsBackoffMs = 5000;
  uint64_t nextWsRetryMs = 0;
  uint64_t lastFlushMs = 0;
  uint64_t lastJitSweepMs = 0;
  uint64_t lastTrayEnsureMs = 0;
  auto ensureWindowsTrayInActiveSessions = [&](const JsonVal &curCfg) {
#ifdef VITRINE_QS_EMBEDDED
    (void)curCfg;
#else
    if (hasQsOverride || InterlockedCompareExchange(&g_isUserMode, 0, 0) != 0 || !isWinProcessElevated()) {
      return;
    }
    if (!curCfg.getBool("TrayEnabled", true)) {
      return;
    }
    std::wstring trayExe = joinPath(selfDir, L"vitrine-tray.exe");
    if (!fileExists(trayExe) || fileExists(trayExe + L".ota.new")) {
      return;
    }
    std::vector<DWORD> activeSessions = collectActiveUserSessionIds();
    for (DWORD sid : activeSessions) {
      if (!isWinTrayRunningInSession(sid)) {
        launchProcessInSession(sid, trayExe, selfDir);
      }
    }
#endif
  };
  auto sweepExpiredJitGrantsWin = [&]() {
    std::wstring grantsPath = joinPath(selfDir, L"jit-grants.json");
    std::string raw = readTextFile(grantsPath);
    if (raw.empty()) return;
    JsonVal arr;
    if (!parseJson(raw, arr) || arr.type != JsonVal::J_ARR || arr.arrVal.empty()) return;
    int64_t nowEpoch = static_cast<int64_t>(time(nullptr));
    std::vector<JsonVal> keep;
    bool changed = false;
    for (size_t i = 0; i < arr.arrVal.size(); ++i) {
      auto& g = arr.arrVal[i];
      if (g.type != JsonVal::J_OBJ) { changed = true; continue; }
      int64_t exp = g.getInt("expiresAtEpochSec", 0);
      std::string uname = trimAscii(g.getStr("username"));
      if (exp > 0 && nowEpoch >= exp) {
        bool hasOtherActive = false;
        if (!uname.empty()) {
          for (size_t j = 0; j < arr.arrVal.size(); ++j) {
            if (j == i || arr.arrVal[j].type != JsonVal::J_OBJ) continue;
            if (toLowerAscii(trimAscii(arr.arrVal[j].getStr("username"))) == toLowerAscii(uname)) {
              int64_t otherExp = arr.arrVal[j].getInt("expiresAtEpochSec", 0);
              if (otherExp == 0 || nowEpoch < otherExp) {
                hasOtherActive = true;
                break;
              }
            }
          }
        }
        std::string rErr;
        if (!uname.empty() && !hasOtherActive) removeUserFromWinAdminsGroup(utf8ToWide(uname), rErr);
        changed = true;
      } else {
        keep.push_back(g);
      }
    }
    if (changed) {
      arr.arrVal = std::move(keep);
      writeAdminOnlyTextFileAtomic(grantsPath, serializeJson(arr));
    }
  };
  sweepExpiredJitGrantsWin();
  bool httpCheckinFailed = false;
  std::vector<std::string> seenTaskIds;

  bool otaWatchActive = false;
  bool otaWatchAutoRollback = true;
  bool otaVerifiedPendingReport = false;
  uint64_t otaWatchStartMs = GetTickCount64();
  {
    std::wstring pendingPath = joinPath(selfDir, L"ota-pending.json");
    JsonVal pj;
    if (parseJson(readTextFile(pendingPath), pj) && pj.type == JsonVal::J_OBJ) {
      int64_t attempts = pj.getInt("attempts", 0) + 1;
      otaWatchAutoRollback = pj.getBool("autoRollback", true);
      if (otaWatchAutoRollback && attempts > 3) {
        performWindowsOtaRollback(
            selfDir, getConfiguredServiceName(selfDir),
            "Exceeded 3 startup verification attempts after OTA update");
        return;
      }
      JsonVal attVal;
      attVal.type = JsonVal::J_NUM;
      attVal.numVal = static_cast<double>(attempts);
      pj.setObj("attempts", std::move(attVal));
      writeTextFileAtomic(pendingPath, serializeJson(pj));
      otaWatchActive = true;
      otaWatchStartMs = GetTickCount64();
    }
  }

  auto markOtaHandshakeVerified = [&]() {
    if (otaWatchActive) {
      otaWatchActive = false;
      otaVerifiedPendingReport = true;
      DeleteFileW(joinPath(selfDir, L"ota-pending.json").c_str());
      wchar_t exeBuf[MAX_PATH]{};
      DWORD len = GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
      if (len > 0 && len < MAX_PATH) {
        DeleteFileW((std::wstring(exeBuf, len) + L".ota.prev").c_str());
      }
      DeleteFileW(joinPath(selfDir, L"vitrine-tray.exe.ota.prev").c_str());
    }
  };

  auto handleServerAckOta = [&](const JsonVal &ackJson) {
    if (ackJson.getBool("success", false)) {
      if (otaWatchActive) {
        markOtaHandshakeVerified();
      } else if (otaVerifiedPendingReport) {
        otaVerifiedPendingReport = false;
      }
      DeleteFileW(joinPath(selfDir, L"ota-rollback-report.json").c_str());
    }
  };

  while (true) {
    if (g_stopEvent && WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0)
      break;
    sweepExpiredJitGrantsWin();
    if (otaWatchActive && otaWatchAutoRollback &&
        (GetTickCount64() - otaWatchStartMs >= 90000ULL)) {
      taskRunner.stop();
      performWindowsOtaRollback(selfDir, getConfiguredServiceName(selfDir),
                                "Timed out after 90s waiting for control-plane "
                                "check-in after OTA update");
      return;
    }

    std::wstring cfgPath = joinPath(sessionDir, L"companion-config.json");
    std::wstring idPath = joinPath(sessionDir, L"agent-identity.json");
    bool safeSessionDir =
        !hasQsOverride || (isValidSafeQsDirPathWin(sessionDir) &&
                           isRegularNonReparseFileWin(idPath));
    JsonVal cfg;
    std::string cfgRaw;
    bool hasCfg = safeSessionDir &&
                  readTrayIpcFileBounded(cfgPath, cfgRaw, 1024 * 1024) &&
                  parseJson(cfgRaw, cfg);
    if (!hasCfg || cfg.type != JsonVal::J_OBJ) {
      cfg = JsonVal{};
      cfg.type = JsonVal::J_OBJ;
    }
    bool allowSelfSigned =
        hasCfg ? cfg.getBool("AllowSelfSignedTls", false) : false;
#ifdef VITRINE_QS_EMBEDDED
    if (hasEmbeddedCfg)
      allowSelfSigned = embeddedAllowSelfSigned;
#else
    if (hasQsOverride && hasEmbeddedCfg)
      allowSelfSigned = embeddedAllowSelfSigned;
#endif
    if (hasCfg) {
      int64_t iv = cfg.getInt("TelemetryIntervalSec", 25);
      sleepSec = std::max<int64_t>(10, std::min<int64_t>(3600, iv));
      int64_t invIv = cfg.getInt("InventoryIntervalSec", 21600);
      if (invIv > 0) inventoryIntervalSec = std::max<int64_t>(300, std::min<int64_t>(86400, invIv));
    }
    std::string svcName =
        getConfiguredServiceName(selfDir, hasQsOverride ? sessionDir : L"");
    HardenedTrayPaths trayPaths =
        safeSessionDir ? getTrayDataDirs(sessionDir, svcName, hasQsOverride)
                       : HardenedTrayPaths{};
    lastTrayInboxDir = trayPaths.inboxDir;
    lastIntervalSec = sleepSec;
    if (lastTrayEnsureMs == 0 || (GetTickCount64() - lastTrayEnsureMs >= 30000ULL)) {
      ensureWindowsTrayInActiveSessions(cfg);
      lastTrayEnsureMs = GetTickCount64();
    }

    httpCheckinFailed = false;
    JsonVal id;
    std::string idRaw;
    if (safeSessionDir && readTrayIpcFileBounded(idPath, idRaw, 1024 * 1024) &&
        parseJson(idRaw, id)) {
      std::string tok = id.getStr("agentToken");
      if (tok.empty())
        tok = id.getStr("agentAuthToken");
      std::string srv = id.getStr("vitrineServerUrl");
#ifdef VITRINE_QS_EMBEDDED
      srv = embeddedSrvUrl;
#else
      if (hasQsOverride && !embeddedSrvUrl.empty())
        srv = embeddedSrvUrl;
#endif
      std::string devId = id.getStr("deviceId");
      while (!srv.empty() && srv.back() == '/')
        srv.pop_back();

      if (!tok.empty() && !srv.empty() && !devId.empty()) {
        uint64_t nowMs = GetTickCount64();
        int64_t nowEpoch = getCurrentUnixEpochSec();

        // 1. Primary Persistent WinHTTP WSS WebSocket Session
        if (nowMs >= nextWsRetryMs) {
          WinHttpWsClient ws;
          WinPtyManager ptyMgr;
          WinMediaSessionManager mediaMgr;
          WinAsyncRpcRunner rpcRunner(&ws, selfDir);
          WinVftManager vftMgr(&ws);
          std::string wsUrl = buildWsUrlWin(srv, devId);
          if (ws.connect(wsUrl, {{"x-vitrine-agent-token", tok}},
                         allowSelfSigned, 10000)) {
            uint64_t sessStartMs = GetTickCount64();
            int64_t sessStart = getCurrentUnixEpochSec();
            lastOkEpoch = sessStart;
            writeAgentStatusFile(trayPaths.inboxDir, true, lastOkEpoch,
                                 sessStart, sleepSec, 101);
            auto sendWinHello = [&ws, &selfDir]() {
              auto winEncs = vitrine_h264::enumWindowsVideoEncoders(selfDir);
              auto winDecs = vitrine_h264::enumWindowsVideoDecoders(selfDir);
              SYSTEM_INFO siCpu{};
              GetSystemInfo(&siCpu);
              int cpuCores = siCpu.dwNumberOfProcessors > 0 ? static_cast<int>(siCpu.dwNumberOfProcessors) : 1;
              std::string capsJson = "[\"vft1\",\"fs_native\",\"multi_monitor\",\"autotype\",\"key_tap\"";
              bool addedH264 = false, addedVp9 = false, addedAv1 = false;
              bool addedHwH264 = false, addedHwVp9 = false, addedHwAv1 = false;
              std::string encsJson = "[";
              for (size_t ei = 0; ei < winEncs.size(); ++ei) {
                const auto& e = winEncs[ei];
                if (ei > 0) encsJson += ",";
                encsJson += "{\"codec\":\"" + e.codec + "\",\"hw\":" + (e.hw ? "true" : "false") + ",\"backend\":\"" + e.backend + "\"}";
                if (e.codec == "h264" && !addedH264) { capsJson += ",\"h264\""; addedH264 = true; }
                if (e.codec == "vp9" && !addedVp9) { capsJson += ",\"vp9\""; addedVp9 = true; }
                if (e.codec == "av1" && !addedAv1) { capsJson += ",\"av1\""; addedAv1 = true; }
                if (e.codec == "h264" && e.hw && !addedHwH264) { capsJson += ",\"hw_h264\""; addedHwH264 = true; }
                if (e.codec == "vp9" && e.hw && !addedHwVp9) { capsJson += ",\"hw_vp9\""; addedHwVp9 = true; }
                if (e.codec == "av1" && e.hw && !addedHwAv1) { capsJson += ",\"hw_av1\""; addedHwAv1 = true; }
              }
              capsJson += "]";
              encsJson += "]";
              std::string decsJson = "[";
              for (size_t di = 0; di < winDecs.size(); ++di) {
                const auto& d = winDecs[di];
                if (di > 0) decsJson += ",";
                decsJson += "{\"codec\":\"" + d.codec + "\",\"hw\":" + (d.hw ? "true" : "false") + ",\"backend\":\"" + d.backend + "\"}";
              }
              decsJson += "]";
              ws.sendText(
                  "{\"type\":\"hello\",\"variant\":\"windows-native\",\"osType\":\"windows\","
                  "\"version\":\"3.8.0\",\"trayVersion\":\"3.8.0\",\"protocolVersion\":3,"
                  "\"cpuCores\":" + std::to_string(cpuCores) +
                  ",\"capabilities\":" + capsJson +
                  ",\"videoEncoders\":" + encsJson +
                  ",\"videoDecoders\":" + decsJson + "}");
            };
            sendWinHello();

            // Background single-flight auto-setup of FFmpeg into <selfDir>\codecs\ffmpeg.exe
            ensureSingleFlightCodecFetch(srv, tok, allowSelfSigned);

            int64_t nowInitEp = getCurrentUnixEpochSec();
            bool fullInv = (checkinCount == 0) || (lastFullInventoryEpoch == 0) ||
                           ((nowInitEp - lastFullInventoryEpoch) >= inventoryIntervalSec);
            if (fullInv) lastFullInventoryEpoch = nowInitEp;
            checkinCount++;
            std::string initTel =
                collectCheckinPayloadJson(devId, sampler, fullInv, srv, allowSelfSigned);
            appendOtaStatusFields(initTel, otaVerifiedPendingReport, selfDir);
            ws.sendText("{\"type\":\"telemetry\",\"payload\":" + initTel + "}");
            uint64_t lastSentMs = GetTickCount64();

            struct AsyncTelSharedState {
              volatile LONG refCount = 1;
              CRITICAL_SECTION cs{};
              bool csInit = false;
              volatile LONG shutdown = 0;
              volatile LONG inFlight = 0;
              WinHttpWsClient* ws = nullptr;
              TelemetrySampler sampler;
              int64_t lastOkEpoch = 0;

              AsyncTelSharedState(WinHttpWsClient* wsPtr,
                                  const TelemetrySampler& initSampler,
                                  int64_t initOk)
                  : ws(wsPtr), sampler(initSampler), lastOkEpoch(initOk) {
                InitializeCriticalSection(&cs);
                csInit = true;
              }

              void addRef() { InterlockedIncrement(&refCount); }
              void release() {
                if (InterlockedDecrement(&refCount) == 0) delete this;
              }

             private:
              ~AsyncTelSharedState() {
                if (csInit) DeleteCriticalSection(&cs);
              }
            };
            struct AsyncTelWorkArg {
              AsyncTelSharedState* state = nullptr;
              std::string devId;
              bool doFull = false;
              std::wstring selfDir;
              std::wstring inboxDir;
              int64_t sleepSec = 25;
              bool otaPending = false;
            };
            auto asyncTelProc = [](LPVOID param) -> DWORD {
              AsyncTelWorkArg* a = static_cast<AsyncTelWorkArg*>(param);
              AsyncTelSharedState* s = a->state;
              if (s && InterlockedCompareExchange(&s->shutdown, 0, 0) == 0) {
                TelemetrySampler localSampler{};
                EnterCriticalSection(&s->cs);
                localSampler = s->sampler;
                LeaveCriticalSection(&s->cs);

                std::string payload =
                    collectCheckinPayloadJson(a->devId, localSampler, a->doFull);
                appendOtaStatusFields(payload, a->otaPending, a->selfDir);

                if (InterlockedCompareExchange(&s->shutdown, 0, 0) == 0) {
                  EnterCriticalSection(&s->cs);
                  if (InterlockedCompareExchange(&s->shutdown, 0, 0) == 0 &&
                      s->ws && s->ws->isConnected() &&
                      s->ws->sendText("{\"type\":\"telemetry\",\"payload\":" + payload + "}")) {
                    s->sampler = localSampler;
                    int64_t curEp = getCurrentUnixEpochSec();
                    s->lastOkEpoch = curEp;
                    writeAgentStatusFile(a->inboxDir, true, curEp, curEp, a->sleepSec, 200);
                  }
                  LeaveCriticalSection(&s->cs);
                }
              }
              if (s) {
                InterlockedExchange(&s->inFlight, 0);
                s->release();
              }
              delete a;
              return 0;
            };
            auto* telState = new AsyncTelSharedState(&ws, sampler, lastOkEpoch);

            HANDLE hOutboxWatch = (!trayPaths.outboxDir.empty() && isSafeTrayDir(trayPaths.outboxDir))
                ? FindFirstChangeNotificationW(trayPaths.outboxDir.c_str(), FALSE,
                      FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE)
                : INVALID_HANDLE_VALUE;

            bool exitLoopRequested = false;
            bool runOtaRollbackAfterCleanup = false;
            while (ws.isConnected()) {
              if (g_stopEvent &&
                  WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0)
                break;
              if (otaWatchActive && otaWatchAutoRollback &&
                  (GetTickCount64() - otaWatchStartMs >= 90000ULL)) {
                exitLoopRequested = true;
                runOtaRollbackAfterCleanup = true;
                break;
              }
              uint64_t loopMs = GetTickCount64();
              if (loopMs - lastJitSweepMs >= 10000) {
                sweepExpiredJitGrantsWin();
                lastJitSweepMs = loopMs;
              }
              if (loopMs - lastTrayEnsureMs >= 30000ULL && !mediaMgr.isActive()) {
                ensureWindowsTrayInActiveSessions(cfg);
                lastTrayEnsureMs = loopMs;
              }
              if (codecFetchState &&
                  InterlockedCompareExchange(&codecFetchState->state, 3, 2) == 2) {
                sendWinHello();
              }
              if (loopMs - lastFlushMs >= 1500) {
                flushTrayOutbox(trayPaths, srv, tok, devId, allowSelfSigned,
                                &ws);
                vftMgr.reapFinished();
                lastFlushMs = loopMs;
              }

              WinHttpWsClient::WsMessage wsMsg;
              while (ws.popMessage(wsMsg)) {
                if (wsMsg.isBinary) {
                  vftMgr.handleInboundVftFrame(wsMsg.data);
                  continue;
                }
                JsonVal msg;
                if (parseJson(wsMsg.data, msg) && msg.type == JsonVal::J_OBJ) {
                  std::string mtype = msg.getStr("type");
                  if (mtype == "ping") {
                    ws.sendText("{\"type\":\"pong\"}");
                  } else if (mtype == "task") {
                    if (const JsonVal *tv = msg.get("task");
                        tv && tv->type == JsonVal::J_OBJ) {
                      if (!hasSeenOrAddTaskId(seenTaskIds, tv->getStr("id"))) {
                        bool handledAsync = false;
                        if (!isImmediateOrExitTaskTypeWin(*tv)) {
                          WinAsyncTaskRunner::WorkItem wi;
                          wi.selfDir = selfDir;
                          wi.sessionDir = sessionDir;
                          wi.svcName = svcName;
                          wi.trayPaths = trayPaths;
                          wi.srv = srv;
                          wi.tok = tok;
                          wi.devId = devId;
                          wi.allowSelfSigned = allowSelfSigned;
                          wi.taskObj = *tv;
                          handledAsync = taskRunner.enqueue(std::move(wi));
                        }
                        if (!handledAsync &&
                            !executeSingleAgentTask(selfDir, sessionDir,
                                                    svcName, trayPaths, srv,
                                                    tok, devId, allowSelfSigned,
                                                    *tv, traySeq, &ws)) {
                          exitLoopRequested = true;
                          break;
                        }
                      }
                    }
                  } else if (mtype == "rpc_exec" || mtype == "fs_list" ||
                             mtype == "fs_op") {
                    if (!rpcRunner.enqueue(std::move(msg))) {
                      std::string reqId = msg.getStr("reqId");
                      if (reqId.empty())
                        reqId = msg.getStr("requestId");
                      if (!reqId.empty()) {
                        if (mtype == "rpc_exec") {
                          ws.sendText(
                              "{\"type\":\"rpc_response\",\"reqId\":\"" +
                              jsonEscape(reqId) +
                              "\",\"exitCode\":1,\"stdout\":\"\",\"stderr\":"
                              "\"Agent worker queue full\"}");
                        } else if (mtype == "fs_list") {
                          ws.sendText("{\"type\":\"fs_list_res\",\"reqId\":\"" +
                                      jsonEscape(reqId) +
                                      "\",\"ok\":false,\"error\":\"Agent "
                                      "worker queue full\"}");
                        } else {
                          ws.sendText("{\"type\":\"fs_op_res\",\"reqId\":\"" +
                                      jsonEscape(reqId) +
                                      "\",\"ok\":false,\"error\":\"Agent "
                                      "worker queue full\"}");
                        }
                      }
                    }
                  } else if (mtype == "ft_open_write") {
                    vftMgr.handleOpenWrite(msg);
                  } else if (mtype == "ft_finish") {
                    vftMgr.handleFinish(msg);
                  } else if (mtype == "ft_open_read") {
                    vftMgr.handleOpenRead(msg);
                  } else if (mtype == "ft_credit") {
                    vftMgr.handleCredit(msg);
                  } else if (mtype == "ft_cancel") {
                    vftMgr.handleCancel(msg);
                  } else if (mtype == "pty_open") {
                    ptyMgr.open(msg.getStr("ptyId"),
                                msg.getStr("shell", "powershell"),
                                msg.getStr("runAs", "system"),
                                static_cast<int>(msg.getInt("cols", 120)),
                                static_cast<int>(msg.getInt("rows", 34)), &ws);
                  } else if (mtype == "pty_input") {
                    ptyMgr.writeInput(msg.getStr("ptyId"),
                                      msg.getStr("dataB64"));
                  } else if (mtype == "pty_resize") {
                    ptyMgr.resize(msg.getStr("ptyId"),
                                  static_cast<int>(msg.getInt("cols", 120)),
                                  static_cast<int>(msg.getInt("rows", 34)));
                  } else if (mtype == "pty_close") {
                    ptyMgr.close(msg.getStr("ptyId"));
                  } else if (mtype == "media_start") {
                    mediaMgr.start(&ws, msg);
                  } else if (mtype == "media_clipboard") {
                    if (mediaMgr.isActive()) {
                      mediaMgr.handleControlMessage(msg, mtype);
                    } else {
                      std::string clipTxt = msg.getStr("text");
                      if (clipTxt.empty())
                        clipTxt = msg.getStr("content");
                      if (!clipTxt.empty() && clipTxt.size() <= 65536) {
                        enqueueTrayInboxItem(
                            trayPaths.inboxDir, nextTraySeq(traySeq),
                            "{\"type\":\"clipboard_set\",\"text\":\"" +
                                jsonEscape(clipTxt) + "\"}");
                      }
                    }
                  } else if (mtype == "media_stop" || mtype == "media_input" ||
                             mtype == "media_clipboard" ||
                             mtype == "media_clipboard_pull" ||
                             mtype == "ghost_launch" ||
                             mtype == "ghost_clear" ||
                             mtype == "ghost_focus_window" ||
                             mtype == "ghost_close_window" ||
                             mtype == "send_sas" ||
                             mtype == "send_combo" ||
                             mtype == "select_monitor" ||
                             mtype == "set_quality" ||
                             mtype == "set_codec" ||
                             mtype == "request_keyframe" ||
                             mtype == "set_cursor_options") {
                    mediaMgr.handleControlMessage(msg, mtype);
                  } else if (mtype == "set_privacy_mode") {
                    JsonVal prepared = preparePrivacyModeMessage(
                        msg, srv, tok, selfDir, allowSelfSigned);
                    mediaMgr.handleControlMessage(prepared, mtype);
                  } else if (mtype == "remote_consent_prompt") {
                    const JsonVal *pv = msg.get("payload");
                    JsonVal pObj =
                        (pv && pv->type == JsonVal::J_OBJ) ? *pv : msg;
                    handleRemoteConsentPrompt(trayPaths, srv, tok, devId,
                                              allowSelfSigned, pObj, traySeq,
                                              &ws);
                  } else if (mtype == "remote_consent_dismiss") {
                    const JsonVal *pv = msg.get("payload");
                    JsonVal pObj =
                        (pv && pv->type == JsonVal::J_OBJ) ? *pv : msg;
                    handleRemoteConsentDismiss(trayPaths, pObj);
                  } else if (mtype == "chat" || mtype == "chat_message") {
                    const JsonVal *pv = msg.get("payload");
                    JsonVal chObj = (pv && pv->type == JsonVal::J_OBJ) ? *pv : msg;
                    deliverInboundChatMessageWin(trayPaths, traySeq, srv, tok, devId, allowSelfSigned, chObj);
                  } else if (mtype == "chat_cleared") {
                    if (isSafeDirectoryNoReparse(trayPaths.inboxDir)) {
                      // Remove persisted chat history so the tray renders a clean fresh chat log
                      std::wstring histPath = joinPath(trayPaths.inboxDir, L"chat-history.json");
                      DeleteFileW(histPath.c_str());
                      std::wstring typingPath = joinPath(trayPaths.inboxDir, L"chat-typing.json");
                      DeleteFileW(typingPath.c_str());
                      writeTextFileAtomic(joinPath(trayPaths.inboxDir, L"chat-history.json"), "[]");
                    }
                  } else if (mtype == "chat_typing") {
                    std::string role = toLowerAscii(msg.getStr("senderRole", "technician"));
                    if (role != "end_user") {
                      bool isTyp = msg.getBool("isTyping", msg.getBool("active", false));
                      std::string sender = msg.getStr("sender", "IT Support");
                      writeTechTypingStateWin(trayPaths, isTyp, sender);
                    }
                  } else if (mtype == "tray_config") {
                    if (!applyCheckinResponsePayload(
                            msg, cfg, cfgPath, selfDir, sessionDir, svcName,
                            trayPaths, srv, tok, devId, allowSelfSigned,
                            traySeq, seenTaskIds, &ws, &taskRunner)) {
                      exitLoopRequested = true;
                      break;
                    }
                  } else if (mtype == "checkin_ack") {
                    lastOkEpoch = getCurrentUnixEpochSec();
                    writeAgentStatusFile(trayPaths.inboxDir, true, lastOkEpoch,
                                         lastOkEpoch, sleepSec, 200);
                    handleServerAckOta(msg);
                    if (!applyCheckinResponsePayload(
                            msg, cfg, cfgPath, selfDir, sessionDir, svcName,
                            trayPaths, srv, tok, devId, allowSelfSigned,
                            traySeq, seenTaskIds, &ws, &taskRunner)) {
                      exitLoopRequested = true;
                      break;
                    }
                  }
                }
              }

              uint64_t curMs = GetTickCount64();
              if (curMs - lastSentMs >=
                  static_cast<uint64_t>(sleepSec) * 1000ULL) {
                JsonVal freshCfg;
                std::string freshCfgRaw;
                if (readTrayIpcFileBounded(cfgPath, freshCfgRaw, 1024 * 1024) &&
                    parseJson(freshCfgRaw, freshCfg) &&
                    freshCfg.type == JsonVal::J_OBJ) {
                  cfg = std::move(freshCfg);
                  sleepSec = std::max<int64_t>(
                      10, std::min<int64_t>(
                              3600, cfg.getInt("TelemetryIntervalSec", 25)));
                }
                if (InterlockedCompareExchange(&telState->inFlight, 1, 0) == 0) {
                  int64_t nowTelEp = getCurrentUnixEpochSec();
                  bool doFull = (lastFullInventoryEpoch == 0) ||
                                ((nowTelEp - lastFullInventoryEpoch) >= inventoryIntervalSec);
                  if (doFull) lastFullInventoryEpoch = nowTelEp;
                  checkinCount++;
                  telState->addRef();
                  auto* args = new AsyncTelWorkArg{
                      telState, devId, doFull, selfDir, trayPaths.inboxDir,
                      sleepSec, otaVerifiedPendingReport};
                  HANDLE hTel = CreateThread(nullptr, 0, asyncTelProc, args, 0, nullptr);
                  if (hTel) {
                    CloseHandle(hTel);
                    lastSentMs = curMs;
                  } else {
                    delete args;
                    InterlockedExchange(&telState->inFlight, 0);
                    telState->release();
                  }
                }
              }

              {
                HANDLE handles[3]{};
                DWORD hCount = 0;
                DWORD stopIdx = 99, outboxIdx = 99;
                if (g_stopEvent) { stopIdx = hCount; handles[hCount++] = g_stopEvent; }
                if (ws.msgEvent) { handles[hCount++] = ws.msgEvent; }
                if (hOutboxWatch != INVALID_HANDLE_VALUE) { outboxIdx = hCount; handles[hCount++] = hOutboxWatch; }
                if (hCount > 0) {
                  DWORD wr = WaitForMultipleObjects(hCount, handles, FALSE, 1500);
                  if (stopIdx < hCount && wr == WAIT_OBJECT_0 + stopIdx) break;
                  if (outboxIdx < hCount && wr == WAIT_OBJECT_0 + outboxIdx) {
                    FindNextChangeNotification(hOutboxWatch);
                    flushTrayOutbox(trayPaths, srv, tok, devId, allowSelfSigned, &ws);
                    lastFlushMs = GetTickCount64();
                  }
                } else {
                  Sleep(1500);
                }
              }
            }

            if (hOutboxWatch != INVALID_HANDLE_VALUE) {
              FindCloseChangeNotification(hOutboxWatch);
              hOutboxWatch = INVALID_HANDLE_VALUE;
            }

            EnterCriticalSection(&telState->cs);
            InterlockedExchange(&telState->shutdown, 1);
            telState->ws = nullptr;
            sampler = telState->sampler;
            if (telState->lastOkEpoch > lastOkEpoch) {
              lastOkEpoch = telState->lastOkEpoch;
            }
            LeaveCriticalSection(&telState->cs);
            telState->release();
            telState = nullptr;

            rpcRunner.stop();
            vftMgr.stopAll();
            ptyMgr.closeAll();
            mediaMgr.stop();
            ws.close();
            if (exitLoopRequested) {
              taskRunner.stop();
              releaseCodecFetch();
              if (runOtaRollbackAfterCleanup) {
                performWindowsOtaRollback(
                    selfDir, svcName,
                    "Timed out after 90s waiting for control-plane check-in over WSS");
              }
              return;
            }
            if (GetTickCount64() - sessStartMs >= 15000ULL) {
              wsBackoffMs = 5000;
            } else {
              wsBackoffMs = std::min<uint64_t>(60000ULL, wsBackoffMs * 2);
            }
            // Jitter only the scheduled delay; the stored wsBackoffMs keeps
            // doubling as before.
            nextWsRetryMs = GetTickCount64() +
                            jitterReconnectDelayMs(wsBackoffMs, 0, 72000ULL);
          } else {
            wsBackoffMs = std::min<uint64_t>(60000ULL, wsBackoffMs * 2);
            nextWsRetryMs = GetTickCount64() +
                            jitterReconnectDelayMs(wsBackoffMs, 0, 72000ULL);
          }
          if (g_stopEvent &&
              WaitForSingleObject(g_stopEvent, 0) == WAIT_OBJECT_0)
            break;
        }

        // 2. Automatic HTTP Fallback Check-in
        uint64_t nowHttpMs = GetTickCount64();
        if (nowHttpMs - lastFlushMs >= 1500) {
          flushTrayOutbox(trayPaths, srv, tok, devId, allowSelfSigned);
          lastFlushMs = nowHttpMs;
        }

        int64_t nowFbEp = getCurrentUnixEpochSec();
        bool includeFullInventory = (lastFullInventoryEpoch == 0) ||
                                    ((nowFbEp - lastFullInventoryEpoch) >= inventoryIntervalSec);
        if (includeFullInventory) lastFullInventoryEpoch = nowFbEp;
        checkinCount++;
        std::string payload =
            collectCheckinPayloadJson(devId, sampler, includeFullInventory, srv, allowSelfSigned);
        appendOtaStatusFields(payload, otaVerifiedPendingReport, selfDir);
        HttpResponse resp =
            httpRequest(srv + "/api/agent/checkin", "POST", payload,
                        {{"Content-Type", "application/json"},
                         {"x-vitrine-agent-token", tok}},
                        allowSelfSigned, 20000);

        nowEpoch = getCurrentUnixEpochSec();
        JsonVal rJson;
        if (resp.statusCode >= 200 && resp.statusCode < 300 &&
            parseJson(resp.body, rJson)) {
          lastOkEpoch = nowEpoch;
          writeAgentStatusFile(trayPaths.inboxDir, true, lastOkEpoch, nowEpoch,
                               sleepSec, resp.statusCode);
          handleServerAckOta(rJson);
          if (!applyCheckinResponsePayload(rJson, cfg, cfgPath, selfDir,
                                           sessionDir, svcName, trayPaths, srv,
                                           tok, devId, allowSelfSigned, traySeq,
                                           seenTaskIds, nullptr, &taskRunner)) {
            break;
          }
        } else {
          httpCheckinFailed = true;
          writeAgentStatusFile(trayPaths.inboxDir, false, lastOkEpoch, nowEpoch,
                               sleepSec, resp.statusCode);
        }
      } else {
        httpCheckinFailed = true;
        writeAgentStatusFile(trayPaths.inboxDir, false, lastOkEpoch,
                             getCurrentUnixEpochSec(), sleepSec, 0);
      }
    } else {
      httpCheckinFailed = true;
      writeAgentStatusFile(trayPaths.inboxDir, false, lastOkEpoch,
                           getCurrentUnixEpochSec(), sleepSec, 0);
    }

    uint64_t loopSleepMs = static_cast<uint64_t>(sleepSec) * 1000ULL;
    if (httpCheckinFailed) {
      // After a failed HTTP check-in (non-2xx / unreachable / not enrolled),
      // jitter the wait before the next attempt by +/-20%, with the shift
      // capped at 15 s so long telemetry intervals are not stretched
      // noticeably. Successful check-ins keep the normal interval.
      loopSleepMs = jitterReconnectDelayMs(loopSleepMs, 15000ULL);
    }
    DWORD waitMs = static_cast<DWORD>(loopSleepMs);
    if (g_stopEvent) {
      if (WaitForSingleObject(g_stopEvent, waitMs) == WAIT_OBJECT_0)
        break;
    } else {
      Sleep(waitMs);
    }
  }
  taskRunner.stop();
  releaseCodecFetch();
  if (!lastTrayInboxDir.empty()) {
    writeAgentStatusFile(lastTrayInboxDir, false, lastOkEpoch,
                         getCurrentUnixEpochSec(), lastIntervalSec, 0);
  }
}

static void WINAPI serviceMain(DWORD, LPWSTR *) {
  g_svcStatusHandle =
      RegisterServiceCtrlHandlerExW(g_serviceName, serviceCtrlHandler, nullptr);
  if (!g_svcStatusHandle)
    return;
  g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  reportServiceState(SERVICE_RUNNING);
  runWorkerLoop();
  if (g_stopEvent)
    CloseHandle(g_stopEvent);
  reportServiceState(SERVICE_STOPPED);
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, LPWSTR, int) {
  SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
  int argc = 0;
  LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
  if (argc >= 2 && _wcsicmp(argv[1], L"--ghost-anchor") == 0) {
    LocalFree(argv);
    return vitrine_ghost_apps::runGhostAnchor();
  }
  if (argc >= 2 && _wcsicmp(argv[1], L"--ghost-file-explorer") == 0) {
    std::wstring startDir = (argc >= 3) ? argv[2] : L"C:\\";
    LocalFree(argv);
    return vitrine_ghost_apps::runGhostFileExplorer(startDir);
  }
  if (argc >= 2 && _wcsicmp(argv[1], L"--ghost-control-panel") == 0) {
    LocalFree(argv);
    return vitrine_ghost_apps::runGhostControlPanel();
  }
  if (argc >= 8 && _wcsicmp(argv[1], L"--media-helper") == 0) {
    std::wstring pipeName = argv[2];
    std::string sid = wideToUtf8(argv[3]);
    std::string modeStr = wideToUtf8(argv[4]);
    int fps = atoi(wideToUtf8(argv[5]).c_str());
    int maxW = atoi(wideToUtf8(argv[6]).c_str());
    int qual = atoi(wideToUtf8(argv[7]).c_str());
    int monIdx = (argc >= 9) ? atoi(wideToUtf8(argv[8]).c_str()) : 0;
    int initCodecId = (argc >= 10) ? atoi(wideToUtf8(argv[9]).c_str()) : 0;
    bool initShowCursor = (argc >= 11) ? (atoi(wideToUtf8(argv[10]).c_str()) != 0) : true;
    LocalFree(argv);
    return WinMediaSessionManager::runAsSessionHelper(pipeName, sid, modeStr,
                                                      fps, maxW, qual, monIdx,
                                                      initCodecId, initShowCursor);
  }
  bool userMode = false;
  bool installService = false;
  bool checkElevation = false;
  bool uninstallAll = false;
  bool uninstallCompOnly = false;
  bool setupCodecs = false;
  bool hasQsDirFlag = false;
  std::wstring qsDirArg;
  for (int i = 1; i < argc; i++) {
    if (_wcsicmp(argv[i], L"--user-mode") == 0)
      userMode = true;
    else if (_wcsicmp(argv[i], L"--install-service") == 0)
      installService = true;
    else if (_wcsicmp(argv[i], L"--check-elevation") == 0)
      checkElevation = true;
    else if (_wcsicmp(argv[i], L"--uninstall") == 0)
      uninstallAll = true;
    else if (_wcsicmp(argv[i], L"--remove-companion-only") == 0)
      uninstallCompOnly = true;
    else if (_wcsicmp(argv[i], L"--setup-codecs") == 0)
      setupCodecs = true;
    else if (_wcsicmp(argv[i], L"--qs-dir") == 0) {
      hasQsDirFlag = true;
      if (i + 1 < argc)
        qsDirArg = argv[++i];
    }
  }
  if (argv)
    LocalFree(argv);

  if (checkElevation) {
    return isWinProcessElevated() ? 0 : ERROR_ELEVATION_REQUIRED;
  }

  if (hasQsDirFlag) {
    qsDirArg = normalizeQsDirArgWin(qsDirArg);
    if (!userMode || installService || uninstallAll || uninstallCompOnly ||
        !isValidSafeQsDirPathWin(qsDirArg) ||
        !isRegularNonReparseFileWin(
            joinPath(qsDirArg, L"agent-identity.json"))) {
      return 2;
    }
  }

  wchar_t curExeBuf[MAX_PATH]{};
  DWORD curExeLen = GetModuleFileNameW(nullptr, curExeBuf, MAX_PATH);
  std::wstring curExePath = (curExeLen > 0 && curExeLen < MAX_PATH)
                                ? std::wstring(curExeBuf, curExeLen)
                                : L"";
  if (!curExePath.empty()) {
    DeleteFileW((curExePath + L".ota.old").c_str());
  }

  std::wstring selfDir = getSelfDir();
  if (isWinProcessElevated()) {
    sweepStaleElevateStagingDirsWin();
    if (!curExePath.empty() && selfDir.find(L"\\VitrineQsElevate-") != std::wstring::npos) {
      MoveFileExW(curExePath.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
      MoveFileExW(selfDir.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    }
  }
  std::string svcStr = getConfiguredServiceName(selfDir, qsDirArg);
  std::wstring wSvc = utf8ToWide(svcStr);
  setGlobalServiceName(wSvc);

  if (uninstallAll || uninstallCompOnly) {
    performSelfUninstall(selfDir, svcStr, nullptr, uninstallCompOnly);
    return 0;
  }

  if (setupCodecs) {
    JsonVal id;
    std::string idRaw;
    std::string srv, tok;
    if (readTrayIpcFileBounded(joinPath(selfDir, L"agent-identity.json"), idRaw, 1024 * 1024) &&
        parseJson(idRaw, id)) {
      srv = id.getStr("vitrineServerUrl");
      tok = id.getStr("agentToken");
      if (tok.empty()) tok = id.getStr("agentAuthToken");
    }
    JsonVal cfg;
    std::string cfgRaw;
    bool allowSelf = false;
    if (readTrayIpcFileBounded(joinPath(selfDir, L"companion-config.json"), cfgRaw, 1024 * 1024) &&
        parseJson(cfgRaw, cfg)) {
      allowSelf = cfg.getBool("AllowSelfSignedTls", false);
    }
    std::string st;
    return ensureWindowsFfmpegInstalled(selfDir, srv, "x-vitrine-agent-token", tok, allowSelf, st) ? 0 : 1;
  }

  std::wstring fullSvcName = wSvc + L"-Companion";
  if (installService) {
    if (!isWinProcessElevated() || curExePath.empty())
      return ERROR_ELEVATION_REQUIRED;
    std::string svcErr;
    bool ok =
        promoteAndInstallPermanentService(selfDir, curExePath, svcStr, svcErr);
    return ok ? 0 : 1;
  }

  if (userMode) {
    InterlockedExchange(&g_isUserMode, 1);
    runWorkerLoop(qsDirArg);
    return 0;
  }

  setGlobalServiceName(fullSvcName);
  SERVICE_TABLE_ENTRYW table[] = {{g_serviceName, serviceMain},
                                  {nullptr, nullptr}};
  if (!StartServiceCtrlDispatcherW(table)) {
    if (GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
      // Launched manually outside SCM
      runWorkerLoop();
    }
  }
  return 0;
}

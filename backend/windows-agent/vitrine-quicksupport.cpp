#include "vitrine-common.hpp"
#include <sddl.h>
#include <commctrl.h>

using namespace vitrine;

#define WM_QS_PROGRESS (WM_APP + 20)
#define WM_QS_READY (WM_APP + 21)
#define ID_BTN_DISCONNECT 201
#define ID_QS_TITLE 202
#define ID_QS_CODE 203
#define ID_QS_STATUS 204
#define ID_QS_ICON 205

struct QsState {
  HWND hWnd = nullptr;
  HWND hTitleLbl = nullptr;
  HWND hCodeLbl = nullptr;
  HWND hStatus = nullptr;
  HWND hDisconnectBtn = nullptr;
  HFONT hFontTitle = nullptr;
  HFONT hFontCode = nullptr;
  HFONT hFontBody = nullptr;
  HFONT hFontBarTitle = nullptr;
  HFONT hFontBarSmall = nullptr;
  HICON hIconSmallBar = nullptr;
  bool barMode = false;
  bool promotedShown = false;
  HBRUSH hBgBrush = nullptr;
  std::string themeMode = "system";
  bool useDarkTheme = false;
  WinThemePalette palette{};
  int progressPct = 0;
  HANDLE hJob = nullptr;
  CRITICAL_SECTION procCs{};
  volatile LONG cancelFlag = 0;
  WinHttpCancelCtx httpCancel{};
  std::wstring stagingDir;
  JsonVal cfg;
  bool cleaningUp = false;
  bool connected = false;
  HANDLE hWorkerProc = nullptr;
};

static QsState* g_qs = nullptr;

// The companion and tray code are compiled into this same program (qs-embed-*.cpp),
// so a QuickSupport session is one file: this exe relaunches itself in each role.
extern "C" int WINAPI vitrineQsCompanionMain(HINSTANCE, HINSTANCE, LPWSTR, int);
extern "C" int WINAPI vitrineQsTrayMain(HINSTANCE, HINSTANCE, LPWSTR, int);

#define WM_QS_PROMOTED (WM_APP + 22)
#define ID_QS_PROMOTE_TIMER 301

static std::wstring qsPromotedFlagPath(const std::wstring& dir) {
  return joinPath(dir, L"promoted.flag");
}

// Written by the companion when the technician docks the bar from the session UI.
static std::wstring qsBarDockPath(const std::wstring& dir) {
  return joinPath(dir, L"bar-dock.txt");
}

static const int QS_BAR_W = 400;
static const int QS_BAR_H = 40;

// Keeps the bar fully inside the work area of the monitor it is (mostly) on, so it can never be
// stranded off-screen, including after a monitor is unplugged or the resolution changes.
static void qsClampBarRect(RECT& rc) {
  HMONITOR mon = MonitorFromRect(&rc, MONITOR_DEFAULTTONEAREST);
  MONITORINFO mi{};
  mi.cbSize = sizeof(mi);
  RECT wa{0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
  if (mon && GetMonitorInfoW(mon, &mi)) wa = mi.rcWork;
  int w = rc.right - rc.left, h = rc.bottom - rc.top;
  if (w > wa.right - wa.left) w = wa.right - wa.left;
  if (h > wa.bottom - wa.top) h = wa.bottom - wa.top;
  int x = rc.left, y = rc.top;
  if (x < wa.left) x = wa.left;
  if (y < wa.top) y = wa.top;
  if (x + w > wa.right) x = wa.right - w;
  if (y + h > wa.bottom) y = wa.bottom - h;
  rc = RECT{x, y, x + w, y + h};
}

// Docks the bar to an edge or corner of the work area of the monitor it is currently on.
static bool qsDockBar(HWND hWnd, const std::string& pos) {
  RECT cur{};
  GetWindowRect(hWnd, &cur);
  HMONITOR mon = MonitorFromWindow(hWnd, MONITOR_DEFAULTTONEAREST);
  MONITORINFO mi{};
  mi.cbSize = sizeof(mi);
  RECT wa{0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
  if (mon && GetMonitorInfoW(mon, &mi)) wa = mi.rcWork;
  int w = cur.right - cur.left, h = cur.bottom - cur.top;
  int cx = wa.left + ((wa.right - wa.left) - w) / 2;
  int cy = wa.top + ((wa.bottom - wa.top) - h) / 2;
  int l = wa.left, r = wa.right - w, t = wa.top, b = wa.bottom - h;
  int x, y;
  if (pos == "top") { x = cx; y = t; }
  else if (pos == "bottom") { x = cx; y = b; }
  else if (pos == "left") { x = l; y = cy; }
  else if (pos == "right") { x = r; y = cy; }
  else if (pos == "top-left") { x = l; y = t; }
  else if (pos == "top-right") { x = r; y = t; }
  else if (pos == "bottom-left") { x = l; y = b; }
  else if (pos == "bottom-right") { x = r; y = b; }
  else return false;
  RECT rc{x, y, x + w, y + h};
  qsClampBarRect(rc);
  SetWindowPos(hWnd, HWND_TOPMOST, rc.left, rc.top, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW);
  return true;
}

// Runs elevated (the companion relaunches this exe through the UAC or credential prompt with
// Called inside an elevated copy of VitrineAgent-QuickSupport (--install-service). Turns the
// QuickSupport session into a standard managed device by running the standard installer with a
// one-time token the server issues for this session.
static bool isSyntacticallySafeQsDirArg(const std::wstring& dir) {
  if (dir.empty() || dir.size() >= MAX_PATH) return false;
  for (wchar_t ch : dir) {
    if (ch == L'"' || ch < 0x20 || ch == L'|' || ch == L'<' || ch == L'>' || ch == L'*' || ch == L'?') {
      return false;
    }
  }
  if (dir.rfind(L"\\\\", 0) == 0) return false;
  if (dir.find(L"..") != std::wstring::npos) return false;
  if (dir.size() < 3 || dir[1] != L':' || (dir[2] != L'\\' && dir[2] != L'/')) return false;
  // Trailing backslash inside --qs-dir "..." escapes the closing quote in CommandLineToArgvW.
  if (dir.back() == L'\\') return false;
  return true;
}

static bool isValidSafeQsDirArg(const std::wstring& dir) {
  return isSyntacticallySafeQsDirArg(dir) && isSafeDirectoryNoReparse(dir);
}

static bool isRegularNonReparseFile(const std::wstring& filePath) {
  DWORD attr = GetFileAttributesW(filePath.c_str());
  if (attr == INVALID_FILE_ATTRIBUTES) return false;
  return (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0;
}

static bool createAdminOnlyTempDir(std::wstring& outDir) {
  wchar_t winDir[MAX_PATH]{};
  DWORD n = GetWindowsDirectoryW(winDir, MAX_PATH);
  if (n == 0 || n >= MAX_PATH) return false;
  std::wstring baseTemp = joinPath(std::wstring(winDir, n), L"Temp");
  ensureDirRecursive(baseTemp);
  std::wstring dirPath = joinPath(baseTemp, L"VitrinePromote-" + utf8ToWide(randomHexStr(16)));
  PSECURITY_DESCRIPTOR pSd = nullptr;
  // SYSTEM & Built-in Administrators full control only; no inheritance from parent Temp
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", 1 /* SDDL_REVISION_1 */, &pSd, nullptr)) {
    return false;
  }
  SECURITY_ATTRIBUTES sa{};
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = pSd;
  sa.bInheritHandle = FALSE;
  BOOL ok = CreateDirectoryW(dirPath.c_str(), &sa);
  LocalFree(pSd);
  if (!ok) return false;
  DWORD attr = GetFileAttributesW(dirPath.c_str());
  if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
    RemoveDirectoryW(dirPath.c_str());
    return false;
  }
  outDir = dirPath;
  return true;
}

static int qsPromoteToPermanent(const JsonVal& embeddedCfg, const std::wstring& qsDirArg) {
  if (!isWinProcessElevated()) return ERROR_ELEVATION_REQUIRED;
  std::wstring selfDir = getSelfDir();
  std::wstring sessionDir = selfDir;
  if (!qsDirArg.empty()) {
    if (!isValidSafeQsDirArg(qsDirArg)) return 2;
    std::wstring candidateId = joinPath(qsDirArg, L"agent-identity.json");
    if (!isRegularNonReparseFile(candidateId)) return 2;
    sessionDir = qsDirArg;
  }
  std::wstring idFile = joinPath(sessionDir, L"agent-identity.json");
  if (!isRegularNonReparseFile(idFile)) return 2;
  // A PC that is already permanent still gets a fresh enrollment through the standard installer
  // (reuses the existing device when the promote token is redeemed).
  JsonVal ident;
  if (!parseJson(readTextFile(idFile), ident)) return 2;
  // Pin server URL strictly from the signed executable's embedded configuration, never from
  // user-writable session state on disk.
  std::string srv = embeddedCfg.getStr("vitrineServerUrl");
  while (!srv.empty() && srv.back() == '/') srv.pop_back();
  std::string oldDev = ident.getStr("deviceId");
  std::string oldTok = ident.getStr("agentToken");
  if (srv.empty() || oldDev.empty() || oldTok.empty()) return 2;
  bool allowSelfSigned = embeddedCfg.getBool("allowSelfSignedTls", false);

  HttpResponse pr = httpRequest(
      srv + "/api/agent/quicksupport/promote", "POST",
      "{\"deviceId\":\"" + jsonEscape(oldDev) + "\",\"osType\":\"windows\"}",
      {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", oldTok}},
      allowSelfSigned, 20000, nullptr);
  JsonVal pj;
  if (pr.statusCode < 200 || pr.statusCode >= 300 || !parseJson(pr.body, pj)) return 3;
  std::string installerPath = pj.getStr("installerPath");
  if (installerPath.empty() || installerPath[0] != '/' || installerPath.find("..") != std::string::npos) return 3;

  // Stage standard-installer.exe inside a fresh Admin-only dir under %SystemRoot%\Temp (never user-writable selfDir)
  std::wstring stageDir;
  if (!createAdminOnlyTempDir(stageDir)) return 4;
  std::wstring installerExe = joinPath(stageDir, L"standard-installer.exe");
  auto cleanupStage = [&]() {
    DeleteFileW(installerExe.c_str());
    RemoveDirectoryW(stageDir.c_str());
  };

  HttpResponse dlRes = httpRequest(srv + installerPath, "GET", "", {}, allowSelfSigned, 120000, nullptr);
  if (dlRes.statusCode < 200 || dlRes.statusCode >= 300 || dlRes.body.size() < 4096) {
    cleanupStage();
    return 4;
  }
  HANDLE hf = CreateFileW(
      installerExe.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
  if (hf == INVALID_HANDLE_VALUE) {
    cleanupStage();
    return 4;
  }
  DWORD wr = 0;
  BOOL wrote = WriteFile(hf, dlRes.body.data(), static_cast<DWORD>(dlRes.body.size()), &wr, nullptr);
  CloseHandle(hf);
  if (!wrote || wr != dlRes.body.size()) {
    cleanupStage();
    return 4;
  }
  if (embeddedCfg.getBool("strictAuthenticodeVerify", false)) {
    std::string sig;
    if (!verifyAuthenticodeSignature(installerExe, sig, embeddedCfg.getBool("checkRevocation", false))) {
      cleanupStage();
      return 5;
    }
  }

  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  PROCESS_INFORMATION pi{};
  std::wstring cmd = L"\"" + installerExe + L"\" /S";
  if (!CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, stageDir.c_str(), &si, &pi)) {
    cleanupStage();
    return 7;
  }
  CloseHandle(pi.hThread);
  DWORD code = 1;
  if (WaitForSingleObject(pi.hProcess, 300000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
  CloseHandle(pi.hProcess);
  cleanupStage();
  if (code == 0) writeTextFileAtomic(qsPromotedFlagPath(sessionDir), "1");
  return static_cast<int>(code);
}

static bool parseHexColor(const std::string& hex, COLORREF& out) {
  std::string h = hex;
  if (!h.empty() && h[0] == '#') h = h.substr(1);
  if (h.size() != 6) return false;
  unsigned v = 0;
  for (char c : h) {
    v <<= 4;
    if (c >= '0' && c <= '9') v |= static_cast<unsigned>(c - '0');
    else if (c >= 'a' && c <= 'f') v |= static_cast<unsigned>(c - 'a' + 10);
    else if (c >= 'A' && c <= 'F') v |= static_cast<unsigned>(c - 'A' + 10);
    else return false;
  }
  out = RGB((v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF);
  return true;
}

static bool isQsCancelled(QsState* st) {
  return !st || InterlockedCompareExchange(&st->cancelFlag, 0, 0) != 0;
}

static bool launchTrackedChild(QsState* st, const std::wstring& exePath, const std::wstring& args) {
  if (!st) return false;
  bool launched = false;
  EnterCriticalSection(&st->procCs);
  if (!st->cleaningUp && InterlockedCompareExchange(&st->cancelFlag, 0, 0) == 0 && st->hJob) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    // Only the headless worker starts hidden. The UI role must not inherit SW_HIDE: Windows applies
    // it to that process's first ShowWindow call, which hid the first consent prompt or notice and
    // left the UI stuck waiting on an invisible modal.
    if (args != L"--qs-ui") {
      si.dwFlags = STARTF_USESHOWWINDOW;
      si.wShowWindow = SW_HIDE;
    }
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exePath + L"\"" + (args.empty() ? L"" : (L" " + args));
    if (CreateProcessW(nullptr, &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
      AssignProcessToJobObject(st->hJob, pi.hProcess);
      ResumeThread(pi.hThread);
      CloseHandle(pi.hThread);
      if (args == L"--user-mode") {
        if (st->hWorkerProc) CloseHandle(st->hWorkerProc);
        st->hWorkerProc = pi.hProcess;
      } else {
        CloseHandle(pi.hProcess);
      }
      launched = true;
    }
  }
  LeaveCriticalSection(&st->procCs);
  return launched;
}

static void requestQuickSupportStop(QsState* st) {
  if (!st) return;
  InterlockedExchange(&st->cancelFlag, 1);
  st->httpCancel.cancel();
  EnterCriticalSection(&st->procCs);
  st->cleaningUp = true;
  if (st->hJob) {
    TerminateJobObject(st->hJob, 0);
    CloseHandle(st->hJob);
    st->hJob = nullptr;
  }
  if (st->hWorkerProc) {
    CloseHandle(st->hWorkerProc);
    st->hWorkerProc = nullptr;
  }
  LeaveCriticalSection(&st->procCs);
}

static void cleanupQuickSupportSession(QsState* st) {
  if (!st) return;
  requestQuickSupportStop(st);
  if (!st->stagingDir.empty()) {
    Sleep(250);
    DeleteFileW(joinPath(st->stagingDir, L"agent-identity.json").c_str());
    DeleteFileW(joinPath(st->stagingDir, L"companion-config.json").c_str());
    deleteDirectoryTreeNative(st->stagingDir, true);
  }
}

static DWORD WINAPI qsWorkerThread(LPVOID param) {
  QsState* st = reinterpret_cast<QsState*>(param);
  const JsonVal& cfg = st->cfg;

  auto postProg = [&](int pct, const std::string& msg) {
    if (isQsCancelled(st) || !st->hWnd || !IsWindow(st->hWnd)) return;
    auto* copy = new std::string(msg);
    if (!PostMessageW(st->hWnd, WM_QS_PROGRESS, static_cast<WPARAM>(pct), reinterpret_cast<LPARAM>(copy))) {
      delete copy;
    }
  };
  auto fail = [&](const std::string& msg) -> DWORD {
    if (!st->stagingDir.empty()) {
      DeleteFileW(joinPath(st->stagingDir, L"agent-identity.json").c_str());
    }
    if (!isQsCancelled(st) && st->hWnd && IsWindow(st->hWnd)) {
      auto* copy = new std::string(msg);
      if (!PostMessageW(st->hWnd, WM_QS_READY, 0, reinterpret_cast<LPARAM>(copy))) {
        delete copy;
      }
    }
    return 1;
  };

  std::string brandName = cfg.getStr("brandName", "Vitrine RMM");
  std::string svcName = sanitizeIdentifier(cfg.getStr("serviceName"), "VitrineAgent", 40);
  std::string meshServerUrl = cfg.getStr("meshServerUrl");
  std::string vitrineServerUrl = cfg.getStr("vitrineServerUrl");
  std::string meshGroupId = cfg.getStr("meshGroupId");
  std::string sessionCode = cfg.getStr("sessionCode");
  std::string enrollmentToken = cfg.getStr("enrollmentToken");
  std::string tenantId = cfg.getStr("tenantId", "quicksupport");
  bool allowSelfSigned = cfg.getBool("allowSelfSignedTls", false);
  bool strictVerify = cfg.getBool("strictAuthenticodeVerify", false);
  bool checkRevocation = cfg.getBool("checkRevocation", false);
  while (!meshServerUrl.empty() && meshServerUrl.back() == '/') meshServerUrl.pop_back();
  while (!vitrineServerUrl.empty() && vitrineServerUrl.back() == '/') vitrineServerUrl.pop_back();

  std::string authToken = !sessionCode.empty() ? sessionCode : enrollmentToken;
  if (vitrineServerUrl.empty() || authToken.empty()) {
    return fail("Missing QuickSupport session code or server configuration.");
  }

  std::wstring localApp = getEnvVar(L"LOCALAPPDATA");
  if (localApp.empty()) localApp = getEnvVar(L"TEMP");
  std::wstring wSvc = utf8ToWide(svcName);
  st->stagingDir = joinPath(localApp, wSvc + L"-QuickSupport");
  ensureDirRecursive(st->stagingDir);
  if (isQsCancelled(st)) return 0;

  std::string archKey = detectWindowsArch();
  postProg(20, "Downloading verified remote support session engine (" + archKey + ")...");

  std::wstring agentExe = joinPath(st->stagingDir, wSvc + L".exe");
  std::wstring agentMsh = joinPath(st->stagingDir, wSvc + L".msh");
  if (!meshGroupId.empty() && !meshServerUrl.empty()) {
    std::string gid = meshGroupId;
    if (gid.rfind("mesh//", 0) == 0) gid = gid.substr(6);
    std::string dummy;
    httpDownloadToFile(meshServerUrl + "/meshsettings?id=" + urlEncodeAscii(gid), agentMsh, allowSelfSigned, dummy, 15000, {}, &st->httpCancel);
  }
  if (isQsCancelled(st)) {
    DeleteFileW(agentMsh.c_str());
    return 0;
  }

  std::string errMesh;
  if (!httpDownloadToFile(vitrineServerUrl + "/api/agent/mesh-binary?arch=" + archKey, agentExe, allowSelfSigned, errMesh, 30000,
          {{"x-vitrine-enrollment-token", authToken}}, &st->httpCancel)) {
    if (!isQsCancelled(st) && !meshServerUrl.empty()) {
      std::string archNum = (archKey == "arm64") ? "43" : (archKey == "x86") ? "3" : "4";
      httpDownloadToFile(meshServerUrl + "/meshagents?id=" + archNum, agentExe, allowSelfSigned, errMesh, 30000, {}, &st->httpCancel);
    }
  }
  if (isQsCancelled(st)) {
    DeleteFileW(agentExe.c_str());
    return 0;
  }
  if (fileExists(agentExe) && strictVerify) {
    std::string sigStatus;
    if (!verifyAuthenticodeSignature(agentExe, sigStatus, checkRevocation)) {
      DeleteFileW(agentExe.c_str());
      return fail("Authenticode verification failed for QuickSupport relay binary: " + sigStatus);
    }
  }

  postProg(55, "Preparing the support session...");
  // One program: copy this exe into the session folder and relaunch it there as the companion
  // (--user-mode) and as the consent/chat/notice UI (--qs-ui). Nothing else is downloaded.
  wchar_t selfBuf[MAX_PATH]{};
  DWORD selfLen = GetModuleFileNameW(nullptr, selfBuf, MAX_PATH);
  if (selfLen == 0 || selfLen >= MAX_PATH) return fail("Could not locate the QuickSupport program.");
  std::wstring selfExe(selfBuf, selfLen);
  std::wstring sessionExe = joinPath(st->stagingDir, wSvc + L"-QuickSupport.exe");
  if (!isSafeDirectoryNoReparse(st->stagingDir)) {
    return fail("QuickSupport session directory is unsafe.");
  }
  // Sweep stale renamed binaries left over from previous relaunches when unlocked.
  {
    std::wstring oldGlob = sessionExe + L".old.*";
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(oldGlob.c_str(), &fd);
    if (hFind != INVALID_HANDLE_VALUE) {
      do {
        if ((fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0) {
          DeleteFileW(joinPath(st->stagingDir, fd.cFileName).c_str());
        }
      } while (FindNextFileW(hFind, &fd));
      FindClose(hFind);
    }
  }
  if (_wcsicmp(normalizeWinDosPathForCompare(selfExe).c_str(), normalizeWinDosPathForCompare(sessionExe).c_str()) != 0) {
    bool copied = false;
    DWORD lastCopyErr = 0;
    for (int attempt = 0; attempt < 10 && !isQsCancelled(st); attempt++) {
      if (CopyFileW(selfExe.c_str(), sessionExe.c_str(), FALSE)) {
        copied = true;
        break;
      }
      lastCopyErr = GetLastError();
      if (lastCopyErr == ERROR_SHARING_VIOLATION || lastCopyErr == ERROR_ACCESS_DENIED) {
        std::wstring oldExe = sessionExe + L".old." + utf8ToWide(fmtUint64(GetTickCount64())) +
                               L"." + utf8ToWide(fmtInt(attempt));
        if (MoveFileExW(sessionExe.c_str(), oldExe.c_str(), MOVEFILE_REPLACE_EXISTING)) {
          MoveFileExW(oldExe.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
          if (CopyFileW(selfExe.c_str(), sessionExe.c_str(), FALSE)) {
            copied = true;
            break;
          }
          lastCopyErr = GetLastError();
        }
        Sleep(250);
      } else {
        break;
      }
    }
    if (isQsCancelled(st)) return 0;
    if (!copied) {
      return fail("Could not prepare the support session folder (err=" + fmtInt(static_cast<int>(lastCopyErr)) + ").");
    }
  }
  DeleteFileW(qsPromotedFlagPath(st->stagingDir).c_str());

  if (isQsCancelled(st)) return 0;
  postProg(80, "Registering temporary support session with " + brandName + "...");
  std::string macAddr;
  std::string ipAddr = getPrimaryIpv4AndMac(macAddr);
  SmbiosInfo smbios = readSmbiosInfo();
  WindowsFormFactor ff = collectWindowsFormFactor(smbios);
  std::string body = "{"
      "\"token\":\"" + jsonEscape(authToken) + "\","
      "\"sessionCode\":\"" + jsonEscape(sessionCode) + "\","
      "\"tenantId\":\"" + jsonEscape(tenantId) + "\","
      "\"hostname\":\"" + jsonEscape(getHostnameStr()) + "\","
      "\"osType\":\"windows\","
      "\"osVersion\":\"" + jsonEscape(getWindowsVersionCaption()) + "\","
      "\"ipAddress\":\"" + jsonEscape(ipAddr) + "\","
      "\"macAddress\":\"" + jsonEscape(macAddr) + "\","
      "\"serialNumber\":\"" + jsonEscape(smbios.serialNumber) + "\","
      "\"manufacturer\":\"" + jsonEscape(smbios.manufacturer) + "\","
      "\"model\":\"" + jsonEscape(smbios.model) + "\","
      "\"hardwareDetails\":{\"system\":{"
        "\"manufacturer\":\"" + jsonEscape(smbios.manufacturer) + "\","
        "\"model\":\"" + jsonEscape(smbios.model) + "\","
        "\"serialNumber\":\"" + jsonEscape(smbios.serialNumber) + "\","
        "\"chassisType\":" + fmtInt(ff.chassisType) + ","
        "\"chassisLabel\":\"" + jsonEscape(ff.chassisLabel) + "\","
        "\"hasBattery\":" + std::string(ff.hasBattery ? "true" : "false") + ","
        "\"isVirtualMachine\":" + std::string(ff.isVirtualMachine ? "true" : "false") + ","
        "\"hypervisorVendor\":\"" + jsonEscape(ff.hypervisorVendor) + "\","
        "\"osProductType\":\"" + jsonEscape(ff.osProductType) + "\""
      "}}"
      "}";
  HttpResponse er = httpRequest(
      vitrineServerUrl + "/api/agent/enroll",
      "POST",
      body,
      {{"Content-Type", "application/json"}, {"x-vitrine-enrollment-token", authToken}},
      allowSelfSigned,
      15000,
      &st->httpCancel);
  if (isQsCancelled(st)) return 0;
  JsonVal enrollJson;
  if (er.statusCode < 200 || er.statusCode >= 300 || !parseJson(er.body, enrollJson)) {
    return fail("QuickSupport session registration failed (HTTP " + fmtInt(er.statusCode) + ")");
  }
  std::string devId = enrollJson.getStr("deviceId");
  std::string agTok = enrollJson.getStr("agentToken");
  if (agTok.empty()) agTok = enrollJson.getStr("agentAuthToken");
  if (devId.empty() || agTok.empty()) return fail("Enrollment response missing temporary session token.");

  if (isQsCancelled(st)) return 0;
  std::string idOut = "{\"deviceId\":\"" + jsonEscape(devId) + "\",\"agentToken\":\"" + jsonEscape(agTok) +
      "\",\"agentAuthToken\":\"" + jsonEscape(agTok) + "\",\"vitrineServerUrl\":\"" + jsonEscape(vitrineServerUrl) +
      "\",\"tenantId\":\"" + jsonEscape(tenantId) + "\",\"serviceName\":\"" + jsonEscape(svcName) + "\"}";
  std::wstring idPath = joinPath(st->stagingDir, L"agent-identity.json");
  if (!writeTextFileAtomic(idPath, idOut)) {
    return fail("Failed writing temporary session identity.");
  }

  std::wstring trayInboxDir, trayOutboxDir;
  ensureHardenedTrayDirs(joinPath(st->stagingDir, L"tray"), true, trayInboxDir, trayOutboxDir);

  JsonVal compCfgObj;
  if (const JsonVal* cc = cfg.get("companionConfig"); cc && cc->type == JsonVal::J_OBJ) {
    compCfgObj = *cc;
  } else {
    compCfgObj.type = JsonVal::J_OBJ;
  }
  if (!st->themeMode.empty()) {
    JsonVal tmVal;
    tmVal.type = JsonVal::J_STR;
    tmVal.strVal = st->themeMode;
    compCfgObj.setObj("ThemeMode", std::move(tmVal));
  }
  if (compCfgObj.getStr("ServiceName").empty()) {
    JsonVal snVal;
    snVal.type = JsonVal::J_STR;
    snVal.strVal = svcName;
    compCfgObj.setObj("ServiceName", std::move(snVal));
  }
  if (compCfgObj.getStr("BrandName").empty()) {
    JsonVal bnVal;
    bnVal.type = JsonVal::J_STR;
    bnVal.strVal = brandName;
    compCfgObj.setObj("BrandName", std::move(bnVal));
  }
  writeTextFileAtomic(joinPath(st->stagingDir, L"companion-config.json"), serializeJson(compCfgObj));

  if (isQsCancelled(st)) {
    DeleteFileW(idPath.c_str());
    return 0;
  }
  if (fileExists(agentExe)) launchTrackedChild(st, agentExe, L"-connect");
  if (!launchTrackedChild(st, sessionExe, L"--user-mode")) {
    return 0;
  }
  launchTrackedChild(st, sessionExe, L"--qs-ui");

  if (!isQsCancelled(st) && st->hWnd && IsWindow(st->hWnd)) {
    std::string readyText = !sessionCode.empty()
        ? ("You're connected. Read this code to your technician: " + sessionCode)
        : "You're connected. Your technician can now start the support session.";
    auto* okMsg = new std::string(readyText);
    if (!PostMessageW(st->hWnd, WM_QS_READY, 1, reinterpret_cast<LPARAM>(okMsg))) {
      delete okMsg;
    }
  }
  return 0;
}

static void refreshQsTheme(QsState* st) {
  if (!st) return;
  st->useDarkTheme = resolveUseDarkTheme(st->themeMode);
  st->palette = getWinThemePalette(st->useDarkTheme);
  {
    COLORREF brandAccent{};
    if (parseHexColor(st->cfg.getStr("brandAccentColor"), brandAccent)) st->palette.accent = brandAccent;
  }
  if (st->hBgBrush) DeleteObject(st->hBgBrush);
  st->hBgBrush = CreateSolidBrush(st->palette.bg);
  if (st->hWnd && IsWindow(st->hWnd)) {
    applyWindowTitleBarTheme(st->hWnd, st->useDarkTheme);
    InvalidateRect(st->hWnd, nullptr, TRUE);
    if (st->hTitleLbl) InvalidateRect(st->hTitleLbl, nullptr, TRUE);
    if (st->hCodeLbl) InvalidateRect(st->hCodeLbl, nullptr, TRUE);
    if (st->hStatus) InvalidateRect(st->hStatus, nullptr, TRUE);
    if (st->hDisconnectBtn) InvalidateRect(st->hDisconnectBtn, nullptr, TRUE);
  }
}

static LRESULT CALLBACK qsWndProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
  switch (msg) {
    case WM_CTLCOLORSTATIC: {
      HDC hdc = reinterpret_cast<HDC>(wp);
      HWND ctl = reinterpret_cast<HWND>(lp);
      WinThemePalette pal = g_qs ? g_qs->palette : getWinThemePalette(true);
      SetBkMode(hdc, OPAQUE);
      SetBkColor(hdc, pal.bg);
      if (g_qs && ctl == g_qs->hCodeLbl) {
        SetTextColor(hdc, pal.accent);
      } else if (g_qs && ctl == g_qs->hTitleLbl) {
        SetTextColor(hdc, pal.text);
      } else {
        SetTextColor(hdc, pal.muted);
      }
      return reinterpret_cast<LRESULT>(g_qs && g_qs->hBgBrush ? g_qs->hBgBrush : GetStockObject(BLACK_BRUSH));
    }
    case WM_ERASEBKGND: {
      HDC hdc = reinterpret_cast<HDC>(wp);
      RECT rc{};
      GetClientRect(hWnd, &rc);
      if (g_qs && g_qs->hBgBrush) {
        FillRect(hdc, &rc, g_qs->hBgBrush);
      } else {
        HBRUSH br = CreateSolidBrush(RGB(15, 23, 42));
        FillRect(hdc, &rc, br);
        DeleteObject(br);
      }
      return 1;
    }
    case WM_PAINT: {
      PAINTSTRUCT ps{};
      HDC hdc = BeginPaint(hWnd, &ps);
      if (g_qs) {
        RECT pRc{24, 102, 440, 120};
        drawThemedProgressBar(hdc, pRc, g_qs->progressPct, g_qs->palette);
      }
      EndPaint(hWnd, &ps);
      return 0;
    }
    case WM_DRAWITEM: {
      auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
      if (g_qs && dis && dis->CtlType == ODT_BUTTON) {
        drawThemedButton(dis, g_qs->palette, !g_qs->connected, g_qs->connected);
        return TRUE;
      }
      break;
    }
    case WM_SETTINGCHANGE: {
      if (g_qs && isThemeSettingChange(lp)) {
        refreshQsTheme(g_qs);
      }
      return 0;
    }
    case WM_QS_PROGRESS: {
      std::string* txt = reinterpret_cast<std::string*>(lp);
      if (g_qs) {
        g_qs->progressPct = static_cast<int>(wp);
        RECT pRc{24, 102, 440, 120};
        InvalidateRect(hWnd, &pRc, FALSE);
        if (txt) SetWindowTextW(g_qs->hStatus, utf8ToWide(*txt).c_str());
      }
      delete txt;
      return 0;
    }
    case WM_QS_READY: {
      std::string* txt = reinterpret_cast<std::string*>(lp);
      if (g_qs) {
        g_qs->connected = (wp != 0);
        g_qs->progressPct = wp ? 100 : 0;
        RECT pRc{24, 102, 440, 120};
        InvalidateRect(hWnd, &pRc, FALSE);
        if (txt) SetWindowTextW(g_qs->hStatus, utf8ToWide(*txt).c_str());
        SetWindowTextW(g_qs->hDisconnectBtn, wp ? L"End session" : L"Close");
        InvalidateRect(g_qs->hDisconnectBtn, nullptr, TRUE);
        if (wp) {
          // Connected: shrink to a slim branded toolbar docked at the top of the screen.
          SetWindowLongPtrW(hWnd, GWL_STYLE, WS_POPUP | WS_BORDER | WS_VISIBLE);
          // The user can drag it anywhere (see WM_NCHITTEST) and the tech can dock it remotely.
          SetWindowLongPtrW(hWnd, GWL_EXSTYLE, WS_EX_TOPMOST | WS_EX_TOOLWINDOW);
          const int bw = QS_BAR_W, bh = QS_BAR_H;
          SetWindowPos(hWnd, HWND_TOPMOST, 0, 0, bw, bh, SWP_FRAMECHANGED | SWP_NOMOVE | SWP_SHOWWINDOW);
          qsDockBar(hWnd, "top");
          if (HWND hIco = GetDlgItem(hWnd, ID_QS_ICON)) {
            MoveWindow(hIco, 8, 8, 24, 24, TRUE);
            if (g_qs->hIconSmallBar) SendMessageW(hIco, STM_SETICON, reinterpret_cast<WPARAM>(g_qs->hIconSmallBar), 0);
          }
          MoveWindow(g_qs->hTitleLbl, 40, 3, bw - 140, 17, TRUE);
          MoveWindow(g_qs->hCodeLbl, 40, 20, bw - 140, 16, TRUE);
          ShowWindow(g_qs->hStatus, SW_HIDE);
          MoveWindow(g_qs->hDisconnectBtn, bw - 94, 7, 86, 24, TRUE);
          SendMessageW(g_qs->hTitleLbl, WM_SETFONT, reinterpret_cast<WPARAM>(g_qs->hFontBarTitle), TRUE);
          SendMessageW(g_qs->hCodeLbl, WM_SETFONT, reinterpret_cast<WPARAM>(g_qs->hFontBarSmall), TRUE);
          SendMessageW(g_qs->hDisconnectBtn, WM_SETFONT, reinterpret_cast<WPARAM>(g_qs->hFontBarSmall), TRUE);
          SetWindowTextW(g_qs->hCodeLbl, utf8ToWide("Code " + g_qs->cfg.getStr("sessionCode") + "  \u2022  session active").c_str());
          g_qs->barMode = true;
          SetTimer(hWnd, ID_QS_PROMOTE_TIMER, 1000, nullptr);
        }
      }
      delete txt;
      return 0;
    }
    case WM_NCHITTEST: {
      // In bar mode, dragging anywhere except the button moves the bar (labels pass hits through).
      LRESULT hit = DefWindowProcW(hWnd, msg, wp, lp);
      if (g_qs && g_qs->barMode && hit == HTCLIENT) return HTCAPTION;
      return hit;
    }
    case WM_MOVING: {
      if (g_qs && g_qs->barMode && lp) {
        RECT* r = reinterpret_cast<RECT*>(lp);
        qsClampBarRect(*r);
        return TRUE;
      }
      break;
    }
    case WM_TIMER:
      if (wp == ID_QS_PROMOTE_TIMER && g_qs) {
        bool workerExited = false;
        EnterCriticalSection(&g_qs->procCs);
        if (g_qs->hWorkerProc && WaitForSingleObject(g_qs->hWorkerProc, 0) == WAIT_OBJECT_0) {
          CloseHandle(g_qs->hWorkerProc);
          g_qs->hWorkerProc = nullptr;
          workerExited = true;
        }
        LeaveCriticalSection(&g_qs->procCs);
        if (workerExited && !g_qs->promotedShown) {
          SetWindowTextW(g_qs->hCodeLbl, L"Support session ended.");
          SetWindowTextW(g_qs->hDisconnectBtn, L"Close");
          InvalidateRect(g_qs->hDisconnectBtn, nullptr, TRUE);
          // Close the bar shortly after the worker dies so a dead session never looks live.
          SetTimer(hWnd, ID_QS_PROMOTE_TIMER + 1, 2500, nullptr);
        }
      }
      if (wp == ID_QS_PROMOTE_TIMER + 1) {
        KillTimer(hWnd, ID_QS_PROMOTE_TIMER + 1);
        requestQuickSupportStop(g_qs);
        DestroyWindow(hWnd);
        return 0;
      }
      if (wp == ID_QS_PROMOTE_TIMER && g_qs && g_qs->barMode && !g_qs->stagingDir.empty()) {
        std::wstring dockPath = qsBarDockPath(g_qs->stagingDir);
        if (fileExists(dockPath)) {
          std::string pos = readTextFile(dockPath);
          DeleteFileW(dockPath.c_str());
          while (!pos.empty() && (pos.back() == '\n' || pos.back() == '\r' || pos.back() == ' ')) pos.pop_back();
          if (pos.size() <= 16) qsDockBar(hWnd, toLowerAscii(pos));
        }
        // Re-clamp in case the monitor layout changed under us.
        RECT rc{};
        GetWindowRect(hWnd, &rc);
        RECT clamped = rc;
        qsClampBarRect(clamped);
        if (clamped.left != rc.left || clamped.top != rc.top) {
          SetWindowPos(hWnd, HWND_TOPMOST, clamped.left, clamped.top, 0, 0, SWP_NOSIZE | SWP_NOACTIVATE);
        }
      }
      if (wp == ID_QS_PROMOTE_TIMER && g_qs && !g_qs->promotedShown && !g_qs->stagingDir.empty() && fileExists(qsPromotedFlagPath(g_qs->stagingDir))) {
        g_qs->promotedShown = true;
        SetWindowTextW(g_qs->hCodeLbl, L"Installed permanently. You can close this.");
        SetWindowTextW(g_qs->hDisconnectBtn, L"Close");
        InvalidateRect(g_qs->hDisconnectBtn, nullptr, TRUE);
      }
      return 0;
    case WM_COMMAND:
      if (LOWORD(wp) == ID_BTN_DISCONNECT) {
        requestQuickSupportStop(g_qs);
        DestroyWindow(hWnd);
      }
      return 0;
    case WM_CLOSE:
      requestQuickSupportStop(g_qs);
      DestroyWindow(hWnd);
      return 0;
    case WM_DESTROY:
      PostQuitMessage(0);
      return 0;
  }
  return DefWindowProcW(hWnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, LPWSTR lpCmd, int nCmdShow) {
  SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
  {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool wantUi = false, wantPromote = false, wantCompanion = false, wantConsentElevate = false;
    std::wstring qsDirArg;
    for (int i = 1; argv && i < argc; i++) {
      if (_wcsicmp(argv[i], L"--qs-dir") == 0 && i + 1 < argc) qsDirArg = argv[++i];
      else if (_wcsicmp(argv[i], L"--qs-ui") == 0) wantUi = true;
      else if (_wcsicmp(argv[i], L"--install-service") == 0) wantPromote = true;
      else if (_wcsicmp(argv[i], L"--consent-elevate") == 0) wantConsentElevate = true;
      else if (_wcsicmp(argv[i], L"--user-mode") == 0 || _wcsicmp(argv[i], L"--check-elevation") == 0 ||
               _wcsicmp(argv[i], L"--media-helper") == 0 || _wcsicmp(argv[i], L"--uninstall") == 0 ||
               _wcsicmp(argv[i], L"--remove-companion-only") == 0) wantCompanion = true;
    }
    // Tech-typed admin credentials: CreateProcessWithLogonW starts us as that admin at Medium
    // integrity (UAC-filtered). We then ask Windows for a consent-only UAC prompt (Yes/No, no
    // password) via ShellExecute "runas", which yields a High integrity process. There is no
    // prompt-free path from a standard user (BATCH tokens cannot be launched without
    // SeImpersonatePrivilege).
    if (wantConsentElevate && !isWinProcessElevated()) {
      std::wstring params;
      if (wantPromote) params += L"--install-service ";
      if (wantCompanion && !wantPromote) params += L"--user-mode ";
      if (!qsDirArg.empty()) {
        // Syntactic validation only before UAC elevation: the UAC-filtered typed-admin token may
        // not have permission to traverse the standard user's %LOCALAPPDATA% profile yet; the
        // elevated child re-validates reparse points and file attributes under High integrity.
        if (!isSyntacticallySafeQsDirArg(qsDirArg)) {
          if (argv) LocalFree(argv);
          return 2;
        }
        params += L"--qs-dir \"";
        params += qsDirArg;
        params += L"\" ";
      }
      while (!params.empty() && params.back() == L' ') params.pop_back();
      wchar_t self[MAX_PATH]{};
      GetModuleFileNameW(nullptr, self, MAX_PATH);
      SHELLEXECUTEINFOW sei{};
      sei.cbSize = sizeof(sei);
      sei.fMask = SEE_MASK_NOCLOSEPROCESS;
      sei.lpVerb = L"runas";
      sei.lpFile = self;
      sei.lpParameters = params.empty() ? nullptr : params.c_str();
      sei.nShow = SW_HIDE;
      if (argv) LocalFree(argv);
      if (!ShellExecuteExW(&sei)) return static_cast<int>(GetLastError() ? GetLastError() : 1);
      DWORD code = 0;
      if (sei.hProcess) {
        // Permanent install exits when done; an elevated --user-mode companion keeps running
        // for the session, so only wait for installs.
        if (wantPromote) {
          WaitForSingleObject(sei.hProcess, 300000);
          GetExitCodeProcess(sei.hProcess, &code);
        } else {
          // Give the elevated process a moment to start, then treat launch as success.
          WaitForSingleObject(sei.hProcess, 3000);
          DWORD st = STILL_ACTIVE;
          GetExitCodeProcess(sei.hProcess, &st);
          if (st != STILL_ACTIVE) code = st;
        }
        CloseHandle(sei.hProcess);
      }
      return static_cast<int>(code);
    }
    // If CreateProcessWithLogonW already started us elevated (e.g., built-in Administrator or UAC
    // disabled) for an elevated --user-mode session, launch a detached worker and exit 0 so the
    // non-elevated caller never blocks for 120s waiting on the persistent session process.
    if (wantConsentElevate && isWinProcessElevated() && wantCompanion && !wantPromote) {
      if (!qsDirArg.empty() &&
          (!isValidSafeQsDirArg(qsDirArg) || !isRegularNonReparseFile(joinPath(qsDirArg, L"agent-identity.json")))) {
        if (argv) LocalFree(argv);
        return 2;
      }
      wchar_t self[MAX_PATH]{};
      GetModuleFileNameW(nullptr, self, MAX_PATH);
      std::wstring cmd = L"\"" + std::wstring(self) + L"\" --user-mode";
      if (!qsDirArg.empty()) {
        cmd += L" --qs-dir \"";
        cmd += qsDirArg;
        cmd += L"\"";
      }
      std::vector<wchar_t> cmdMut(cmd.begin(), cmd.end());
      cmdMut.push_back(L'\0');
      STARTUPINFOW dsi{};
      dsi.cb = sizeof(dsi);
      PROCESS_INFORMATION dpi{};
      if (argv) LocalFree(argv);
      if (!CreateProcessW(nullptr, cmdMut.data(), nullptr, nullptr, FALSE,
                          CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS,
                          nullptr, nullptr, &dsi, &dpi)) {
        return static_cast<int>(GetLastError() ? GetLastError() : 1);
      }
      CloseHandle(dpi.hThread);
      DWORD code = 0;
      WaitForSingleObject(dpi.hProcess, 3000);
      DWORD st = STILL_ACTIVE;
      GetExitCodeProcess(dpi.hProcess, &st);
      if (st != STILL_ACTIVE) code = st;
      CloseHandle(dpi.hProcess);
      return static_cast<int>(code);
    }
    if (argv) LocalFree(argv);
    if (wantPromote) {
      JsonVal pcfg;
      parseJson(readEmbeddedConfigJson(), pcfg);
      return qsPromoteToPermanent(pcfg, qsDirArg);
    }
    if (wantUi) return vitrineQsTrayMain(hInst, hPrev, lpCmd, nCmdShow);
    if (wantCompanion) return vitrineQsCompanionMain(hInst, hPrev, lpCmd, nCmdShow);
  }
  QsState st;
  InitializeCriticalSection(&st.procCs);
  g_qs = &st;

  if (!parseJson(readEmbeddedConfigJson(), st.cfg)) {
    DeleteCriticalSection(&st.procCs);
    g_qs = nullptr;
    MessageBoxW(nullptr, L"Invalid embedded QuickSupport configuration.", L"Vitrine QuickSupport", MB_OK | MB_ICONERROR);
    return 1;
  }

  st.themeMode = st.cfg.getStr("trayThemeMode");
  if (st.themeMode.empty()) {
    if (const JsonVal* cc = st.cfg.get("companionConfig"); cc && cc->type == JsonVal::J_OBJ) {
      st.themeMode = cc->getStr("ThemeMode", "system");
    }
  }
  if (st.themeMode.empty()) st.themeMode = "system";

  st.hJob = CreateJobObjectW(nullptr, nullptr);
  if (st.hJob) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli{};
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(st.hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
  }

  st.useDarkTheme = resolveUseDarkTheme(st.themeMode);
  st.palette = getWinThemePalette(st.useDarkTheme);
  {
    COLORREF brandAccent{};
    if (parseHexColor(st.cfg.getStr("brandAccentColor"), brandAccent)) st.palette.accent = brandAccent;
  }
  st.hBgBrush = CreateSolidBrush(st.palette.bg);

  WNDCLASSW wc{};
  wc.lpfnWndProc = qsWndProc;
  wc.hInstance = hInst;
  wc.hIcon = LoadIconW(hInst, MAKEINTRESOURCEW(1));
  wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  wc.lpszClassName = L"VitrineQuickSupportWnd";
  RegisterClassW(&wc);

  std::string brandName = st.cfg.getStr("brandName", "Vitrine RMM");
  std::string sessionCode = st.cfg.getStr("sessionCode");
  if (sessionCode.empty()) sessionCode = "SUPPORT";
  std::wstring wTitle = utf8ToWide(brandName + " - QuickSupport");

  st.hWnd = CreateWindowExW(
      0, L"VitrineQuickSupportWnd", wTitle.c_str(),
      WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
      CW_USEDEFAULT, CW_USEDEFAULT, 480, 275,
      nullptr, nullptr, hInst, nullptr);
  applyWindowTitleBarTheme(st.hWnd, st.useDarkTheme);

  HICON hAppIconBig = static_cast<HICON>(LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR));
  HICON hAppIconSmall = static_cast<HICON>(LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
  if (hAppIconBig) SendMessageW(st.hWnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(hAppIconBig));
  if (hAppIconSmall) SendMessageW(st.hWnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(hAppIconSmall));

  NONCLIENTMETRICSW ncm{};
  ncm.cbSize = sizeof(ncm);
  SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
  st.hFontBody = CreateFontIndirectW(&ncm.lfMessageFont);
  LOGFONTW lfTitle = ncm.lfMessageFont;
  lfTitle.lfHeight = -20;
  lfTitle.lfWeight = FW_BOLD;
  st.hFontTitle = CreateFontIndirectW(&lfTitle);
  LOGFONTW lfCode = ncm.lfMessageFont;
  lfCode.lfHeight = -28;
  lfCode.lfWeight = FW_BOLD;
  st.hFontCode = CreateFontIndirectW(&lfCode);
  LOGFONTW lfBarTitle = ncm.lfMessageFont;
  lfBarTitle.lfHeight = -13;
  lfBarTitle.lfWeight = FW_BOLD;
  st.hFontBarTitle = CreateFontIndirectW(&lfBarTitle);
  LOGFONTW lfBarSmall = ncm.lfMessageFont;
  lfBarSmall.lfHeight = -12;
  st.hFontBarSmall = CreateFontIndirectW(&lfBarSmall);
  st.hIconSmallBar = static_cast<HICON>(LoadImageW(hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, 24, 24, LR_DEFAULTCOLOR));

  HWND hIconCtl = CreateWindowW(L"STATIC", nullptr, WS_CHILD | WS_VISIBLE | SS_ICON | SS_CENTERIMAGE, 24, 20, 40, 40, st.hWnd, reinterpret_cast<HMENU>(ID_QS_ICON), hInst, nullptr);
  if (hIconCtl && hAppIconBig) SendMessageW(hIconCtl, STM_SETICON, reinterpret_cast<WPARAM>(hAppIconBig), 0);
  st.hTitleLbl = CreateWindowW(L"STATIC", utf8ToWide(brandName + " QuickSupport").c_str(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 74, 18, 366, 28, st.hWnd, reinterpret_cast<HMENU>(ID_QS_TITLE), hInst, nullptr);
  st.hCodeLbl = CreateWindowW(L"STATIC", utf8ToWide("Session Code: " + sessionCode).c_str(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 74, 50, 366, 36, st.hWnd, reinterpret_cast<HMENU>(ID_QS_CODE), hInst, nullptr);
  st.hStatus = CreateWindowW(L"STATIC", L"Establishing encrypted support tunnel...", WS_CHILD | WS_VISIBLE | SS_NOPREFIX, 24, 134, 416, 36, st.hWnd, reinterpret_cast<HMENU>(ID_QS_STATUS), hInst, nullptr);
  st.hDisconnectBtn = CreateWindowW(L"BUTTON", L"Cancel", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW, 240, 184, 200, 32, st.hWnd, reinterpret_cast<HMENU>(ID_BTN_DISCONNECT), hInst, nullptr);

  SendMessageW(st.hTitleLbl, WM_SETFONT, reinterpret_cast<WPARAM>(st.hFontTitle), TRUE);
  SendMessageW(st.hCodeLbl, WM_SETFONT, reinterpret_cast<WPARAM>(st.hFontCode), TRUE);
  SendMessageW(st.hStatus, WM_SETFONT, reinterpret_cast<WPARAM>(st.hFontBody), TRUE);
  SendMessageW(st.hDisconnectBtn, WM_SETFONT, reinterpret_cast<WPARAM>(st.hFontBody), TRUE);

  RECT rc{};
  GetWindowRect(st.hWnd, &rc);
  int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
  SetWindowPos(st.hWnd, nullptr, (sw - (rc.right - rc.left)) / 2, (sh - (rc.bottom - rc.top)) / 2, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
  ShowWindow(st.hWnd, nCmdShow);

  HANDLE hWorker = CreateThread(nullptr, 0, qsWorkerThread, &st, 0, nullptr);
  MSG msg{};
  while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }
  requestQuickSupportStop(&st);
  if (hWorker) {
    WaitForSingleObject(hWorker, INFINITE);
    CloseHandle(hWorker);
  }
  cleanupQuickSupportSession(&st);
  DeleteCriticalSection(&st.procCs);
  g_qs = nullptr;
  if (st.hFontTitle) DeleteObject(st.hFontTitle);
  if (st.hFontCode) DeleteObject(st.hFontCode);
  if (st.hFontBody) DeleteObject(st.hFontBody);
  if (st.hFontBarTitle) DeleteObject(st.hFontBarTitle);
  if (st.hFontBarSmall) DeleteObject(st.hFontBarSmall);
  if (st.hIconSmallBar) DestroyIcon(st.hIconSmallBar);
  if (st.hBgBrush) DeleteObject(st.hBgBrush);
  if (hAppIconBig) DestroyIcon(hAppIconBig);
  if (hAppIconSmall) DestroyIcon(hAppIconSmall);
  return 0;
}


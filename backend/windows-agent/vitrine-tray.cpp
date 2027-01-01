// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#include "vitrine-common.hpp"
#include <objidl.h>
#include <gdiplus.h>
#include <commdlg.h>
#include <winsvc.h>

using namespace vitrine;

#define WM_TRAY_CALLBACK (WM_APP + 1)
#define WM_TRAY_ICON_READY (WM_APP + 2)
#define WM_TRAY_SHOW_BALLOON (WM_APP + 3)
#define ID_TRAY_TIMER 1001
#define ID_MENU_BASE 2000
#define ID_CHAT_EDIT 3001
#define ID_CHAT_SEND 3002
#define ID_CHAT_CANCEL 3003
#define ID_CHAT_TRANSCRIPT 3004
#define ID_CHAT_ATTACH_FILE 3005
#define ID_CHAT_ATTACH_IMG 3006
#define ID_CHAT_CAPTURE_SCREEN 3007
#define ID_CHAT_REMOVE_ATT 3008
#define ID_CHAT_ATT_LABEL 3009
#define ID_CHAT_POLL_TIMER 1008
#define ID_CHAT_TYPING_ANIM_TIMER 1009
#define ID_CHAT_TYPING_SEND_TIMER 1010
#define ID_INFO_BODY 3101
#define ID_INFO_OK 3102
#define ID_INFO_COPY 3103
#define ID_REBOOT_NOW 3201
#define ID_REBOOT_SNOOZE 3202
#define ID_BANNER_OPEN_URL 3210
#define ID_BANNER_ACK 3211
#define ID_BANNER_DISMISS 3212
#define ID_BANNER_SNOOZE_COMBO 3213
#define ID_BANNER_SNOOZE_BTN 3214
#define ID_BANNER_REBOOT_NOW 3215
#define ID_BANNER_TIMER 1005
#define ID_CONSENT_ALLOW 3220
#define ID_CONSENT_DENY 3221
#define ID_CONSENT_TIMER 1006
#define ID_CONSENT_DISMISS_TIMER 1007

enum class AgentConnState {
  Online,
  Connecting,
  Offline
};

struct AgentStatusSnapshot {
  AgentConnState state = AgentConnState::Connecting;
  int64_t lastCheckinEpoch = 0;
};

struct TrayMenuEntry {
  std::string label;
  std::string type;
  std::string target;
  bool enabled = true;
};

struct ActivePopupMenuItem {
  std::string text;
  bool isHeader = false;
  bool isSeparator = false;
};

struct TrayBalloonMsg {
  std::string title;
  std::string text;
};

struct TrayBgJob {
  volatile LONG refCount = 2;
  HANDLE hThread = nullptr;
  WinHttpCancelCtx cancelCtx{};
  HWND hMainWnd = nullptr;
  std::wstring selfDir;
  std::wstring outboxDir;

  void addRef() { InterlockedIncrement(&refCount); }
  void release() {
    if (InterlockedDecrement(&refCount) <= 0) {
      delete this;
    }
  }
  std::string brandName;
  bool allowSelfSigned = false;
  bool isChat = true;
  std::string userMsg;
  std::string noticeId;
  std::string bannerType;
  std::string action;
  int snoozeMinutes = 0;
};

struct TrayState {
  HINSTANCE hInst = nullptr;
  HWND hMainWnd = nullptr;
  NOTIFYICONDATAW nid{};
  UINT wmTaskbarCreated = 0;
  HICON currentIcon = nullptr;
  FILETIME cfgMtime{};
  DWORD cfgSize = 0;
  std::string brandName = "Vitrine RMM";
  std::string serviceName = "VitrineAgent";
  std::string themeMode = "system";
  bool useDarkTheme = false;
  bool popupDark = false;
  AgentConnState popupConnState = AgentConnState::Connecting;
  bool modalOpen = false;
  std::string tooltip = "Vitrine RMM Support";
  std::string supportUrl;
  std::string supportPhone;
  std::string supportEmail;
  bool trayEnabled = true;
  bool iconAdded = false;
  std::string lastCfgRaw;
  bool allowSelfSigned = false;
  std::vector<TrayMenuEntry> menuItems;
  std::vector<ActivePopupMenuItem> activePopupItems;
  std::vector<std::wstring> seenInboxFiles;
  bool seenInboxLoaded = false;
  std::string lastLegacyInboxHash;
  std::string loadedIconUrl;
  std::string pendingIconUrl;
  HANDLE hIconThread = nullptr;
  WinHttpCancelCtx iconCancel{};
  std::vector<TrayBgJob*> bgJobs;
  ULONG_PTR gdiplusToken = 0;
  HWND hChatWnd = nullptr;
  uint64_t chatOutboxSeq = 0;
};

static TrayState* g_tray = nullptr;

static bool isQuickSupportUserModeDir(const std::wstring& selfDir) {
#ifdef VITRINE_QS_EMBEDDED
  (void)selfDir;
  return true;
#else
  std::wstring localApp = getEnvVar(L"LOCALAPPDATA");
  return !localApp.empty() && selfDir.size() >= localApp.size() &&
      _wcsnicmp(selfDir.c_str(), localApp.c_str(), localApp.size()) == 0;
#endif
}

static std::wstring getTrayBaseDir(const std::wstring& selfDir) {
  if (isQuickSupportUserModeDir(selfDir)) {
    return joinPath(selfDir, L"tray");
  }
  std::wstring progData = getEnvVar(L"ProgramData");
  if (progData.empty()) progData = L"C:\\ProgramData";
  std::string svcName = g_tray ? g_tray->serviceName : "VitrineAgent";
  return joinPath(joinPath(progData, utf8ToWide(svcName)), L"tray");
}

static std::wstring getTrayInboxDir(const std::wstring& selfDir) {
  std::wstring base = getTrayBaseDir(selfDir);
  std::wstring inbox = joinPath(base, L"inbox");
  if (isQuickSupportUserModeDir(selfDir)) {
    ensureDirRecursive(inbox);
  }
  return inbox;
}

static std::wstring getTrayOutboxDir(const std::wstring& selfDir) {
  std::wstring base = getTrayBaseDir(selfDir);
  std::wstring outbox = joinPath(base, L"outbox");
  if (isQuickSupportUserModeDir(selfDir)) {
    ensureDirRecursive(outbox);
  }
  return outbox;
}

static std::wstring getUserTrayCacheDir() {
  std::wstring localApp = getEnvVar(L"LOCALAPPDATA");
  if (!localApp.empty()) {
    std::string svcName = g_tray ? g_tray->serviceName : "VitrineAgent";
    std::wstring dir = joinPath(localApp, L"VitrineTray-" + utf8ToWide(svcName));
    ensureDirRecursive(dir);
    return dir;
  }
  return L"";
}

static bool isCompanionServiceRunning(const std::string& svcName, bool& outServiceFound) {
  outServiceFound = false;
  SC_HANDLE hScm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
  if (!hScm) return false;
  std::wstring compName = utf8ToWide(svcName) + L"-Companion";
  SC_HANDLE hSvc = OpenServiceW(hScm, compName.c_str(), SERVICE_QUERY_STATUS);
  if (!hSvc) {
    CloseServiceHandle(hScm);
    return false;
  }
  outServiceFound = true;
  SERVICE_STATUS ss{};
  bool running = QueryServiceStatus(hSvc, &ss) != 0 && ss.dwCurrentState == SERVICE_RUNNING;
  CloseServiceHandle(hSvc);
  CloseServiceHandle(hScm);
  return running;
}

static AgentStatusSnapshot queryAgentStatus(const std::wstring& selfDir) {
  AgentStatusSnapshot snap{};
  std::string svcName = g_tray ? g_tray->serviceName : "VitrineAgent";
  bool isQs = isQuickSupportUserModeDir(selfDir);
  bool svcFound = false;
  bool svcRunning = false;
  if (!isQs) {
    svcRunning = isCompanionServiceRunning(svcName, svcFound);
  }

  JsonVal stJson;
  std::wstring inboxDir = getTrayInboxDir(selfDir);
  bool hasStatusFile = false;
  {
    std::string rawSt;
    if (isSafeDirectoryNoReparse(inboxDir) && readTrayIpcFileBounded(joinPath(inboxDir, L"agent-status.json"), rawSt)) {
      hasStatusFile = parseJson(rawSt, stJson);
    }
  }
  if (hasStatusFile) {
    snap.lastCheckinEpoch = stJson.getInt("lastCheckinEpoch", 0);
  }

  if (!isQs && svcFound && !svcRunning) {
    snap.state = AgentConnState::Offline;
    return snap;
  }

  if (hasStatusFile) {
    bool online = stJson.getBool("online", false);
    int64_t intervalSec = std::max<int64_t>(10, stJson.getInt("intervalSec", 25));
    int64_t now = getCurrentUnixEpochSec();
    int64_t maxStale = std::max<int64_t>(90, intervalSec * 3 + 15);
    if (online && snap.lastCheckinEpoch > 0 && (now - snap.lastCheckinEpoch) <= maxStale && (now - snap.lastCheckinEpoch) >= -300) {
      snap.state = AgentConnState::Online;
    } else {
      snap.state = AgentConnState::Offline;
    }
    return snap;
  }

  if (fileExists(joinPath(selfDir, L"agent-identity.json")) && (isQs || svcRunning || !svcFound)) {
    snap.state = AgentConnState::Connecting;
  } else {
    snap.state = AgentConnState::Offline;
  }
  return snap;
}

static HICON loadCustomIconFromFile(const std::wstring& imgPath, int targetW, int targetH) {
  Gdiplus::Bitmap bmp(imgPath.c_str());
  if (bmp.GetLastStatus() != Gdiplus::Ok) return nullptr;
  int w = targetW > 0 ? targetW : 32;
  int h = targetH > 0 ? targetH : 32;
  Gdiplus::Bitmap scaled(w, h, PixelFormat32bppARGB);
  {
    Gdiplus::Graphics g(&scaled);
    g.SetInterpolationMode(Gdiplus::InterpolationModeHighQualityBicubic);
    g.DrawImage(&bmp, 0, 0, w, h);
  }
  HICON hIcon = nullptr;
  scaled.GetHICON(&hIcon);
  return hIcon;
}

static void copyUtf8ToClipboard(HWND owner, const std::string& text) {
  std::wstring wText = utf8ToWide(text);
  if (OpenClipboard(owner)) {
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
}

struct TrayIconDlTask {
  HWND hWnd = nullptr;
  std::wstring cachePath;
  std::string fullUrl;
  std::string iconUrl;
  bool allowSelfSigned = false;
  WinHttpCancelCtx* cancelCtx = nullptr;
};

struct TrayIconDlResult {
  std::wstring cachePath;
  std::string iconUrl;
  bool ok = false;
};

static DWORD WINAPI trayIconDownloadThreadProc(LPVOID param) {
  auto* task = reinterpret_cast<TrayIconDlTask*>(param);
  if (!task) return 0;
  std::string dlErr;
  std::wstring tmpPath = task->cachePath + L".tmp";
  bool ok = httpDownloadToFile(
      task->fullUrl, tmpPath, task->allowSelfSigned, dlErr, 10000, {}, task->cancelCtx);
  if (ok && (!task->cancelCtx || !task->cancelCtx->isCancelled())) {
    ok = (MoveFileExW(tmpPath.c_str(), task->cachePath.c_str(), MOVEFILE_REPLACE_EXISTING) != FALSE);
  } else {
    DeleteFileW(tmpPath.c_str());
    ok = false;
  }
  auto* res = new TrayIconDlResult{task->cachePath, task->iconUrl, ok};
  if (!task->hWnd || !PostMessageW(task->hWnd, WM_TRAY_ICON_READY, ok ? 1 : 0, reinterpret_cast<LPARAM>(res))) {
    delete res;
  }
  delete task;
  return 0;
}

static HFONT createUiFont(int heightPx, int weight = FW_NORMAL) {
  NONCLIENTMETRICSW ncm{};
  ncm.cbSize = sizeof(ncm);
  SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof(ncm), &ncm, 0);
  if (heightPx != 0) ncm.lfMessageFont.lfHeight = heightPx;
  ncm.lfMessageFont.lfWeight = weight;
  return CreateFontIndirectW(&ncm.lfMessageFont);
}

static void refreshThemePalette(bool& outDark, WinThemePalette& outPal, HBRUSH& hBgBrush, HBRUSH* hAuxBrush = nullptr, bool auxIsSurface = false, HBRUSH* hInputBrush = nullptr, const std::string& themeOverride = "") {
  std::string tm = g_tray ? g_tray->themeMode : "system";
  std::string ov;
  for (char ch : themeOverride) {
    if (!std::isspace(static_cast<unsigned char>(ch))) {
      ov.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
  }
  if (ov == "dark" || ov == "light" || ov == "system") {
    tm = ov;
  }
  outDark = resolveUseDarkTheme(tm);
  outPal = getWinThemePalette(outDark);
  if (hBgBrush) DeleteObject(hBgBrush);
  hBgBrush = CreateSolidBrush(outPal.bg);
  if (hAuxBrush) {
    if (*hAuxBrush) DeleteObject(*hAuxBrush);
    *hAuxBrush = CreateSolidBrush(auxIsSurface ? outPal.surface : outPal.inputBg);
  }
  if (hInputBrush) {
    if (*hInputBrush) DeleteObject(*hInputBrush);
    *hInputBrush = CreateSolidBrush(outPal.inputBg);
  }
}

static void applyTrayConfig(bool forceAddIcon) {
  if (!g_tray) return;
  std::wstring selfDir = getSelfDir();
  std::wstring cfgPath = joinPath(selfDir, L"companion-config.json");
  std::string raw = readTextFile(cfgPath);
  if (raw.empty()) raw = readEmbeddedConfigJson();
  g_tray->lastCfgRaw = raw;

  JsonVal cfg;
  if (parseJson(raw, cfg)) {
    std::string b = cfg.getStr("BrandName");
    if (!b.empty()) g_tray->brandName = b;
    std::string s = sanitizeIdentifier(cfg.getStr("ServiceName"), "", 40);
    if (!s.empty()) g_tray->serviceName = s;
    std::string tm = cfg.getStr("ThemeMode");
    if (tm.empty()) tm = cfg.getStr("trayThemeMode", "system");
    g_tray->themeMode = tm.empty() ? "system" : tm;
    g_tray->useDarkTheme = resolveUseDarkTheme(g_tray->themeMode);
    g_tray->trayEnabled = cfg.getBool("TrayEnabled", true);
#ifdef VITRINE_QS_EMBEDDED
    // Built into the single QuickSupport program: no notification-area icon; the branded toolbar is the UI.
    g_tray->trayEnabled = false;
#endif
    g_tray->allowSelfSigned = cfg.getBool("AllowSelfSignedTls", false);
    g_tray->tooltip = cfg.getStr("Tooltip");
    if (g_tray->tooltip.empty()) g_tray->tooltip = g_tray->brandName + " Support";
    g_tray->supportUrl = cfg.getStr("SupportUrl");
    g_tray->supportPhone = cfg.getStr("SupportPhone");
    g_tray->supportEmail = cfg.getStr("SupportEmail");

    g_tray->menuItems.clear();
    if (const JsonVal* mi = cfg.get("MenuItems")) {
      if (mi->type == JsonVal::J_ARR) {
        for (const auto& item : mi->arrVal) {
          TrayMenuEntry e;
          e.label = item.getStr("label");
          e.type = item.getStr("type");
          e.target = item.getStr("target");
          e.enabled = item.getBool("enabled", true);
          if (e.enabled && (!e.label.empty() || e.type == "separator")) {
            g_tray->menuItems.push_back(e);
          }
        }
      }
    }
    if (g_tray->menuItems.empty()) {
      g_tray->menuItems.push_back({"Message IT Support", "message_support", "", true});
      g_tray->menuItems.push_back({"Endpoint Status", "endpoint_status", "", true});
    }

    int cxSm = GetSystemMetrics(SM_CXSMICON);
    int cySm = GetSystemMetrics(SM_CYSMICON);
    if (cxSm <= 0) cxSm = 16;
    if (cySm <= 0) cySm = 16;

    HICON nextIcon = nullptr;
    std::string iconUrl = cfg.getStr("IconUrl");
    std::string embIconUrl = cfg.getStr("EmbeddedIconUrl");
    std::string srvUrl = cfg.getStr("VitrineServerUrl");
    bool shouldDownloadIcon =
        !iconUrl.empty() &&
        !srvUrl.empty() &&
        (iconUrl != embIconUrl || iconUrl.find("?v=") != std::string::npos);
    if (shouldDownloadIcon) {
      if (iconUrl == g_tray->loadedIconUrl && g_tray->currentIcon) {
        nextIcon = g_tray->currentIcon;
      } else {
        std::wstring cacheDir = getUserTrayCacheDir();
        std::wstring cachePath = !cacheDir.empty()
            ? joinPath(cacheDir, L"tray-icon.img")
            : joinPath(getTrayOutboxDir(selfDir), L"tray-icon.img");
        if (fileExists(cachePath) && iconUrl == g_tray->loadedIconUrl) {
          nextIcon = loadCustomIconFromFile(cachePath, cxSm, cySm);
        }
        if (iconUrl != g_tray->pendingIconUrl) {
          bool sameOriginAllowed = false;
          std::string fullUrl;
          std::string baseSrv = srvUrl;
          while (!baseSrv.empty() && baseSrv.back() == '/') baseSrv.pop_back();
          if (iconUrl.rfind("/", 0) == 0 && iconUrl.rfind("//", 0) != 0 &&
              iconUrl.find("..") == std::string::npos && iconUrl.find('\\') == std::string::npos) {
            fullUrl = baseSrv + iconUrl;
            sameOriginAllowed = true;
          } else if (iconUrl.rfind("http://", 0) == 0 || iconUrl.rfind("https://", 0) == 0) {
            if (!baseSrv.empty() && iconUrl.rfind(baseSrv + "/", 0) == 0 &&
                iconUrl.find("..") == std::string::npos && iconUrl.find('\\') == std::string::npos) {
              fullUrl = iconUrl;
              sameOriginAllowed = true;
            }
          }
          if (!sameOriginAllowed) {
            fullUrl.clear();
          }
          if (g_tray->hIconThread) {
            if (WaitForSingleObject(g_tray->hIconThread, 0) == WAIT_OBJECT_0) {
              CloseHandle(g_tray->hIconThread);
              g_tray->hIconThread = nullptr;
            }
          }
          if (sameOriginAllowed && !fullUrl.empty() && !g_tray->hIconThread && g_tray->hMainWnd) {
            g_tray->pendingIconUrl = iconUrl;
            g_tray->iconCancel.reset();
            auto* dlTask = new TrayIconDlTask{
                g_tray->hMainWnd, cachePath, fullUrl, iconUrl, g_tray->allowSelfSigned, &g_tray->iconCancel};
            HANDLE hThr = CreateThread(nullptr, 0, trayIconDownloadThreadProc, dlTask, 0, nullptr);
            if (hThr) {
              g_tray->hIconThread = hThr;
            } else {
              g_tray->pendingIconUrl.clear();
              delete dlTask;
            }
          }
        }
      }
    } else if (!iconUrl.empty() && iconUrl == embIconUrl) {
      g_tray->loadedIconUrl = embIconUrl;
    }
    if (!nextIcon) {
      nextIcon = static_cast<HICON>(LoadImageW(g_tray->hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, cxSm, cySm, LR_DEFAULTCOLOR));
    }
    if (!nextIcon) nextIcon = LoadIconW(nullptr, IDI_SHIELD);
    if (g_tray->currentIcon && g_tray->currentIcon != nextIcon) DestroyIcon(g_tray->currentIcon);
    g_tray->currentIcon = nextIcon;
  } else {
    g_tray->useDarkTheme = resolveUseDarkTheme(g_tray->themeMode);
  }

  g_tray->nid.cbSize = sizeof(g_tray->nid);
  g_tray->nid.hWnd = g_tray->hMainWnd;
  g_tray->nid.uID = 1;
  g_tray->nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
  g_tray->nid.uCallbackMessage = WM_TRAY_CALLBACK;
  g_tray->nid.hIcon = g_tray->currentIcon ? g_tray->currentIcon : LoadIconW(nullptr, IDI_SHIELD);
  std::wstring wTip = utf8ToWide(g_tray->tooltip);
  if (wTip.size() > 127) wTip.resize(127);
  wcsncpy(g_tray->nid.szTip, wTip.c_str(), 127);

  if (g_tray->trayEnabled) {
    if (forceAddIcon || !g_tray->iconAdded) {
      g_tray->iconAdded = (Shell_NotifyIconW(NIM_ADD, &g_tray->nid) != FALSE);
    } else if (!Shell_NotifyIconW(NIM_MODIFY, &g_tray->nid)) {
      g_tray->iconAdded = (Shell_NotifyIconW(NIM_ADD, &g_tray->nid) != FALSE);
    }
  } else {
    Shell_NotifyIconW(NIM_DELETE, &g_tray->nid);
    g_tray->iconAdded = false;
  }
}

static void showBalloon(const std::string& title, const std::string& text) {
  if (!g_tray || !g_tray->trayEnabled) return;
  NOTIFYICONDATAW b = g_tray->nid;
  b.uFlags = NIF_INFO;
  b.dwInfoFlags = NIIF_INFO;
  std::wstring wt = utf8ToWide(title.empty() ? g_tray->brandName : title);
  std::wstring wm = utf8ToWide(text.empty() ? "IT Support Notification" : text);
  if (wt.size() > 63) wt.resize(63);
  if (wm.size() > 255) wm.resize(255);
  wcsncpy(b.szInfoTitle, wt.c_str(), 63);
  wcsncpy(b.szInfo, wm.c_str(), 255);
  Shell_NotifyIconW(NIM_MODIFY, &b);
}

static void reapFinishedBgJobs() {
  if (!g_tray) return;
  for (size_t i = 0; i < g_tray->bgJobs.size();) {
    TrayBgJob* job = g_tray->bgJobs[i];
    if (job && job->hThread && WaitForSingleObject(job->hThread, 0) == WAIT_OBJECT_0) {
      CloseHandle(job->hThread);
      job->hThread = nullptr;
      job->release();
      g_tray->bgJobs.erase(g_tray->bgJobs.begin() + i);
    } else {
      ++i;
    }
  }
}

static void postBalloonFromWorker(HWND hMainWnd, const std::string& title, const std::string& text) {
  if (!hMainWnd || !IsWindow(hMainWnd)) return;
  auto* msg = new TrayBalloonMsg{title, text};
  if (!PostMessageW(hMainWnd, WM_TRAY_SHOW_BALLOON, 0, reinterpret_cast<LPARAM>(msg))) {
    delete msg;
  }
}

static DWORD WINAPI bgHttpJobThreadProc(LPVOID param) {
  auto* job = reinterpret_cast<TrayBgJob*>(param);
  if (!job) return 0;
  struct JobReleaser {
    TrayBgJob* j;
    ~JobReleaser() { if (j) j->release(); }
  } rel{job};

  if (job->isChat) {
    std::string userName = wideToUtf8(getEnvVar(L"USERNAME"));
    if (userName.empty()) userName = "Desktop User";
    JsonVal id;
    if (parseJson(readTextFile(joinPath(job->selfDir, L"agent-identity.json")), id)) {
      std::string tok = id.getStr("agentToken");
      if (tok.empty()) tok = id.getStr("agentAuthToken");
      std::string srv = id.getStr("vitrineServerUrl");
      std::string devId = id.getStr("deviceId");
      if (!tok.empty() && !srv.empty() && !devId.empty()) {
        while (!srv.empty() && srv.back() == '/') srv.pop_back();
        std::string body = "{\"deviceId\":\"" + jsonEscape(devId) + "\",\"sender\":\"" + jsonEscape(userName) +
            "\",\"message\":\"" + jsonEscape(job->userMsg) + "\"}";
        HttpResponse r = httpRequest(srv + "/api/agent/chat", "POST", body,
            {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", tok}},
            job->allowSelfSigned, 10000, &job->cancelCtx);
        if (r.statusCode >= 200 && r.statusCode < 300) {
          postBalloonFromWorker(job->hMainWnd, job->brandName, "Your message has been sent to IT Support.");
          return 0;
        }
      }
    }
    if (!job->cancelCtx.isCancelled() && isSafeDirectoryNoReparse(job->outboxDir)) {
      std::wstring outPath = joinPath(job->outboxDir, L"tray-outbox.json");
      std::string body = "{\"sender\":\"" + jsonEscape(userName) + "\",\"message\":\"" + jsonEscape(job->userMsg) + "\"}";
      writeTextFileAtomic(outPath, body);
      postBalloonFromWorker(job->hMainWnd, job->brandName, "Your message has been queued for IT Support.");
    }
    return 0;
  }

  std::string userName = wideToUtf8(getEnvVar(L"USERNAME"));
  if (userName.empty()) userName = "Desktop User";
  std::string body = "{\"noticeId\":\"" + jsonEscape(job->noticeId) + "\",\"bannerType\":\"" + jsonEscape(job->bannerType) +
      "\",\"action\":\"" + jsonEscape(job->action) + "\",\"snoozeMinutes\":" + fmtInt(job->snoozeMinutes) +
      ",\"acknowledgedBy\":\"" + jsonEscape(userName) + "\"}";

  JsonVal id;
  if (parseJson(readTextFile(joinPath(job->selfDir, L"agent-identity.json")), id)) {
    std::string tok = id.getStr("agentToken");
    if (tok.empty()) tok = id.getStr("agentAuthToken");
    std::string srv = id.getStr("vitrineServerUrl");
    while (!srv.empty() && srv.back() == '/') srv.pop_back();
    if (!tok.empty() && !srv.empty()) {
      HttpResponse r = httpRequest(srv + "/api/agent/banner-ack", "POST", body,
          {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", tok}},
          job->allowSelfSigned, 8000, &job->cancelCtx);
      if (r.statusCode >= 200 && r.statusCode < 300) return 0;
    }
  }
  if (!job->cancelCtx.isCancelled() && isSafeDirectoryNoReparse(job->outboxDir)) {
    std::wstring outPath = joinPath(job->outboxDir, L"banner-ack-outbox.json");
    writeTextFileAtomic(outPath, body);
  }
  return 0;
}

// ============================================================================
// Sub-Tray GUI #1: Dedicated Resizable Modeless Live Chat Window
// ============================================================================
struct ChatAttachmentInfo {
  std::string id;
  std::string name;
  std::string mime;
  std::string kind;
  std::string localPath;
  uint64_t size = 0;
  bool isImage = false;
};

struct ChatMsgItem {
  std::string id;
  std::string sender;
  std::string senderRole;
  std::string message;
  std::string createdAt;
  bool hasAttachment = false;
  ChatAttachmentInfo att;
};

struct ChatHitTarget {
  RECT rect{};
  std::string localPath;
};

struct ChatThumbCacheEntry {
  std::string path;
  Gdiplus::Bitmap* bmp = nullptr;
  int w = 0;
  int h = 0;
};

struct LiveChatWindowState {
  HWND hWnd = nullptr;
  HWND hHeader = nullptr;
  HWND hTranscript = nullptr;
  HWND hAttLabel = nullptr;
  HWND hBtnRemoveAtt = nullptr;
  HWND hBtnAttachFile = nullptr;
  HWND hBtnAttachImg = nullptr;
  HWND hBtnCapture = nullptr;
  HWND hEdit = nullptr;
  HWND hSend = nullptr;
  WNDPROC origEditProc = nullptr;
  HFONT hFontTitle = nullptr;
  HFONT hFontBody = nullptr;
  HFONT hFontSmall = nullptr;
  HBRUSH hBgBrush = nullptr;
  HBRUSH hSurfaceBrush = nullptr;
  HBRUSH hEditBrush = nullptr;
  WinThemePalette pal{};
  bool isDark = false;
  HICON hChatIcon = nullptr;

  std::vector<ChatMsgItem> messages;
  std::vector<ChatHitTarget> hitTargets;
  std::vector<ChatThumbCacheEntry> thumbCache;
  int scrollY = 0;
  int contentHeight = 0;
  bool stickToBottom = true;

  bool techTypingActive = false;
  std::string techTypingSender = "IT Support";
  int64_t techTypingExpiresAtMs = 0;
  int typingDotPhase = 0;

  bool hasPendingAtt = false;
  std::string pendingAttPath;
  std::string pendingAttName;
  std::string pendingAttMime;
  std::string pendingAttKind;
  uint64_t pendingAttSize = 0;
  bool pendingAttDeleteAfter = false;

  FILETIME histMtime{};
  DWORD histSize = 0;
  FILETIME typingMtime{};
  DWORD typingSize = 0;
  bool typingPreviewSentActive = false;
  bool typingTimerArmed = false;
  std::string lastSentPreviewText;
};

static LiveChatWindowState* g_chat = nullptr;
static void pollTrayInboxFiles(const std::wstring& selfDir);

static bool isImageAttachmentKindOrMime(const std::string& kind, const std::string& mime, const std::string& name) {
  std::string k = toLowerAscii(kind);
  std::string m = toLowerAscii(mime);
  std::string n = toLowerAscii(name);
  if (k == "image" || k == "screenshot") return true;
  if (m.rfind("image/", 0) == 0) return true;
  auto ends = [&](const char* ext) {
    size_t el = std::strlen(ext);
    return n.size() >= el && n.compare(n.size() - el, el, ext) == 0;
  };
  return ends(".png") || ends(".jpg") || ends(".jpeg") || ends(".gif") || ends(".bmp") || ends(".webp");
}

static std::string formatByteSizeCompact(uint64_t bytes) {
  char buf[32]{};
  if (bytes < 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%llu B", static_cast<unsigned long long>(bytes));
  } else if (bytes < 1024ULL * 1024ULL) {
    std::snprintf(buf, sizeof(buf), "%.1f KB", static_cast<double>(bytes) / 1024.0);
  } else {
    std::snprintf(buf, sizeof(buf), "%.1f MB", static_cast<double>(bytes) / (1024.0 * 1024.0));
  }
  return std::string(buf);
}

static std::string guessChatMimeFromPath(const std::string& name) {
  std::string lo = toLowerAscii(name);
  auto ends = [&](const char* ext) {
    size_t el = std::strlen(ext);
    return lo.size() >= el && lo.compare(lo.size() - el, el, ext) == 0;
  };
  if (ends(".png")) return "image/png";
  if (ends(".jpg") || ends(".jpeg")) return "image/jpeg";
  if (ends(".gif")) return "image/gif";
  if (ends(".bmp")) return "image/bmp";
  if (ends(".webp")) return "image/webp";
  if (ends(".pdf")) return "application/pdf";
  if (ends(".txt") || ends(".log")) return "text/plain";
  if (ends(".zip")) return "application/zip";
  return "application/octet-stream";
}

static ChatThumbCacheEntry* getOrLoadChatThumb(LiveChatWindowState* st, const std::string& localPath) {
  if (!st || localPath.empty()) return nullptr;
  for (auto& c : st->thumbCache) {
    if (c.path == localPath) return c.bmp ? &c : nullptr;
  }
  if (st->thumbCache.size() >= 32) {
    if (st->thumbCache.front().bmp) delete st->thumbCache.front().bmp;
    st->thumbCache.erase(st->thumbCache.begin());
  }
  ChatThumbCacheEntry entry;
  entry.path = localPath;
  std::wstring wp = utf8ToWide(localPath);
  if (fileExists(wp)) {
    Gdiplus::Bitmap* bmp = new Gdiplus::Bitmap(wp.c_str());
    if (bmp && bmp->GetLastStatus() == Gdiplus::Ok && bmp->GetWidth() > 0 && bmp->GetHeight() > 0) {
      entry.bmp = bmp;
      entry.w = static_cast<int>(bmp->GetWidth());
      entry.h = static_cast<int>(bmp->GetHeight());
    } else {
      delete bmp;
    }
  }
  st->thumbCache.push_back(entry);
  return st->thumbCache.back().bmp ? &st->thumbCache.back() : nullptr;
}

static bool getPngEncoderClsid(CLSID* outClsid) {
  if (!outClsid) return false;
  UINT num = 0, size = 0;
  Gdiplus::GetImageEncodersSize(&num, &size);
  if (size == 0) return false;
  std::vector<uint8_t> buf(size);
  auto* info = reinterpret_cast<Gdiplus::ImageCodecInfo*>(buf.data());
  if (Gdiplus::GetImageEncoders(num, size, info) != Gdiplus::Ok) return false;
  for (UINT i = 0; i < num; ++i) {
    if (info[i].MimeType && wcscmp(info[i].MimeType, L"image/png") == 0) {
      *outClsid = info[i].Clsid;
      return true;
    }
  }
  return false;
}

static bool captureDesktopScreenshotPng(HWND hChatWnd, const std::wstring& outPngPath, uint64_t& outSizeBytes) {
  outSizeBytes = 0;
  CLSID pngClsid{};
  if (!getPngEncoderClsid(&pngClsid)) return false;

  bool wasVisible = (hChatWnd && IsWindowVisible(hChatWnd) != FALSE);
  if (wasVisible) {
    ShowWindow(hChatWnd, SW_HIDE);
    Sleep(180);
  }

  int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
  int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
  int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
  int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
  if (vw <= 0 || vh <= 0) {
    vx = 0; vy = 0;
    vw = GetSystemMetrics(SM_CXSCREEN);
    vh = GetSystemMetrics(SM_CYSCREEN);
  }

  bool ok = false;
  if (vw > 0 && vh > 0) {
    HDC screenDc = GetDC(nullptr);
    HDC memDc = screenDc ? CreateCompatibleDC(screenDc) : nullptr;
    void* pBits = nullptr;
    BITMAPINFO bmi{};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = vw;
    bmi.bmiHeader.biHeight = -vh;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    HBITMAP hBmp = memDc ? CreateDIBSection(memDc, &bmi, DIB_RGB_COLORS, &pBits, nullptr, 0) : nullptr;
    HGDIOBJ oldBmp = (memDc && hBmp) ? SelectObject(memDc, hBmp) : nullptr;
    if (screenDc && memDc && hBmp && pBits) {
      if (BitBlt(memDc, 0, 0, vw, vh, screenDc, vx, vy, SRCCOPY | CAPTUREBLT)) {
        Gdiplus::Bitmap gdipBmp(vw, vh, vw * 4, PixelFormat32bppRGB, static_cast<BYTE*>(pBits));
        if (gdipBmp.GetLastStatus() == Gdiplus::Ok &&
            gdipBmp.Save(outPngPath.c_str(), &pngClsid, nullptr) == Gdiplus::Ok) {
          WIN32_FILE_ATTRIBUTE_DATA fad{};
          if (GetFileAttributesExW(outPngPath.c_str(), GetFileExInfoStandard, &fad)) {
            outSizeBytes = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
            ok = (outSizeBytes > 0);
          }
        }
      }
    }
    if (memDc && oldBmp) SelectObject(memDc, oldBmp);
    if (hBmp) DeleteObject(hBmp);
    if (memDc) DeleteDC(memDc);
    if (screenDc) ReleaseDC(nullptr, screenDc);
  }

  if (wasVisible && hChatWnd && IsWindow(hChatWnd)) {
    ShowWindow(hChatWnd, SW_SHOW);
    SetForegroundWindow(hChatWnd);
  }
  return ok;
}

static void writeChatWindowStateOutbox(bool open) {
  if (!g_tray) return;
  std::wstring outboxDir = getTrayOutboxDir(getSelfDir());
  if (!isSafeDirectoryNoReparse(outboxDir)) return;
  std::string body = std::string("{\"action\":\"chat_window_state\",\"open\":") + (open ? "true" : "false") + "}";
  writeTextFileAtomic(joinPath(outboxDir, L"chat-window-state.json"), body);
}

static void writeChatTypingPreviewOutbox(LiveChatWindowState* st, const std::string& text, bool active) {
  if (!st || !g_tray) return;
  if (!active && !st->typingPreviewSentActive) return;
  if (active && st->typingPreviewSentActive && text == st->lastSentPreviewText) return;
  std::wstring outboxDir = getTrayOutboxDir(getSelfDir());
  if (!isSafeDirectoryNoReparse(outboxDir)) return;
  std::string userName = wideToUtf8(getEnvVar(L"USERNAME"));
  if (userName.empty()) userName = "Desktop User";
  std::string clipped = text;
  if (clipped.size() > 2000) clipped.resize(2000);
  std::string body = "{\"action\":\"chat_typing_preview\",\"sender\":\"" + jsonEscape(userName) +
      "\",\"text\":\"" + jsonEscape(clipped) +
      "\",\"active\":" + std::string(active ? "true" : "false") + "}";
  writeTextFileAtomic(joinPath(outboxDir, L"chat-typing-preview.json"), body);
  st->typingPreviewSentActive = active;
  st->lastSentPreviewText = active ? clipped : "";
}

static ChatMsgItem parseChatMsgItemFromJson(const JsonVal& obj) {
  ChatMsgItem item;
  item.id = obj.getStr("id");
  item.sender = obj.getStr("sender", "IT Support");
  item.senderRole = obj.getStr("senderRole", obj.getStr("sender_role", "technician"));
  item.message = obj.getStr("message");
  item.createdAt = obj.getStr("createdAt", obj.getStr("created_at"));
  if (const JsonVal* av = obj.get("attachment"); av && av->type == JsonVal::J_OBJ) {
    item.hasAttachment = true;
    item.att.id = av->getStr("id");
    item.att.name = av->getStr("name", "attachment");
    item.att.mime = av->getStr("mime");
    item.att.kind = av->getStr("kind", "file");
    item.att.localPath = av->getStr("localPath");
    item.att.size = static_cast<uint64_t>(std::max<int64_t>(0, av->getInt("size", 0)));
    item.att.isImage = isImageAttachmentKindOrMime(item.att.kind, item.att.mime, item.att.name);
  }
  return item;
}

static void syncChatTranscriptScrollBar(LiveChatWindowState* st) {
  if (!st || !st->hTranscript || !IsWindow(st->hTranscript)) return;
  RECT rc{};
  GetClientRect(st->hTranscript, &rc);
  int viewH = std::max(1, static_cast<int>(rc.bottom - rc.top));
  int maxScroll = std::max(0, st->contentHeight - viewH);
  if (st->stickToBottom) {
    st->scrollY = maxScroll;
  } else {
    st->scrollY = std::max(0, std::min(maxScroll, st->scrollY));
  }
  SCROLLINFO si{};
  si.cbSize = sizeof(si);
  si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
  si.nMin = 0;
  si.nMax = std::max(0, st->contentHeight - 1);
  si.nPage = static_cast<UINT>(viewH);
  si.nPos = st->scrollY;
  SetScrollInfo(st->hTranscript, SB_VERT, &si, TRUE);
}

static void refreshChatWindowFromDisk(LiveChatWindowState* st, bool forceScrollBottom = false) {
  if (!st) return;
  std::wstring inboxDir = getTrayInboxDir(getSelfDir());
  if (!isSafeDirectoryNoReparse(inboxDir)) return;

  bool needRepaint = false;
  std::wstring histPath = joinPath(inboxDir, L"chat-history.json");
  WIN32_FILE_ATTRIBUTE_DATA fad{};
  if (GetFileAttributesExW(histPath.c_str(), GetFileExInfoStandard, &fad)) {
    if (CompareFileTime(&fad.ftLastWriteTime, &st->histMtime) != 0 || fad.nFileSizeLow != st->histSize) {
      st->histMtime = fad.ftLastWriteTime;
      st->histSize = fad.nFileSizeLow;
      std::string raw;
      if (readTrayIpcFileBounded(histPath, raw, 2 * 1024 * 1024)) {
        JsonVal arr;
        if (parseJson(raw, arr) && arr.type == JsonVal::J_ARR) {
          std::vector<ChatMsgItem> loaded;
          for (const auto& el : arr.arrVal) {
            if (el.type != JsonVal::J_OBJ) continue;
            ChatMsgItem it = parseChatMsgItemFromJson(el);
            if (!it.message.empty() || it.hasAttachment) {
              loaded.push_back(std::move(it));
            }
          }
          // Keep any optimistic local messages not yet in history
          for (const auto& cur : st->messages) {
            if (cur.id.rfind("local-pending-", 0) == 0) {
              bool matched = false;
              for (const auto& ld : loaded) {
                if (ld.senderRole == "end_user" && ld.message == cur.message &&
                    ld.hasAttachment == cur.hasAttachment) {
                  matched = true;
                  break;
                }
              }
              if (!matched) loaded.push_back(cur);
            }
          }
          st->messages = std::move(loaded);
          if (forceScrollBottom) st->stickToBottom = true;
          needRepaint = true;
        }
      }
    }
  }

  std::wstring typPath = joinPath(inboxDir, L"tech-typing.json");
  WIN32_FILE_ATTRIBUTE_DATA tfad{};
  if (GetFileAttributesExW(typPath.c_str(), GetFileExInfoStandard, &tfad)) {
    if (CompareFileTime(&tfad.ftLastWriteTime, &st->typingMtime) != 0 || tfad.nFileSizeLow != st->typingSize) {
      st->typingMtime = tfad.ftLastWriteTime;
      st->typingSize = tfad.nFileSizeLow;
      std::string traw;
      if (readTrayIpcFileBounded(typPath, traw, 16384)) {
        JsonVal tj;
        if (parseJson(traw, tj) && tj.type == JsonVal::J_OBJ) {
          st->techTypingActive = tj.getBool("active", false);
          st->techTypingSender = tj.getStr("sender", "IT Support");
          st->techTypingExpiresAtMs = tj.getInt("expiresAtMs", 0);
          needRepaint = true;
        }
      }
    }
  }

  if (st->techTypingActive) {
    int64_t nowMs = getCurrentUnixEpochSec() * 1000LL;
    if (st->techTypingExpiresAtMs > 0 && nowMs > st->techTypingExpiresAtMs) {
      st->techTypingActive = false;
      needRepaint = true;
    }
  }

  if (needRepaint && st->hTranscript && IsWindow(st->hTranscript)) {
    InvalidateRect(st->hTranscript, nullptr, FALSE);
  }
}

static void layoutLiveChatWindow(LiveChatWindowState* st) {
  if (!st || !st->hWnd || !IsWindow(st->hWnd)) return;
  RECT rc{};
  GetClientRect(st->hWnd, &rc);
  int cw = std::max(320, static_cast<int>(rc.right - rc.left));
  int ch = std::max(300, static_cast<int>(rc.bottom - rc.top));

  int pad = 12;
  int headerH = 30;
  int composeH = 66;
  int toolbarH = 30;
  int attBarH = st->hasPendingAtt ? 28 : 0;
  int bottomReserved = pad + composeH + 6 + toolbarH + (attBarH > 0 ? attBarH + 6 : 0) + pad;
  int transY = pad + headerH + 6;
  int transH = std::max(100, ch - transY - bottomReserved);

  if (st->hHeader) MoveWindow(st->hHeader, pad, pad, cw - pad * 2, headerH, TRUE);
  if (st->hTranscript) MoveWindow(st->hTranscript, pad, transY, cw - pad * 2, transH, TRUE);

  int curY = transY + transH + 8;
  if (st->hAttLabel && st->hBtnRemoveAtt) {
    if (st->hasPendingAtt) {
      MoveWindow(st->hAttLabel, pad, curY + 4, std::max(120, cw - pad * 2 - 84), 22, TRUE);
      MoveWindow(st->hBtnRemoveAtt, cw - pad - 76, curY, 76, 26, TRUE);
      ShowWindow(st->hAttLabel, SW_SHOW);
      ShowWindow(st->hBtnRemoveAtt, SW_SHOW);
      curY += attBarH + 6;
    } else {
      ShowWindow(st->hAttLabel, SW_HIDE);
      ShowWindow(st->hBtnRemoveAtt, SW_HIDE);
    }
  }

  int bx = pad;
  if (st->hBtnAttachFile) { MoveWindow(st->hBtnAttachFile, bx, curY, 96, 28, TRUE); bx += 104; }
  if (st->hBtnAttachImg) { MoveWindow(st->hBtnAttachImg, bx, curY, 106, 28, TRUE); bx += 114; }
  if (st->hBtnCapture) { MoveWindow(st->hBtnCapture, bx, curY, 138, 28, TRUE); }
  curY += toolbarH + 6;

  int sendW = 86;
  int editW = std::max(160, cw - pad * 2 - sendW - 8);
  if (st->hEdit) MoveWindow(st->hEdit, pad, curY, editW, composeH, TRUE);
  if (st->hSend) MoveWindow(st->hSend, pad + editW + 8, curY + (composeH - 36) / 2, sendW, 36, TRUE);

  syncChatTranscriptScrollBar(st);
  if (st->hTranscript) InvalidateRect(st->hTranscript, nullptr, FALSE);
}

static void updatePendingAttachmentUi(LiveChatWindowState* st) {
  if (!st) return;
  if (st->hasPendingAtt && st->hAttLabel) {
    std::string prefix = (st->pendingAttKind == "screenshot") ? "Screenshot: " :
                         (st->pendingAttKind == "image") ? "Image: " : "File: ";
    std::string lbl = prefix + st->pendingAttName + " (" + formatByteSizeCompact(st->pendingAttSize) + ")";
    SetWindowTextW(st->hAttLabel, utf8ToWide(lbl).c_str());
  } else if (st->hAttLabel) {
    SetWindowTextW(st->hAttLabel, L"");
  }
  layoutLiveChatWindow(st);
}

static void clearPendingAttachment(LiveChatWindowState* st, bool deleteTempFile) {
  if (!st) return;
  if (deleteTempFile && st->pendingAttDeleteAfter && !st->pendingAttPath.empty()) {
    DeleteFileW(utf8ToWide(st->pendingAttPath).c_str());
  }
  st->hasPendingAtt = false;
  st->pendingAttPath.clear();
  st->pendingAttName.clear();
  st->pendingAttMime.clear();
  st->pendingAttKind.clear();
  st->pendingAttSize = 0;
  st->pendingAttDeleteAfter = false;
  updatePendingAttachmentUi(st);
}

static void pickChatAttachmentFile(LiveChatWindowState* st, bool imagesOnly) {
  if (!st || !st->hWnd) return;
  wchar_t fileBuf[MAX_PATH * 2]{};
  OPENFILENAMEW ofn{};
  ofn.lStructSize = sizeof(ofn);
  ofn.hwndOwner = st->hWnd;
  ofn.lpstrFile = fileBuf;
  ofn.nMaxFile = static_cast<DWORD>(sizeof(fileBuf) / sizeof(fileBuf[0]));
  ofn.lpstrFilter = imagesOnly
      ? L"Images (*.png;*.jpg;*.jpeg;*.gif;*.bmp;*.webp)\0*.png;*.jpg;*.jpeg;*.gif;*.bmp;*.webp\0All Files (*.*)\0*.*\0"
      : L"All Files (*.*)\0*.*\0";
  ofn.nFilterIndex = 1;
  ofn.Flags = OFN_PATHMUSTEXIST | OFN_FILEMUSTEXIST | OFN_NOCHANGEDIR;
  if (!GetOpenFileNameW(&ofn)) return;

  WIN32_FILE_ATTRIBUTE_DATA fad{};
  if (!GetFileAttributesExW(fileBuf, GetFileExInfoStandard, &fad) ||
      (fad.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
    return;
  }
  uint64_t fsz = (static_cast<uint64_t>(fad.nFileSizeHigh) << 32) | fad.nFileSizeLow;
  if (fsz == 0 || fsz > 25ULL * 1024ULL * 1024ULL) {
    showBalloon(g_tray ? g_tray->brandName : "Vitrine RMM", "Attachments must be between 1 byte and 25 MB.");
    return;
  }
  clearPendingAttachment(st, true);
  std::string utf8Path = wideToUtf8(std::wstring(fileBuf));
  size_t sp = utf8Path.find_last_of("\\/");
  std::string fname = (sp == std::string::npos) ? utf8Path : utf8Path.substr(sp + 1);
  std::string mime = guessChatMimeFromPath(fname);
  bool isImg = imagesOnly || isImageAttachmentKindOrMime("", mime, fname);
  st->hasPendingAtt = true;
  st->pendingAttPath = utf8Path;
  st->pendingAttName = fname;
  st->pendingAttMime = mime;
  st->pendingAttKind = isImg ? "image" : "file";
  st->pendingAttSize = fsz;
  st->pendingAttDeleteAfter = false;
  updatePendingAttachmentUi(st);
}

static void captureChatScreenshot(LiveChatWindowState* st) {
  if (!st || !g_tray) return;
  std::wstring outboxDir = getTrayOutboxDir(getSelfDir());
  if (!isSafeDirectoryNoReparse(outboxDir)) return;
  std::wstring shotPath = joinPath(outboxDir, L"pending-screenshot-" + utf8ToWide(randomHexStr(4)) + L".png");
  uint64_t shotSz = 0;
  if (!captureDesktopScreenshotPng(st->hWnd, shotPath, shotSz)) {
    DeleteFileW(shotPath.c_str());
    return;
  }
  clearPendingAttachment(st, true);
  std::string utf8Path = wideToUtf8(shotPath);
  size_t sp = utf8Path.find_last_of("\\/");
  st->hasPendingAtt = true;
  st->pendingAttPath = utf8Path;
  st->pendingAttName = (sp == std::string::npos) ? "screenshot.png" : utf8Path.substr(sp + 1);
  st->pendingAttMime = "image/png";
  st->pendingAttKind = "screenshot";
  st->pendingAttSize = shotSz;
  st->pendingAttDeleteAfter = true;
  updatePendingAttachmentUi(st);
}

static void sendCurrentLiveChatMessage(LiveChatWindowState* st) {
  if (!st || !g_tray || !st->hEdit) return;
  int len = GetWindowTextLengthW(st->hEdit);
  std::string text;
  if (len > 0) {
    std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
    GetWindowTextW(st->hEdit, &buf[0], len + 1);
    buf.resize(static_cast<size_t>(len));
    text = trimAscii(wideToUtf8(buf));
  }
  if (text.empty() && !st->hasPendingAtt) return;

  std::wstring outboxDir = getTrayOutboxDir(getSelfDir());
  if (!isSafeDirectoryNoReparse(outboxDir)) return;

  std::string userName = wideToUtf8(getEnvVar(L"USERNAME"));
  if (userName.empty()) userName = "Desktop User";

  JsonVal outObj;
  outObj.type = JsonVal::J_OBJ;
  auto setS = [&](const char* k, const std::string& v) {
    JsonVal sv; sv.type = JsonVal::J_STR; sv.strVal = v; outObj.setObj(k, std::move(sv));
  };
  setS("action", "chat");
  setS("sender", userName);
  setS("message", text);
  if (st->hasPendingAtt) {
    setS("attachmentPath", st->pendingAttPath);
    setS("attachmentName", st->pendingAttName);
    setS("attachmentMime", st->pendingAttMime);
    setS("attachmentKind", st->pendingAttKind);
    JsonVal bv; bv.type = JsonVal::J_BOOL; bv.boolVal = st->pendingAttDeleteAfter;
    outObj.setObj("deleteAttachmentAfterSend", std::move(bv));
  }

  uint64_t seq = ++g_tray->chatOutboxSeq;
  std::wstring outFile = joinPath(outboxDir,
      L"chat-outbox-" + utf8ToWide(fmtUint64(GetTickCount64())) + L"-" + utf8ToWide(fmtUint64(seq)) + L".json");
  writeTextFileAtomic(outFile, serializeJson(outObj));

  // Optimistically display sent message & clear compose state immediately
  ChatMsgItem localMsg;
  localMsg.id = "local-pending-" + fmtUint64(seq);
  localMsg.sender = userName;
  localMsg.senderRole = "end_user";
  localMsg.message = text;
  if (st->hasPendingAtt) {
    localMsg.hasAttachment = true;
    localMsg.att.name = st->pendingAttName;
    localMsg.att.mime = st->pendingAttMime;
    localMsg.att.kind = st->pendingAttKind;
    localMsg.att.localPath = st->pendingAttPath;
    localMsg.att.size = st->pendingAttSize;
    localMsg.att.isImage = isImageAttachmentKindOrMime(st->pendingAttKind, st->pendingAttMime, st->pendingAttName);
  }
  st->messages.push_back(std::move(localMsg));
  st->stickToBottom = true;

  SetWindowTextW(st->hEdit, L"");
  KillTimer(st->hWnd, ID_CHAT_TYPING_SEND_TIMER);
  st->typingTimerArmed = false;
  writeChatTypingPreviewOutbox(st, "", false);
  clearPendingAttachment(st, false /* companion deletes temp screenshot after upload */);
  if (st->hTranscript) InvalidateRect(st->hTranscript, nullptr, FALSE);
  SetFocus(st->hEdit);
}

static LRESULT CALLBACK chatTranscriptProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
  auto* st = g_chat;
  switch (msg) {
    case WM_ERASEBKGND:
      return 1;
    case WM_MOUSEWHEEL: {
      if (st) {
        short delta = GET_WHEEL_DELTA_WPARAM(wp);
        RECT rc{};
        GetClientRect(hWnd, &rc);
        int viewH = std::max(1, static_cast<int>(rc.bottom - rc.top));
        int maxScroll = std::max(0, st->contentHeight - viewH);
        st->scrollY = std::max(0, std::min(maxScroll, st->scrollY - (delta / WHEEL_DELTA) * 44));
        st->stickToBottom = (st->scrollY >= maxScroll - 8);
        syncChatTranscriptScrollBar(st);
        InvalidateRect(hWnd, nullptr, FALSE);
      }
      return 0;
    }
    case WM_VSCROLL: {
      if (st) {
        SCROLLINFO si{};
        si.cbSize = sizeof(si);
        si.fMask = SIF_ALL;
        GetScrollInfo(hWnd, SB_VERT, &si);
        int pos = si.nPos;
        switch (LOWORD(wp)) {
          case SB_LINEUP: pos -= 32; break;
          case SB_LINEDOWN: pos += 32; break;
          case SB_PAGEUP: pos -= static_cast<int>(si.nPage); break;
          case SB_PAGEDOWN: pos += static_cast<int>(si.nPage); break;
          case SB_THUMBTRACK: pos = si.nTrackPos; break;
          default: break;
        }
        int maxScroll = std::max(0, st->contentHeight - static_cast<int>(si.nPage));
        st->scrollY = std::max(0, std::min(maxScroll, pos));
        st->stickToBottom = (st->scrollY >= maxScroll - 8);
        syncChatTranscriptScrollBar(st);
        InvalidateRect(hWnd, nullptr, FALSE);
      }
      return 0;
    }
    case WM_LBUTTONUP: {
      if (st) {
        POINT pt{LOWORD(lp), HIWORD(lp)};
        for (const auto& ht : st->hitTargets) {
          if (PtInRect(&ht.rect, pt) && !ht.localPath.empty()) {
            std::wstring wp2 = utf8ToWide(ht.localPath);
            if (fileExists(wp2)) {
              ShellExecuteW(nullptr, L"open", wp2.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
            break;
          }
        }
      }
      return 0;
    }
    case WM_PAINT: {
      PAINTSTRUCT ps{};
      HDC hdc = BeginPaint(hWnd, &ps);
      RECT rc{};
      GetClientRect(hWnd, &rc);
      int w = std::max(1, static_cast<int>(rc.right - rc.left));
      int h = std::max(1, static_cast<int>(rc.bottom - rc.top));

      HDC memDc = CreateCompatibleDC(hdc);
      HBITMAP hBmp = CreateCompatibleBitmap(hdc, w, h);
      HGDIOBJ oldBmp = SelectObject(memDc, hBmp);

      WinThemePalette pal = st ? st->pal : getWinThemePalette(true);
      HBRUSH bgBr = CreateSolidBrush(pal.surface);
      FillRect(memDc, &rc, bgBr);
      DeleteObject(bgBr);

      if (st) {
        st->hitTargets.clear();
        Gdiplus::Graphics g(memDc);
        g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
        g.SetTextRenderingHint(Gdiplus::TextRenderingHintClearTypeGridFit);

        auto toGdipColor = [](COLORREF c, BYTE a = 255) {
          return Gdiplus::Color(a, GetRValue(c), GetGValue(c), GetBValue(c));
        };

        Gdiplus::FontFamily ff(L"Segoe UI");
        Gdiplus::Font fSender(&ff, 11.5f, Gdiplus::FontStyleBold, Gdiplus::UnitPixel);
        Gdiplus::Font fBody(&ff, 13.5f, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);
        Gdiplus::Font fMeta(&ff, 11.0f, Gdiplus::FontStyleRegular, Gdiplus::UnitPixel);

        int maxBubbleW = std::max(180, (w * 74) / 100);
        int curY = 12;

        if (st->messages.empty()) {
          Gdiplus::SolidBrush mutedBr(toGdipColor(pal.muted));
          Gdiplus::StringFormat sf;
          sf.SetAlignment(Gdiplus::StringAlignmentCenter);
          Gdiplus::RectF emptyRc(16.0f, 28.0f, static_cast<Gdiplus::REAL>(w - 32), 48.0f);
          g.DrawString(L"Send a message, image, file, or screenshot to IT Support.", -1, &fBody, emptyRc, &sf, &mutedBr);
          curY = 84;
        }

        for (const auto& m : st->messages) {
          bool isUser = (m.senderRole == "end_user");
          int innerPad = 10;
          int textAvailW = maxBubbleW - innerPad * 2;
          int headerH = 18;
          int bodyH = 0;
          int attH = 0;
          int thumbW = 0, thumbH = 0;
          ChatThumbCacheEntry* thumb = nullptr;

          std::wstring wMsg = utf8ToWide(m.message);
          if (!wMsg.empty()) {
            Gdiplus::RectF layout(0, 0, static_cast<Gdiplus::REAL>(textAvailW), 4000.0f);
            Gdiplus::RectF bound{};
            g.MeasureString(wMsg.c_str(), -1, &fBody, layout, &bound);
            bodyH = static_cast<int>(bound.Height + 4.0f);
          }

          if (m.hasAttachment) {
            if (m.att.isImage && !m.att.localPath.empty()) {
              thumb = getOrLoadChatThumb(st, m.att.localPath);
              if (thumb && thumb->w > 0 && thumb->h > 0) {
                int maxTw = std::min(220, textAvailW);
                int maxTh = 140;
                double scale = std::min(static_cast<double>(maxTw) / thumb->w,
                                        static_cast<double>(maxTh) / thumb->h);
                if (scale > 1.0) scale = 1.0;
                thumbW = std::max(48, static_cast<int>(thumb->w * scale));
                thumbH = std::max(36, static_cast<int>(thumb->h * scale));
                attH = thumbH + 22;
              } else {
                attH = 38;
              }
            } else {
              attH = 38;
            }
          }

          int bubbleH = innerPad + headerH + (bodyH > 0 ? bodyH + 4 : 0) + (attH > 0 ? attH + 4 : 0) + innerPad;
          int bubbleW = maxBubbleW;
          int bx = isUser ? (w - 14 - bubbleW) : 14;
          int by = curY - st->scrollY;

          if (by + bubbleH >= 0 && by <= h) {
            COLORREF bFill = isUser ? (st->isDark ? RGB(23, 55, 94) : RGB(224, 242, 254)) : pal.bg;
            COLORREF bBorder = isUser ? pal.accent : pal.border;
            Gdiplus::GraphicsPath path;
            int rad = 10;
            path.AddArc(bx, by, rad, rad, 180, 90);
            path.AddArc(bx + bubbleW - rad, by, rad, rad, 270, 90);
            path.AddArc(bx + bubbleW - rad, by + bubbleH - rad, rad, rad, 0, 90);
            path.AddArc(bx, by + bubbleH - rad, rad, rad, 90, 90);
            path.CloseFigure();

            Gdiplus::SolidBrush fillBr(toGdipColor(bFill));
            Gdiplus::Pen borderPen(toGdipColor(bBorder), 1.0f);
            g.FillPath(&fillBr, &path);
            g.DrawPath(&borderPen, &path);

            int iy = by + innerPad;
            std::wstring wSender = utf8ToWide(m.sender.empty() ? (isUser ? "You" : "IT Support") : m.sender);
            Gdiplus::SolidBrush senderBr(toGdipColor(isUser ? pal.accent : pal.text));
            Gdiplus::RectF sRc(static_cast<Gdiplus::REAL>(bx + innerPad), static_cast<Gdiplus::REAL>(iy),
                               static_cast<Gdiplus::REAL>(textAvailW), static_cast<Gdiplus::REAL>(headerH));
            g.DrawString(wSender.c_str(), -1, &fSender, sRc, nullptr, &senderBr);
            iy += headerH + 2;

            if (bodyH > 0) {
              Gdiplus::SolidBrush textBr(toGdipColor(pal.text));
              Gdiplus::RectF tRc(static_cast<Gdiplus::REAL>(bx + innerPad), static_cast<Gdiplus::REAL>(iy),
                                 static_cast<Gdiplus::REAL>(textAvailW), static_cast<Gdiplus::REAL>(bodyH + 4));
              g.DrawString(wMsg.c_str(), -1, &fBody, tRc, nullptr, &textBr);
              iy += bodyH + 4;
            }

            if (m.hasAttachment) {
              if (thumb && thumb->bmp && thumbW > 0 && thumbH > 0) {
                g.DrawImage(thumb->bmp, bx + innerPad, iy, thumbW, thumbH);
                Gdiplus::Pen imgPen(toGdipColor(pal.border), 1.0f);
                g.DrawRectangle(&imgPen, bx + innerPad, iy, thumbW, thumbH);
                std::wstring cap = utf8ToWide(m.att.name + " (click to open)");
                Gdiplus::SolidBrush capBr(toGdipColor(pal.muted));
                Gdiplus::RectF cRc(static_cast<Gdiplus::REAL>(bx + innerPad), static_cast<Gdiplus::REAL>(iy + thumbH + 3),
                                   static_cast<Gdiplus::REAL>(textAvailW), 16.0f);
                g.DrawString(cap.c_str(), -1, &fMeta, cRc, nullptr, &capBr);
                st->hitTargets.push_back({RECT{bx + innerPad, iy, bx + innerPad + thumbW, iy + thumbH + 18}, m.att.localPath});
              } else {
                RECT chipRc{bx + innerPad, iy, bx + innerPad + textAvailW, iy + 34};
                Gdiplus::SolidBrush chipBr(toGdipColor(pal.surface));
                Gdiplus::Pen chipPen(toGdipColor(pal.border), 1.0f);
                g.FillRectangle(&chipBr, chipRc.left, chipRc.top, chipRc.right - chipRc.left, 34);
                g.DrawRectangle(&chipPen, chipRc.left, chipRc.top, chipRc.right - chipRc.left, 34);
                std::string label = m.att.name + " (" + formatByteSizeCompact(m.att.size) + ")";
                if (!m.att.localPath.empty()) label += " - Click to open";
                Gdiplus::SolidBrush chipTxtBr(toGdipColor(pal.text));
                Gdiplus::RectF fRc(static_cast<Gdiplus::REAL>(chipRc.left + 8), static_cast<Gdiplus::REAL>(chipRc.top + 8),
                                   static_cast<Gdiplus::REAL>(textAvailW - 16), 20.0f);
                g.DrawString(utf8ToWide(label).c_str(), -1, &fMeta, fRc, nullptr, &chipTxtBr);
                if (!m.att.localPath.empty()) {
                  st->hitTargets.push_back({chipRc, m.att.localPath});
                }
              }
            }
          }
          curY += bubbleH + 10;
        }

        if (st->techTypingActive) {
          int by = curY - st->scrollY;
          int bubbleH = 34;
          int bubbleW = std::min(maxBubbleW, 250);
          if (by + bubbleH >= 0 && by <= h) {
            Gdiplus::SolidBrush fillBr(toGdipColor(pal.bg));
            Gdiplus::Pen borderPen(toGdipColor(pal.border), 1.0f);
            g.FillRectangle(&fillBr, 14, by, bubbleW, bubbleH);
            g.DrawRectangle(&borderPen, 14, by, bubbleW, bubbleH);
            std::wstring typLbl = utf8ToWide(st->techTypingSender + " is typing");
            Gdiplus::SolidBrush typBr(toGdipColor(pal.muted));
            Gdiplus::RectF tRc(24.0f, static_cast<Gdiplus::REAL>(by + 8), static_cast<Gdiplus::REAL>(bubbleW - 58), 20.0f);
            g.DrawString(typLbl.c_str(), -1, &fMeta, tRc, nullptr, &typBr);
            for (int d = 0; d < 3; ++d) {
              BYTE alpha = (d == st->typingDotPhase) ? 255 : 95;
              Gdiplus::SolidBrush dotBr(toGdipColor(pal.accent, alpha));
              g.FillEllipse(&dotBr, static_cast<Gdiplus::REAL>(bubbleW - 22 + d * 9), static_cast<Gdiplus::REAL>(by + 14), 5.5f, 5.5f);
            }
          }
          curY += bubbleH + 10;
        }

        st->contentHeight = curY + 6;
        syncChatTranscriptScrollBar(st);
      }

      HPEN outerPen = CreatePen(PS_SOLID, 1, pal.border);
      HGDIOBJ oldPen = SelectObject(memDc, outerPen);
      HGDIOBJ oldNullBr = SelectObject(memDc, GetStockObject(NULL_BRUSH));
      Rectangle(memDc, 0, 0, w, h);
      SelectObject(memDc, oldNullBr);
      SelectObject(memDc, oldPen);
      DeleteObject(outerPen);

      BitBlt(hdc, 0, 0, w, h, memDc, 0, 0, SRCCOPY);
      SelectObject(memDc, oldBmp);
      DeleteObject(hBmp);
      DeleteDC(memDc);
      EndPaint(hWnd, &ps);
      return 0;
    }
  }
  return DefWindowProcW(hWnd, msg, wp, lp);
}

static LRESULT CALLBACK chatComposeEditProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
  auto* st = g_chat;
  if (msg == WM_GETDLGCODE) {
    return DLGC_WANTALLKEYS;
  }
  if (msg == WM_KEYDOWN) {
    if (wp == VK_RETURN && (GetKeyState(VK_SHIFT) & 0x8000) == 0) {
      if (st && st->hWnd) {
        PostMessageW(st->hWnd, WM_COMMAND, ID_CHAT_SEND, 0);
      }
      return 0;
    }
    if (wp == 'A' && (GetKeyState(VK_CONTROL) & 0x8000) != 0) {
      SendMessageW(hWnd, EM_SETSEL, 0, -1);
      return 0;
    }
  }
  if (st && st->origEditProc) {
    return CallWindowProcW(st->origEditProc, hWnd, msg, wp, lp);
  }
  return DefWindowProcW(hWnd, msg, wp, lp);
}

static LRESULT CALLBACK liveChatWndProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
  auto* st = reinterpret_cast<LiveChatWindowState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
  switch (msg) {
    case WM_CREATE: {
      auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
      SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
      return 0;
    }
    case WM_GETMINMAXINFO: {
      auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
      if (mmi) {
        mmi->ptMinTrackSize.x = 460;
        mmi->ptMinTrackSize.y = 430;
      }
      return 0;
    }
    case WM_SIZE: {
      if (st) layoutLiveChatWindow(st);
      return 0;
    }
    case WM_ERASEBKGND: {
      if (st && st->hBgBrush) {
        RECT rc{};
        GetClientRect(hWnd, &rc);
        FillRect(reinterpret_cast<HDC>(wp), &rc, st->hBgBrush);
        return 1;
      }
      break;
    }
    case WM_CTLCOLORSTATIC: {
      if (st) {
        HDC hdc = reinterpret_cast<HDC>(wp);
        SetBkMode(hdc, OPAQUE);
        SetBkColor(hdc, st->pal.bg);
        SetTextColor(hdc, (reinterpret_cast<HWND>(lp) == st->hAttLabel) ? st->pal.accent : st->pal.text);
        return reinterpret_cast<LRESULT>(st->hBgBrush);
      }
      break;
    }
    case WM_CTLCOLOREDIT: {
      if (st) {
        HDC hdc = reinterpret_cast<HDC>(wp);
        SetBkMode(hdc, OPAQUE);
        SetBkColor(hdc, st->pal.inputBg);
        SetTextColor(hdc, st->pal.text);
        return reinterpret_cast<LRESULT>(st->hEditBrush);
      }
      break;
    }
    case WM_DRAWITEM: {
      if (st) {
        auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
        if (dis && dis->CtlType == ODT_BUTTON) {
          drawThemedButton(dis, st->pal, dis->CtlID == ID_CHAT_SEND, dis->CtlID == ID_CHAT_REMOVE_ATT);
          return TRUE;
        }
      }
      break;
    }
    case WM_SETTINGCHANGE: {
      if (st && isThemeSettingChange(lp)) {
        refreshThemePalette(st->isDark, st->pal, st->hBgBrush, &st->hSurfaceBrush, true, &st->hEditBrush);
        applyDarkMenuBarAndContextSupport(st->isDark);
        applyWindowTitleBarTheme(hWnd, st->isDark);
        if (st->hEdit) applyControlTheme(st->hEdit, st->isDark ? L"DarkMode_Explorer" : L"Explorer");
        InvalidateRect(hWnd, nullptr, TRUE);
        if (st->hTranscript) InvalidateRect(st->hTranscript, nullptr, FALSE);
      }
      return 0;
    }
    case WM_TIMER: {
      if (!st) break;
      if (wp == ID_CHAT_POLL_TIMER) {
        pollTrayInboxFiles(getSelfDir());
        refreshChatWindowFromDisk(st, false);
        return 0;
      }
      if (wp == ID_CHAT_TYPING_ANIM_TIMER) {
        if (st->techTypingActive) {
          int64_t nowMs = getCurrentUnixEpochSec() * 1000LL;
          if (st->techTypingExpiresAtMs > 0 && nowMs > st->techTypingExpiresAtMs) {
            st->techTypingActive = false;
          } else {
            st->typingDotPhase = (st->typingDotPhase + 1) % 3;
          }
          if (st->hTranscript) InvalidateRect(st->hTranscript, nullptr, FALSE);
        }
        return 0;
      }
      if (wp == ID_CHAT_TYPING_SEND_TIMER) {
        KillTimer(hWnd, ID_CHAT_TYPING_SEND_TIMER);
        st->typingTimerArmed = false;
        if (st->hEdit) {
          int len = GetWindowTextLengthW(st->hEdit);
          std::string curText;
          if (len > 0) {
            std::wstring buf(static_cast<size_t>(len) + 1, L'\0');
            GetWindowTextW(st->hEdit, &buf[0], len + 1);
            buf.resize(static_cast<size_t>(len));
            curText = wideToUtf8(buf);
          }
          bool nonEmpty = !trimAscii(curText).empty();
          writeChatTypingPreviewOutbox(st, nonEmpty ? curText : "", nonEmpty);
        }
        return 0;
      }
      break;
    }
    case WM_COMMAND: {
      WORD cmdId = LOWORD(wp);
      WORD code = HIWORD(wp);
      if (!st) break;
      if (cmdId == ID_CHAT_EDIT && code == EN_CHANGE) {
        int len = st->hEdit ? GetWindowTextLengthW(st->hEdit) : 0;
        if (len <= 0) {
          KillTimer(hWnd, ID_CHAT_TYPING_SEND_TIMER);
          st->typingTimerArmed = false;
          writeChatTypingPreviewOutbox(st, "", false);
        } else if (!st->typingTimerArmed) {
          st->typingTimerArmed = true;
          SetTimer(hWnd, ID_CHAT_TYPING_SEND_TIMER, 250, nullptr);
        }
        return 0;
      }
      if (cmdId == ID_CHAT_SEND) {
        sendCurrentLiveChatMessage(st);
        return 0;
      }
      if (cmdId == ID_CHAT_ATTACH_FILE) {
        pickChatAttachmentFile(st, false);
        return 0;
      }
      if (cmdId == ID_CHAT_ATTACH_IMG) {
        pickChatAttachmentFile(st, true);
        return 0;
      }
      if (cmdId == ID_CHAT_CAPTURE_SCREEN) {
        captureChatScreenshot(st);
        return 0;
      }
      if (cmdId == ID_CHAT_REMOVE_ATT) {
        clearPendingAttachment(st, true);
        return 0;
      }
      if (cmdId == IDCANCEL) {
        SendMessageW(hWnd, WM_CLOSE, 0, 0);
        return 0;
      }
      break;
    }
    case WM_CLOSE: {
      if (st) {
        KillTimer(hWnd, ID_CHAT_TYPING_SEND_TIMER);
        st->typingTimerArmed = false;
        writeChatTypingPreviewOutbox(st, "", false);
        clearPendingAttachment(st, true);
      }
      writeChatWindowStateOutbox(false);
      DestroyWindow(hWnd);
      return 0;
    }
    case WM_DESTROY: {
      writeChatWindowStateOutbox(false);
      if (st) {
        KillTimer(hWnd, ID_CHAT_POLL_TIMER);
        KillTimer(hWnd, ID_CHAT_TYPING_ANIM_TIMER);
        KillTimer(hWnd, ID_CHAT_TYPING_SEND_TIMER);
        st->typingTimerArmed = false;
        writeChatTypingPreviewOutbox(st, "", false);
        clearPendingAttachment(st, true);
        if (st->hEdit && st->origEditProc) {
          SetWindowLongPtrW(st->hEdit, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(st->origEditProc));
          st->origEditProc = nullptr;
        }
        for (auto& tc : st->thumbCache) {
          if (tc.bmp) delete tc.bmp;
        }
        st->thumbCache.clear();
        if (st->hFontTitle) DeleteObject(st->hFontTitle);
        if (st->hFontBody) DeleteObject(st->hFontBody);
        if (st->hFontSmall) DeleteObject(st->hFontSmall);
        if (st->hBgBrush) DeleteObject(st->hBgBrush);
        if (st->hSurfaceBrush) DeleteObject(st->hSurfaceBrush);
        if (st->hEditBrush) DeleteObject(st->hEditBrush);
        if (st->hChatIcon) DestroyIcon(st->hChatIcon);
        if (g_tray && g_tray->hChatWnd == hWnd) g_tray->hChatWnd = nullptr;
        if (g_chat == st) g_chat = nullptr;
        delete st;
      }
      return 0;
    }
  }
  return DefWindowProcW(hWnd, msg, wp, lp);
}

static void openLiveChatWindow(bool bringToFront = true) {
  if (!g_tray) return;
  if (g_tray->hChatWnd && IsWindow(g_tray->hChatWnd) && g_chat) {
    refreshChatWindowFromDisk(g_chat, true);
    writeChatWindowStateOutbox(true);
    if (IsIconic(g_tray->hChatWnd)) ShowWindow(g_tray->hChatWnd, SW_RESTORE);
    else ShowWindow(g_tray->hChatWnd, SW_SHOW);
    if (bringToFront) SetForegroundWindow(g_tray->hChatWnd);
    if (g_chat->hEdit) SetFocus(g_chat->hEdit);
    return;
  }

  static bool chatReg = false;
  if (!chatReg) {
    WNDCLASSW tc{};
    tc.lpfnWndProc = chatTranscriptProc;
    tc.hInstance = g_tray->hInst;
    tc.hbrBackground = nullptr;
    tc.lpszClassName = L"VitrineChatTranscriptWnd";
    tc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&tc);

    WNDCLASSW wc{};
    wc.lpfnWndProc = liveChatWndProc;
    wc.hInstance = g_tray->hInst;
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"VitrineLiveChatWnd";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&wc);
    chatReg = true;
  }

  auto* st = new LiveChatWindowState();
  refreshThemePalette(st->isDark, st->pal, st->hBgBrush, &st->hSurfaceBrush, true, &st->hEditBrush);
  applyDarkMenuBarAndContextSupport(st->isDark);
  std::wstring title = utf8ToWide(g_tray->brandName + " - Live IT Support Chat");

  g_chat = st;
  HWND hWnd = CreateWindowExW(
      WS_EX_APPWINDOW,
      L"VitrineLiveChatWnd",
      title.c_str(),
      WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
      CW_USEDEFAULT, CW_USEDEFAULT, 540, 620,
      nullptr, nullptr, g_tray->hInst, st);
  if (!hWnd) {
    if (st->hBgBrush) DeleteObject(st->hBgBrush);
    if (st->hSurfaceBrush) DeleteObject(st->hSurfaceBrush);
    if (st->hEditBrush) DeleteObject(st->hEditBrush);
    g_chat = nullptr;
    delete st;
    return;
  }
  st->hWnd = hWnd;
  g_tray->hChatWnd = hWnd;

  applyWindowTitleBarTheme(hWnd, st->isDark);
  st->hChatIcon = static_cast<HICON>(LoadImageW(g_tray->hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
  if (st->hChatIcon) SendMessageW(hWnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(st->hChatIcon));

  st->hFontTitle = createUiFont(-16, FW_BOLD);
  st->hFontBody = createUiFont(0, FW_NORMAL);
  st->hFontSmall = createUiFont(-12, FW_NORMAL);

  std::string hdrText = g_tray->brandName + " Live Support";
  st->hHeader = CreateWindowW(L"STATIC", utf8ToWide(hdrText).c_str(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
      12, 12, 480, 28, hWnd, nullptr, g_tray->hInst, nullptr);
  st->hTranscript = CreateWindowExW(0, L"VitrineChatTranscriptWnd", L"",
      WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_TABSTOP,
      12, 48, 480, 340, hWnd, reinterpret_cast<HMENU>(ID_CHAT_TRANSCRIPT), g_tray->hInst, nullptr);
  st->hAttLabel = CreateWindowW(L"STATIC", L"", WS_CHILD | SS_NOPREFIX | SS_PATHELLIPSIS,
      12, 400, 380, 22, hWnd, reinterpret_cast<HMENU>(ID_CHAT_ATT_LABEL), g_tray->hInst, nullptr);
  st->hBtnRemoveAtt = CreateWindowW(L"BUTTON", L"Remove", WS_CHILD | BS_OWNERDRAW,
      400, 398, 76, 26, hWnd, reinterpret_cast<HMENU>(ID_CHAT_REMOVE_ATT), g_tray->hInst, nullptr);
  st->hBtnAttachFile = CreateWindowW(L"BUTTON", L"Attach File", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
      12, 430, 96, 28, hWnd, reinterpret_cast<HMENU>(ID_CHAT_ATTACH_FILE), g_tray->hInst, nullptr);
  st->hBtnAttachImg = CreateWindowW(L"BUTTON", L"Attach Image", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
      116, 430, 106, 28, hWnd, reinterpret_cast<HMENU>(ID_CHAT_ATTACH_IMG), g_tray->hInst, nullptr);
  st->hBtnCapture = CreateWindowW(L"BUTTON", L"Capture Screenshot", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
      230, 430, 138, 28, hWnd, reinterpret_cast<HMENU>(ID_CHAT_CAPTURE_SCREEN), g_tray->hInst, nullptr);
  st->hEdit = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
      WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_MULTILINE | ES_AUTOVSCROLL | ES_WANTRETURN | WS_VSCROLL,
      12, 466, 400, 66, hWnd, reinterpret_cast<HMENU>(ID_CHAT_EDIT), g_tray->hInst, nullptr);
  applyControlTheme(st->hEdit, st->isDark ? L"DarkMode_Explorer" : L"Explorer");
  st->origEditProc = reinterpret_cast<WNDPROC>(
      SetWindowLongPtrW(st->hEdit, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(chatComposeEditProc)));
  st->hSend = CreateWindowW(L"BUTTON", L"Send", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW | BS_DEFPUSHBUTTON,
      420, 480, 86, 36, hWnd, reinterpret_cast<HMENU>(ID_CHAT_SEND), g_tray->hInst, nullptr);

  SendMessageW(st->hHeader, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFontTitle), TRUE);
  SendMessageW(st->hAttLabel, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFontSmall), TRUE);
  SendMessageW(st->hBtnRemoveAtt, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFontSmall), TRUE);
  SendMessageW(st->hBtnAttachFile, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFontSmall), TRUE);
  SendMessageW(st->hBtnAttachImg, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFontSmall), TRUE);
  SendMessageW(st->hBtnCapture, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFontSmall), TRUE);
  SendMessageW(st->hEdit, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFontBody), TRUE);
  SendMessageW(st->hSend, WM_SETFONT, reinterpret_cast<WPARAM>(st->hFontBody), TRUE);

  refreshChatWindowFromDisk(st, true);
  writeChatWindowStateOutbox(true);
  layoutLiveChatWindow(st);

  RECT rc{};
  GetWindowRect(hWnd, &rc);
  int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
  SetWindowPos(hWnd, HWND_TOP, (sw - (rc.right - rc.left)) / 2, (sh - (rc.bottom - rc.top)) / 2, 0, 0, SWP_NOSIZE);
  ShowWindow(hWnd, SW_SHOW);
  if (bringToFront) SetForegroundWindow(hWnd);
  SetFocus(st->hEdit);

  SetTimer(hWnd, ID_CHAT_POLL_TIMER, 400, nullptr);
  SetTimer(hWnd, ID_CHAT_TYPING_ANIM_TIMER, 350, nullptr);
}

static void openSupportChatModal() {
  openLiveChatWindow(true);
}

// ============================================================================
// Sub-Tray GUI #2 & #3: Themed Info / Endpoint Status & Reboot Prompt Modals
// ============================================================================
struct InfoModalState {
  HWND hHeading = nullptr;
  HWND hBody = nullptr;
  HWND hOk = nullptr;
  HWND hCopy = nullptr;
  HFONT hTitleFont = nullptr;
  HFONT hBodyFont = nullptr;
  HBRUSH hBgBrush = nullptr;
  HBRUSH hSurfaceBrush = nullptr;
  WinThemePalette pal{};
  bool isDark = false;
  bool done = false;
  bool isRebootPrompt = false;
  bool restartTriggered = false;
  std::string copyText;
};

static LRESULT CALLBACK infoModalProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
  auto* st = reinterpret_cast<InfoModalState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
  switch (msg) {
    case WM_CREATE: {
      auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
      SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
      return 0;
    }
    case WM_ERASEBKGND: {
      if (st && st->hBgBrush) {
        RECT rc{};
        GetClientRect(hWnd, &rc);
        FillRect(reinterpret_cast<HDC>(wp), &rc, st->hBgBrush);
        return 1;
      }
      break;
    }
    case WM_PAINT: {
      if (st) {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc{};
        GetClientRect(hWnd, &rc);
        RECT card{16, 48, rc.right - 16, rc.bottom - 56};
        HBRUSH sBr = CreateSolidBrush(st->pal.surface);
        HPEN pen = CreatePen(PS_SOLID, 1, st->pal.border);
        HGDIOBJ oldBr = SelectObject(hdc, sBr);
        HGDIOBJ oldPen = SelectObject(hdc, pen);
        RoundRect(hdc, card.left, card.top, card.right, card.bottom, 8, 8);
        SelectObject(hdc, oldBr);
        SelectObject(hdc, oldPen);
        DeleteObject(sBr);
        DeleteObject(pen);
        EndPaint(hWnd, &ps);
        return 0;
      }
      break;
    }
    case WM_CTLCOLORSTATIC: {
      if (st) {
        HDC hdc = reinterpret_cast<HDC>(wp);
        HWND ctl = reinterpret_cast<HWND>(lp);
        if (ctl == st->hBody && st->hSurfaceBrush) {
          SetBkMode(hdc, OPAQUE);
          SetBkColor(hdc, st->pal.surface);
          SetTextColor(hdc, st->pal.text);
          return reinterpret_cast<LRESULT>(st->hSurfaceBrush);
        }
        SetBkMode(hdc, OPAQUE);
        SetBkColor(hdc, st->pal.bg);
        SetTextColor(hdc, st->isRebootPrompt ? st->pal.danger : st->pal.text);
        return reinterpret_cast<LRESULT>(st->hBgBrush);
      }
      break;
    }
    case WM_DRAWITEM: {
      if (st) {
        auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
        if (dis && dis->CtlType == ODT_BUTTON) {
          if (st->isRebootPrompt) {
            drawThemedButton(dis, st->pal, false, dis->CtlID == ID_REBOOT_NOW);
          } else {
            drawThemedButton(dis, st->pal, dis->CtlID == ID_INFO_OK);
          }
          return TRUE;
        }
      }
      break;
    }
    case WM_SETTINGCHANGE: {
      if (st && isThemeSettingChange(lp)) {
        refreshThemePalette(st->isDark, st->pal, st->hBgBrush, &st->hSurfaceBrush, true);
        applyWindowTitleBarTheme(hWnd, st->isDark);
        InvalidateRect(hWnd, nullptr, TRUE);
        if (st->hHeading) InvalidateRect(st->hHeading, nullptr, TRUE);
        if (st->hBody) InvalidateRect(st->hBody, nullptr, TRUE);
        if (st->hOk) InvalidateRect(st->hOk, nullptr, TRUE);
        if (st->hCopy) InvalidateRect(st->hCopy, nullptr, TRUE);
      }
      return 0;
    }
    case WM_COMMAND: {
      WORD cmdId = LOWORD(wp);
      if (cmdId == ID_INFO_COPY && st && !st->copyText.empty()) {
        copyUtf8ToClipboard(hWnd, st->copyText);
        showBalloon(g_tray ? g_tray->brandName : "Vitrine RMM", "Endpoint details copied to clipboard.");
      } else if (cmdId == ID_REBOOT_NOW && st) {
        st->restartTriggered = true;
        st->done = true;
        DestroyWindow(hWnd);
      } else if ((cmdId == ID_INFO_OK || cmdId == ID_REBOOT_SNOOZE) && st) {
        st->done = true;
        DestroyWindow(hWnd);
      }
      return 0;
    }
    case WM_CLOSE:
      if (st) st->done = true;
      DestroyWindow(hWnd);
      return 0;
  }
  return DefWindowProcW(hWnd, msg, wp, lp);
}

static void openThemedInfoModal(
    const std::string& caption,
    const std::string& heading,
    const std::string& bodyText,
    const std::string& copyPayload = "",
    bool isRebootPrompt = false) {
  if (!g_tray || g_tray->modalOpen) return;
  g_tray->modalOpen = true;

  static bool reg = false;
  if (!reg) {
    WNDCLASSW wc{};
    wc.lpfnWndProc = infoModalProc;
    wc.hInstance = g_tray->hInst;
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"VitrineThemedInfoWnd";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&wc);
    reg = true;
  }

  // Convert LF to CRLF for clean Win32 STATIC multiline rendering
  std::string winBody;
  winBody.reserve(bodyText.size() + 32);
  int lines = 1;
  for (size_t i = 0; i < bodyText.size(); i++) {
    if (bodyText[i] == '\n') {
      if (i == 0 || bodyText[i - 1] != '\r') winBody += "\r\n";
      else winBody.push_back('\n');
      lines++;
    } else {
      winBody.push_back(bodyText[i]);
    }
  }
  int bodyH = std::max(84, std::min(240, lines * 20 + 20));
  int winH = bodyH + 150;
  int winW = 450;

  InfoModalState state;
  state.isRebootPrompt = isRebootPrompt;
  state.copyText = copyPayload;
  refreshThemePalette(state.isDark, state.pal, state.hBgBrush, &state.hSurfaceBrush, true);

  HWND hDlg = CreateWindowExW(
      WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
      L"VitrineThemedInfoWnd",
      utf8ToWide(caption).c_str(),
      WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
      CW_USEDEFAULT, CW_USEDEFAULT, winW, winH,
      nullptr, nullptr, g_tray->hInst, &state);
  if (!hDlg) {
    if (state.hBgBrush) DeleteObject(state.hBgBrush);
    if (state.hSurfaceBrush) DeleteObject(state.hSurfaceBrush);
    g_tray->modalOpen = false;
    return;
  }
  applyWindowTitleBarTheme(hDlg, state.isDark);
  HICON hIcon = static_cast<HICON>(LoadImageW(g_tray->hInst, MAKEINTRESOURCEW(1), IMAGE_ICON, 16, 16, LR_DEFAULTCOLOR));
  if (hIcon) SendMessageW(hDlg, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(hIcon));

  RECT clientRc{};
  GetClientRect(hDlg, &clientRc);
  int cw = clientRc.right - clientRc.left;
  int ch = clientRc.bottom - clientRc.top;

  state.hTitleFont = createUiFont(-18, FW_BOLD);
  state.hBodyFont = createUiFont(0, FW_NORMAL);

  state.hHeading = CreateWindowW(L"STATIC", utf8ToWide(heading).c_str(),
      WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
      16, 14, cw - 32, 26, hDlg, nullptr, g_tray->hInst, nullptr);
  state.hBody = CreateWindowW(L"STATIC", utf8ToWide(winBody).c_str(),
      WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
      28, 58, cw - 56, ch - 124, hDlg, reinterpret_cast<HMENU>(ID_INFO_BODY), g_tray->hInst, nullptr);

  if (isRebootPrompt) {
    state.hCopy = CreateWindowW(L"BUTTON", L"Snooze",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        cw - 248, ch - 44, 102, 30, hDlg, reinterpret_cast<HMENU>(ID_REBOOT_SNOOZE), g_tray->hInst, nullptr);
    state.hOk = CreateWindowW(L"BUTTON", L"Restart Now",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        cw - 138, ch - 44, 122, 30, hDlg, reinterpret_cast<HMENU>(ID_REBOOT_NOW), g_tray->hInst, nullptr);
  } else {
    if (!copyPayload.empty()) {
      state.hCopy = CreateWindowW(L"BUTTON", L"Copy Details",
          WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
          cw - 222, ch - 44, 112, 30, hDlg, reinterpret_cast<HMENU>(ID_INFO_COPY), g_tray->hInst, nullptr);
    }
    state.hOk = CreateWindowW(L"BUTTON", L"OK",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW | BS_DEFPUSHBUTTON,
        cw - 102, ch - 44, 86, 30, hDlg, reinterpret_cast<HMENU>(ID_INFO_OK), g_tray->hInst, nullptr);
  }

  SendMessageW(state.hHeading, WM_SETFONT, reinterpret_cast<WPARAM>(state.hTitleFont), TRUE);
  SendMessageW(state.hBody, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);
  SendMessageW(state.hOk, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);
  if (state.hCopy) SendMessageW(state.hCopy, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);

  RECT rc{};
  GetWindowRect(hDlg, &rc);
  int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
  SetWindowPos(hDlg, HWND_TOPMOST, (sw - (rc.right - rc.left)) / 2, (sh - (rc.bottom - rc.top)) / 2, 0, 0, SWP_NOSIZE);
  ShowWindow(hDlg, SW_SHOW);
  SetForegroundWindow(hDlg);
  if (state.hOk) SetFocus(state.hOk);

  MSG m{};
  bool gotQuit = false;
  while (!state.done) {
    BOOL gm = GetMessageW(&m, nullptr, 0, 0);
    if (gm == 0) {
      gotQuit = true;
      break;
    }
    if (gm < 0) break;
    if (!IsDialogMessageW(hDlg, &m)) {
      TranslateMessage(&m);
      DispatchMessageW(&m);
    }
  }
  if (IsWindow(hDlg)) {
    SetWindowLongPtrW(hDlg, GWLP_USERDATA, 0);
    DestroyWindow(hDlg);
  }
  if (gotQuit) {
    PostQuitMessage(static_cast<int>(m.wParam));
  }
  if (state.hTitleFont) DeleteObject(state.hTitleFont);
  if (state.hBodyFont) DeleteObject(state.hBodyFont);
  if (state.hBgBrush) DeleteObject(state.hBgBrush);
  if (state.hSurfaceBrush) DeleteObject(state.hSurfaceBrush);
  if (hIcon) DestroyIcon(hIcon);
  g_tray->modalOpen = false;

  if (isRebootPrompt) {
    if (state.restartTriggered) {
      std::wstring sdExe = getSystemBinaryPath(L"shutdown.exe");
      if (sdExe.empty()) sdExe = L"shutdown.exe";
      runProcessCapture(L"\"" + sdExe + L"\" /r /t 5 /c \"Restart approved via IT Support prompt\"", false);
    } else {
      showBalloon(g_tray->brandName, "Restart snoozed. Save your work before your IT reboot window closes.");
    }
  }
}

static void handleMenuSelection(size_t idx) {
  if (!g_tray || idx >= g_tray->menuItems.size()) return;
  const TrayMenuEntry& item = g_tray->menuItems[idx];
  if (item.type == "message_support") {
    openSupportChatModal();
  } else if (item.type == "open_url") {
    std::string target = item.target.empty() ? g_tray->supportUrl : item.target;
    if (target.rfind("http://", 0) == 0 || target.rfind("https://", 0) == 0) {
      ShellExecuteW(nullptr, L"open", utf8ToWide(target).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    }
  } else if (item.type == "copy_hostname_ip") {
    std::string dummyMac;
    std::string info = getHostnameStr() + " (" + getPrimaryIpv4AndMac(dummyMac) + ")";
    copyUtf8ToClipboard(g_tray->hMainWnd, info);
    showBalloon(g_tray->brandName, "Copied: " + info);
  } else if (item.type == "custom_info") {
    openThemedInfoModal(g_tray->brandName, item.label.empty() ? g_tray->brandName : item.label, item.target, item.target, false);
  } else {
    std::string dummyMac;
    std::string host = getHostnameStr();
    std::string ip = getPrimaryIpv4AndMac(dummyMac);
    AgentStatusSnapshot snap = queryAgentStatus(getSelfDir());
    std::string statusLabel = "Connecting";
    if (snap.state == AgentConnState::Online) statusLabel = "Online";
    else if (snap.state == AgentConnState::Offline) statusLabel = "Offline";
    std::string msg = "Managed by: " + g_tray->brandName + "\nStatus: " + statusLabel;
    if (snap.lastCheckinEpoch > 0) {
      int64_t ago = getCurrentUnixEpochSec() - snap.lastCheckinEpoch;
      if (ago < 0) ago = 0;
      msg += "\nLast Check-in: " + (ago <= 2 ? std::string("just now") : (fmtInt(ago) + "s ago"));
    }
    msg += "\nHostname: " + host + "\nIP Address: " + ip;
    if (!g_tray->supportPhone.empty()) msg += "\nSupport Phone: " + g_tray->supportPhone;
    if (!g_tray->supportEmail.empty()) msg += "\nSupport Email: " + g_tray->supportEmail;
    if (!g_tray->supportUrl.empty()) msg += "\nSupport Portal: " + g_tray->supportUrl;
    openThemedInfoModal(g_tray->brandName + " - Endpoint Status", "Endpoint Status", msg, msg, false);
  }
}

static void reportBannerAckToServer(
    const std::string& noticeId,
    const std::string& bannerType,
    const std::string& action,
    int snoozeMinutes) {
  if (!g_tray) return;
  reapFinishedBgJobs();
  std::wstring selfDir = getSelfDir();
  std::wstring outboxDir = getTrayOutboxDir(selfDir);
  auto* job = new TrayBgJob();
  job->hMainWnd = g_tray->hMainWnd;
  job->selfDir = selfDir;
  job->outboxDir = outboxDir;
  job->brandName = g_tray->brandName;
  job->allowSelfSigned = g_tray->allowSelfSigned;
  job->isChat = false;
  job->noticeId = noticeId;
  job->bannerType = bannerType;
  job->action = action;
  job->snoozeMinutes = snoozeMinutes;
  HANDLE hThr = CreateThread(nullptr, 0, bgHttpJobThreadProc, job, 0, nullptr);
  if (hThr) {
    job->hThread = hThr;
    g_tray->bgJobs.push_back(job);
  } else {
    job->release();
    job->release();
    if (isSafeDirectoryNoReparse(outboxDir)) {
      std::string userName = wideToUtf8(getEnvVar(L"USERNAME"));
      if (userName.empty()) userName = "Desktop User";
      std::string body = "{\"noticeId\":\"" + jsonEscape(noticeId) + "\",\"bannerType\":\"" + jsonEscape(bannerType) +
          "\",\"action\":\"" + jsonEscape(action) + "\",\"snoozeMinutes\":" + fmtInt(snoozeMinutes) +
          ",\"acknowledgedBy\":\"" + jsonEscape(userName) + "\"}";
      writeTextFileAtomic(joinPath(outboxDir, L"banner-ack-outbox.json"), body);
    }
  }
}

struct InteractiveBannerState {
  HWND hHeader = nullptr;
  HWND hHeading = nullptr;
  HWND hBody = nullptr;
  HWND hCountdown = nullptr;
  HWND hOpenUrl = nullptr;
  HWND hAck = nullptr;
  HWND hDismiss = nullptr;
  HWND hCombo = nullptr;
  HWND hSnoozeBtn = nullptr;
  HWND hRebootNow = nullptr;
  HFONT hTitleFont = nullptr;
  HFONT hBodyFont = nullptr;
  HFONT hSubFont = nullptr;
  HBRUSH hBgBrush = nullptr;
  HBRUSH hSurfaceBrush = nullptr;
  HBRUSH hInputBrush = nullptr;
  WinThemePalette pal{};
  std::string themeModeOverride;
  std::string accentColorStr;
  COLORREF accentRgb = RGB(56, 189, 248);
  bool isDark = false;
  bool isReboot = false;
  bool allowDismiss = true;
  bool done = false;
  int footerHeight = 88;
  int remainingSec = 0;
  std::string openUrl;
  std::string chosenAction = "dismiss";
  int chosenSnoozeMin = 0;
  std::vector<int> snoozeOptions;
};

static bool parseHexRgbStrict(const std::string& hex, COLORREF& outRgb) {
  if (hex.size() != 7 || hex[0] != '#') return false;
  char* endp = nullptr;
  unsigned long val = strtoul(hex.c_str() + 1, &endp, 16);
  if (!endp || *endp != '\0') return false;
  outRgb = RGB((val >> 16) & 0xff, (val >> 8) & 0xff, val & 0xff);
  return true;
}

static double fastSqrtApprox(double x) {
  if (x <= 0.0) return 0.0;
  double g = (x > 1.0) ? x : 1.0;
  for (int i = 0; i < 8; ++i) {
    g = 0.5 * (g + x / g);
  }
  return g;
}

static double relativeLuminanceRgb(COLORREF c) {
  auto chan = [](double u) {
    u /= 255.0;
    if (u <= 0.03928) return u / 12.92;
    double t = (u + 0.055) / 1.055;
    double sq = t * t;
    double s1 = fastSqrtApprox(t);
    double s2 = fastSqrtApprox(s1);
    return 0.6 * (sq * s1) + 0.4 * (sq * s2);
  };
  return 0.2126 * chan(GetRValue(c)) + 0.7152 * chan(GetGValue(c)) + 0.0722 * chan(GetBValue(c));
}

static double contrastRatioRgb(COLORREF a, COLORREF b) {
  double la = relativeLuminanceRgb(a);
  double lb = relativeLuminanceRgb(b);
  double hi = std::max(la, lb);
  double lo = std::min(la, lb);
  return (hi + 0.05) / (lo + 0.05);
}

static COLORREF resolveContrastSafeAccent(const std::string& hexOverride, bool isReboot, bool isDark, const WinThemePalette& pal) {
  COLORREF parsed = 0;
  if (parseHexRgbStrict(hexOverride, parsed)) {
    if (contrastRatioRgb(parsed, pal.bg) >= 4.2) {
      return parsed;
    }
    int r = GetRValue(parsed);
    int g = GetGValue(parsed);
    int b = GetBValue(parsed);
    for (int step = 0; step < 12; ++step) {
      if (!isDark) {
        r = (r * 80) / 100;
        g = (g * 80) / 100;
        b = (b * 80) / 100;
      } else {
        r = r + ((255 - r) * 20) / 100;
        g = g + ((255 - g) * 20) / 100;
        b = b + ((255 - b) * 20) / 100;
      }
      COLORREF cand = RGB(std::max(0, std::min(255, r)), std::max(0, std::min(255, g)), std::max(0, std::min(255, b)));
      if (contrastRatioRgb(cand, pal.bg) >= 4.2) return cand;
    }
    return isDark ? RGB(56, 189, 248) : RGB(2, 132, 199);
  }
  if (isReboot) {
    return isDark ? RGB(248, 113, 113) : RGB(220, 38, 38);
  }
  return isDark ? RGB(56, 189, 248) : RGB(2, 132, 199);
}

static void applyComboBoxDarkTheme(HWND hCombo, bool isDark) {
  if (!hCombo || !IsWindow(hCombo)) return;
  applyControlTheme(hCombo, isDark ? L"DarkMode_CFD" : L"Explorer");
  COMBOBOXINFO cbi{};
  cbi.cbSize = sizeof(cbi);
  if (GetComboBoxInfo(hCombo, &cbi) && cbi.hwndList && IsWindow(cbi.hwndList)) {
    applyControlTheme(cbi.hwndList, isDark ? L"DarkMode_Explorer" : L"Explorer");
  }
}

static LRESULT CALLBACK interactiveBannerProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
  auto* st = reinterpret_cast<InteractiveBannerState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
  switch (msg) {
    case WM_CREATE: {
      auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
      SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
      return 0;
    }
    case WM_ERASEBKGND: {
      if (st && st->hBgBrush) {
        RECT rc{};
        GetClientRect(hWnd, &rc);
        FillRect(reinterpret_cast<HDC>(wp), &rc, st->hBgBrush);
        return 1;
      }
      break;
    }
    case WM_PAINT: {
      if (st) {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc{};
        GetClientRect(hWnd, &rc);
        RECT accentBar{0, 0, rc.right, 5};
        HBRUSH aBr = CreateSolidBrush(st->accentRgb);
        FillRect(hdc, &accentBar, aBr);
        DeleteObject(aBr);
        RECT card{16, 62, rc.right - 16, rc.bottom - st->footerHeight};
        HBRUSH sBr = CreateSolidBrush(st->pal.surface);
        HPEN pen = CreatePen(PS_SOLID, 1, st->pal.border);
        HGDIOBJ oldBr = SelectObject(hdc, sBr);
        HGDIOBJ oldPen = SelectObject(hdc, pen);
        RoundRect(hdc, card.left, card.top, card.right, card.bottom, 8, 8);
        SelectObject(hdc, oldBr);
        SelectObject(hdc, oldPen);
        DeleteObject(sBr);
        DeleteObject(pen);
        EndPaint(hWnd, &ps);
        return 0;
      }
      break;
    }
    case WM_CTLCOLORSTATIC: {
      if (st) {
        HDC hdc = reinterpret_cast<HDC>(wp);
        HWND ctl = reinterpret_cast<HWND>(lp);
        if (ctl == st->hCombo && st->hInputBrush) {
          SetBkMode(hdc, OPAQUE);
          SetBkColor(hdc, st->pal.inputBg);
          SetTextColor(hdc, st->pal.text);
          return reinterpret_cast<LRESULT>(st->hInputBrush);
        }
        if (ctl == st->hBody && st->hSurfaceBrush) {
          SetBkMode(hdc, OPAQUE);
          SetBkColor(hdc, st->pal.surface);
          SetTextColor(hdc, st->pal.text);
          return reinterpret_cast<LRESULT>(st->hSurfaceBrush);
        }
        SetBkMode(hdc, OPAQUE);
        SetBkColor(hdc, st->pal.bg);
        SetTextColor(hdc, (ctl == st->hCountdown || ctl == st->hHeader) ? st->accentRgb : st->pal.text);
        return reinterpret_cast<LRESULT>(st->hBgBrush);
      }
      break;
    }
    case WM_CTLCOLORLISTBOX:
    case WM_CTLCOLOREDIT: {
      if (st) {
        HDC hdc = reinterpret_cast<HDC>(wp);
        SetBkMode(hdc, OPAQUE);
        SetBkColor(hdc, st->pal.inputBg);
        SetTextColor(hdc, st->pal.text);
        return reinterpret_cast<LRESULT>(st->hInputBrush ? st->hInputBrush : st->hSurfaceBrush);
      }
      break;
    }
    case WM_MEASUREITEM: {
      auto* mis = reinterpret_cast<MEASUREITEMSTRUCT*>(lp);
      if (mis && mis->CtlType == ODT_COMBOBOX) {
        mis->itemHeight = 22;
        return TRUE;
      }
      break;
    }
    case WM_DRAWITEM: {
      if (st) {
        auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
        if (dis && dis->CtlType == ODT_BUTTON) {
          bool primary = (dis->CtlID == ID_BANNER_ACK || dis->CtlID == ID_BANNER_OPEN_URL);
          bool danger = (dis->CtlID == ID_BANNER_REBOOT_NOW);
          drawThemedButton(dis, st->pal, primary, danger);
          return TRUE;
        }
        if (dis && dis->CtlType == ODT_COMBOBOX) {
          HDC hdc = dis->hDC;
          RECT rc = dis->rcItem;
          bool isComboBoxFace = (dis->itemState & ODS_COMBOBOXEDIT) != 0;
          bool selected = ((dis->itemState & ODS_SELECTED) != 0) && !isComboBoxFace;
          bool disabled = (dis->itemState & ODS_DISABLED) != 0;
          HBRUSH br = CreateSolidBrush(selected ? st->pal.menuHover : st->pal.inputBg);
          FillRect(hdc, &rc, br);
          DeleteObject(br);
          if (dis->itemID != static_cast<UINT>(-1)) {
            LRESULT len = SendMessageW(dis->hwndItem, CB_GETLBTEXTLEN, dis->itemID, 0);
            if (len > 0 && len < 256) {
              std::wstring txt(static_cast<size_t>(len) + 1, L'\0');
              SendMessageW(dis->hwndItem, CB_GETLBTEXT, dis->itemID, reinterpret_cast<LPARAM>(&txt[0]));
              txt.resize(static_cast<size_t>(len));
              SetBkMode(hdc, TRANSPARENT);
              SetTextColor(hdc, disabled ? st->pal.muted : st->pal.text);
              RECT tr = rc;
              tr.left += 6;
              tr.right -= 4;
              DrawTextW(hdc, txt.c_str(), -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            }
          }
          if ((dis->itemState & ODS_FOCUS) && !(dis->itemState & ODS_NOFOCUSRECT)) {
            DrawFocusRect(hdc, &rc);
          }
          return TRUE;
        }
      }
      break;
    }
    case WM_SETTINGCHANGE: {
      if (st && isThemeSettingChange(lp)) {
        refreshThemePalette(st->isDark, st->pal, st->hBgBrush, &st->hSurfaceBrush, true, &st->hInputBrush, st->themeModeOverride);
        st->accentRgb = resolveContrastSafeAccent(st->accentColorStr, st->isReboot, st->isDark, st->pal);
        applyDarkMenuBarAndContextSupport(st->isDark);
        applyWindowTitleBarTheme(hWnd, st->isDark);
        applyComboBoxDarkTheme(st->hCombo, st->isDark);
        InvalidateRect(hWnd, nullptr, TRUE);
        HWND ctls[] = {st->hHeader, st->hHeading, st->hBody, st->hCountdown, st->hOpenUrl, st->hCombo, st->hSnoozeBtn, st->hRebootNow, st->hAck, st->hDismiss};
        for (HWND c : ctls) {
          if (c && IsWindow(c)) InvalidateRect(c, nullptr, TRUE);
        }
      }
      return 0;
    }
    case WM_TIMER: {
      if (st && wp == ID_BANNER_TIMER && st->remainingSec > 0) {
        st->remainingSec--;
        if (st->hCountdown) {
          std::string lbl = "Scheduled countdown: " + fmtInt(st->remainingSec / 60) + "m " + fmtInt(st->remainingSec % 60) + "s";
          SetWindowTextW(st->hCountdown, utf8ToWide(lbl).c_str());
        }
        if (st->remainingSec <= 0) {
          KillTimer(hWnd, ID_BANNER_TIMER);
          if (st->isReboot) {
            st->chosenAction = "reboot_now";
            st->done = true;
            DestroyWindow(hWnd);
          }
        }
        return 0;
      }
      break;
    }
    case WM_COMMAND: {
      WORD cmdId = LOWORD(wp);
      if (!st) break;
      if (cmdId == ID_BANNER_OPEN_URL && !st->openUrl.empty()) {
        ShellExecuteW(nullptr, L"open", utf8ToWide(st->openUrl).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        st->chosenAction = "open_url";
        return 0;
      } else if (cmdId == ID_BANNER_ACK) {
        st->chosenAction = "acknowledge";
        st->done = true;
        DestroyWindow(hWnd);
      } else if (cmdId == ID_BANNER_DISMISS || (cmdId == IDCANCEL && st->allowDismiss)) {
        st->chosenAction = "dismiss";
        st->done = true;
        DestroyWindow(hWnd);
      } else if (cmdId == ID_BANNER_SNOOZE_BTN) {
        int idx = st->hCombo ? static_cast<int>(SendMessageW(st->hCombo, CB_GETCURSEL, 0, 0)) : 0;
        if (idx >= 0 && static_cast<size_t>(idx) < st->snoozeOptions.size()) {
          st->chosenSnoozeMin = st->snoozeOptions[idx];
        } else {
          st->chosenSnoozeMin = 60;
        }
        st->chosenAction = "snooze";
        st->done = true;
        DestroyWindow(hWnd);
      } else if (cmdId == ID_BANNER_REBOOT_NOW) {
        st->chosenAction = "reboot_now";
        st->done = true;
        DestroyWindow(hWnd);
      }
      return 0;
    }
    case WM_CLOSE:
      if (st) {
        if (!st->allowDismiss && st->isReboot) return 0;
        st->chosenAction = "dismiss";
        st->done = true;
      }
      DestroyWindow(hWnd);
      return 0;
  }
  return DefWindowProcW(hWnd, msg, wp, lp);
}

static void openInteractiveBannerModal(const JsonVal& p, const std::string& ttype) {
  if (!g_tray || g_tray->modalOpen) return;
  g_tray->modalOpen = true;

  static bool bannerReg = false;
  if (!bannerReg) {
    WNDCLASSW wc{};
    wc.lpfnWndProc = interactiveBannerProc;
    wc.hInstance = g_tray->hInst;
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"VitrineInteractiveBannerWnd";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&wc);
    bannerReg = true;
  }

  std::string noticeId = p.getStr("noticeId", "notice");
  bool isReboot = (ttype == "reboot_prompt" || p.getStr("bannerType") == "reboot_prompt");
  std::string bannerType = isReboot ? "reboot_prompt" : "notice";
  std::string hdrLabel = p.getStr("headerLabel", g_tray->brandName + " IT Support");
  std::string heading = p.getStr("title", isReboot ? "System Restart Required" : "IT Maintenance Notice");
  std::string bodyRaw = p.getStr("message");
  if (bodyRaw.empty()) bodyRaw = p.getStr("body", "Important IT support notification.");
  std::string openUrlLabel = p.getStr("openUrlLabel", "Open Details");
  std::string openUrlTarget = p.getStr("openUrlTarget");
  bool hasOpenUrl = (!openUrlTarget.empty() && (openUrlTarget.rfind("http://", 0) == 0 || openUrlTarget.rfind("https://", 0) == 0));
  bool allowAck = p.getBool("allowAcknowledge", true);
  bool allowDismiss = p.getBool("allowDismiss", true);
  bool allowSnooze = p.getBool("allowSnooze", true);
  bool allowRebootNow = p.getBool("allowRebootNow", true);
  bool hasRebootNow = (isReboot && allowRebootNow);
  int countdownSec = static_cast<int>(p.getInt("countdownSec", isReboot ? 300 : 0));

  std::vector<int> snoozeMins;
  if (const JsonVal* arr = p.get("snoozeIntervalsMin"); arr && arr->type == JsonVal::J_ARR) {
    for (const auto& el : arr->arrVal) {
      int m = static_cast<int>(el.numVal);
      if (m >= 5 && m <= 1440) snoozeMins.push_back(m);
    }
  }
  if (snoozeMins.empty()) {
    snoozeMins = {15, 30, 60, 120, 240};
  }

  std::string winBody;
  int lines = 1;
  for (size_t i = 0; i < bodyRaw.size(); i++) {
    if (bodyRaw[i] == '\n') {
      if (i == 0 || bodyRaw[i - 1] != '\r') winBody += "\r\n";
      else winBody.push_back('\n');
      lines++;
    } else {
      winBody.push_back(bodyRaw[i]);
    }
  }

  const int openUrlW = 112;
  const int comboW = 94;
  const int snoozeBtnW = 78;
  const int rebootW = 108;
  const int ackW = 104;
  const int dismissW = 80;

  int visibleGroups = (hasOpenUrl ? 1 : 0) + (allowSnooze ? 1 : 0) + (hasRebootNow ? 1 : 0) + (allowAck ? 1 : 0) + (allowDismiss ? 1 : 0);
  int leftW = (hasOpenUrl ? openUrlW : 0) + (hasOpenUrl && allowSnooze ? 8 : 0) + (allowSnooze ? (comboW + 6 + snoozeBtnW) : 0);
  int rightW = 0;
  int rightCnt = 0;
  if (hasRebootNow) { rightW += rebootW; rightCnt++; }
  if (allowAck) { rightW += ackW; rightCnt++; }
  if (allowDismiss) { rightW += dismissW; rightCnt++; }
  if (rightCnt > 1) rightW += (rightCnt - 1) * 8;

  int winW = 560;
  bool useTwoRows = (visibleGroups > 3) || (leftW > 0 && rightW > 0 && (leftW + rightW + 16 > winW - 48));

  int bodyH = std::max(88, std::min(220, lines * 20 + 24));
  int footerH = useTwoRows ? (countdownSec > 0 ? 124 : 96) : 88;
  int winH = bodyH + (useTwoRows ? (countdownSec > 0 ? 242 : 214) : 205);

  InteractiveBannerState state;
  state.isReboot = isReboot;
  state.allowDismiss = allowDismiss;
  state.remainingSec = countdownSec;
  state.openUrl = openUrlTarget;
  state.snoozeOptions = snoozeMins;
  state.footerHeight = footerH;
  state.themeModeOverride = p.getStr("themeMode");
  state.accentColorStr = p.getStr("accentColor");
  refreshThemePalette(state.isDark, state.pal, state.hBgBrush, &state.hSurfaceBrush, true, &state.hInputBrush, state.themeModeOverride);
  state.accentRgb = resolveContrastSafeAccent(state.accentColorStr, isReboot, state.isDark, state.pal);
  applyDarkMenuBarAndContextSupport(state.isDark);

  std::string cap = g_tray->brandName + " - " + hdrLabel;
  HWND hDlg = CreateWindowExW(
      WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
      L"VitrineInteractiveBannerWnd",
      utf8ToWide(cap).c_str(),
      WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
      CW_USEDEFAULT, CW_USEDEFAULT, winW, winH,
      nullptr, nullptr, g_tray->hInst, &state);
  if (!hDlg) {
    if (state.hBgBrush) DeleteObject(state.hBgBrush);
    if (state.hSurfaceBrush) DeleteObject(state.hSurfaceBrush);
    if (state.hInputBrush) DeleteObject(state.hInputBrush);
    g_tray->modalOpen = false;
    return;
  }
  applyWindowTitleBarTheme(hDlg, state.isDark);
  RECT clientRc{};
  GetClientRect(hDlg, &clientRc);
  int cw = clientRc.right - clientRc.left;
  int ch = clientRc.bottom - clientRc.top;

  state.hSubFont = createUiFont(-12, FW_SEMIBOLD);
  state.hTitleFont = createUiFont(-17, FW_BOLD);
  state.hBodyFont = createUiFont(0, FW_NORMAL);

  state.hHeader = CreateWindowW(L"STATIC", utf8ToWide(hdrLabel).c_str(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
      16, 12, cw - 32, 18, hDlg, nullptr, g_tray->hInst, nullptr);
  state.hHeading = CreateWindowW(L"STATIC", utf8ToWide(heading).c_str(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
      16, 32, cw - 32, 24, hDlg, nullptr, g_tray->hInst, nullptr);
  state.hBody = CreateWindowW(L"STATIC", utf8ToWide(winBody).c_str(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
      28, 72, cw - 56, std::max(40, ch - 82 - state.footerHeight), hDlg, reinterpret_cast<HMENU>(ID_INFO_BODY), g_tray->hInst, nullptr);

  if (countdownSec > 0) {
    std::string initTimer = "Scheduled countdown: " + fmtInt(countdownSec / 60) + "m " + fmtInt(countdownSec % 60) + "s";
    int countdownY = useTwoRows ? (ch - 114) : (ch - 80);
    state.hCountdown = CreateWindowW(L"STATIC", utf8ToWide(initTimer).c_str(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
        16, countdownY, cw - 32, 18, hDlg, nullptr, g_tray->hInst, nullptr);
    SetTimer(hDlg, ID_BANNER_TIMER, 1000, nullptr);
  }

  int bx = 16;
  int leftRowY = useTwoRows ? (ch - 86) : (ch - 46);
  int rightRowY = ch - 46;
  if (hasOpenUrl) {
    state.hOpenUrl = CreateWindowW(L"BUTTON", utf8ToWide(openUrlLabel).c_str(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, bx, leftRowY, openUrlW, 30, hDlg, reinterpret_cast<HMENU>(ID_BANNER_OPEN_URL), g_tray->hInst, nullptr);
    bx += openUrlW + 8;
  }
  if (allowSnooze) {
    state.hCombo = CreateWindowW(L"COMBOBOX", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS | WS_VSCROLL,
        bx, leftRowY + 1, comboW, 160, hDlg, reinterpret_cast<HMENU>(ID_BANNER_SNOOZE_COMBO), g_tray->hInst, nullptr);
    applyComboBoxDarkTheme(state.hCombo, state.isDark);
    for (int m : snoozeMins) {
      std::string lbl = (m >= 60 && m % 60 == 0) ? (fmtInt(m / 60) + " hr") : (fmtInt(m) + " min");
      SendMessageW(state.hCombo, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(utf8ToWide(lbl).c_str()));
    }
    SendMessageW(state.hCombo, CB_SETCURSEL, 0, 0);
    bx += comboW + 6;
    state.hSnoozeBtn = CreateWindowW(L"BUTTON", L"Snooze", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        bx, leftRowY, snoozeBtnW, 30, hDlg, reinterpret_cast<HMENU>(ID_BANNER_SNOOZE_BTN), g_tray->hInst, nullptr);
  }
  int rx = cw - 16;
  if (hasRebootNow) {
    rx -= rebootW;
    state.hRebootNow = CreateWindowW(L"BUTTON", L"Reboot Now", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        rx, rightRowY, rebootW, 30, hDlg, reinterpret_cast<HMENU>(ID_BANNER_REBOOT_NOW), g_tray->hInst, nullptr);
    rx -= 8;
  }
  if (allowAck) {
    rx -= ackW;
    state.hAck = CreateWindowW(L"BUTTON", L"Acknowledge", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW | BS_DEFPUSHBUTTON,
        rx, rightRowY, ackW, 30, hDlg, reinterpret_cast<HMENU>(ID_BANNER_ACK), g_tray->hInst, nullptr);
    rx -= 8;
  }
  if (allowDismiss) {
    rx -= dismissW;
    state.hDismiss = CreateWindowW(L"BUTTON", L"Dismiss", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        rx, rightRowY, dismissW, 30, hDlg, reinterpret_cast<HMENU>(ID_BANNER_DISMISS), g_tray->hInst, nullptr);
  }

  SendMessageW(state.hHeader, WM_SETFONT, reinterpret_cast<WPARAM>(state.hSubFont), TRUE);
  SendMessageW(state.hHeading, WM_SETFONT, reinterpret_cast<WPARAM>(state.hTitleFont), TRUE);
  SendMessageW(state.hBody, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);
  if (state.hCountdown) SendMessageW(state.hCountdown, WM_SETFONT, reinterpret_cast<WPARAM>(state.hSubFont), TRUE);
  if (state.hOpenUrl) SendMessageW(state.hOpenUrl, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);
  if (state.hCombo) SendMessageW(state.hCombo, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);
  if (state.hSnoozeBtn) SendMessageW(state.hSnoozeBtn, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);
  if (state.hRebootNow) SendMessageW(state.hRebootNow, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);
  if (state.hAck) SendMessageW(state.hAck, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);
  if (state.hDismiss) SendMessageW(state.hDismiss, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);

  RECT rc{};
  GetWindowRect(hDlg, &rc);
  int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
  SetWindowPos(hDlg, HWND_TOPMOST, (sw - (rc.right - rc.left)) / 2, (sh - (rc.bottom - rc.top)) / 2, 0, 0, SWP_NOSIZE);
  ShowWindow(hDlg, SW_SHOW);
  SetForegroundWindow(hDlg);
  if (state.hAck) SetFocus(state.hAck);
  else if (state.hDismiss) SetFocus(state.hDismiss);

  MSG m{};
  bool gotQuit = false;
  while (!state.done) {
    BOOL gm = GetMessageW(&m, nullptr, 0, 0);
    if (gm == 0) {
      gotQuit = true;
      break;
    }
    if (gm < 0) break;
    if (!IsDialogMessageW(hDlg, &m)) {
      TranslateMessage(&m);
      DispatchMessageW(&m);
    }
  }
  if (IsWindow(hDlg)) {
    SetWindowLongPtrW(hDlg, GWLP_USERDATA, 0);
    DestroyWindow(hDlg);
  }
  if (gotQuit) {
    PostQuitMessage(static_cast<int>(m.wParam));
  }
  if (state.hTitleFont) DeleteObject(state.hTitleFont);
  if (state.hBodyFont) DeleteObject(state.hBodyFont);
  if (state.hSubFont) DeleteObject(state.hSubFont);
  if (state.hBgBrush) DeleteObject(state.hBgBrush);
  if (state.hSurfaceBrush) DeleteObject(state.hSurfaceBrush);
  if (state.hInputBrush) DeleteObject(state.hInputBrush);
  g_tray->modalOpen = false;

  reportBannerAckToServer(noticeId, bannerType, state.chosenAction, state.chosenSnoozeMin);
  if (isReboot && state.chosenAction == "reboot_now") {
    std::wstring sdExe = getSystemBinaryPath(L"shutdown.exe");
    if (sdExe.empty()) sdExe = L"shutdown.exe";
    runProcessCapture(L"\"" + sdExe + L"\" /r /t 5 /c \"Restart approved via IT Support prompt\"", false);
  } else if (state.chosenAction == "snooze") {
    showBalloon(g_tray->brandName, "Notice snoozed for " + fmtInt(state.chosenSnoozeMin) + " minutes.");
  }
}

struct RemoteConsentState {
  HWND hHeader = nullptr;
  HWND hHeading = nullptr;
  HWND hBody = nullptr;
  HWND hCountdown = nullptr;
  HWND hAllow = nullptr;
  HWND hDeny = nullptr;
  HFONT hTitleFont = nullptr;
  HFONT hBodyFont = nullptr;
  HFONT hSubFont = nullptr;
  HBRUSH hBgBrush = nullptr;
  HBRUSH hSurfaceBrush = nullptr;
  WinThemePalette pal{};
  COLORREF accentRgb = RGB(56, 189, 248);
  bool isDark = false;
  bool done = false;
  bool dismissedExternally = false;
  std::wstring dismissFlagPath;
  std::wstring dismissAnyFlagPath;
  int remainingSec = 30;
  std::string timeoutAction = "deny";
  std::string decision = "denied";
  std::string autoReason;
};

static LRESULT CALLBACK remoteConsentProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
  auto* st = reinterpret_cast<RemoteConsentState*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
  switch (msg) {
    case WM_CREATE: {
      auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
      SetWindowLongPtrW(hWnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(cs->lpCreateParams));
      return 0;
    }
    case WM_ERASEBKGND: {
      if (st && st->hBgBrush) {
        RECT rc{};
        GetClientRect(hWnd, &rc);
        FillRect(reinterpret_cast<HDC>(wp), &rc, st->hBgBrush);
        return 1;
      }
      break;
    }
    case WM_PAINT: {
      if (st) {
        PAINTSTRUCT ps{};
        HDC hdc = BeginPaint(hWnd, &ps);
        RECT rc{};
        GetClientRect(hWnd, &rc);
        RECT accentBar{0, 0, rc.right, 5};
        HBRUSH aBr = CreateSolidBrush(st->accentRgb);
        FillRect(hdc, &accentBar, aBr);
        DeleteObject(aBr);
        RECT card{16, 62, rc.right - 16, rc.bottom - 88};
        HBRUSH sBr = CreateSolidBrush(st->pal.surface);
        HPEN pen = CreatePen(PS_SOLID, 1, st->pal.border);
        HGDIOBJ oldBr = SelectObject(hdc, sBr);
        HGDIOBJ oldPen = SelectObject(hdc, pen);
        RoundRect(hdc, card.left, card.top, card.right, card.bottom, 8, 8);
        SelectObject(hdc, oldBr);
        SelectObject(hdc, oldPen);
        DeleteObject(sBr);
        DeleteObject(pen);
        EndPaint(hWnd, &ps);
        return 0;
      }
      break;
    }
    case WM_CTLCOLORSTATIC: {
      if (st) {
        HDC hdc = reinterpret_cast<HDC>(wp);
        HWND ctl = reinterpret_cast<HWND>(lp);
        if (ctl == st->hBody && st->hSurfaceBrush) {
          SetBkMode(hdc, OPAQUE);
          SetBkColor(hdc, st->pal.surface);
          SetTextColor(hdc, st->pal.text);
          return reinterpret_cast<LRESULT>(st->hSurfaceBrush);
        }
        SetBkMode(hdc, OPAQUE);
        SetBkColor(hdc, st->pal.bg);
        SetTextColor(hdc, (ctl == st->hCountdown || ctl == st->hHeader) ? st->accentRgb : st->pal.text);
        return reinterpret_cast<LRESULT>(st->hBgBrush);
      }
      break;
    }
    case WM_DRAWITEM: {
      if (st) {
        auto* dis = reinterpret_cast<const DRAWITEMSTRUCT*>(lp);
        if (dis && dis->CtlType == ODT_BUTTON) {
          bool primary = (dis->CtlID == ID_CONSENT_ALLOW);
          bool danger = (dis->CtlID == ID_CONSENT_DENY);
          drawThemedButton(dis, st->pal, primary, danger);
          return TRUE;
        }
      }
      break;
    }
    case WM_SETTINGCHANGE: {
      if (st && isThemeSettingChange(lp)) {
        refreshThemePalette(st->isDark, st->pal, st->hBgBrush, &st->hSurfaceBrush, true);
        st->accentRgb = resolveContrastSafeAccent("", false, st->isDark, st->pal);
        applyWindowTitleBarTheme(hWnd, st->isDark);
        InvalidateRect(hWnd, nullptr, TRUE);
        HWND ctls[] = {st->hHeader, st->hHeading, st->hBody, st->hCountdown, st->hAllow, st->hDeny};
        for (HWND c : ctls) {
          if (c && IsWindow(c)) InvalidateRect(c, nullptr, TRUE);
        }
      }
      return 0;
    }
    case WM_TIMER: {
      if (st && wp == ID_CONSENT_DISMISS_TIMER) {
        bool matchSpecific = !st->dismissFlagPath.empty() && fileExists(st->dismissFlagPath);
        bool matchAny = !st->dismissAnyFlagPath.empty() && fileExists(st->dismissAnyFlagPath);
        if (matchSpecific || matchAny) {
          if (matchSpecific) DeleteFileW(st->dismissFlagPath.c_str());
          if (matchAny) DeleteFileW(st->dismissAnyFlagPath.c_str());
          KillTimer(hWnd, ID_CONSENT_TIMER);
          KillTimer(hWnd, ID_CONSENT_DISMISS_TIMER);
          st->dismissedExternally = true;
          st->decision = "dismissed";
          st->autoReason = "bypassed";
          st->done = true;
          DestroyWindow(hWnd);
        }
        return 0;
      }
      if (st && wp == ID_CONSENT_TIMER && st->remainingSec > 0) {
        st->remainingSec--;
        if (st->hCountdown) {
          std::string defWord = (st->timeoutAction == "allow") ? "Allow" : "Deny";
          std::string lbl = "Responding automatically (" + defWord + ") in " + fmtInt(st->remainingSec) + "s";
          SetWindowTextW(st->hCountdown, utf8ToWide(lbl).c_str());
        }
        if (st->remainingSec <= 0) {
          KillTimer(hWnd, ID_CONSENT_TIMER);
          st->decision = (st->timeoutAction == "allow") ? "approved" : "denied";
          st->autoReason = "timeout";
          st->done = true;
          DestroyWindow(hWnd);
        }
        return 0;
      }
      break;
    }
    case WM_COMMAND: {
      WORD cmdId = LOWORD(wp);
      if (!st) break;
      if (cmdId == ID_CONSENT_ALLOW) {
        st->decision = "approved";
        st->autoReason.clear();
        st->done = true;
        DestroyWindow(hWnd);
        return 0;
      } else if (cmdId == ID_CONSENT_DENY || cmdId == IDCANCEL) {
        st->decision = "denied";
        st->autoReason.clear();
        st->done = true;
        DestroyWindow(hWnd);
        return 0;
      }
      break;
    }
    case WM_CLOSE:
      if (st) {
        st->decision = "denied";
        st->autoReason.clear();
        st->done = true;
      }
      DestroyWindow(hWnd);
      return 0;
  }
  return DefWindowProcW(hWnd, msg, wp, lp);
}

static void openRemoteConsentModal(const JsonVal& p) {
  if (!g_tray || g_tray->modalOpen) return;
  g_tray->modalOpen = true;

  static bool consentReg = false;
  if (!consentReg) {
    WNDCLASSW wc{};
    wc.lpfnWndProc = remoteConsentProc;
    wc.hInstance = g_tray->hInst;
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"VitrineRemoteConsentWnd";
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    RegisterClassW(&wc);
    consentReg = true;
  }

  std::string reqId = p.getStr("requestId");
  std::string safeReqId = sanitizeIdentifier(reqId, "req", 64);
  std::string reqBy = p.getStr("requestedBy");
  if (reqBy.empty()) reqBy = p.getStr("technician", "Administrator");
  std::string reason = p.getStr("reason", "Interactive remote support session");
  int timeoutSec = std::max(5, std::min(300, static_cast<int>(p.getInt("timeoutSec", 30))));
  std::string timeoutAct = toLowerAscii(p.getStr("timeoutAction", "deny")) == "allow" ? "allow" : "deny";

  std::string bodyTxt = reqBy + " is requesting permission to view and control this screen.\r\n\r\nReason: " + reason;

  RemoteConsentState state;
  state.remainingSec = timeoutSec;
  state.timeoutAction = timeoutAct;
  std::wstring inboxDir = getTrayInboxDir(getSelfDir());
  if (!inboxDir.empty()) {
    state.dismissFlagPath = joinPath(inboxDir, L"consent-dismiss-" + utf8ToWide(safeReqId) + L".flag");
    state.dismissAnyFlagPath = joinPath(inboxDir, L"consent-dismiss-any.flag");
    if (fileExists(state.dismissFlagPath)) DeleteFileW(state.dismissFlagPath.c_str());
  }
  refreshThemePalette(state.isDark, state.pal, state.hBgBrush, &state.hSurfaceBrush, true);
  state.accentRgb = resolveContrastSafeAccent("", false, state.isDark, state.pal);

  std::string cap = g_tray->brandName + " - Remote Access Consent";
  HWND hDlg = CreateWindowExW(
      WS_EX_TOPMOST | WS_EX_DLGMODALFRAME,
      L"VitrineRemoteConsentWnd",
      utf8ToWide(cap).c_str(),
      WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
      CW_USEDEFAULT, CW_USEDEFAULT, 500, 290,
      nullptr, nullptr, g_tray->hInst, &state);
  if (!hDlg) {
    if (state.hBgBrush) DeleteObject(state.hBgBrush);
    if (state.hSurfaceBrush) DeleteObject(state.hSurfaceBrush);
    g_tray->modalOpen = false;
    return;
  }
  applyWindowTitleBarTheme(hDlg, state.isDark);
  RECT clientRc{};
  GetClientRect(hDlg, &clientRc);
  int cw = clientRc.right - clientRc.left;
  int ch = clientRc.bottom - clientRc.top;

  state.hSubFont = createUiFont(-12, FW_SEMIBOLD);
  state.hTitleFont = createUiFont(-17, FW_BOLD);
  state.hBodyFont = createUiFont(0, FW_NORMAL);

  std::string hdr = g_tray->brandName + " Remote Support";
  state.hHeader = CreateWindowW(L"STATIC", utf8ToWide(hdr).c_str(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
      16, 12, cw - 32, 18, hDlg, nullptr, g_tray->hInst, nullptr);
  state.hHeading = CreateWindowW(L"STATIC", L"Remote Desktop Access Request", WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
      16, 32, cw - 32, 24, hDlg, nullptr, g_tray->hInst, nullptr);
  state.hBody = CreateWindowW(L"STATIC", utf8ToWide(bodyTxt).c_str(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
      28, 74, cw - 56, ch - 174, hDlg, reinterpret_cast<HMENU>(ID_INFO_BODY), g_tray->hInst, nullptr);

  std::string defWord = (timeoutAct == "allow") ? "Allow" : "Deny";
  std::string initTimer = "Responding automatically (" + defWord + ") in " + fmtInt(timeoutSec) + "s";
  state.hCountdown = CreateWindowW(L"STATIC", utf8ToWide(initTimer).c_str(), WS_CHILD | WS_VISIBLE | SS_NOPREFIX,
      16, ch - 80, cw - 32, 18, hDlg, nullptr, g_tray->hInst, nullptr);
  SetTimer(hDlg, ID_CONSENT_TIMER, 1000, nullptr);
  SetTimer(hDlg, ID_CONSENT_DISMISS_TIMER, 250, nullptr);

  int rowY = ch - 46;
  int rx = cw - 16;
  rx -= 124;
  state.hAllow = CreateWindowW(L"BUTTON", L"Allow Session", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
      rx, rowY, 124, 30, hDlg, reinterpret_cast<HMENU>(ID_CONSENT_ALLOW), g_tray->hInst, nullptr);
  rx -= 10;
  rx -= 96;
  state.hDeny = CreateWindowW(L"BUTTON", L"Deny", WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW | BS_DEFPUSHBUTTON,
      rx, rowY, 96, 30, hDlg, reinterpret_cast<HMENU>(ID_CONSENT_DENY), g_tray->hInst, nullptr);

  SendMessageW(state.hHeader, WM_SETFONT, reinterpret_cast<WPARAM>(state.hSubFont), TRUE);
  SendMessageW(state.hHeading, WM_SETFONT, reinterpret_cast<WPARAM>(state.hTitleFont), TRUE);
  SendMessageW(state.hBody, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);
  SendMessageW(state.hCountdown, WM_SETFONT, reinterpret_cast<WPARAM>(state.hSubFont), TRUE);
  SendMessageW(state.hAllow, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);
  SendMessageW(state.hDeny, WM_SETFONT, reinterpret_cast<WPARAM>(state.hBodyFont), TRUE);

  RECT rc{};
  GetWindowRect(hDlg, &rc);
  int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
  SetWindowPos(hDlg, HWND_TOPMOST, (sw - (rc.right - rc.left)) / 2, (sh - (rc.bottom - rc.top)) / 2, 0, 0, SWP_NOSIZE);
  ShowWindow(hDlg, SW_SHOW);
  SetForegroundWindow(hDlg);
  SetFocus(state.hDeny);

  MSG m{};
  bool gotQuit = false;
  while (!state.done) {
    BOOL gm = GetMessageW(&m, nullptr, 0, 0);
    if (gm == 0) {
      gotQuit = true;
      break;
    }
    if (gm < 0) break;
    if (!IsDialogMessageW(hDlg, &m)) {
      TranslateMessage(&m);
      DispatchMessageW(&m);
    }
  }
  if (IsWindow(hDlg)) {
    SetWindowLongPtrW(hDlg, GWLP_USERDATA, 0);
    DestroyWindow(hDlg);
  }
  if (gotQuit) {
    PostQuitMessage(static_cast<int>(m.wParam));
  }
  if (state.hTitleFont) DeleteObject(state.hTitleFont);
  if (state.hBodyFont) DeleteObject(state.hBodyFont);
  if (state.hSubFont) DeleteObject(state.hSubFont);
  if (state.hBgBrush) DeleteObject(state.hBgBrush);
  if (state.hSurfaceBrush) DeleteObject(state.hSurfaceBrush);
  g_tray->modalOpen = false;

  if (!state.dismissedExternally && !reqId.empty()) {
    std::string ackJson = "{\"requestId\":\"" + jsonEscape(reqId) +
        "\",\"decision\":\"" + jsonEscape(state.decision) + "\"";
    if (!state.autoReason.empty()) {
      ackJson += ",\"autoReason\":\"" + jsonEscape(state.autoReason) + "\"";
    }
    ackJson += "}";
    std::wstring outboxDir = getTrayOutboxDir(getSelfDir());
    if (isSafeDirectoryNoReparse(outboxDir)) {
      std::wstring outPath = joinPath(outboxDir, L"consent-ack-" + utf8ToWide(safeReqId) + L".json");
      writeTextFileAtomic(outPath, ackJson);
    }
  }
}

static void loadSeenInboxFiles() {
  if (!g_tray || g_tray->seenInboxLoaded) return;
  g_tray->seenInboxLoaded = true;
  std::wstring cacheDir = getUserTrayCacheDir();
  if (cacheDir.empty()) return;
  std::string raw = readTextFile(joinPath(cacheDir, L"seen-inbox.txt"));
  size_t pos = 0;
  while (pos < raw.size()) {
    size_t nl = raw.find('\n', pos);
    if (nl == std::string::npos) nl = raw.size();
    std::string line = trimAscii(raw.substr(pos, nl - pos));
    if (!line.empty()) g_tray->seenInboxFiles.push_back(utf8ToWide(line));
    pos = nl + 1;
  }
  if (g_tray->seenInboxFiles.size() > 256) {
    g_tray->seenInboxFiles.erase(g_tray->seenInboxFiles.begin(), g_tray->seenInboxFiles.end() - 256);
  }
}

static bool hasSeenInboxFile(const std::wstring& fileName) {
  if (!g_tray) return false;
  loadSeenInboxFiles();
  for (const auto& s : g_tray->seenInboxFiles) {
    if (_wcsicmp(s.c_str(), fileName.c_str()) == 0) return true;
  }
  return false;
}

static void markInboxFileSeen(const std::wstring& fileName) {
  if (!g_tray || fileName.empty()) return;
  loadSeenInboxFiles();
  for (const auto& s : g_tray->seenInboxFiles) {
    if (_wcsicmp(s.c_str(), fileName.c_str()) == 0) return;
  }
  g_tray->seenInboxFiles.push_back(fileName);
  if (g_tray->seenInboxFiles.size() > 256) {
    g_tray->seenInboxFiles.erase(g_tray->seenInboxFiles.begin(), g_tray->seenInboxFiles.end() - 256);
  }
  std::wstring cacheDir = getUserTrayCacheDir();
  if (!cacheDir.empty()) {
    std::string joined;
    for (const auto& s : g_tray->seenInboxFiles) {
      joined += wideToUtf8(s) + "\n";
    }
    writeTextFileAtomic(joinPath(cacheDir, L"seen-inbox.txt"), joined);
  }
}

static void processTrayInboxFile(const std::wstring& filePath, const std::wstring& selfDir) {
  size_t sep = filePath.find_last_of(L"\\/");
  std::wstring fileName = (sep == std::wstring::npos) ? filePath : filePath.substr(sep + 1);
  if (fileName.size() > 16 && _wcsnicmp(fileName.c_str(), L"consent-dismiss-", 16) == 0) {
    // Handled by the open consent modal's dismiss timer; clean up only if stale (>30s)
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!g_tray || !g_tray->modalOpen) {
      if (GetFileAttributesExW(filePath.c_str(), GetFileExInfoStandard, &fad)) {
        FILETIME nowFt{};
        GetSystemTimeAsFileTime(&nowFt);
        ULARGE_INTEGER nowUl{}, fUl{};
        nowUl.LowPart = nowFt.dwLowDateTime; nowUl.HighPart = nowFt.dwHighDateTime;
        fUl.LowPart = fad.ftLastWriteTime.dwLowDateTime; fUl.HighPart = fad.ftLastWriteTime.dwHighDateTime;
        if (nowUl.QuadPart > fUl.QuadPart + 30ULL * 10000000ULL) {
          DeleteFileW(filePath.c_str());
        }
      }
    }
    return;
  }
  bool isLegacy = (_wcsicmp(fileName.c_str(), L"tray-inbox.json") == 0);
  if (!isLegacy && hasSeenInboxFile(fileName)) {
    return;
  }

  std::string raw;
  bool readOk = readTrayIpcFileBounded(filePath, raw);
  if (!readOk || raw.empty()) {
    DeleteFileW(filePath.c_str());
    return;
  }
  if (isLegacy && g_tray && raw == g_tray->lastLegacyInboxHash) {
    return;
  }
  if (isLegacy && g_tray) {
    g_tray->lastLegacyInboxHash = raw;
  } else {
    markInboxFileSeen(fileName);
  }

  if (!DeleteFileW(filePath.c_str())) {
    std::wstring outboxDir = getTrayOutboxDir(selfDir);
    if (!isLegacy && isSafeDirectoryNoReparse(outboxDir)) {
      std::string ackName = sanitizeIdentifier(wideToUtf8(fileName), "inbox", 80);
      writeTextFileAtomic(
          joinPath(outboxDir, L"ack-" + utf8ToWide(ackName)),
          "{\"file\":\"" + jsonEscape(wideToUtf8(fileName)) + "\"}");
    }
  }

  JsonVal m;
  if (!parseJson(raw, m)) return;
  if (const JsonVal* msgs = m.get("messages"); msgs && msgs->type == JsonVal::J_ARR) {
    for (const auto& item : msgs->arrVal) {
      std::string title = item.getStr("title", "IT Support");
      std::string msg = item.getStr("message");
      if (msg.empty()) continue;
      if (g_tray && !g_tray->trayEnabled) {
        JsonVal np;
        np.type = JsonVal::J_OBJ;
        { JsonVal sv; sv.type = JsonVal::J_STR; sv.strVal = title; np.setObj("title", sv); }
        { JsonVal sv; sv.type = JsonVal::J_STR; sv.strVal = msg; np.setObj("message", sv); }
        openInteractiveBannerModal(np, "show_notice");
        break;
      }
      showBalloon(title, msg);
    }
    return;
  }
  std::string ttype = m.getStr("type");
  if (ttype.empty()) ttype = m.getStr("task_type");
  JsonVal p;
  if (const JsonVal* pv = m.get("payload"); pv && pv->type == JsonVal::J_OBJ) p = *pv;
  else if (!m.getStr("payload_json").empty()) parseJson(m.getStr("payload_json"), p);
  else p = m;

  if (ttype == "clipboard_set") {
    std::string clipTxt = p.getStr("text");
    if (clipTxt.empty()) clipTxt = p.getStr("content");
    if (!clipTxt.empty() && g_tray) {
      copyUtf8ToClipboard(g_tray->hMainWnd, clipTxt);
    }
    return;
  }
  if (ttype == "chat_message" || ttype == "chat") {
    openLiveChatWindow(true);
    if (g_chat) refreshChatWindowFromDisk(g_chat, true);
    return;
  }
  std::string title = p.getStr("title", "IT Support");
  std::string msg = p.getStr("message", "IT Support Notification");
  if (ttype == "show_notice" || ttype == "reboot_prompt") {
    openInteractiveBannerModal(p, ttype);
    return;
  }
  if (ttype == "remote_consent_prompt") {
    openRemoteConsentModal(p);
    return;
  }
  if (g_tray && !g_tray->trayEnabled) {
    // QuickSupport has no tray icon, so balloons can't show: use the notice window instead.
    JsonVal np = p;
    if (np.type != JsonVal::J_OBJ) { np = JsonVal(); np.type = JsonVal::J_OBJ; }
    { JsonVal sv; sv.type = JsonVal::J_STR; sv.strVal = title; np.setObj("title", sv); }
    { JsonVal sv; sv.type = JsonVal::J_STR; sv.strVal = msg; np.setObj("message", sv); }
    openInteractiveBannerModal(np, "show_notice");
    return;
  }
  showBalloon(title, msg);
}

static void pollTrayInboxFiles(const std::wstring& selfDir) {
  if (!g_tray || g_tray->modalOpen) return;
  std::wstring inboxDir = getTrayInboxDir(selfDir);
  if (!isSafeDirectoryNoReparse(inboxDir)) return;

  std::wstring openChatFlag = joinPath(inboxDir, L"open-chat.flag");
  if (fileExists(openChatFlag)) {
    DeleteFileW(openChatFlag.c_str());
    openLiveChatWindow(true);
  }

  std::wstring legacyInboxPath = joinPath(inboxDir, L"tray-inbox.json");
  if (fileExists(legacyInboxPath)) {
    processTrayInboxFile(legacyInboxPath, selfDir);
  }
  if (g_tray->modalOpen) return;

  WIN32_FIND_DATAW ffd{};
  HANDLE hFind = FindFirstFileW(joinPath(inboxDir, L"inbox-*.json").c_str(), &ffd);
  if (hFind != INVALID_HANDLE_VALUE) {
    std::vector<std::wstring> files;
    do {
      if (!(ffd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
        files.push_back(joinPath(inboxDir, ffd.cFileName));
      }
    } while (FindNextFileW(hFind, &ffd));
    FindClose(hFind);
    std::sort(files.begin(), files.end());
    for (const auto& fp : files) {
      if (g_tray->modalOpen) break;
      processTrayInboxFile(fp, selfDir);
    }
  }
}

static LRESULT CALLBACK mainWndProc(HWND hWnd, UINT msg, WPARAM wp, LPARAM lp) {
  if (g_tray && g_tray->wmTaskbarCreated && msg == g_tray->wmTaskbarCreated) {
    applyTrayConfig(true);
    return 0;
  }
  switch (msg) {
    case WM_SETTINGCHANGE: {
      if (g_tray && isThemeSettingChange(lp)) {
        g_tray->useDarkTheme = resolveUseDarkTheme(g_tray->themeMode);
        g_tray->popupDark = resolveUseDarkTheme(g_tray->themeMode, readWindowsTaskbarUsesDarkTheme());
      }
      return 0;
    }
    case WM_MEASUREITEM: {
      if (g_tray && wp == 0) {
        auto* mis = reinterpret_cast<MEASUREITEMSTRUCT*>(lp);
        if (mis && mis->CtlType == ODT_MENU) {
          size_t idx = static_cast<size_t>(mis->itemData);
          if (idx < g_tray->activePopupItems.size()) {
            const ActivePopupMenuItem& entry = g_tray->activePopupItems[idx];
            if (entry.isSeparator) {
              mis->itemWidth = 220;
              mis->itemHeight = 11;
              return TRUE;
            }
            HDC hdc = GetDC(hWnd);
            HFONT hF = createUiFont(0, entry.isHeader ? FW_BOLD : FW_NORMAL);
            HGDIOBJ oldF = SelectObject(hdc, hF);
            std::wstring wTxt = utf8ToWide(entry.text);
            RECT trc{0, 0, 0, 0};
            DrawTextW(hdc, wTxt.c_str(), -1, &trc, DT_CALCRECT | DT_SINGLELINE);
            SelectObject(hdc, oldF);
            DeleteObject(hF);
            ReleaseDC(hWnd, hdc);
            int pad = entry.isHeader ? 44 : 32;
            mis->itemWidth = static_cast<UINT>(std::max<int>(220, (trc.right - trc.left) + pad));
            mis->itemHeight = entry.isHeader ? 34 : 30;
            return TRUE;
          }
        }
      }
      break;
    }
    case WM_DRAWITEM: {
      if (g_tray && wp == 0) {
        auto* dis = reinterpret_cast<DRAWITEMSTRUCT*>(lp);
        if (dis && dis->CtlType == ODT_MENU) {
          size_t idx = static_cast<size_t>(dis->itemData);
          if (idx < g_tray->activePopupItems.size()) {
            const ActivePopupMenuItem& entry = g_tray->activePopupItems[idx];
            WinThemePalette pal = getWinThemePalette(g_tray->popupDark);
            HDC hdc = dis->hDC;
            RECT rc = dis->rcItem;

            HBRUSH bgBr = CreateSolidBrush(pal.menuBg);
            FillRect(hdc, &rc, bgBr);
            DeleteObject(bgBr);

            if (entry.isSeparator) {
              int cy = (rc.top + rc.bottom) / 2;
              HPEN pen = CreatePen(PS_SOLID, 1, pal.menuSep);
              HGDIOBJ oldP = SelectObject(hdc, pen);
              MoveToEx(hdc, rc.left + 10, cy, nullptr);
              LineTo(hdc, rc.right - 10, cy);
              SelectObject(hdc, oldP);
              DeleteObject(pen);
              return TRUE;
            }

            if (entry.isHeader) {
              HBRUSH hdrBr = CreateSolidBrush(pal.surface);
              FillRect(hdc, &rc, hdrBr);
              DeleteObject(hdrBr);
              {
                Gdiplus::Graphics g(hdc);
                g.SetSmoothingMode(Gdiplus::SmoothingModeHighQuality);
                g.SetPixelOffsetMode(Gdiplus::PixelOffsetModeHighQuality);
                Gdiplus::Color dotColor(255, 16, 185, 129);
                if (g_tray->popupConnState == AgentConnState::Connecting) {
                  dotColor = Gdiplus::Color(255, 245, 158, 11);
                } else if (g_tray->popupConnState == AgentConnState::Offline) {
                  dotColor = Gdiplus::Color(255, 239, 68, 68);
                }
                Gdiplus::SolidBrush dotBrush(dotColor);
                const float dotSize = 9.0f;
                const float dx = static_cast<float>(rc.left) + 12.0f;
                const float dy = static_cast<float>(rc.top) + (static_cast<float>(rc.bottom - rc.top) - dotSize) * 0.5f;
                g.FillEllipse(&dotBrush, dx, dy, dotSize, dotSize);
              }

              HFONT hF = createUiFont(0, FW_BOLD);
              HGDIOBJ oldF = SelectObject(hdc, hF);
              SetBkMode(hdc, TRANSPARENT);
              SetTextColor(hdc, pal.text);
              RECT txtRc{rc.left + 28, rc.top, rc.right - 10, rc.bottom};
              DrawTextW(hdc, utf8ToWide(entry.text).c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
              SelectObject(hdc, oldF);
              DeleteObject(hF);
              return TRUE;
            }

            bool hov = (dis->itemState & ODS_SELECTED) != 0 && !(dis->itemState & ODS_DISABLED);
            if (hov) {
              RECT hrc{rc.left + 3, rc.top + 2, rc.right - 3, rc.bottom - 2};
              HBRUSH hBr = CreateSolidBrush(pal.menuHover);
              HPEN hPen = CreatePen(PS_SOLID, 1, pal.menuHover);
              HGDIOBJ oldB = SelectObject(hdc, hBr);
              HGDIOBJ oldP = SelectObject(hdc, hPen);
              RoundRect(hdc, hrc.left, hrc.top, hrc.right, hrc.bottom, 6, 6);
              SelectObject(hdc, oldB);
              SelectObject(hdc, oldP);
              DeleteObject(hBr);
              DeleteObject(hPen);
            }
            HFONT hF = createUiFont(0, FW_NORMAL);
            HGDIOBJ oldF = SelectObject(hdc, hF);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, (dis->itemState & ODS_DISABLED) ? pal.muted : pal.text);
            RECT txtRc{rc.left + 14, rc.top, rc.right - 12, rc.bottom};
            DrawTextW(hdc, utf8ToWide(entry.text).c_str(), -1, &txtRc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
            SelectObject(hdc, oldF);
            DeleteObject(hF);
            return TRUE;
          }
        }
      }
      break;
    }
    case WM_TRAY_CALLBACK: {
      if (g_tray && (LOWORD(lp) == WM_RBUTTONUP || LOWORD(lp) == WM_CONTEXTMENU || LOWORD(lp) == WM_LBUTTONUP)) {
        g_tray->useDarkTheme = resolveUseDarkTheme(g_tray->themeMode);
        g_tray->popupDark = resolveUseDarkTheme(g_tray->themeMode, readWindowsTaskbarUsesDarkTheme());
        applyDarkMenuBarAndContextSupport(g_tray->popupDark);
        WinThemePalette pal = getWinThemePalette(g_tray->popupDark);

        g_tray->activePopupItems.clear();
        AgentStatusSnapshot snap = queryAgentStatus(getSelfDir());
        g_tray->popupConnState = snap.state;
        std::string statusSuffix = " Connecting...";
        if (snap.state == AgentConnState::Online) statusSuffix = " Online";
        else if (snap.state == AgentConnState::Offline) statusSuffix = " Offline";

        HMENU hMenu = CreatePopupMenu();
        HBRUSH hMenuBg = CreateSolidBrush(pal.menuBg);
        MENUINFO mi{};
        mi.cbSize = sizeof(mi);
        mi.fMask = MIM_BACKGROUND | MIM_APPLYTOSUBMENUS;
        mi.hbrBack = hMenuBg;
        SetMenuInfo(hMenu, &mi);

        g_tray->activePopupItems.push_back({g_tray->brandName + statusSuffix, true, false});
        AppendMenuW(hMenu, MF_OWNERDRAW | MF_DISABLED, 0, reinterpret_cast<LPCWSTR>(static_cast<ULONG_PTR>(0)));
        g_tray->activePopupItems.push_back({"", false, true});
        AppendMenuW(hMenu, MF_OWNERDRAW | MF_DISABLED, 0, reinterpret_cast<LPCWSTR>(static_cast<ULONG_PTR>(1)));

        for (size_t i = 0; i < g_tray->menuItems.size(); i++) {
          size_t popupIdx = g_tray->activePopupItems.size();
          if (g_tray->menuItems[i].type == "separator") {
            g_tray->activePopupItems.push_back({"", false, true});
            AppendMenuW(hMenu, MF_OWNERDRAW | MF_DISABLED, 0, reinterpret_cast<LPCWSTR>(static_cast<ULONG_PTR>(popupIdx)));
          } else {
            g_tray->activePopupItems.push_back({g_tray->menuItems[i].label, false, false});
            AppendMenuW(hMenu, MF_OWNERDRAW, ID_MENU_BASE + i, reinterpret_cast<LPCWSTR>(static_cast<ULONG_PTR>(popupIdx)));
          }
        }
        POINT pt{};
        GetCursorPos(&pt);
        SetForegroundWindow(hWnd);
        TrackPopupMenu(hMenu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hWnd, nullptr);
        PostMessageW(hWnd, WM_NULL, 0, 0);
        DestroyMenu(hMenu);
        DeleteObject(hMenuBg);
      }
      return 0;
    }
    case WM_COMMAND: {
      UINT id = LOWORD(wp);
      if (g_tray && id >= ID_MENU_BASE && id < ID_MENU_BASE + g_tray->menuItems.size()) {
        handleMenuSelection(id - ID_MENU_BASE);
      }
      return 0;
    }
    case WM_TRAY_ICON_READY: {
      auto* res = reinterpret_cast<TrayIconDlResult*>(lp);
      if (g_tray && g_tray->hIconThread) {
        if (WaitForSingleObject(g_tray->hIconThread, 50) == WAIT_OBJECT_0) {
          CloseHandle(g_tray->hIconThread);
          g_tray->hIconThread = nullptr;
        }
      }
      if (res) {
        if (g_tray && !res->ok && g_tray->pendingIconUrl == res->iconUrl) {
          g_tray->pendingIconUrl.clear();
        }
        if (g_tray && res->ok) {
          int cxSm = GetSystemMetrics(SM_CXSMICON);
          int cySm = GetSystemMetrics(SM_CYSMICON);
          if (cxSm <= 0) cxSm = 16;
          if (cySm <= 0) cySm = 16;
          HICON nextIcon = loadCustomIconFromFile(res->cachePath, cxSm, cySm);
          if (nextIcon) {
            if (g_tray->currentIcon && g_tray->currentIcon != nextIcon) {
              DestroyIcon(g_tray->currentIcon);
            }
            g_tray->currentIcon = nextIcon;
            g_tray->loadedIconUrl = res->iconUrl;
            g_tray->nid.hIcon = nextIcon;
            if (g_tray->trayEnabled) {
              if (!Shell_NotifyIconW(NIM_MODIFY, &g_tray->nid)) {
                Shell_NotifyIconW(NIM_ADD, &g_tray->nid);
              }
            }
          }
        }
        delete res;
      }
      return 0;
    }
    case WM_TRAY_SHOW_BALLOON: {
      auto* bm = reinterpret_cast<TrayBalloonMsg*>(lp);
      if (bm) {
        showBalloon(bm->title, bm->text);
        delete bm;
      }
      return 0;
    }
    case WM_TIMER: {
      if (wp == ID_TRAY_TIMER && g_tray) {
        reapFinishedBgJobs();
        std::wstring selfDir = getSelfDir();
        std::wstring cfgPath = joinPath(selfDir, L"companion-config.json");
        WIN32_FILE_ATTRIBUTE_DATA fad{};
        if (GetFileAttributesExW(cfgPath.c_str(), GetFileExInfoStandard, &fad)) {
          bool metaChanged = CompareFileTime(&fad.ftLastWriteTime, &g_tray->cfgMtime) != 0 ||
                             fad.nFileSizeLow != g_tray->cfgSize;
          if (metaChanged) {
            g_tray->cfgMtime = fad.ftLastWriteTime;
            g_tray->cfgSize = fad.nFileSizeLow;
            applyTrayConfig(false);
          } else {
            std::string curRaw = readTextFile(cfgPath);
            if (!curRaw.empty() && curRaw != g_tray->lastCfgRaw) {
              g_tray->cfgMtime = fad.ftLastWriteTime;
              g_tray->cfgSize = fad.nFileSizeLow;
              applyTrayConfig(false);
            }
          }
        }
        pollTrayInboxFiles(selfDir);
      }
      return 0;
    }
    case WM_DESTROY:
      if (g_tray) {
        if (g_tray->hChatWnd && IsWindow(g_tray->hChatWnd)) {
          DestroyWindow(g_tray->hChatWnd);
          g_tray->hChatWnd = nullptr;
        }
        g_tray->iconCancel.cancel();
        if (g_tray->hIconThread) {
          WaitForSingleObject(g_tray->hIconThread, 2000);
          CloseHandle(g_tray->hIconThread);
          g_tray->hIconThread = nullptr;
        }
        for (TrayBgJob* job : g_tray->bgJobs) {
          if (job) job->cancelCtx.cancel();
        }
        for (TrayBgJob* job : g_tray->bgJobs) {
          if (job && job->hThread) {
            WaitForSingleObject(job->hThread, 1500);
            CloseHandle(job->hThread);
            job->hThread = nullptr;
          }
          if (job) job->release();
        }
        g_tray->bgJobs.clear();
        Shell_NotifyIconW(NIM_DELETE, &g_tray->nid);
      }
      PostQuitMessage(0);
      return 0;
  }
  return DefWindowProcW(hWnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR, int) {
  SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
  TrayState st{};
  g_tray = &st;
  st.hInst = hInst;
  std::wstring selfDir = getSelfDir();
  JsonVal cfg;
  if (parseJson(readTextFile(joinPath(selfDir, L"companion-config.json")), cfg)) {
    st.serviceName = sanitizeIdentifier(cfg.getStr("ServiceName"), "VitrineAgent", 40);
  }
#ifdef VITRINE_QS_EMBEDDED
  // QuickSupport UI must not share the permanent tray's single-instance mutex:
  // a machine that already runs a Vitrine tray (same service name) would make
  // the QuickSupport UI exit immediately, silently breaking consent and chat.
  std::wstring mutexName = L"Local\\VitrineQsUi-" + utf8ToWide(st.serviceName);
#else
  std::wstring mutexName = L"Local\\VitrineTray-" + utf8ToWide(st.serviceName);
#endif
  HANDLE hMutex = CreateMutexW(nullptr, FALSE, mutexName.c_str());
  if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
    CloseHandle(hMutex);
    g_tray = nullptr;
    return 0;
  }

  Gdiplus::GdiplusStartupInput gdiInput;
  Gdiplus::GdiplusStartup(&st.gdiplusToken, &gdiInput, nullptr);
  st.wmTaskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");

  WNDCLASSW wc{};
  wc.lpfnWndProc = mainWndProc;
  wc.hInstance = hInst;
  wc.lpszClassName = L"VitrineTrayMsgWnd";
  RegisterClassW(&wc);

  st.hMainWnd = CreateWindowW(L"VitrineTrayMsgWnd", L"Vitrine Tray", 0, 0, 0, 0, 0, nullptr, nullptr, hInst, nullptr);
  // Use up the launcher's STARTUPINFO show state on the hidden message window, so it can never
  // hide the first prompt this process shows.
  if (st.hMainWnd) ShowWindow(st.hMainWnd, SW_HIDE);
  WIN32_FILE_ATTRIBUTE_DATA fad{};
  if (GetFileAttributesExW(joinPath(selfDir, L"companion-config.json").c_str(), GetFileExInfoStandard, &fad)) {
    st.cfgMtime = fad.ftLastWriteTime;
    st.cfgSize = fad.nFileSizeLow;
  }
  applyTrayConfig(true);
  SetTimer(st.hMainWnd, ID_TRAY_TIMER, 1500, nullptr);

  MSG msg{};
  while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
    if (st.hChatWnd && IsWindow(st.hChatWnd) && IsDialogMessageW(st.hChatWnd, &msg)) {
      continue;
    }
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }

  st.iconCancel.cancel();
  if (st.hIconThread) {
    WaitForSingleObject(st.hIconThread, 5000);
    CloseHandle(st.hIconThread);
    st.hIconThread = nullptr;
  }
  for (TrayBgJob* job : st.bgJobs) {
    if (!job) continue;
    job->cancelCtx.cancel();
    if (job->hThread) {
      WaitForSingleObject(job->hThread, 3000);
      CloseHandle(job->hThread);
    }
    job->release();
  }
  st.bgJobs.clear();
  if (st.currentIcon) DestroyIcon(st.currentIcon);
  if (st.gdiplusToken) Gdiplus::GdiplusShutdown(st.gdiplusToken);
  if (hMutex) CloseHandle(hMutex);
  g_tray = nullptr;
  return 0;
}

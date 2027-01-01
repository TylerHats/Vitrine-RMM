// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include <windows.h>
#include <commctrl.h>
#include <sddl.h>
#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <string>
#include <vector>

#ifndef LVS_EX_DOUBLEBUFFER
#define LVS_EX_DOUBLEBUFFER 0x00010000
#endif

namespace vitrine_ghost_apps {

inline const wchar_t* kGhostDeskFull = L"WinSta0\\VitrineGhost";
inline const wchar_t* kGhostDeskShort = L"VitrineGhost";
inline const wchar_t* kGhostAnchorMutex = L"Local\\VitrineGhostAnchorMutex";
inline const wchar_t* kGhostClearEvent = L"Local\\VitrineGhostClearEvent";

inline std::wstring getSysDir() {
  wchar_t buf[MAX_PATH]{};
  UINT n = GetSystemDirectoryW(buf, MAX_PATH);
  return (n > 0 && n < MAX_PATH) ? std::wstring(buf, n) : L"C:\\Windows\\System32";
}

inline std::wstring getWinDir() {
  wchar_t buf[MAX_PATH]{};
  UINT n = GetWindowsDirectoryW(buf, MAX_PATH);
  return (n > 0 && n < MAX_PATH) ? std::wstring(buf, n) : L"C:\\Windows";
}

inline bool launchOnGhostDesktop(const std::wstring& cmdLine, const std::wstring& workDir = L"", bool noWindow = false) {
  std::vector<wchar_t> buf(cmdLine.begin(), cmdLine.end());
  buf.push_back(L'\0');
  std::wstring dir = workDir.empty() ? getSysDir() : workDir;
  STARTUPINFOW si{};
  si.cb = sizeof(si);
  si.lpDesktop = const_cast<LPWSTR>(kGhostDeskFull);
  si.dwFlags = STARTF_USESHOWWINDOW;
  si.wShowWindow = noWindow ? SW_HIDE : SW_SHOWNORMAL;
  PROCESS_INFORMATION pi{};
  DWORD flags = (noWindow ? CREATE_NO_WINDOW : CREATE_NEW_CONSOLE) | CREATE_NEW_PROCESS_GROUP;
  BOOL ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, flags | CREATE_BREAKAWAY_FROM_JOB, nullptr, dir.c_str(), &si, &pi);
  if (!ok && GetLastError() == ERROR_ACCESS_DENIED) {
    ok = CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, flags, nullptr, dir.c_str(), &si, &pi);
  }
  if (ok) {
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
  }
  return false;
}

inline void ensureGhostAnchorRunning(const std::wstring& selfExePath) {
  HANDLE hTest = OpenMutexW(SYNCHRONIZE, FALSE, kGhostAnchorMutex);
  if (hTest) {
    CloseHandle(hTest);
    return;
  }
  std::wstring cmd = L"\"" + selfExePath + L"\" --ghost-anchor";
  if (launchOnGhostDesktop(cmd, L"", true)) {
    for (int i = 0; i < 25; ++i) {
      HANDLE hWait = OpenMutexW(SYNCHRONIZE, FALSE, kGhostAnchorMutex);
      if (hWait) {
        CloseHandle(hWait);
        return;
      }
      Sleep(20);
    }
  }
}

inline void signalGhostClearEvent() {
  HANDLE hEv = OpenEventW(EVENT_MODIFY_STATE, FALSE, kGhostClearEvent);
  if (hEv) {
    SetEvent(hEv);
    CloseHandle(hEv);
  }
}

inline int runGhostAnchor() {
  PSECURITY_DESCRIPTOR pSd = nullptr;
  SECURITY_ATTRIBUTES sa{};
  LPSECURITY_ATTRIBUTES pSa = nullptr;
  if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
          L"D:(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &pSd, nullptr) && pSd) {
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = pSd;
    sa.bInheritHandle = FALSE;
    pSa = &sa;
  }

  HANDLE hMutex = CreateMutexW(pSa, TRUE, kGhostAnchorMutex);
  if (!hMutex || GetLastError() == ERROR_ALREADY_EXISTS) {
    if (hMutex) CloseHandle(hMutex);
    if (pSd) LocalFree(pSd);
    return 0;
  }
  HDESK hDesk = OpenDesktopW(kGhostDeskShort, 0, FALSE, GENERIC_ALL);
  if (!hDesk) {
    hDesk = CreateDesktopW(kGhostDeskShort, nullptr, nullptr, 0, GENERIC_ALL, nullptr);
  }
  if (hDesk) {
    SetThreadDesktop(hDesk);
  }
  HANDLE hClear = CreateEventW(pSa, TRUE, FALSE, kGhostClearEvent);
  if (pSd) LocalFree(pSd);
  if (hClear) {
    ResetEvent(hClear);
    WaitForSingleObject(hClear, INFINITE);
    CloseHandle(hClear);
  }
  if (hDesk) {
    CloseDesktop(hDesk);
  }
  ReleaseMutex(hMutex);
  CloseHandle(hMutex);
  return 0;
}

// ---------- Classic Win32 Ghost File Explorer ----------

struct ExplorerState {
  HWND hwnd = nullptr;
  HWND hDrive = nullptr;
  HWND hPath = nullptr;
  HWND hGo = nullptr;
  HWND hUp = nullptr;
  HWND hRefresh = nullptr;
  HWND hNewDir = nullptr;
  HWND hCmd = nullptr;
  HWND hList = nullptr;
  HWND hStatus = nullptr;
  HFONT hFont = nullptr;
  std::wstring currentDir = L"C:\\";
  std::vector<std::wstring> itemNames;
  std::vector<bool> itemIsDir;
};

static std::wstring toLowerW(std::wstring s) {
  std::transform(s.begin(), s.end(), s.begin(), [](wchar_t ch) { return static_cast<wchar_t>(towlower(ch)); });
  return s;
}

static std::wstring uintToWStr(unsigned long long v) {
  if (v == 0) return L"0";
  wchar_t buf[32]{};
  int pos = 31;
  while (v > 0 && pos >= 0) {
    buf[pos--] = static_cast<wchar_t>(L'0' + (v % 10));
    v /= 10;
  }
  return std::wstring(buf + pos + 1, 31 - pos);
}

inline bool hasGhostAnchorInSession(DWORD sessionId) {
  std::wstring name = L"Session\\" + uintToWStr(sessionId) + L"\\VitrineGhostAnchorMutex";
  HANDLE hMutex = OpenMutexW(SYNCHRONIZE, FALSE, name.c_str());
  if (hMutex) {
    CloseHandle(hMutex);
    return true;
  }
  return false;
}

static std::wstring intToWStr(long long v) {
  if (v < 0) return L"-" + uintToWStr(static_cast<unsigned long long>(-(v + 1)) + 1ULL);
  return uintToWStr(static_cast<unsigned long long>(v));
}

static std::wstring pad2W(unsigned int v) {
  return (v < 10 ? L"0" : L"") + uintToWStr(v);
}

static std::wstring formatDecimal1W(double val) {
  long long tenths = static_cast<long long>(val * 10.0 + 0.5);
  return intToWStr(tenths / 10) + L"." + intToWStr(tenths % 10);
}

static std::wstring formatDecimal2W(double val) {
  long long hundredths = static_cast<long long>(val * 100.0 + 0.5);
  long long frac = hundredths % 100;
  return intToWStr(hundredths / 100) + L"." + (frac < 10 ? L"0" : L"") + intToWStr(frac);
}

static std::wstring formatSize(ULONGLONG bytes) {
  if (bytes >= 1024ULL * 1024ULL * 1024ULL) {
    return formatDecimal2W(static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0)) + L" GB";
  } else if (bytes >= 1024ULL * 1024ULL) {
    return formatDecimal1W(static_cast<double>(bytes) / (1024.0 * 1024.0)) + L" MB";
  } else if (bytes >= 1024ULL) {
    return formatDecimal1W(static_cast<double>(bytes) / 1024.0) + L" KB";
  }
  return uintToWStr(bytes) + L" B";
}

static std::wstring formatFileTime(const FILETIME& ft) {
  FILETIME local{};
  SYSTEMTIME st{};
  if (!FileTimeToLocalFileTime(&ft, &local) || !FileTimeToSystemTime(&local, &st)) return L"";
  return uintToWStr(st.wYear) + L"-" + pad2W(st.wMonth) + L"-" + pad2W(st.wDay) +
         L" " + pad2W(st.wHour) + L":" + pad2W(st.wMinute);
}

static std::wstring normalizeDirPath(std::wstring p) {
  while (!p.empty() && (p.front() == L' ' || p.front() == L'\t' || p.front() == L'"')) p.erase(p.begin());
  while (!p.empty() && (p.back() == L' ' || p.back() == L'\t' || p.back() == L'"')) p.pop_back();
  if (p.empty()) return L"C:\\";
  std::replace(p.begin(), p.end(), L'/', L'\\');
  if (p.size() == 2 && p[1] == L':') p.push_back(L'\\');
  if (p.size() > 3 && p.back() == L'\\') p.pop_back();
  return p;
}

static void populateExplorerDrives(ExplorerState* st) {
  if (!st->hDrive) return;
  SendMessageW(st->hDrive, CB_RESETCONTENT, 0, 0);
  DWORD mask = GetLogicalDrives();
  int selectIdx = 0;
  int idx = 0;
  for (int i = 0; i < 26; ++i) {
    if ((mask & (1u << i)) == 0) continue;
    wchar_t drv[4]{static_cast<wchar_t>(L'A' + i), L':', L'\\', 0};
    SendMessageW(st->hDrive, CB_ADDSTRING, 0, reinterpret_cast<LPARAM>(drv));
    if (towupper(st->currentDir[0]) == static_cast<wchar_t>(L'A' + i)) selectIdx = idx;
    idx++;
  }
  SendMessageW(st->hDrive, CB_SETCURSEL, selectIdx, 0);
}

static void refreshExplorerList(ExplorerState* st, const std::wstring& targetDir) {
  std::wstring dir = normalizeDirPath(targetDir);
  DWORD attrs = GetFileAttributesW(dir.c_str());
  if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
    SetWindowTextW(st->hStatus, (L"Path not accessible: " + dir).c_str());
    return;
  }
  st->currentDir = dir;
  SetWindowTextW(st->hPath, dir.c_str());
  SendMessageW(st->hList, WM_SETREDRAW, FALSE, 0);
  SendMessageW(st->hList, LVM_DELETEALLITEMS, 0, 0);
  st->itemNames.clear();
  st->itemIsDir.clear();

  std::wstring pattern = dir;
  if (!pattern.empty() && pattern.back() != L'\\') pattern.push_back(L'\\');
  pattern.push_back(L'*');

  struct Entry {
    std::wstring name;
    bool isDir;
    ULONGLONG size;
    FILETIME mtime;
  };
  std::vector<Entry> entries;
  WIN32_FIND_DATAW fd{};
  HANDLE hFind = FindFirstFileW(pattern.c_str(), &fd);
  if (hFind != INVALID_HANDLE_VALUE) {
    do {
      std::wstring name = fd.cFileName;
      if (name == L"." || name == L"..") continue;
      bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
      ULONGLONG sz = (static_cast<ULONGLONG>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
      entries.push_back({name, isDir, sz, fd.ftLastWriteTime});
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);
  }
  std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) {
    if (a.isDir != b.isDir) return a.isDir;
    return toLowerW(a.name) < toLowerW(b.name);
  });

  int row = 0;
  for (const auto& e : entries) {
    st->itemNames.push_back(e.name);
    st->itemIsDir.push_back(e.isDir);
    std::wstring displayName = e.isDir ? (L"[DIR] " + e.name) : e.name;
    LVITEMW item{};
    item.mask = LVIF_TEXT;
    item.iItem = row;
    item.iSubItem = 0;
    item.pszText = const_cast<LPWSTR>(displayName.c_str());
    SendMessageW(st->hList, LVM_INSERTITEMW, 0, reinterpret_cast<LPARAM>(&item));

    std::wstring typeLabel = e.isDir ? L"Folder" : L"File";
    if (!e.isDir) {
      size_t dot = e.name.rfind(L'.');
      if (dot != std::wstring::npos && dot + 1 < e.name.size()) {
        typeLabel = e.name.substr(dot + 1) + L" File";
      }
    }
    LVITEMW sub1{};
    sub1.iSubItem = 1;
    sub1.pszText = const_cast<LPWSTR>(typeLabel.c_str());
    SendMessageW(st->hList, LVM_SETITEMTEXTW, row, reinterpret_cast<LPARAM>(&sub1));

    std::wstring szText = e.isDir ? L"" : formatSize(e.size);
    LVITEMW sub2{};
    sub2.iSubItem = 2;
    sub2.pszText = const_cast<LPWSTR>(szText.c_str());
    SendMessageW(st->hList, LVM_SETITEMTEXTW, row, reinterpret_cast<LPARAM>(&sub2));

    std::wstring modText = formatFileTime(e.mtime);
    LVITEMW sub3{};
    sub3.iSubItem = 3;
    sub3.pszText = const_cast<LPWSTR>(modText.c_str());
    SendMessageW(st->hList, LVM_SETITEMTEXTW, row, reinterpret_cast<LPARAM>(&sub3));
    row++;
  }
  SendMessageW(st->hList, WM_SETREDRAW, TRUE, 0);
  InvalidateRect(st->hList, nullptr, FALSE);
  std::wstring statusText = intToWStr(row) + L" item(s)  \x2014  " + dir;
  SetWindowTextW(st->hStatus, statusText.c_str());
}

static void openExplorerItem(ExplorerState* st, int idx) {
  if (idx < 0 || static_cast<size_t>(idx) >= st->itemNames.size()) return;
  std::wstring full = st->currentDir;
  if (!full.empty() && full.back() != L'\\') full.push_back(L'\\');
  full += st->itemNames[idx];
  if (st->itemIsDir[idx]) {
    refreshExplorerList(st, full);
    return;
  }
  std::wstring low = toLowerW(full);
  std::wstring sys = getSysDir();
  if (low.size() > 4 && low.compare(low.size() - 4, 4, L".exe") == 0) {
    launchOnGhostDesktop(L"\"" + full + L"\"", st->currentDir);
  } else if (low.size() > 4 && low.compare(low.size() - 4, 4, L".msc") == 0) {
    launchOnGhostDesktop(L"\"" + sys + L"\\mmc.exe\" \"" + full + L"\"", st->currentDir);
  } else if (low.size() > 4 && low.compare(low.size() - 4, 4, L".cpl") == 0) {
    launchOnGhostDesktop(L"\"" + sys + L"\\rundll32.exe\" \"" + sys + L"\\shell32.dll\",Control_RunDLL \"" + full + L"\"", st->currentDir);
  } else if (low.size() > 4 && (low.compare(low.size() - 4, 4, L".txt") == 0 || low.compare(low.size() - 4, 4, L".log") == 0 || low.compare(low.size() - 4, 4, L".ini") == 0 || low.compare(low.size() - 4, 4, L".xml") == 0 || low.compare(low.size() - 5, 5, L".json") == 0)) {
    launchOnGhostDesktop(L"\"" + sys + L"\\notepad.exe\" \"" + full + L"\"", st->currentDir);
  } else if (low.size() > 4 && (low.compare(low.size() - 4, 4, L".bat") == 0 || low.compare(low.size() - 4, 4, L".cmd") == 0)) {
    launchOnGhostDesktop(L"\"" + sys + L"\\conhost.exe\" \"" + sys + L"\\cmd.exe\" /k \"" + full + L"\"", st->currentDir);
  } else {
    launchOnGhostDesktop(L"\"" + sys + L"\\notepad.exe\" \"" + full + L"\"", st->currentDir);
  }
}

static void layoutExplorer(ExplorerState* st, int w, int h) {
  int pad = 6;
  int topH = 26;
  int x = pad;
  MoveWindow(st->hDrive, x, pad, 62, 160, TRUE); x += 68;
  MoveWindow(st->hUp, x, pad, 38, topH, TRUE); x += 42;
  MoveWindow(st->hRefresh, x, pad, 64, topH, TRUE); x += 68;
  int rightBtnsW = 54 + 4 + 86 + 4 + 78;
  int pathW = std::max(80, w - x - rightBtnsW - pad * 2);
  MoveWindow(st->hPath, x, pad, pathW, topH, TRUE); x += pathW + 4;
  MoveWindow(st->hGo, x, pad, 54, topH, TRUE); x += 58;
  MoveWindow(st->hNewDir, x, pad, 86, topH, TRUE); x += 90;
  MoveWindow(st->hCmd, x, pad, 78, topH, TRUE);

  int statusH = 22;
  int listY = pad + topH + pad;
  int listH = std::max(60, h - listY - statusH - pad);
  MoveWindow(st->hList, pad, listY, std::max(100, w - pad * 2), listH, TRUE);
  MoveWindow(st->hStatus, pad, listY + listH + 2, std::max(100, w - pad * 2), statusH, TRUE);
}

static LRESULT CALLBACK ghostExplorerWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
  auto* st = reinterpret_cast<ExplorerState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
  switch (msg) {
    case WM_SIZE:
      if (st) layoutExplorer(st, LOWORD(lParam), HIWORD(lParam));
      return 0;
    case WM_COMMAND:
      if (st) {
        int id = LOWORD(wParam);
        int code = HIWORD(wParam);
        if (id == 101 && code == CBN_SELCHANGE) {
          int sel = static_cast<int>(SendMessageW(st->hDrive, CB_GETCURSEL, 0, 0));
          wchar_t drv[16]{};
          if (sel >= 0 && SendMessageW(st->hDrive, CB_GETLBTEXT, sel, reinterpret_cast<LPARAM>(drv)) > 0) {
            refreshExplorerList(st, drv);
          }
        } else if (id == 102) { // Go
          wchar_t pbuf[1024]{};
          GetWindowTextW(st->hPath, pbuf, 1023);
          refreshExplorerList(st, pbuf);
        } else if (id == 103) { // Up
          std::wstring d = normalizeDirPath(st->currentDir);
          size_t pos = d.rfind(L'\\');
          if (pos != std::wstring::npos && pos >= 2) {
            refreshExplorerList(st, pos == 2 ? d.substr(0, 3) : d.substr(0, pos));
          }
        } else if (id == 104) { // Refresh
          refreshExplorerList(st, st->currentDir);
        } else if (id == 105) { // New Folder
          std::wstring base = st->currentDir;
          if (!base.empty() && base.back() != L'\\') base.push_back(L'\\');
          for (int i = 1; i < 100; ++i) {
            std::wstring cand = base + (i == 1 ? L"New Folder" : (L"New Folder (" + intToWStr(i) + L")"));
            if (CreateDirectoryW(cand.c_str(), nullptr)) {
              refreshExplorerList(st, st->currentDir);
              break;
            }
          }
        } else if (id == 106) { // CMD Here
          std::wstring sys = getSysDir();
          launchOnGhostDesktop(L"\"" + sys + L"\\conhost.exe\" \"" + sys + L"\\cmd.exe\"", st->currentDir);
        }
      }
      return 0;
    case WM_NOTIFY:
      if (st) {
        auto* nm = reinterpret_cast<NMHDR*>(lParam);
        if (nm && nm->idFrom == 200 && nm->code == NM_DBLCLK) {
          auto* act = reinterpret_cast<NMITEMACTIVATE*>(lParam);
          if (act && act->iItem >= 0) openExplorerItem(st, act->iItem);
        }
      }
      return 0;
    case WM_DESTROY:
      PostQuitMessage(0);
      return 0;
    default:
      return DefWindowProcW(hwnd, msg, wParam, lParam);
  }
}

inline int runGhostFileExplorer(const std::wstring& startDir = L"C:\\") {
  HDESK hDesk = OpenDesktopW(kGhostDeskShort, 0, FALSE, GENERIC_ALL);
  if (hDesk) SetThreadDesktop(hDesk);
  INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES};
  InitCommonControlsEx(&icc);

  ExplorerState st;
  st.currentDir = normalizeDirPath(startDir);
  st.hFont = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                         OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                         DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

  WNDCLASSW wc{};
  wc.lpfnWndProc = ghostExplorerWndProc;
  wc.hInstance = GetModuleHandleW(nullptr);
  wc.lpszClassName = L"VitrineGhostExplorerWnd";
  wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
  RegisterClassW(&wc);

  HWND hwnd = CreateWindowExW(
      0, wc.lpszClassName, L"Vitrine Ghost File Explorer",
      WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS | WS_VISIBLE,
      120, 90, 920, 560, nullptr, nullptr, wc.hInstance, nullptr);
  if (!hwnd) {
    if (st.hFont) DeleteObject(st.hFont);
    if (hDesk) CloseDesktop(hDesk);
    return 1;
  }
  st.hwnd = hwnd;
  SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(&st));

  st.hDrive = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | CBS_DROPDOWNLIST, 0, 0, 62, 160, hwnd, reinterpret_cast<HMENU>(101), wc.hInstance, nullptr);
  st.hUp = CreateWindowExW(0, L"BUTTON", L"Up", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0, 0, 38, 26, hwnd, reinterpret_cast<HMENU>(103), wc.hInstance, nullptr);
  st.hRefresh = CreateWindowExW(0, L"BUTTON", L"Refresh", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0, 0, 64, 26, hwnd, reinterpret_cast<HMENU>(104), wc.hInstance, nullptr);
  st.hPath = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | ES_AUTOHSCROLL, 0, 0, 300, 26, hwnd, reinterpret_cast<HMENU>(107), wc.hInstance, nullptr);
  st.hGo = CreateWindowExW(0, L"BUTTON", L"Go", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | BS_DEFPUSHBUTTON, 0, 0, 54, 26, hwnd, reinterpret_cast<HMENU>(102), wc.hInstance, nullptr);
  st.hNewDir = CreateWindowExW(0, L"BUTTON", L"New Folder", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0, 0, 86, 26, hwnd, reinterpret_cast<HMENU>(105), wc.hInstance, nullptr);
  st.hCmd = CreateWindowExW(0, L"BUTTON", L"CMD Here", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 0, 0, 78, 26, hwnd, reinterpret_cast<HMENU>(106), wc.hInstance, nullptr);
  st.hList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS, 0, 0, 600, 400, hwnd, reinterpret_cast<HMENU>(200), wc.hInstance, nullptr);
  st.hStatus = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFTNOWORDWRAP, 0, 0, 600, 22, hwnd, nullptr, wc.hInstance, nullptr);

  SendMessageW(st.hList, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
  HWND ctrls[] = {st.hDrive, st.hUp, st.hRefresh, st.hPath, st.hGo, st.hNewDir, st.hCmd, st.hList, st.hStatus};
  for (HWND c : ctrls) {
    if (st.hFont) SendMessageW(c, WM_SETFONT, reinterpret_cast<WPARAM>(st.hFont), TRUE);
  }

  LVCOLUMNW col{};
  col.mask = LVCF_TEXT | LVCF_WIDTH;
  col.cx = 420; col.pszText = const_cast<LPWSTR>(L"Name"); SendMessageW(st.hList, LVM_INSERTCOLUMNW, 0, reinterpret_cast<LPARAM>(&col));
  col.cx = 120; col.pszText = const_cast<LPWSTR>(L"Type"); SendMessageW(st.hList, LVM_INSERTCOLUMNW, 1, reinterpret_cast<LPARAM>(&col));
  col.cx = 110; col.pszText = const_cast<LPWSTR>(L"Size"); SendMessageW(st.hList, LVM_INSERTCOLUMNW, 2, reinterpret_cast<LPARAM>(&col));
  col.cx = 150; col.pszText = const_cast<LPWSTR>(L"Modified"); SendMessageW(st.hList, LVM_INSERTCOLUMNW, 3, reinterpret_cast<LPARAM>(&col));

  RECT rc{};
  GetClientRect(hwnd, &rc);
  layoutExplorer(&st, rc.right, rc.bottom);
  populateExplorerDrives(&st);
  refreshExplorerList(&st, st.currentDir);

  MSG msg{};
  while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
    if (msg.message == WM_KEYDOWN && msg.wParam == VK_RETURN && msg.hwnd == st.hPath) {
      SendMessageW(hwnd, WM_COMMAND, 102, 0);
      continue;
    }
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }
  if (st.hFont) DeleteObject(st.hFont);
  if (hDesk) CloseDesktop(hDesk);
  return 0;
}

// ---------- Classic Win32 Ghost Control Panel ----------

struct CplEntry {
  const wchar_t* name;
  const wchar_t* category;
  const wchar_t* desc;
  const wchar_t* kind; // L"cpl", L"msc", L"exe"
  const wchar_t* target;
};

static const CplEntry kCplEntries[] = {
  {L"Programs and Features", L"Programs", L"Uninstall or change installed software (appwiz.cpl)", L"cpl", L"appwiz.cpl"},
  {L"Network Connections", L"Network", L"Manage adapters, IPv4/IPv6 & VPNs (ncpa.cpl)", L"cpl", L"ncpa.cpl"},
  {L"System Properties", L"System", L"Hostname, domain, environment & remote settings (sysdm.cpl)", L"cpl", L"sysdm.cpl"},
  {L"Windows Defender Firewall", L"Security", L"Configure inbound/outbound firewall rules (firewall.cpl)", L"cpl", L"firewall.cpl"},
  {L"Power Options", L"System", L"Power plans & sleep settings (powercfg.cpl)", L"cpl", L"powercfg.cpl"},
  {L"Date and Time", L"Clock", L"Time zone & NTP clock settings (timedate.cpl)", L"cpl", L"timedate.cpl"},
  {L"Internet Options", L"Network", L"Proxy, TLS & zone settings (inetcpl.cpl)", L"cpl", L"inetcpl.cpl"},
  {L"Sound", L"Hardware", L"Playback & recording audio devices (mmsys.cpl)", L"cpl", L"mmsys.cpl"},
  {L"Region", L"Clock", L"Locale, date & number formatting (intl.cpl)", L"cpl", L"intl.cpl"},
  {L"Mouse Properties", L"Hardware", L"Pointer speed & buttons (main.cpl)", L"cpl", L"main.cpl"},
  {L"Device Manager", L"Admin Tools", L"Hardware drivers & PnP devices (devmgmt.msc)", L"msc", L"devmgmt.msc"},
  {L"Disk Management", L"Admin Tools", L"Volumes, partitions & disk initialization (diskmgmt.msc)", L"msc", L"diskmgmt.msc"},
  {L"Computer Management", L"Admin Tools", L"Unified system management console (compmgmt.msc)", L"msc", L"compmgmt.msc"},
  {L"Services", L"Admin Tools", L"Start, stop & configure Windows services (services.msc)", L"msc", L"services.msc"},
  {L"Event Viewer", L"Admin Tools", L"Inspect System & Application event logs (eventvwr.msc)", L"msc", L"eventvwr.msc"},
  {L"Task Scheduler", L"Admin Tools", L"Manage scheduled background tasks (taskschd.msc)", L"msc", L"taskschd.msc"},
  {L"Local Users and Groups", L"Admin Tools", L"Manage local accounts & Administrators (lusrmgr.msc)", L"msc", L"lusrmgr.msc"},
  {L"Registry Editor", L"Admin Tools", L"Inspect and edit Windows registry (regedit.exe)", L"exe", L"regedit.exe"}
};

struct CplState {
  HWND hList = nullptr;
  HWND hHint = nullptr;
  HFONT hFont = nullptr;
};

static void launchCplEntry(int idx) {
  int count = static_cast<int>(sizeof(kCplEntries) / sizeof(kCplEntries[0]));
  if (idx < 0 || idx >= count) return;
  const CplEntry& e = kCplEntries[idx];
  std::wstring sys = getSysDir();
  if (wcscmp(e.kind, L"cpl") == 0) {
    launchOnGhostDesktop(L"\"" + sys + L"\\rundll32.exe\" \"" + sys + L"\\shell32.dll\",Control_RunDLL \"" + sys + L"\\" + e.target + L"\"");
  } else if (wcscmp(e.kind, L"msc") == 0) {
    launchOnGhostDesktop(L"\"" + sys + L"\\mmc.exe\" \"" + sys + L"\\" + e.target + L"\"");
  } else {
    launchOnGhostDesktop(L"\"" + getWinDir() + L"\\" + e.target + L"\"");
  }
}

static LRESULT CALLBACK ghostCplWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
  auto* st = reinterpret_cast<CplState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
  switch (msg) {
    case WM_SIZE:
      if (st) {
        int w = LOWORD(lParam);
        int h = HIWORD(lParam);
        MoveWindow(st->hHint, 8, 8, std::max(100, w - 16), 22, TRUE);
        MoveWindow(st->hList, 8, 34, std::max(100, w - 16), std::max(80, h - 42), TRUE);
      }
      return 0;
    case WM_NOTIFY:
      if (st) {
        auto* nm = reinterpret_cast<NMHDR*>(lParam);
        if (nm && nm->idFrom == 300 && nm->code == NM_DBLCLK) {
          auto* act = reinterpret_cast<NMITEMACTIVATE*>(lParam);
          if (act && act->iItem >= 0) launchCplEntry(act->iItem);
        }
      }
      return 0;
    case WM_DESTROY:
      PostQuitMessage(0);
      return 0;
    default:
      return DefWindowProcW(hwnd, msg, wParam, lParam);
  }
}

inline int runGhostControlPanel() {
  HDESK hDesk = OpenDesktopW(kGhostDeskShort, 0, FALSE, GENERIC_ALL);
  if (hDesk) SetThreadDesktop(hDesk);
  INITCOMMONCONTROLSEX icc{sizeof(icc), ICC_LISTVIEW_CLASSES};
  InitCommonControlsEx(&icc);

  CplState st;
  st.hFont = CreateFontW(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                         OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                         DEFAULT_PITCH | FF_SWISS, L"Segoe UI");

  WNDCLASSW wc{};
  wc.lpfnWndProc = ghostCplWndProc;
  wc.hInstance = GetModuleHandleW(nullptr);
  wc.lpszClassName = L"VitrineGhostControlPanelWnd";
  wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
  wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_BTNFACE + 1);
  RegisterClassW(&wc);

  HWND hwnd = CreateWindowExW(
      0, wc.lpszClassName, L"Control Panel (Ghost Session)",
      WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN | WS_CLIPSIBLINGS | WS_VISIBLE,
      160, 120, 760, 480, nullptr, nullptr, wc.hInstance, nullptr);
  if (!hwnd) {
    if (st.hFont) DeleteObject(st.hFont);
    if (hDesk) CloseDesktop(hDesk);
    return 1;
  }
  SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(&st));
  st.hHint = CreateWindowExW(0, L"STATIC", L"Double-click an applet to open it inside this isolated Ghost session:", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 8, 8, 740, 22, hwnd, nullptr, wc.hInstance, nullptr);
  st.hList = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS, 8, 34, 740, 400, hwnd, reinterpret_cast<HMENU>(300), wc.hInstance, nullptr);
  SendMessageW(st.hList, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
  if (st.hFont) {
    SendMessageW(st.hHint, WM_SETFONT, reinterpret_cast<WPARAM>(st.hFont), TRUE);
    SendMessageW(st.hList, WM_SETFONT, reinterpret_cast<WPARAM>(st.hFont), TRUE);
  }

  LVCOLUMNW col{};
  col.mask = LVCF_TEXT | LVCF_WIDTH;
  col.cx = 210; col.pszText = const_cast<LPWSTR>(L"Applet"); SendMessageW(st.hList, LVM_INSERTCOLUMNW, 0, reinterpret_cast<LPARAM>(&col));
  col.cx = 100; col.pszText = const_cast<LPWSTR>(L"Category"); SendMessageW(st.hList, LVM_INSERTCOLUMNW, 1, reinterpret_cast<LPARAM>(&col));
  col.cx = 400; col.pszText = const_cast<LPWSTR>(L"Description"); SendMessageW(st.hList, LVM_INSERTCOLUMNW, 2, reinterpret_cast<LPARAM>(&col));

  int count = static_cast<int>(sizeof(kCplEntries) / sizeof(kCplEntries[0]));
  SendMessageW(st.hList, WM_SETREDRAW, FALSE, 0);
  for (int i = 0; i < count; ++i) {
    LVITEMW item{};
    item.mask = LVIF_TEXT;
    item.iItem = i;
    item.pszText = const_cast<LPWSTR>(kCplEntries[i].name);
    SendMessageW(st.hList, LVM_INSERTITEMW, 0, reinterpret_cast<LPARAM>(&item));
    LVITEMW sub1{}; sub1.iSubItem = 1; sub1.pszText = const_cast<LPWSTR>(kCplEntries[i].category);
    SendMessageW(st.hList, LVM_SETITEMTEXTW, i, reinterpret_cast<LPARAM>(&sub1));
    LVITEMW sub2{}; sub2.iSubItem = 2; sub2.pszText = const_cast<LPWSTR>(kCplEntries[i].desc);
    SendMessageW(st.hList, LVM_SETITEMTEXTW, i, reinterpret_cast<LPARAM>(&sub2));
  }
  SendMessageW(st.hList, WM_SETREDRAW, TRUE, 0);
  InvalidateRect(st.hList, nullptr, FALSE);

  MSG msg{};
  while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
    TranslateMessage(&msg);
    DispatchMessageW(&msg);
  }
  if (st.hFont) DeleteObject(st.hFont);
  if (hDesk) CloseDesktop(hDesk);
  return 0;
}

} // namespace vitrine_ghost_apps

#pragma once

#include "posix_common.hpp"
#include "posix_jpeg.hpp"

#include <atomic>
#include <chrono>
#include <dirent.h>
#include <mutex>
#include <signal.h>
#include <sys/wait.h>
#include <thread>

namespace vitrine_posix {

struct VitrineXImage;

struct VitrineXImageFuncs {
  void* create_image;
  int (*destroy_image)(VitrineXImage*);
  unsigned long (*get_pixel)(VitrineXImage*, int, int);
  int (*put_pixel)(VitrineXImage*, int, int, unsigned long);
  VitrineXImage* (*sub_image)(VitrineXImage*, int, int, unsigned int, unsigned int);
  int (*add_pixel)(VitrineXImage*, long);
};

struct VitrineXImage {
  int width;
  int height;
  int xoffset;
  int format;
  char* data;
  int byte_order;
  int bitmap_unit;
  int bitmap_bit_order;
  int bitmap_pad;
  int depth;
  int bytes_per_line;
  int bits_per_pixel;
  unsigned long red_mask;
  unsigned long green_mask;
  unsigned long blue_mask;
  void* obdata;
  VitrineXImageFuncs f;
};

class PosixMediaManager {
 public:
  WsClient* wsPtr = nullptr;
  std::thread worker;
  std::atomic<bool> stopReq{false};
  std::mutex queueMtx;

  std::string sessionId;
  std::string mode = "interactive";
  int targetFps = 8;
  int maxWidth = 1280;
  int quality = 65;

  pid_t xvfbPid = -1;
  pid_t wmPid = -1;
  std::string ghostDisplay;
  std::vector<pid_t> ghostChildPids;
  bool pendingInitialGhostApp = false;
  std::vector<std::string> pendingLaunches;

  struct InboundEv {
    std::string kind;
    int x = 0;
    int y = 0;
    std::string button;
    int deltaY = 0;
    std::string key;
    int keyCode = 0;
    std::string text;
  };
  std::vector<InboundEv> inputEvents;

  ~PosixMediaManager() {
    stop();
  }

  void sendStatus(const std::string& sid, const std::string& state, const std::string& detail, const std::string& ghostDisp = "") {
    if (!wsPtr || !wsPtr->connected) return;
    std::string j = "{\"type\":\"media_status\",\"sessionId\":\"" + jsonEscape(sid) +
        "\",\"state\":\"" + jsonEscape(state) + "\",\"detail\":\"" + jsonEscape(detail) + "\"";
    if (!ghostDisp.empty()) j += ",\"ghostDesktop\":\"" + jsonEscape(ghostDisp) + "\"";
    j += "}";
    wsPtr->sendText(j);
  }

  void start(WsClient* ws, const JsonVal& msg) {
    stop();
    wsPtr = ws;
    sessionId = msg.getStr("sessionId");
    if (sessionId.empty()) return;

    mode = msg.getStr("mode", "interactive");
    targetFps = static_cast<int>(std::max<int64_t>(2, std::min<int64_t>(15, msg.getInt("fps", 8))));
    maxWidth = static_cast<int>(std::max<int64_t>(640, std::min<int64_t>(1920, msg.getInt("maxWidth", 1280))));
    quality = static_cast<int>(std::max<int64_t>(30, std::min<int64_t>(90, msg.getInt("quality", 65))));

    {
      std::lock_guard<std::mutex> lk(queueMtx);
      inputEvents.clear();
      pendingLaunches.clear();
      pendingInitialGhostApp = (mode == "ghost");
    }

    stopReq = false;
    worker = std::thread(&PosixMediaManager::runLoop, this);
  }

  void stop() {
    stopReq = true;
    if (worker.joinable()) {
      worker.join();
    }
    cleanupGhostProcesses();
    sessionId.clear();
  }

  void handleControl(const JsonVal& msg, const std::string& mtype) {
    if (sessionId.empty()) return;
    if (mtype == "media_stop") {
      stop();
      return;
    }
    if (mtype == "ghost_launch") {
      std::string cmd = trimStr(msg.getStr("command"));
      if (cmd.empty()) cmd = trimStr(msg.getStr("app", "terminal"));
      std::lock_guard<std::mutex> lk(queueMtx);
      pendingLaunches.push_back(cmd);
      return;
    }
    if (mtype == "set_quality") {
      quality = static_cast<int>(std::max<int64_t>(30, std::min<int64_t>(90, msg.getInt("quality", quality))));
      targetFps = static_cast<int>(std::max<int64_t>(2, std::min<int64_t>(15, msg.getInt("fps", targetFps))));
      return;
    }
    if (mtype == "media_input") {
      InboundEv ev;
      ev.kind = msg.getStr("event");
      ev.x = static_cast<int>(msg.getInt("x", 0));
      ev.y = static_cast<int>(msg.getInt("y", 0));
      ev.button = msg.getStr("button", "left");
      ev.deltaY = static_cast<int>(msg.getInt("deltaY", 0));
      ev.key = msg.getStr("key");
      ev.keyCode = static_cast<int>(msg.getInt("keyCode", 0));
      ev.text = msg.getStr("text");
      std::lock_guard<std::mutex> lk(queueMtx);
      if (inputEvents.size() < 256) inputEvents.push_back(std::move(ev));
    }
  }

 private:
  static bool fileExists(const std::string& p) {
    struct stat st{};
    return ::stat(p.c_str(), &st) == 0;
  }

  static std::string findBinaryInPath(const std::vector<std::string>& names) {
    const char* pathEnv = ::getenv("PATH");
    std::string pStr = pathEnv ? pathEnv : "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
    for (const auto& name : names) {
      std::stringstream ss(pStr);
      std::string dir;
      while (std::getline(ss, dir, ':')) {
        if (dir.empty()) continue;
        std::string full = dir + "/" + name;
        if (::access(full.c_str(), X_OK) == 0) return full;
      }
    }
    return "";
  }

  static void terminateProcessGroup(pid_t pid, bool waitReap) {
    if (pid <= 0) return;
    ::kill(-pid, SIGTERM);
    ::kill(pid, SIGTERM);
    for (int i = 0; i < 8; ++i) {
      int st = 0;
      pid_t r = ::waitpid(pid, &st, WNOHANG);
      if (r == pid || r < 0) return;
      std::this_thread::sleep_for(std::chrono::milliseconds(40));
    }
    ::kill(-pid, SIGKILL);
    ::kill(pid, SIGKILL);
    if (waitReap) {
      int st = 0;
      ::waitpid(pid, &st, 0);
    } else {
      int st = 0;
      ::waitpid(pid, &st, WNOHANG);
    }
  }

  void cleanupGhostProcesses() {
    for (pid_t p : ghostChildPids) {
      terminateProcessGroup(p, false);
    }
    ghostChildPids.clear();
    if (wmPid > 0) {
      terminateProcessGroup(wmPid, false);
      wmPid = -1;
    }
    if (xvfbPid > 0) {
      terminateProcessGroup(xvfbPid, true);
      xvfbPid = -1;
    }
    if (!ghostDisplay.empty() && ghostDisplay[0] == ':') {
      std::string dispNum = ghostDisplay.substr(1);
      std::string sockPath = "/tmp/.X11-unix/X" + dispNum;
      std::string lockPath = "/tmp/.X" + dispNum + "-lock";
      ::unlink(sockPath.c_str());
      ::unlink(lockPath.c_str());
    }
    ghostDisplay.clear();
  }

  pid_t spawnOnDisplay(const std::string& disp, const std::string& cmdLine) {
    pid_t pid = ::fork();
    if (pid == 0) {
      ::setsid();
      if (!disp.empty()) {
        ::setenv("DISPLAY", disp.c_str(), 1);
        ::unsetenv("XAUTHORITY");
        ::unsetenv("WAYLAND_DISPLAY");
        ::unsetenv("DBUS_SESSION_BUS_ADDRESS");
        ::setenv("GDK_BACKEND", "x11", 1);
      }
      int nullFd = ::open("/dev/null", O_RDWR);
      if (nullFd >= 0) {
        ::dup2(nullFd, STDIN_FILENO);
        ::dup2(nullFd, STDOUT_FILENO);
        ::dup2(nullFd, STDERR_FILENO);
        if (nullFd > 2) ::close(nullFd);
      }
      ::execl("/bin/sh", "sh", "-c", cmdLine.c_str(), nullptr);
      ::_exit(127);
    }
    return pid;
  }

  void launchGhostApp(const std::string& disp, const std::string& appReq) {
    std::string cmd;
    std::string req = toLowerAscii(trimStr(appReq));
    if (req.empty() || req == "terminal" || req == "bash" || req == "sh" || req == "xterm") {
      std::string termBin = findBinaryInPath({"xterm", "x-terminal-emulator", "xfce4-terminal", "gnome-terminal", "konsole"});
      if (termBin.empty()) return;
      if (termBin.find("xterm") != std::string::npos) {
        cmd = termBin + " -geometry 110x34 -fa Monospace -fs 11 -bg '#0b1120' -fg '#e2e8f0'";
      } else {
        std::string dbusRun = findBinaryInPath({"dbus-run-session"});
        if (!dbusRun.empty()) {
          cmd = "mkdir -p /tmp/vitrine-ghost-xdg && chmod 700 /tmp/vitrine-ghost-xdg && XDG_RUNTIME_DIR=/tmp/vitrine-ghost-xdg " + dbusRun + " -- " + termBin;
        } else {
          cmd = termBin;
        }
      }
    } else if (req == "htop" || req == "top") {
      std::string xterm = findBinaryInPath({"xterm", "x-terminal-emulator"});
      if (!xterm.empty()) cmd = xterm + " -e " + req;
    } else {
      cmd = appReq;
    }
    if (cmd.empty()) return;
    pid_t cpid = spawnOnDisplay(disp, cmd);
    if (cpid > 0) ghostChildPids.push_back(cpid);
  }

  void sendEncodedFrame(const std::string& sid, const uint8_t* bgra, int w, int h, int stride) {
    if (!wsPtr || !wsPtr->connected || sid.empty()) return;
    std::vector<uint8_t> jpeg;
    if (!vitrine_posix_jpeg::encodePixelBufferToJpeg(bgra, w, h, stride, 4, true, quality, jpeg)) return;

    uint8_t sidLen = static_cast<uint8_t>(std::min<size_t>(200, sid.size()));
    std::vector<uint8_t> pkt;
    pkt.reserve(9 + sidLen + jpeg.size());
    pkt.push_back('V'); pkt.push_back('M'); pkt.push_back('F'); pkt.push_back('1');
    pkt.push_back(sidLen);
    pkt.insert(pkt.end(), sid.data(), sid.data() + sidLen);
    pkt.push_back(static_cast<uint8_t>((w >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(w & 0xFF));
    pkt.push_back(static_cast<uint8_t>((h >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(h & 0xFF));
    pkt.insert(pkt.end(), jpeg.begin(), jpeg.end());
    wsPtr->sendBinary(pkt.data(), pkt.size());
  }

#ifndef __APPLE__
  static bool hasProcNamed(const std::string& targetName) {
    DIR* proc = ::opendir("/proc");
    if (!proc) return false;
    struct dirent* pe;
    bool found = false;
    while ((pe = ::readdir(proc)) != nullptr) {
      if (!std::isdigit(static_cast<unsigned char>(pe->d_name[0]))) continue;
      std::string commPath = std::string("/proc/") + pe->d_name + "/comm";
      std::string c = trimStr(readTextFile(commPath));
      if (c == targetName) {
        found = true;
        break;
      }
    }
    ::closedir(proc);
    return found;
  }

  static bool hasActiveWaylandSessionWithoutXorg() {
    if (hasProcNamed("Xorg")) return false;
    const char* wEnv = ::getenv("WAYLAND_DISPLAY");
    if (wEnv && wEnv[0] != '\0') return true;
    DIR* ru = ::opendir("/run/user");
    if (!ru) return false;
    struct dirent* ue;
    bool found = false;
    while ((ue = ::readdir(ru)) != nullptr) {
      if (ue->d_name[0] == '.') continue;
      std::string dir = std::string("/run/user/") + ue->d_name;
      DIR* sd = ::opendir(dir.c_str());
      if (!sd) continue;
      struct dirent* se;
      while ((se = ::readdir(sd)) != nullptr) {
        if (std::strncmp(se->d_name, "wayland-", 8) == 0 && std::strstr(se->d_name, ".lock") == nullptr) {
          found = true;
          break;
        }
      }
      ::closedir(sd);
      if (found) break;
    }
    ::closedir(ru);
    return found;
  }

  static void detectActiveLinuxX11(std::string& outDisplay, std::string& outXauth) {
    const char* curDisp = ::getenv("DISPLAY");
    if (curDisp && curDisp[0] != '\0') outDisplay = curDisp;
    const char* curAuth = ::getenv("XAUTHORITY");
    if (curAuth && curAuth[0] != '\0' && fileExists(curAuth)) outXauth = curAuth;

    if (outDisplay.empty()) {
      DIR* d = ::opendir("/tmp/.X11-unix");
      if (d) {
        struct dirent* ent;
        while ((ent = ::readdir(d)) != nullptr) {
          if (ent->d_name[0] == 'X' && std::isdigit(static_cast<unsigned char>(ent->d_name[1]))) {
            int n = std::atoi(ent->d_name + 1);
            if (n < 90) {
              outDisplay = ":" + std::string(ent->d_name + 1);
              break;
            }
          }
        }
        ::closedir(d);
      }
    }

    if (outXauth.empty()) {
      std::vector<std::string> cands = {"/root/.Xauthority"};
      DIR* ru = ::opendir("/run/user");
      if (ru) {
        struct dirent* ue;
        while ((ue = ::readdir(ru)) != nullptr) {
          if (ue->d_name[0] == '.') continue;
          cands.push_back(std::string("/run/user/") + ue->d_name + "/gdm/Xauthority");
          cands.push_back(std::string("/run/user/") + ue->d_name + "/.Xauthority");
          cands.push_back(std::string("/run/user/") + ue->d_name + "/Xauthority");
        }
        ::closedir(ru);
      }
      DIR* hd = ::opendir("/home");
      if (hd) {
        struct dirent* he;
        while ((he = ::readdir(hd)) != nullptr) {
          if (he->d_name[0] == '.') continue;
          cands.push_back(std::string("/home/") + he->d_name + "/.Xauthority");
        }
        ::closedir(hd);
      }
      for (const auto& c : cands) {
        if (fileExists(c)) {
          outXauth = c;
          break;
        }
      }
    }
  }

  static const char* mapKeyToX11KeysymName(const std::string& key) {
    if (key == "Enter") return "Return";
    if (key == "Backspace") return "BackSpace";
    if (key == "Tab") return "Tab";
    if (key == "Escape") return "Escape";
    if (key == "Delete") return "Delete";
    if (key == "Home") return "Home";
    if (key == "End") return "End";
    if (key == "ArrowUp") return "Up";
    if (key == "ArrowDown") return "Down";
    if (key == "ArrowLeft") return "Left";
    if (key == "ArrowRight") return "Right";
    if (key == " ") return "space";
    if (key == "Control") return "Control_L";
    if (key == "Alt") return "Alt_L";
    if (key == "Shift") return "Shift_L";
    return nullptr;
  }
#endif

  void runLoop() {
    std::string sid = sessionId;
    bool isGhost = (mode == "ghost");

#ifdef __APPLE__
    if (isGhost) {
      sendStatus(sid, "active", "macOS Ghost Backstage session active via PTY/Shell multiplexer (zero user interruption)");
    } else {
      sendStatus(sid, "active", "macOS interactive screen stream via screencapture");
    }
    while (!stopReq && wsPtr && wsPtr->connected) {
      if (!isGhost) {
        std::string tmpJpg = "/tmp/vitrine-cap-" + sanitizeId(sid, "s", 24) + ".jpg";
        std::string cmd = "screencapture -x -t jpg -C " + tmpJpg + " >/dev/null 2>&1";
        if (std::system(cmd.c_str()) == 0 && fileExists(tmpJpg)) {
          std::ifstream ifs(tmpJpg, std::ios::binary);
          if (ifs) {
            std::vector<uint8_t> jpeg((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            ::unlink(tmpJpg.c_str());
            if (!jpeg.empty()) {
              uint8_t sidLen = static_cast<uint8_t>(std::min<size_t>(200, sid.size()));
              std::vector<uint8_t> pkt;
              pkt.reserve(9 + sidLen + jpeg.size());
              pkt.push_back('V'); pkt.push_back('M'); pkt.push_back('F'); pkt.push_back('1');
              pkt.push_back(sidLen);
              pkt.insert(pkt.end(), sid.data(), sid.data() + sidLen);
              pkt.push_back(0x05); pkt.push_back(0x00); // 1280 hint
              pkt.push_back(0x02); pkt.push_back(0xD0); // 720 hint
              pkt.insert(pkt.end(), jpeg.begin(), jpeg.end());
              wsPtr->sendBinary(pkt.data(), pkt.size());
            }
          }
        }
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(isGhost ? 500 : (1000 / std::max(2, targetFps))));
    }
    return;
#else

#ifdef VITRINE_HEADLESS_ONLY
    if (!isGhost) {
      sendStatus(sid, "headless", "Linux Headless Server Agent running without X11 desktop capture. Switch to Ghost Session or Background Shell.");
      while (!stopReq && wsPtr && wsPtr->connected) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
      }
      return;
    }
#endif

    void* hX11 = ::dlopen("libX11.so.6", RTLD_LAZY);
    void* hXtst = ::dlopen("libXtst.so.6", RTLD_LAZY);
    if (!hX11) {
      sendStatus(sid, "unavailable", "libX11.so.6 not available on this host; use Background PTY Shell.");
      while (!stopReq && wsPtr && wsPtr->connected) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
      }
      return;
    }

    typedef void* (*FnXOpenDisplay)(const char*);
    typedef int (*FnXCloseDisplay)(void*);
    typedef int (*FnXDefaultScreen)(void*);
    typedef unsigned long (*FnXRootWindow)(void*, int);
    typedef int (*FnXDisplayWidth)(void*, int);
    typedef int (*FnXDisplayHeight)(void*, int);
    typedef VitrineXImage* (*FnXGetImage)(void*, unsigned long, int, int, unsigned int, unsigned int, unsigned long, int);
    typedef int (*FnXDestroyImage)(VitrineXImage*);
    typedef unsigned long (*FnXStringToKeysym)(const char*);
    typedef unsigned int (*FnXKeysymToKeycode)(void*, unsigned long);
    typedef int (*FnXFlush)(void*);
    typedef int (*FnXTestMotion)(void*, int, int, int, unsigned long);
    typedef int (*FnXTestButton)(void*, unsigned int, int, unsigned long);
    typedef int (*FnXTestKey)(void*, unsigned int, int, unsigned long);

    auto fnOpen = reinterpret_cast<FnXOpenDisplay>(::dlsym(hX11, "XOpenDisplay"));
    auto fnClose = reinterpret_cast<FnXCloseDisplay>(::dlsym(hX11, "XCloseDisplay"));
    auto fnScreen = reinterpret_cast<FnXDefaultScreen>(::dlsym(hX11, "XDefaultScreen"));
    auto fnRoot = reinterpret_cast<FnXRootWindow>(::dlsym(hX11, "XRootWindow"));
    auto fnWidth = reinterpret_cast<FnXDisplayWidth>(::dlsym(hX11, "XDisplayWidth"));
    auto fnHeight = reinterpret_cast<FnXDisplayHeight>(::dlsym(hX11, "XDisplayHeight"));
    auto fnGetImage = reinterpret_cast<FnXGetImage>(::dlsym(hX11, "XGetImage"));
    auto fnDestroyImg = reinterpret_cast<FnXDestroyImage>(::dlsym(hX11, "XDestroyImage"));
    auto fnStrKeysym = reinterpret_cast<FnXStringToKeysym>(::dlsym(hX11, "XStringToKeysym"));
    auto fnKeycode = reinterpret_cast<FnXKeysymToKeycode>(::dlsym(hX11, "XKeysymToKeycode"));
    auto fnFlush = reinterpret_cast<FnXFlush>(::dlsym(hX11, "XFlush"));

    auto fnMotion = hXtst ? reinterpret_cast<FnXTestMotion>(::dlsym(hXtst, "XTestFakeMotionEvent")) : nullptr;
    auto fnButton = hXtst ? reinterpret_cast<FnXTestButton>(::dlsym(hXtst, "XTestFakeButtonEvent")) : nullptr;
    auto fnKey = hXtst ? reinterpret_cast<FnXTestKey>(::dlsym(hXtst, "XTestFakeKeyEvent")) : nullptr;

    if (!fnOpen || !fnClose || !fnScreen || !fnRoot || !fnWidth || !fnHeight || !fnGetImage) {
      sendStatus(sid, "unavailable", "Required X11 symbols unavailable in libX11.so.6");
      if (hXtst) ::dlclose(hXtst);
      ::dlclose(hX11);
      return;
    }

    std::string targetDisp;
    void* disp = nullptr;

    if (isGhost) {
      std::string xvfbBin = findBinaryInPath({"Xvfb"});
      if (xvfbBin.empty()) {
        sendStatus(sid, "unavailable", "Xvfb not installed on Linux endpoint (install xvfb for Ghost Graphical Sessions).");
        while (!stopReq && wsPtr && wsPtr->connected) {
          std::this_thread::sleep_for(std::chrono::milliseconds(300));
        }
        if (hXtst) ::dlclose(hXtst);
        ::dlclose(hX11);
        return;
      }

      for (int n = 90; n <= 99; ++n) {
        std::string sockPath = "/tmp/.X11-unix/X" + std::to_string(n);
        if (!fileExists(sockPath)) {
          targetDisp = ":" + std::to_string(n);
          break;
        }
      }
      if (targetDisp.empty()) targetDisp = ":99";
      ghostDisplay = targetDisp;

      std::string xvfbCmd = xvfbBin + " " + targetDisp + " -screen 0 1280x720x24 -nolisten tcp -ac";
      xvfbPid = spawnOnDisplay("", xvfbCmd);

      std::string dispSock = "/tmp/.X11-unix/X" + targetDisp.substr(1);
      ::unsetenv("XAUTHORITY");
      for (int tries = 0; tries < 30 && !stopReq; ++tries) {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (!fileExists(dispSock)) continue;
        disp = fnOpen(targetDisp.c_str());
        if (disp) break;
      }
      if (!disp) {
        sendStatus(sid, "error", "Failed to start Xvfb Ghost X11 display on " + targetDisp);
        cleanupGhostProcesses();
        if (hXtst) ::dlclose(hXtst);
        ::dlclose(hX11);
        return;
      }

      std::string wmBin = findBinaryInPath({"openbox", "fluxbox", "xfwm4", "metacity"});
      if (!wmBin.empty()) {
        wmPid = spawnOnDisplay(targetDisp, wmBin);
      }
      sendStatus(sid, "active", "Isolated Xvfb Ghost Display active on " + targetDisp, targetDisp);
    } else {
      if (hasActiveWaylandSessionWithoutXorg()) {
        sendStatus(sid, "unavailable", "Endpoint desktop is using Wayland without Xorg X11 root capture; Ghost Session (Xvfb) or Background PTY works independently.");
        while (!stopReq && wsPtr && wsPtr->connected) {
          std::this_thread::sleep_for(std::chrono::milliseconds(300));
        }
        if (hXtst) ::dlclose(hXtst);
        ::dlclose(hX11);
        return;
      }
      std::string xauthPath;
      detectActiveLinuxX11(targetDisp, xauthPath);
      if (!xauthPath.empty()) ::setenv("XAUTHORITY", xauthPath.c_str(), 1);
      if (!targetDisp.empty()) {
        ::setenv("DISPLAY", targetDisp.c_str(), 1);
        disp = fnOpen(targetDisp.c_str());
      }
      if (!disp) {
        const char* wDisp = ::getenv("WAYLAND_DISPLAY");
        std::string reason = (wDisp && wDisp[0])
            ? "Endpoint desktop is using Wayland without XWayland/X11 access; Ghost Session (Xvfb) works independently."
            : "No active X11 graphical session detected (headless/locked console); Ghost Session or Background PTY works independently.";
        sendStatus(sid, "unavailable", reason);
        while (!stopReq && wsPtr && wsPtr->connected) {
          std::this_thread::sleep_for(std::chrono::milliseconds(350));
        }
        if (hXtst) ::dlclose(hXtst);
        ::dlclose(hX11);
        return;
      }
      sendStatus(sid, "active", "Interactive Linux X11 Desktop Capture active (" + targetDisp + ")");
    }

    int scr = fnScreen(disp);
    unsigned long rootWin = fnRoot(disp, scr);
    std::vector<uint8_t> downscaleBuf;

    while (!stopReq && wsPtr && wsPtr->connected) {
      auto t0 = std::chrono::steady_clock::now();

      if (isGhost) {
        bool doDef = false;
        std::vector<std::string> cmds;
        {
          std::lock_guard<std::mutex> lk(queueMtx);
          doDef = pendingInitialGhostApp;
          pendingInitialGhostApp = false;
          cmds.swap(pendingLaunches);
        }
        if (doDef) launchGhostApp(targetDisp, "terminal");
        for (const auto& c : cmds) launchGhostApp(targetDisp, c);
      }

      std::vector<InboundEv> evs;
      {
        std::lock_guard<std::mutex> lk(queueMtx);
        evs.swap(inputEvents);
      }

      int srcW = fnWidth(disp, scr);
      int srcH = fnHeight(disp, scr);
      if (srcW <= 0) srcW = 1280;
      if (srcH <= 0) srcH = 720;

      int outW = (srcW > maxWidth) ? maxWidth : srcW;
      int outH = std::max(8, (srcH * outW) / std::max(1, srcW));
      outW = (outW + 7) & ~7;
      outH = (outH + 7) & ~7;

      for (const auto& ev : evs) {
        if ((ev.kind == "mouse_move" || ev.kind == "mouse_down" || ev.kind == "mouse_up") && fnMotion && fnButton) {
          int cx = std::max(0, std::min(srcW - 1, (ev.x * srcW) / std::max(1, outW)));
          int cy = std::max(0, std::min(srcH - 1, (ev.y * srcH) / std::max(1, outH)));
          fnMotion(disp, -1, cx, cy, 0);
          if (ev.kind == "mouse_down" || ev.kind == "mouse_up") {
            unsigned int btn = (ev.button == "right") ? 3u : (ev.button == "middle") ? 2u : 1u;
            fnButton(disp, btn, ev.kind == "mouse_down" ? 1 : 0, 0);
          }
        } else if (ev.kind == "mouse_wheel" && fnButton) {
          unsigned int btn = (ev.deltaY < 0) ? 4u : 5u;
          fnButton(disp, btn, 1, 0);
          fnButton(disp, btn, 0, 0);
        } else if ((ev.kind == "key_down" || ev.kind == "key_up") && fnKey && fnStrKeysym && fnKeycode) {
          const char* symName = mapKeyToX11KeysymName(ev.key);
          std::string singleBuf;
          if (!symName && ev.key.size() == 1) {
            singleBuf = ev.key;
            symName = singleBuf.c_str();
          }
          if (symName) {
            unsigned long ks = fnStrKeysym(symName);
            if (ks != 0) {
              unsigned int kc = fnKeycode(disp, ks);
              if (kc != 0) fnKey(disp, kc, ev.kind == "key_down" ? 1 : 0, 0);
            }
          }
        }
      }
      if (!evs.empty() && fnFlush) fnFlush(disp);

      VitrineXImage* img = fnGetImage(disp, rootWin, 0, 0, static_cast<unsigned int>(srcW), static_cast<unsigned int>(srcH), 0xFFFFFFFFul, 2 /* ZPixmap */);
      if (img && img->data && img->bits_per_pixel >= 24) {
        int bpp = img->bits_per_pixel / 8;
        if (outW == srcW && outH == srcH && bpp == 4) {
          sendEncodedFrame(sid, reinterpret_cast<const uint8_t*>(img->data), outW, outH, img->bytes_per_line);
        } else {
          downscaleBuf.resize(static_cast<size_t>(outW) * static_cast<size_t>(outH) * 4u);
          const uint8_t* srcPtr = reinterpret_cast<const uint8_t*>(img->data);
          for (int y = 0; y < outH; ++y) {
            int sy = (y * srcH) / outH;
            const uint8_t* srcRow = srcPtr + sy * img->bytes_per_line;
            uint8_t* dstRow = downscaleBuf.data() + y * outW * 4;
            for (int x = 0; x < outW; ++x) {
              int sx = (x * srcW) / outW;
              const uint8_t* sp = srcRow + sx * bpp;
              dstRow[x * 4 + 0] = sp[0];
              dstRow[x * 4 + 1] = sp[1];
              dstRow[x * 4 + 2] = sp[2];
              dstRow[x * 4 + 3] = 255;
            }
          }
          sendEncodedFrame(sid, downscaleBuf.data(), outW, outH, outW * 4);
        }

        if (img->f.destroy_image) {
          img->f.destroy_image(img);
        } else if (fnDestroyImg) {
          fnDestroyImg(img);
        }
      }

      auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
      int frameMs = 1000 / std::max(2, targetFps);
      int waitMs = (elapsedMs < frameMs) ? static_cast<int>(frameMs - elapsedMs) : 10;
      std::this_thread::sleep_for(std::chrono::milliseconds(waitMs));
    }

    fnClose(disp);
    if (hXtst) ::dlclose(hXtst);
    ::dlclose(hX11);
    cleanupGhostProcesses();
#endif
  }
};

}  // namespace vitrine_posix

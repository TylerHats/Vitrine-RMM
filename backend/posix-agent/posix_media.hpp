#pragma once

#include "posix_common.hpp"
#include "posix_jpeg.hpp"

#include <atomic>
#include <chrono>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <poll.h>
#include <signal.h>
#include <sys/wait.h>
#include <thread>

#ifdef __APPLE__
#include <ApplicationServices/ApplicationServices.h>
#include <CoreGraphics/CoreGraphics.h>
#include <mach-o/dyld.h>
#include <util.h>
#else
#include <grp.h>
#include <pwd.h>
#endif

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
  std::string ghostXauthPath;
  std::string ghostXdgDir;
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
    if (mtype == "media_clipboard") {
      std::string txt = msg.getStr("text");
      if (!txt.empty()) {
        InboundEv ev;
        ev.kind = "clipboard";
        ev.text = std::move(txt);
        std::lock_guard<std::mutex> lk(queueMtx);
        if (inputEvents.size() < 256) inputEvents.push_back(std::move(ev));
      }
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

  static std::string resolveSecureRuntimeRoot() {
    std::vector<std::string> candidates;
    if (::geteuid() == 0) {
      candidates.push_back("/run/vitrine-agent");
      candidates.push_back("/var/run/vitrine-agent");
    }
    if (const char* xdg = ::getenv("XDG_RUNTIME_DIR"); xdg && xdg[0] == '/') {
      candidates.push_back(std::string(xdg) + "/vitrine-agent");
    }
    if (const char* home = ::getenv("HOME"); home && home[0] == '/') {
      candidates.push_back(std::string(home) + "/.local/state/vitrine-agent");
    }
    for (const auto& dir : candidates) {
      if (::mkdir(dir.c_str(), 0700) == 0 || errno == EEXIST) {
        ::chmod(dir.c_str(), 0700);
        struct stat st{};
        if (::lstat(dir.c_str(), &st) == 0 && S_ISDIR(st.st_mode) && !S_ISLNK(st.st_mode)) {
          return dir;
        }
      }
    }
    return "/tmp";
  }

  static void appendBeU16(std::vector<uint8_t>& buf, uint16_t v) {
    buf.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
    buf.push_back(static_cast<uint8_t>(v & 0xff));
  }

  static void appendXauthEntry(
      std::vector<uint8_t>& buf,
      uint16_t family,
      const std::string& addr,
      const std::string& dispNum,
      const std::string& protoName,
      const uint8_t* cookie,
      uint16_t cookieLen) {
    appendBeU16(buf, family);
    appendBeU16(buf, static_cast<uint16_t>(addr.size()));
    buf.insert(buf.end(), addr.begin(), addr.end());
    appendBeU16(buf, static_cast<uint16_t>(dispNum.size()));
    buf.insert(buf.end(), dispNum.begin(), dispNum.end());
    appendBeU16(buf, static_cast<uint16_t>(protoName.size()));
    buf.insert(buf.end(), protoName.begin(), protoName.end());
    appendBeU16(buf, cookieLen);
    buf.insert(buf.end(), cookie, cookie + cookieLen);
  }

  static bool writePrivateXauthFile(const std::string& xauthFile, const std::string& dispNum) {
    uint8_t cookie[16]{};
    int rfd = ::open("/dev/urandom", O_RDONLY);
    if (rfd < 0) return false;
    ssize_t got = 0;
    while (got < static_cast<ssize_t>(sizeof(cookie))) {
      ssize_t n = ::read(rfd, cookie + got, sizeof(cookie) - static_cast<size_t>(got));
      if (n <= 0) break;
      got += n;
    }
    ::close(rfd);
    if (got != static_cast<ssize_t>(sizeof(cookie))) return false;

    char hostBuf[256]{};
    if (::gethostname(hostBuf, sizeof(hostBuf) - 1) != 0 || hostBuf[0] == '\0') {
      std::snprintf(hostBuf, sizeof(hostBuf), "localhost");
    }

    std::vector<uint8_t> raw;
    appendXauthEntry(raw, 256 /* FamilyLocal */, hostBuf, dispNum, "MIT-MAGIC-COOKIE-1", cookie, sizeof(cookie));
    appendXauthEntry(raw, 65535 /* FamilyWild */, "", dispNum, "MIT-MAGIC-COOKIE-1", cookie, sizeof(cookie));

    ::unlink(xauthFile.c_str());
    int fd = ::open(xauthFile.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    size_t off = 0;
    bool ok = true;
    while (off < raw.size()) {
      ssize_t w = ::write(fd, raw.data() + off, raw.size() - off);
      if (w <= 0) { ok = false; break; }
      off += static_cast<size_t>(w);
    }
    ::fchmod(fd, 0600);
    ::close(fd);
    if (!ok) ::unlink(xauthFile.c_str());
    return ok;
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
    if (!ghostXauthPath.empty()) {
      ::unlink(ghostXauthPath.c_str());
      ghostXauthPath.clear();
    }
    if (!ghostXdgDir.empty()) {
      ::rmdir(ghostXdgDir.c_str());
      ghostXdgDir.clear();
    }
    ghostDisplay.clear();
  }

  pid_t spawnOnDisplay(const std::string& disp, const std::string& cmdLine) {
    pid_t pid = ::fork();
    if (pid == 0) {
      ::setsid();
      if (!disp.empty()) {
        ::setenv("DISPLAY", disp.c_str(), 1);
        if (!ghostXauthPath.empty()) {
          ::setenv("XAUTHORITY", ghostXauthPath.c_str(), 1);
        } else {
          ::unsetenv("XAUTHORITY");
        }
        if (!ghostXdgDir.empty()) {
          ::setenv("XDG_RUNTIME_DIR", ghostXdgDir.c_str(), 1);
        }
        ::unsetenv("WAYLAND_DISPLAY");
        ::unsetenv("DBUS_SESSION_BUS_ADDRESS");
        ::setenv("GDK_BACKEND", "x11", 1);
        ::setenv("GSK_RENDERER", "cairo", 1);
        ::setenv("LIBGL_ALWAYS_SOFTWARE", "1", 1);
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

  static const char* ghostVteTerminalScript() {
    return R"VGHOST(
import os, sys, pty, fcntl, termios, signal
import gi
gi.require_version('Gtk', '3.0')
gi.require_version('Vte', '2.91')
from gi.repository import Gtk, Gdk, Pango, Vte

shell = os.environ.get('SHELL') or '/bin/bash'
if not os.path.exists(shell):
    shell = '/bin/sh'
cmd = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1] else ''

mfd, sfd = pty.openpty()
pid = os.fork()
if pid == 0:
    os.setsid()
    try:
        fcntl.ioctl(sfd, termios.TIOCSCTTY, 0)
    except Exception:
        pass
    os.dup2(sfd, 0)
    os.dup2(sfd, 1)
    os.dup2(sfd, 2)
    if mfd > 2: os.close(mfd)
    if sfd > 2: os.close(sfd)
    os.environ['TERM'] = 'xterm-256color'
    if cmd:
        os.execl(shell, shell, '-c', cmd)
    os.execl(shell, shell, '-i')
    os._exit(127)
os.close(sfd)

win = Gtk.Window(title='Vitrine Ghost Session Terminal')
win.set_default_size(980, 620)
win.move(48, 36)
term = Vte.Terminal()
term.set_font(Pango.FontDescription.from_string('Monospace 11'))
bg, fg = Gdk.RGBA(), Gdk.RGBA()
bg.parse('#0b1120'); fg.parse('#e2e8f0')
term.set_color_background(bg)
term.set_color_foreground(fg)
term.set_pty(Vte.Pty.new_foreign_sync(mfd))
term.connect('child-exited', lambda *_a: Gtk.main_quit())
win.connect('destroy', lambda *_a: Gtk.main_quit())
sc = Gtk.ScrolledWindow()
sc.add(term)
win.add(sc)
win.show_all()
term.grab_focus()
try:
    Gtk.main()
finally:
    try:
        os.kill(pid, signal.SIGTERM)
    except Exception:
        pass
)VGHOST";
  }

  void launchGhostApp(const std::string& disp, const std::string& appReq) {
    std::string cmd;
    std::string req = toLowerAscii(trimStr(appReq));
    if (req.empty() || req == "terminal" || req == "bash" || req == "sh" || req == "xterm" || req == "htop" || req == "top") {
      std::string innerCmd = (req == "htop" || req == "top") ? req : "";
      std::string classicTerm = findBinaryInPath({"xterm", "xfce4-terminal", "konsole", "gnome-terminal", "lxterminal", "mate-terminal"});
      if (!classicTerm.empty()) {
        if (classicTerm.find("xterm") != std::string::npos) {
          cmd = classicTerm + " -geometry 110x34 -fa Monospace -fs 11 -bg '#0b1120' -fg '#e2e8f0'";
          if (!innerCmd.empty()) cmd += " -e " + innerCmd;
        } else {
          std::string dbusRun = findBinaryInPath({"dbus-run-session"});
          std::string base = classicTerm + (innerCmd.empty() ? "" : (" -e " + innerCmd));
          cmd = !dbusRun.empty() ? (dbusRun + " -- " + base) : base;
        }
      } else {
        std::string pyBin = findBinaryInPath({"python3"});
        if (!pyBin.empty()) {
          pid_t pid = ::fork();
          if (pid == 0) {
            ::setsid();
            ::setenv("DISPLAY", disp.c_str(), 1);
            if (!ghostXauthPath.empty()) ::setenv("XAUTHORITY", ghostXauthPath.c_str(), 1);
            if (!ghostXdgDir.empty()) ::setenv("XDG_RUNTIME_DIR", ghostXdgDir.c_str(), 1);
            ::unsetenv("WAYLAND_DISPLAY");
            ::unsetenv("DBUS_SESSION_BUS_ADDRESS");
            ::setenv("GDK_BACKEND", "x11", 1);
            ::setenv("GSK_RENDERER", "cairo", 1);
            ::setenv("LIBGL_ALWAYS_SOFTWARE", "1", 1);
            int nullFd = ::open("/dev/null", O_RDWR);
            if (nullFd >= 0) {
              ::dup2(nullFd, STDIN_FILENO);
              ::dup2(nullFd, STDOUT_FILENO);
              ::dup2(nullFd, STDERR_FILENO);
              if (nullFd > 2) ::close(nullFd);
            }
            ::execl(pyBin.c_str(), "python3", "-c", ghostVteTerminalScript(), innerCmd.c_str(), nullptr);
            ::_exit(127);
          }
          if (pid > 0) ghostChildPids.push_back(pid);
          return;
        }
      }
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

  void sendJpegPkt(const std::string& sid, const uint8_t* jpegData, size_t jpegLen, int w, int h) {
    if (!wsPtr || !wsPtr->connected || !jpegData || jpegLen == 0) return;
    uint8_t sidLen = static_cast<uint8_t>(std::min<size_t>(200, sid.size()));
    std::vector<uint8_t> pkt;
    pkt.reserve(9 + sidLen + jpegLen);
    pkt.push_back('V'); pkt.push_back('M'); pkt.push_back('F'); pkt.push_back('1');
    pkt.push_back(sidLen);
    pkt.insert(pkt.end(), sid.data(), sid.data() + sidLen);
    pkt.push_back(static_cast<uint8_t>((w >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(w & 0xFF));
    pkt.push_back(static_cast<uint8_t>((h >> 8) & 0xFF));
    pkt.push_back(static_cast<uint8_t>(h & 0xFF));
    pkt.insert(pkt.end(), jpegData, jpegData + jpegLen);
    wsPtr->sendBinary(pkt.data(), pkt.size());
  }

#ifdef __APPLE__
  static bool parseJpegSofDimensions(const uint8_t* data, size_t len, int& outW, int& outH) {
    size_t i = 2;
    if (len < 12 || data[0] != 0xFF || data[1] != 0xD8) return false;
    while (i + 9 < len) {
      if (data[i] != 0xFF) { i++; continue; }
      uint8_t marker = data[i + 1];
      if (marker == 0xD9 || marker == 0xDA) break;
      if (marker == 0x00 || (marker >= 0xD0 && marker <= 0xD8)) { i += 2; continue; }
      if (i + 4 > len) break;
      uint16_t segLen = static_cast<uint16_t>((data[i + 2] << 8) | data[i + 3]);
      if (segLen < 2 || i + 2 + segLen > len) break;
      if ((marker == 0xC0 || marker == 0xC1 || marker == 0xC2) && i + 9 < len) {
        outH = (data[i + 5] << 8) | data[i + 6];
        outW = (data[i + 7] << 8) | data[i + 8];
        return outW > 0 && outH > 0;
      }
      i += 2 + segLen;
    }
    return false;
  }

  static std::string findMacHelperBinary() {
    char exeBuf[PATH_MAX] = {0};
    uint32_t sz = sizeof(exeBuf);
    if (_NSGetExecutablePath(exeBuf, &sz) == 0) {
      char real[PATH_MAX] = {0};
      if (::realpath(exeBuf, real)) {
        std::string dir(real);
        size_t sl = dir.rfind('/');
        if (sl != std::string::npos) {
          std::string cand = dir.substr(0, sl) + "/VitrineHelper";
          if (fileExists(cand)) return cand;
        }
      }
    }
    if (fileExists("/Library/Application Support/vitrineagent/VitrineHelper")) {
      return "/Library/Application Support/vitrineagent/VitrineHelper";
    }
    return "";
  }

  static bool mapDomKeyToMacKeyCode(const std::string& key, CGKeyCode& outCode) {
    if (key == "Enter") { outCode = 0x24; return true; }
    if (key == "Tab") { outCode = 0x30; return true; }
    if (key == " ") { outCode = 0x31; return true; }
    if (key == "Backspace") { outCode = 0x33; return true; }
    if (key == "Escape") { outCode = 0x35; return true; }
    if (key == "Delete") { outCode = 0x75; return true; }
    if (key == "Home") { outCode = 0x73; return true; }
    if (key == "End") { outCode = 0x77; return true; }
    if (key == "PageUp") { outCode = 0x74; return true; }
    if (key == "PageDown") { outCode = 0x79; return true; }
    if (key == "ArrowLeft") { outCode = 0x7B; return true; }
    if (key == "ArrowRight") { outCode = 0x7C; return true; }
    if (key == "ArrowDown") { outCode = 0x7D; return true; }
    if (key == "ArrowUp") { outCode = 0x7E; return true; }
    if (key == "Shift") { outCode = 0x38; return true; }
    if (key == "Control") { outCode = 0x3B; return true; }
    if (key == "Alt") { outCode = 0x3A; return true; }
    if (key == "Meta") { outCode = 0x37; return true; }
    if (key == "F1") { outCode = 0x7A; return true; }
    if (key == "F2") { outCode = 0x78; return true; }
    if (key == "F3") { outCode = 0x63; return true; }
    if (key == "F4") { outCode = 0x76; return true; }
    if (key == "F5") { outCode = 0x60; return true; }
    if (key == "F6") { outCode = 0x61; return true; }
    if (key == "F7") { outCode = 0x62; return true; }
    if (key == "F8") { outCode = 0x64; return true; }
    if (key == "F9") { outCode = 0x65; return true; }
    if (key == "F10") { outCode = 0x6D; return true; }
    if (key == "F11") { outCode = 0x67; return true; }
    if (key == "F12") { outCode = 0x6F; return true; }
    if (key.size() == 1) {
      char c = static_cast<char>(std::tolower(static_cast<unsigned char>(key[0])));
      switch (c) {
        case 'a': outCode = 0x00; return true; case 's': outCode = 0x01; return true;
        case 'd': outCode = 0x02; return true; case 'f': outCode = 0x03; return true;
        case 'h': outCode = 0x04; return true; case 'g': outCode = 0x05; return true;
        case 'z': outCode = 0x06; return true; case 'x': outCode = 0x07; return true;
        case 'c': outCode = 0x08; return true; case 'v': outCode = 0x09; return true;
        case 'b': outCode = 0x0B; return true; case 'q': outCode = 0x0C; return true;
        case 'w': outCode = 0x0D; return true; case 'e': outCode = 0x0E; return true;
        case 'r': outCode = 0x0F; return true; case 'y': outCode = 0x10; return true;
        case 't': outCode = 0x11; return true; case '1': outCode = 0x12; return true;
        case '2': outCode = 0x13; return true; case '3': outCode = 0x14; return true;
        case '4': outCode = 0x15; return true; case '6': outCode = 0x16; return true;
        case '5': outCode = 0x17; return true; case '9': outCode = 0x19; return true;
        case '7': outCode = 0x1A; return true; case '8': outCode = 0x1C; return true;
        case '0': outCode = 0x1D; return true; case 'o': outCode = 0x1F; return true;
        case 'u': outCode = 0x20; return true; case 'i': outCode = 0x22; return true;
        case 'p': outCode = 0x23; return true; case 'l': outCode = 0x25; return true;
        case 'j': outCode = 0x26; return true; case 'k': outCode = 0x28; return true;
        case 'n': outCode = 0x2D; return true; case 'm': outCode = 0x2E; return true;
        default: break;
      }
    }
    return false;
  }

  static void injectMacOsInput(const InboundEv& ev, int fbW, int fbH) {
    if (ev.kind == "clipboard" && !ev.text.empty()) {
      FILE* p = ::popen("/usr/bin/pbcopy", "w");
      if (p) {
        ::fwrite(ev.text.data(), 1, ev.text.size(), p);
        ::pclose(p);
      }
      return;
    }

    CGDirectDisplayID mainDisp = CGMainDisplayID();
    double dispW = static_cast<double>(std::max<size_t>(1, CGDisplayPixelsWide(mainDisp)));
    double dispH = static_cast<double>(std::max<size_t>(1, CGDisplayPixelsHigh(mainDisp)));
    double px = (static_cast<double>(ev.x) * dispW) / static_cast<double>(std::max(1, fbW));
    double py = (static_cast<double>(ev.y) * dispH) / static_cast<double>(std::max(1, fbH));
    px = std::max(0.0, std::min(dispW - 1.0, px));
    py = std::max(0.0, std::min(dispH - 1.0, py));
    CGPoint pt = CGPointMake(px, py);

    if (ev.kind == "mouse_move") {
      if (CGEventRef cev = CGEventCreateMouseEvent(nullptr, kCGEventMouseMoved, pt, kCGMouseButtonLeft)) {
        CGEventPost(kCGHIDEventTap, cev);
        CFRelease(cev);
      }
    } else if (ev.kind == "mouse_down" || ev.kind == "mouse_up") {
      bool down = (ev.kind == "mouse_down");
      CGMouseButton btn = kCGMouseButtonLeft;
      CGEventType et = down ? kCGEventLeftMouseDown : kCGEventLeftMouseUp;
      if (ev.button == "right") {
        btn = kCGMouseButtonRight;
        et = down ? kCGEventRightMouseDown : kCGEventRightMouseUp;
      } else if (ev.button == "middle") {
        btn = kCGMouseButtonCenter;
        et = down ? kCGEventOtherMouseDown : kCGEventOtherMouseUp;
      }
      if (CGEventRef cev = CGEventCreateMouseEvent(nullptr, et, pt, btn)) {
        CGEventPost(kCGHIDEventTap, cev);
        CFRelease(cev);
      }
    } else if (ev.kind == "mouse_wheel") {
      int32_t delta = (ev.deltaY < 0) ? 4 : -4;
      if (CGEventRef cev = CGEventCreateScrollWheelEvent(nullptr, kCGScrollEventUnitLine, 1, delta)) {
        CGEventPost(kCGHIDEventTap, cev);
        CFRelease(cev);
      }
    } else if (ev.kind == "key_down" || ev.kind == "key_up") {
      bool down = (ev.kind == "key_down");
      CGKeyCode kc = 0;
      if (mapDomKeyToMacKeyCode(ev.key, kc)) {
        if (CGEventRef kev = CGEventCreateKeyboardEvent(nullptr, kc, down)) {
          CGEventPost(kCGHIDEventTap, kev);
          CFRelease(kev);
        }
      } else if (ev.key.size() == 1 && static_cast<unsigned char>(ev.key[0]) >= 0x20) {
        UniChar ch = static_cast<UniChar>(static_cast<unsigned char>(ev.key[0]));
        if (CGEventRef kev = CGEventCreateKeyboardEvent(nullptr, 0, down)) {
          CGEventKeyboardSetUnicodeString(kev, 1, &ch);
          CGEventPost(kCGHIDEventTap, kev);
          CFRelease(kev);
        }
      }
    }
  }

  static void renderMacGhostConsole(const std::vector<std::string>& lines, int w, int h, std::vector<uint8_t>& rgbBuf) {
    // Minimal 5x7 ASCII glyph rows (packed 5 bits per row across 7 rows for ASCII 32..126 fallback)
    static const uint8_t kHexDigits[16][7] = {
      {14,17,19,21,25,17,14},{4,12,4,4,4,4,14},{14,17,1,6,8,16,31},{30,1,1,14,1,1,30},
      {2,6,10,18,31,2,2},{31,16,30,1,1,17,14},{14,16,30,17,17,17,14},{31,1,2,4,8,8,8},
      {14,17,17,14,17,17,14},{14,17,17,15,1,1,14},{4,10,17,31,17,17,17},{30,17,17,30,17,17,30},
      {14,17,16,16,16,17,14},{28,18,17,17,17,18,28},{31,16,16,28,16,16,31},{31,16,16,28,16,16,16}
    };
    auto getGlyphRow = [](unsigned char ch, int r) -> uint8_t {
      if (ch == ' ') return 0;
      if (ch >= '0' && ch <= '9') return kHexDigits[ch - '0'][r];
      if (ch >= 'a' && ch <= 'z') ch = static_cast<unsigned char>(ch - 32);
      switch (ch) {
        case 'A': return kHexDigits[10][r]; case 'B': return kHexDigits[11][r];
        case 'C': return kHexDigits[12][r]; case 'D': return kHexDigits[13][r];
        case 'E': return kHexDigits[14][r]; case 'F': return kHexDigits[15][r];
        case 'G': { static const uint8_t g[7] = {14,16,16,23,17,17,15}; return g[r]; }
        case 'H': { static const uint8_t g[7] = {17,17,17,31,17,17,17}; return g[r]; }
        case 'I': { static const uint8_t g[7] = {14,4,4,4,4,4,14}; return g[r]; }
        case 'J': { static const uint8_t g[7] = {7,2,2,2,18,18,12}; return g[r]; }
        case 'K': { static const uint8_t g[7] = {17,18,20,24,20,18,17}; return g[r]; }
        case 'L': { static const uint8_t g[7] = {16,16,16,16,16,16,31}; return g[r]; }
        case 'M': { static const uint8_t g[7] = {17,27,21,21,17,17,17}; return g[r]; }
        case 'N': { static const uint8_t g[7] = {17,25,21,19,17,17,17}; return g[r]; }
        case 'O': { static const uint8_t g[7] = {14,17,17,17,17,17,14}; return g[r]; }
        case 'P': { static const uint8_t g[7] = {30,17,17,30,16,16,16}; return g[r]; }
        case 'Q': { static const uint8_t g[7] = {14,17,17,17,21,18,13}; return g[r]; }
        case 'R': { static const uint8_t g[7] = {30,17,17,30,20,18,17}; return g[r]; }
        case 'S': { static const uint8_t g[7] = {15,16,16,14,1,1,30}; return g[r]; }
        case 'T': { static const uint8_t g[7] = {31,4,4,4,4,4,4}; return g[r]; }
        case 'U': { static const uint8_t g[7] = {17,17,17,17,17,17,14}; return g[r]; }
        case 'V': { static const uint8_t g[7] = {17,17,17,17,17,10,4}; return g[r]; }
        case 'W': { static const uint8_t g[7] = {17,17,17,21,21,27,17}; return g[r]; }
        case 'X': { static const uint8_t g[7] = {17,17,10,4,10,17,17}; return g[r]; }
        case 'Y': { static const uint8_t g[7] = {17,17,10,4,4,4,4}; return g[r]; }
        case 'Z': { static const uint8_t g[7] = {31,1,2,4,8,16,31}; return g[r]; }
        case '.': return r == 6 ? 4 : 0;
        case ',': return r == 5 ? 4 : (r == 6 ? 8 : 0);
        case ':': return (r == 2 || r == 5) ? 4 : 0;
        case ';': return r == 2 ? 4 : (r == 5 ? 4 : (r == 6 ? 8 : 0));
        case '-': return r == 3 ? 31 : 0;
        case '_': return r == 6 ? 31 : 0;
        case '+': return r == 3 ? 14 : (r == 2 || r == 4 ? 4 : 0);
        case '=': return (r == 2 || r == 4) ? 31 : 0;
        case '/': return (r < 7) ? static_cast<uint8_t>(1 << (r / 2 + 1)) : 0;
        case '>': return r == 3 ? 4 : ((r == 2 || r == 4) ? 8 : ((r == 1 || r == 5) ? 16 : 0));
        case '$': return (r == 0 || r == 3 || r == 6) ? 14 : 4;
        case '[': return (r == 0 || r == 6) ? 12 : 8;
        case ']': return (r == 0 || r == 6) ? 12 : 4;
        case '(': return (r == 0 || r == 6) ? 6 : 8;
        case ')': return (r == 0 || r == 6) ? 12 : 2;
        default: return (r == 0 || r == 6) ? 14 : 10;
      }
    };

    rgbBuf.assign(static_cast<size_t>(w) * static_cast<size_t>(h) * 4u, 0);
    // Fill dark slate terminal background + top header strip
    for (int y = 0; y < h; ++y) {
      bool hdr = (y < 28);
      for (int x = 0; x < w; ++x) {
        size_t o = (static_cast<size_t>(y) * w + x) * 4u;
        rgbBuf[o + 0] = hdr ? 38 : 20;  // B
        rgbBuf[o + 1] = hdr ? 23 : 12;  // G
        rgbBuf[o + 2] = hdr ? 15 : 8;   // R
        rgbBuf[o + 3] = 255;
      }
    }

    auto drawLine = [&](const std::string& s, int startX, int startY, int scale, uint8_t r, uint8_t g, uint8_t b) {
      int cx = startX;
      for (unsigned char ch : s) {
        if (cx + 6 * scale >= w - 8) break;
        for (int row = 0; row < 7; ++row) {
          uint8_t bits = getGlyphRow(ch, row);
          for (int col = 0; col < 5; ++col) {
            if ((bits >> (4 - col)) & 1) {
              for (int sy = 0; sy < scale; ++sy) {
                for (int sx = 0; sx < scale; ++sx) {
                  int px = cx + col * scale + sx;
                  int py = startY + row * scale + sy;
                  if (px >= 0 && px < w && py >= 0 && py < h) {
                    size_t o = (static_cast<size_t>(py) * w + px) * 4u;
                    rgbBuf[o + 0] = b;
                    rgbBuf[o + 1] = g;
                    rgbBuf[o + 2] = r;
                    rgbBuf[o + 3] = 255;
                  }
                }
              }
            }
          }
        }
        cx += 6 * scale;
      }
    };

    drawLine("VITRINE MACOS GHOST BACKSTAGE SESSION (USER UNDISTURBED)", 12, 8, 2, 56, 189, 248);
    int maxVisible = (h - 44) / 18;
    int startIdx = lines.size() > static_cast<size_t>(maxVisible) ? static_cast<int>(lines.size() - maxVisible) : 0;
    int cy = 38;
    for (int i = startIdx; i < static_cast<int>(lines.size()); ++i) {
      drawLine(lines[static_cast<size_t>(i)], 12, cy, 2, 226, 232, 240);
      cy += 18;
    }
  }
#endif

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

  static bool detectActiveWaylandConsoleSession(
      uid_t& outUid,
      gid_t& outGid,
      std::string& outUser,
      std::string& outHome,
      std::string& outRuntimeDir,
      std::string& outWaylandDisp,
      std::string& outDbusAddr) {
    DIR* ru = ::opendir("/run/user");
    if (!ru) return false;
    struct dirent* ue;
    bool found = false;
    while ((ue = ::readdir(ru)) != nullptr) {
      if (ue->d_name[0] < '0' || ue->d_name[0] > '9') continue;
      uid_t uid = static_cast<uid_t>(std::strtoul(ue->d_name, nullptr, 10));
      std::string rtDir = std::string("/run/user/") + ue->d_name;
      std::string busSock = rtDir + "/bus";
      if (!fileExists(busSock)) continue;

      std::string wDisp;
      if (DIR* sd = ::opendir(rtDir.c_str())) {
        struct dirent* se;
        while ((se = ::readdir(sd)) != nullptr) {
          if (std::strncmp(se->d_name, "wayland-", 8) == 0 && std::strstr(se->d_name, ".lock") == nullptr) {
            wDisp = se->d_name;
            break;
          }
        }
        ::closedir(sd);
      }
      if (wDisp.empty()) continue;

      struct passwd* pw = ::getpwuid(uid);
      if (!pw) continue;
      outUid = uid;
      outGid = pw->pw_gid;
      outUser = pw->pw_name ? pw->pw_name : "";
      outHome = pw->pw_dir ? pw->pw_dir : "/tmp";
      outRuntimeDir = rtDir;
      outWaylandDisp = wDisp;
      outDbusAddr = "unix:path=" + busSock;
      found = true;
      break;
    }
    ::closedir(ru);
    return found;
  }

  static bool writeFdAll(int fd, const char* buf, size_t len) {
    size_t off = 0;
    while (off < len) {
      ssize_t w = ::write(fd, buf + off, len - off);
      if (w > 0) {
        off += static_cast<size_t>(w);
      } else if (w < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
        struct pollfd pfd{fd, POLLOUT, 0};
        if (::poll(&pfd, 1, 500) <= 0) return false;
      } else {
        return false;
      }
    }
    return true;
  }

  static const char* waylandPortalHelperScript() {
    return R"VPY(
import sys, os, time, json, struct, threading, pathlib
import gi
gi.require_version('Gio', '2.0')
gi.require_version('GLib', '2.0')
gi.require_version('Gst', '1.0')
from gi.repository import Gio, GLib, Gst

INIT_FPS = max(2, min(15, int(sys.argv[1]) if len(sys.argv) > 1 else 8))
MAX_W = max(640, min(1920, int(sys.argv[2]) if len(sys.argv) > 2 else 1280))
INIT_QUAL = max(30, min(90, int(sys.argv[3]) if len(sys.argv) > 3 else 65))

w_lock = threading.Lock()
def write_pkt(magic4, w, h, payload):
    hdr = struct.pack('>4sHHI', magic4, w & 0xffff, h & 0xffff, len(payload))
    buf = hdr + payload
    with w_lock:
        off = 0
        while off < len(buf):
            n = os.write(1, buf[off:])
            if n <= 0:
                raise BrokenPipeError()
            off += n

def send_stat(state, detail):
    try:
        write_pkt(b'STAT', 0, 0, (state + '|' + detail).encode('utf-8', 'replace'))
    except Exception:
        pass

Gst.init(None)
if not Gst.ElementFactory.find('pipewiresrc') or not Gst.ElementFactory.find('jpegenc'):
    send_stat('unavailable', 'Wayland capture requires gstreamer1.0-pipewire and gstreamer1.0-plugins-good.')
    sys.exit(0)

bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
sender_clean = bus.get_unique_name().lstrip(':').replace('.', '_')
tok_seq = [0]
def next_tok(pfx):
    tok_seq[0] += 1
    return f'{pfx}_{os.getpid()}_{tok_seq[0]}'

def portal_call(iface, method, args_tuple, handle_tok, timeout_sec=35.0):
    box = []
    actual_handle = [f'/org/freedesktop/portal/desktop/request/{sender_clean}/{handle_tok}']
    def on_resp(conn, sender, path, i_name, sig, params):
        if path == actual_handle[0] or path.endswith('/' + handle_tok):
            rc, res = params.unpack()
            box.append((rc, res))
    sub = bus.signal_subscribe(
        'org.freedesktop.portal.Desktop',
        'org.freedesktop.portal.Request',
        'Response', None, None, Gio.DBusSignalFlags.NONE, on_resp
    )
    try:
        ret = bus.call_sync(
            'org.freedesktop.portal.Desktop',
            '/org/freedesktop/portal/desktop',
            iface, method, args_tuple,
            GLib.VariantType('(o)'),
            Gio.DBusCallFlags.NONE, 15000, None
        )
        actual_handle[0] = ret.unpack()[0]
        ctx = GLib.MainContext.default()
        deadline = time.monotonic() + timeout_sec
        while not box and time.monotonic() < deadline:
            ctx.iteration(False)
            if not box:
                time.sleep(0.015)
        if not box:
            return (-1, {})
        return box[0]
    finally:
        bus.signal_unsubscribe(sub)

cache_dir = pathlib.Path.home() / '.cache'
cache_dir.mkdir(parents=True, exist_ok=True)
tok_file = cache_dir / 'vitrine-wayland-restore.token'

def close_portal_sess(sp):
    if not sp:
        return
    try:
        bus.call_sync('org.freedesktop.portal.Desktop', sp, 'org.freedesktop.portal.Session', 'Close', None, None, Gio.DBusCallFlags.NONE, 2000, None)
    except Exception:
        pass

def start_portal_session(use_saved_tok):
    ht1 = next_tok('vit_cs')
    st1 = next_tok('vit_sess')
    rc, res = portal_call(
        'org.freedesktop.portal.RemoteDesktop', 'CreateSession',
        GLib.Variant('(a{sv})', ({
            'handle_token': GLib.Variant('s', ht1),
            'session_handle_token': GLib.Variant('s', st1)
        },)),
        ht1, 15.0
    )
    if rc != 0 or 'session_handle' not in res:
        return (None, None, None)
    sp = res['session_handle']

    saved_tok = ''
    if use_saved_tok and tok_file.exists():
        try:
            saved_tok = tok_file.read_text(encoding='utf-8').strip()
        except Exception:
            saved_tok = ''

    ht2 = next_tok('vit_dev')
    dev_opts = {
        'handle_token': GLib.Variant('s', ht2),
        'types': GLib.Variant('u', 3),
        'persist_mode': GLib.Variant('u', 2)
    }
    if saved_tok:
        dev_opts['restore_token'] = GLib.Variant('s', saved_tok)
    try:
        rc2, _ = portal_call('org.freedesktop.portal.RemoteDesktop', 'SelectDevices', GLib.Variant('(oa{sv})', (sp, dev_opts)), ht2, 15.0)
    except Exception:
        ht2 = next_tok('vit_dev2')
        rc2, _ = portal_call('org.freedesktop.portal.RemoteDesktop', 'SelectDevices', GLib.Variant('(oa{sv})', (sp, {'handle_token': GLib.Variant('s', ht2), 'types': GLib.Variant('u', 3)})), ht2, 15.0)
    if rc2 != 0:
        close_portal_sess(sp)
        return (None, None, None)

    ht3 = next_tok('vit_src')
    src_opts = {
        'handle_token': GLib.Variant('s', ht3),
        'types': GLib.Variant('u', 1),
        'multiple': GLib.Variant('b', False),
        'cursor_mode': GLib.Variant('u', 2)
    }
    rc3, _ = portal_call('org.freedesktop.portal.ScreenCast', 'SelectSources', GLib.Variant('(oa{sv})', (sp, src_opts)), ht3, 15.0)
    if rc3 != 0:
        close_portal_sess(sp)
        return (None, None, None)

    send_stat('starting', 'Awaiting Wayland desktop sharing approval...')
    ht4 = next_tok('vit_st')
    rc4, res4 = portal_call('org.freedesktop.portal.RemoteDesktop', 'Start', GLib.Variant('(osa{sv})', (sp, '', {'handle_token': GLib.Variant('s', ht4)})), ht4, 60.0)
    if rc4 != 0:
        close_portal_sess(sp)
        return ('retry_no_tok' if saved_tok else None, None, None)
    return (sp, res4, True)

sess_path, start_res, ok_flag = start_portal_session(True)
if sess_path == 'retry_no_tok':
    try:
        tok_file.unlink(missing_ok=True)
    except Exception:
        pass
    sess_path, start_res, ok_flag = start_portal_session(False)

if not sess_path or not ok_flag or not isinstance(start_res, dict) or not start_res.get('streams'):
    send_stat('unavailable', 'Wayland screen sharing permission declined or unavailable.')
    sys.exit(0)

new_tok = start_res.get('restore_token')
if isinstance(new_tok, str) and new_tok:
    try:
        tok_file.write_text(new_tok, encoding='utf-8')
        os.chmod(tok_file, 0o600)
    except Exception:
        pass

stream_entry = start_res['streams'][0]
node_id = int(stream_entry[0])
sprops = stream_entry[1] if len(stream_entry) > 1 and isinstance(stream_entry[1], dict) else {}
raw_sz = sprops.get('size')
src_dim = [int(raw_sz[0]), int(raw_sz[1])] if isinstance(raw_sz, (tuple, list)) and len(raw_sz) >= 2 else [1280, 720]
out_dim = [src_dim[0], src_dim[1]]

def calc_out_dim(sw, sh):
    if sw <= 0 or sh <= 0:
        return (1280, 720)
    if sw > MAX_W:
        ow = MAX_W & ~7
        oh = max(8, ((sh * ow) // sw) & ~7)
        return (ow, oh)
    return ((sw + 1) & ~1, (sh + 1) & ~1)

fd_res, fd_list = bus.call_with_unix_fd_list_sync(
    'org.freedesktop.portal.Desktop',
    '/org/freedesktop/portal/desktop',
    'org.freedesktop.portal.ScreenCast',
    'OpenPipeWireRemote',
    GLib.Variant('(oa{sv})', (sess_path, {})),
    GLib.VariantType('(h)'),
    Gio.DBusCallFlags.NONE, 10000, None, None
)
pw_fd = fd_list.steal_fds()[fd_res.unpack()[0]]

pipe_str = f'pipewiresrc fd={pw_fd} path={node_id} do-timestamp=true keepalive-time=500 ! videoconvert ! videoscale ! capsfilter name=sc ! jpegenc name=jenc quality={INIT_QUAL} ! appsink name=sink emit-signals=true max-buffers=1 drop=true sync=false'
pipeline = Gst.parse_launch(pipe_str)
sc_filt = pipeline.get_by_name('sc')
jenc = pipeline.get_by_name('jenc')
sink = pipeline.get_by_name('sink')

if isinstance(raw_sz, (tuple, list)) and len(raw_sz) >= 2:
    ow, oh = calc_out_dim(src_dim[0], src_dim[1])
    out_dim[0], out_dim[1] = ow, oh
    if ow != src_dim[0] or oh != src_dim[1]:
        sc_filt.set_property('caps', Gst.Caps.from_string(f'video/x-raw,width={ow},height={oh}'))

state_cfg = {'fps': INIT_FPS, 'last_frame': 0.0, 'scaled_caps_set': False}
main_loop = GLib.MainLoop()

def on_sample(app_sink):
    sample = app_sink.emit('pull-sample')
    if not sample:
        return Gst.FlowReturn.OK
    now = time.monotonic()
    min_dt = 1.0 / max(2, state_cfg['fps'])
    if state_cfg['last_frame'] > 0 and (now - state_cfg['last_frame']) < min_dt * 0.85:
        return Gst.FlowReturn.OK
    caps = sample.get_caps()
    w, h = out_dim[0], out_dim[1]
    if caps and caps.get_size() > 0:
        st = caps.get_structure(0)
        ok_w, cw = st.get_int('width')
        ok_h, ch = st.get_int('height')
        if ok_w and ok_h and cw > 0 and ch > 0:
            w, h = cw, ch
            out_dim[0], out_dim[1] = cw, ch
            if not isinstance(raw_sz, (tuple, list)) and not state_cfg['scaled_caps_set']:
                src_dim[0], src_dim[1] = cw, ch
                ow, oh = calc_out_dim(cw, ch)
                state_cfg['scaled_caps_set'] = True
                if ow != cw or oh != ch:
                    out_dim[0], out_dim[1] = ow, oh
                    GLib.idle_add(lambda: sc_filt.set_property('caps', Gst.Caps.from_string(f'video/x-raw,width={ow},height={oh}')) or False)
    buf = sample.get_buffer()
    ok_m, map_info = buf.map(Gst.MapFlags.READ)
    if ok_m:
        try:
            state_cfg['last_frame'] = now
            write_pkt(b'FRAM', w, h, bytes(map_info.data))
        except Exception:
            GLib.idle_add(main_loop.quit)
        finally:
            buf.unmap(map_info)
    return Gst.FlowReturn.OK

sink.connect('new-sample', on_sample)
bus_gst = pipeline.get_bus()
bus_gst.add_signal_watch()
def on_gst_err(b, m):
    if m.type == Gst.MessageType.ERROR:
        GLib.idle_add(main_loop.quit)
bus_gst.connect('message::error', on_gst_err)

KEY_MAP = {
    'Enter': 0xFF0D, 'Backspace': 0xFF08, 'Tab': 0xFF09, 'Escape': 0xFF1B,
    'Delete': 0xFFFF, 'Home': 0xFF50, 'End': 0xFF57, 'ArrowUp': 0xFF52,
    'ArrowDown': 0xFF54, 'ArrowLeft': 0xFF51, 'ArrowRight': 0xFF53,
    ' ': 0x0020, 'Control': 0xFFE3, 'Alt': 0xFFE9, 'Shift': 0xFFE1
}

def dispatch_ev(ev):
    kind = ev.get('event') or ev.get('type') or ''
    if kind == 'stop':
        main_loop.quit()
        return False
    if kind == 'set_quality':
        q = max(30, min(90, int(ev.get('quality', INIT_QUAL))))
        f = max(2, min(15, int(ev.get('fps', INIT_FPS))))
        state_cfg['fps'] = f
        jenc.set_property('quality', q)
        return False
    try:
        if kind in ('mouse_move', 'mouse_down', 'mouse_up'):
            ow = max(1, out_dim[0])
            oh = max(1, out_dim[1])
            ax = float(max(0, min(src_dim[0] - 1, (int(ev.get('x', 0)) * src_dim[0]) / ow)))
            ay = float(max(0, min(src_dim[1] - 1, (int(ev.get('y', 0)) * src_dim[1]) / oh)))
            bus.call_sync('org.freedesktop.portal.Desktop', '/org/freedesktop/portal/desktop',
                'org.freedesktop.portal.RemoteDesktop', 'NotifyPointerMotionAbsolute',
                GLib.Variant('(oa{sv}udd)', (sess_path, {}, node_id, ax, ay)), None, Gio.DBusCallFlags.NONE, 1000, None)
            if kind in ('mouse_down', 'mouse_up'):
                bname = ev.get('button', 'left')
                btn = 273 if bname == 'right' else 274 if bname == 'middle' else 272
                bus.call_sync('org.freedesktop.portal.Desktop', '/org/freedesktop/portal/desktop',
                    'org.freedesktop.portal.RemoteDesktop', 'NotifyPointerButton',
                    GLib.Variant('(oa{sv}iu)', (sess_path, {}, btn, 1 if kind == 'mouse_down' else 0)), None, Gio.DBusCallFlags.NONE, 1000, None)
        elif kind == 'mouse_wheel':
            step = -1 if int(ev.get('deltaY', 0)) < 0 else 1
            bus.call_sync('org.freedesktop.portal.Desktop', '/org/freedesktop/portal/desktop',
                'org.freedesktop.portal.RemoteDesktop', 'NotifyPointerAxisDiscrete',
                GLib.Variant('(oa{sv}ui)', (sess_path, {}, 0, step)), None, Gio.DBusCallFlags.NONE, 1000, None)
        elif kind in ('key_down', 'key_up'):
            k = ev.get('key') or ''
            ks = KEY_MAP.get(k)
            if ks is None and len(k) == 1:
                ks = ord(k)
            if ks:
                bus.call_sync('org.freedesktop.portal.Desktop', '/org/freedesktop/portal/desktop',
                    'org.freedesktop.portal.RemoteDesktop', 'NotifyKeyboardKeysym',
                    GLib.Variant('(oa{sv}iu)', (sess_path, {}, int(ks), 1 if kind == 'key_down' else 0)), None, Gio.DBusCallFlags.NONE, 1000, None)
        elif kind == 'text_input':
            for ch in (ev.get('text') or ''):
                ks = ord(ch)
                for st_v in (1, 0):
                    bus.call_sync('org.freedesktop.portal.Desktop', '/org/freedesktop/portal/desktop',
                        'org.freedesktop.portal.RemoteDesktop', 'NotifyKeyboardKeysym',
                        GLib.Variant('(oa{sv}iu)', (sess_path, {}, int(ks), st_v)), None, Gio.DBusCallFlags.NONE, 1000, None)
    except Exception:
        pass
    return False

def stdin_thread():
    while True:
        line = sys.stdin.readline()
        if not line:
            GLib.idle_add(main_loop.quit)
            break
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
            GLib.idle_add(dispatch_ev, ev)
        except Exception:
            pass

pipeline.set_state(Gst.State.PLAYING)
send_stat('active', 'Interactive Linux Wayland Desktop Capture active (Portal/PipeWire)')
threading.Thread(target=stdin_thread, daemon=True).start()
try:
    main_loop.run()
finally:
    pipeline.set_state(Gst.State.NULL)
    try:
        os.close(pw_fd)
    except Exception:
        pass
    close_portal_sess(sess_path)
)VPY";
  }

  void runWaylandPortalLoop(const std::string& sid) {
    uid_t targetUid = 0;
    gid_t targetGid = 0;
    std::string uName, uHome, uRuntime, wDisp, dbusAddr;
    if (!detectActiveWaylandConsoleSession(targetUid, targetGid, uName, uHome, uRuntime, wDisp, dbusAddr)) {
      sendStatus(sid, "unavailable", "No active Wayland user session detected; Ghost Session (Xvfb) or Background PTY works independently.");
      while (!stopReq && wsPtr && wsPtr->connected) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
      }
      return;
    }

    std::string pyBin = findBinaryInPath({"python3"});
    if (pyBin.empty()) {
      sendStatus(sid, "unavailable", "Wayland portal capture requires python3 with GI/GStreamer; Ghost Session (Xvfb) or Background PTY works independently.");
      while (!stopReq && wsPtr && wsPtr->connected) {
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
      }
      return;
    }

    int toChild[2]{-1, -1};
    int fromChild[2]{-1, -1};
    if (::pipe(toChild) != 0 || ::pipe(fromChild) != 0) {
      if (toChild[0] >= 0) { ::close(toChild[0]); ::close(toChild[1]); }
      if (fromChild[0] >= 0) { ::close(fromChild[0]); ::close(fromChild[1]); }
      sendStatus(sid, "error", "Failed to create IPC pipes for Wayland capture helper");
      return;
    }

    std::string fpsStr = std::to_string(targetFps);
    std::string maxWStr = std::to_string(maxWidth);
    std::string qualStr = std::to_string(quality);

    pid_t pid = ::fork();
    if (pid == 0) {
      ::setsid();
      ::dup2(toChild[0], STDIN_FILENO);
      ::dup2(fromChild[1], STDOUT_FILENO);
      int nullFd = ::open("/dev/null", O_RDWR);
      if (nullFd >= 0) {
        ::dup2(nullFd, STDERR_FILENO);
        if (nullFd > 2) ::close(nullFd);
      }
      ::close(toChild[0]); ::close(toChild[1]);
      ::close(fromChild[0]); ::close(fromChild[1]);

      if (::geteuid() == 0 && targetUid != 0) {
        if (!uName.empty()) ::initgroups(uName.c_str(), targetGid);
        if (::setgid(targetGid) != 0) ::_exit(126);
        if (::setuid(targetUid) != 0) ::_exit(126);
      }

      ::setenv("HOME", uHome.c_str(), 1);
      if (!uName.empty()) {
        ::setenv("USER", uName.c_str(), 1);
        ::setenv("LOGNAME", uName.c_str(), 1);
      }
      ::setenv("XDG_RUNTIME_DIR", uRuntime.c_str(), 1);
      ::setenv("DBUS_SESSION_BUS_ADDRESS", dbusAddr.c_str(), 1);
      ::setenv("WAYLAND_DISPLAY", wDisp.c_str(), 1);
      ::setenv("PYTHONUNBUFFERED", "1", 1);

      ::execl(
          pyBin.c_str(), "python3", "-u", "-c", waylandPortalHelperScript(),
          fpsStr.c_str(), maxWStr.c_str(), qualStr.c_str(), nullptr);
      ::_exit(127);
    }

    ::close(toChild[0]);
    ::close(fromChild[1]);
    if (pid < 0) {
      ::close(toChild[1]);
      ::close(fromChild[0]);
      sendStatus(sid, "error", "Failed to fork Wayland portal helper");
      return;
    }

    int fl = ::fcntl(fromChild[0], F_GETFL, 0);
    if (fl >= 0) ::fcntl(fromChild[0], F_SETFL, fl | O_NONBLOCK);

    int lastSentFps = targetFps;
    int lastSentQual = quality;
    std::vector<uint8_t> rxBuf;
    bool childEnded = false;
    uint8_t tmp[65536];

    while (!stopReq && wsPtr && wsPtr->connected && !childEnded) {
      if (lastSentFps != targetFps || lastSentQual != quality) {
        lastSentFps = targetFps;
        lastSentQual = quality;
        std::string qLine = "{\"type\":\"set_quality\",\"fps\":" + std::to_string(lastSentFps) +
            ",\"quality\":" + std::to_string(lastSentQual) + "}\n";
        if (!writeFdAll(toChild[1], qLine.data(), qLine.size())) break;
      }

      std::vector<InboundEv> evs;
      {
        std::lock_guard<std::mutex> lk(queueMtx);
        evs.swap(inputEvents);
      }
      for (const auto& ev : evs) {
        std::string j = "{\"event\":\"" + jsonEscape(ev.kind) +
            "\",\"x\":" + std::to_string(ev.x) +
            ",\"y\":" + std::to_string(ev.y) +
            ",\"button\":\"" + jsonEscape(ev.button) + "\"" +
            ",\"deltaY\":" + std::to_string(ev.deltaY) +
            ",\"key\":\"" + jsonEscape(ev.key) + "\"" +
            ",\"keyCode\":" + std::to_string(ev.keyCode) +
            ",\"text\":\"" + jsonEscape(ev.text) + "\"}\n";
        if (!writeFdAll(toChild[1], j.data(), j.size())) {
          childEnded = true;
          break;
        }
      }

      struct pollfd pfd{fromChild[0], POLLIN | POLLHUP | POLLERR, 0};
      int pr = ::poll(&pfd, 1, 50);
      if (pr > 0 && (pfd.revents & (POLLIN | POLLHUP))) {
        while (true) {
          ssize_t n = ::read(fromChild[0], tmp, sizeof(tmp));
          if (n > 0) {
            rxBuf.insert(rxBuf.end(), tmp, tmp + n);
          } else if (n == 0) {
            childEnded = true;
            break;
          } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            childEnded = true;
            break;
          }
        }
      } else if (pr > 0 && (pfd.revents & POLLERR)) {
        childEnded = true;
      }

      size_t parseOff = 0;
      while (rxBuf.size() - parseOff >= 12) {
        const uint8_t* p = rxBuf.data() + parseOff;
        uint16_t w = static_cast<uint16_t>((p[4] << 8) | p[5]);
        uint16_t h = static_cast<uint16_t>((p[6] << 8) | p[7]);
        uint32_t plen = (static_cast<uint32_t>(p[8]) << 24) |
            (static_cast<uint32_t>(p[9]) << 16) |
            (static_cast<uint32_t>(p[10]) << 8) |
            static_cast<uint32_t>(p[11]);
        if (plen > 8u * 1024u * 1024u) {
          childEnded = true;
          break;
        }
        if (rxBuf.size() - parseOff < 12u + plen) break;
        const uint8_t* payload = p + 12;
        if (std::memcmp(p, "FRAM", 4) == 0) {
          sendJpegPkt(sid, payload, plen, w, h);
        } else if (std::memcmp(p, "STAT", 4) == 0) {
          std::string stStr(reinterpret_cast<const char*>(payload), plen);
          size_t bar = stStr.find('|');
          std::string stName = (bar != std::string::npos) ? stStr.substr(0, bar) : stStr;
          std::string stDetail = (bar != std::string::npos) ? stStr.substr(bar + 1) : "";
          sendStatus(sid, stName, stDetail);
        }
        parseOff += 12u + plen;
      }
      if (parseOff > 0) {
        rxBuf.erase(rxBuf.begin(), rxBuf.begin() + static_cast<ptrdiff_t>(parseOff));
      }
    }

    const std::string stopLine = "{\"type\":\"stop\"}\n";
    writeFdAll(toChild[1], stopLine.data(), stopLine.size());
    ::close(toChild[1]);
    ::close(fromChild[0]);

    bool reaped = false;
    for (int i = 0; i < 24; ++i) {
      int st = 0;
      pid_t r = ::waitpid(pid, &st, WNOHANG);
      if (r == pid || r < 0) {
        reaped = true;
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    if (!reaped) {
      terminateProcessGroup(pid, true);
    }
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
    if (key == "-") return "minus";
    if (key == "=") return "equal";
    if (key == ".") return "period";
    if (key == ",") return "comma";
    if (key == "/") return "slash";
    if (key == ";") return "semicolon";
    if (key == "'") return "apostrophe";
    if (key == "[") return "bracketleft";
    if (key == "]") return "bracketright";
    if (key == "\\") return "backslash";
    return nullptr;
  }
#endif

  void runLoop() {
    std::string sid = sessionId;
    bool isGhost = (mode == "ghost");

#ifdef __APPLE__
    if (isGhost) {
      int masterFd = -1;
      pid_t ptyPid = ::forkpty(&masterFd, nullptr, nullptr, nullptr);
      if (ptyPid == 0) {
        ::setenv("TERM", "xterm-256color", 1);
        const char* sh = ::access("/bin/zsh", X_OK) == 0 ? "/bin/zsh" : "/bin/sh";
        ::execl(sh, sh, "-i", nullptr);
        ::_exit(127);
      }
      if (masterFd >= 0) {
        ::fcntl(masterFd, F_SETFL, O_NONBLOCK);
      }

      std::vector<std::string> scrollback = {
        "macOS Ghost Backstage Pty Session Active",
        "Type commands or click Quick Launch to run tools silently."
      };
      std::string curLine;
      const int gw = 960, gh = 540;
      std::vector<uint8_t> rgbBuf;
      sendStatus(sid, "active", "macOS Ghost Backstage PTY visual canvas active (zero user interruption)");

      while (!stopReq && wsPtr && wsPtr->connected) {
        bool dirty = false;
        std::vector<std::string> cmds;
        std::vector<InboundEv> evs;
        {
          std::lock_guard<std::mutex> lk(queueMtx);
          cmds.swap(pendingLaunches);
          pendingInitialGhostApp = false;
          evs.swap(inputEvents);
        }

        if (masterFd >= 0) {
          for (const auto& c : cmds) {
            std::string runStr = c;
            if (c == "terminal") runStr = "uname -a; sw_vers; whoami";
            else if (c == "cmd") runStr = "ls -la";
            runStr += "\n";
            ::write(masterFd, runStr.data(), runStr.size());
          }
          for (const auto& ev : evs) {
            if (ev.kind == "clipboard" && !ev.text.empty()) {
              ::write(masterFd, ev.text.data(), ev.text.size());
            } else if (ev.kind == "key_down") {
              if (ev.key == "Enter") ::write(masterFd, "\n", 1);
              else if (ev.key == "Backspace") ::write(masterFd, "\b", 1);
              else if (ev.key == "Tab") ::write(masterFd, "\t", 1);
              else if (ev.key.size() == 1) ::write(masterFd, ev.key.data(), 1);
            }
          }

          char rbuf[4096];
          ssize_t rn;
          bool inEsc = false;
          while ((rn = ::read(masterFd, rbuf, sizeof(rbuf))) > 0) {
            dirty = true;
            for (ssize_t k = 0; k < rn; ++k) {
              char ch = rbuf[k];
              if (inEsc) {
                if (ch >= '@' && ch <= '~') inEsc = false;
                continue;
              }
              if (ch == 0x1B) { inEsc = true; continue; }
              if (ch == '\r') continue;
              if (ch == '\n') {
                scrollback.push_back(curLine);
                curLine.clear();
                if (scrollback.size() > 80) scrollback.erase(scrollback.begin());
              } else if (ch == '\b' || ch == 0x7F) {
                if (!curLine.empty()) curLine.pop_back();
              } else if (static_cast<unsigned char>(ch) >= 0x20 && static_cast<unsigned char>(ch) <= 0x7E) {
                curLine.push_back(ch);
              }
            }
          }
        }

        if (dirty || scrollback.size() <= 2) {
          std::vector<std::string> dispLines = scrollback;
          if (!curLine.empty()) dispLines.push_back(curLine + "_");
          renderMacGhostConsole(dispLines, gw, gh, rgbBuf);
          std::vector<uint8_t> jpeg;
          if (vitrine_posix_jpeg::encodePixelBufferToJpeg(rgbBuf.data(), gw, gh, gw * 4, 4, true, quality, jpeg)) {
            sendJpegPkt(sid, jpeg.data(), jpeg.size(), gw, gh);
          }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(140));
      }

      if (masterFd >= 0) ::close(masterFd);
      if (ptyPid > 0) {
        ::kill(ptyPid, SIGKILL);
        int st = 0;
        ::waitpid(ptyPid, &st, WNOHANG);
      }
      return;
    }

    // macOS Interactive Remote Control via ScreenCaptureKit helper + CGEventPost input injection
    int lastFrameW = 1280;
    int lastFrameH = 720;
    std::string helperBin = findMacHelperBinary();
    int scPipe[2] = {-1, -1};
    pid_t helperPid = -1;

    if (!helperBin.empty() && ::pipe(scPipe) == 0) {
      helperPid = ::fork();
      if (helperPid == 0) {
        ::close(scPipe[0]);
        ::dup2(scPipe[1], STDOUT_FILENO);
        ::close(scPipe[1]);
        std::string fpsArg = std::to_string(std::max(2, targetFps));
        std::string mwArg = std::to_string(std::max(640, maxWidth));
        const char* argv[] = {
          helperBin.c_str(),
          "--capture-stream",
          "--fps", fpsArg.c_str(),
          "--max-width", mwArg.c_str(),
          nullptr
        };
        ::execv(helperBin.c_str(), const_cast<char* const*>(argv));
        ::_exit(127);
      }
      ::close(scPipe[1]);
      if (helperPid > 0) {
        ::fcntl(scPipe[0], F_SETFL, O_NONBLOCK);
        sendStatus(sid, "active", "macOS interactive ScreenCaptureKit + CGEventPost stream active");
      } else {
        ::close(scPipe[0]);
        scPipe[0] = -1;
      }
    }

    if (scPipe[0] >= 0) {
      std::vector<uint8_t> rxStream;
      rxStream.reserve(256 * 1024);
      auto startedAt = std::chrono::steady_clock::now();
      bool gotFirstFrame = false;

      while (!stopReq && wsPtr && wsPtr->connected) {
        std::vector<InboundEv> evs;
        {
          std::lock_guard<std::mutex> lk(queueMtx);
          evs.swap(inputEvents);
        }
        for (const auto& ev : evs) {
          injectMacOsInput(ev, lastFrameW, lastFrameH);
        }

        struct pollfd pfd{};
        pfd.fd = scPipe[0];
        pfd.events = POLLIN;
        int pr = ::poll(&pfd, 1, 20);
        if (pr > 0) {
          if (pfd.revents & POLLIN) {
            uint8_t tmp[65536];
            ssize_t n;
            while ((n = ::read(scPipe[0], tmp, sizeof(tmp))) > 0) {
              rxStream.insert(rxStream.end(), tmp, tmp + n);
            }
            while (rxStream.size() >= 4) {
              uint32_t flen = (static_cast<uint32_t>(rxStream[0]) << 24) |
                              (static_cast<uint32_t>(rxStream[1]) << 16) |
                              (static_cast<uint32_t>(rxStream[2]) << 8) |
                              static_cast<uint32_t>(rxStream[3]);
              if (flen == 0 || flen > 16u * 1024u * 1024u) {
                rxStream.clear();
                break;
              }
              if (rxStream.size() < 4u + flen) break;
              int fw = lastFrameW, fh = lastFrameH;
              if (parseJpegSofDimensions(rxStream.data() + 4, flen, fw, fh)) {
                lastFrameW = fw;
                lastFrameH = fh;
              }
              sendJpegPkt(sid, rxStream.data() + 4, flen, lastFrameW, lastFrameH);
              gotFirstFrame = true;
              rxStream.erase(rxStream.begin(), rxStream.begin() + 4u + flen);
            }
          }
          if (pfd.revents & (POLLHUP | POLLERR)) break;
        }

        if (!gotFirstFrame &&
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - startedAt).count() > 4500) {
          break; // Fall back to screencapture CLI
        }
      }

      ::close(scPipe[0]);
      if (helperPid > 0) {
        ::kill(helperPid, SIGTERM);
        int st = 0;
        ::waitpid(helperPid, &st, 0);
      }
      if (gotFirstFrame || stopReq) return;
    }

    // Fallback screencapture CLI loop (still delivers CGEventPost input)
    sendStatus(sid, "active", "macOS interactive screen stream via screencapture + CGEventPost");
    while (!stopReq && wsPtr && wsPtr->connected) {
      std::vector<InboundEv> evs;
      {
        std::lock_guard<std::mutex> lk(queueMtx);
        evs.swap(inputEvents);
      }
      for (const auto& ev : evs) {
        injectMacOsInput(ev, lastFrameW, lastFrameH);
      }

      std::string rtRoot = resolveSecureRuntimeRoot();
      std::string capTpl = rtRoot + "/vitrine-cap-" + sanitizeId(sid, "s", 24) + "-XXXXXX";
      std::vector<char> capBuf(capTpl.begin(), capTpl.end());
      capBuf.push_back('\0');
      int capFd = ::mkstemp(capBuf.data());
      if (capFd >= 0) {
        ::fchmod(capFd, 0600);
        ::close(capFd);
        std::string tmpJpg(capBuf.data());
        std::string cmd = "screencapture -x -t jpg -C \"" + tmpJpg + "\" >/dev/null 2>&1";
        if (std::system(cmd.c_str()) == 0 && fileExists(tmpJpg)) {
          std::ifstream ifs(tmpJpg, std::ios::binary);
          if (ifs) {
            std::vector<uint8_t> jpeg((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            if (!jpeg.empty()) {
              parseJpegSofDimensions(jpeg.data(), jpeg.size(), lastFrameW, lastFrameH);
              sendJpegPkt(sid, jpeg.data(), jpeg.size(), lastFrameW, lastFrameH);
            }
          }
        }
        ::unlink(tmpJpg.c_str());
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(1000 / std::max(2, targetFps)));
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
      std::string rtRoot = resolveSecureRuntimeRoot();
      std::string cleanSid = sanitizeId(sid, "s", 24);
      ghostXdgDir = rtRoot + "/xdg-" + cleanSid;
      ::mkdir(ghostXdgDir.c_str(), 0700);
      ::chmod(ghostXdgDir.c_str(), 0700);
      ghostXauthPath = rtRoot + "/xauth-" + cleanSid;
      if (!writePrivateXauthFile(ghostXauthPath, targetDisp.substr(1))) {
        sendStatus(sid, "error", "Failed to provision private Xauthority cookie for Ghost Session");
        cleanupGhostProcesses();
        if (hXtst) ::dlclose(hXtst);
        ::dlclose(hX11);
        return;
      }

      std::string xvfbCmd = xvfbBin + " " + targetDisp + " -screen 0 1280x720x24 -nolisten tcp -auth \"" + ghostXauthPath + "\"";
      xvfbPid = spawnOnDisplay("", xvfbCmd);

      std::string dispSock = "/tmp/.X11-unix/X" + targetDisp.substr(1);
      ::setenv("XAUTHORITY", ghostXauthPath.c_str(), 1);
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
        runWaylandPortalLoop(sid);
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

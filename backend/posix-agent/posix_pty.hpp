#pragma once

#include "posix_common.hpp"
#include <fcntl.h>
#include <grp.h>
#include <mutex>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>
#include <vector>

namespace vitrine_posix {

inline std::string detectActiveConsoleUserForPty() {
#ifdef __APPLE__
  std::string u = trimStr(runSimpleCmd("stat -f %Su /dev/console 2>/dev/null"));
  if (u == "root" || u == "loginwindow" || u == "_windowserver") return "";
  return u;
#else
  std::string u = trimStr(runSimpleCmd(
    "(loginctl list-sessions --no-legend 2>/dev/null | awk '$3 != \"\" && $3 != \"root\" && $3 != \"gdm\" && $3 != \"lightdm\" && $3 != \"sddm\" {print $3; exit}'; "
    "who 2>/dev/null | awk '$1 != \"\" && $1 != \"root\" {print $1; exit}') | head -n1"));
  return u;
#endif
}

inline std::string posixBase64DecodeStr(const std::string& in) {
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

struct PosixPtySession {
  std::string ptyId;
  int masterFd = -1;
  pid_t pid = -1;
  WsClient* ws = nullptr;
  std::mutex* sendMtx = nullptr;
  pthread_t readerThread{};
  bool hasThread = false;
  volatile bool closed = false;
};

inline void posixPtySendSafe(PosixPtySession* s, const std::string& json) {
  if (!s || !s->ws || s->closed) return;
  if (s->sendMtx) s->sendMtx->lock();
  if (s->ws->connected) {
    s->ws->sendText(json);
  }
  if (s->sendMtx) s->sendMtx->unlock();
}

inline void* posixPtyReaderProc(void* arg) {
  auto* s = reinterpret_cast<PosixPtySession*>(arg);
  if (!s) return nullptr;
  uint8_t buf[4096];
  while (!s->closed && s->masterFd >= 0) {
    struct pollfd pfd{};
    pfd.fd = s->masterFd;
    pfd.events = POLLIN;
    int pr = ::poll(&pfd, 1, 200);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) continue;
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
      ssize_t nLast = ::read(s->masterFd, buf, sizeof(buf));
      if (nLast > 0) {
        std::string b64 = base64Encode(buf, static_cast<size_t>(nLast));
        posixPtySendSafe(s, "{\"type\":\"pty_output\",\"ptyId\":\"" + jsonEscape(s->ptyId) + "\",\"dataB64\":\"" + b64 + "\"}");
      }
      break;
    }
    if (pfd.revents & POLLIN) {
      ssize_t n = ::read(s->masterFd, buf, sizeof(buf));
      if (n <= 0) break;
      std::string b64 = base64Encode(buf, static_cast<size_t>(n));
      posixPtySendSafe(s, "{\"type\":\"pty_output\",\"ptyId\":\"" + jsonEscape(s->ptyId) + "\",\"dataB64\":\"" + b64 + "\"}");
    }
  }
  posixPtySendSafe(s, "{\"type\":\"pty_exit\",\"ptyId\":\"" + jsonEscape(s->ptyId) + "\",\"reason\":\"Shell process exited\"}");
  return nullptr;
}

class PosixPtyManager {
 public:
  ~PosixPtyManager() { closeAll(); }

  void open(const std::string& ptyId, const std::string& shell, const std::string& runAs, int cols, int rows, WsClient* ws) {
    if (ptyId.empty() || !ws) return;
    close(ptyId);

    bool wantUser = (toLowerAscii(runAs) == "user");
    bool dropPrivs = false;
    uid_t targetUid = 0;
    gid_t targetGid = 0;
    std::string targetUser;
    std::string targetHome;

    if (wantUser && ::geteuid() == 0) {
      targetUser = detectActiveConsoleUserForPty();
      struct passwd* pw = !targetUser.empty() ? ::getpwnam(targetUser.c_str()) : nullptr;
      if (!pw || pw->pw_uid == 0) {
        std::string errMsg = "\r\n[Vitrine PTY] No active non-root desktop user session found for User-context terminal.\r\n";
        std::string b64 = base64Encode(reinterpret_cast<const uint8_t*>(errMsg.data()), errMsg.size());
        sendMtx_.lock();
        if (ws->connected) {
          ws->sendText("{\"type\":\"pty_ready\",\"ptyId\":\"" + jsonEscape(ptyId) + "\",\"protocol\":\"vitrine-posix-error\"}");
          ws->sendText("{\"type\":\"pty_output\",\"ptyId\":\"" + jsonEscape(ptyId) + "\",\"dataB64\":\"" + b64 + "\"}");
          ws->sendText("{\"type\":\"pty_exit\",\"ptyId\":\"" + jsonEscape(ptyId) + "\",\"reason\":\"User session unavailable\"}");
        }
        sendMtx_.unlock();
        return;
      }
      targetUid = pw->pw_uid;
      targetGid = pw->pw_gid;
      targetHome = pw->pw_dir ? pw->pw_dir : "/tmp";
      dropPrivs = true;
    }

    int mfd = ::posix_openpt(O_RDWR | O_NOCTTY);
    if (mfd < 0) return;
    if (::grantpt(mfd) != 0 || ::unlockpt(mfd) != 0) {
      ::close(mfd);
      return;
    }
    char slaveName[128] = {0};
#ifdef __APPLE__
    if (::ptsname_r(mfd, slaveName, sizeof(slaveName)) != 0) {
      const char* p = ::ptsname(mfd);
      if (!p) { ::close(mfd); return; }
      std::snprintf(slaveName, sizeof(slaveName), "%s", p);
    }
#else
    if (::ptsname_r(mfd, slaveName, sizeof(slaveName)) != 0) {
      ::close(mfd);
      return;
    }
#endif
    if (dropPrivs) {
      (void)::chown(slaveName, targetUid, targetGid);
    }

    struct winsize wsz{};
    wsz.ws_col = static_cast<unsigned short>(std::max(20, std::min(400, cols)));
    wsz.ws_row = static_cast<unsigned short>(std::max(10, std::min(200, rows)));
    ::ioctl(mfd, TIOCSWINSZ, &wsz);

    pid_t pid = ::fork();
    if (pid < 0) {
      ::close(mfd);
      return;
    }
    if (pid == 0) {
      ::close(mfd);
      ::setsid();
      int sfd = ::open(slaveName, O_RDWR);
      if (sfd < 0) ::_exit(126);
#ifdef TIOCSCTTY
      ::ioctl(sfd, TIOCSCTTY, 0);
#endif
      ::dup2(sfd, STDIN_FILENO);
      ::dup2(sfd, STDOUT_FILENO);
      ::dup2(sfd, STDERR_FILENO);
      if (sfd > STDERR_FILENO) ::close(sfd);

      if (dropPrivs) {
        ::initgroups(targetUser.c_str(), targetGid);
        if (::setgid(targetGid) != 0 || ::setuid(targetUid) != 0) {
          ::_exit(126);
        }
        ::setenv("HOME", targetHome.c_str(), 1);
        ::setenv("USER", targetUser.c_str(), 1);
        ::setenv("LOGNAME", targetUser.c_str(), 1);
#ifndef __APPLE__
        std::string xdgDir = "/run/user/" + std::to_string(static_cast<unsigned long>(targetUid));
        struct stat stRun{};
        if (::stat(xdgDir.c_str(), &stRun) == 0 && S_ISDIR(stRun.st_mode)) {
          ::setenv("XDG_RUNTIME_DIR", xdgDir.c_str(), 1);
          std::string dbusSock = xdgDir + "/bus";
          if (::access(dbusSock.c_str(), R_OK) == 0) {
            std::string busUri = "unix:path=" + dbusSock;
            ::setenv("DBUS_SESSION_BUS_ADDRESS", busUri.c_str(), 1);
          }
        }
#endif
        (void)::chdir(targetHome.c_str());
      }

      ::setenv("TERM", "xterm-256color", 1);
      std::string shBin = "/bin/bash";
      if (shell == "zsh" && ::access("/bin/zsh", X_OK) == 0) shBin = "/bin/zsh";
      else if (shell == "sh" || ::access("/bin/bash", X_OK) != 0) shBin = "/bin/sh";
      const char* argv[] = {shBin.c_str(), "-i", nullptr};
      ::execv(shBin.c_str(), const_cast<char* const*>(argv));
      ::_exit(127);
    }

    auto* sess = new PosixPtySession();
    sess->ptyId = ptyId;
    sess->masterFd = mfd;
    sess->pid = pid;
    sess->ws = ws;
    sess->sendMtx = &sendMtx_;
    sessions_.push_back(sess);

    posixPtySendSafe(
        sess,
        "{\"type\":\"pty_ready\",\"ptyId\":\"" + jsonEscape(ptyId) +
        "\",\"protocol\":\"vitrine-posix-pty\"}");

    if (::pthread_create(&sess->readerThread, nullptr, posixPtyReaderProc, sess) == 0) {
      sess->hasThread = true;
    }
  }

  void writeInput(const std::string& ptyId, const std::string& dataB64) {
    std::string raw = posixBase64DecodeStr(dataB64);
    if (raw.empty()) return;
    for (auto* s : sessions_) {
      if (s->ptyId == ptyId && s->masterFd >= 0) {
        size_t off = 0;
        while (off < raw.size()) {
          ssize_t n = ::write(s->masterFd, raw.data() + off, raw.size() - off);
          if (n <= 0) break;
          off += static_cast<size_t>(n);
        }
        break;
      }
    }
  }

  void resize(const std::string& ptyId, int cols, int rows) {
    for (auto* s : sessions_) {
      if (s->ptyId == ptyId && s->masterFd >= 0) {
        struct winsize wsz{};
        wsz.ws_col = static_cast<unsigned short>(std::max(20, std::min(400, cols)));
        wsz.ws_row = static_cast<unsigned short>(std::max(10, std::min(200, rows)));
        ::ioctl(s->masterFd, TIOCSWINSZ, &wsz);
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
  void destroySession(PosixPtySession* s) {
    if (!s) return;
    s->closed = true;
    if (s->masterFd >= 0) { ::close(s->masterFd); s->masterFd = -1; }
    if (s->pid > 0) {
      ::kill(s->pid, SIGHUP);
      ::kill(s->pid, SIGKILL);
      int st = 0;
      ::waitpid(s->pid, &st, WNOHANG);
      s->pid = -1;
    }
    if (s->hasThread) {
      ::pthread_join(s->readerThread, nullptr);
      s->hasThread = false;
    }
    delete s;
  }

  std::mutex sendMtx_;
  std::vector<PosixPtySession*> sessions_;
};

}  // namespace vitrine_posix

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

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
  auto isValidDesktopUser = [](const std::string& name) -> bool {
    return !name.empty() && name != "root" && name != "loginwindow" &&
           name != "_windowserver" && name != "nobody";
  };
  struct stat consoleSt{};
  if (::stat("/dev/console", &consoleSt) == 0 && consoleSt.st_uid > 0) {
    struct passwd* pw = ::getpwuid(consoleSt.st_uid);
    if (pw && pw->pw_name) {
      std::string u(pw->pw_name);
      if (isValidDesktopUser(u)) return u;
    }
  }
  std::string u = trimStr(runSimpleCmd("stat -f %Su /dev/console 2>/dev/null"));
  if (isValidDesktopUser(u)) return u;
  u = trimStr(runSimpleCmd(
      "who 2>/dev/null | awk '$1 != \"\" && $1 != \"root\" && $1 != \"loginwindow\" && $1 != \"_windowserver\" {print $1; exit}'"));
  if (isValidDesktopUser(u)) return u;
  return "";
#else
  std::string u = trimStr(runSimpleCmd(
    "(for sid in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do "
    "uname=''; sclass=''; sstate=''; sact=''; stype=''; "
    "for kv in $(loginctl show-session \"$sid\" -p Name -p Class -p State -p Active -p Type 2>/dev/null); do "
    "case \"$kv\" in "
    "Name=*) uname=${kv#Name=};; Class=*) sclass=${kv#Class=};; "
    "State=*) sstate=${kv#State=};; Active=*) sact=${kv#Active=};; Type=*) stype=${kv#Type=};; "
    "esac; done; "
    "if [ \"$sclass\" = \"user\" ] && { [ \"$sstate\" = \"active\" ] || [ \"$sact\" = \"yes\" ]; } && "
    "{ [ \"$stype\" = \"wayland\" ] || [ \"$stype\" = \"x11\" ]; } && "
    "[ -n \"$uname\" ] && [ \"$uname\" != \"root\" ] && [ \"$uname\" != \"gdm\" ] && [ \"$uname\" != \"lightdm\" ] && [ \"$uname\" != \"sddm\" ]; then "
    "printf '%s\\n' \"$uname\"; exit 0; fi; done; "
    "for sid in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do "
    "uname=''; sclass=''; sstate=''; sact=''; "
    "for kv in $(loginctl show-session \"$sid\" -p Name -p Class -p State -p Active 2>/dev/null); do "
    "case \"$kv\" in "
    "Name=*) uname=${kv#Name=};; Class=*) sclass=${kv#Class=};; "
    "State=*) sstate=${kv#State=};; Active=*) sact=${kv#Active=};; "
    "esac; done; "
    "if [ \"$sclass\" = \"user\" ] && { [ \"$sstate\" = \"active\" ] || [ \"$sact\" = \"yes\" ]; } && "
    "[ -n \"$uname\" ] && [ \"$uname\" != \"root\" ] && [ \"$uname\" != \"gdm\" ] && [ \"$uname\" != \"lightdm\" ] && [ \"$uname\" != \"sddm\" ]; then "
    "printf '%s\\n' \"$uname\"; exit 0; fi; done; "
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
  std::atomic<bool> closed{false};
  std::atomic<bool> exited{false};
};

inline void posixPtySendSafe(PosixPtySession* s, const std::string& json) {
  if (!s || !s->ws || s->closed.load()) return;
  if (s->sendMtx) s->sendMtx->lock();
  if (s->ws->connected.load()) {
    s->ws->sendText(json);
  }
  if (s->sendMtx) s->sendMtx->unlock();
}

inline void* posixPtyReaderProc(void* arg) {
  auto* s = reinterpret_cast<PosixPtySession*>(arg);
  if (!s) return nullptr;
  uint8_t buf[4096];
  while (!s->closed.load() && s->masterFd >= 0) {
    struct pollfd pfd{};
    pfd.fd = s->masterFd;
    pfd.events = POLLIN;
    int pr = ::poll(&pfd, 1, 200);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) continue;
    if (pfd.revents & POLLIN) {
      ssize_t n = ::read(s->masterFd, buf, sizeof(buf));
      if (n > 0) {
        std::string b64 = base64Encode(buf, static_cast<size_t>(n));
        posixPtySendSafe(s, "{\"type\":\"pty_output\",\"ptyId\":\"" + jsonEscape(s->ptyId) + "\",\"dataB64\":\"" + b64 + "\"}");
        continue;
      }
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
          !(pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
        continue;
      }
      break;
    }
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
      break;
    }
  }
  posixPtySendSafe(s, "{\"type\":\"pty_exit\",\"ptyId\":\"" + jsonEscape(s->ptyId) + "\",\"reason\":\"Shell process exited\"}");
  s->exited.store(true);
  return nullptr;
}

class PosixPtyManager {
 public:
  ~PosixPtyManager() { closeAll(); }

  void open(const std::string& ptyId, const std::string& shell, const std::string& runAs, int cols, int rows, WsClient* ws) {
    if (ptyId.empty() || !ws) return;
    reapExited();
    close(ptyId);
    if (sessions_.size() >= 16) {
      ws->sendText("{\"type\":\"pty_exit\",\"ptyId\":\"" + jsonEscape(ptyId) + "\",\"reason\":\"Too many active PTY sessions\"}");
      return;
    }

    bool wantUser = (toLowerAscii(runAs) == "user");
    bool dropPrivs = false;
    uid_t targetUid = 0;
    gid_t targetGid = 0;
    std::string targetUser;
    std::string targetHome;
    std::string targetShell;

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
      targetHome = (pw->pw_dir && pw->pw_dir[0]) ? pw->pw_dir : "/tmp";
      if (pw->pw_shell && pw->pw_shell[0] && ::access(pw->pw_shell, X_OK) == 0) {
        targetShell = pw->pw_shell;
      }
      dropPrivs = true;
    }

    int ptFlags = O_RDWR | O_NOCTTY;
#ifdef O_CLOEXEC
    ptFlags |= O_CLOEXEC;
#endif
    int mfd = ::posix_openpt(ptFlags);
    if (mfd < 0) return;
    setFdCloexec(mfd);
    if (::grantpt(mfd) != 0 || ::unlockpt(mfd) != 0) {
      ::close(mfd);
      return;
    }
    int mfl = ::fcntl(mfd, F_GETFL, 0);
    if (mfl >= 0) ::fcntl(mfd, F_SETFL, mfl | O_NONBLOCK);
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
      (void)::chmod(slaveName, 0620);
    }

    struct winsize wsz{};
    wsz.ws_col = static_cast<unsigned short>(std::max(20, std::min(400, cols)));
    wsz.ws_row = static_cast<unsigned short>(std::max(10, std::min(200, rows)));
    ::ioctl(mfd, TIOCSWINSZ, &wsz);

    // Prepare child shell binary, args, and environment strictly BEFORE fork()
    std::string shBin = "/bin/bash";
    if (shell == "zsh") {
      if (::access("/bin/zsh", X_OK) == 0) shBin = "/bin/zsh";
      else if (::access("/usr/bin/zsh", X_OK) == 0) shBin = "/usr/bin/zsh";
    } else if (shell == "sh") {
      shBin = "/bin/sh";
    } else if ((shell.empty() || shell == "default") && !targetShell.empty()) {
      shBin = targetShell;
    } else if (::access("/bin/bash", X_OK) != 0) {
      if (::access("/bin/zsh", X_OK) == 0) shBin = "/bin/zsh";
      else shBin = "/bin/sh";
    }

    std::map<std::string, std::string> envOverrides;
    envOverrides["TERM"] = "xterm-256color";
    envOverrides["SHELL"] = shBin;
    const char* curPath = ::getenv("PATH");
    if (!curPath || !curPath[0]) {
#ifdef __APPLE__
      envOverrides["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
#else
      envOverrides["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
#endif
    }
    std::vector<std::string> unsetKeys;
    if (dropPrivs) {
      envOverrides["HOME"] = targetHome;
      envOverrides["USER"] = targetUser;
      envOverrides["LOGNAME"] = targetUser;
      unsetKeys.push_back("TMPDIR");
#ifndef __APPLE__
      std::string xdgDir = "/run/user/" + std::to_string(static_cast<unsigned long>(targetUid));
      struct stat stRun{};
      if (::stat(xdgDir.c_str(), &stRun) == 0 && S_ISDIR(stRun.st_mode)) {
        envOverrides["XDG_RUNTIME_DIR"] = xdgDir;
        std::string dbusSock = xdgDir + "/bus";
        if (::access(dbusSock.c_str(), R_OK) == 0) {
          envOverrides["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + dbusSock;
        }
      }
#endif
    }
    std::vector<std::string> childEnvStorage;
    std::vector<char*> childEnvp;
    buildMergedEnv(envOverrides, childEnvStorage, childEnvp, unsetKeys);
    const char* childArgv[] = {shBin.c_str(), "-i", nullptr};

    std::vector<gid_t> supGroups;
    if (dropPrivs) {
      long scMaxGroups = ::sysconf(_SC_NGROUPS_MAX);
      size_t maxSupGroups = (scMaxGroups > 0) ? static_cast<size_t>(scMaxGroups) : 16;
#ifdef NGROUPS_MAX
      if (NGROUPS_MAX > 0 && static_cast<size_t>(NGROUPS_MAX) < maxSupGroups) {
        maxSupGroups = static_cast<size_t>(NGROUPS_MAX);
      }
#endif
      if (maxSupGroups == 0) maxSupGroups = 1;

      int ngroups = 64;
#ifdef __APPLE__
      std::vector<int> rawGids(static_cast<size_t>(ngroups), static_cast<int>(targetGid));
      int gr = ::getgrouplist(targetUser.c_str(), static_cast<int>(targetGid), rawGids.data(), &ngroups);
      if (gr < 0 && ngroups > 0 && ngroups <= 1024) {
        rawGids.resize(static_cast<size_t>(ngroups));
        gr = ::getgrouplist(targetUser.c_str(), static_cast<int>(targetGid), rawGids.data(), &ngroups);
      }
      supGroups.push_back(targetGid);
      if (ngroups > 0) {
        int limit = std::min(ngroups, static_cast<int>(rawGids.size()));
        for (int i = 0; i < limit && supGroups.size() < maxSupGroups; ++i) {
          gid_t g = static_cast<gid_t>(rawGids[static_cast<size_t>(i)]);
          if (std::find(supGroups.begin(), supGroups.end(), g) == supGroups.end()) {
            supGroups.push_back(g);
          }
        }
      }
#else
      supGroups.resize(static_cast<size_t>(ngroups), targetGid);
      int gr = ::getgrouplist(targetUser.c_str(), targetGid, supGroups.data(), &ngroups);
      if (gr < 0 && ngroups > 0 && ngroups <= 1024) {
        supGroups.resize(static_cast<size_t>(ngroups));
        gr = ::getgrouplist(targetUser.c_str(), targetGid, supGroups.data(), &ngroups);
      }
      if (gr >= 0 && ngroups > 0) {
        supGroups.resize(static_cast<size_t>(ngroups));
        if (supGroups.size() > maxSupGroups) supGroups.resize(maxSupGroups);
      } else {
        supGroups.clear();
      }
      if (supGroups.empty()) supGroups.push_back(targetGid);
#endif
    }

    pid_t pid = ::fork();
    if (pid < 0) {
      ::close(mfd);
      return;
    }
    if (pid == 0) {
      ::signal(SIGPIPE, SIG_DFL);
      ::signal(SIGINT, SIG_DFL);
      ::signal(SIGTERM, SIG_DFL);
      ::signal(SIGQUIT, SIG_DFL);
      ::signal(SIGHUP, SIG_DFL);
      ::signal(SIGCHLD, SIG_DFL);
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
      closeAllFdsFrom(STDERR_FILENO + 1);

      if (dropPrivs) {
#ifdef __APPLE__
        if (::setgroups(static_cast<int>(supGroups.size()), supGroups.data()) != 0) {
          gid_t primaryOnly[1] = {targetGid};
          if (::setgroups(1, primaryOnly) != 0 && errno != EINVAL) {
            ::_exit(126);
          }
        }
#else
        if (::setgroups(supGroups.size(), supGroups.data()) != 0) {
          gid_t primaryOnly[1] = {targetGid};
          if (::setgroups(1, primaryOnly) != 0 && errno != EINVAL) {
            ::_exit(126);
          }
        }
#endif
        if (::setgid(targetGid) != 0 || ::setuid(targetUid) != 0) {
          ::_exit(126);
        }
        if (::chdir(targetHome.c_str()) != 0) {
          (void)::chdir("/tmp");
        }
      }

      ::execve(shBin.c_str(), const_cast<char* const*>(childArgv), childEnvp.data());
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
        int64_t deadline = getMonotonicMs() + 2000;
        while (off < raw.size()) {
          ssize_t n = ::write(s->masterFd, raw.data() + off, raw.size() - off);
          if (n > 0) {
            off += static_cast<size_t>(n);
            continue;
          }
          if (n < 0 && errno == EINTR) continue;
          if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int64_t rem = deadline - getMonotonicMs();
            if (rem <= 0) break;
            struct pollfd pfd{s->masterFd, POLLOUT, 0};
            if (::poll(&pfd, 1, static_cast<int>(rem)) <= 0) break;
            continue;
          }
          break;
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
    reapExited();
    for (size_t i = 0; i < sessions_.size(); i++) {
      if (sessions_[i]->ptyId == ptyId) {
        destroySession(sessions_[i]);
        sessions_.erase(sessions_.begin() + i);
        break;
      }
    }
  }

  void reapExited() {
    for (size_t i = 0; i < sessions_.size();) {
      if (sessions_[i]->exited.load()) {
        destroySession(sessions_[i]);
        sessions_.erase(sessions_.begin() + i);
      } else {
        ++i;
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
    s->closed.store(true);
    if (s->pid > 0) {
      ::kill(-s->pid, SIGHUP);
      ::kill(s->pid, SIGHUP);
      ::kill(-s->pid, SIGKILL);
      ::kill(s->pid, SIGKILL);
    }
    if (s->hasThread) {
      ::pthread_join(s->readerThread, nullptr);
      s->hasThread = false;
    }
    if (s->masterFd >= 0) {
      ::close(s->masterFd);
      s->masterFd = -1;
    }
    if (s->pid > 0) {
      int st = 0;
      while (::waitpid(s->pid, &st, 0) < 0 && errno == EINTR) {}
      s->pid = -1;
    }
    delete s;
  }

  std::mutex sendMtx_;
  std::vector<PosixPtySession*> sessions_;
};

}  // namespace vitrine_posix

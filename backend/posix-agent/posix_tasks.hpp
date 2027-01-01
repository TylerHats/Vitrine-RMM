// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include "posix_common.hpp"
#include "posix_telemetry.hpp"
#include "../windows-agent/ed25519_verify.hpp"

#include <atomic>
#include <condition_variable>
#include <deque>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <grp.h>
#include <memory>
#include <mutex>
#include <pwd.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#ifndef __APPLE__
#include <sys/ioctl.h>
#include <termios.h>
#endif
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

namespace vitrine_posix {

inline bool isSafeParamKey(const std::string& k) {
  if (k.rfind("VITRINE_PARAM_", 0) != 0 || k.size() > 80) return false;
  for (size_t i = 14; i < k.size(); i++) {
    unsigned char uc = static_cast<unsigned char>(k[i]);
    if (!std::isalnum(uc) && k[i] != '_') return false;
  }
  return k.size() > 14;
}

inline bool isAllowedTaskRuntimeEnvKey(const std::string& k) {
  if (isSafeParamKey(k)) return true;
  return k == "VITRINE_C_MSG" || k == "VITRINE_C_TSEC" ||
         k == "VITRINE_B_TITLE" || k == "VITRINE_B_MSG" ||
         k == "VITRINE_B_URL" || k == "VITRINE_B_REBOOT";
}

inline bool isSafeRpcEnvKey(const std::string& k) {
  if (k.empty() || k.size() > 80) return false;
  unsigned char c0 = static_cast<unsigned char>(k[0]);
  if (!std::isalpha(c0) && k[0] != '_') return false;
  for (size_t i = 1; i < k.size(); ++i) {
    unsigned char uc = static_cast<unsigned char>(k[i]);
    if (!std::isalnum(uc) && k[i] != '_') return false;
  }
  if (k.rfind("LD_", 0) == 0 || k.rfind("DYLD_", 0) == 0 || k.rfind("BASH_FUNC_", 0) == 0) {
    return false;
  }
  if (k == "IFS" || k == "BASH_ENV" || k == "ENV" || k == "CDPATH" ||
      k == "PS4" || k == "PROMPT_COMMAND" || k == "SHELLOPTS" ||
      k == "BASHOPTS" || k == "PATH") {
    return false;
  }
  return true;
}

inline std::string sanitizeConsentReqId(const std::string& raw) {
  std::string out;
  out.reserve(std::min<size_t>(raw.size(), 64));
  for (unsigned char c : raw) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_' || c == '-') {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('_');
    }
    if (out.size() >= 64) break;
  }
  return out.empty() ? "req" : out;
}

inline bool isSafeHttpUrl(const std::string& url) {
  if (url.empty() || url.size() > 2048) return false;
  if (url.rfind("http://", 0) != 0 && url.rfind("https://", 0) != 0) return false;
  for (unsigned char c : url) {
    if (c <= 0x20 || c == 0x7F) return false;
  }
  return true;
}

inline bool isSafePkgName(const std::string& pkg) {
  if (pkg.empty() || pkg.size() > 128 || pkg[0] == '-' || pkg.find("..") != std::string::npos) return false;
  for (char c : pkg) {
    unsigned char uc = static_cast<unsigned char>(c);
    if (!std::isalnum(uc) && c != '.' && c != '_' && c != '+' && c != '-' && c != ':' && c != '/') return false;
  }
  return true;
}

inline std::string resolveExePath(const std::string& binName) {
  if (binName.empty()) return "";
  if (binName[0] == '/') return (::access(binName.c_str(), X_OK) == 0) ? binName : "";
  const char* pathEnv = ::getenv("PATH");
  std::string pathList = (pathEnv && pathEnv[0]) ? pathEnv : "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
  std::istringstream iss(pathList);
  std::string dir;
  while (std::getline(iss, dir, ':')) {
    if (dir.empty()) continue;
    std::string full = dir + "/" + binName;
    if (::access(full.c_str(), X_OK) == 0) return full;
  }
  return "";
}

struct PosixGuiSession {
  std::string user;
  uid_t uid = 0;
  gid_t gid = 0;
  std::string home;
  std::string display;
  std::string waylandDisplay;
  std::string xdgRuntimeDir;
  std::string dbusAddr;
};

inline bool resolveActiveGuiSession(PosixGuiSession& out) {
  out = PosixGuiSession{};
#ifdef __APPLE__
  std::string u = trimStr(runSimpleCmd("stat -f %Su /dev/console 2>/dev/null || true"));
  if (u.empty() || u == "root" || u == "loginwindow" || u == "_windowserver") return false;
  struct passwd* pw = ::getpwnam(u.c_str());
  if (!pw || pw->pw_uid == 0) return false;
  out.user = u;
  out.uid = pw->pw_uid;
  out.gid = pw->pw_gid;
  out.home = (pw->pw_dir && pw->pw_dir[0]) ? pw->pw_dir : "/tmp";
  return true;
#else
  std::string info = trimStr(runSimpleCmd(
      "for sid in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do "
      "  props=$(loginctl show-session \"$sid\" -p Name -p Class -p State -p Active -p Type -p Display 2>/dev/null); "
      "  u=''; cls=''; st=''; act=''; typ=''; dsp=''; "
      "  while IFS='=' read -r k v; do case \"$k\" in "
      "    Name) u=$v;; Class) cls=$v;; State) st=$v;; Active) act=$v;; Type) typ=$v;; Display) dsp=$v;; "
      "  esac; done <<EOF\n$props\nEOF\n"
      "  if [ \"$cls\" = \"user\" ] && { [ \"$st\" = \"active\" ] || [ \"$act\" = \"yes\" ]; } && "
      "     { [ \"$typ\" = \"x11\" ] || [ \"$typ\" = \"wayland\" ]; } && [ -n \"$u\" ] && [ \"$u\" != \"root\" ]; then "
      "    printf '%s\\t%s\\n' \"$u\" \"$dsp\"; exit 0; fi; "
      "done"));
  std::string u;
  std::string disp;
  if (!info.empty()) {
    size_t tab = info.find('\t');
    u = trimStr(tab == std::string::npos ? info : info.substr(0, tab));
    if (tab != std::string::npos) disp = trimStr(info.substr(tab + 1));
  }
  if (u.empty()) {
    u = trimStr(runSimpleCmd("who 2>/dev/null | awk '$1 != \"\" && $1 != \"root\" {print $1; exit}'"));
  }
  if (u.empty()) return false;
  struct passwd* pw = ::getpwnam(u.c_str());
  if (!pw || pw->pw_uid == 0) return false;
  out.user = u;
  out.uid = pw->pw_uid;
  out.gid = pw->pw_gid;
  out.home = (pw->pw_dir && pw->pw_dir[0]) ? pw->pw_dir : "/tmp";
  out.display = !disp.empty() ? disp : ":0";
  std::string xdg = "/run/user/" + std::to_string(static_cast<unsigned long>(out.uid));
  struct stat stRun{};
  if (::stat(xdg.c_str(), &stRun) == 0 && S_ISDIR(stRun.st_mode)) {
    out.xdgRuntimeDir = xdg;
    std::string busSock = xdg + "/bus";
    if (::access(busSock.c_str(), R_OK) == 0) {
      out.dbusAddr = "unix:path=" + busSock;
    }
    std::string w0 = xdg + "/wayland-0";
    if (::access(w0.c_str(), R_OK) == 0) {
      out.waylandDisplay = "wayland-0";
    }
  }
  return true;
#endif
}

inline bool runDirectTool(
    const std::string& binPath,
    const std::vector<std::string>& args,
    const std::map<std::string, std::string>& envOverrides,
    const PosixGuiSession* dropToUser,
    int timeoutSec,
    bool waitForExit,
    int& outExitCode,
    std::string& outStdout) {
  outExitCode = 1;
  outStdout.clear();
  if (binPath.empty()) return false;

  std::vector<std::string> argvStorage;
  argvStorage.reserve(args.size() + 1);
  argvStorage.push_back(binPath);
  for (const auto& a : args) argvStorage.push_back(a);
  std::vector<char*> argvPtrs;
  argvPtrs.reserve(argvStorage.size() + 1);
  for (auto& s : argvStorage) argvPtrs.push_back(&s[0]);
  argvPtrs.push_back(nullptr);

  std::map<std::string, std::string> env = envOverrides;
  bool doDrop = (dropToUser && ::geteuid() == 0 && dropToUser->uid != 0);
  if (doDrop) {
    env["HOME"] = dropToUser->home;
    env["USER"] = dropToUser->user;
    env["LOGNAME"] = dropToUser->user;
    if (!dropToUser->display.empty()) env["DISPLAY"] = dropToUser->display;
    if (!dropToUser->waylandDisplay.empty()) env["WAYLAND_DISPLAY"] = dropToUser->waylandDisplay;
    if (!dropToUser->xdgRuntimeDir.empty()) env["XDG_RUNTIME_DIR"] = dropToUser->xdgRuntimeDir;
    if (!dropToUser->dbusAddr.empty()) env["DBUS_SESSION_BUS_ADDRESS"] = dropToUser->dbusAddr;
  }
  std::vector<std::string> envStorage;
  std::vector<char*> envPtrs;
  buildMergedEnv(env, envStorage, envPtrs);

  int outPipe[2]{-1, -1};
  if (waitForExit) {
    if (::pipe(outPipe) != 0) return false;
    setFdCloexec(outPipe[0]);
    setFdCloexec(outPipe[1]);
  }

  std::vector<gid_t> supGroups;
  if (doDrop) {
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
    std::vector<int> rawGids(static_cast<size_t>(ngroups), static_cast<int>(dropToUser->gid));
    int gr = ::getgrouplist(dropToUser->user.c_str(), static_cast<int>(dropToUser->gid), rawGids.data(), &ngroups);
    if (gr < 0 && ngroups > 0 && ngroups <= 1024) {
      rawGids.resize(static_cast<size_t>(ngroups));
      gr = ::getgrouplist(dropToUser->user.c_str(), static_cast<int>(dropToUser->gid), rawGids.data(), &ngroups);
    }
    supGroups.push_back(dropToUser->gid);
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
    std::vector<gid_t> rawGids(static_cast<size_t>(ngroups), dropToUser->gid);
    int gr = ::getgrouplist(dropToUser->user.c_str(), dropToUser->gid, rawGids.data(), &ngroups);
    if (gr < 0 && ngroups > 0 && ngroups <= 1024) {
      rawGids.resize(static_cast<size_t>(ngroups));
      gr = ::getgrouplist(dropToUser->user.c_str(), dropToUser->gid, rawGids.data(), &ngroups);
    }
    supGroups.push_back(dropToUser->gid);
    if (gr >= 0 && ngroups > 0) {
      int limit = std::min(ngroups, static_cast<int>(rawGids.size()));
      for (int i = 0; i < limit && supGroups.size() < maxSupGroups; ++i) {
        gid_t g = rawGids[static_cast<size_t>(i)];
        if (std::find(supGroups.begin(), supGroups.end(), g) == supGroups.end()) {
          supGroups.push_back(g);
        }
      }
    }
#endif
  }

  pid_t pid = ::fork();
  if (pid < 0) {
    if (waitForExit) { ::close(outPipe[0]); ::close(outPipe[1]); }
    return false;
  }
  if (pid == 0) {
    ::signal(SIGPIPE, SIG_DFL);
    if (!waitForExit) {
      pid_t gpid = ::fork();
      if (gpid < 0) ::_exit(127);
      if (gpid > 0) ::_exit(0);
    }
    ::setsid();
    int devNull = ::open("/dev/null", O_RDWR);
    if (devNull >= 0) {
      ::dup2(devNull, STDIN_FILENO);
      ::dup2(devNull, STDERR_FILENO);
      if (!waitForExit) ::dup2(devNull, STDOUT_FILENO);
    }
    if (waitForExit) {
      ::dup2(outPipe[1], STDOUT_FILENO);
    }
    closeAllFdsFrom(STDERR_FILENO + 1);
    if (doDrop) {
#ifdef __APPLE__
      if (::setgroups(static_cast<int>(supGroups.size()), supGroups.data()) != 0) {
        gid_t primaryOnly[1] = {dropToUser->gid};
        if (::setgroups(1, primaryOnly) != 0 && errno != EINVAL) {
          ::_exit(126);
        }
      }
#else
      if (::setgroups(supGroups.size(), supGroups.data()) != 0) {
        gid_t primaryOnly[1] = {dropToUser->gid};
        if (::setgroups(1, primaryOnly) != 0 && errno != EINVAL) {
          ::_exit(126);
        }
      }
#endif
      if (::setgid(dropToUser->gid) != 0 || ::setuid(dropToUser->uid) != 0) ::_exit(126);
      (void)::chdir(dropToUser->home.c_str());
    }
    ::execve(binPath.c_str(), argvPtrs.data(), envPtrs.data());
    ::_exit(127);
  }

  if (!waitForExit) {
    int st = 0;
    while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    outExitCode = 0;
    return true;
  }

  ::close(outPipe[1]);
  int fl = ::fcntl(outPipe[0], F_GETFL, 0);
  if (fl >= 0) ::fcntl(outPipe[0], F_SETFL, fl | O_NONBLOCK);
  int64_t deadline = getMonotonicMs() + static_cast<int64_t>(std::max(1, timeoutSec)) * 1000LL;
  char buf[2048];
  bool timedOut = false;
  while (outStdout.size() < 256 * 1024) {
    int64_t rem = deadline - getMonotonicMs();
    if (rem <= 0) { timedOut = true; break; }
    struct pollfd pf{outPipe[0], POLLIN, 0};
    int pr = ::poll(&pf, 1, static_cast<int>(rem));
    if (pr < 0 && errno == EINTR) continue;
    if (pr <= 0) { timedOut = (pr == 0); break; }
    ssize_t n = ::read(outPipe[0], buf, sizeof(buf));
    if (n > 0) {
      outStdout.append(buf, static_cast<size_t>(n));
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
    break;
  }
  ::close(outPipe[0]);
  if (timedOut) {
    ::kill(-pid, SIGKILL);
    ::kill(pid, SIGKILL);
  }
  int st = 0;
  while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  if (timedOut) {
    outExitCode = 124;
  } else if (WIFEXITED(st)) {
    outExitCode = WEXITSTATUS(st);
  }
  return true;
}

inline std::string getServiceSlug(const JsonVal& cfg, const JsonVal& ident) {
  std::string raw = ident.getStr("serviceSlug");
  if (raw.empty()) raw = cfg.getStr("ServiceName");
  return toLowerAscii(sanitizeId(raw, "vitrineagent", 48));
}

inline bool isQuickSupportBaseDir(const std::string& p) {
  return p.find("/.local") != std::string::npos || p.find("-quicksupport") != std::string::npos;
}

inline std::string getTrayDir(const JsonVal& cfg, const JsonVal& ident, const std::string& baseDir) {
  if (cfg.getBool("isQuickSupport", false) || isQuickSupportBaseDir(baseDir) ||
      baseDir.find("Application Support") != std::string::npos) {
    return baseDir + "/tray";
  }
  return "/var/lib/" + getServiceSlug(cfg, ident) + "/tray";
}

inline int openVerifiedDirFd(const std::string& dirPath, struct stat* outSt = nullptr) {
  if (dirPath.empty()) return -1;
  int flags = O_RDONLY | O_NOFOLLOW;
#ifdef O_DIRECTORY
  flags |= O_DIRECTORY;
#endif
#ifdef O_CLOEXEC
  flags |= O_CLOEXEC;
#endif
  int fd = ::open(dirPath.c_str(), flags);
  if (fd < 0) return -1;
  setFdCloexec(fd);
  struct stat st{};
  if (::fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
    ::close(fd);
    return -1;
  }
  if (outSt) *outSt = st;
  return fd;
}

inline bool ensureRootOwnedInboxDir(const std::string& inboxDir, bool isQuickSupport) {
  ensureDir(inboxDir, isQuickSupport ? 0700 : 0755);
  struct stat st{};
  int fd = openVerifiedDirFd(inboxDir, &st);
  if (fd < 0) return false;
  if (isQuickSupport) {
    bool ok = (::fchmod(fd, 0700) == 0);
    ::close(fd);
    return ok;
  }
  bool ok = true;
  if (::geteuid() == 0) {
    if (st.st_uid != 0 || st.st_gid != 0) {
      if (::fchown(fd, 0, 0) != 0) ok = false;
    }
    if (::fchmod(fd, 0755) != 0) ok = false;
  }
  ::close(fd);
  return ok;
}

inline bool ensureUserOwnedOutboxDir(const std::string& outboxDir, bool isQuickSupport, const PosixGuiSession* guiSess) {
  ensureDir(outboxDir, 0700);
  struct stat st{};
  int fd = openVerifiedDirFd(outboxDir, &st);
  if (fd < 0) return false;
  bool ok = true;
  if (!isQuickSupport && ::geteuid() == 0 && guiSess && guiSess->uid != 0) {
    if (st.st_uid != guiSess->uid || st.st_gid != guiSess->gid) {
      if (::fchown(fd, guiSess->uid, guiSess->gid) != 0) ok = false;
    }
  }
  if (::fchmod(fd, 0700) != 0) ok = false;
  ::close(fd);
  return ok;
}

inline void writeAgentStatusFile(
    const std::string& trayDir,
    bool online,
    int64_t lastOkEpoch,
    int64_t lastAttemptEpoch,
    int64_t intervalSec,
    int statusCode,
    const std::string& transport) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)trayDir; (void)online; (void)lastOkEpoch; (void)lastAttemptEpoch; (void)intervalSec; (void)statusCode; (void)transport;
  return;
#else
  if (trayDir.empty()) return;
  ensureDir(trayDir, 0755);
  std::ostringstream js;
  js << "{\"online\":" << (online ? "true" : "false")
     << ",\"connected\":" << (online ? "true" : "false")
     << ",\"lastOkEpoch\":" << lastOkEpoch
     << ",\"lastCheckinEpoch\":" << lastOkEpoch
     << ",\"lastSeenEpoch\":" << lastOkEpoch
     << ",\"lastAttemptEpoch\":" << lastAttemptEpoch
     << ",\"intervalSec\":" << intervalSec
     << ",\"statusCode\":" << statusCode
     << ",\"transport\":\"" << jsonEscape(transport) << "\"}";
  writeTextFileAtomic(trayDir + "/agent-status.json", js.str(), 0644);
#endif
}

inline void pruneTrayInboxDir(const std::string& inboxDir) {
  DIR* d = ::opendir(inboxDir.c_str());
  if (!d) return;
  std::vector<std::pair<std::string, time_t>> items;
  struct dirent* ent = nullptr;
  while ((ent = ::readdir(d)) != nullptr) {
    std::string fn = ent->d_name;
    if (fn.rfind("inbox-", 0) == 0 && fn.size() > 11 && fn.compare(fn.size() - 5, 5, ".json") == 0) {
      std::string fp = inboxDir + "/" + fn;
      struct stat st{};
      if (::lstat(fp.c_str(), &st) == 0) {
        items.emplace_back(std::move(fp), st.st_mtime);
      }
    }
  }
  ::closedir(d);
  std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
  time_t cutoff = std::time(nullptr) - 21600;  // 6h retention
  for (size_t i = 0; i < items.size(); ++i) {
    if ((items.size() > 40 && i < items.size() - 40) || items[i].second < cutoff) {
      ::unlink(items[i].first.c_str());
    }
  }
}

inline void enqueueTrayInboxItem(const std::string& trayDir, uint64_t seq, const std::string& itemJson, bool headlessMode) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)trayDir; (void)seq; (void)itemJson; (void)headlessMode;
  return;
#else
  if (headlessMode || trayDir.empty()) return;
  bool isQs = isQuickSupportBaseDir(trayDir) || (::geteuid() != 0);
  ensureDir(trayDir, isQs ? 0700 : 0755);
  PosixGuiSession guiSess;
  bool hasGui = resolveActiveGuiSession(guiSess);
  std::string inboxDir = trayDir + "/inbox";
  if (!ensureRootOwnedInboxDir(inboxDir, isQs)) return;
  ensureUserOwnedOutboxDir(trayDir + "/outbox", isQs, hasGui ? &guiSess : nullptr);

  char name[512];
  std::snprintf(name, sizeof(name), "%s/inbox-%lld-%llu.json",
                inboxDir.c_str(),
                static_cast<long long>(std::time(nullptr)),
                static_cast<unsigned long long>(seq));
  mode_t fMode = isQs ? 0600 : 0644;
  writeTextFileAtomic(name, itemJson, fMode);
  pruneTrayInboxDir(inboxDir);
#endif
}

// Shared nonce registry used by both tray inbox issue and outbox verification
inline bool managePosixRebootNonceRegistry(bool isIssue, std::string& nonceInOut) {
  static std::mutex mtx;
  static std::unordered_map<std::string, int64_t> active;
  int64_t now = getMonotonicMs() / 1000;
  std::lock_guard<std::mutex> lk(mtx);
  for (auto it = active.begin(); it != active.end();) {
    if (it->second <= now) it = active.erase(it);
    else ++it;
  }
  if (isIssue) {
    uint8_t rnd[16]{};
    if (!fillCsprngBytes(rnd, sizeof(rnd))) {
      nonceInOut.clear();
      return false;
    }
    char hex[33]{};
    for (size_t i = 0; i < sizeof(rnd); ++i) std::snprintf(hex + i * 2, 3, "%02x", rnd[i]);
    nonceInOut = hex;
    active[nonceInOut] = now + 1800;
    return true;
  }
  if (nonceInOut.empty()) return false;
  auto it = active.find(nonceInOut);
  if (it == active.end() || it->second <= now) return false;
  active.erase(it);
  return true;
}

// Deduplicates consent responses across flushTrayOutbox and async watchdog threads
inline bool managePosixConsentRegistry(int op /* 0=register, 1=isPending, 2=claim */, const std::string& reqId, int ttlSec = 300) {
  static std::mutex mtx;
  static std::unordered_map<std::string, int64_t> pending;
  static std::deque<std::string> doneOrder;
  static std::unordered_set<std::string> doneSet;
  if (reqId.empty()) return false;
  int64_t now = getMonotonicMs() / 1000;
  std::lock_guard<std::mutex> lk(mtx);
  for (auto it = pending.begin(); it != pending.end();) {
    if (it->second <= now) it = pending.erase(it);
    else ++it;
  }
  if (op == 0) {
    if (doneSet.count(reqId) > 0) return false;
    pending[reqId] = now + std::max(10, ttlSec + 30);
    return true;
  }
  if (op == 1) {
    return pending.count(reqId) > 0 && doneSet.count(reqId) == 0;
  }
  // op == 2: claim (returns true once per reqId)
  if (doneSet.count(reqId) > 0) return false;
  pending.erase(reqId);
  doneSet.insert(reqId);
  doneOrder.push_back(reqId);
  while (doneOrder.size() > 512) {
    doneSet.erase(doneOrder.front());
    doneOrder.pop_front();
  }
  return true;
}

inline bool readOutboxFdSafe(int fd, std::string& outRaw, bool enforceUidCheck, uid_t allowedConsoleUid) {
  outRaw.clear();
  if (fd < 0) return false;
  setFdCloexec(fd);
  struct stat st{};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > 65536) {
    ::close(fd);
    return false;
  }
  if (enforceUidCheck && ::geteuid() == 0) {
    if (st.st_uid != 0 && (allowedConsoleUid == 0 || st.st_uid != allowedConsoleUid)) {
      ::close(fd);
      return false;
    }
  }
  outRaw.resize(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < outRaw.size()) {
    ssize_t r = ::read(fd, &outRaw[off], outRaw.size() - off);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
    off += static_cast<size_t>(r);
  }
  ::close(fd);
  outRaw.resize(off);
  return true;
}

inline void sendPosixConsentResponseDual(
    const std::string& srvUrl,
    const std::string& token,
    const std::string& deviceId,
    const std::string& requestId,
    const std::string& decision,
    const std::string& autoReason,
    bool allowSelfSigned,
    WsClient* ws) {
  if (requestId.empty()) return;
  std::ostringstream js;
  js << "{\"type\":\"consent_response\",\"deviceId\":\"" << jsonEscape(deviceId)
     << "\",\"requestId\":\"" << jsonEscape(requestId)
     << "\",\"decision\":\"" << (decision == "approved" ? "approved" : "denied") << "\"";
  if (!autoReason.empty()) {
    js << ",\"autoReason\":\"" << jsonEscape(autoReason) << "\"";
  }
  js << "}";
  if (ws && ws->connected) {
    ws->sendText(js.str());
    return;
  }
  if (!srvUrl.empty() && !token.empty()) {
    httpPostJson(srvUrl + "/api/agent/consent-response", js.str(),
        {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}},
        allowSelfSigned, 10000);
  }
}

inline bool isPosixSessionLockedOrLogin() {
#ifdef __APPLE__
  std::string consoleUser = trimStr(runSimpleCmd("stat -f '%Su' /dev/console 2>/dev/null || true"));
  if (consoleUser.empty() || consoleUser == "root" || consoleUser == "loginwindow" || consoleUser == "_windowserver") {
    return true;
  }
  std::string cgLock = trimStr(runSimpleCmd(
      "ioreg -n Root -d1 2>/dev/null | grep -i CGSSessionScreenIsLocked || true"));
  if (cgLock.find("Yes") != std::string::npos || cgLock.find("true") != std::string::npos) return true;
  return false;
#else
  std::string hasLoginctl = trimStr(runSimpleCmd("command -v loginctl >/dev/null 2>&1 && echo 1 || echo 0"));
  if (hasLoginctl != "1") {
    const char* d = ::getenv("DISPLAY");
    const char* w = ::getenv("WAYLAND_DISPLAY");
    return !(d && d[0]) && !(w && w[0]);
  }
  std::string out = trimStr(runSimpleCmd(
      "for s in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do "
      "  cls=''; locked=''; typ=''; st=''; "
      "  for kv in $(loginctl show-session \"$s\" -p Class -p LockedHint -p Type -p State 2>/dev/null); do "
      "    case \"$kv\" in "
      "      Class=*) cls=${kv#Class=};; LockedHint=*) locked=${kv#LockedHint=};; "
      "      Type=*) typ=${kv#Type=};; State=*) st=${kv#State=};; "
      "    esac; "
      "  done; "
      "  if { [ \"$typ\" = 'x11' ] || [ \"$typ\" = 'wayland' ]; } && [ \"$st\" = 'active' ]; then "
      "    if [ \"$cls\" = 'greeter' ] || [ \"$locked\" = 'yes' ]; then echo LOCKED; exit 0; fi; "
      "    if [ \"$cls\" = 'user' ] && [ \"$locked\" = 'no' ]; then echo UNLOCKED; exit 0; fi; "
      "  fi; "
      "done; echo NO_ACTIVE_GUI"));
  return (out == "LOCKED" || out == "NO_ACTIVE_GUI");
#endif
}

inline std::string sanitizeAttachmentFilename(const std::string& raw) {
  std::string base = raw;
  size_t sl = base.find_last_of("/\\");
  if (sl != std::string::npos) base = base.substr(sl + 1);
  std::string out;
  out.reserve(std::min<size_t>(base.size(), 80));
  for (char c : base) {
    unsigned char uc = static_cast<unsigned char>(c);
    if (std::isalnum(uc) || c == '.' || c == '_' || c == '-') {
      out.push_back(c);
      if (out.size() >= 80) break;
    } else if (c == ' ') {
      out.push_back('_');
      if (out.size() >= 80) break;
    }
  }
  while (!out.empty() && out.front() == '.') out.erase(out.begin());
  return out.empty() ? "attachment.bin" : out;
}

inline std::string ensureChatAttachmentsDir(const std::string& trayDir, bool isQs, const PosixGuiSession* guiSess) {
  std::string attDir = trayDir + "/attachments";
  ensureDir(attDir, isQs ? 0700 : 0755);
  struct stat st{};
  int fd = openVerifiedDirFd(attDir, &st);
  if (fd < 0) return "";
  if (!isQs && ::geteuid() == 0) {
    if (guiSess && guiSess->uid != 0) {
      ::fchown(fd, guiSess->uid, guiSess->gid);
    }
    ::fchmod(fd, 0775);
  } else {
    ::fchmod(fd, 0700);
  }
  ::close(fd);
  return attDir;
}

inline void writeTechTypingFile(
    const std::string& trayDir,
    bool active,
    const std::string& sender,
    int64_t ttlMs,
    bool headlessMode) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)trayDir; (void)active; (void)sender; (void)ttlMs; (void)headlessMode;
  return;
#else
  if (headlessMode || trayDir.empty()) return;
  bool isQs = isQuickSupportBaseDir(trayDir) || (::geteuid() != 0);
  ensureDir(trayDir, isQs ? 0700 : 0755);
  int64_t nowMs = static_cast<int64_t>(std::time(nullptr)) * 1000LL;
  int64_t expMs = active ? (nowMs + std::max<int64_t>(1000, std::min<int64_t>(15000, ttlMs))) : 0;
  std::ostringstream js;
  js << "{\"active\":" << (active ? "true" : "false")
     << ",\"sender\":\"" << jsonEscape(sender.empty() ? "IT Support" : sender) << "\""
     << ",\"expiresAtMs\":" << expMs << "}";
  writeTextFileAtomic(trayDir + "/tech-typing.json", js.str(), isQs ? 0600 : 0644);
#endif
}

inline void appendChatHistoryEntry(
    const std::string& trayDir,
    const JsonVal& entry,
    bool headlessMode) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)trayDir; (void)entry; (void)headlessMode;
  return;
#else
  if (headlessMode || trayDir.empty() || entry.type != JsonVal::J_OBJ) return;
  static std::mutex histMtx;
  std::lock_guard<std::mutex> lk(histMtx);
  bool isQs = isQuickSupportBaseDir(trayDir) || (::geteuid() != 0);
  ensureDir(trayDir, isQs ? 0700 : 0755);
  std::string histPath = trayDir + "/chat-history.json";
  JsonVal arr;
  if (!parseJson(readTextFile(histPath), arr) || arr.type != JsonVal::J_ARR) {
    arr = JsonVal{};
    arr.type = JsonVal::J_ARR;
  }
  std::string eid = entry.getStr("id");
  if (!eid.empty()) {
    for (auto& existing : arr.arrVal) {
      if (existing.type == JsonVal::J_OBJ && existing.getStr("id") == eid) {
        existing = entry;
        writeTextFileAtomic(histPath, serializeJson(arr), isQs ? 0600 : 0644);
        return;
      }
    }
  }
  arr.arrVal.push_back(entry);
  if (arr.arrVal.size() > 100) {
    arr.arrVal.erase(arr.arrVal.begin(), arr.arrVal.begin() + static_cast<ptrdiff_t>(arr.arrVal.size() - 100));
  }
  writeTextFileAtomic(histPath, serializeJson(arr), isQs ? 0600 : 0644);
#endif
}

inline bool downloadChatAttachmentIfNeeded(
    const std::string& trayDir,
    const std::string& srvUrl,
    const std::string& token,
    const std::string& deviceId,
    bool allowSelfSigned,
    JsonVal& attObj,
    bool headlessMode) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)trayDir; (void)srvUrl; (void)token; (void)deviceId; (void)allowSelfSigned; (void)attObj; (void)headlessMode;
  return false;
#else
  if (headlessMode || trayDir.empty() || srvUrl.empty() || token.empty() || attObj.type != JsonVal::J_OBJ) return false;
  std::string attId = sanitizeId(attObj.getStr("id"), "", 64);
  std::string attName = sanitizeAttachmentFilename(attObj.getStr("name", "attachment.bin"));
  std::string relUrl = trimStr(attObj.getStr("url"));
  if (relUrl.empty() && !attId.empty() && !deviceId.empty()) {
    relUrl = "/api/devices/" + urlEncodeParam(deviceId) + "/chat/attachments/" + urlEncodeParam(attId);
  }
  if (relUrl.empty() || relUrl[0] != '/' || relUrl.find("..") != std::string::npos) return false;
  bool isQs = isQuickSupportBaseDir(trayDir) || (::geteuid() != 0);
  PosixGuiSession guiSess;
  bool hasGui = resolveActiveGuiSession(guiSess);
  std::string attDir = ensureChatAttachmentsDir(trayDir, isQs, hasGui ? &guiSess : nullptr);
  if (attDir.empty()) return false;
  std::string prefix = attId.empty() ? std::to_string(static_cast<long long>(std::time(nullptr))) : attId;
  std::string localPath = attDir + "/" + prefix + "-" + attName;
  struct stat existingSt{};
  if (::lstat(localPath.c_str(), &existingSt) == 0 && S_ISREG(existingSt.st_mode) && existingSt.st_size > 0) {
    JsonVal lp; lp.type = JsonVal::J_STR; lp.strVal = localPath;
    attObj.setObj("localPath", std::move(lp));
    return true;
  }
  HttpResponse resp = httpGetBinary(srvUrl + relUrl, {{"x-vitrine-agent-token", token}}, allowSelfSigned, 25000);
  if (resp.statusCode >= 200 && resp.statusCode < 300 && !resp.body.empty() && resp.body.size() <= 25u * 1024u * 1024u) {
    if (writeTextFileAtomic(localPath, resp.body, isQs ? 0600 : 0644)) {
      if (!isQs && ::geteuid() == 0 && hasGui && guiSess.uid != 0) {
        (void)::chown(localPath.c_str(), guiSess.uid, guiSess.gid);
      }
      JsonVal lp; lp.type = JsonVal::J_STR; lp.strVal = localPath;
      attObj.setObj("localPath", std::move(lp));
      return true;
    }
  }
  return false;
#endif
}

inline void handleInboundChatMessage(
    const std::string& trayDir,
    const std::string& srvUrl,
    const std::string& token,
    const std::string& deviceId,
    bool allowSelfSigned,
    bool headlessMode,
    std::atomic<uint64_t>& traySeq,
    const JsonVal& chatMsg) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)trayDir; (void)srvUrl; (void)token; (void)deviceId; (void)allowSelfSigned; (void)headlessMode; (void)traySeq; (void)chatMsg;
  return;
#else
  if (headlessMode || trayDir.empty() || chatMsg.type != JsonVal::J_OBJ) return;
  std::string msg = trimStr(chatMsg.getStr("message"));
  const JsonVal* attPtr = chatMsg.get("attachment");
  if (msg.empty() && (!attPtr || attPtr->type != JsonVal::J_OBJ)) return;
  std::string sender = chatMsg.getStr("sender", "IT Support");
  std::string id = chatMsg.getStr("id");
  if (id.empty()) id = "chat-" + std::to_string(static_cast<long long>(std::time(nullptr))) + "-" + std::to_string(traySeq.load() + 1);
  std::string createdAt = chatMsg.getStr("createdAt", chatMsg.getStr("created_at"));
  if (createdAt.empty()) {
    time_t nowT = std::time(nullptr);
    struct tm tmUtc{};
    ::gmtime_r(&nowT, &tmUtc);
    char tbuf[64]{};
    std::snprintf(tbuf, sizeof(tbuf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                  tmUtc.tm_year + 1900, tmUtc.tm_mon + 1, tmUtc.tm_mday,
                  tmUtc.tm_hour, tmUtc.tm_min, tmUtc.tm_sec);
    createdAt = tbuf;
  }

  JsonVal entry;
  entry.type = JsonVal::J_OBJ;
  auto setStr = [&](JsonVal& obj, const std::string& k, const std::string& v) {
    JsonVal sv; sv.type = JsonVal::J_STR; sv.strVal = v; obj.setObj(k, std::move(sv));
  };
  setStr(entry, "id", id);
  setStr(entry, "sender", sender);
  setStr(entry, "senderRole", chatMsg.getStr("senderRole", "technician"));
  setStr(entry, "message", msg);
  setStr(entry, "createdAt", createdAt);
  if (attPtr && attPtr->type == JsonVal::J_OBJ) {
    JsonVal attCopy = *attPtr;
    downloadChatAttachmentIfNeeded(trayDir, srvUrl, token, deviceId, allowSelfSigned, attCopy, headlessMode);
    entry.setObj("attachment", std::move(attCopy));
  }

  writeTechTypingFile(trayDir, false, sender, 0, headlessMode);
  appendChatHistoryEntry(trayDir, entry, headlessMode);

  JsonVal inboxItem = entry;
  setStr(inboxItem, "type", "chat_message");
  setStr(inboxItem, "title", "Message from " + sender);
  enqueueTrayInboxItem(trayDir, ++traySeq, serializeJson(inboxItem), headlessMode);
#endif
}

inline void syncChatHistoryFromServer(
    const std::string& trayDir,
    const std::string& srvUrl,
    const std::string& token,
    const std::string& deviceId,
    bool allowSelfSigned,
    bool headlessMode) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)trayDir; (void)srvUrl; (void)token; (void)deviceId; (void)allowSelfSigned; (void)headlessMode;
  return;
#else
  if (headlessMode || trayDir.empty() || srvUrl.empty() || token.empty() || deviceId.empty()) return;
  HttpResponse resp = httpGetBinary(
      srvUrl + "/api/agent/chat?deviceId=" + urlEncodeParam(deviceId),
      {{"x-vitrine-agent-token", token}},
      allowSelfSigned,
      10000);
  if (resp.statusCode < 200 || resp.statusCode >= 300 || resp.body.empty()) return;
  JsonVal parsed;
  if (!parseJson(resp.body, parsed)) return;
  const JsonVal* arrPtr = nullptr;
  if (parsed.type == JsonVal::J_ARR) arrPtr = &parsed;
  else if (parsed.type == JsonVal::J_OBJ) arrPtr = parsed.get("messages");
  if (!arrPtr || arrPtr->type != JsonVal::J_ARR) return;

  for (const auto& m : arrPtr->arrVal) {
    if (m.type != JsonVal::J_OBJ) continue;
    JsonVal norm = m;
    if (const JsonVal* sr = m.get("sender_role"); sr && !m.get("senderRole")) norm.setObj("senderRole", *sr);
    if (const JsonVal* ca = m.get("created_at"); ca && !m.get("createdAt")) norm.setObj("createdAt", *ca);
    if (const JsonVal* att = m.get("attachment"); att && att->type == JsonVal::J_OBJ) {
      JsonVal attCopy = *att;
      downloadChatAttachmentIfNeeded(trayDir, srvUrl, token, deviceId, allowSelfSigned, attCopy, headlessMode);
      norm.setObj("attachment", std::move(attCopy));
    }
    appendChatHistoryEntry(trayDir, norm, headlessMode);
  }
#endif
}

inline void flushTrayOutbox(
    const std::string& trayDir,
    const std::string& srvUrl,
    const std::string& token,
    const std::string& deviceId,
    bool allowSelfSigned,
    WsClient* ws,
    bool headlessMode) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)trayDir; (void)srvUrl; (void)token; (void)deviceId; (void)allowSelfSigned; (void)ws; (void)headlessMode;
  return;
#else
  if (headlessMode || trayDir.empty()) return;
  bool isQs = isQuickSupportBaseDir(trayDir) || (::geteuid() != 0);
  PosixGuiSession guiSess;
  bool hasGui = resolveActiveGuiSession(guiSess);
  uid_t allowedUid = hasGui ? guiSess.uid : 0;

  std::string outboxDir = trayDir + "/outbox";
  ensureUserOwnedOutboxDir(outboxDir, isQs, hasGui ? &guiSess : nullptr);
  ensureChatAttachmentsDir(trayDir, isQs, hasGui ? &guiSess : nullptr);

  int dirFlags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW;
#ifdef O_CLOEXEC
  dirFlags |= O_CLOEXEC;
#endif
  int dirFd = ::open(outboxDir.c_str(), dirFlags);
  if (dirFd < 0) return;
  struct stat ost{};
  if (::fstat(dirFd, &ost) != 0 || !S_ISDIR(ost.st_mode) ||
      (!isQs && ::geteuid() == 0 && ost.st_uid != 0 && (allowedUid == 0 || ost.st_uid != allowedUid))) {
    ::close(dirFd);
    return;
  }

  DIR* d = ::fdopendir(dirFd);
  if (!d) {
    ::close(dirFd);
    return;
  }

  // Process atomic live typing-preview file if present
  {
    int tpFlags = O_RDONLY | O_NOFOLLOW;
#ifdef O_CLOEXEC
    tpFlags |= O_CLOEXEC;
#endif
    int tpFd = ::openat(dirFd, "typing-preview.json", tpFlags);
    if (tpFd >= 0) {
      std::string tpRaw;
      bool okTp = readOutboxFdSafe(tpFd, tpRaw, true, allowedUid);
      ::unlinkat(dirFd, "typing-preview.json", 0);
      JsonVal tpItem;
      if (okTp && parseJson(tpRaw, tpItem) && tpItem.type == JsonVal::J_OBJ) {
        std::string tpSender = trimStr(tpItem.getStr("sender", "Desktop User"));
        std::string tpText = tpItem.getStr("text");
        if (tpText.size() > 1000) tpText.resize(1000);
        bool tpActive = tpItem.getBool("active", !tpText.empty());
        if (ws && ws->connected.load()) {
          ws->sendText("{\"type\":\"chat_typing_preview\",\"sender\":\"" + jsonEscape(tpSender) +
                       "\",\"text\":\"" + jsonEscape(tpText) +
                       "\",\"active\":" + (tpActive ? "true" : "false") + "}");
        } else if (!srvUrl.empty() && !token.empty() && !deviceId.empty()) {
          std::string body = "{\"deviceId\":\"" + jsonEscape(deviceId) +
                             "\",\"sender\":\"" + jsonEscape(tpSender) +
                             "\",\"text\":\"" + jsonEscape(tpText) +
                             "\",\"active\":" + (tpActive ? "true" : "false") + "}";
          httpPostJson(srvUrl + "/api/agent/chat/typing-preview", body, {{"x-vitrine-agent-token", token}}, allowSelfSigned, 4000);
        }
      }
    }
  }

  std::vector<std::string> files;
  struct dirent* ent;
  while ((ent = ::readdir(d)) != nullptr) {
    std::string fn = ent->d_name;
    if ((fn.rfind("outbox-", 0) == 0 || fn.rfind("consent-ack-", 0) == 0) &&
        fn.size() > 12 && fn.compare(fn.size() - 5, 5, ".json") == 0) {
      files.push_back(fn);
    }
  }
  std::sort(files.begin(), files.end());

  for (const std::string& fn : files) {
    int fFlags = O_RDONLY | O_NOFOLLOW;
#ifdef O_CLOEXEC
    fFlags |= O_CLOEXEC;
#endif
    int fd = ::openat(dirFd, fn.c_str(), fFlags);
    std::string raw;
    bool okRead = readOutboxFdSafe(fd, raw, true, allowedUid);
    ::unlinkat(dirFd, fn.c_str(), 0);
    if (!okRead) continue;
    JsonVal item;
    if (!parseJson(raw, item) || item.type != JsonVal::J_OBJ) continue;
    if (fn.rfind("consent-ack-", 0) == 0 || item.getStr("action") == "consent_response") {
      std::string reqId = trimStr(item.getStr("requestId"));
      std::string dec = trimStr(item.getStr("decision", "denied"));
      std::string autoR = trimStr(item.getStr("autoReason"));
      if (!reqId.empty() && !srvUrl.empty() && !token.empty() &&
          managePosixConsentRegistry(2 /* claim */, reqId)) {
        sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, dec, autoR, allowSelfSigned, ws);
      }
      continue;
    }
    std::string act = item.getStr("action", "chat");
    if (act == "reboot") {
      std::string nonce = trimStr(item.getStr("nonce"));
      if (managePosixRebootNonceRegistry(false, nonce)) {
        pid_t rpid = ::fork();
        if (rpid == 0) {
          pid_t gpid = ::fork();
          if (gpid != 0) ::_exit(0);
          ::setsid();
          closeAllFdsFrom(3);
          ::sleep(2);
          ::execl("/usr/bin/systemctl", "systemctl", "reboot", nullptr);
          ::execl("/sbin/shutdown", "shutdown", "-r", "now", "Restart approved via IT Support prompt", nullptr);
          ::execl("/usr/sbin/shutdown", "shutdown", "-r", "now", "Restart approved via IT Support prompt", nullptr);
          ::_exit(1);
        }
        if (rpid > 0) {
          int st = 0;
          while (::waitpid(rpid, &st, 0) < 0 && errno == EINTR) {}
        }
      }
    } else if (act == "banner_ack" && !srvUrl.empty() && !token.empty()) {
      std::string noticeId = trimStr(item.getStr("noticeId", "notice"));
      std::string bType = trimStr(item.getStr("bannerType", "notice"));
      std::string choice = trimStr(item.getStr("bannerAction", item.getStr("action", "acknowledge")));
      if (choice == "banner_ack") choice = "acknowledge";
      std::string ackBy = trimStr(item.getStr("acknowledgedBy", "Desktop User"));
      int snoozeMin = static_cast<int>(item.getInt("snoozeMinutes", 0));
      std::ostringstream ackJs;
      ackJs << "{\"deviceId\":\"" << jsonEscape(deviceId) << "\""
            << ",\"noticeId\":\"" << jsonEscape(noticeId) << "\""
            << ",\"bannerType\":\"" << jsonEscape(bType) << "\""
            << ",\"action\":\"" << jsonEscape(choice) << "\""
            << ",\"snoozeMinutes\":" << snoozeMin
            << ",\"acknowledgedBy\":\"" << jsonEscape(ackBy) << "\"}";
      httpPostJson(
          srvUrl + "/api/agent/banner-ack",
          ackJs.str(),
          {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}},
          allowSelfSigned,
          8000);
    } else if (act == "chat_typing_preview") {
      std::string tpSender = trimStr(item.getStr("sender", "Desktop User"));
      std::string tpText = item.getStr("text");
      if (tpText.size() > 1000) tpText.resize(1000);
      bool tpActive = item.getBool("active", !tpText.empty());
      if (ws && ws->connected.load()) {
        ws->sendText("{\"type\":\"chat_typing_preview\",\"sender\":\"" + jsonEscape(tpSender) +
                     "\",\"text\":\"" + jsonEscape(tpText) +
                     "\",\"active\":" + (tpActive ? "true" : "false") + "}");
      } else if (!srvUrl.empty() && !token.empty() && !deviceId.empty()) {
        std::string body = "{\"deviceId\":\"" + jsonEscape(deviceId) +
                           "\",\"sender\":\"" + jsonEscape(tpSender) +
                           "\",\"text\":\"" + jsonEscape(tpText) +
                           "\",\"active\":" + (tpActive ? "true" : "false") + "}";
        httpPostJson(srvUrl + "/api/agent/chat/typing-preview", body, {{"x-vitrine-agent-token", token}}, allowSelfSigned, 4000);
      }
    } else if (act == "chat_window_state") {
      bool isOpen = item.getBool("open", false);
      if (ws && ws->connected.load()) {
        ws->sendText("{\"type\":\"chat_window_state\",\"open\":" + std::string(isOpen ? "true" : "false") + "}");
      } else if (!srvUrl.empty() && !token.empty() && !deviceId.empty()) {
        std::string body = "{\"deviceId\":\"" + jsonEscape(deviceId) +
                           "\",\"open\":" + std::string(isOpen ? "true" : "false") + "}";
        httpPostJson(srvUrl + "/api/agent/chat/window-state", body, {{"x-vitrine-agent-token", token}}, allowSelfSigned, 4000);
      }
    } else if (act == "chat_sync" && !srvUrl.empty() && !token.empty()) {
      syncChatHistoryFromServer(trayDir, srvUrl, token, deviceId, allowSelfSigned, headlessMode);
    } else if (act == "chat" && !srvUrl.empty() && !token.empty()) {
      std::string msg = trimStr(item.getStr("message"));
      std::string sender = trimStr(item.getStr("sender", "Desktop User"));
      std::string attPath = trimStr(item.getStr("attachmentPath"));
      std::string attName = sanitizeAttachmentFilename(item.getStr("attachmentName", attPath));
      std::string attMime = trimStr(item.getStr("attachmentMime", "application/octet-stream"));
      std::string attKind = trimStr(item.getStr("attachmentKind", "file"));
      bool deleteAfter = item.getBool("deleteAttachmentAfterSend", false);
      if (msg.empty() && attPath.empty()) continue;

      std::string attBytes;
      bool hasAttachment = false;
      std::string attDir = trayDir + "/attachments";
      if (!attPath.empty()) {
        // Restrict outbox attachment reads strictly inside trayDir/attachments or trayDir/outbox
        bool allowedPath = (attPath.rfind(attDir + "/", 0) == 0 || attPath.rfind(outboxDir + "/", 0) == 0) &&
                           attPath.find("..") == std::string::npos;
        if (allowedPath) {
          int afd = ::open(attPath.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
          if (afd >= 0) {
            struct stat ast{};
            if (::fstat(afd, &ast) == 0 && S_ISREG(ast.st_mode) && ast.st_size > 0 &&
                static_cast<uint64_t>(ast.st_size) <= 25ULL * 1024ULL * 1024ULL) {
              attBytes.resize(static_cast<size_t>(ast.st_size));
              size_t off = 0;
              while (off < attBytes.size()) {
                ssize_t r = ::read(afd, &attBytes[off], attBytes.size() - off);
                if (r < 0 && errno == EINTR) continue;
                if (r <= 0) break;
                off += static_cast<size_t>(r);
              }
              attBytes.resize(off);
              hasAttachment = !attBytes.empty();
            }
            ::close(afd);
          }
          if (deleteAfter && attPath.rfind(outboxDir + "/", 0) == 0) {
            ::unlink(attPath.c_str());
          }
        }
      }

      if (ws && ws->connected.load()) {
        ws->sendText("{\"type\":\"chat_typing_preview\",\"sender\":\"" + jsonEscape(sender) +
                     "\",\"text\":\"\",\"active\":false}");
      }

      std::string clientId = trimStr(item.getStr("clientId"));
      std::string localId = clientId;
      if (localId.empty()) localId = "local-" + std::to_string(static_cast<long long>(std::time(nullptr))) + "-" + std::to_string(files.size());
      std::string serverAttJson;
      if (hasAttachment) {
        std::string b64 = base64Encode(reinterpret_cast<const uint8_t*>(attBytes.data()), attBytes.size());
        std::ostringstream body;
        body << "{\"deviceId\":\"" << jsonEscape(deviceId) << "\""
             << ",\"sender\":\"" << jsonEscape(sender) << "\""
             << ",\"message\":\"" << jsonEscape(msg.empty() ? ("[Attachment: " + attName + "]") : msg) << "\""
             << ",\"attachment\":{\"name\":\"" << jsonEscape(attName) << "\""
             << ",\"mime\":\"" << jsonEscape(attMime) << "\""
             << ",\"kind\":\"" << jsonEscape(attKind) << "\""
             << ",\"size\":" << attBytes.size()
             << ",\"dataB64\":\"" << b64 << "\"}}";
        HttpResponse hr = httpPostJson(srvUrl + "/api/agent/chat", body.str(), {{"x-vitrine-agent-token", token}}, allowSelfSigned, 30000);
        JsonVal hrJson;
        if (hr.statusCode >= 200 && hr.statusCode < 300 && parseJson(hr.body, hrJson)) {
          if (!hrJson.getStr("id").empty()) localId = hrJson.getStr("id");
          if (const JsonVal* ap = hrJson.get("attachment"); ap && ap->type == JsonVal::J_OBJ) {
            serverAttJson = serializeJson(*ap);
          }
        }
      } else if (ws && ws->connected.load()) {
        ws->sendText("{\"type\":\"chat\",\"sender\":\"" + jsonEscape(sender) + "\",\"message\":\"" + jsonEscape(msg) + "\"}");
      } else {
        std::string body = "{\"deviceId\":\"" + jsonEscape(deviceId) + "\",\"sender\":\"" + jsonEscape(sender) + "\",\"message\":\"" + jsonEscape(msg) + "\"}";
        HttpResponse hr = httpPostJson(srvUrl + "/api/agent/chat", body, {{"x-vitrine-agent-token", token}}, allowSelfSigned, 8000);
        JsonVal hrJson;
        if (hr.statusCode >= 200 && hr.statusCode < 300 && parseJson(hr.body, hrJson) && !hrJson.getStr("id").empty()) {
          localId = hrJson.getStr("id");
        }
      }

      JsonVal histEntry;
      histEntry.type = JsonVal::J_OBJ;
      auto setS = [&](JsonVal& obj, const std::string& k, const std::string& v) {
        JsonVal sv; sv.type = JsonVal::J_STR; sv.strVal = v; obj.setObj(k, std::move(sv));
      };
      setS(histEntry, "id", localId);
      if (!clientId.empty()) setS(histEntry, "clientId", clientId);
      setS(histEntry, "sender", sender);
      setS(histEntry, "senderRole", "end_user");
      setS(histEntry, "message", msg.empty() && hasAttachment ? ("[Attachment: " + attName + "]") : msg);
      time_t nowT = std::time(nullptr);
      struct tm tmUtc{};
      ::gmtime_r(&nowT, &tmUtc);
      char tbuf[64]{};
      std::snprintf(tbuf, sizeof(tbuf), "%04d-%02d-%02dT%02d:%02d:%02dZ",
                    tmUtc.tm_year + 1900, tmUtc.tm_mon + 1, tmUtc.tm_mday,
                    tmUtc.tm_hour, tmUtc.tm_min, tmUtc.tm_sec);
      setS(histEntry, "createdAt", tbuf);
      if (hasAttachment) {
        JsonVal attObj;
        if (!serverAttJson.empty() && parseJson(serverAttJson, attObj) && attObj.type == JsonVal::J_OBJ) {
          // keep server fields
        } else {
          attObj.type = JsonVal::J_OBJ;
          setS(attObj, "name", attName);
          setS(attObj, "mime", attMime);
          setS(attObj, "kind", attKind);
          JsonVal szv; szv.type = JsonVal::J_NUM; szv.numVal = static_cast<double>(attBytes.size());
          attObj.setObj("size", std::move(szv));
        }
        setS(attObj, "localPath", attPath);
        histEntry.setObj("attachment", std::move(attObj));
      }
      appendChatHistoryEntry(trayDir, histEntry, headlessMode);
    }
  }
  ::closedir(d);
#endif
}

inline bool writeBinaryFileAtomic(const std::string& path, const std::string& content, mode_t mode) {
  return writeTextFileAtomic(path, content, mode);
}

inline void downloadTrayIconIfChanged(
    const JsonVal& nextCfg,
    const std::string& trayDir,
    const std::string& srvUrl,
    bool allowSelfSigned) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)nextCfg; (void)trayDir; (void)srvUrl; (void)allowSelfSigned;
  return;
#else
  if (trayDir.empty()) return;
  std::string iconUrl = trimStr(nextCfg.getStr("IconUrl"));
  std::string markerPath = trayDir + "/tray-icon.url";
  std::string destPath = trayDir + "/tray-icon.png";
  if (iconUrl.empty()) {
    if (::access(markerPath.c_str(), F_OK) == 0) ::unlink(markerPath.c_str());
    if (::access(destPath.c_str(), F_OK) == 0) ::unlink(destPath.c_str());
    return;
  }
  if (trimStr(readTextFile(markerPath)) == iconUrl && ::access(destPath.c_str(), R_OK) == 0) {
    return;
  }
  std::string base = trimStr(srvUrl.empty() ? nextCfg.getStr("VitrineServerUrl") : srvUrl);
  while (!base.empty() && base.back() == '/') base.pop_back();
  if (base.empty()) return;
  std::string fullUrl;
  if (iconUrl.rfind("/branding/", 0) == 0 || iconUrl.rfind("/api/", 0) == 0) {
    if (iconUrl.find("..") != std::string::npos || iconUrl.find('\\') != std::string::npos) return;
    fullUrl = base + iconUrl;
  } else if (iconUrl.rfind(base + "/", 0) == 0 &&
             iconUrl.find("..") == std::string::npos &&
             iconUrl.find('\\') == std::string::npos) {
    fullUrl = iconUrl;
  } else {
    return;
  }
  if (fullUrl.empty()) return;
  HttpResponse imgResp = httpGetBinary(fullUrl, {}, allowSelfSigned, 10000);
  if (imgResp.statusCode >= 200 && imgResp.statusCode < 300 && imgResp.body.size() >= 32) {
    if (writeBinaryFileAtomic(destPath, imgResp.body, 0644)) {
      writeTextFileAtomic(markerPath, iconUrl, 0644);
    }
  }
#endif
}

inline void syncTrayConfigFromResp(
    const JsonVal& resp,
    JsonVal& cfg,
    const std::string& cfgPath,
    bool headlessMode,
    const std::string& trayDir = "",
    const std::string& srvUrl = "",
    bool allowSelfSigned = false) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)resp; (void)cfg; (void)cfgPath; (void)headlessMode; (void)trayDir; (void)srvUrl; (void)allowSelfSigned;
  return;
#else
  if (headlessMode) return;
  const JsonVal* tc = resp.get("trayConfig");
  if (!tc || tc->type != JsonVal::J_OBJ) return;
  if (cfg.type != JsonVal::J_OBJ) cfg.type = JsonVal::J_OBJ;
  JsonVal nextCfg = cfg;
  static const std::pair<const char*, const char*> kMap[] = {
    {"brandName", "BrandName"}, {"iconUrl", "IconUrl"}, {"themeMode", "ThemeMode"},
    {"enabled", "TrayEnabled"}, {"tooltip", "Tooltip"}, {"supportUrl", "SupportUrl"},
    {"supportPhone", "SupportPhone"}, {"supportEmail", "SupportEmail"}, {"menuItems", "MenuItems"}
  };
  // Migrate any legacy camelCase values into canonical PascalCase keys if missing,
  // apply incoming trayConfig updates, and strip duplicate camelCase/alias keys.
  for (const auto& kv : kMap) {
    if (!nextCfg.get(kv.second)) {
      if (const JsonVal* legacy = nextCfg.get(kv.first)) {
        nextCfg.setObj(kv.second, *legacy);
      }
    }
    if (const JsonVal* v = tc->get(kv.first)) {
      nextCfg.setObj(kv.second, *v);
    }
    nextCfg.removeObj(kv.first);
  }
  if (!nextCfg.get("Tooltip")) {
    if (const JsonVal* legacyTt = nextCfg.get("trayTooltip")) {
      nextCfg.setObj("Tooltip", *legacyTt);
    }
  }
  if (!nextCfg.get("ThemeMode")) {
    if (const JsonVal* legacyTm = nextCfg.get("trayThemeMode")) {
      nextCfg.setObj("ThemeMode", *legacyTm);
    }
  }
  nextCfg.removeObj("trayTooltip");
  nextCfg.removeObj("trayThemeMode");
  std::string before = serializeJson(cfg);
  std::string after = serializeJson(nextCfg);
  if (before != after) {
    writeTextFileAtomic(cfgPath, after, 0644);
    cfg = std::move(nextCfg);
  }

  std::string effectiveTrayDir = trayDir;
  if (effectiveTrayDir.empty()) {
    size_t sl = cfgPath.rfind('/');
    std::string dir = (sl != std::string::npos) ? cfgPath.substr(0, sl) : ".";
    effectiveTrayDir = dir + "/tray";
  }
  if (!effectiveTrayDir.empty()) {
    ensureDir(effectiveTrayDir, 0755);
    JsonVal helperCfg(*tc);
    if (const JsonVal* tt = tc->get("tooltip"); tt && !tc->get("trayTooltip")) {
      helperCfg.setObj("trayTooltip", *tt);
    }
    writeTextFileAtomic(effectiveTrayDir + "/tray-config.json", serializeJson(helperCfg), 0644);
    downloadTrayIconIfChanged(cfg, effectiveTrayDir, srvUrl, allowSelfSigned);
  }
#endif
}

inline bool relayWolMagicPacket(
    const std::string& macRaw,
    const std::string& bcastIp,
    int port,
    std::string& outErr) {
  std::string hex;
  for (char c : macRaw) {
    if (std::isxdigit(static_cast<unsigned char>(c))) hex.push_back(c);
  }
  if (hex.size() != 12) {
    outErr = "Invalid MAC address";
    return false;
  }
  uint8_t mac[6];
  for (int i = 0; i < 6; i++) {
    mac[i] = static_cast<uint8_t>(std::strtoul(hex.substr(i * 2, 2).c_str(), nullptr, 16));
  }
  uint8_t pkt[102];
  std::memset(pkt, 0xFF, 6);
  for (int i = 0; i < 16; i++) std::memcpy(pkt + 6 + i * 6, mac, 6);

  int s = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0) {
    outErr = "Socket creation failed";
    return false;
  }
  int yes = 1;
  ::setsockopt(s, SOL_SOCKET, SO_BROADCAST, &yes, sizeof(yes));
  struct sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<uint16_t>(port > 0 ? port : 9));
  std::string dst = bcastIp.empty() ? "255.255.255.255" : bcastIp;
  if (::inet_pton(AF_INET, dst.c_str(), &addr.sin_addr) != 1) {
    ::close(s);
    outErr = "Invalid broadcast IP";
    return false;
  }
  ssize_t sent = ::sendto(s, pkt, sizeof(pkt), 0, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
  ::close(s);
  if (sent != static_cast<ssize_t>(sizeof(pkt))) {
    outErr = "UDP sendto failed";
    return false;
  }
  return true;
}

inline void runCommandWithTimeout(
    const std::string& cmd,
    const std::string& shellOrLang,
    const std::map<std::string, std::string>& envVars,
    int timeoutSec,
    int& outExitCode,
    std::string& outStdout,
    std::string& outStderr,
    bool allowSafeRpcEnv = false,
    const std::atomic<bool>* cancelFlag = nullptr,
    const PosixGuiSession* dropToUser = nullptr) {
  outExitCode = 1;
  outStdout.clear();
  outStderr.clear();
  int clampSec = std::max(2, std::min(3600, timeoutSec));

  std::string tmpScriptPath;
  if (cmd.size() > 32768) {
    char tmpl[] = "/tmp/vitrine-run-XXXXXX";
    int tfd = ::mkstemp(tmpl);
    if (tfd >= 0) {
      size_t off = 0;
      bool wOk = true;
      while (off < cmd.size()) {
        ssize_t w = ::write(tfd, cmd.data() + off, cmd.size() - off);
        if (w <= 0) { wOk = false; break; }
        off += static_cast<size_t>(w);
      }
      ::fchmod(tfd, 0600);
      if (dropToUser && ::geteuid() == 0 && dropToUser->uid != 0) {
        if (::fchown(tfd, dropToUser->uid, dropToUser->gid) != 0) {
          wOk = false;
        }
      }
      ::close(tfd);
      if (wOk) tmpScriptPath = tmpl;
      else ::unlink(tmpl);
    }
  }

  int outPipe[2] = {-1, -1};
  int errPipe[2] = {-1, -1};
  if (::pipe(outPipe) != 0 || ::pipe(errPipe) != 0) {
    if (outPipe[0] >= 0) { ::close(outPipe[0]); ::close(outPipe[1]); }
    if (errPipe[0] >= 0) { ::close(errPipe[0]); ::close(errPipe[1]); }
    if (!tmpScriptPath.empty()) ::unlink(tmpScriptPath.c_str());
    outStderr = "pipe() failed";
    return;
  }
  setFdCloexec(outPipe[0]); setFdCloexec(outPipe[1]);
  setFdCloexec(errPipe[0]); setFdCloexec(errPipe[1]);

  // Prepare executable, argv, and envp strictly BEFORE fork()
  std::map<std::string, std::string> filteredEnv;
  for (const auto& kv : envVars) {
    if (allowSafeRpcEnv ? isSafeRpcEnvKey(kv.first) : isAllowedTaskRuntimeEnvKey(kv.first)) {
      filteredEnv[kv.first] = kv.second;
    }
  }
  bool doDrop = (dropToUser && ::geteuid() == 0 && dropToUser->uid != 0);
  std::vector<std::string> childEnvStorage;
  std::vector<char*> childEnvp;
  if (doDrop) {
    // Clean minimal environment when dropping privileges so root secrets do not leak into user scripts
    filteredEnv["HOME"] = dropToUser->home;
    filteredEnv["USER"] = dropToUser->user;
    filteredEnv["LOGNAME"] = dropToUser->user;
    if (filteredEnv.find("PATH") == filteredEnv.end()) {
      filteredEnv["PATH"] = "/usr/local/bin:/usr/bin:/bin";
    }
    if (filteredEnv.find("LANG") == filteredEnv.end()) {
      filteredEnv["LANG"] = "C.UTF-8";
    }
    if (filteredEnv.find("TERM") == filteredEnv.end()) {
      filteredEnv["TERM"] = "xterm-256color";
    }
    if (!dropToUser->display.empty()) filteredEnv["DISPLAY"] = dropToUser->display;
    if (!dropToUser->waylandDisplay.empty()) filteredEnv["WAYLAND_DISPLAY"] = dropToUser->waylandDisplay;
    if (!dropToUser->xdgRuntimeDir.empty()) filteredEnv["XDG_RUNTIME_DIR"] = dropToUser->xdgRuntimeDir;
    if (!dropToUser->dbusAddr.empty()) filteredEnv["DBUS_SESSION_BUS_ADDRESS"] = dropToUser->dbusAddr;
    for (const auto& kv : filteredEnv) {
      childEnvStorage.push_back(kv.first + "=" + kv.second);
    }
    for (auto& s : childEnvStorage) childEnvp.push_back(&s[0]);
    childEnvp.push_back(nullptr);
  } else {
    buildMergedEnv(filteredEnv, childEnvStorage, childEnvp);
  }

  std::string execBin;
  std::string fallbackBin;
  std::vector<std::string> argStrs;
  if (shellOrLang == "python" || shellOrLang == "python3") {
    execBin = resolveExePath("python3");
    if (execBin.empty()) execBin = resolveExePath("python");
    if (!tmpScriptPath.empty()) {
      argStrs = {execBin, tmpScriptPath};
    } else {
      argStrs = {execBin, "-c", cmd};
    }
  } else {
    execBin = "/bin/bash";
#ifdef __APPLE__
    if (shellOrLang == "zsh" || (shellOrLang != "bash" && shellOrLang != "sh" && pathExists("/bin/zsh"))) execBin = "/bin/zsh";
    else if (shellOrLang == "sh" || !pathExists("/bin/bash")) execBin = "/bin/sh";
#else
    if (shellOrLang == "sh" || !pathExists("/bin/bash")) execBin = "/bin/sh";
#endif
    fallbackBin = "/bin/sh";
    if (!tmpScriptPath.empty()) {
      argStrs = {execBin, tmpScriptPath};
    } else {
      argStrs = {execBin, "-c", cmd};
    }
  }
  std::vector<char*> childArgv;
  for (auto& s : argStrs) childArgv.push_back(&s[0]);
  childArgv.push_back(nullptr);

  if (execBin.empty()) {
    ::close(outPipe[0]); ::close(outPipe[1]);
    ::close(errPipe[0]); ::close(errPipe[1]);
    if (!tmpScriptPath.empty()) ::unlink(tmpScriptPath.c_str());
    outStderr = "Script interpreter not found";
    return;
  }

  std::vector<gid_t> supGroups;
  if (doDrop) {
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
    std::vector<int> rawGids(static_cast<size_t>(ngroups), static_cast<int>(dropToUser->gid));
    int gr = ::getgrouplist(dropToUser->user.c_str(), static_cast<int>(dropToUser->gid), rawGids.data(), &ngroups);
    if (gr < 0 && ngroups > 0 && ngroups <= 1024) {
      rawGids.resize(static_cast<size_t>(ngroups));
      gr = ::getgrouplist(dropToUser->user.c_str(), static_cast<int>(dropToUser->gid), rawGids.data(), &ngroups);
    }
    supGroups.push_back(dropToUser->gid);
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
    std::vector<gid_t> rawGids(static_cast<size_t>(ngroups), dropToUser->gid);
    int gr = ::getgrouplist(dropToUser->user.c_str(), dropToUser->gid, rawGids.data(), &ngroups);
    if (gr < 0 && ngroups > 0 && ngroups <= 1024) {
      rawGids.resize(static_cast<size_t>(ngroups));
      gr = ::getgrouplist(dropToUser->user.c_str(), dropToUser->gid, rawGids.data(), &ngroups);
    }
    supGroups.push_back(dropToUser->gid);
    if (gr >= 0 && ngroups > 0) {
      int limit = std::min(ngroups, static_cast<int>(rawGids.size()));
      for (int i = 0; i < limit && supGroups.size() < maxSupGroups; ++i) {
        gid_t g = rawGids[static_cast<size_t>(i)];
        if (std::find(supGroups.begin(), supGroups.end(), g) == supGroups.end()) {
          supGroups.push_back(g);
        }
      }
    }
#endif
  }

  pid_t pid = ::fork();
  if (pid < 0) {
    ::close(outPipe[0]); ::close(outPipe[1]);
    ::close(errPipe[0]); ::close(errPipe[1]);
    if (!tmpScriptPath.empty()) ::unlink(tmpScriptPath.c_str());
    outStderr = "fork() failed";
    return;
  }

  if (pid == 0) {
    ::signal(SIGPIPE, SIG_DFL);
    ::setsid();
    ::dup2(outPipe[1], STDOUT_FILENO);
    ::dup2(errPipe[1], STDERR_FILENO);
    closeAllFdsFrom(STDERR_FILENO + 1);
    if (doDrop) {
#ifdef __APPLE__
      if (::setgroups(static_cast<int>(supGroups.size()), supGroups.data()) != 0) {
        gid_t primaryOnly[1] = {dropToUser->gid};
        if (::setgroups(1, primaryOnly) != 0 && errno != EINVAL) {
          ::_exit(126);
        }
      }
#else
      if (::setgroups(supGroups.size(), supGroups.data()) != 0) {
        gid_t primaryOnly[1] = {dropToUser->gid};
        if (::setgroups(1, primaryOnly) != 0 && errno != EINVAL) {
          ::_exit(126);
        }
      }
#endif
      if (::setgid(dropToUser->gid) != 0 || ::setuid(dropToUser->uid) != 0) ::_exit(126);
      (void)::chdir(dropToUser->home.c_str());
    }

    ::execve(execBin.c_str(), childArgv.data(), childEnvp.data());
    if (!fallbackBin.empty()) {
      childArgv[0] = const_cast<char*>(fallbackBin.c_str());
      ::execve(fallbackBin.c_str(), childArgv.data(), childEnvp.data());
    }
    ::_exit(127);
  }

  ::close(outPipe[1]);
  ::close(errPipe[1]);
  ::fcntl(outPipe[0], F_SETFL, O_NONBLOCK);
  ::fcntl(errPipe[0], F_SETFL, O_NONBLOCK);

  int64_t deadlineMs = getMonotonicMs() + static_cast<int64_t>(clampSec) * 1000LL;
  bool timedOut = false;
  bool cancelled = false;
  bool outOpen = true, errOpen = true;
  bool outTruncated = false, errTruncated = false;
  char buf[4096];

  while (outOpen || errOpen) {
    if (cancelFlag && cancelFlag->load()) {
      cancelled = true;
      ::kill(-pid, SIGKILL);
      ::kill(pid, SIGKILL);
      break;
    }
    int64_t nowMs = getMonotonicMs();
    if (nowMs >= deadlineMs) {
      timedOut = true;
      ::kill(-pid, SIGKILL);
      ::kill(pid, SIGKILL);
      break;
    }
    struct pollfd pfds[2];
    nfds_t nfds = 0;
    if (outOpen) { pfds[nfds++] = {outPipe[0], POLLIN, 0}; }
    if (errOpen) { pfds[nfds++] = {errPipe[0], POLLIN, 0}; }
    int remMs = static_cast<int>(std::min<int64_t>(250, deadlineMs - nowMs));
    ::poll(pfds, nfds, std::max(25, remMs));

    if (outOpen) {
      while (true) {
        ssize_t n = ::read(outPipe[0], buf, sizeof(buf));
        if (n > 0) {
          size_t avail = outStdout.size() < 2 * 1024 * 1024 ? (2 * 1024 * 1024) - outStdout.size() : 0;
          if (static_cast<size_t>(n) > avail) outTruncated = true;
          if (avail > 0) outStdout.append(buf, std::min(static_cast<size_t>(n), avail));
        } else if (n == 0) {
          outOpen = false;
          break;
        } else {
          if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) outOpen = false;
          break;
        }
      }
    }
    if (errOpen) {
      while (true) {
        ssize_t n = ::read(errPipe[0], buf, sizeof(buf));
        if (n > 0) {
          size_t avail = outStderr.size() < 512 * 1024 ? (512 * 1024) - outStderr.size() : 0;
          if (static_cast<size_t>(n) > avail) errTruncated = true;
          if (avail > 0) outStderr.append(buf, std::min(static_cast<size_t>(n), avail));
        } else if (n == 0) {
          errOpen = false;
          break;
        } else {
          if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) errOpen = false;
          break;
        }
      }
    }
  }

  ::close(outPipe[0]);
  ::close(errPipe[0]);

  int status = 0;
  while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
  if (!tmpScriptPath.empty()) ::unlink(tmpScriptPath.c_str());
  if (timedOut) {
    outExitCode = 124;
    if (!outStderr.empty()) outStderr += "\n";
    outStderr += "Command execution timed out";
  } else if (cancelled) {
    outExitCode = 130;
    if (!outStderr.empty()) outStderr += "\n";
    outStderr += "Command execution cancelled";
  } else if (WIFEXITED(status)) {
    outExitCode = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    outExitCode = 128 + WTERMSIG(status);
  }
  if (outStdout.size() > 2 * 1024 * 1024) outStdout.resize(2 * 1024 * 1024);
  if (outStderr.size() > 512 * 1024) outStderr.resize(512 * 1024);
  // Make truncation visible instead of silently cutting output off.
  if (outTruncated) outStdout += "\n[Vitrine: output truncated at 2 MB]";
  if (errTruncated) outStderr += "\n[Vitrine: error output truncated at 512 KB]";
}

inline bool isSafeUninstallBaseDir(const std::string& p) {
  if (p.empty() || p[0] != '/') return false;
  char resolved[PATH_MAX]{};
  std::string canon = ::realpath(p.c_str(), resolved) ? std::string(resolved) : p;
  while (canon.size() > 1 && canon.back() == '/') canon.pop_back();
  if (canon.empty() || canon == "/") return false;
  int segments = 0;
  for (size_t i = 1; i < canon.size(); ++i) {
    if (canon[i] != '/' && (i == 1 || canon[i - 1] == '/')) segments++;
  }
  if (segments < 2) return false;
  static const char* kForbidden[] = {
    "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc",
    "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
    "/Applications", "/Library", "/System", "/Users", "/Volumes", nullptr
  };
  for (int i = 0; kForbidden[i]; ++i) {
    if (canon == kForbidden[i]) return false;
  }
  return true;
}

inline void runSyncNoShell(const std::string& binName, const std::vector<std::string>& args) {
  std::string bin = resolveExePath(binName);
  if (bin.empty()) return;
  int ec = 1;
  std::string so;
  runDirectTool(bin, args, {}, nullptr, 15, true, ec, so);
}

inline void terminateMatchingProcessesInDir(const std::string& binPath, pid_t excludePid1, pid_t excludePid2) {
  if (binPath.empty()) return;
#ifndef __APPLE__
  DIR* proc = ::opendir("/proc");
  if (!proc) return;
  struct dirent* pe = nullptr;
  while ((pe = ::readdir(proc)) != nullptr) {
    if (!std::isdigit(static_cast<unsigned char>(pe->d_name[0]))) continue;
    pid_t pid = static_cast<pid_t>(std::strtol(pe->d_name, nullptr, 10));
    if (pid <= 1 || pid == excludePid1 || pid == excludePid2) continue;
    char exeBuf[PATH_MAX]{};
    std::string exeLink = std::string("/proc/") + pe->d_name + "/exe";
    ssize_t n = ::readlink(exeLink.c_str(), exeBuf, sizeof(exeBuf) - 1);
    if (n > 0 && std::string(exeBuf, static_cast<size_t>(n)) == binPath) {
      ::kill(pid, SIGTERM);
    }
  }
  ::closedir(proc);
#else
  (void)excludePid1; (void)excludePid2;
  std::string pkillBin = resolveExePath("pkill");
  if (!pkillBin.empty()) {
    int ec = 0; std::string so;
    runDirectTool(pkillBin, {"-f", binPath}, {}, nullptr, 5, true, ec, so);
  }
#endif
}

inline void performSelfUninstall(
    const std::string& baseDir,
    const std::string& slug,
    const JsonVal* payload) {
  std::string safeSlug = sanitizeId(payload ? payload->getStr("serviceName", slug) : slug, slug, 48);
  std::string acc = payload ? sanitizeId(payload->getStr("lapsAccountName"), "", 20) : "";
  std::string act = payload ? payload->getStr("lapsAction") : "";

  auto isValidUninstallUser = [](const std::string& u) -> bool {
    if (u.empty() || u.size() > 32) return false;
    if (u == "root" || u == "daemon" || u == "bin" || u == "sys" || u == "nobody") return false;
    if (!((u[0] >= 'a' && u[0] <= 'z') || u[0] == '_')) return false;
    for (char c : u) {
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) return false;
    }
    struct passwd* pw = ::getpwnam(u.c_str());
    if (pw && (pw->pw_uid == 0 || pw->pw_uid < 1000)) return false;
    return true;
  };
  if (!acc.empty() && isValidUninstallUser(acc)) {
#ifdef __APPLE__
    if (act == "remove_account") runSyncNoShell("sysadminctl", {"-deleteUser", acc});
    else if (act == "disable_account") runSyncNoShell("pwpolicy", {"-u", acc, "-disableuser"});
#else
    if (act == "remove_account") {
      runSyncNoShell("userdel", {"-r", acc});
      ::unlink("/etc/sudoers.d/90-vitrine-laps");
    } else if (act == "disable_account") {
      runSyncNoShell("usermod", {"-L", acc});
    }
#endif
  }

  bool safeBase = isSafeUninstallBaseDir(baseDir);
  pid_t parentPid = ::getpid();
  pid_t cpid = ::fork();
  if (cpid == 0) {
    pid_t gpid = ::fork();
    if (gpid > 0) ::_exit(0);
    ::setsid();
    int dn = ::open("/dev/null", O_RDWR);
    if (dn >= 0) {
      ::dup2(dn, STDIN_FILENO);
      ::dup2(dn, STDOUT_FILENO);
      ::dup2(dn, STDERR_FILENO);
    }
    closeAllFdsFrom(STDERR_FILENO + 1);
    ::sleep(1);
#ifdef __APPLE__
    (void)parentPid;
    std::string lctl = resolveExePath("launchctl");
    std::string helperPlist = "/Library/LaunchAgents/com." + safeSlug + ".helper.plist";
    PosixGuiSession guiSess;
    if (!lctl.empty() && resolveActiveGuiSession(guiSess) && guiSess.uid > 0) {
      int ec = 0; std::string so;
      std::string guiTarget = "gui/" + std::to_string(static_cast<unsigned long>(guiSess.uid));
      runDirectTool(lctl, {"bootout", guiTarget, helperPlist}, {}, nullptr, 10, true, ec, so);
      if (ec != 0) {
        runDirectTool(lctl, {"asuser", std::to_string(static_cast<unsigned long>(guiSess.uid)),
            lctl, "unload", "-w", helperPlist}, {}, nullptr, 10, true, ec, so);
      }
    }
    ::unlink(helperPlist.c_str());
    std::string pkBin = resolveExePath("pkill");
    if (!pkBin.empty()) {
      int ec = 0; std::string so;
      runDirectTool(pkBin, {"-x", "VitrineHelper"}, {}, nullptr, 4, true, ec, so);
    }
    std::string plist = "/Library/LaunchDaemons/com." + safeSlug + ".companion.plist";
    if (!lctl.empty()) {
      int ec = 0; std::string so;
      runDirectTool(lctl, {"bootout", "system", plist}, {}, nullptr, 10, true, ec, so);
      if (ec != 0) runDirectTool(lctl, {"unload", "-w", plist}, {}, nullptr, 10, true, ec, so);
    }
    ::unlink(plist.c_str());
#else
    std::string pkillBin = resolveExePath("pkill");
    if (!pkillBin.empty() && safeBase) {
      int ec = 0; std::string so;
      runDirectTool(pkillBin, {"-f", baseDir + "/vitrine-tray.py"}, {}, nullptr, 5, true, ec, so);
      runDirectTool(pkillBin, {"-f", baseDir + "/vitrine-companion.py"}, {}, nullptr, 5, true, ec, so);
    }
    if (safeBase) {
      terminateMatchingProcessesInDir(baseDir + "/vitrine-agent", ::getpid(), parentPid);
    }
    std::string sctl = resolveExePath("systemctl");
    if (!sctl.empty()) {
      int ec = 0; std::string so;
      runDirectTool(sctl, {"disable", "--now", safeSlug + "-companion.service"}, {}, nullptr, 15, true, ec, so);
    }
    std::string unitPath = "/etc/systemd/system/" + safeSlug + "-companion.service";
    std::string trayDeskt = "/etc/xdg/autostart/" + safeSlug + "-tray.desktop";
    ::unlink(unitPath.c_str());
    ::unlink(trayDeskt.c_str());
    if (!sctl.empty()) {
      int ec = 0; std::string so;
      runDirectTool(sctl, {"daemon-reload"}, {}, nullptr, 10, true, ec, so);
    }
    if (::geteuid() == 0 && !safeSlug.empty()) {
      std::string rcSvc = resolveExePath("rc-service");
      if (!rcSvc.empty()) {
        int ec = 0; std::string so;
        runDirectTool(rcSvc, {safeSlug + "-companion", "stop"}, {}, nullptr, 10, true, ec, so);
      }
      std::string rcUpd = resolveExePath("rc-update");
      if (!rcUpd.empty()) {
        int ec = 0; std::string so;
        runDirectTool(rcUpd, {"del", safeSlug + "-companion", "default"}, {}, nullptr, 10, true, ec, so);
      }
      std::string initPath = "/etc/init.d/" + safeSlug + "-companion";
      ::unlink(initPath.c_str());
      std::string varLibDir = "/var/lib/" + safeSlug;
      if (varLibDir != baseDir && varLibDir.rfind("/var/lib/", 0) == 0) {
        removeTreeNoFollow(varLibDir);
      }
    }
#endif
    if (safeBase) {
      removeTreeNoFollow(baseDir);
    }
    ::_exit(0);
  }
  if (cpid > 0) {
    int st = 0;
    while (::waitpid(cpid, &st, 0) < 0 && errno == EINTR) {}
  }
}

inline std::string resolveDefaultPkgTaskCmd(const std::string& ttype, const JsonVal& payload) {
  std::string pkg = trimStr(payload.getStr("packageId"));
  if (!pkg.empty() && !isSafePkgName(pkg)) return "";
#ifdef __APPLE__
  if (ttype == "patch_scan") {
    return "softwareupdate -l 2>&1 || true; if command -v brew >/dev/null 2>&1; then brew outdated 2>/dev/null || true; fi";
  }
  if (ttype == "patch_install") {
    return "softwareupdate -i -a 2>&1";
  }
  if (ttype == "software_deploy" && !pkg.empty()) {
    return "if command -v brew >/dev/null 2>&1; then brew install -- " + pkg + "; else softwareupdate -i -- " + pkg + "; fi";
  }
  return "echo ok";
#else
  std::string osRel = toLowerAscii(readTextFile("/etc/os-release"));
  bool isDeb = osRel.find("debian") != std::string::npos || osRel.find("ubuntu") != std::string::npos;
  bool isRhel = osRel.find("rhel") != std::string::npos || osRel.find("fedora") != std::string::npos ||
                osRel.find("almalinux") != std::string::npos || osRel.find("rocky") != std::string::npos;
  bool isArch = osRel.find("arch") != std::string::npos;
  bool isSuse = osRel.find("suse") != std::string::npos || pathExists("/usr/bin/zypper");
  if (ttype == "patch_scan") {
    if (isDeb) return "apt-get update -qq >/dev/null 2>&1 || true; apt list --upgradable 2>/dev/null";
    if (isRhel) return "(command -v dnf >/dev/null && dnf check-update || yum check-update); rc=$?; if [ $rc -eq 100 ]; then exit 0; fi; exit $rc";
    if (isArch) return "pacman -Qu 2>/dev/null || true";
    if (isSuse) return "zypper --non-interactive list-updates 2>/dev/null || true";
  } else if (ttype == "patch_install") {
    if (isDeb) return "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y";
    if (isRhel) return "if command -v dnf >/dev/null; then dnf upgrade -y; else yum update -y; fi";
    if (isArch) return "pacman -Syu --noconfirm";
    if (isSuse) return "zypper --non-interactive update -y || zypper --non-interactive update";
  } else if (ttype == "software_deploy" && !pkg.empty()) {
    if (isDeb) return "DEBIAN_FRONTEND=noninteractive apt-get install -y -- " + pkg;
    if (isRhel) return "if command -v dnf >/dev/null; then dnf install -y -- " + pkg + "; else yum install -y -- " + pkg + "; fi";
    if (isArch) return "pacman -S --noconfirm --needed -- " + pkg;
    if (isSuse) return "zypper --non-interactive install -y -- " + pkg;
  }
  return "echo ok";
#endif
}

inline void sendTaskResult(
    const std::string& srvUrl,
    const std::string& token,
    const std::string& deviceId,
    const std::string& taskId,
    int exitCode,
    const std::string& stdoutStr,
    const std::string& stderrStr,
    const std::string& backupJobId,
    bool allowSelfSigned,
    WsClient* ws) {
  std::ostringstream js;
  js << "{\"type\":\"task_result\""
     << ",\"taskId\":\"" << jsonEscape(taskId) << "\""
     << ",\"deviceId\":\"" << jsonEscape(deviceId) << "\""
     << ",\"exitCode\":" << exitCode
     << ",\"stdout\":\"" << jsonEscape(stdoutStr) << "\""
     << ",\"stderr\":\"" << jsonEscape(stderrStr) << "\"";
  if (!backupJobId.empty()) js << ",\"backupJobId\":\"" << jsonEscape(backupJobId) << "\"";
  js << "}";

  if (ws && ws->connected && ws->sendText(js.str())) {
    return;
  }

  std::ostringstream hjs;
  hjs << "{\"deviceId\":\"" << jsonEscape(deviceId) << "\""
      << ",\"exitCode\":" << exitCode
      << ",\"stdout\":\"" << jsonEscape(stdoutStr) << "\""
      << ",\"stderr\":\"" << jsonEscape(stderrStr) << "\"";
  if (!backupJobId.empty()) hjs << ",\"backupJobId\":\"" << jsonEscape(backupJobId) << "\"";
  hjs << "}";
  httpPostJson(
      srvUrl + "/api/agent/tasks/" + urlEncodeParam(taskId) + "/result",
      hjs.str(),
      {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}},
      allowSelfSigned,
      15000);
}

inline std::string resolveCurrentExePath() {
#ifdef __APPLE__
  uint32_t sz = 0;
  (void)::_NSGetExecutablePath(nullptr, &sz);
  if (sz == 0) return "";
  std::string raw(sz + 1, '\0');
  if (::_NSGetExecutablePath(&raw[0], &sz) != 0) return "";
  char realBuf[PATH_MAX]{};
  if (::realpath(raw.c_str(), realBuf)) return std::string(realBuf);
  raw.resize(std::strlen(raw.c_str()));
  return raw;
#else
  char exeBuf[PATH_MAX]{};
  ssize_t n = ::readlink("/proc/self/exe", exeBuf, sizeof(exeBuf) - 1);
  if (n <= 0) return "";
  return std::string(exeBuf, static_cast<size_t>(n));
#endif
}

inline bool fetchAndVerifyPosixOtaFile(
    const std::string& srvUrl,
    const std::string& token,
    const std::string& relPath,
    const std::string& expectedSha256,
    size_t minBytes,
    bool allowSelfSigned,
    std::string& outBody,
    std::string& outErr) {
  if (relPath.rfind("/api/agent/ota-binary/", 0) != 0 ||
      relPath.find("..") != std::string::npos ||
      relPath.find('\\') != std::string::npos) {
    outErr = "Disallowed OTA binary path";
    return false;
  }
  for (unsigned char c : relPath) {
    if (c <= 0x20 || c == 0x7F) {
      outErr = "Disallowed OTA binary path";
      return false;
    }
  }
  if (expectedSha256.size() != 64) {
    outErr = "OTA SHA-256 checksum is required for fail-closed verification";
    return false;
  }
  HttpResponse res = httpGetBinary(srvUrl + relPath, {{"x-vitrine-agent-token", token}}, allowSelfSigned, 45000);
  if (res.statusCode < 200 || res.statusCode >= 300 || res.body.size() < minBytes) {
    outErr = "OTA download failed (HTTP " + std::to_string(res.statusCode) + ")";
    return false;
  }
  std::string actual;
  if (!sha256DigestHex(reinterpret_cast<const uint8_t*>(res.body.data()), res.body.size(), actual) ||
      toLowerAscii(actual) != toLowerAscii(expectedSha256)) {
    outErr = "OTA SHA-256 verification failed";
    return false;
  }
  outBody = std::move(res.body);
  return true;
}

inline bool performPosixOtaRollback(const std::string& baseDir, const std::string& reason, bool headlessMode) {
  std::string curExe = resolveCurrentExePath();
  if (curExe.empty()) return false;
  std::string prevExe = curExe + ".ota.prev";
  if (::access(prevExe.c_str(), R_OK) != 0) {
    ::unlink((baseDir + "/ota-pending.json").c_str());
    return false;
  }
  if (::rename(prevExe.c_str(), curExe.c_str()) != 0) {
    std::string prevData = readTextFile(prevExe);
    if (prevData.empty() || !writeTextFileAtomic(curExe, prevData, 0755)) {
      return false;
    }
    ::unlink(prevExe.c_str());
  }
  ::chmod(curExe.c_str(), 0755);

  if (!headlessMode) {
#ifdef __APPLE__
    std::string trayBin = baseDir + "/VitrineHelper";
    std::string trayPrev = trayBin + ".ota.prev";
    if (::access(trayPrev.c_str(), R_OK) == 0) {
      ::rename(trayPrev.c_str(), trayBin.c_str());
      ::chmod(trayBin.c_str(), 0755);
      std::string pk = resolveExePath("pkill");
      if (!pk.empty()) { int ec = 0; std::string so; runDirectTool(pk, {"-x", "VitrineHelper"}, {}, nullptr, 4, true, ec, so); }
    }
#else
    std::string trayPy = baseDir + "/vitrine-tray.py";
    std::string trayPrev = trayPy + ".ota.prev";
    if (::access(trayPrev.c_str(), R_OK) == 0) {
      ::rename(trayPrev.c_str(), trayPy.c_str());
      ::chmod(trayPy.c_str(), 0755);
      std::string pk = resolveExePath("pkill");
      if (!pk.empty()) { int ec = 0; std::string so; runDirectTool(pk, {"-f", trayPy}, {}, nullptr, 4, true, ec, so); }
    }
#endif
  }

  writeTextFileAtomic(baseDir + "/ota-rollback-report.json",
      "{\"status\":\"rolled_back\",\"reason\":\"" + jsonEscape(reason) + "\"}", 0644);
  ::unlink((baseDir + "/ota-pending.json").c_str());
  return true;
}

inline void ensureLinuxTrayRunning(const std::string& baseDir, bool headlessMode) {
#if !defined(__APPLE__) && !defined(VITRINE_HEADLESS_ONLY)
  if (headlessMode || baseDir.empty()) return;
  std::string trayDst = baseDir + "/vitrine-tray.py";
  if (::access(trayDst.c_str(), R_OK) != 0) return;
  int pgEc = 1;
  std::string pgSo, pgSe;
  runCommandWithTimeout("pgrep -f '[v]itrine-tray.py' >/dev/null 2>&1", "bash", {}, 4, pgEc, pgSo, pgSe);
  if (pgEc == 0) return;

  PosixGuiSession gSess;
  if (!resolveActiveGuiSession(gSess)) return;
  std::string pyBin = resolveExePath("python3");
  if (pyBin.empty()) return;

  std::string srBin = resolveExePath("systemd-run");
  if (!srBin.empty()) {
    std::vector<std::string> srArgs = {
      "--user", "--collect", "--quiet",
      "--setenv=HOME=" + gSess.home,
      "--setenv=USER=" + gSess.user,
      "--setenv=LOGNAME=" + gSess.user
    };
    if (!gSess.display.empty()) srArgs.push_back("--setenv=DISPLAY=" + gSess.display);
    if (!gSess.waylandDisplay.empty()) srArgs.push_back("--setenv=WAYLAND_DISPLAY=" + gSess.waylandDisplay);
    if (!gSess.xdgRuntimeDir.empty()) srArgs.push_back("--setenv=XDG_RUNTIME_DIR=" + gSess.xdgRuntimeDir);
    if (!gSess.dbusAddr.empty()) srArgs.push_back("--setenv=DBUS_SESSION_BUS_ADDRESS=" + gSess.dbusAddr);
    srArgs.push_back(pyBin);
    srArgs.push_back(trayDst);
    int srec = 1;
    std::string srso;
    if (runDirectTool(srBin, srArgs, {}, &gSess, 5, true, srec, srso) && srec == 0) {
      return;
    }
  }
  int lec = 0;
  std::string lso;
  runDirectTool(pyBin, {trayDst}, {}, &gSess, 3, false, lec, lso);
#else
  (void)baseDir;
  (void)headlessMode;
#endif
}

// ---- Signed agent updates (Ed25519) ---------------------------------------------------------
// The server signs "vitrine-ota-v1\n<sha256>\n<version>\n<authenticode 0|1>" with a key it makes on
// first start. The agent pins that public key (first time it sees it, over its authenticated
// channel) and from then on refuses OTA binaries without a valid signature.
inline std::string pinnedUpdateKeyPath(const std::string& baseDir) { return baseDir + "/update-signing-key"; }

inline std::string readPinnedUpdateKey(const std::string& baseDir) {
  std::ifstream f(pinnedUpdateKeyPath(baseDir));
  std::string k;
  if (f) std::getline(f, k);
  return trimStr(k);
}

inline bool isValidUpdateKeyB64(const std::string& keyB64) {
  std::string raw;
  return base64DecodeStrict(keyB64, raw) && raw.size() == 32;
}

inline void pinUpdateKeyIfUnset(const std::string& baseDir, const std::string& keyB64Raw) {
  std::string keyB64 = trimStr(keyB64Raw);
  if (!isValidUpdateKeyB64(keyB64) || !readPinnedUpdateKey(baseDir).empty()) return;
  std::string p = pinnedUpdateKeyPath(baseDir);
  std::string tmp = p + ".tmp";
  int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) return;
  std::string line = keyB64 + "\n";
  bool ok = ::write(fd, line.data(), line.size()) == static_cast<ssize_t>(line.size());
  ::close(fd);
  if (!ok || ::rename(tmp.c_str(), p.c_str()) != 0) ::unlink(tmp.c_str());
}

inline bool comparePosixSemver(const std::string& a, const std::string& b, int& outCmp) {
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
  if (!parse(trimStr(a), av) || !parse(trimStr(b), bv)) return false;
  for (int k = 0; k < 3; ++k) {
    if (av[k] < bv[k]) { outCmp = -1; return true; }
    if (av[k] > bv[k]) { outCmp = 1; return true; }
  }
  outCmp = 0;
  return true;
}

inline bool verifyOtaSignature(const std::string& keyB64, const std::string& sigB64, const std::string& sha256,
                               const std::string& version, bool authenticodeSigned) {
  std::string key, sig;
  if (!base64DecodeStrict(trimStr(keyB64), key) || key.size() != 32) return false;
  if (!base64DecodeStrict(trimStr(sigB64), sig) || sig.size() != 64) return false;
  std::string msg = vitrine::ed25519::buildOtaSignedMessage(sha256, version, authenticodeSigned);
  // Always use the pure C++ Ed25519 verifier unconditionally (no dynamic OpenSSL dependency or mismatch).
  return vitrine::ed25519::verifyEd25519Raw(
      reinterpret_cast<const uint8_t*>(key.data()),
      reinterpret_cast<const uint8_t*>(sig.data()),
      reinterpret_cast<const uint8_t*>(msg.data()),
      msg.size());
}

inline bool performPosixOtaUpdate(
    const std::string& baseDir,
    const std::string& srvUrl,
    const std::string& token,
    const JsonVal& payload,
    bool headlessMode,
    bool allowSelfSigned,
    std::string& outErr) {
#ifdef __APPLE__
  std::string plat = "macos-universal";
#else
#if defined(__aarch64__) || defined(_M_ARM64)
  std::string plat = headlessMode ? "linux-headless-arm64" : "linux-arm64";
#else
  std::string plat = headlessMode ? "linux-headless-x86_64" : "linux-x86_64";
#endif
#endif
  std::string curExe = resolveCurrentExePath();
  if (curExe.empty()) {
    outErr = "Unable to resolve current executable path";
    return false;
  }

  std::string relUrl = payload.getStr("url", "/api/agent/ota-binary/" + plat);
  std::string expectedSha256 = payload.getStr("sha256");
  bool autoRb = payload.getBool("autoRollback", true);
  std::string targetVer = payload.getStr("targetVersion", "3.7.0");

  const std::string pinnedKey = readPinnedUpdateKey(baseDir);
  if (!pinnedKey.empty() &&
      !verifyOtaSignature(pinnedKey, payload.getStr("signature"), expectedSha256, targetVer, payload.getBool("signed", false))) {
    outErr = "OTA signature verification failed (update was not signed by this server's update key)";
    return false;
  }
  int verCmp = 0;
  bool parsedVer = comparePosixSemver(targetVer, "3.7.0", verCmp);
  if (!parsedVer || verCmp < 0) {
    bool allowDowngrade = payload.getBool("allowDowngrade", false) && !pinnedKey.empty() && !trimStr(payload.getStr("signature")).empty();
    if (!allowDowngrade) {
      outErr = "Refusing OTA downgrade from 3.7.0 to " + targetVer;
      return false;
    }
  }

  std::string binBody;
  if (!fetchAndVerifyPosixOtaFile(srvUrl, token, relUrl, expectedSha256, 4096, allowSelfSigned, binBody, outErr)) {
    return false;
  }

  bool hasTrayPrev = false;
  std::string trayUrl = payload.getStr("trayUrl");
  std::string traySha = payload.getStr("traySha256");
  bool updateTray = !headlessMode && payload.getBool("updateTray", !trayUrl.empty() && !traySha.empty());
  if (updateTray && !pinnedKey.empty() &&
      !verifyOtaSignature(pinnedKey, payload.getStr("traySignature"), traySha, targetVer, payload.getBool("traySigned", false))) {
    updateTray = false;  // keep the current tray rather than install an unsigned one
  }
  if (updateTray && !trayUrl.empty() && traySha.size() == 64) {
    std::string trayBody, tErr;
    if (fetchAndVerifyPosixOtaFile(srvUrl, token, trayUrl, traySha, 512, allowSelfSigned, trayBody, tErr)) {
#ifdef __APPLE__
      std::string trayDst = baseDir + "/VitrineHelper";
      mode_t tMode = 0755;
#else
      std::string trayDst = baseDir + "/vitrine-tray.py";
      mode_t tMode = 0755;
#endif
      std::string oldTray = readTextFile(trayDst);
      if (!oldTray.empty()) {
        writeTextFileAtomic(trayDst + ".ota.prev", oldTray, tMode);
        hasTrayPrev = true;
      }
      if (writeTextFileAtomic(trayDst, trayBody, tMode)) {
#ifdef __APPLE__
        std::string pk = resolveExePath("pkill");
        if (!pk.empty()) { int ec = 0; std::string so; runDirectTool(pk, {"-x", "VitrineHelper"}, {}, nullptr, 4, true, ec, so); }
#else
        std::string pk = resolveExePath("pkill");
        if (!pk.empty()) { int ec = 0; std::string so; runDirectTool(pk, {"-f", trayDst}, {}, nullptr, 4, true, ec, so); }
        ensureLinuxTrayRunning(baseDir, headlessMode);
#endif
      }
    }
  }

  std::string prevBin = readTextFile(curExe);
  if (!prevBin.empty()) {
    writeTextFileAtomic(curExe + ".ota.prev", prevBin, 0755);
  }
  std::string tmpExe = curExe + ".ota.new";
  if (!writeTextFileAtomic(tmpExe, binBody, 0755)) {
    outErr = "Failed to stage OTA binary to disk";
    return false;
  }
  if (::rename(tmpExe.c_str(), curExe.c_str()) != 0) {
    ::unlink(tmpExe.c_str());
    outErr = "Failed to atomically replace executable";
    return false;
  }

  writeTextFileAtomic(baseDir + "/ota-pending.json",
      "{\"previousVersion\":\"3.7.0-posix\",\"targetVersion\":\"" + jsonEscape(targetVer) +
          "\",\"attempts\":0,\"hasTrayPrev\":" + std::string(hasTrayPrev ? "true" : "false") +
          ",\"autoRollback\":" + std::string(autoRb ? "true" : "false") + "}",
      0644);
  return true;
}

inline void handlePosixRemoteConsentPrompt(
    const std::string& baseDir,
    const std::string& trayDir,
    const std::string& srvUrl,
    const std::string& token,
    const std::string& deviceId,
    bool allowSelfSigned,
    bool headlessMode,
    const JsonVal& payload,
    WsClient* ws,
    std::atomic<uint64_t>& traySeq) {
  std::string reqId = payload.getStr("requestId");
  if (reqId.empty()) return;
  bool skipLocked = payload.getBool("skipWhenLocked", true);
  int timeoutSec = static_cast<int>(std::max<int64_t>(5, std::min<int64_t>(300, payload.getInt("timeoutSec", 30))));
  std::string timeoutAct = toLowerAscii(payload.getStr("timeoutAction", "deny")) == "allow" ? "approved" : "denied";

  if (skipLocked && isPosixSessionLockedOrLogin()) {
    if (managePosixConsentRegistry(2 /* claim */, reqId)) {
      sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, "approved", "login_screen_or_locked", allowSelfSigned, ws);
    }
    return;
  }

  std::string reqBy = payload.getStr("requestedBy");
  if (reqBy.empty()) reqBy = payload.getStr("technician", "Administrator");
  std::string reason = payload.getStr("reason", "Interactive remote support session");
  std::string safeReqId = sanitizeConsentReqId(reqId);
  managePosixConsentRegistry(0 /* register */, reqId, timeoutSec);

#ifdef __APPLE__
  int hEc = 1;
  std::string hSo, hSe;
  runCommandWithTimeout("pgrep -x VitrineHelper >/dev/null 2>&1", "bash", {}, 4, hEc, hSo, hSe);
  if (hEc == 0) {
    enqueueTrayInboxItem(trayDir, ++traySeq, "{\"type\":\"remote_consent_prompt\",\"payload\":" + serializeJson(payload) + "}", false);
    std::string outboxDir = trayDir + "/outbox";
    std::string ackName = "consent-ack-" + safeReqId + ".json";
    std::thread([outboxDir, ackName, reqId, srvUrl, token, deviceId, allowSelfSigned, timeoutSec, timeoutAct]() {
      PosixGuiSession gSess;
      bool hasG = resolveActiveGuiSession(gSess);
      uid_t allowUid = hasG ? gSess.uid : 0;
      for (int i = 0; i < (timeoutSec + 3) * 2; ++i) {
        if (!managePosixConsentRegistry(1 /* isPending */, reqId)) {
          return;
        }
        int dirFd = ::open(outboxDir.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
        if (dirFd >= 0) {
          setFdCloexec(dirFd);
          int fd = ::openat(dirFd, ackName.c_str(), O_RDONLY | O_NOFOLLOW);
          std::string raw;
          if (readOutboxFdSafe(fd, raw, true, allowUid)) {
            ::unlinkat(dirFd, ackName.c_str(), 0);
            ::close(dirFd);
            JsonVal cj;
            if (parseJson(raw, cj) && cj.type == JsonVal::J_OBJ) {
              if (managePosixConsentRegistry(2 /* claim */, reqId)) {
                std::string dec = cj.getStr("decision", timeoutAct);
                std::string autoR = cj.getStr("autoReason");
                sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, dec, autoR, allowSelfSigned, nullptr);
              }
              return;
            }
          } else {
            ::close(dirFd);
          }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
      }
      if (managePosixConsentRegistry(2 /* claim */, reqId)) {
        sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, timeoutAct, "timeout", allowSelfSigned, nullptr);
      }
    }).detach();
    return;
  }
  std::thread([reqId, reqBy, reason, srvUrl, token, deviceId, allowSelfSigned, timeoutSec, timeoutAct]() {
    std::string dec = timeoutAct;
    std::string autoR = "prompt_unavailable";
    PosixGuiSession gSess;
    bool hasG = resolveActiveGuiSession(gSess);
    if (hasG || ::geteuid() != 0) {
      std::string promptMsg = reqBy + " is requesting remote desktop access to this Mac.\n\nReason: " + reason;
      std::string tStr = std::to_string(timeoutSec);
      int ec = 1;
      std::string so;
      const std::string osaScript =
          "display dialog (item 1 of argv) with title (item 2 of argv) buttons {\"Deny\", \"Allow\"} default button \"Deny\" giving up after ((item 3 of argv) as integer)";
      if (::geteuid() == 0) {
        std::string uidStr = std::to_string(static_cast<unsigned long>(gSess.uid));
        runDirectTool("/bin/launchctl", {
            "asuser", uidStr, "/usr/bin/osascript",
            "-e", "on run argv",
            "-e", osaScript,
            "-e", "end run",
            promptMsg, "Remote Support Consent", tStr
        }, {}, nullptr, timeoutSec + 5, true, ec, so);
      } else {
        runDirectTool("/usr/bin/osascript", {
            "-e", "on run argv",
            "-e", osaScript,
            "-e", "end run",
            promptMsg, "Remote Support Consent", tStr
        }, {}, nullptr, timeoutSec + 5, true, ec, so);
      }
      if (ec == 0 && so.find("gave up:true") == std::string::npos) {
        if (so.find("button returned:Allow") != std::string::npos) {
          dec = "approved"; autoR.clear();
        } else {
          dec = "denied"; autoR.clear();
        }
      } else if (ec == 0 || ec == 124) {
        dec = timeoutAct;
        autoR = "timeout";
      }
    }
    if (managePosixConsentRegistry(2 /* claim */, reqId)) {
      sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, dec, autoR, allowSelfSigned, nullptr);
    }
  }).detach();
  (void)baseDir;
  (void)headlessMode;
#else
  if (headlessMode) {
    if (managePosixConsentRegistry(2 /* claim */, reqId)) {
      sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, timeoutAct, "headless_no_ui", allowSelfSigned, ws);
    }
    return;
  }
  int tEc = 1;
  std::string tSo, tSe;
  runCommandWithTimeout("pgrep -f '[v]itrine-tray.py' >/dev/null 2>&1", "bash", {}, 4, tEc, tSo, tSe);
  if (tEc == 0) {
    enqueueTrayInboxItem(trayDir, ++traySeq, "{\"type\":\"remote_consent_prompt\",\"payload\":" + serializeJson(payload) + "}", false);
    return;
  }
  std::thread([reqId, reqBy, reason, srvUrl, token, deviceId, allowSelfSigned, timeoutSec, timeoutAct]() {
    PosixGuiSession sess;
    std::string promptMsg = reqBy + " is requesting permission to view and control this screen.\n\nReason: " + reason;
    std::string dec = timeoutAct;
    std::string autoR = "prompt_unavailable";

    if (resolveActiveGuiSession(sess)) {
      std::string zenBin = resolveExePath("zenity");
      std::string kdBin = resolveExePath("kdialog");
      int ec = 1;
      std::string so;
      if (!zenBin.empty()) {
        runDirectTool(zenBin, {
            "--question",
            "--no-markup",
            "--title=Remote Support Consent",
            "--text=" + promptMsg,
            "--ok-label=Allow",
            "--cancel-label=Deny",
            "--timeout=" + std::to_string(timeoutSec)
        }, {}, &sess, timeoutSec + 3, true, ec, so);
        if (ec == 0) { dec = "approved"; autoR.clear(); }
        else if (ec == 1) { dec = "denied"; autoR.clear(); }
        else { dec = timeoutAct; autoR = "timeout"; }
      } else if (!kdBin.empty()) {
        runDirectTool(kdBin, {
            "--title", "Remote Support Consent",
            "--yesno", promptMsg,
            "--yes-label", "Allow",
            "--no-label", "Deny"
        }, {}, &sess, timeoutSec + 3, true, ec, so);
        if (ec == 0) { dec = "approved"; autoR.clear(); }
        else if (ec == 1) { dec = "denied"; autoR.clear(); }
        else { dec = timeoutAct; autoR = "timeout"; }
      }
    }
    if (managePosixConsentRegistry(2 /* claim */, reqId)) {
      sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, dec, autoR, allowSelfSigned, nullptr);
    }
  }).detach();
  (void)baseDir;
#endif
}

inline bool executeAgentTask(
    const std::string& baseDir,
    const std::string& trayDir,
    const std::string& slug,
    const std::string& srvUrl,
    const std::string& token,
    const std::string& deviceId,
    bool allowSelfSigned,
    bool headlessMode,
    const JsonVal& taskVal,
    WsClient* ws,
    std::atomic<uint64_t>& traySeq,
    bool* outRestartRequested = nullptr) {
  std::string taskId = taskVal.getStr("id");
  std::string ttype = taskVal.getStr("type");
  if (ttype.empty()) ttype = taskVal.getStr("task_type");

  JsonVal payload;
  if (const JsonVal* pv = taskVal.get("payload"); pv && pv->type == JsonVal::J_OBJ) {
    payload = *pv;
  } else {
    std::string pj = taskVal.getStr("payload_json");
    if (!pj.empty()) parseJson(pj, payload);
  }

  if (ttype == "remote_consent_prompt") {
    handlePosixRemoteConsentPrompt(baseDir, trayDir, srvUrl, token, deviceId, allowSelfSigned, headlessMode, payload, ws, traySeq);
    sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Consent prompt dispatched", "", "", allowSelfSigned, ws);
    return true;
  }

  if (ttype == "remote_consent_dismiss") {
    if (!headlessMode && !trayDir.empty()) {
      std::string reqId = sanitizeId(payload.getStr("requestId"), "any", 64);
      std::string flagName = (reqId == "any" || reqId.empty())
          ? "consent-dismiss-any.flag"
          : ("consent-dismiss-" + reqId + ".flag");
      writeTextFileAtomic(trayDir + "/" + flagName, "{\"dismissed\":true}");
    }
    sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Consent prompt dismiss signaled", "", "", allowSelfSigned, ws);
    return true;
  }

  if (ttype == "tray_notify") {
    enqueueTrayInboxItem(trayDir, ++traySeq, serializeJson(taskVal), headlessMode);
    sendTaskResult(srvUrl, token, deviceId, taskId, 0,
        headlessMode ? "Headless agent ignored desktop prompt" : "Delivered to Linux desktop tray inbox",
        "", "", allowSelfSigned, ws);
    return true;
  }

  if (ttype == "show_notice" || ttype == "reboot_prompt") {
    if (headlessMode) {
      sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Headless endpoint recorded notice", "", "", allowSelfSigned, ws);
      return true;
    }
    std::string noticeId = payload.getStr("noticeId", taskId);
    std::string bType = (ttype == "reboot_prompt" || payload.getStr("bannerType") == "reboot_prompt") ? "reboot_prompt" : "notice";
    std::string title = payload.getStr("title", bType == "reboot_prompt" ? "System Restart Required" : "IT Maintenance Notice");
    std::string msg = payload.getStr("message");
    if (msg.empty()) msg = payload.getStr("body", "IT Support notification.");
    std::string openUrl = payload.getStr("openUrlTarget");
    if (!isSafeHttpUrl(openUrl)) openUrl.clear();
    bool isReboot = (bType == "reboot_prompt");
    PosixGuiSession guiSess;
    bool hasGuiSess = resolveActiveGuiSession(guiSess);
    std::string ackBy = hasGuiSess ? guiSess.user : trimStr(runSimpleCmd("who | awk 'NR==1{print $1}'"));
    if (ackBy.empty()) ackBy = "Desktop User";

    auto enqueueBannerToTray = [&]() {
      if (isReboot) {
        std::string issuedNonce;
        if (!managePosixRebootNonceRegistry(true, issuedNonce)) {
          sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "CSPRNG failure generating reboot prompt nonce", "", allowSelfSigned, ws);
          return false;
        }
        std::string itemJson = "{\"id\":\"" + jsonEscape(taskId) + "\",\"type\":\"reboot_prompt\",\"nonce\":\"" +
            jsonEscape(issuedNonce) + "\",\"payload\":" + serializeJson(payload) + "}";
        enqueueTrayInboxItem(trayDir, ++traySeq, itemJson, false);
      } else {
        enqueueTrayInboxItem(trayDir, ++traySeq, serializeJson(taskVal), false);
      }
      return true;
    };

    std::string chosen = "dismiss";
    int snoozeMin = 0;
#ifdef __APPLE__
    chosen = "acknowledge";
    // VitrineHelper.app / VitrineHelper process polls trayDir/inbox/ and displays floating glassmorphic NSWindow banners.
    // Only fall back to osascript modal dialog if VitrineHelper is not currently running (never leave stale inbox files!).
    int hEc = 1;
    std::string hSo, hSe;
    runCommandWithTimeout("pgrep -x VitrineHelper >/dev/null 2>&1", "bash", {}, 5, hEc, hSo, hSe);
    if (hEc == 0) {
      if (!enqueueBannerToTray()) return true;
      sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Banner delivered to macOS VitrineHelper NSWindow", "", "", allowSelfSigned, ws);
      return true;
    }
    if (hasGuiSess || ::geteuid() != 0) {
      int ec = 1;
      std::string so;
      const std::string osaScript = isReboot
          ? "button returned of (display dialog (item 1 of argv) with title (item 2 of argv) buttons {\"Snooze 1h\", \"Acknowledge\", \"Reboot Now\"} default button \"Snooze 1h\")"
          : "button returned of (display dialog (item 1 of argv) with title (item 2 of argv) buttons {\"Dismiss\", \"Acknowledge\"} default button \"Acknowledge\")";
      if (::geteuid() == 0) {
        std::string uidStr = std::to_string(static_cast<unsigned long>(guiSess.uid));
        runDirectTool("/bin/launchctl", {
            "asuser", uidStr, "/usr/bin/osascript",
            "-e", "on run argv",
            "-e", osaScript,
            "-e", "end run",
            msg, title
        }, {}, nullptr, 120, true, ec, so);
      } else {
        runDirectTool("/usr/bin/osascript", {
            "-e", "on run argv",
            "-e", osaScript,
            "-e", "end run",
            msg, title
        }, {}, nullptr, 120, true, ec, so);
      }
      std::string btn = trimStr(so);
      chosen = "dismiss";
      if (btn == "Acknowledge") chosen = "acknowledge";
      else if (btn == "Reboot Now") chosen = "reboot_now";
      else if (btn.find("Snooze") != std::string::npos) { chosen = "snooze"; snoozeMin = 60; }
    }
#else
    int trayEc = 1;
    std::string traySo, traySe;
    runCommandWithTimeout("pgrep -f '[v]itrine-tray.py' >/dev/null 2>&1", "bash", {}, 4, trayEc, traySo, traySe);
    if (trayEc == 0) {
      if (!enqueueBannerToTray()) return true;
      sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Banner delivered to themed Linux GTK3 tray", "", "", allowSelfSigned, ws);
      return true;
    }
    if (hasGuiSess) {
      std::string zenBin = resolveExePath("zenity");
      std::string kdBin = resolveExePath("kdialog");
      std::string nsBin = resolveExePath("notify-send");
      int ec = 1;
      std::string so;
      if (!zenBin.empty()) {
        if (isReboot) {
          runDirectTool(zenBin, {
              "--question",
              "--no-markup",
              "--title=" + title,
              "--text=" + msg,
              "--ok-label=Reboot Now",
              "--cancel-label=Snooze 60m",
              "--extra-button=Acknowledge"
          }, {}, &guiSess, 120, true, ec, so);
          std::string trimOut = trimStr(so);
          if (trimOut.find("Acknowledge") != std::string::npos) chosen = "acknowledge";
          else if (ec == 0) chosen = "reboot_now";
          else if (ec == 1) { chosen = "snooze"; snoozeMin = 60; }
        } else if (!openUrl.empty()) {
          runDirectTool(zenBin, {
              "--info",
              "--no-markup",
              "--title=" + title,
              "--text=" + msg,
              "--ok-label=Acknowledge",
              "--extra-button=Open Details",
              "--extra-button=Dismiss"
          }, {}, &guiSess, 120, true, ec, so);
          std::string trimOut = trimStr(so);
          if (trimOut == "Open Details") {
            std::string xdgOpen = resolveExePath("xdg-open");
            if (!xdgOpen.empty() && isSafeHttpUrl(openUrl)) {
              int xec = 0; std::string xso;
              runDirectTool(xdgOpen, {openUrl}, {}, &guiSess, 5, false, xec, xso);
            }
            chosen = "open_url";
          } else if (trimOut == "Dismiss") {
            chosen = "dismiss";
          } else {
            chosen = "acknowledge";
          }
        } else {
          runDirectTool(zenBin, {
              "--info",
              "--no-markup",
              "--title=" + title,
              "--text=" + msg,
              "--ok-label=Acknowledge"
          }, {}, &guiSess, 120, true, ec, so);
          chosen = "acknowledge";
        }
      } else if (!kdBin.empty()) {
        if (isReboot) {
          runDirectTool(kdBin, {
              "--yesnocancel", msg,
              "--title", title,
              "--yes-label", "Reboot Now",
              "--no-label", "Snooze 60m"
          }, {}, &guiSess, 120, true, ec, so);
          if (ec == 0) chosen = "reboot_now";
          else { chosen = "snooze"; snoozeMin = 60; }
        } else {
          runDirectTool(kdBin, {"--msgbox", msg, "--title", title}, {}, &guiSess, 120, true, ec, so);
          chosen = "acknowledge";
        }
      } else if (!nsBin.empty()) {
        runDirectTool(nsBin, {"-u", "critical", title, msg}, {}, &guiSess, 10, true, ec, so);
        chosen = "acknowledge";
      }
    }
#endif
    std::ostringstream ackJs;
    ackJs << "{\"deviceId\":\"" << jsonEscape(deviceId) << "\""
          << ",\"noticeId\":\"" << jsonEscape(noticeId) << "\""
          << ",\"bannerType\":\"" << jsonEscape(bType) << "\""
          << ",\"action\":\"" << jsonEscape(chosen) << "\""
          << ",\"snoozeMinutes\":" << snoozeMin
          << ",\"acknowledgedBy\":\"" << jsonEscape(ackBy) << "\"}";
    httpPostJson(
        srvUrl + "/api/agent/banner-ack",
        ackJs.str(),
        {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}},
        allowSelfSigned,
        8000);
    if (isReboot && chosen == "reboot_now") {
      int rEc = 0;
      std::string rSo, rSe;
      runCommandWithTimeout("shutdown -r +1 \"IT Support restart approved\" >/dev/null 2>&1 || reboot", "bash", {}, 10, rEc, rSo, rSe);
    }
    sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Banner interaction: " + chosen, "", "", allowSelfSigned, ws);
    return true;
  }

  if (ttype == "wol_relay") {
    std::string err;
    bool ok = relayWolMagicPacket(payload.getStr("mac"), payload.getStr("broadcastIp"),
                                  static_cast<int>(payload.getInt("port", 9)), err);
    sendTaskResult(srvUrl, token, deviceId, taskId, ok ? 0 : 1,
        ok ? ("Magic packet relayed to " + payload.getStr("mac")) : "", err, "", allowSelfSigned, ws);
    return true;
  }

  if (ttype == "elevate_session") {
    std::string elevAction = payload.getStr("elevationAction");
    std::string credSrc = payload.getStr("credSource", "end_user_uac");
    if (elevAction == "promote_permanent_service") {
      int ec = 1;
      std::string so, se;
      std::string adminUser = trimStr(payload.getStr("adminUsername"));
      std::string adminPass = payload.getStr("adminPassword");
      bool credsControlCharBad = false;
      for (unsigned char c : adminUser) {
        if (c < 0x20 || c == 0x7F) { credsControlCharBad = true; break; }
      }
      for (unsigned char c : adminPass) {
        if (c == '\0' || c == '\r' || c == '\n') { credsControlCharBad = true; break; }
      }
      if (credsControlCharBad) {
        sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "Invalid admin credential characters", "", allowSelfSigned, ws);
        return true;
      }

      std::string osTag =
#ifdef __APPLE__
        "macos";
#else
        "linux";
#endif
      std::string promoBody = "{\"deviceId\":\"" + jsonEscape(deviceId) + "\",\"osType\":\"" + osTag + "\"}";
      HttpResponse promoResp = httpPostJson(
          srvUrl + "/api/agent/quicksupport/promote",
          promoBody,
          {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}},
          allowSelfSigned,
          15000);
      JsonVal promoJson;
      std::string instPath;
      if (promoResp.statusCode < 200 || promoResp.statusCode >= 300 ||
          !parseJson(promoResp.body, promoJson) || !promoJson.getBool("success", false)) {
        sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "Server did not authorize permanent installation", "", allowSelfSigned, ws);
        return true;
      }
      instPath = trimStr(promoJson.getStr("installerPath"));
      if (instPath.empty() || instPath[0] != '/' || instPath.find("..") != std::string::npos || !isSafeHttpUrl(srvUrl + instPath)) {
        sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "Invalid permanent installer path returned by server", "", allowSelfSigned, ws);
        return true;
      }

      HttpResponse dl = httpGetBinary(srvUrl + instPath, {}, allowSelfSigned, 45000);
      if (dl.statusCode < 200 || dl.statusCode >= 300 || dl.body.empty()) {
        sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "Failed to download permanent installer from server", "", allowSelfSigned, ws);
        return true;
      }

#ifdef __APPLE__
      char tmpl[] = "/tmp/vitrine-promote-XXXXXX";
      int tfd = ::mkstemp(tmpl);
      if (tfd < 0) {
        sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "Failed to create temporary installer file", "", allowSelfSigned, ws);
        return true;
      }
      bool writeOk = true;
      size_t written = 0;
      while (written < dl.body.size()) {
        ssize_t w = ::write(tfd, dl.body.data() + written, dl.body.size() - written);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) { writeOk = false; break; }
        written += static_cast<size_t>(w);
      }
      if (::fchmod(tfd, 0700) != 0) writeOk = false;
      ::close(tfd);
      std::string scriptPath(tmpl);
      if (!writeOk) {
        ::unlink(scriptPath.c_str());
        sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "Failed to write temporary installer script", "", allowSelfSigned, ws);
        return true;
      }

      if (::geteuid() == 0) {
        runDirectTool("/bin/bash", {scriptPath}, {}, nullptr, 300, true, ec, so);
      } else {
        auto escapeAppleStr = [](const std::string& s) {
          std::string out;
          out.reserve(s.size() + 8);
          for (char c : s) {
            if (c == '\\' || c == '"') out.push_back('\\');
            out.push_back(c);
          }
          return out;
        };
        std::string scriptSha;
        sha256DigestHex(reinterpret_cast<const uint8_t*>(dl.body.data()), dl.body.size(), scriptSha);
        std::map<std::string, std::string> envVars;
        std::string safeRootCopyCmd =
            "umask 077; TMP_ROOT=$(mktemp /var/run/vitrine-promote.XXXXXX) || exit 96; "
            "trap 'rm -f \"$TMP_ROOT\"' EXIT; "
            "cp '" + scriptPath + "' \"$TMP_ROOT\" || exit 96; "
            "GOT=$(/usr/bin/shasum -a 256 \"$TMP_ROOT\" | awk '{print $1}'); "
            "if [ -z \"$GOT\" ] || [ \"$GOT\" != '" + scriptSha + "' ]; then exit 97; fi; "
            "/bin/bash \"$TMP_ROOT\"";
        if (credSrc == "end_user_uac" || adminUser.empty() || adminPass.empty()) {
          envVars["VITRINE_PARAM_OSA"] = "do shell script \"" + escapeAppleStr(safeRootCopyCmd) + "\" with administrator privileges";
        } else {
          envVars["VITRINE_PARAM_OSA"] =
              "do shell script \"" + escapeAppleStr(safeRootCopyCmd) + "\" user name \"" +
              escapeAppleStr(adminUser) + "\" password \"" + escapeAppleStr(adminPass) + "\" with administrator privileges";
        }
        runCommandWithTimeout("printf '%s\\n' \"$VITRINE_PARAM_OSA\" | /usr/bin/osascript -", "bash", envVars, 300, ec, so, se);
        secureZeroString(envVars["VITRINE_PARAM_OSA"]);
      }
      ::unlink(scriptPath.c_str());
#else
      auto runPromoteScriptTempFile = [&](bool usePkexec) {
        char tmpl[] = "/tmp/vitrine-promote-XXXXXX";
        int tfd = ::mkstemp(tmpl);
        if (tfd < 0) {
          se = "Failed to create temporary installer file";
          return false;
        }
        bool writeOk = true;
        size_t written = 0;
        while (written < dl.body.size()) {
          ssize_t w = ::write(tfd, dl.body.data() + written, dl.body.size() - written);
          if (w < 0 && errno == EINTR) continue;
          if (w <= 0) { writeOk = false; break; }
          written += static_cast<size_t>(w);
        }
        if (::fchmod(tfd, 0700) != 0) writeOk = false;
        ::close(tfd);
        std::string scriptPath(tmpl);
        if (!writeOk) {
          ::unlink(scriptPath.c_str());
          se = "Failed to write temporary installer script";
          return false;
        }
        if (usePkexec) {
          std::string pkBin = resolveExePath("pkexec");
          if (!pkBin.empty()) {
            // Copy into root-owned 0700 file before verifying SHA-256 and executing to close TOCTOU window
            std::string scriptSha;
            sha256DigestHex(reinterpret_cast<const uint8_t*>(dl.body.data()), dl.body.size(), scriptSha);
            std::string verifyCmd =
                "umask 077; TMP_ROOT=$(mktemp /var/run/vitrine-promote.XXXXXX) || exit 96; "
                "trap 'rm -f \"$TMP_ROOT\"' EXIT; "
                "cp '" + scriptPath + "' \"$TMP_ROOT\" || exit 96; "
                "chmod 0700 \"$TMP_ROOT\" || exit 96; "
                "GOT=$(sha256sum \"$TMP_ROOT\" 2>/dev/null | awk '{print $1}'); "
                "if [ -z \"$GOT\" ] || [ \"$GOT\" != '" + scriptSha + "' ]; then echo 'Script integrity check failed' >&2; exit 97; fi; "
                "/bin/bash \"$TMP_ROOT\"";
            runDirectTool(pkBin, {"/bin/bash", "-c", verifyCmd}, {}, nullptr, 300, true, ec, so);
          } else {
            se = "pkexec not available for graphical elevation prompt";
          }
        } else {
          runDirectTool("/bin/bash", {scriptPath}, {}, nullptr, 300, true, ec, so);
        }
        ::unlink(scriptPath.c_str());
        return true;
      };

      if (::geteuid() == 0) {
        runPromoteScriptTempFile(false);
      } else if (credSrc == "end_user_uac" || adminUser.empty() || adminPass.empty()) {
        runPromoteScriptTempFile(true);
      } else {
        bool validUser = !adminUser.empty() && adminUser.size() <= 64;
        for (size_t i = 0; validUser && i < adminUser.size(); ++i) {
          unsigned char uc = static_cast<unsigned char>(adminUser[i]);
          bool okCh = std::isalnum(uc) || uc == '_' || (i > 0 && (uc == '.' || uc == '-'));
          if (!okCh) validUser = false;
        }
        if (!validUser) {
          se = "Invalid admin username";
        } else {
          struct passwd* curPw = ::getpwuid(::geteuid());
          bool sameUser = (curPw && curPw->pw_name && adminUser == curPw->pw_name);
          std::string suBin = resolveExePath("su");
          std::string sudoBin = resolveExePath("sudo");
          if ((!sameUser && adminUser != "root" && (suBin.empty() || sudoBin.empty())) ||
              (adminUser == "root" && suBin.empty()) ||
              (sameUser && sudoBin.empty())) {
            se = "Required privilege elevation binary (su/sudo) not found";
          } else {
            int inPipe[2] = {-1, -1};
            int masterFd = ::posix_openpt(O_RDWR | O_NOCTTY);
            if (masterFd < 0 || ::grantpt(masterFd) != 0 || ::unlockpt(masterFd) != 0 || ::pipe(inPipe) != 0) {
              if (masterFd >= 0) ::close(masterFd);
              if (inPipe[0] >= 0) ::close(inPipe[0]);
              if (inPipe[1] >= 0) ::close(inPipe[1]);
              se = "Failed to allocate elevation PTY";
            } else {
              char slaveName[128]{};
              if (::ptsname_r(masterFd, slaveName, sizeof(slaveName)) != 0 || slaveName[0] == '\0') {
                ::close(masterFd);
                ::close(inPipe[0]);
                ::close(inPipe[1]);
                se = "Failed to resolve elevation slave PTY";
              } else {
                pid_t cpid = ::fork();
                if (cpid == 0) {
                  ::close(masterFd);
                  ::close(inPipe[1]);
                  ::setsid();
                  int slaveFd = ::open(slaveName, O_RDWR);
                  if (slaveFd < 0) ::_exit(127);
                  ::ioctl(slaveFd, TIOCSCTTY, 0);
                  ::dup2(inPipe[0], STDIN_FILENO);
                  ::dup2(slaveFd, STDOUT_FILENO);
                  ::dup2(slaveFd, STDERR_FILENO);
                  if (inPipe[0] > STDERR_FILENO) ::close(inPipe[0]);
                  if (slaveFd > STDERR_FILENO) ::close(slaveFd);
                  closeAllFdsFrom(STDERR_FILENO + 1);
                  const char* innerCmd = "/bin/bash -c 'printf \"__VITRINE_PROMOTE_GO__\\n\" >&2; exec /bin/bash -s'";
                  const char* suSudoCmd = "exec sudo -k /bin/bash -c 'printf \"__VITRINE_PROMOTE_GO__\\n\" >&2; exec /bin/bash -s'";
                  if (sameUser) {
                    const char* argv[] = {sudoBin.c_str(), "-k", "/bin/bash", "-c", "printf \"__VITRINE_PROMOTE_GO__\\n\" >&2; exec /bin/bash -s", nullptr};
                    ::execv(sudoBin.c_str(), const_cast<char* const*>(argv));
                  } else if (adminUser == "root") {
                    const char* argv[] = {suBin.c_str(), "root", "-c", innerCmd, nullptr};
                    ::execv(suBin.c_str(), const_cast<char* const*>(argv));
                  } else {
                    const char* argv[] = {suBin.c_str(), adminUser.c_str(), "-c", suSudoCmd, nullptr};
                    ::execv(suBin.c_str(), const_cast<char* const*>(argv));
                  }
                  ::_exit(127);
                }
                ::close(inPipe[0]);
                if (cpid < 0) {
                  ::close(masterFd);
                  ::close(inPipe[1]);
                  se = "Failed to fork elevation process";
                } else {
                  setFdCloexec(masterFd);
                  setFdCloexec(inPipe[1]);
                  int mfFlags = ::fcntl(masterFd, F_GETFL, 0);
                  if (mfFlags >= 0) ::fcntl(masterFd, F_SETFL, mfFlags | O_NONBLOCK);
                  int ipFlags = ::fcntl(inPipe[1], F_GETFL, 0);
                  if (ipFlags >= 0) ::fcntl(inPipe[1], F_SETFL, ipFlags | O_NONBLOCK);

                  std::string ptyTail;
                  std::string outAll;
                  bool goSeen = false;
                  size_t sentPwCount = 0;
                  const size_t maxPwAnswers = (adminUser == "root" || sameUser) ? 1 : 2;
                  size_t scriptOff = 0;
                  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(300);
                  int waitSt = 0;
                  bool exited = false;
                  int pwDelayMs = 0;

                  while (std::chrono::steady_clock::now() < deadline) {
                    if (goSeen && scriptOff >= dl.body.size() && inPipe[1] >= 0) {
                      ::close(inPipe[1]);
                      inPipe[1] = -1;
                    }
                    struct pollfd pfds[2]{};
                    int nfds = 0;
                    if (masterFd >= 0) {
                      pfds[nfds++] = {masterFd, POLLIN, 0};
                    }
                    if (goSeen && inPipe[1] >= 0 && scriptOff < dl.body.size()) {
                      pfds[nfds++] = {inPipe[1], POLLOUT, 0};
                    }
                    if (nfds > 0) {
                      ::poll(pfds, static_cast<nfds_t>(nfds), 200);
                    } else {
                      ::usleep(50000);
                    }
                    if (masterFd >= 0 && (pfds[0].revents & (POLLIN | POLLHUP | POLLERR))) {
                      char buf[4096];
                      while (true) {
                        ssize_t r = ::read(masterFd, buf, sizeof(buf));
                        if (r > 0) {
                          std::string chunk(buf, static_cast<size_t>(r));
                          ptyTail += chunk;
                          if (goSeen && outAll.size() < 262144) outAll += chunk;
                          if (ptyTail.size() > 8192) ptyTail.erase(0, ptyTail.size() - 4096);
                          if (!goSeen && ptyTail.find("__VITRINE_PROMOTE_GO__") != std::string::npos) {
                            goSeen = true;
                            std::fill(adminPass.begin(), adminPass.end(), '\0');
                            adminPass.clear();
                            size_t gp = ptyTail.find("__VITRINE_PROMOTE_GO__");
                            std::string after = ptyTail.substr(gp + 22);
                            if (!after.empty() && outAll.size() < 262144) outAll += after;
                            ptyTail.clear();
                          }
                        } else if (r == 0 || (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                          ::close(masterFd);
                          masterFd = -1;
                          break;
                        } else {
                          break;
                        }
                      }
                    }
                    if (!goSeen && sentPwCount < maxPwAnswers && masterFd >= 0) {
                      std::string lowTail = toLowerAscii(ptyTail);
                      if (lowTail.find("assword") != std::string::npos) {
                        if (pwDelayMs < 2) {
                          ::usleep(120000); // wait briefly for su/sudo to disable TTY echo
                          pwDelayMs++;
                        }
                        std::string pwLine = adminPass + "\n";
                        size_t off = 0;
                        while (off < pwLine.size()) {
                          ssize_t w = ::write(masterFd, pwLine.data() + off, pwLine.size() - off);
                          if (w > 0) off += static_cast<size_t>(w);
                          else break;
                        }
                        std::fill(pwLine.begin(), pwLine.end(), '\0');
                        sentPwCount++;
                        ptyTail.clear();
                      }
                    }
                    if (goSeen && inPipe[1] >= 0 && scriptOff < dl.body.size()) {
                      while (scriptOff < dl.body.size()) {
                        size_t rem = dl.body.size() - scriptOff;
                        ssize_t w = ::write(inPipe[1], dl.body.data() + scriptOff, std::min<size_t>(rem, 16384));
                        if (w > 0) scriptOff += static_cast<size_t>(w);
                        else if (w < 0 && errno == EINTR) continue;
                        else break;
                      }
                      if (scriptOff >= dl.body.size()) {
                        ::close(inPipe[1]);
                        inPipe[1] = -1;
                      }
                    }
                    pid_t wr = ::waitpid(cpid, &waitSt, WNOHANG);
                    if (wr == cpid) {
                      exited = true;
                      break;
                    }
                  }
                  if (masterFd >= 0) {
                    ::close(masterFd);
                    masterFd = -1;
                  }
                  if (inPipe[1] >= 0) {
                    ::close(inPipe[1]);
                    inPipe[1] = -1;
                  }
                  if (!exited) {
                    ::kill(cpid, SIGKILL);
                    ::waitpid(cpid, &waitSt, 0);
                    se = "Elevation or permanent installation timed out";
                    ec = 1;
                  } else if (WIFEXITED(waitSt)) {
                    ec = WEXITSTATUS(waitSt);
                  } else {
                    ec = 1;
                  }
                  so = outAll;
                  if (ec != 0 && se.empty()) {
                    se = outAll.empty() ? "Authentication or permanent installation failed" : outAll;
                  }
                }
              }
            }
          }
        }
      }
#endif
      std::fill(adminPass.begin(), adminPass.end(), '\0');
      if (ec == 0 && so.empty()) {
        so = "PROMOTED_PERMANENT_SERVICE: re-enrolled as a standard managed device";
      }
      sendTaskResult(srvUrl, token, deviceId, taskId, ec, so, se, "", allowSelfSigned, ws);
      if (ec == 0) {
        if (isQuickSupportBaseDir(baseDir)) {
          std::string pkillBin = resolveExePath("pkill");
          if (!pkillBin.empty()) {
            int kec = 0;
            std::string kso;
#ifdef __APPLE__
            runDirectTool(pkillBin, {"-f", baseDir + "/VitrineHelper"}, {}, nullptr, 5, true, kec, kso);
#else
            runDirectTool(pkillBin, {"-f", baseDir + "/vitrine-tray.py"}, {}, nullptr, 5, true, kec, kso);
            runDirectTool(pkillBin, {"-f", baseDir + "/vitrine-companion.py"}, {}, nullptr, 5, true, kec, kso);
#endif
          }
          removeTreeNoFollow(baseDir);
        }
        return false;
      }
      return true;
    }

    int ec = 1;
    std::string so, se;
    if (::geteuid() == 0) {
      ec = 0;
      so = "0\nAlready running as root";
    } else if (credSrc == "end_user_uac") {
      runCommandWithTimeout(
#ifdef __APPLE__
        "osascript -e 'do shell script \"id -u\" with administrator privileges'",
#else
        "pkexec id -u",
#endif
        "bash", {}, 30, ec, so, se);
    } else {
      std::string admUser = trimStr(payload.getStr("adminUsername"));
      std::string admPass = payload.getStr("adminPassword");
      bool validUser = !admUser.empty() && admUser.size() <= 32 &&
                       ((admUser[0] >= 'a' && admUser[0] <= 'z') || admUser[0] == '_');
      for (char c : admUser) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
          validUser = false;
          break;
        }
      }
      if (!validUser || admPass.empty()) {
        if (!admPass.empty()) {
          volatile char* p = &admPass[0];
          for (size_t i = 0; i < admPass.size(); ++i) p[i] = 0;
        }
        sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "Invalid elevation credentials", "", allowSelfSigned, ws);
        return true;
      }
      std::map<std::string, std::string> envVars;
      envVars["VITRINE_PARAM_USER"] = admUser;
      envVars["VITRINE_PARAM_PASS"] = admPass;
      runCommandWithTimeout(
        "printf '%s\\n' \"$VITRINE_PARAM_PASS\" | sudo -S id -u 2>/dev/null || printf '%s\\n' \"$VITRINE_PARAM_PASS\" | su -c 'id -u' -- \"$VITRINE_PARAM_USER\"",
        "bash", envVars, 15, ec, so, se);
      for (std::string* s : {&admPass, &envVars["VITRINE_PARAM_PASS"]}) {
        if (!s->empty()) {
          volatile char* p = &(*s)[0];
          for (size_t i = 0; i < s->size(); ++i) p[i] = 0;
        }
      }
    }
    sendTaskResult(srvUrl, token, deviceId, taskId, ec, so, se, "", allowSelfSigned, ws);
    return true;
  }

  if (ttype == "self_update") {
    std::string updErr;
    bool ok = performPosixOtaUpdate(baseDir, srvUrl, token, payload, headlessMode, allowSelfSigned, updErr);
    sendTaskResult(srvUrl, token, deviceId, taskId, ok ? 0 : 1,
        ok ? ("Updated binary to " + payload.getStr("displayVersion", payload.getStr("targetVersion", "latest")) + "; restarting") : "",
        updErr, "", allowSelfSigned, ws);
    if (ok) {
      if (outRestartRequested) *outRestartRequested = true;
      return false;
    }
    return true;
  }

  if (ttype == "self_uninstall") {
    sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Self-uninstall initiated", "", "", allowSelfSigned, ws);
    performSelfUninstall(baseDir, slug, &payload);
    return false;
  }

  if (ttype == "filevault_escrow") {
#ifdef __APPLE__
    std::string statusTxt = trimStr(runSimpleCmd("fdesetup status 2>/dev/null || true"));
    std::string prk = trimStr(payload.getStr("personalRecoveryKey", payload.getStr("prk")));
    std::string safeFvSlug = sanitizeId(slug, "vitrineagent", 48);
    std::string sysFvPrkPath = "/Library/Application Support/" + safeFvSlug + "/filevault-prk.txt";
    if (prk.empty()) {
      for (const std::string& p : {baseDir + "/filevault-prk.txt", baseDir + "/.filevault-prk", sysFvPrkPath}) {
        int rfd = ::open(p.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (rfd < 0) continue;
        struct stat st{};
        std::string cand;
        if (::fstat(rfd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && st.st_size > 0 && st.st_size <= 4096) {
          char buf[4096];
          ssize_t n = ::read(rfd, buf, sizeof(buf));
          if (n > 0) cand = trimStr(std::string(buf, static_cast<size_t>(n)));
        }
        ::close(rfd);
        if (cand.size() >= 8) {
          prk = cand;
          break;
        }
      }
    }
    std::ostringstream fvJs;
    fvJs << "{\"status\":\"" << jsonEscape(statusTxt.empty() ? "FileVault Active" : statusTxt) << "\"";
    if (prk.size() >= 8) fvJs << ",\"personalRecoveryKey\":\"" << jsonEscape(prk) << "\"";
    fvJs << "}";
    HttpResponse fvr = httpPostJson(srvUrl + "/api/agent/filevault-escrow", fvJs.str(),
        {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}}, allowSelfSigned, 8000);
    if (fvr.statusCode >= 200 && fvr.statusCode < 300 && prk.size() >= 8) {
      ::unlink((baseDir + "/filevault-prk.txt").c_str());
      ::unlink((baseDir + "/.filevault-prk").c_str());
      ::unlink(sysFvPrkPath.c_str());
    }
    sendTaskResult(srvUrl, token, deviceId, taskId, (fvr.statusCode >= 200 && fvr.statusCode < 300) ? 0 : 1,
        fvr.body, "", "", allowSelfSigned, ws);
#else
    sendTaskResult(srvUrl, token, deviceId, taskId, 0, "FileVault escrow applies to macOS endpoints only.", "", "", allowSelfSigned, ws);
#endif
    return true;
  }

  if (ttype == "script" || ttype == "run_script" || ttype == "enable_wol" || ttype == "patch_scan" ||
      ttype == "patch_install" || ttype == "software_deploy" || ttype == "backup_job") {
    std::string code = payload.getStr("code");
    if (code.empty()) code = payload.getStr("command");
    if (code.empty() && ttype == "enable_wol") {
      sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "Missing Wake-on-LAN configuration command",
          payload.getStr("backupJobId"), allowSelfSigned, ws);
      return true;
    }
    if (code.empty()) code = resolveDefaultPkgTaskCmd(ttype, payload);
    if (code.empty()) {
      sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "Invalid package identifier",
          payload.getStr("backupJobId"), allowSelfSigned, ws);
      return true;
    }

    std::map<std::string, std::string> envVars;
    if (const JsonVal* eObj = payload.get("env"); eObj && eObj->type == JsonVal::J_OBJ) {
      for (const auto& kv : eObj->objVal) {
        if (isSafeParamKey(kv.first)) {
          envVars[kv.first] = (kv.second.type == JsonVal::J_STR) ? kv.second.strVal : serializeJson(kv.second);
        }
      }
    }
    std::string sh = payload.getStr("shell");
    if (sh.empty()) sh = payload.getStr("language", "bash");
    std::string runAs = toLowerAscii(trimStr(payload.getStr("runAs", "system")));
    int timeoutSec = static_cast<int>(payload.getInt("timeoutSec", 120));
    int ec = 1;
    std::string so, se;
    if (runAs == "user" || runAs == "logged_in_user" || runAs == "current_user") {
      PosixGuiSession guiSess;
      if (!resolveActiveGuiSession(guiSess) || guiSess.uid == 0) {
        sendTaskResult(srvUrl, token, deviceId, taskId, 1, "",
            "No active non-root desktop user session available for runAs=user",
            payload.getStr("backupJobId"), allowSelfSigned, ws);
        return true;
      }
      runCommandWithTimeout(code, sh, envVars, timeoutSec, ec, so, se, false, nullptr, &guiSess);
    } else {
      runCommandWithTimeout(code, sh, envVars, timeoutSec, ec, so, se);
    }
    sendTaskResult(srvUrl, token, deviceId, taskId, ec, so, se,
        payload.getStr("backupJobId"), allowSelfSigned, ws);
    return true;
  }

  if (ttype == "jit_elevate" || ttype == "jit_revoke") {
    auto isValidPosixJitUser = [](const std::string& u) {
      if (u.empty() || u.size() > 32) return false;
      if (u == "root" || u == "daemon") return false;
      if (!((u[0] >= 'a' && u[0] <= 'z') || u[0] == '_')) return false;
      for (char c : u) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) return false;
      }
      return true;
    };
#ifndef __APPLE__
    auto sanitizeJitSlug = [](const std::string& u) {
      std::string out;
      for (char c : u) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') out.push_back(c);
        else if (c == '.') out += "-dot-";
        else out.push_back('_');
      }
      return out;
    };
    auto sanitizeJitSlugLegacy = [](const std::string& u) {
      std::string out;
      for (char c : u) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') out.push_back(c);
        else out.push_back('_');
      }
      return out;
    };
#endif
    std::string grantId = payload.getStr("jitGrantId");
    std::string uname = trimStr(payload.getStr("username"));
    if (grantId.empty() || !isValidPosixJitUser(uname)) {
      sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", "Invalid JIT elevation target or grant ID", "", allowSelfSigned, ws);
      return true;
    }

    std::string grantsPath = baseDir + "/jit-grants.json";
    if (ttype == "jit_elevate") {
      int64_t expEpoch = payload.getInt("expiresAtEpochSec", 0);
      if (expEpoch <= 0) {
        int64_t durMin = std::max<int64_t>(5, std::min<int64_t>(480, payload.getInt("durationMinutes", 30)));
        expEpoch = static_cast<int64_t>(std::time(nullptr)) + durMin * 60;
      }
      bool wasAlreadyAdmin = false;
      std::string applyErr;
#ifdef __APPLE__
      int chkRc = 1;
      std::string chkOut;
      std::string dseditBin = (::access("/usr/sbin/dseditgroup", X_OK) == 0) ? "/usr/sbin/dseditgroup" : "/usr/bin/dseditgroup";
      runDirectTool(dseditBin, {"-o", "checkmember", "-m", uname, "admin"}, {}, nullptr, 10, true, chkRc, chkOut);
      if (chkRc == 0 && chkOut.find("yes ") != std::string::npos) {
        wasAlreadyAdmin = true;
      } else {
        int addRc = 1;
        std::string addOut;
        runDirectTool(dseditBin, {"-o", "edit", "-a", uname, "-t", "user", "admin"}, {}, nullptr, 15, true, addRc, addOut);
        if (addRc != 0) applyErr = addOut.empty() ? "dseditgroup add failed" : addOut;
      }
#else
      // Ensure local user exists before writing sudoers drop-in
      bool userExists = (::getpwnam(uname.c_str()) != nullptr);
      if (!userExists) {
        std::string idBin = (::access("/usr/bin/id", X_OK) == 0) ? "/usr/bin/id" : ((::access("/bin/id", X_OK) == 0) ? "/bin/id" : "");
        if (!idBin.empty()) {
          int idRc = 1;
          std::string idOut;
          runDirectTool(idBin, {"-u", uname}, {}, nullptr, 5, true, idRc, idOut);
          userExists = (idRc == 0);
        }
      }
      if (!userExists) {
        applyErr = "Local user '" + uname + "' does not exist on endpoint";
      } else {
        std::string finalDropin = "/etc/sudoers.d/95-vitrine-jit-" + sanitizeJitSlug(uname);
        std::string tmpDropin = "/etc/sudoers.d/.95-vitrine-jit-" + sanitizeJitSlug(uname) + ".tmp";
        std::string rule = uname + " ALL=(ALL:ALL) ALL\n";
        if (!writeTextFileAtomic(tmpDropin, rule, 0440)) {
          applyErr = "Failed to write sudoers drop-in";
        } else {
          std::string visudoBin = (::access("/usr/sbin/visudo", X_OK) == 0)
              ? "/usr/sbin/visudo"
              : ((::access("/sbin/visudo", X_OK) == 0) ? "/sbin/visudo" : "");
          int vRc = 0;
          std::string vOut;
          if (!visudoBin.empty()) {
            runDirectTool(visudoBin, {"-cf", tmpDropin}, {}, nullptr, 10, true, vRc, vOut);
          }
          if (!visudoBin.empty() && vRc != 0) {
            ::unlink(tmpDropin.c_str());
            applyErr = "visudo validation failed: " + vOut;
          } else if (::rename(tmpDropin.c_str(), finalDropin.c_str()) != 0) {
            ::unlink(tmpDropin.c_str());
            applyErr = "Failed to activate sudoers drop-in";
          } else {
            ::chmod(finalDropin.c_str(), 0440);
          }
        }
      }
#endif
      if (!applyErr.empty()) {
        sendTaskResult(srvUrl, token, deviceId, taskId, 1, "", applyErr, "", allowSelfSigned, ws);
        return true;
      }
      JsonVal arr;
      parseJson(readTextFile(grantsPath), arr);
      if (arr.type != JsonVal::J_ARR) { arr = JsonVal{}; arr.type = JsonVal::J_ARR; }
      std::vector<JsonVal> nextArr;
      for (auto& g : arr.arrVal) {
        if (g.type == JsonVal::J_OBJ && g.getStr("grantId") != grantId) nextArr.push_back(g);
      }
      if (!wasAlreadyAdmin) {
        JsonVal entry; entry.type = JsonVal::J_OBJ;
        JsonVal jId; jId.type = JsonVal::J_STR; jId.strVal = grantId; entry.setObj("grantId", std::move(jId));
        JsonVal jU; jU.type = JsonVal::J_STR; jU.strVal = uname; entry.setObj("username", std::move(jU));
        JsonVal jE; jE.type = JsonVal::J_NUM; jE.numVal = static_cast<double>(expEpoch); entry.setObj("expiresAtEpochSec", std::move(jE));
        nextArr.push_back(std::move(entry));
      }
      arr.arrVal = std::move(nextArr);
      writeTextFileAtomic(grantsPath, serializeJson(arr), 0600);
      std::string okJson = "{\"grantId\":\"" + jsonEscape(grantId) + "\",\"username\":\"" + jsonEscape(uname) +
                           "\",\"wasAlreadyAdmin\":" + std::string(wasAlreadyAdmin ? "true" : "false") +
                           ",\"expiresAtEpochSec\":" + std::to_string(expEpoch) + "}";
      sendTaskResult(srvUrl, token, deviceId, taskId, 0, okJson, "", "", allowSelfSigned, ws);
      return true;
    }

    // jit_revoke
    bool wasAlreadyAdmin = payload.getBool("wasAlreadyAdmin", false);
    std::string revErr;
    if (!wasAlreadyAdmin) {
#ifdef __APPLE__
      int delRc = 1;
      std::string delOut;
      std::string dseditBin = (::access("/usr/sbin/dseditgroup", X_OK) == 0) ? "/usr/sbin/dseditgroup" : "/usr/bin/dseditgroup";
      runDirectTool(dseditBin, {"-o", "edit", "-d", uname, "-t", "user", "admin"}, {}, nullptr, 15, true, delRc, delOut);
      if (delRc != 0) revErr = delOut;
#else
      std::string canonSlug = sanitizeJitSlug(uname);
      std::string dropin = "/etc/sudoers.d/95-vitrine-jit-" + canonSlug;
      ::unlink(dropin.c_str());
      std::string legacySlug = sanitizeJitSlugLegacy(uname);
      if (legacySlug != canonSlug) {
        std::string legacyDropin = "/etc/sudoers.d/95-vitrine-jit-" + legacySlug;
        ::unlink(legacyDropin.c_str());
      }
#endif
    }
    JsonVal arr;
    if (parseJson(readTextFile(grantsPath), arr) && arr.type == JsonVal::J_ARR) {
      std::vector<JsonVal> nextArr;
      for (auto& g : arr.arrVal) {
        if (g.type == JsonVal::J_OBJ && g.getStr("grantId") != grantId && g.getStr("username") != uname) {
          nextArr.push_back(g);
        }
      }
      arr.arrVal = std::move(nextArr);
      writeTextFileAtomic(grantsPath, serializeJson(arr), 0600);
    }
    sendTaskResult(srvUrl, token, deviceId, taskId, revErr.empty() ? 0 : 1,
                   revErr.empty() ? ("Revoked JIT elevation for " + uname) : "", revErr, "", allowSelfSigned, ws);
    return true;
  }

  sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Task acknowledged", "", "", allowSelfSigned, ws);
  return true;
}

inline void sweepExpiredJitGrantsPosix(const std::string& baseDir) {
  std::string grantsPath = baseDir + "/jit-grants.json";
  std::string raw = readTextFile(grantsPath);
  if (raw.empty()) return;
  JsonVal arr;
  if (!parseJson(raw, arr) || arr.type != JsonVal::J_ARR || arr.arrVal.empty()) return;
  int64_t nowEpoch = static_cast<int64_t>(std::time(nullptr));
  std::vector<JsonVal> keep;
  bool changed = false;
#ifndef __APPLE__
  auto sanitizeJitSlug = [](const std::string& u) {
    std::string out;
    for (char c : u) {
      if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') out.push_back(c);
      else if (c == '.') out += "-dot-";
      else out.push_back('_');
    }
    return out;
  };
  auto sanitizeJitSlugLegacy = [](const std::string& u) {
    std::string out;
    for (char c : u) {
      if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') out.push_back(c);
      else out.push_back('_');
    }
    return out;
  };
#endif
  for (size_t i = 0; i < arr.arrVal.size(); ++i) {
    auto& g = arr.arrVal[i];
    if (g.type != JsonVal::J_OBJ) { changed = true; continue; }
    int64_t exp = g.getInt("expiresAtEpochSec", 0);
    std::string uname = trimStr(g.getStr("username"));
    if (exp > 0 && nowEpoch >= exp) {
      bool hasOtherActive = false;
      if (!uname.empty()) {
        for (size_t j = 0; j < arr.arrVal.size(); ++j) {
          if (j == i || arr.arrVal[j].type != JsonVal::J_OBJ) continue;
          if (trimStr(arr.arrVal[j].getStr("username")) == uname) {
            int64_t otherExp = arr.arrVal[j].getInt("expiresAtEpochSec", 0);
            if (otherExp == 0 || nowEpoch < otherExp) {
              hasOtherActive = true;
              break;
            }
          }
        }
      }
      if (!uname.empty() && !hasOtherActive) {
#ifdef __APPLE__
        int rc = 1; std::string out;
        std::string dseditBin = (::access("/usr/sbin/dseditgroup", X_OK) == 0) ? "/usr/sbin/dseditgroup" : "/usr/bin/dseditgroup";
        runDirectTool(dseditBin, {"-o", "edit", "-d", uname, "-t", "user", "admin"}, {}, nullptr, 10, true, rc, out);
#else
        std::string canonSlug = sanitizeJitSlug(uname);
        std::string dropin = "/etc/sudoers.d/95-vitrine-jit-" + canonSlug;
        ::unlink(dropin.c_str());
        std::string legacySlug = sanitizeJitSlugLegacy(uname);
        if (legacySlug != canonSlug) {
          std::string legacyDropin = "/etc/sudoers.d/95-vitrine-jit-" + legacySlug;
          ::unlink(legacyDropin.c_str());
        }
#endif
      }
      changed = true;
    } else {
      keep.push_back(g);
    }
  }
  if (changed) {
    arr.arrVal = std::move(keep);
    writeTextFileAtomic(grantsPath, serializeJson(arr), 0600);
  }
}

inline void tryEscrowMacOsFileVault(
    const std::string& baseDir,
    const std::string& srvUrl,
    const std::string& token,
    bool allowSelfSigned,
    std::string& lastStatusOut) {
#ifdef __APPLE__
  std::string statusTxt = trimStr(runSimpleCmd("fdesetup status 2>/dev/null || true"));
  if (statusTxt.empty()) statusTxt = "FileVault Status Unknown";
  std::string prkPathFound;
  std::string prk;
  for (const std::string& p : {
           baseDir + "/filevault-prk.txt",
           baseDir + "/.filevault-prk"}) {
    int pfd = ::open(p.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (pfd < 0) continue;
    struct stat pst{};
    std::string cand;
    if (::fstat(pfd, &pst) == 0 && S_ISREG(pst.st_mode) && pst.st_uid == 0 && pst.st_size > 0 && pst.st_size <= 4096) {
      char buf[4096];
      ssize_t n = ::read(pfd, buf, sizeof(buf));
      if (n > 0) cand = trimStr(std::string(buf, static_cast<size_t>(n)));
    }
    ::close(pfd);
    if (cand.size() >= 8) {
      prk = cand;
      prkPathFound = p;
      break;
    }
  }
  if (prk.empty() && statusTxt == lastStatusOut) return;
  std::ostringstream fvJs;
  fvJs << "{\"status\":\"" << jsonEscape(statusTxt) << "\"";
  if (!prk.empty()) fvJs << ",\"personalRecoveryKey\":\"" << jsonEscape(prk) << "\"";
  fvJs << "}";
  HttpResponse res = httpPostJson(srvUrl + "/api/agent/filevault-escrow", fvJs.str(),
      {{"Content-Type", "application/json"}, {"x-vitrine-agent-token", token}}, allowSelfSigned, 6000);
  if (res.statusCode >= 200 && res.statusCode < 300) {
    lastStatusOut = statusTxt;
    if (!prkPathFound.empty()) {
      ::unlink(prkPathFound.c_str());
    }
  }
#else
  (void)baseDir; (void)srvUrl; (void)token; (void)allowSelfSigned; (void)lastStatusOut;
#endif
}

inline std::string formatIso8601Utc(time_t t) {
  struct tm tmUtc{};
  ::gmtime_r(&t, &tmUtc);
  char buf[80];
  std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.000Z",
                tmUtc.tm_year + 1900, tmUtc.tm_mon + 1, tmUtc.tm_mday,
                tmUtc.tm_hour, tmUtc.tm_min, tmUtc.tm_sec);
  return std::string(buf);
}

inline std::string formatPosixModeString(mode_t m) {
  char s[11];
  s[0] = S_ISDIR(m) ? 'd' : (S_ISLNK(m) ? 'l' : '-');
  s[1] = (m & S_IRUSR) ? 'r' : '-';
  s[2] = (m & S_IWUSR) ? 'w' : '-';
  s[3] = (m & S_IXUSR) ? ((m & S_ISUID) ? 's' : 'x') : ((m & S_ISUID) ? 'S' : '-');
  s[4] = (m & S_IRGRP) ? 'r' : '-';
  s[5] = (m & S_IWGRP) ? 'w' : '-';
  s[6] = (m & S_IXGRP) ? ((m & S_ISGID) ? 's' : 'x') : ((m & S_ISGID) ? 'S' : '-');
  s[7] = (m & S_IROTH) ? 'r' : '-';
  s[8] = (m & S_IWOTH) ? 'w' : '-';
  s[9] = (m & S_IXOTH) ? ((m & S_ISVTX) ? 't' : 'x') : ((m & S_ISVTX) ? 'T' : '-');
  s[10] = '\0';
  return std::string(s);
}

inline bool isProtectedFsDeletePath(const std::string& p) {
  if (p.empty() || p[0] != '/') return true;
  std::string canon = p;
  while (canon.size() > 1 && canon.back() == '/') canon.pop_back();
  if (canon == "/") return true;
  char resolved[PATH_MAX]{};
  if (::realpath(canon.c_str(), resolved)) {
    canon = resolved;
    while (canon.size() > 1 && canon.back() == '/') canon.pop_back();
  }
  static const char* kProtected[] = {
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/opt", "/proc",
    "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var",
    "/Applications", "/Library", "/System", "/Users", "/Volumes", nullptr
  };
  for (int i = 0; kProtected[i]; ++i) {
    if (canon == kProtected[i]) return true;
  }
  return false;
}

inline std::map<std::string, std::string> extractSafeRpcEnv(const JsonVal& msg) {
  std::map<std::string, std::string> rpcEnv;
  if (const JsonVal* envObj = msg.get("env"); envObj && envObj->type == JsonVal::J_OBJ) {
    for (const auto& kv : envObj->objVal) {
      if (isSafeRpcEnvKey(kv.first)) {
        rpcEnv[kv.first] = (kv.second.type == JsonVal::J_STR) ? kv.second.strVal : serializeJson(kv.second);
      }
    }
  }
  return rpcEnv;
}

inline void executeRpcCommand(
    const std::string& cmd,
    const std::string& sh,
    const std::string& runAs,
    const std::map<std::string, std::string>& rpcEnv,
    int timeoutSec,
    int& outExitCode,
    std::string& outStdout,
    std::string& outStderr,
    const std::atomic<bool>* cancelFlag = nullptr) {
  outExitCode = 1;
  outStdout.clear();
  outStderr.clear();
  if (cmd.empty()) {
    outStderr = "Empty RPC command";
    return;
  }
  if (runAs == "user" && ::geteuid() == 0) {
    PosixGuiSession guiSess;
    if (!resolveActiveGuiSession(guiSess)) {
      outStderr = "No active non-root GUI user session for runAs=user";
      return;
    }
    runCommandWithTimeout(cmd, sh, rpcEnv, timeoutSec, outExitCode, outStdout, outStderr, true, cancelFlag, &guiSess);
    return;
  }
  runCommandWithTimeout(cmd, sh, rpcEnv, timeoutSec, outExitCode, outStdout, outStderr, true, cancelFlag, nullptr);
}

inline std::string buildRpcResponseJson(
    const std::string& reqId,
    int ec,
    const std::string& so,
    const std::string& se) {
  std::ostringstream resp;
  resp << "{\"type\":\"rpc_response\""
       << ",\"reqId\":\"" << jsonEscape(reqId) << "\""
       << ",\"requestId\":\"" << jsonEscape(reqId) << "\""
       << ",\"exitCode\":" << ec
       << ",\"stdout\":\"" << jsonEscape(so) << "\""
       << ",\"stderr\":\"" << jsonEscape(se) << "\"}";
  return resp.str();
}

class PosixAsyncDispatcher {
 public:
  explicit PosixAsyncDispatcher(WsClient* ws) : ws_(ws) {}
  ~PosixAsyncDispatcher() { shutdown(); }
  PosixAsyncDispatcher(const PosixAsyncDispatcher&) = delete;
  PosixAsyncDispatcher& operator=(const PosixAsyncDispatcher&) = delete;

  void shutdown() {
    stopping_.store(true);
    {
      std::lock_guard<std::mutex> lk(vftMtx_);
      for (auto& kv : uploads_) {
        std::lock_guard<std::mutex> ulk(kv.second->mtx);
        kv.second->cancelled = true;
        kv.second->cv.notify_all();
      }
      for (auto& kv : downloads_) {
        std::lock_guard<std::mutex> dlk(kv.second->mtx);
        kv.second->cancelled = true;
        kv.second->cv.notify_all();
      }
    }
    std::vector<std::thread> toJoin;
    {
      std::lock_guard<std::mutex> lk(workersMtx_);
      for (auto& w : workers_) {
        if (w.thr.joinable()) toJoin.push_back(std::move(w.thr));
      }
      workers_.clear();
    }
    for (auto& t : toJoin) {
      if (t.joinable()) t.join();
    }
  }

  void dispatchAsync(std::function<void()> fn) {
    spawnWorker(std::move(fn));
  }

  void dispatchRpcExec(const JsonVal& msg) {
    std::string reqId = msg.getStr("reqId");
    if (reqId.empty()) reqId = msg.getStr("requestId");
    std::string cmd = msg.getStr("command");
    std::string sh = msg.getStr("shell", "bash");
    std::string runAs = toLowerAscii(trimStr(msg.getStr("runAs", "system")));
    int timeoutSec = static_cast<int>(msg.getInt("timeoutSec", 0));
    if (timeoutSec <= 0) {
      int64_t tMs = msg.getInt("timeoutMs", 20000);
      timeoutSec = static_cast<int>(std::max<int64_t>(2, (tMs + 999) / 1000));
    }
    if (reqId.empty()) return;

    std::map<std::string, std::string> rpcEnv = extractSafeRpcEnv(msg);

    bool spawned = spawnWorker([this, reqId, cmd, sh, runAs, timeoutSec, rpcEnv]() {
      int ec = 1;
      std::string so, se;
      executeRpcCommand(cmd, sh, runAs, rpcEnv, timeoutSec, ec, so, se, &stopping_);

      if (stopping_.load() || !ws_ || !ws_->connected.load()) return;
      ws_->sendText(buildRpcResponseJson(reqId, ec, so, se));
    });
    if (!spawned && ws_ && ws_->connected.load()) {
      ws_->sendText(buildRpcResponseJson(reqId, 1, "", "Agent busy: too many concurrent tasks"));
    }
  }

  void dispatchFsList(const JsonVal& msg) {
    std::string reqId = msg.getStr("reqId");
    if (reqId.empty()) reqId = msg.getStr("requestId");
    std::string dirPath = msg.getStr("path", "/");
    if (reqId.empty()) return;

    bool spawned = spawnWorker([this, reqId, dirPath]() {
      std::string cleanDir = dirPath.empty() ? "/" : dirPath;
      while (cleanDir.size() > 1 && cleanDir.back() == '/') cleanDir.pop_back();
      DIR* d = ::opendir(cleanDir.c_str());
      std::ostringstream resp;
      resp << "{\"type\":\"fs_list_res\""
           << ",\"reqId\":\"" << jsonEscape(reqId) << "\""
           << ",\"requestId\":\"" << jsonEscape(reqId) << "\"";
      if (!d) {
        resp << ",\"ok\":false,\"error\":\"" << jsonEscape(std::strerror(errno)) << "\"}";
        if (!stopping_.load() && ws_ && ws_->connected.load()) ws_->sendText(resp.str());
        return;
      }

      resp << ",\"ok\":true,\"entries\":[";
      bool first = true;
      struct dirent* ent = nullptr;
      while ((ent = ::readdir(d)) != nullptr) {
        if (stopping_.load()) break;
        if (std::strcmp(ent->d_name, ".") == 0 || std::strcmp(ent->d_name, "..") == 0) continue;
        std::string name(ent->d_name);
        std::string fullPath = (cleanDir == "/") ? ("/" + name) : (cleanDir + "/" + name);
        struct stat lst{};
        if (::lstat(fullPath.c_str(), &lst) != 0) continue;
        bool isDir = S_ISDIR(lst.st_mode);
        uint64_t fsize = isDir ? 0 : static_cast<uint64_t>(std::max<off_t>(0, lst.st_size));
        time_t mtime = lst.st_mtime;
        if (S_ISLNK(lst.st_mode)) {
          struct stat tst{};
          if (::stat(fullPath.c_str(), &tst) == 0) {
            isDir = S_ISDIR(tst.st_mode);
            fsize = isDir ? 0 : static_cast<uint64_t>(std::max<off_t>(0, tst.st_size));
            mtime = tst.st_mtime;
          }
        }
        if (!first) resp << ",";
        first = false;
        resp << "{\"name\":\"" << jsonEscape(name) << "\""
             << ",\"path\":\"" << jsonEscape(fullPath) << "\""
             << ",\"size\":" << fsize
             << ",\"isDirectory\":" << (isDir ? "true" : "false")
             << ",\"modified\":\"" << formatIso8601Utc(mtime) << "\""
             << ",\"permissions\":\"" << formatPosixModeString(lst.st_mode) << "\"}";
      }
      ::closedir(d);
      resp << "]}";
      if (!stopping_.load() && ws_ && ws_->connected.load()) ws_->sendText(resp.str());
    });
    if (!spawned && ws_ && ws_->connected.load()) {
      ws_->sendText("{\"type\":\"fs_list_res\",\"reqId\":\"" + jsonEscape(reqId) +
                    "\",\"requestId\":\"" + jsonEscape(reqId) +
                    "\",\"ok\":false,\"error\":\"Agent busy: too many concurrent tasks\"}");
    }
  }

  void dispatchFsOp(const JsonVal& msg) {
    std::string reqId = msg.getStr("reqId");
    if (reqId.empty()) reqId = msg.getStr("requestId");
    std::string op = toLowerAscii(trimStr(msg.getStr("op")));
    std::string targetPath = msg.getStr("path");
    if (reqId.empty()) return;

    bool spawned = spawnWorker([this, reqId, op, targetPath]() {
      std::ostringstream resp;
      resp << "{\"type\":\"fs_op_res\""
           << ",\"reqId\":\"" << jsonEscape(reqId) << "\""
           << ",\"requestId\":\"" << jsonEscape(reqId) << "\"";

      if (targetPath.empty() || targetPath[0] != '/') {
        resp << ",\"ok\":false,\"error\":\"Invalid path\"}";
        if (!stopping_.load() && ws_ && ws_->connected.load()) ws_->sendText(resp.str());
        return;
      }

      if (op == "mkdir") {
        ensureDir(targetPath, 0755);
        struct stat st{};
        if (::stat(targetPath.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
          resp << ",\"ok\":true}";
        } else {
          resp << ",\"ok\":false,\"error\":\"" << jsonEscape(errno ? std::strerror(errno) : "Failed to create directory") << "\"}";
        }
      } else if (op == "delete") {
        if (isProtectedFsDeletePath(targetPath)) {
          resp << ",\"ok\":false,\"error\":\"Refusing to delete protected system path\"}";
        } else {
          struct stat st{};
          if (::lstat(targetPath.c_str(), &st) != 0) {
            resp << ",\"ok\":false,\"error\":\"" << jsonEscape(std::strerror(errno)) << "\"}";
          } else {
            removeTreeNoFollow(targetPath);
            if (::lstat(targetPath.c_str(), &st) != 0 && errno == ENOENT) {
              resp << ",\"ok\":true}";
            } else {
              resp << ",\"ok\":false,\"error\":\"Failed to remove target path\"}";
            }
          }
        }
      } else if (op == "stat") {
        struct stat lst{};
        if (::lstat(targetPath.c_str(), &lst) != 0) {
          resp << ",\"ok\":false,\"error\":\"" << jsonEscape(std::strerror(errno)) << "\"}";
        } else {
          bool isSymlink = S_ISLNK(lst.st_mode);
          struct stat eff = lst;
          if (isSymlink) {
            struct stat tst{};
            if (::stat(targetPath.c_str(), &tst) == 0) eff = tst;
          }
          bool isDir = S_ISDIR(eff.st_mode);
          uint64_t fsize = isDir ? 0 : static_cast<uint64_t>(std::max<off_t>(0, eff.st_size));
          char octBuf[16];
          std::snprintf(octBuf, sizeof(octBuf), "%03o", static_cast<unsigned int>(eff.st_mode & 0777));
          resp << ",\"ok\":true,\"stat\":{\"exists\":true"
               << ",\"size\":" << fsize
               << ",\"isDirectory\":" << (isDir ? "true" : "false")
               << ",\"isSymlink\":" << (isSymlink ? "true" : "false")
               << ",\"modified\":\"" << formatIso8601Utc(eff.st_mtime) << "\""
               << ",\"permissions\":\"" << formatPosixModeString(lst.st_mode) << "\""
               << ",\"modeOctal\":\"" << octBuf << "\"}}";
        }
      } else {
        resp << ",\"ok\":false,\"error\":\"Unsupported fs_op\"}";
      }

      if (!stopping_.load() && ws_ && ws_->connected.load()) ws_->sendText(resp.str());
    });
    if (!spawned && ws_ && ws_->connected.load()) {
      ws_->sendText("{\"type\":\"fs_op_res\",\"reqId\":\"" + jsonEscape(reqId) +
                    "\",\"requestId\":\"" + jsonEscape(reqId) +
                    "\",\"ok\":false,\"error\":\"Agent busy: too many concurrent tasks\"}");
    }
  }

  void handleFtJson(const std::string& mtype, const JsonVal& msg) {
    std::string tid = trimStr(msg.getStr("transferId"));
    if (tid.empty()) tid = trimStr(msg.getStr("tid"));
    if (tid.empty() || tid.size() > 128) return;

    if (mtype == "ft_open_write") {
      startUpload(tid, msg);
      return;
    }
    if (mtype == "ft_open_read") {
      startDownload(tid, msg);
      return;
    }
    if (mtype == "ft_credit") {
      std::shared_ptr<DownloadState> dl;
      {
        std::lock_guard<std::mutex> lk(vftMtx_);
        auto it = downloads_.find(tid);
        if (it != downloads_.end()) dl = it->second;
      }
      if (dl) {
        int64_t addBytes = msg.getInt("creditBytes", 0);
        int64_t addChunks = msg.getInt("credits", msg.getInt("creditChunks", msg.getInt("grant", 0)));
        std::lock_guard<std::mutex> dlk(dl->mtx);
        if (addBytes > 0) {
          dl->hasByteCredits = true;
          dl->byteCredits += static_cast<uint64_t>(addBytes);
        }
        if (addChunks > 0) {
          dl->chunkCredits += static_cast<uint64_t>(addChunks);
        }
        dl->cv.notify_all();
      }
      return;
    }
    if (mtype == "ft_finish") {
      std::shared_ptr<UploadState> up;
      {
        std::lock_guard<std::mutex> lk(vftMtx_);
        auto it = uploads_.find(tid);
        if (it != uploads_.end()) up = it->second;
      }
      if (up) {
        std::lock_guard<std::mutex> ulk(up->mtx);
        up->finishRequested = true;
        if (msg.get("totalBytes") != nullptr) {
          up->hasFinishTotalBytes = true;
          up->expectedTotalBytes = static_cast<uint64_t>(std::max<int64_t>(0, msg.getInt("totalBytes", 0)));
        }
        if (msg.get("totalChunks") != nullptr) {
          up->hasFinishTotalChunks = true;
          up->expectedTotalChunks = static_cast<uint64_t>(std::max<int64_t>(0, msg.getInt("totalChunks", 0)));
        }
        up->finishSha = toLowerAscii(trimStr(msg.getStr("sha256")));
        up->cv.notify_all();
      }
      return;
    }
    if (mtype == "ft_cancel") {
      std::shared_ptr<UploadState> up;
      std::shared_ptr<DownloadState> dl;
      {
        std::lock_guard<std::mutex> lk(vftMtx_);
        auto uit = uploads_.find(tid);
        if (uit != uploads_.end()) up = uit->second;
        auto dit = downloads_.find(tid);
        if (dit != downloads_.end()) dl = dit->second;
      }
      if (up) {
        std::lock_guard<std::mutex> ulk(up->mtx);
        up->cancelled = true;
        up->cv.notify_all();
      }
      if (dl) {
        std::lock_guard<std::mutex> dlk(dl->mtx);
        dl->cancelled = true;
        dl->cv.notify_all();
      }
    }
  }

  void handleBinaryVftFrame(const uint8_t* data, size_t len) {
    if (!data || len < 18 || std::memcmp(data, "VFT1", 4) != 0) return;
    uint8_t tidLen = data[5];
    if (tidLen == 0 || tidLen > 128 || 18u + static_cast<size_t>(tidLen) > len) return;
    std::string tid(reinterpret_cast<const char*>(data + 6), tidLen);

    const uint8_t* meta = data + 6 + tidLen;
    uint32_t seq = (static_cast<uint32_t>(meta[0]) << 24) |
                   (static_cast<uint32_t>(meta[1]) << 16) |
                   (static_cast<uint32_t>(meta[2]) << 8) |
                   static_cast<uint32_t>(meta[3]);
    uint64_t offset = 0;
    for (int i = 0; i < 8; ++i) {
      offset = (offset << 8) | static_cast<uint64_t>(meta[4 + i]);
    }
    size_t payOff = 18u + tidLen;
    std::string payload(reinterpret_cast<const char*>(data + payOff), len - payOff);

    std::shared_ptr<UploadState> up;
    {
      std::lock_guard<std::mutex> lk(vftMtx_);
      auto it = uploads_.find(tid);
      if (it != uploads_.end()) up = it->second;
    }
    if (!up) return;
    {
      std::lock_guard<std::mutex> ulk(up->mtx);
      if (up->cancelled || up->done || up->queue.size() >= 64) return;
      up->queue.push_back({seq, offset, std::move(payload)});
      up->cv.notify_one();
    }
  }

 private:
  struct WorkerEntry {
    std::thread thr;
    std::shared_ptr<std::atomic<bool>> finished;
  };

  struct UploadChunk {
    uint32_t seq = 0;
    uint64_t offset = 0;
    std::string data;
  };

  struct UploadState {
    std::string transferId;
    std::string destPath;
    std::string tmpPath;
    std::string expectedSha;
    std::string finishSha;
    int fd = -1;
    uint32_t chunkSize = 262144;
    uint32_t expectedSeq = 0;
    uint64_t expectedOffset = 0;
    uint64_t bytesWritten = 0;
    uint64_t expectedTotalBytes = 0;
    uint64_t expectedTotalChunks = 0;
    bool hasFinishTotalBytes = false;
    bool hasFinishTotalChunks = false;
    bool finishRequested = false;
    bool cancelled = false;
    bool done = false;
    std::deque<UploadChunk> queue;
    Sha256Hasher hasher;
    std::mutex mtx;
    std::condition_variable cv;
  };

  struct DownloadState {
    std::string transferId;
    std::string path;
    bool hasByteCredits = false;
    uint64_t byteCredits = 0;
    uint64_t chunkCredits = 0;
    bool cancelled = false;
    std::mutex mtx;
    std::condition_variable cv;
  };

  bool spawnWorker(std::function<void()> fn) {
    if (stopping_.load()) return false;
    auto fin = std::make_shared<std::atomic<bool>>(false);
    std::lock_guard<std::mutex> lk(workersMtx_);
    for (auto it = workers_.begin(); it != workers_.end();) {
      if (it->finished->load() && it->thr.joinable()) {
        it->thr.join();
        it = workers_.erase(it);
      } else {
        ++it;
      }
    }
    if (workers_.size() >= 32) {
      return false;  // Cap concurrent async workers to bound memory/thread usage
    }
    std::thread t([fn = std::move(fn), fin]() {
      fn();
      fin->store(true);
    });
    workers_.push_back({std::move(t), fin});
    return true;
  }

  static std::vector<uint8_t> encodeVftFrame(
      const std::string& transferId,
      uint8_t flags,
      uint32_t seq,
      uint64_t offset,
      const uint8_t* payload,
      size_t payloadLen) {
    uint8_t tidLen = static_cast<uint8_t>(std::min<size_t>(128, transferId.size()));
    std::vector<uint8_t> out;
    out.reserve(18 + tidLen + payloadLen);
    out.push_back('V'); out.push_back('F'); out.push_back('T'); out.push_back('1');
    out.push_back(flags);
    out.push_back(tidLen);
    out.insert(out.end(), transferId.data(), transferId.data() + tidLen);
    out.push_back(static_cast<uint8_t>((seq >> 24) & 0xFF));
    out.push_back(static_cast<uint8_t>((seq >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((seq >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(seq & 0xFF));
    for (int s = 56; s >= 0; s -= 8) {
      out.push_back(static_cast<uint8_t>((offset >> s) & 0xFF));
    }
    if (payload && payloadLen > 0) {
      out.insert(out.end(), payload, payload + payloadLen);
    }
    return out;
  }

  void sendFtError(const std::string& tid, const std::string& err) {
    if (!ws_ || !ws_->connected.load()) return;
    ws_->sendText("{\"type\":\"ft_error\",\"transferId\":\"" + jsonEscape(tid) +
                  "\",\"error\":\"" + jsonEscape(err) + "\"}");
  }

  void startUpload(const std::string& tid, const JsonVal& msg) {
    std::string destPath = msg.getStr("path");
    if (destPath.empty() || destPath[0] != '/' || destPath.back() == '/') {
      ws_->sendText("{\"type\":\"ft_ack\",\"transferId\":\"" + jsonEscape(tid) +
                    "\",\"ok\":false,\"error\":\"Invalid destination path\"}");
      return;
    }
    struct stat destSt{};
    if (::stat(destPath.c_str(), &destSt) == 0 && S_ISDIR(destSt.st_mode)) {
      ws_->sendText("{\"type\":\"ft_ack\",\"transferId\":\"" + jsonEscape(tid) +
                    "\",\"ok\":false,\"error\":\"Destination path is a directory\"}");
      return;
    }

    size_t sl = destPath.rfind('/');
    std::string parentDir = (sl == 0) ? "/" : destPath.substr(0, sl);
    ensureDir(parentDir, 0755);

    std::string tmpPath = destPath + ".vitrine-" + sanitizeId(tid, "u", 24) + ".part";
    ::unlink(tmpPath.c_str());
    int flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = ::open(tmpPath.c_str(), flags, 0644);
    if (fd < 0) {
      ws_->sendText("{\"type\":\"ft_ack\",\"transferId\":\"" + jsonEscape(tid) +
                    "\",\"ok\":false,\"error\":\"" + jsonEscape(std::strerror(errno)) + "\"}");
      return;
    }
    setFdCloexec(fd);

    uint32_t reqChunk = static_cast<uint32_t>(std::max<int64_t>(128 * 1024, std::min<int64_t>(256 * 1024, msg.getInt("chunkSize", 262144))));
    auto st = std::make_shared<UploadState>();
    st->transferId = tid;
    st->destPath = destPath;
    st->tmpPath = tmpPath;
    st->expectedSha = toLowerAscii(trimStr(msg.getStr("sha256")));
    st->fd = fd;
    st->chunkSize = reqChunk;

    {
      std::lock_guard<std::mutex> lk(vftMtx_);
      if (uploads_.size() >= 8) {
        ::close(fd);
        ::unlink(tmpPath.c_str());
        ws_->sendText("{\"type\":\"ft_ack\",\"transferId\":\"" + jsonEscape(tid) +
                      "\",\"ok\":false,\"error\":\"Too many concurrent uploads\"}");
        return;
      }
      if (uploads_.find(tid) != uploads_.end()) {
        ::close(fd);
        ::unlink(tmpPath.c_str());
        ws_->sendText("{\"type\":\"ft_ack\",\"transferId\":\"" + jsonEscape(tid) +
                      "\",\"ok\":false,\"error\":\"Duplicate transferId\"}");
        return;
      }
      uploads_[tid] = st;
    }

    if (!spawnWorker([this, st]() { runUploadWorker(st); })) {
      {
        std::lock_guard<std::mutex> lk(vftMtx_);
        uploads_.erase(tid);
      }
      ::close(fd);
      st->fd = -1;
      ::unlink(tmpPath.c_str());
      if (ws_ && ws_->connected.load()) {
        ws_->sendText("{\"type\":\"ft_ack\",\"transferId\":\"" + jsonEscape(tid) +
                      "\",\"ok\":false,\"error\":\"Agent busy: too many concurrent tasks\"}");
      }
      return;
    }

    std::ostringstream ack;
    ack << "{\"type\":\"ft_ack\""
        << ",\"transferId\":\"" << jsonEscape(tid) << "\""
        << ",\"ok\":true"
        << ",\"chunkSize\":" << reqChunk
        << ",\"creditBytes\":" << (2 * 1024 * 1024)
        << ",\"credits\":8}";
    ws_->sendText(ack.str());
  }

  void runUploadWorker(const std::shared_ptr<UploadState>& st) {
    auto cleanupAborted = [&]() {
      if (st->fd >= 0) {
        ::close(st->fd);
        st->fd = -1;
      }
      if (!st->tmpPath.empty()) ::unlink(st->tmpPath.c_str());
      std::lock_guard<std::mutex> lk(vftMtx_);
      uploads_.erase(st->transferId);
    };

    uint64_t uncreditedBytes = 0;
    uint32_t uncreditedChunks = 0;

    while (true) {
      UploadChunk chunk;
      bool hasChunk = false;
      bool finishNow = false;
      bool abortNow = false;
      {
        std::unique_lock<std::mutex> ulk(st->mtx);
        st->cv.wait_for(ulk, std::chrono::seconds(45), [&]() {
          return !st->queue.empty() || st->finishRequested || st->cancelled || stopping_.load();
        });
        if (st->cancelled || stopping_.load()) {
          st->done = true;
          abortNow = true;
        } else if (!st->queue.empty()) {
          chunk = std::move(st->queue.front());
          st->queue.pop_front();
          hasChunk = true;
        } else if (st->finishRequested) {
          st->done = true;
          finishNow = true;
        } else {
          // Idle timeout
          st->done = true;
          abortNow = true;
        }
      }

      if (abortNow) {
        if (!stopping_.load() && !st->cancelled) {
          sendFtError(st->transferId, "Upload timed out waiting for VFT1 data");
        }
        cleanupAborted();
        return;
      }

      if (hasChunk) {
        if (chunk.seq != st->expectedSeq || chunk.offset != st->expectedOffset) {
          {
            std::lock_guard<std::mutex> ulk(st->mtx);
            st->done = true;
          }
          sendFtError(st->transferId, "Out-of-order VFT1 upload chunk");
          cleanupAborted();
          return;
        }
        size_t off = 0;
        bool writeOk = true;
        while (off < chunk.data.size()) {
          ssize_t w = ::write(st->fd, chunk.data.data() + off, chunk.data.size() - off);
          if (w < 0 && errno == EINTR) continue;
          if (w <= 0) { writeOk = false; break; }
          off += static_cast<size_t>(w);
        }
        if (!writeOk) {
          {
            std::lock_guard<std::mutex> ulk(st->mtx);
            st->done = true;
          }
          sendFtError(st->transferId, std::string("Failed writing uploaded file: ") + std::strerror(errno));
          cleanupAborted();
          return;
        }
        if (!chunk.data.empty()) {
          st->hasher.update(reinterpret_cast<const uint8_t*>(chunk.data.data()), chunk.data.size());
        }
        st->expectedSeq += 1;
        st->expectedOffset += chunk.data.size();
        st->bytesWritten += chunk.data.size();
        uncreditedBytes += chunk.data.size();
        uncreditedChunks += 1;

        if (uncreditedBytes >= st->chunkSize || uncreditedChunks >= 2) {
          std::ostringstream cr;
          cr << "{\"type\":\"ft_credit\""
             << ",\"transferId\":\"" << jsonEscape(st->transferId) << "\""
             << ",\"credits\":" << uncreditedChunks
             << ",\"creditBytes\":" << uncreditedBytes << "}";
          if (ws_ && ws_->connected.load()) ws_->sendText(cr.str());
          uncreditedBytes = 0;
          uncreditedChunks = 0;
        }
        continue;
      }

      if (finishNow) {
        std::string actualSha = st->hasher.finalHex();
        std::string failMsg;
        if ((st->hasFinishTotalBytes && st->bytesWritten != st->expectedTotalBytes) ||
            (st->hasFinishTotalChunks && st->expectedSeq != st->expectedTotalChunks)) {
          failMsg = "Uploaded size or chunk count mismatch";
        } else if (!st->expectedSha.empty() && actualSha != st->expectedSha) {
          failMsg = "Uploaded SHA-256 verification failed";
        } else if (!st->finishSha.empty() && actualSha != st->finishSha) {
          failMsg = "Final SHA-256 verification failed";
        }
        if (!failMsg.empty()) {
          if (ws_ && ws_->connected.load()) {
            ws_->sendText("{\"type\":\"ft_complete\",\"transferId\":\"" + jsonEscape(st->transferId) +
                          "\",\"ok\":false,\"verified\":false,\"error\":\"" + jsonEscape(failMsg) + "\"}");
          }
          cleanupAborted();
          return;
        }

        ::fsync(st->fd);
        ::close(st->fd);
        st->fd = -1;
        if (::rename(st->tmpPath.c_str(), st->destPath.c_str()) != 0) {
          std::string err = std::strerror(errno);
          cleanupAborted();
          if (ws_ && ws_->connected.load()) {
            ws_->sendText("{\"type\":\"ft_complete\",\"transferId\":\"" + jsonEscape(st->transferId) +
                          "\",\"ok\":false,\"error\":\"" + jsonEscape(err) + "\"}");
          }
          return;
        }

        {
          std::lock_guard<std::mutex> lk(vftMtx_);
          uploads_.erase(st->transferId);
        }
        if (ws_ && ws_->connected.load()) {
          std::ostringstream comp;
          comp << "{\"type\":\"ft_complete\""
               << ",\"transferId\":\"" << jsonEscape(st->transferId) << "\""
               << ",\"ok\":true"
               << ",\"bytesWritten\":" << st->bytesWritten
               << ",\"sha256\":\"" << actualSha << "\""
               << ",\"verified\":true}";
          ws_->sendText(comp.str());
        }
        return;
      }
    }
  }

  void startDownload(const std::string& tid, const JsonVal& msg) {
    std::string path = msg.getStr("path");
    bool hasOffset = (msg.get("offset") != nullptr);
    uint64_t reqOffset = hasOffset ? static_cast<uint64_t>(std::max<int64_t>(0, msg.getInt("offset", 0))) : 0;
    bool hasLength = (msg.get("length") != nullptr);
    uint64_t reqLength = hasLength ? static_cast<uint64_t>(std::max<int64_t>(0, msg.getInt("length", 0))) : 0;
    uint64_t initCredits = static_cast<uint64_t>(std::max<int64_t>(1, std::min<int64_t>(64, msg.getInt("initialCredits", 8))));

    auto dl = std::make_shared<DownloadState>();
    dl->transferId = tid;
    dl->path = path;
    dl->chunkCredits = initCredits;

    {
      std::lock_guard<std::mutex> lk(vftMtx_);
      if (downloads_.size() >= 8) {
        if (ws_ && ws_->connected.load()) {
          ws_->sendText("{\"type\":\"ft_meta\",\"transferId\":\"" + jsonEscape(tid) +
                        "\",\"ok\":false,\"error\":\"Too many concurrent downloads\"}");
        }
        return;
      }
      if (downloads_.find(tid) != downloads_.end()) {
        if (ws_ && ws_->connected.load()) {
          ws_->sendText("{\"type\":\"ft_meta\",\"transferId\":\"" + jsonEscape(tid) +
                        "\",\"ok\":false,\"error\":\"Duplicate transferId\"}");
        }
        return;
      }
      downloads_[tid] = dl;
    }

    if (!spawnWorker([this, dl, reqOffset, hasLength, reqLength]() {
      auto removeDl = [&]() {
        std::lock_guard<std::mutex> lk(vftMtx_);
        downloads_.erase(dl->transferId);
      };

      if (dl->path.empty() || dl->path[0] != '/') {
        if (ws_ && ws_->connected.load()) {
          ws_->sendText("{\"type\":\"ft_meta\",\"transferId\":\"" + jsonEscape(dl->transferId) +
                        "\",\"ok\":false,\"error\":\"Invalid file path\"}");
        }
        removeDl();
        return;
      }

      int flags = O_RDONLY | O_NONBLOCK | O_NOFOLLOW;
#ifdef O_CLOEXEC
      flags |= O_CLOEXEC;
#endif
      int fd = ::open(dl->path.c_str(), flags);
      if (fd < 0) {
        if (ws_ && ws_->connected.load()) {
          ws_->sendText("{\"type\":\"ft_meta\",\"transferId\":\"" + jsonEscape(dl->transferId) +
                        "\",\"ok\":false,\"error\":\"" + jsonEscape(std::strerror(errno)) + "\"}");
        }
        removeDl();
        return;
      }
      setFdCloexec(fd);

      struct stat st{};
      if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        std::string errMsg = (::fstat(fd, &st) == 0 && S_ISDIR(st.st_mode)) ? "Path is a directory" : "Remote file unreadable";
        ::close(fd);
        if (ws_ && ws_->connected.load()) {
          ws_->sendText("{\"type\":\"ft_meta\",\"transferId\":\"" + jsonEscape(dl->transferId) +
                        "\",\"ok\":false,\"error\":\"" + errMsg + "\"}");
        }
        removeDl();
        return;
      }

      uint64_t totalSize = static_cast<uint64_t>(std::max<off_t>(0, st.st_size));
      uint64_t startOff = std::min<uint64_t>(reqOffset, totalSize);
      uint64_t rangeLen = hasLength ? std::min<uint64_t>(reqLength, totalSize - startOff) : (totalSize - startOff);

      if (startOff > 0 && ::lseek(fd, static_cast<off_t>(startOff), SEEK_SET) < 0) {
        ::close(fd);
        if (ws_ && ws_->connected.load()) {
          ws_->sendText("{\"type\":\"ft_meta\",\"transferId\":\"" + jsonEscape(dl->transferId) +
                        "\",\"ok\":false,\"error\":\"Failed seeking file\"}");
        }
        removeDl();
        return;
      }

      {
        std::ostringstream meta;
        meta << "{\"type\":\"ft_meta\""
             << ",\"transferId\":\"" << jsonEscape(dl->transferId) << "\""
             << ",\"ok\":true"
             << ",\"size\":" << rangeLen
             << ",\"totalSize\":" << totalSize << "}";
        if (!ws_ || !ws_->connected.load() || !ws_->sendText(meta.str())) {
          ::close(fd);
          removeDl();
          return;
        }
      }

      Sha256Hasher hasher;
      std::vector<uint8_t> buf(256 * 1024);
      uint64_t sentBytes = 0;
      uint32_t seq = 0;

      while (sentBytes < rangeLen && !stopping_.load() && ws_ && ws_->connected.load()) {
        size_t maxChunk = static_cast<size_t>(std::min<uint64_t>(256 * 1024, rangeLen - sentBytes));
        size_t allowedChunk = maxChunk;
        bool aborted = false;
        {
          std::unique_lock<std::mutex> dlk(dl->mtx);
          bool woke = dl->cv.wait_for(dlk, std::chrono::seconds(45), [&]() {
            if (dl->cancelled || stopping_.load()) return true;
            if (dl->hasByteCredits) return dl->byteCredits > 0;
            return dl->chunkCredits > 0;
          });
          if (!woke || dl->cancelled || stopping_.load()) {
            aborted = true;
          } else if (dl->hasByteCredits) {
            allowedChunk = static_cast<size_t>(std::min<uint64_t>(maxChunk, dl->byteCredits));
            dl->byteCredits -= allowedChunk;
          } else {
            dl->chunkCredits -= 1;
          }
        }
        if (aborted) {
          ::close(fd);
          removeDl();
          return;
        }

        size_t got = 0;
        while (got < allowedChunk) {
          ssize_t r = ::read(fd, buf.data() + got, allowedChunk - got);
          if (r < 0 && errno == EINTR) continue;
          if (r <= 0) break;
          got += static_cast<size_t>(r);
        }
        if (got == 0) {
          ::close(fd);
          sendFtError(dl->transferId, "Unexpected EOF reading file");
          removeDl();
          return;
        }

        hasher.update(buf.data(), got);
        std::vector<uint8_t> pkt = encodeVftFrame(dl->transferId, 0, seq, startOff + sentBytes, buf.data(), got);
        if (!ws_ || !ws_->connected.load() || !ws_->sendBinary(pkt.data(), pkt.size())) {
          ::close(fd);
          removeDl();
          return;
        }
        seq += 1;
        sentBytes += got;
      }

      ::close(fd);
      if (stopping_.load() || !ws_ || !ws_->connected.load() || sentBytes != rangeLen) {
        removeDl();
        return;
      }

      std::string actualSha = hasher.finalHex();
      {
        std::ostringstream comp;
        comp << "{\"type\":\"ft_complete\""
             << ",\"transferId\":\"" << jsonEscape(dl->transferId) << "\""
             << ",\"totalBytes\":" << sentBytes
             << ",\"sha256\":\"" << actualSha << "\"}";
        ws_->sendText(comp.str());
      }
      std::vector<uint8_t> eofPkt = encodeVftFrame(dl->transferId, 0x01 /* EOF */, seq, startOff + sentBytes, nullptr, 0);
      ws_->sendBinary(eofPkt.data(), eofPkt.size());
      removeDl();
    })) {
      {
        std::lock_guard<std::mutex> lk(vftMtx_);
        downloads_.erase(tid);
      }
      if (ws_ && ws_->connected.load()) {
        ws_->sendText("{\"type\":\"ft_meta\",\"transferId\":\"" + jsonEscape(tid) +
                      "\",\"ok\":false,\"error\":\"Agent busy: too many concurrent tasks\"}");
      }
    }
  }

  WsClient* ws_ = nullptr;
  std::atomic<bool> stopping_{false};
  std::mutex workersMtx_;
  std::vector<WorkerEntry> workers_;
  std::mutex vftMtx_;
  std::unordered_map<std::string, std::shared_ptr<UploadState>> uploads_;
  std::unordered_map<std::string, std::shared_ptr<DownloadState>> downloads_;
};

}  // namespace vitrine_posix


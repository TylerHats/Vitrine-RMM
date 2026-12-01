#pragma once

#include "posix_common.hpp"
#include "posix_telemetry.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unordered_map>

namespace vitrine_posix {

inline bool isSafeParamKey(const std::string& k) {
  if (k.rfind("VITRINE_PARAM_", 0) != 0 || k.size() > 80) return false;
  for (size_t i = 14; i < k.size(); i++) {
    unsigned char uc = static_cast<unsigned char>(k[i]);
    if (!std::isalnum(uc) && k[i] != '_') return false;
  }
  return k.size() > 14;
}

inline bool isSafePkgName(const std::string& pkg) {
  if (pkg.empty() || pkg.size() > 128) return false;
  for (char c : pkg) {
    unsigned char uc = static_cast<unsigned char>(c);
    if (!std::isalnum(uc) && c != '.' && c != '_' && c != '+' && c != '-' && c != ':' && c != '/') return false;
  }
  return true;
}

inline std::string getServiceSlug(const JsonVal& cfg, const JsonVal& ident) {
  std::string raw = ident.getStr("serviceSlug");
  if (raw.empty()) raw = cfg.getStr("ServiceName");
  return toLowerAscii(sanitizeId(raw, "vitrineagent", 48));
}

inline std::string getTrayDir(const JsonVal& cfg, const JsonVal& ident, const std::string& baseDir) {
  if (cfg.getBool("isQuickSupport", false) || baseDir.find("/.local") != std::string::npos ||
      baseDir.find("Application Support") != std::string::npos) {
    return baseDir + "/tray";
  }
  return "/var/lib/" + getServiceSlug(cfg, ident) + "/tray";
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
     << ",\"lastOkEpoch\":" << lastOkEpoch
     << ",\"lastCheckinEpoch\":" << lastOkEpoch
     << ",\"lastAttemptEpoch\":" << lastAttemptEpoch
     << ",\"intervalSec\":" << intervalSec
     << ",\"statusCode\":" << statusCode
     << ",\"transport\":\"" << jsonEscape(transport) << "\"}";
  writeTextFileAtomic(trayDir + "/agent-status.json", js.str(), 0644);
#endif
}

inline void enqueueTrayInboxItem(const std::string& trayDir, uint64_t seq, const std::string& itemJson, bool headlessMode) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)trayDir; (void)seq; (void)itemJson; (void)headlessMode;
  return;
#else
  if (headlessMode || trayDir.empty()) return;
  std::string inboxDir = trayDir + "/inbox";
  ensureDir(inboxDir, 0755);
  char name[128];
  std::snprintf(name, sizeof(name), "%s/inbox-%lld-%llu.json",
                inboxDir.c_str(),
                static_cast<long long>(std::time(nullptr)),
                static_cast<unsigned long long>(seq));
  writeTextFileAtomic(name, itemJson, 0644);
#endif
}

// Shared nonce registry used by both tray inbox issue and outbox verification
inline bool managePosixRebootNonceRegistry(bool isIssue, std::string& nonceInOut) {
  static std::mutex mtx;
  static std::unordered_map<std::string, int64_t> active;
  int64_t now = static_cast<int64_t>(std::time(nullptr));
  std::lock_guard<std::mutex> lk(mtx);
  for (auto it = active.begin(); it != active.end();) {
    if (it->second <= now) it = active.erase(it);
    else ++it;
  }
  if (isIssue) {
    uint8_t rnd[16]{};
    int rfd = ::open("/dev/urandom", O_RDONLY);
    if (rfd >= 0) {
      ssize_t got = 0;
      while (got < static_cast<ssize_t>(sizeof(rnd))) {
        ssize_t n = ::read(rfd, rnd + got, sizeof(rnd) - static_cast<size_t>(got));
        if (n <= 0) break;
        got += n;
      }
      ::close(rfd);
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

inline bool readOutboxFileBoundedSafe(const std::string& fp, std::string& outRaw) {
  outRaw.clear();
  int fd = ::open(fp.c_str(), O_RDONLY | O_NOFOLLOW);
  if (fd < 0) return false;
  struct stat st{};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > 65536) {
    ::close(fd);
    return false;
  }
  outRaw.resize(static_cast<size_t>(st.st_size));
  size_t off = 0;
  while (off < outRaw.size()) {
    ssize_t r = ::read(fd, &outRaw[off], outRaw.size() - off);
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
  if (consoleUser.empty() || consoleUser == "root" || consoleUser == "loginwindow") {
    return true;
  }
  std::string cgLock = trimStr(runSimpleCmd(
      "python3 -c 'import Quartz; d=Quartz.CGSessionCopyCurrentDictionary() or {}; print(1 if d.get(\"CGSSessionScreenIsLocked\") else 0)' 2>/dev/null || true"));
  if (cgLock == "1") return true;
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
  std::string outboxDir = trayDir + "/outbox";
  DIR* d = ::opendir(outboxDir.c_str());
  if (!d) return;

  std::vector<std::string> files;
  struct dirent* ent;
  while ((ent = ::readdir(d)) != nullptr) {
    std::string fn = ent->d_name;
    if (fn.rfind("outbox-", 0) == 0 && fn.size() > 12 && fn.compare(fn.size() - 5, 5, ".json") == 0) {
      files.push_back(outboxDir + "/" + fn);
    }
  }
  ::closedir(d);
  std::sort(files.begin(), files.end());

  for (const std::string& fp : files) {
    std::string raw;
    bool okRead = readOutboxFileBoundedSafe(fp, raw);
    ::unlink(fp.c_str());
    if (!okRead) continue;
    JsonVal item;
    if (!parseJson(raw, item) || item.type != JsonVal::J_OBJ) continue;
    std::string act = item.getStr("action", "chat");
    if (act == "reboot") {
      std::string nonce = trimStr(item.getStr("nonce"));
      if (managePosixRebootNonceRegistry(false, nonce)) {
        if (::fork() == 0) {
          ::setsid();
          ::sleep(2);
          ::execl("/usr/bin/systemctl", "systemctl", "reboot", nullptr);
          ::execl("/sbin/shutdown", "shutdown", "-r", "now", "Restart approved via IT Support prompt", nullptr);
          ::execl("/usr/sbin/shutdown", "shutdown", "-r", "now", "Restart approved via IT Support prompt", nullptr);
          ::_exit(1);
        }
      }
    } else if (act == "banner_ack" && !srvUrl.empty() && !token.empty()) {
      std::string noticeId = trimStr(item.getStr("noticeId", "notice"));
      std::string bType = trimStr(item.getStr("bannerType", "notice"));
      std::string choice = trimStr(item.getStr("bannerAction", "acknowledge"));
      std::string ackBy = trimStr(item.getStr("acknowledgedBy", "Desktop User"));
      int snoozeMin = static_cast<int>(item.getInt("snoozeMinutes", 0));
      std::ostringstream ackJs;
      ackJs << "{\"noticeId\":\"" << jsonEscape(noticeId) << "\""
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
    } else if (act == "consent_response" && !srvUrl.empty() && !token.empty()) {
      std::string reqId = trimStr(item.getStr("requestId"));
      std::string dec = trimStr(item.getStr("decision", "denied"));
      std::string autoR = trimStr(item.getStr("autoReason"));
      if (!reqId.empty()) {
        sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, dec, autoR, allowSelfSigned, ws);
      }
    } else if (act == "chat" && !srvUrl.empty() && !token.empty()) {
      std::string msg = trimStr(item.getStr("message"));
      std::string sender = trimStr(item.getStr("sender", "Desktop User"));
      if (msg.empty()) continue;
      if (ws && ws->connected) {
        ws->sendText("{\"type\":\"chat\",\"sender\":\"" + jsonEscape(sender) + "\",\"message\":\"" + jsonEscape(msg) + "\"}");
      } else {
        std::string body = "{\"deviceId\":\"" + jsonEscape(deviceId) + "\",\"sender\":\"" + jsonEscape(sender) + "\",\"message\":\"" + jsonEscape(msg) + "\"}";
        httpPostJson(srvUrl + "/api/agent/chat", body, {{"x-vitrine-agent-token", token}}, allowSelfSigned, 8000);
      }
    }
  }
#endif
}

inline void syncTrayConfigFromResp(
    const JsonVal& resp,
    JsonVal& cfg,
    const std::string& cfgPath,
    bool headlessMode) {
#ifdef VITRINE_HEADLESS_ONLY
  (void)resp; (void)cfg; (void)cfgPath; (void)headlessMode;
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
  for (const auto& kv : kMap) {
    if (const JsonVal* v = tc->get(kv.first)) {
      nextCfg.setObj(kv.second, *v);
    }
  }
  std::string before = serializeJson(cfg);
  std::string after = serializeJson(nextCfg);
  if (before != after) {
    writeTextFileAtomic(cfgPath, after, 0644);
    cfg = std::move(nextCfg);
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
    std::string& outStderr) {
  outExitCode = 1;
  outStdout.clear();
  outStderr.clear();
  int clampSec = std::max(5, std::min(3600, timeoutSec));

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
      ::fchmod(tfd, 0700);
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

  pid_t pid = ::fork();
  if (pid < 0) {
    ::close(outPipe[0]); ::close(outPipe[1]);
    ::close(errPipe[0]); ::close(errPipe[1]);
    if (!tmpScriptPath.empty()) ::unlink(tmpScriptPath.c_str());
    outStderr = "fork() failed";
    return;
  }

  if (pid == 0) {
    ::setsid();
    ::dup2(outPipe[1], STDOUT_FILENO);
    ::dup2(errPipe[1], STDERR_FILENO);
    ::close(outPipe[0]); ::close(outPipe[1]);
    ::close(errPipe[0]); ::close(errPipe[1]);

    for (const auto& kv : envVars) {
      if (isSafeParamKey(kv.first)) {
        ::setenv(kv.first.c_str(), kv.second.c_str(), 1);
      }
    }

    if (shellOrLang == "python") {
      if (!tmpScriptPath.empty()) {
        ::execlp("python3", "python3", tmpScriptPath.c_str(), nullptr);
        ::execlp("python", "python", tmpScriptPath.c_str(), nullptr);
      } else {
        ::execlp("python3", "python3", "-c", cmd.c_str(), nullptr);
        ::execlp("python", "python", "-c", cmd.c_str(), nullptr);
      }
      ::_exit(127);
    } else {
      std::string shBin = "/bin/bash";
#ifdef __APPLE__
      if (shellOrLang == "zsh" || (shellOrLang != "bash" && pathExists("/bin/zsh"))) shBin = "/bin/zsh";
#else
      if (!pathExists("/bin/bash")) shBin = "/bin/sh";
#endif
      if (!tmpScriptPath.empty()) {
        ::execl(shBin.c_str(), shBin.c_str(), tmpScriptPath.c_str(), nullptr);
        ::execl("/bin/sh", "sh", tmpScriptPath.c_str(), nullptr);
      } else {
        ::execl(shBin.c_str(), shBin.c_str(), "-c", cmd.c_str(), nullptr);
        ::execl("/bin/sh", "sh", "-c", cmd.c_str(), nullptr);
      }
      ::_exit(127);
    }
  }

  ::close(outPipe[1]);
  ::close(errPipe[1]);
  ::fcntl(outPipe[0], F_SETFL, O_NONBLOCK);
  ::fcntl(errPipe[0], F_SETFL, O_NONBLOCK);

  std::time_t deadline = std::time(nullptr) + clampSec;
  bool timedOut = false;
  bool outOpen = true, errOpen = true;
  char buf[4096];

  while (outOpen || errOpen) {
    std::time_t now = std::time(nullptr);
    if (now >= deadline) {
      timedOut = true;
      ::kill(-pid, SIGKILL);
      ::kill(pid, SIGKILL);
      break;
    }
    struct pollfd pfds[2];
    nfds_t nfds = 0;
    if (outOpen) { pfds[nfds++] = {outPipe[0], POLLIN, 0}; }
    if (errOpen) { pfds[nfds++] = {errPipe[0], POLLIN, 0}; }
    int remMs = static_cast<int>(std::min<int64_t>(1000, (deadline - now) * 1000));
    ::poll(pfds, nfds, std::max(50, remMs));

    if (outOpen) {
      while (true) {
        ssize_t n = ::read(outPipe[0], buf, sizeof(buf));
        if (n > 0) {
          if (outStdout.size() < 2 * 1024 * 1024) {
            size_t avail = (2 * 1024 * 1024) - outStdout.size();
            outStdout.append(buf, std::min(static_cast<size_t>(n), avail));
          }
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
          if (outStderr.size() < 512 * 1024) {
            size_t avail = (512 * 1024) - outStderr.size();
            outStderr.append(buf, std::min(static_cast<size_t>(n), avail));
          }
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
  ::waitpid(pid, &status, 0);
  if (!tmpScriptPath.empty()) ::unlink(tmpScriptPath.c_str());
  if (timedOut) {
    outExitCode = 124;
    if (!outStderr.empty()) outStderr += "\n";
    outStderr += "Command execution timed out";
  } else if (WIFEXITED(status)) {
    outExitCode = WEXITSTATUS(status);
  } else if (WIFSIGNALED(status)) {
    outExitCode = 128 + WTERMSIG(status);
  }
  if (outStdout.size() > 2 * 1024 * 1024) outStdout.resize(2 * 1024 * 1024);
  if (outStderr.size() > 512 * 1024) outStderr.resize(512 * 1024);
}

inline void performSelfUninstall(
    const std::string& baseDir,
    const std::string& slug,
    const JsonVal* payload) {
  std::string safeSlug = sanitizeId(payload ? payload->getStr("serviceName", slug) : slug, slug, 48);
  std::string acc = payload ? sanitizeId(payload->getStr("lapsAccountName"), "", 20) : "";
  std::string act = payload ? payload->getStr("lapsAction") : "";
  bool preserveMesh = payload ? payload->getBool("preserveMeshAgent", false) : false;

  if (!acc.empty()) {
    int ec = 0; std::string o, e;
#ifdef __APPLE__
    if (act == "remove_account") runCommandWithTimeout("sysadminctl -deleteUser '" + acc + "'", "bash", {}, 15, ec, o, e);
    else if (act == "disable_account") runCommandWithTimeout("pwpolicy -u '" + acc + "' -disableuser", "bash", {}, 15, ec, o, e);
#else
    if (act == "remove_account") runCommandWithTimeout("userdel -r '" + acc + "' && rm -f /etc/sudoers.d/90-vitrine-laps", "bash", {}, 15, ec, o, e);
    else if (act == "disable_account") runCommandWithTimeout("usermod -L '" + acc + "'", "bash", {}, 15, ec, o, e);
#endif
  }

  std::ostringstream cleanup;
#ifdef __APPLE__
  cleanup << "(sleep 1; "
          << (preserveMesh ? "" : "if [ -x '" + baseDir + "/meshagent' ]; then '" + baseDir + "/meshagent' -uninstall; fi; ")
          << "PLIST='/Library/LaunchDaemons/com." << safeSlug << ".companion.plist'; "
          << "launchctl bootout system \"$PLIST\" 2>/dev/null || launchctl unload -w \"$PLIST\" 2>/dev/null || true; "
          << "rm -f \"$PLIST\"; rm -rf '" << baseDir << "') >/dev/null 2>&1 &";
#else
  cleanup << "(sleep 1; pkill -f '" << baseDir << "/vitrine-tray.py' || true; "
          << (preserveMesh ? "" : "if [ -x '" + baseDir + "/meshagent' ]; then '" + baseDir + "/meshagent' -uninstall; fi; ")
          << "systemctl disable --now '" << safeSlug << "-companion.service' 2>/dev/null || true; "
          << "rm -f '/etc/systemd/system/" << safeSlug << "-companion.service' '/etc/xdg/autostart/" << safeSlug << "-tray.desktop'; "
          << "systemctl daemon-reload 2>/dev/null || true; rm -rf '" << baseDir << "') >/dev/null 2>&1 &";
#endif
  int ec = 0; std::string o, e;
  runCommandWithTimeout(cleanup.str(), "bash", {}, 10, ec, o, e);
}

inline std::string resolveDefaultPkgTaskCmd(const std::string& ttype, const JsonVal& payload) {
  std::string pkg = trimStr(payload.getStr("packageId"));
  if (!pkg.empty() && !isSafePkgName(pkg)) return "";
#ifdef __APPLE__
  (void)ttype;
  return "echo ok";
#else
  std::string osRel = toLowerAscii(readTextFile("/etc/os-release"));
  bool isDeb = osRel.find("debian") != std::string::npos || osRel.find("ubuntu") != std::string::npos;
  bool isRhel = osRel.find("rhel") != std::string::npos || osRel.find("fedora") != std::string::npos ||
                osRel.find("almalinux") != std::string::npos || osRel.find("rocky") != std::string::npos;
  bool isArch = osRel.find("arch") != std::string::npos;
  if (ttype == "patch_scan") {
    if (isDeb) return "apt-get update -qq >/dev/null 2>&1 || true; apt list --upgradable 2>/dev/null";
    if (isRhel) return "(command -v dnf >/dev/null && dnf check-update || yum check-update); rc=$?; if [ $rc -eq 100 ]; then exit 0; fi; exit $rc";
    if (isArch) return "pacman -Qu 2>/dev/null || true";
  } else if (ttype == "patch_install") {
    if (isDeb) return "DEBIAN_FRONTEND=noninteractive apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get upgrade -y";
    if (isRhel) return "if command -v dnf >/dev/null; then dnf upgrade -y; else yum update -y; fi";
    if (isArch) return "pacman -Syu --noconfirm";
  } else if (ttype == "software_deploy" && !pkg.empty()) {
    if (isDeb) return "DEBIAN_FRONTEND=noninteractive apt-get install -y -- " + pkg;
    if (isRhel) return "if command -v dnf >/dev/null; then dnf install -y -- " + pkg + "; else yum install -y -- " + pkg + "; fi";
    if (isArch) return "pacman -S --noconfirm --needed -- " + pkg;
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

inline bool performPosixOtaUpdate(
    const std::string& srvUrl,
    const std::string& token,
    const std::string& expectedSha256,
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
  char exeBuf[4096] = {0};
  ssize_t n = ::readlink("/proc/self/exe", exeBuf, sizeof(exeBuf) - 1);
  if (n <= 0) {
    outErr = "Unable to resolve current executable path";
    return false;
  }
  std::string curExe(exeBuf, static_cast<size_t>(n));
  std::string tmpExe = curExe + ".ota.new";

  HttpResponse res = httpGetBinary(
      srvUrl + "/api/agent/ota-binary/" + plat,
      {{"x-vitrine-agent-token", token}},
      allowSelfSigned,
      45000);
  if (res.statusCode < 200 || res.statusCode >= 300 || res.body.size() < 4096) {
    outErr = "OTA download failed (HTTP " + std::to_string(res.statusCode) + ")";
    return false;
  }
  if (!writeTextFileAtomic(tmpExe, res.body, 0755)) {
    outErr = "Failed to stage OTA binary to disk";
    return false;
  }
  if (expectedSha256.size() != 64) {
    ::unlink(tmpExe.c_str());
    outErr = "OTA SHA-256 checksum is required for fail-closed verification";
    return false;
  }
  {
    std::string actual = trimStr(runSimpleCmd(
        "(sha256sum \"" + tmpExe + "\" 2>/dev/null || shasum -a 256 \"" + tmpExe + "\" 2>/dev/null) | awk '{print $1}'"));
    if (actual.empty() || toLowerAscii(actual) != toLowerAscii(expectedSha256)) {
      ::unlink(tmpExe.c_str());
      outErr = "OTA SHA-256 verification failed";
      return false;
    }
  }
  if (::rename(tmpExe.c_str(), curExe.c_str()) != 0) {
    ::unlink(tmpExe.c_str());
    outErr = "Failed to atomically replace executable";
    return false;
  }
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
    uint64_t& traySeq) {
  std::string reqId = payload.getStr("requestId");
  if (reqId.empty()) return;
  bool skipLocked = payload.getBool("skipWhenLocked", true);
  int timeoutSec = static_cast<int>(std::max<int64_t>(5, std::min<int64_t>(300, payload.getInt("timeoutSec", 30))));
  std::string timeoutAct = toLowerAscii(payload.getStr("timeoutAction", "deny")) == "allow" ? "approved" : "denied";

  if (skipLocked && isPosixSessionLockedOrLogin()) {
    sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, "approved", "login_screen_or_locked", allowSelfSigned, ws);
    return;
  }

  std::string reqBy = payload.getStr("requestedBy");
  if (reqBy.empty()) reqBy = payload.getStr("technician", "Administrator");
  std::string reason = payload.getStr("reason", "Interactive remote support session");
  std::string safeReqId = sanitizeId(reqId, "req", 64);

#ifdef __APPLE__
  int hEc = 1;
  std::string hSo, hSe;
  runCommandWithTimeout("pgrep -x VitrineHelper >/dev/null 2>&1", "bash", {}, 4, hEc, hSo, hSe);
  if (hEc == 0) {
    enqueueTrayInboxItem(trayDir, ++traySeq, "{\"type\":\"remote_consent_prompt\",\"payload\":" + serializeJson(payload) + "}", false);
    std::string ackFile = trayDir + "/outbox/consent-ack-" + safeReqId + ".json";
    std::thread([ackFile, reqId, srvUrl, token, deviceId, allowSelfSigned, timeoutSec, timeoutAct]() {
      for (int i = 0; i < (timeoutSec + 3) * 2; ++i) {
        std::string raw;
        if (readOutboxFileBoundedSafe(ackFile, raw)) {
          ::unlink(ackFile.c_str());
          JsonVal cj;
          if (parseJson(raw, cj) && cj.type == JsonVal::J_OBJ) {
            std::string dec = cj.getStr("decision", timeoutAct);
            std::string autoR = cj.getStr("autoReason");
            sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, dec, autoR, allowSelfSigned, nullptr);
            return;
          }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
      }
      sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, timeoutAct, "timeout", allowSelfSigned, nullptr);
    }).detach();
    return;
  }
  std::thread([reqId, reqBy, reason, srvUrl, token, deviceId, allowSelfSigned, timeoutSec, timeoutAct]() {
    std::map<std::string, std::string> envVars;
    envVars["VITRINE_C_MSG"] = reqBy + " is requesting remote desktop access to this Mac.\n\nReason: " + reason;
    envVars["VITRINE_C_TSEC"] = std::to_string(timeoutSec);
    int ec = 1;
    std::string so, se;
    runCommandWithTimeout(
        "osascript -e 'display dialog (system attribute \"VITRINE_C_MSG\") with title \"Remote Support Consent\" buttons {\"Deny\", \"Allow\"} default button \"Deny\" giving up after ((system attribute \"VITRINE_C_TSEC\") as integer)'",
        "bash", envVars, timeoutSec + 5, ec, so, se);
    std::string dec = timeoutAct;
    std::string autoR = "timeout";
    if (ec == 0 && so.find("gave up:true") == std::string::npos) {
      if (so.find("button returned:Allow") != std::string::npos) {
        dec = "approved"; autoR.clear();
      } else {
        dec = "denied"; autoR.clear();
      }
    }
    sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, dec, autoR, allowSelfSigned, nullptr);
  }).detach();
  (void)baseDir;
  (void)headlessMode;
#else
  if (headlessMode) {
    sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, timeoutAct, "headless_no_ui", allowSelfSigned, ws);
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
    std::map<std::string, std::string> envVars;
    envVars["VITRINE_C_MSG"] = reqBy + " is requesting permission to view and control this screen.\n\nReason: " + reason;
    envVars["VITRINE_C_TSEC"] = std::to_string(timeoutSec);
    std::string guiSh = R"SH(
DISP_LINE=$(ps -eo user=,args= | grep -E "Xorg|gnome-shell|plasmashell|xfce4-session|wayfire|sway" | head -n1 || true)
U=$(echo "$DISP_LINE" | awk '{print $1}')
[ -z "$U" ] && U=$(who | awk 'NR==1{print $1}')
[ -z "$U" ] && U=root
UID_NUM=$(id -u "$U" 2>/dev/null || echo 1000)
export DISPLAY=${DISPLAY:-:0}
export DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$UID_NUM/bus}
if command -v zenity >/dev/null 2>&1; then
  if [ "$(id -u)" -eq 0 ] && [ "$U" != "root" ] && command -v su >/dev/null 2>&1; then
    su -s /bin/sh "$U" -c "DISPLAY=$DISPLAY DBUS_SESSION_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS zenity --question --title='Remote Support Consent' --text=\"$VITRINE_C_MSG\" --ok-label='Allow' --cancel-label='Deny' --timeout=$VITRINE_C_TSEC" 2>/dev/null
  else
    zenity --question --title='Remote Support Consent' --text="$VITRINE_C_MSG" --ok-label='Allow' --cancel-label='Deny' --timeout="$VITRINE_C_TSEC" 2>/dev/null
  fi
  ec=$?
  [ $ec -eq 0 ] && echo "ALLOW" || { [ $ec -eq 1 ] && echo "DENY" || echo "TIMEOUT"; }
elif command -v kdialog >/dev/null 2>&1; then
  if [ "$(id -u)" -eq 0 ] && [ "$U" != "root" ] && command -v su >/dev/null 2>&1; then
    su -s /bin/sh "$U" -c "DISPLAY=$DISPLAY DBUS_SESSION_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS kdialog --title 'Remote Support Consent' --yesno \"$VITRINE_C_MSG\" --yes-label Allow --no-label Deny" 2>/dev/null
  else
    kdialog --title 'Remote Support Consent' --yesno "$VITRINE_C_MSG" --yes-label Allow --no-label Deny 2>/dev/null
  fi
  [ $? -eq 0 ] && echo "ALLOW" || echo "DENY"
else
  echo "NO_UI"
fi
)SH";
    int ec = 1;
    std::string so, se;
    runCommandWithTimeout(guiSh, "bash", envVars, timeoutSec + 3, ec, so, se);
    std::string out = trimStr(so);
    std::string dec = timeoutAct;
    std::string autoR = "timeout";
    if (out == "ALLOW") { dec = "approved"; autoR.clear(); }
    else if (out == "DENY") { dec = "denied"; autoR.clear(); }
    else if (out == "NO_UI") { autoR = "prompt_unavailable"; }
    sendPosixConsentResponseDual(srvUrl, token, deviceId, reqId, dec, autoR, allowSelfSigned, nullptr);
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
    uint64_t& traySeq) {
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

  if (ttype == "tray_notify") {
    enqueueTrayInboxItem(trayDir, ++traySeq, serializeJson(taskVal), headlessMode);
    sendTaskResult(srvUrl, token, deviceId, taskId, 0,
        headlessMode ? "Headless agent ignored desktop prompt" : "Delivered to Linux desktop tray inbox",
        "", "", allowSelfSigned, ws);
    return true;
  }

  if (ttype == "show_notice" || ttype == "reboot_prompt") {
    if (ttype == "reboot_prompt") {
      std::string issuedNonce;
      managePosixRebootNonceRegistry(true, issuedNonce);
      std::string itemJson = "{\"id\":\"" + jsonEscape(taskId) + "\",\"type\":\"reboot_prompt\",\"nonce\":\"" +
          jsonEscape(issuedNonce) + "\",\"payload\":" + serializeJson(payload) + "}";
      enqueueTrayInboxItem(trayDir, ++traySeq, itemJson, headlessMode);
    } else {
      enqueueTrayInboxItem(trayDir, ++traySeq, serializeJson(taskVal), headlessMode);
    }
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
    bool isReboot = (bType == "reboot_prompt");
    std::string ackBy = trimStr(runSimpleCmd("who | awk 'NR==1{print $1}'"));
    if (ackBy.empty()) ackBy = "Desktop User";

    std::string chosen = "dismiss";
    int snoozeMin = 0;
#ifdef __APPLE__
    chosen = "acknowledge";
    // VitrineHelper.app / VitrineHelper process polls trayDir/inbox/ and displays floating glassmorphic NSWindow banners.
    // Only fall back to osascript modal dialog if VitrineHelper is not currently running.
    int hEc = 1;
    std::string hSo, hSe;
    runCommandWithTimeout("pgrep -x VitrineHelper >/dev/null 2>&1", "bash", {}, 5, hEc, hSo, hSe);
    if (hEc == 0) {
      sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Banner delivered to macOS VitrineHelper NSWindow", "", "", allowSelfSigned, ws);
      return true;
    }
    std::map<std::string, std::string> envVars;
    envVars["VITRINE_B_TITLE"] = title;
    envVars["VITRINE_B_MSG"] = msg;
    int ec = 1;
    std::string so, se;
    std::string script = isReboot
        ? "osascript -e 'button returned of (display dialog (system attribute \"VITRINE_B_MSG\") with title (system attribute \"VITRINE_B_TITLE\") buttons {\"Snooze 1h\", \"Acknowledge\", \"Reboot Now\"} default button \"Snooze 1h\")'"
        : "osascript -e 'button returned of (display dialog (system attribute \"VITRINE_B_MSG\") with title (system attribute \"VITRINE_B_TITLE\") buttons {\"Dismiss\", \"Acknowledge\"} default button \"Acknowledge\")'";
    runCommandWithTimeout(script, "bash", envVars, 120, ec, so, se);
    std::string btn = trimStr(so);
    chosen = "dismiss";
    if (btn == "Acknowledge") chosen = "acknowledge";
    else if (btn == "Reboot Now") chosen = "reboot_now";
    else if (btn.find("Snooze") != std::string::npos) { chosen = "snooze"; snoozeMin = 60; }
#else
    int trayEc = 1;
    std::string traySo, traySe;
    runCommandWithTimeout("pgrep -f '[v]itrine-tray.py' >/dev/null 2>&1", "bash", {}, 4, trayEc, traySo, traySe);
    if (trayEc == 0) {
      sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Banner delivered to themed Linux GTK3 tray", "", "", allowSelfSigned, ws);
      return true;
    }
    std::map<std::string, std::string> envVars;
    envVars["VITRINE_B_TITLE"] = title;
    envVars["VITRINE_B_MSG"] = msg;
    envVars["VITRINE_B_URL"] = openUrl;
    envVars["VITRINE_B_REBOOT"] = isReboot ? "1" : "0";
    std::string guiSh = R"SH(
DISP_LINE=$(ps -eo user=,args= | grep -E "Xorg|gnome-shell|plasmashell|xfce4-session|wayfire|sway" | head -n1 || true)
U=$(echo "$DISP_LINE" | awk '{print $1}')
[ -z "$U" ] && U=$(who | awk 'NR==1{print $1}')
[ -z "$U" ] && U=root
UID_NUM=$(id -u "$U" 2>/dev/null || echo 1000)
export DISPLAY=${DISPLAY:-:0}
export DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$UID_NUM/bus}
run_as_user() {
  if [ "$(id -u)" -eq 0 ] && [ "$U" != "root" ] && command -v su >/dev/null 2>&1; then
    su -s /bin/sh "$U" -c "DISPLAY=$DISPLAY DBUS_SESSION_BUS_ADDRESS=$DBUS_SESSION_BUS_ADDRESS $*"
  else
    sh -c "$*"
  fi
}
if command -v zenity >/dev/null 2>&1; then
  if [ "$VITRINE_B_REBOOT" = "1" ]; then
    RES=$(run_as_user "zenity --question --title=\"$VITRINE_B_TITLE\" --text=\"$VITRINE_B_MSG\" --ok-label='Reboot Now' --cancel-label='Snooze 60m' --extra-button='Acknowledge' 2>/dev/null; ec=\$?; echo EC:\$ec")
    case "$RES" in
      *Acknowledge*) echo "acknowledge";;
      *EC:0*) echo "reboot_now";;
      *EC:1*) echo "snooze";;
      *) echo "dismiss";;
    esac
  else
    if [ -n "$VITRINE_B_URL" ]; then
      RES=$(run_as_user "zenity --info --title=\"$VITRINE_B_TITLE\" --text=\"$VITRINE_B_MSG\" --ok-label='Acknowledge' --extra-button='Open Details' --extra-button='Dismiss' 2>/dev/null")
      if [ "$RES" = "Open Details" ]; then
        run_as_user "xdg-open \"$VITRINE_B_URL\" >/dev/null 2>&1 &"
        echo "open_url"
      elif [ "$RES" = "Dismiss" ]; then
        echo "dismiss"
      else
        echo "acknowledge"
      fi
    else
      run_as_user "zenity --info --title=\"$VITRINE_B_TITLE\" --text=\"$VITRINE_B_MSG\" --ok-label='Acknowledge' 2>/dev/null"
      echo "acknowledge"
    fi
  fi
elif command -v kdialog >/dev/null 2>&1; then
  if [ "$VITRINE_B_REBOOT" = "1" ]; then
    if run_as_user "kdialog --yesnocancel \"$VITRINE_B_MSG\" --title \"$VITRINE_B_TITLE\" --yes-label 'Reboot Now' --no-label 'Snooze 60m' 2>/dev/null"; then
      echo "reboot_now"
    else
      echo "snooze"
    fi
  else
    run_as_user "kdialog --msgbox \"$VITRINE_B_MSG\" --title \"$VITRINE_B_TITLE\" 2>/dev/null"
    echo "acknowledge"
  fi
elif command -v notify-send >/dev/null 2>&1; then
  run_as_user "notify-send -u critical \"$VITRINE_B_TITLE\" \"$VITRINE_B_MSG\"" || true
  echo "acknowledge"
else
  echo "dismiss"
fi
)SH";
    int ec = 0;
    std::string so, se;
    runCommandWithTimeout(guiSh, "bash", envVars, 120, ec, so, se);
    std::string outLine = trimStr(so);
    if (outLine == "acknowledge" || outLine == "open_url" || outLine == "reboot_now" || outLine == "snooze") {
      chosen = outLine;
      if (chosen == "snooze") snoozeMin = 60;
    }
#endif
    std::ostringstream ackJs;
    ackJs << "{\"noticeId\":\"" << jsonEscape(noticeId) << "\""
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
    std::string credSrc = payload.getStr("credSource", "end_user_uac");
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
      std::map<std::string, std::string> envVars;
      envVars["VITRINE_PARAM_USER"] = payload.getStr("adminUsername");
      envVars["VITRINE_PARAM_PASS"] = payload.getStr("adminPassword");
      runCommandWithTimeout(
        "printf '%s\\n' \"$VITRINE_PARAM_PASS\" | sudo -S id -u 2>/dev/null || printf '%s\\n' \"$VITRINE_PARAM_PASS\" | su -c 'id -u' \"$VITRINE_PARAM_USER\"",
        "bash", envVars, 15, ec, so, se);
    }
    sendTaskResult(srvUrl, token, deviceId, taskId, ec, so, se, "", allowSelfSigned, ws);
    return true;
  }

  if (ttype == "self_update") {
    std::string updErr;
    bool ok = performPosixOtaUpdate(srvUrl, token, payload.getStr("sha256"), headlessMode, allowSelfSigned, updErr);
    sendTaskResult(srvUrl, token, deviceId, taskId, ok ? 0 : 1,
        ok ? ("Updated binary to " + payload.getStr("targetVersion", "latest") + "; restarting") : "",
        updErr, "", allowSelfSigned, ws);
    if (ok) return false;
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
    if (prk.empty()) {
      for (const std::string& p : {baseDir + "/filevault-prk.txt", baseDir + "/.filevault-prk", std::string("/Library/Application Support/vitrineagent/filevault-prk.txt")}) {
        std::string cand = trimStr(readTextFile(p));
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
      ::unlink("/Library/Application Support/vitrineagent/filevault-prk.txt");
    }
    sendTaskResult(srvUrl, token, deviceId, taskId, (fvr.statusCode >= 200 && fvr.statusCode < 300) ? 0 : 1,
        fvr.body, "", "", allowSelfSigned, ws);
#else
    sendTaskResult(srvUrl, token, deviceId, taskId, 0, "FileVault escrow applies to macOS endpoints only.", "", "", allowSelfSigned, ws);
#endif
    return true;
  }

  if (ttype == "script" || ttype == "run_script" || ttype == "patch_scan" ||
      ttype == "patch_install" || ttype == "software_deploy" || ttype == "backup_job") {
    std::string code = payload.getStr("code");
    if (code.empty()) code = payload.getStr("command");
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
    int timeoutSec = static_cast<int>(payload.getInt("timeoutSec", 120));
    int ec = 1;
    std::string so, se;
    runCommandWithTimeout(code, sh, envVars, timeoutSec, ec, so, se);
    sendTaskResult(srvUrl, token, deviceId, taskId, ec, so, se,
        payload.getStr("backupJobId"), allowSelfSigned, ws);
    return true;
  }

  sendTaskResult(srvUrl, token, deviceId, taskId, 0, "Task acknowledged", "", "", allowSelfSigned, ws);
  return true;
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
           baseDir + "/.filevault-prk",
           std::string("/Library/Application Support/vitrineagent/filevault-prk.txt"),
           std::string("/Library/Application Support/vitrineagent/recovery-key.txt")}) {
    std::string cand = trimStr(readTextFile(p));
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

inline void handleRpcExec(WsClient& ws, const JsonVal& msg) {
  std::string reqId = msg.getStr("reqId");
  std::string cmd = msg.getStr("command");
  std::string sh = msg.getStr("shell", "bash");
  int timeoutSec = static_cast<int>(msg.getInt("timeoutSec", 20));
  if (reqId.empty()) return;

  int ec = 1;
  std::string so, se;
  if (!cmd.empty()) {
    runCommandWithTimeout(cmd, sh, {}, timeoutSec, ec, so, se);
  } else {
    se = "Empty RPC command";
  }

  std::ostringstream resp;
  resp << "{\"type\":\"rpc_response\""
       << ",\"reqId\":\"" << jsonEscape(reqId) << "\""
       << ",\"exitCode\":" << ec
       << ",\"stdout\":\"" << jsonEscape(so) << "\""
       << ",\"stderr\":\"" << jsonEscape(se) << "\"}";
  ws.sendText(resp.str());
}

}  // namespace vitrine_posix


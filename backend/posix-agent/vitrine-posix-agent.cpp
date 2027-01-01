// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#include "posix_common.hpp"
#include "posix_telemetry.hpp"
#include "posix_tasks.hpp"
#include "posix_pty.hpp"
#include "posix_media.hpp"

#include <atomic>
#include <deque>
#include <fcntl.h>
#include <random>
#include <libgen.h>
#include <limits.h>
#include <signal.h>
#include <sys/wait.h>
#include <thread>
#include <unordered_set>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#endif

namespace {

volatile sig_atomic_t g_stopRequested = 0;

void handleSignal(int) {
  g_stopRequested = 1;
}

#ifndef __APPLE__
std::atomic<bool> g_ffmpegBootstrapStarted{false};
std::atomic<bool> g_ffmpegNewlyInstalled{false};

bool isFfmpegBinaryPresent(const std::string& baseDir) {
  if (!baseDir.empty() && ::access((baseDir + "/codecs/ffmpeg").c_str(), X_OK) == 0) return true;
  const char* paths[] = {"/usr/bin/ffmpeg", "/usr/local/bin/ffmpeg", "/bin/ffmpeg", "/snap/bin/ffmpeg"};
  for (const char* p : paths) {
    if (::access(p, X_OK) == 0) return true;
  }
  const char* envPath = std::getenv("PATH");
  if (envPath && envPath[0]) {
    std::string pStr(envPath);
    size_t start = 0;
    while (start <= pStr.size()) {
      size_t colon = pStr.find(':', start);
      std::string dir = (colon == std::string::npos) ? pStr.substr(start) : pStr.substr(start, colon - start);
      if (!dir.empty() && ::access((dir + "/ffmpeg").c_str(), X_OK) == 0) return true;
      if (colon == std::string::npos) break;
      start = colon + 1;
    }
  }
  return false;
}

void maybeBootstrapLinuxFfmpegAsync(const std::string& baseDir) {
  if (::geteuid() != 0) return;
  if (g_ffmpegBootstrapStarted.exchange(true)) return;
  if (isFfmpegBinaryPresent(baseDir)) return;
  std::thread([baseDir]() {
    pid_t pid = ::fork();
    if (pid == 0) {
      int fd = ::open("/dev/null", O_RDWR);
      if (fd >= 0) {
        ::dup2(fd, STDIN_FILENO);
        ::dup2(fd, STDOUT_FILENO);
        ::dup2(fd, STDERR_FILENO);
        if (fd > 2) ::close(fd);
      }
      const char* cmd =
        "export DEBIAN_FRONTEND=noninteractive; "
        "i=0; while [ $i -lt 24 ]; do "
        "  if command -v fuser >/dev/null 2>&1; then "
        "    if ! fuser /var/lib/dpkg/lock-frontend /var/lib/apt/lists/lock /var/lib/rpm/.rpm.lock >/dev/null 2>&1; then break; fi; "
        "  else sleep 2; break; fi; "
        "  sleep 3; i=$((i+1)); "
        "done; "
        "if command -v apt-get >/dev/null 2>&1; then "
        "  apt-get update -qq && apt-get install -y -qq ffmpeg; "
        "elif command -v dnf >/dev/null 2>&1; then "
        "  dnf install -y -q ffmpeg || dnf install -y -q ffmpeg-free || true; "
        "elif command -v yum >/dev/null 2>&1; then "
        "  yum install -y -q ffmpeg || yum install -y -q ffmpeg-free || true; "
        "elif command -v apk >/dev/null 2>&1; then "
        "  apk add --no-cache ffmpeg; "
        "elif command -v pacman >/dev/null 2>&1; then "
        "  pacman -Sy --noconfirm --needed ffmpeg; "
        "elif command -v zypper >/dev/null 2>&1; then "
        "  zypper --non-interactive install ffmpeg; "
        "fi";
      const char* argv[] = {"/bin/sh", "-c", cmd, nullptr};
      ::execvp("/bin/sh", const_cast<char* const*>(argv));
      ::_exit(127);
    } else if (pid > 0) {
      int status = 0;
      for (int w = 0; w < 180; ++w) {
        pid_t r = ::waitpid(pid, &status, WNOHANG);
        if (r == pid) break;
        if (g_stopRequested) {
          ::kill(pid, SIGTERM);
          break;
        }
        ::sleep(1);
      }
      if (isFfmpegBinaryPresent(baseDir)) {
        g_ffmpegNewlyInstalled.store(true);
      }
    }
  }).detach();
}
#endif

std::string getExecutableDir(const char* argv0) {
  char buf[PATH_MAX] = {0};
#ifdef __APPLE__
  uint32_t sz = sizeof(buf);
  if (_NSGetExecutablePath(buf, &sz) == 0) {
    char real[PATH_MAX] = {0};
    if (::realpath(buf, real)) {
      std::string s(real);
      size_t sl = s.rfind('/');
      if (sl != std::string::npos) return s.substr(0, sl);
    }
  }
#else
  ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n > 0) {
    buf[n] = '\0';
    std::string s(buf);
    size_t sl = s.rfind('/');
    if (sl != std::string::npos) return s.substr(0, sl);
  }
#endif
  if (argv0) {
    char tmp[PATH_MAX] = {0};
    if (::realpath(argv0, tmp)) {
      std::string s(tmp);
      size_t sl = s.rfind('/');
      if (sl != std::string::npos) return s.substr(0, sl);
    }
  }
  return ".";
}

std::string buildWsUrl(
    const std::string& httpBaseUrl,
    const std::string& deviceId,
    const std::string& variant) {
  std::string base = vitrine_posix::trimStr(httpBaseUrl);
  while (!base.empty() && base.back() == '/') base.pop_back();
  std::string wsBase;
  if (base.rfind("https://", 0) == 0) {
    wsBase = "wss://" + base.substr(8);
  } else if (base.rfind("http://", 0) == 0) {
    wsBase = "ws://" + base.substr(7);
  } else {
    wsBase = "wss://" + base;
  }
  return wsBase + "/ws/agent?deviceId=" + vitrine_posix::urlEncodeParam(deviceId) +
         "&variant=" + vitrine_posix::urlEncodeParam(variant);
}

class SeenTasksCache {
 public:
  bool seenOrAdd(const std::string& id) {
    if (id.empty()) return false;
    if (set_.count(id) > 0) return true;
    order_.push_back(id);
    set_.insert(id);
    if (order_.size() > 128) {
      set_.erase(order_.front());
      order_.pop_front();
    }
    return false;
  }

 private:
  std::deque<std::string> order_;
  std::unordered_set<std::string> set_;
};

bool isLifecycleTask(const vitrine_posix::JsonVal& taskVal) {
  std::string ttype = taskVal.getStr("type");
  if (ttype.empty()) ttype = taskVal.getStr("task_type");
  if (ttype == "self_update" || ttype == "self_uninstall" || ttype == "jit_elevate" || ttype == "jit_revoke") return true;
  if (ttype == "elevate_session") {
    vitrine_posix::JsonVal payload;
    if (const vitrine_posix::JsonVal* pv = taskVal.get("payload"); pv && pv->type == vitrine_posix::JsonVal::J_OBJ) {
      payload = *pv;
    } else {
      std::string pj = taskVal.getStr("payload_json");
      if (!pj.empty()) vitrine_posix::parseJson(pj, payload);
    }
    if (payload.getStr("elevationAction") == "promote_permanent_service") return true;
  }
  return false;
}

bool applyInboundResponsePayload(
    const vitrine_posix::JsonVal& rJson,
    vitrine_posix::JsonVal& cfg,
    const std::string& cfgPath,
    const std::string& baseDir,
    const std::string& trayDir,
    const std::string& slug,
    const std::string& srvUrl,
    const std::string& token,
    const std::string& deviceId,
    bool allowSelfSigned,
    bool headlessMode,
    vitrine_posix::WsClient* ws,
    vitrine_posix::PosixAsyncDispatcher* asyncMgr,
    std::atomic<uint64_t>& traySeq,
    SeenTasksCache& seenTasks,
    bool* outRestartRequested) {
  vitrine_posix::syncTrayConfigFromResp(rJson, cfg, cfgPath, headlessMode, trayDir, srvUrl, allowSelfSigned);
  vitrine_posix::pinUpdateKeyIfUnset(baseDir, rJson.getStr("updateSigningKey"));

  if (const vitrine_posix::JsonVal* chats = rJson.get("unreadChats"); chats && chats->type == vitrine_posix::JsonVal::J_ARR) {
    for (const auto& ch : chats->arrVal) {
      vitrine_posix::handleInboundChatMessage(trayDir, srvUrl, token, deviceId, allowSelfSigned, headlessMode, traySeq, ch);
    }
  }

  if (const vitrine_posix::JsonVal* tasks = rJson.get("tasks"); tasks && tasks->type == vitrine_posix::JsonVal::J_ARR) {
    for (const auto& t : tasks->arrVal) {
      std::string tid = t.getStr("id");
      if (seenTasks.seenOrAdd(tid)) continue;
      if (asyncMgr && !isLifecycleTask(t)) {
        vitrine_posix::JsonVal tCopy = t;
        std::atomic<uint64_t>* traySeqPtr = &traySeq;
        asyncMgr->dispatchAsync([baseDir, trayDir, slug, srvUrl, token, deviceId, allowSelfSigned, headlessMode, tCopy, traySeqPtr]() {
          vitrine_posix::executeAgentTask(
              baseDir, trayDir, slug, srvUrl, token, deviceId, allowSelfSigned, headlessMode, tCopy, nullptr, *traySeqPtr, nullptr);
        });
      } else {
        bool keepRunning = vitrine_posix::executeAgentTask(
            baseDir, trayDir, slug, srvUrl, token, deviceId, allowSelfSigned, headlessMode, t, ws, traySeq, outRestartRequested);
        if (!keepRunning) return false;
      }
    }
  }
  return true;
}

void performCleanExecRestart(const std::vector<std::string>& origArgs) {
  std::string selfExe = vitrine_posix::resolveCurrentExePath();
  if (selfExe.empty() && !origArgs.empty()) selfExe = origArgs[0];
  if (selfExe.empty()) return;
  std::vector<std::string> args = origArgs;
  if (args.empty()) args.push_back(selfExe);
  else args[0] = selfExe;
  std::vector<char*> argvPtrs;
  argvPtrs.reserve(args.size() + 1);
  for (auto& a : args) argvPtrs.push_back(&a[0]);
  argvPtrs.push_back(nullptr);
  vitrine_posix::closeAllFdsFrom(STDERR_FILENO + 1);
  ::execv(selfExe.c_str(), argvPtrs.data());
}

// Reconnect jitter: spread out reconnect attempts across the fleet so agents do not all
// retry in lockstep after server maintenance. Applies about +/-20% random jitter to a base
// delay, limiting the absolute shift to maxAbsShiftMs (0 = no limit). The result never drops
// below 1000 ms. When maxMs > 0 the result is also capped at maxMs (used for the WS backoff,
// capped at 72000 ms so no agent ever waits much longer than the existing 60 s cap).
// The RNG is a std::mt19937 seeded once from OS entropy (/dev/urandom or arc4random) mixed
// with the current time and pid, so agents started together still get different sequences.
std::mt19937& reconnectJitterRng() {
  static std::mt19937 rng = [] {
    uint8_t entropy[8] = {0};
    vitrine_posix::fillCsprngBytes(entropy, sizeof(entropy));
    uint64_t e = 0;
    for (size_t i = 0; i < sizeof(entropy); ++i) e = (e << 8) | entropy[i];
    const uint64_t nowSec = static_cast<uint64_t>(std::time(nullptr));
    std::seed_seq seq{
        static_cast<uint32_t>(e),
        static_cast<uint32_t>(e >> 32),
        static_cast<uint32_t>(nowSec),
        static_cast<uint32_t>(nowSec >> 32),
        static_cast<uint32_t>(::getpid())};
    return std::mt19937(seq);
  }();
  return rng;
}

int64_t jitterReconnectDelayMs(int64_t baseMs, int64_t maxAbsShiftMs = 0, int64_t maxMs = 0) {
  if (baseMs <= 0) return baseMs;
  int64_t shift = baseMs / 5;  // 20% of the base delay
  if (maxAbsShiftMs > 0 && shift > maxAbsShiftMs) shift = maxAbsShiftMs;
  std::uniform_int_distribution<int64_t> dist(-shift, shift);
  int64_t jittered = baseMs + dist(reconnectJitterRng());
  if (jittered < 1000) jittered = 1000;
  if (maxMs > 0 && jittered > maxMs) jittered = maxMs;
  return jittered;
}

}  // namespace

int main(int argc, char* argv[]) {
  ::signal(SIGPIPE, SIG_IGN);
  ::signal(SIGINT, handleSignal);
  ::signal(SIGTERM, handleSignal);

  std::vector<std::string> origArgs;
  origArgs.reserve(static_cast<size_t>(argc));
  for (int i = 0; i < argc; ++i) origArgs.emplace_back(argv[i]);

  bool headlessFlag = false;
  bool onceFlag = false;
  bool printEnrollHw = false;
  bool printVersion = false;
  bool doUninstall = false;
  std::string chatMsg;
  std::string configDirOverride;

  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    if (a == "--headless") headlessFlag = true;
    else if (a == "--once") onceFlag = true;
    else if (a == "--print-enroll-hw") printEnrollHw = true;
    else if (a == "--version" || a == "-v") printVersion = true;
    else if (a == "--help" || a == "-h") {
      std::printf(
          "Usage: vitrine-agent [options]\n"
          "Runs the Vitrine RMM agent. With no options it connects to the server\n"
          "configured in companion-config.json and keeps running.\n\n"
          "Options:\n"
          "  --headless           Run without desktop features (remote screen, tray)\n"
          "  --once               Check in once and exit\n"
          "  --print-enroll-hw    Print the hardware inventory as JSON and exit\n"
          "  --chat <message>     Send a chat message to the technician\n"
          "  --config-dir <dir>   Read config and identity from <dir>\n"
          "  --uninstall          Remove the agent from this device\n"
          "  -v, --version        Print the version and exit\n"
          "  -h, --help           Show this help\n");
      return 0;
    }
    else if (a == "--uninstall") doUninstall = true;
    else if (a == "--chat" && i + 1 < argc) chatMsg = argv[++i];
    else if (a == "--config-dir" && i + 1 < argc) configDirOverride = argv[++i];
  }

#ifdef VITRINE_HEADLESS_ONLY
  headlessFlag = true;
#endif

  if (printVersion) {
    std::printf("vitrine-posix-agent 3.8.1 (%s)\n", headlessFlag ? "headless" : "desktop");
    return 0;
  }

  vitrine_posix::TelemetrySampler sampler;
  sampler.warm();

  if (printEnrollHw) {
    std::string hwJson = vitrine_posix::collectTelemetryPayload(sampler, "", true, headlessFlag, true);
    std::printf("%s\n", hwJson.c_str());
    return 0;
  }

  std::string baseDir = configDirOverride.empty() ? getExecutableDir(argv[0]) : configDirOverride;
  std::string cfgPath = baseDir + "/companion-config.json";
  std::string idPath = baseDir + "/agent-identity.json";

  if (doUninstall) {
    vitrine_posix::JsonVal cfg, ident;
    vitrine_posix::parseJson(vitrine_posix::readTextFile(cfgPath), cfg);
    vitrine_posix::parseJson(vitrine_posix::readTextFile(idPath), ident);
    vitrine_posix::performSelfUninstall(baseDir, vitrine_posix::getServiceSlug(cfg, ident), nullptr);
    return 0;
  }

  if (!chatMsg.empty()) {
    vitrine_posix::JsonVal cfg, ident;
    vitrine_posix::parseJson(vitrine_posix::readTextFile(cfgPath), cfg);
    vitrine_posix::parseJson(vitrine_posix::readTextFile(idPath), ident);
    std::string srv = vitrine_posix::trimStr(ident.getStr("vitrineServerUrl"));
    while (!srv.empty() && srv.back() == '/') srv.pop_back();
    std::string tok = ident.getStr("agentToken");
    if (tok.empty()) tok = ident.getStr("agentAuthToken");
    std::string devId = ident.getStr("deviceId");
    bool insecure = ident.getBool("insecureTls", false) || cfg.getBool("AllowSelfSignedTls", false);
    if (!srv.empty()) {
      vitrine_posix::cachedPosixServerUrl() = srv;
      vitrine_posix::cachedPosixAllowSelfSigned() = insecure;
    }
    const char* userEnv = std::getenv("USER");
    std::string sender = (userEnv && userEnv[0]) ? userEnv : "Desktop User";
    if (!srv.empty() && !tok.empty() && !devId.empty()) {
      std::string body = "{\"deviceId\":\"" + vitrine_posix::jsonEscape(devId) +
                         "\",\"sender\":\"" + vitrine_posix::jsonEscape(sender) +
                         "\",\"message\":\"" + vitrine_posix::jsonEscape(chatMsg) + "\"}";
      vitrine_posix::httpPostJson(srv + "/api/agent/chat", body, {{"x-vitrine-agent-token", tok}}, insecure, 8000);
    }
    return 0;
  }

  bool initialFullInventorySent = false;
  int64_t lastFullInventoryMonoMs = 0;
  std::atomic<uint64_t> traySeq{0};
  int64_t lastOkEpoch = 0;
  int64_t wsBackoffMs = 5000;
  int64_t nextWsRetryMonoMs = 0;
  int64_t lastFlushMonoMs = 0;
  bool httpCheckinFailed = false;
  SeenTasksCache seenTasks;
  std::string lastFileVaultStatus;

  auto needsFullInventory = [&](const vitrine_posix::JsonVal& curCfg, int64_t nowMonoMs) -> bool {
    if (!initialFullInventorySent) return true;
    int64_t invSec = std::max<int64_t>(300, std::min<int64_t>(86400, curCfg.getInt("InventoryIntervalSec", 21600)));
    return (nowMonoMs - lastFullInventoryMonoMs >= invSec * 1000LL);
  };
  auto markFullInventorySent = [&](int64_t nowMonoMs) {
    initialFullInventorySent = true;
    lastFullInventoryMonoMs = nowMonoMs;
  };

  bool otaWatchActive = false;
  bool otaWatchAutoRollback = true;
  bool otaVerifiedPendingReport = false;
  int64_t otaWatchStartMonoMs = vitrine_posix::getMonotonicMs();
  {
    std::string pendingPath = baseDir + "/ota-pending.json";
    vitrine_posix::JsonVal pj;
    if (vitrine_posix::parseJson(vitrine_posix::readTextFile(pendingPath), pj) && pj.type == vitrine_posix::JsonVal::J_OBJ) {
      int64_t attempts = pj.getInt("attempts", 0) + 1;
      otaWatchAutoRollback = pj.getBool("autoRollback", true);
      if (otaWatchAutoRollback && attempts > 3) {
        if (vitrine_posix::performPosixOtaRollback(baseDir, "Exceeded 3 startup verification attempts after OTA update", headlessFlag)) {
          performCleanExecRestart(origArgs);
          return 0;
        }
      }
      vitrine_posix::JsonVal av;
      av.type = vitrine_posix::JsonVal::J_NUM;
      av.numVal = static_cast<double>(attempts);
      pj.setObj("attempts", std::move(av));
      vitrine_posix::writeTextFileAtomic(pendingPath, vitrine_posix::serializeJson(pj), 0644);
      otaWatchActive = true;
      otaWatchStartMonoMs = vitrine_posix::getMonotonicMs();
    }
  }
  vitrine_posix::ensureLinuxTrayRunning(baseDir, headlessFlag);
#ifndef __APPLE__
  if (!onceFlag) maybeBootstrapLinuxFfmpegAsync(baseDir);
#endif

  auto appendOtaFields = [&](std::string& jsonPayload) {
    std::string extra;
    vitrine_posix::JsonVal rep;
    if (vitrine_posix::parseJson(vitrine_posix::readTextFile(baseDir + "/ota-rollback-report.json"), rep)) {
      extra = ",\"otaStatus\":\"rolled_back\",\"otaRollbackReason\":\"" +
              vitrine_posix::jsonEscape(rep.getStr("reason", "Endpoint watchdog triggered rollback")) + "\"";
    } else if (otaVerifiedPendingReport) {
      extra = ",\"otaStatus\":\"verified\"";
    }
    if (!extra.empty() && jsonPayload.size() > 2 && jsonPayload.back() == '}') {
      jsonPayload.pop_back();
      jsonPayload += extra + "}";
    }
  };

  auto handleServerAckOta = [&](const vitrine_posix::JsonVal& ackJson) {
    if (ackJson.getBool("success", false)) {
      if (otaWatchActive) {
        otaWatchActive = false;
        otaVerifiedPendingReport = true;
        ::unlink((baseDir + "/ota-pending.json").c_str());
        std::string cur = vitrine_posix::resolveCurrentExePath();
        if (!cur.empty()) ::unlink((cur + ".ota.prev").c_str());
        ::unlink((baseDir + "/vitrine-tray.py.ota.prev").c_str());
        ::unlink((baseDir + "/VitrineHelper.ota.prev").c_str());
        vitrine_posix::ensureLinuxTrayRunning(baseDir, headlessFlag);
#ifndef __APPLE__
  if (!onceFlag) maybeBootstrapLinuxFfmpegAsync(baseDir);
#endif
      } else if (otaVerifiedPendingReport) {
        otaVerifiedPendingReport = false;
      }
      ::unlink((baseDir + "/ota-rollback-report.json").c_str());
    }
  };

  std::string variantStr = headlessFlag ? "posix-headless" :
#ifdef __APPLE__
    "macos-native";
#else
    "posix-desktop";
#endif

  vitrine_posix::sweepExpiredJitGrantsPosix(baseDir);
  int64_t lastJitSweepMonoMs = vitrine_posix::getMonotonicMs();

  while (!g_stopRequested) {
    vitrine_posix::sweepExpiredJitGrantsPosix(baseDir);
    if (otaWatchActive && otaWatchAutoRollback && (vitrine_posix::getMonotonicMs() - otaWatchStartMonoMs >= 90000LL)) {
      if (vitrine_posix::performPosixOtaRollback(baseDir, "Timed out after 90s waiting for control-plane check-in after OTA update", headlessFlag)) {
        performCleanExecRestart(origArgs);
        return 0;
      }
      otaWatchActive = false;
    }
    vitrine_posix::JsonVal cfg, ident;
    vitrine_posix::parseJson(vitrine_posix::readTextFile(cfgPath), cfg);
    bool hasIdent = vitrine_posix::parseJson(vitrine_posix::readTextFile(idPath), ident);

    std::string slug = vitrine_posix::getServiceSlug(cfg, ident);
    std::string trayDir = vitrine_posix::getTrayDir(cfg, ident, baseDir);
    int64_t iv = cfg.getInt("TelemetryIntervalSec", 25);
    int64_t sleepSec = std::max<int64_t>(10, std::min<int64_t>(3600, iv));

    std::string srv = vitrine_posix::trimStr(ident.getStr("vitrineServerUrl"));
    while (!srv.empty() && srv.back() == '/') srv.pop_back();
    std::string tok = ident.getStr("agentToken");
    if (tok.empty()) tok = ident.getStr("agentAuthToken");
    std::string devId = ident.getStr("deviceId");
    bool insecure = ident.getBool("insecureTls", false) || cfg.getBool("AllowSelfSignedTls", false);
    if (!srv.empty()) {
      vitrine_posix::cachedPosixServerUrl() = srv;
      vitrine_posix::cachedPosixAllowSelfSigned() = insecure;
    }

    httpCheckinFailed = false;
    if (hasIdent && !srv.empty() && !tok.empty() && !devId.empty()) {
      int64_t nowMonoMs = vitrine_posix::getMonotonicMs();

      // 1. Primary Persistent WSS / WS WebSocket Session (unless inside exponential backoff window)
      if (!onceFlag && nowMonoMs >= nextWsRetryMonoMs) {
        vitrine_posix::WsClient ws;
        vitrine_posix::PosixPtyManager ptyMgr;
        vitrine_posix::PosixMediaManager mediaMgr;
        mediaMgr.setServerAuth(srv, tok, insecure);
        vitrine_posix::PosixAsyncDispatcher asyncMgr(&ws);
        std::string wsUrl = buildWsUrl(srv, devId, variantStr);
        if (ws.connect(wsUrl, {{"x-vitrine-agent-token", tok}}, insecure, 8000)) {
          int64_t sessionStartMonoMs = vitrine_posix::getMonotonicMs();
          int64_t sessionStartEpoch = static_cast<int64_t>(std::time(nullptr));
          lastOkEpoch = sessionStartEpoch;
          vitrine_posix::writeAgentStatusFile(trayDir, true, lastOkEpoch, lastOkEpoch, sleepSec, 101, "wss");

          auto buildHelloPayload = [&](bool forceReprobe) -> std::string {
            std::string osTag =
#ifdef __APPLE__
              "macos";
#else
              "linux";
#endif
            auto encs = vitrine_posix::PosixMediaManager::probeVideoEncoders(baseDir, forceReprobe);
            auto decs = vitrine_posix::PosixMediaManager::probeVideoDecoders(baseDir, forceReprobe);
            long cpuCores = ::sysconf(_SC_NPROCESSORS_ONLN);
            if (cpuCores < 1) cpuCores = 1;
            std::string capsJson = "[\"vft1\",\"fs_native\",\"multi_monitor\",\"autotype\",\"key_tap\"";
            bool addedH264 = false, addedVp9 = false, addedAv1 = false;
            bool addedHwH264 = false, addedHwVp9 = false, addedHwAv1 = false;
            std::string encsJson = "[";
            for (size_t ei = 0; ei < encs.size(); ++ei) {
              const auto& e = encs[ei];
              if (ei > 0) encsJson += ",";
              encsJson += "{\"codec\":\"" + e.codec + "\",\"hw\":" + (e.hw ? "true" : "false") + ",\"backend\":\"" + e.ffmpegEnc + "\"}";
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
            for (size_t di = 0; di < decs.size(); ++di) {
              const auto& d = decs[di];
              if (di > 0) decsJson += ",";
              decsJson += "{\"codec\":\"" + d.codec + "\",\"hw\":" + (d.hw ? "true" : "false") + ",\"backend\":\"" + d.ffmpegDec + "\"}";
            }
            decsJson += "]";
            return "{\"type\":\"hello\",\"variant\":\"" + vitrine_posix::jsonEscape(variantStr) +
                   "\",\"osType\":\"" + osTag + "\",\"version\":\"3.8.1-posix\",\"trayVersion\":\"3.8.1\",\"protocolVersion\":3,\"cpuCores\":" +
                   std::to_string(cpuCores) + ",\"capabilities\":" + capsJson +
                   ",\"videoEncoders\":" + encsJson + ",\"videoDecoders\":" + decsJson + "}";
          };
#ifndef __APPLE__
          bool needReprobe = g_ffmpegNewlyInstalled.exchange(false);
#else
          bool needReprobe = false;
#endif
          ws.sendText(buildHelloPayload(needReprobe));

          int64_t initNowMonoMs = vitrine_posix::getMonotonicMs();
          bool fullInv = needsFullInventory(cfg, initNowMonoMs);
          vitrine_posix::tryEscrowMacOsFileVault(baseDir, srv, tok, insecure, lastFileVaultStatus);
          std::string initTel = vitrine_posix::collectTelemetryPayload(sampler, devId, fullInv, headlessFlag, false);
          appendOtaFields(initTel);
          if (ws.sendText("{\"type\":\"telemetry\",\"payload\":" + initTel + "}") && fullInv) {
            markFullInventorySent(initNowMonoMs);
          }
          int64_t lastTelemetryMonoMs = vitrine_posix::getMonotonicMs();

          while (!g_stopRequested && ws.connected.load()) {
            int64_t loopMonoMs = vitrine_posix::getMonotonicMs();
            if (otaWatchActive && otaWatchAutoRollback && (loopMonoMs - otaWatchStartMonoMs >= 90000LL)) {
              asyncMgr.shutdown();
              ptyMgr.closeAll();
              mediaMgr.stop();
              ws.close();
              if (vitrine_posix::performPosixOtaRollback(baseDir, "Timed out after 90s waiting for WSS check-in ack after OTA update", headlessFlag)) {
                performCleanExecRestart(origArgs);
                return 0;
              }
              otaWatchActive = false;
            }
            if (loopMonoMs - lastJitSweepMonoMs >= 10000) {
              vitrine_posix::sweepExpiredJitGrantsPosix(baseDir);
              lastJitSweepMonoMs = loopMonoMs;
            }
            if (loopMonoMs - lastFlushMonoMs >= 250) {
              vitrine_posix::flushTrayOutbox(trayDir, srv, tok, devId, insecure, &ws, headlessFlag);
              lastFlushMonoMs = loopMonoMs;
            }
#ifndef __APPLE__
            if (g_ffmpegNewlyInstalled.exchange(false)) {
              ws.sendText(buildHelloPayload(true));
            }
#endif

            std::string frameText;
            bool isBinFrame = false;
            int pr = ws.pollMessage(250, frameText, isBinFrame);
            if (pr < 0) break;
            if (pr > 0) {
              if (isBinFrame) {
                if (frameText.size() >= 18 && frameText.compare(0, 4, "VFT1") == 0) {
                  asyncMgr.handleBinaryVftFrame(reinterpret_cast<const uint8_t*>(frameText.data()), frameText.size());
                }
                continue;
              }
              vitrine_posix::JsonVal msg;
              if (vitrine_posix::parseJson(frameText, msg) && msg.type == vitrine_posix::JsonVal::J_OBJ) {
                std::string mtype = msg.getStr("type");
                if (mtype == "ping") {
                  ws.sendText("{\"type\":\"pong\"}");
                } else if (mtype == "task") {
                  if (const vitrine_posix::JsonVal* tv = msg.get("task"); tv && tv->type == vitrine_posix::JsonVal::J_OBJ) {
                    std::string tid = tv->getStr("id");
                    if (!seenTasks.seenOrAdd(tid)) {
                      if (!isLifecycleTask(*tv)) {
                        vitrine_posix::JsonVal tCopy = *tv;
                        std::atomic<uint64_t>* traySeqPtr = &traySeq;
                        asyncMgr.dispatchAsync([baseDir, trayDir, slug, srv, tok, devId, insecure, headlessFlag, tCopy, traySeqPtr]() {
                          vitrine_posix::executeAgentTask(
                              baseDir, trayDir, slug, srv, tok, devId, insecure, headlessFlag, tCopy, nullptr, *traySeqPtr, nullptr);
                        });
                      } else {
                        bool restartReq = false;
                        if (!vitrine_posix::executeAgentTask(
                                baseDir, trayDir, slug, srv, tok, devId, insecure, headlessFlag, *tv, &ws, traySeq, &restartReq)) {
                          asyncMgr.shutdown();
                          ptyMgr.closeAll();
                          mediaMgr.stop();
                          ws.close();
                          if (restartReq) performCleanExecRestart(origArgs);
                          return 0;
                        }
                      }
                    }
                  }
                } else if (mtype == "rpc_exec") {
                  asyncMgr.dispatchRpcExec(msg);
                } else if (mtype == "fs_list") {
                  asyncMgr.dispatchFsList(msg);
                } else if (mtype == "fs_op") {
                  asyncMgr.dispatchFsOp(msg);
                } else if (mtype == "ft_open_write" || mtype == "ft_open_read" || mtype == "ft_credit" ||
                           mtype == "ft_finish" || mtype == "ft_cancel") {
                  asyncMgr.handleFtJson(mtype, msg);
                } else if (mtype == "pty_open") {
                  ptyMgr.open(msg.getStr("ptyId"), msg.getStr("shell", "bash"),
                              msg.getStr("runAs", "system"),
                              static_cast<int>(msg.getInt("cols", 120)),
                              static_cast<int>(msg.getInt("rows", 34)), &ws);
                } else if (mtype == "pty_input") {
                  ptyMgr.writeInput(msg.getStr("ptyId"), msg.getStr("dataB64"));
                } else if (mtype == "pty_resize") {
                  ptyMgr.resize(msg.getStr("ptyId"),
                                static_cast<int>(msg.getInt("cols", 120)),
                                static_cast<int>(msg.getInt("rows", 34)));
                } else if (mtype == "pty_close") {
                  ptyMgr.close(msg.getStr("ptyId"));
                } else if (mtype == "media_start") {
                  mediaMgr.start(&ws, msg);
                } else if (mtype == "media_stop" || mtype == "media_input" || mtype == "media_clipboard" ||
                           mtype == "media_clipboard_pull" || mtype == "media_annotate" || mtype == "ghost_clear" ||
                           mtype == "ghost_launch" || mtype == "ghost_focus_window" || mtype == "ghost_close_window" ||
                           mtype == "set_quality" || mtype == "select_monitor" ||
                           mtype == "set_codec" || mtype == "request_keyframe" ||
                           mtype == "set_cursor_options" || mtype == "set_privacy_mode" ||
                           mtype == "send_combo" || mtype == "send_sas") {
                  mediaMgr.handleControl(msg, mtype);
                } else if (mtype == "remote_consent_prompt") {
                  const vitrine_posix::JsonVal* pv = msg.get("payload");
                  vitrine_posix::JsonVal cPayload = (pv && pv->type == vitrine_posix::JsonVal::J_OBJ) ? *pv : msg;
                  std::atomic<uint64_t>* traySeqPtr = &traySeq;
                  asyncMgr.dispatchAsync([baseDir, trayDir, srv, tok, devId, insecure, headlessFlag, cPayload, traySeqPtr]() {
                    vitrine_posix::handlePosixRemoteConsentPrompt(
                        baseDir, trayDir, srv, tok, devId, insecure, headlessFlag, cPayload, nullptr, *traySeqPtr);
                  });
                } else if (mtype == "chat") {
                  vitrine_posix::handleInboundChatMessage(trayDir, srv, tok, devId, insecure, headlessFlag, traySeq, msg);
                } else if (mtype == "chat_cleared") {
                  if (!trayDir.empty()) {
                    std::string histPath = trayDir + "/inbox/chat-history.json";
                    vitrine_posix::writeTextFileAtomic(histPath, "[]", 0600);
                    std::string typingPath = trayDir + "/inbox/chat-typing.json";
                    unlink(typingPath.c_str());
                  }
                } else if (mtype == "chat_typing") {
                  bool active = msg.getBool("isTyping", msg.getBool("active", msg.getBool("typing", true)));
                  std::string sender = msg.getStr("sender", "IT Support");
                  int64_t ttlMs = msg.getInt("ttlMs", 5000);
                  vitrine_posix::writeTechTypingFile(trayDir, active, sender, ttlMs, headlessFlag);
                } else if (mtype == "tray_config") {
                  vitrine_posix::syncTrayConfigFromResp(msg, cfg, cfgPath, headlessFlag, trayDir, srv, insecure);
                } else if (mtype == "checkin_ack") {
                  lastOkEpoch = static_cast<int64_t>(std::time(nullptr));
                  vitrine_posix::writeAgentStatusFile(trayDir, true, lastOkEpoch, lastOkEpoch, sleepSec, 200, "wss");
                  handleServerAckOta(msg);
                  bool restartReq = false;
                  if (!applyInboundResponsePayload(
                          msg, cfg, cfgPath, baseDir, trayDir, slug, srv, tok, devId, insecure, headlessFlag, &ws, &asyncMgr, traySeq, seenTasks, &restartReq)) {
                    asyncMgr.shutdown();
                    ptyMgr.closeAll();
                    mediaMgr.stop();
                    ws.close();
                    if (restartReq) performCleanExecRestart(origArgs);
                    return 0;
                  }
                }
              }
            }

            int64_t curMonoMs = vitrine_posix::getMonotonicMs();
            if (curMonoMs - lastTelemetryMonoMs >= sleepSec * 1000LL) {
              vitrine_posix::parseJson(vitrine_posix::readTextFile(cfgPath), cfg);
              sleepSec = std::max<int64_t>(10, std::min<int64_t>(3600, cfg.getInt("TelemetryIntervalSec", 25)));
              bool doFull = needsFullInventory(cfg, curMonoMs);
              if (doFull) vitrine_posix::tryEscrowMacOsFileVault(baseDir, srv, tok, insecure, lastFileVaultStatus);
              std::string telJson = vitrine_posix::collectTelemetryPayload(sampler, devId, doFull, headlessFlag, false);
              appendOtaFields(telJson);
              if (!ws.sendText("{\"type\":\"telemetry\",\"payload\":" + telJson + "}")) break;
              if (doFull) markFullInventorySent(curMonoMs);
              lastTelemetryMonoMs = curMonoMs;
              lastOkEpoch = static_cast<int64_t>(std::time(nullptr));
              vitrine_posix::writeAgentStatusFile(trayDir, true, lastOkEpoch, lastOkEpoch, sleepSec, 200, "wss");
            }
          }

          asyncMgr.shutdown();
          ptyMgr.closeAll();
          mediaMgr.stop();
          ws.close();
          int64_t endMonoMs = vitrine_posix::getMonotonicMs();
          if (endMonoMs - sessionStartMonoMs >= 15000LL) {
            wsBackoffMs = 5000;
          } else {
            wsBackoffMs = std::min<int64_t>(60000, wsBackoffMs * 2);
          }
          // Jitter only the scheduled delay; the stored wsBackoffMs keeps doubling as before.
          nextWsRetryMonoMs = endMonoMs + jitterReconnectDelayMs(wsBackoffMs, 0, 72000);
        } else {
          wsBackoffMs = std::min<int64_t>(60000, wsBackoffMs * 2);
          nextWsRetryMonoMs = vitrine_posix::getMonotonicMs() + jitterReconnectDelayMs(wsBackoffMs, 0, 72000);
        }
        if (g_stopRequested) break;
      }

      // 2. Automatic HTTP Fallback Check-in when WSS is unavailable or disconnected
      int64_t httpFlushMonoMs = vitrine_posix::getMonotonicMs();
      if (httpFlushMonoMs - lastFlushMonoMs >= 1500) {
        vitrine_posix::flushTrayOutbox(trayDir, srv, tok, devId, insecure, nullptr, headlessFlag);
        lastFlushMonoMs = httpFlushMonoMs;
      }
      int64_t httpMonoMs = vitrine_posix::getMonotonicMs();
      bool fullInv = needsFullInventory(cfg, httpMonoMs);
      std::string metricsJson = vitrine_posix::collectTelemetryPayload(sampler, devId, fullInv, headlessFlag, false);
      {
        auto encs = vitrine_posix::PosixMediaManager::probeVideoEncoders(baseDir, false);
        auto decs = vitrine_posix::PosixMediaManager::probeVideoDecoders(baseDir, false);
        std::string encsJson = "[";
        for (size_t ei = 0; ei < encs.size(); ++ei) {
          const auto& e = encs[ei];
          if (ei > 0) encsJson += ",";
          encsJson += "{\"codec\":\"" + e.codec + "\",\"hw\":" + (e.hw ? "true" : "false") + ",\"backend\":\"" + e.ffmpegEnc + "\"}";
        }
        encsJson += "]";
        std::string decsJson = "[";
        for (size_t di = 0; di < decs.size(); ++di) {
          const auto& d = decs[di];
          if (di > 0) decsJson += ",";
          decsJson += "{\"codec\":\"" + d.codec + "\",\"hw\":" + (d.hw ? "true" : "false") + ",\"backend\":\"" + d.ffmpegDec + "\"}";
        }
        decsJson += "]";
        if (metricsJson.size() > 2 && metricsJson.back() == '}') {
          metricsJson.pop_back();
          metricsJson += ",\"videoEncoders\":" + encsJson + ",\"videoDecoders\":" + decsJson + "}";
        }
      }
      appendOtaFields(metricsJson);
      vitrine_posix::HttpResponse hresp = vitrine_posix::httpPostJson(
          srv + "/api/agent/checkin",
          metricsJson,
          {{"x-vitrine-agent-token", tok}},
          insecure,
          15000);
      int64_t attemptEpoch = static_cast<int64_t>(std::time(nullptr));
      vitrine_posix::JsonVal rJson;
      if (hresp.statusCode >= 200 && hresp.statusCode < 300 && vitrine_posix::parseJson(hresp.body, rJson)) {
        if (fullInv) markFullInventorySent(httpMonoMs);
        lastOkEpoch = attemptEpoch;
        vitrine_posix::writeAgentStatusFile(trayDir, true, lastOkEpoch, attemptEpoch, sleepSec, hresp.statusCode, "http");
        handleServerAckOta(rJson);
        bool restartReq = false;
        if (!applyInboundResponsePayload(
                rJson, cfg, cfgPath, baseDir, trayDir, slug, srv, tok, devId, insecure, headlessFlag, nullptr, nullptr, traySeq, seenTasks, &restartReq)) {
          if (restartReq) performCleanExecRestart(origArgs);
          return 0;
        }
      } else {
        httpCheckinFailed = true;
        vitrine_posix::writeAgentStatusFile(trayDir, false, lastOkEpoch, attemptEpoch, sleepSec, hresp.statusCode, "http");
      }
    } else {
      httpCheckinFailed = true;
      vitrine_posix::writeAgentStatusFile(trayDir, false, lastOkEpoch, static_cast<int64_t>(std::time(nullptr)), sleepSec, 0, "offline");
    }

    if (onceFlag) break;

    int64_t loopSleepMs = sleepSec * 1000LL;
    if (httpCheckinFailed) {
      // After a failed HTTP check-in (non-2xx / unreachable / not enrolled), jitter the wait
      // before the next attempt by +/-20%, with the shift capped at 15 s so long telemetry
      // intervals are not stretched noticeably. Successful check-ins keep the normal interval.
      loopSleepMs = jitterReconnectDelayMs(loopSleepMs, 15000);
    }
    int64_t sleepEndMonoMs = vitrine_posix::getMonotonicMs() + loopSleepMs;
    vitrine_posix::sweepExpiredJitGrantsPosix(baseDir);
    int64_t lastJitSweepMonoMs = vitrine_posix::getMonotonicMs();

    while (!g_stopRequested) {
      int64_t curM = vitrine_posix::getMonotonicMs();
      if (curM - lastJitSweepMonoMs >= 10000) {
        vitrine_posix::sweepExpiredJitGrantsPosix(baseDir);
        lastJitSweepMonoMs = curM;
      }
      if (otaWatchActive && otaWatchAutoRollback && (curM - otaWatchStartMonoMs >= 90000LL)) {
        if (vitrine_posix::performPosixOtaRollback(baseDir, "Timed out after 90s waiting for control-plane check-in after OTA update", headlessFlag)) {
          performCleanExecRestart(origArgs);
          return 0;
        }
        otaWatchActive = false;
      }
      if (curM >= sleepEndMonoMs) break;
      if (hasIdent && !srv.empty() && !tok.empty() && !devId.empty() && curM - lastFlushMonoMs >= 1500) {
        vitrine_posix::flushTrayOutbox(trayDir, srv, tok, devId, insecure, nullptr, headlessFlag);
        lastFlushMonoMs = curM;
      }
      ::sleep(2);
    }
  }

  return 0;
}


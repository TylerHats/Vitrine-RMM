// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

#pragma once

#include "posix_common.hpp"

#include <cmath>
#include <dirent.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <signal.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#ifdef __APPLE__
#include <net/if_dl.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#else
#include <netpacket/packet.h>
#endif

namespace vitrine_posix {

inline std::string runSimpleCmd(const std::string& cmd, int timeoutMs = 4000) {
  std::string out;
  int pfd[2]{-1, -1};
  if (::pipe(pfd) != 0) return out;
  setFdCloexec(pfd[0]);
  setFdCloexec(pfd[1]);

  pid_t pid = ::fork();
  if (pid < 0) {
    ::close(pfd[0]);
    ::close(pfd[1]);
    return out;
  }
  if (pid == 0) {
    ::signal(SIGPIPE, SIG_DFL);
    ::setpgid(0, 0);
    ::dup2(pfd[1], STDOUT_FILENO);
    closeAllFdsFrom(STDERR_FILENO + 1);
    const char* argv[] = {"/bin/sh", "-c", cmd.c_str(), nullptr};
    ::execv("/bin/sh", const_cast<char* const*>(argv));
    ::_exit(127);
  }
  ::close(pfd[1]);
  int fl = ::fcntl(pfd[0], F_GETFL, 0);
  if (fl >= 0) ::fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);

  int64_t deadline = getMonotonicMs() + std::max(100, timeoutMs);
  char buf[512];
  bool timedOut = false;
  while (out.size() < 256 * 1024) {
    int64_t rem = deadline - getMonotonicMs();
    if (rem <= 0) {
      timedOut = true;
      break;
    }
    struct pollfd pf{pfd[0], POLLIN, 0};
    int pr = ::poll(&pf, 1, static_cast<int>(rem));
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) {
      timedOut = true;
      break;
    }
    ssize_t n = ::read(pfd[0], buf, std::min<size_t>(sizeof(buf), 256 * 1024 - out.size()));
    if (n > 0) {
      out.append(buf, static_cast<size_t>(n));
      continue;
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
    break;
  }
  ::close(pfd[0]);
  if (timedOut || out.size() >= 256 * 1024) {
    ::kill(-pid, SIGKILL);
    ::kill(pid, SIGKILL);
  }
  int st = 0;
  while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
  return out;
}

inline bool pathExists(const std::string& p) {
  struct stat st{};
  return ::stat(p.c_str(), &st) == 0;
}

inline std::string readDmiStr(const std::string& name) {
  return trimStr(readTextFile("/sys/class/dmi/id/" + name));
}

struct TelemetrySampler {
  uint64_t prevCpuTotal = 0;
  uint64_t prevCpuIdle = 0;
  uint64_t prevNetRx = 0;
  uint64_t prevNetTx = 0;
  int64_t prevNetMonoMs = 0;

  void warm() {
#ifdef __linux__
    readProcCpuPercent();
    readProcNetRates();
#endif
  }

#ifdef __linux__
  int readProcCpuPercent() {
    std::string line;
    std::ifstream ifs("/proc/stat");
    if (!std::getline(ifs, line)) return 10;
    std::istringstream iss(line);
    std::string label;
    iss >> label;
    uint64_t val = 0, total = 0, idleAll = 0;
    int idx = 0;
    while (iss >> val) {
      total += val;
      if (idx == 3 || idx == 4) idleAll += val;
      idx++;
    }
    int pct = 10;
    if (prevCpuTotal > 0 && total > prevCpuTotal) {
      uint64_t dt = total - prevCpuTotal;
      uint64_t di = (idleAll >= prevCpuIdle) ? (idleAll - prevCpuIdle) : 0;
      double used = static_cast<double>(dt > di ? (dt - di) : 0) / static_cast<double>(dt) * 100.0;
      pct = std::max(1, std::min(100, static_cast<int>(used + 0.5)));
    } else {
      double loads[1] = {0.0};
      if (::getloadavg(loads, 1) == 1) {
        long cores = std::max(1L, ::sysconf(_SC_NPROCESSORS_ONLN));
        pct = std::max(1, std::min(100, static_cast<int>((loads[0] / static_cast<double>(cores)) * 100.0 + 0.5)));
      }
    }
    prevCpuTotal = total;
    prevCpuIdle = idleAll;
    return pct;
  }

  std::pair<double, double> readProcNetRates() {
    std::ifstream ifs("/proc/net/dev");
    std::string ln;
    std::getline(ifs, ln);
    std::getline(ifs, ln);
    uint64_t rx = 0, tx = 0;
    while (std::getline(ifs, ln)) {
      size_t col = ln.find(':');
      if (col == std::string::npos) continue;
      std::string iface = trimStr(ln.substr(0, col));
      if (iface == "lo") continue;
      std::istringstream iss(ln.substr(col + 1));
      uint64_t c0 = 0, skip = 0, c8 = 0;
      if (iss >> c0 >> skip >> skip >> skip >> skip >> skip >> skip >> skip >> c8) {
        rx += c0;
        tx += c8;
      }
    }
    int64_t nowMs = getMonotonicMs();
    double rxMbps = 0.0, txMbps = 0.0;
    if (prevNetMonoMs > 0 && nowMs > prevNetMonoMs) {
      double dt = static_cast<double>(nowMs - prevNetMonoMs) / 1000.0;
      if (rx >= prevNetRx) rxMbps = ((rx - prevNetRx) * 8.0) / (dt * 1000000.0);
      if (tx >= prevNetTx) txMbps = ((tx - prevNetTx) * 8.0) / (dt * 1000000.0);
    }
    prevNetRx = rx;
    prevNetTx = tx;
    prevNetMonoMs = nowMs;
    return {rxMbps, txMbps};
  }
#endif
};

struct CachedPosixHostInfo {
  std::string hostname;
  std::string osType;
  std::string distroFamily;
  std::string osVer;
  std::string osReleaseId;
  std::string osReleaseVersionId;
  std::string osBuild;
  std::string arch;
  std::string manufacturer;
  std::string model;
  std::string serialNum;
  std::string biosVer;
  std::string cpuModel;
  long cpuCores = 1;
  uint64_t memBytes = 0;
  double ramTotalGb = 8.0;
  bool hasBattery = false;
  bool isVm = false;
  bool isHvHost = false;
  std::string hvVendor;
  int chassisType = 0;
  std::string osProductType = "server";
};

inline CachedPosixHostInfo initCachedPosixHostInfo(bool headlessMode) {
  CachedPosixHostInfo info;
  struct utsname u{};
  ::uname(&u);
  char hbuf[256] = {0};
  ::gethostname(hbuf, sizeof(hbuf) - 1);
  info.hostname = hbuf[0] ? std::string(hbuf) : "vitrine-host";
  info.osBuild = u.release;
  info.arch = u.machine;
  info.cpuCores = std::max(1L, ::sysconf(_SC_NPROCESSORS_ONLN));
  info.cpuModel = u.machine;

#ifdef __APPLE__
  info.osType = "macos";
  info.distroFamily = "macos";
  std::string prodVer = trimStr(runSimpleCmd("sw_vers -productVersion 2>/dev/null"));
  info.osVer = "macOS " + (prodVer.empty() ? std::string(u.release) : prodVer);
  info.manufacturer = "Apple Inc.";
  char modelBuf[128] = {0};
  size_t mLen = sizeof(modelBuf);
  if (::sysctlbyname("hw.model", modelBuf, &mLen, nullptr, 0) == 0) info.model = modelBuf;
  char cpuBuf[256] = {0};
  size_t cLen = sizeof(cpuBuf);
  if (::sysctlbyname("machdep.cpu.brand_string", cpuBuf, &cLen, nullptr, 0) == 0 && cpuBuf[0]) info.cpuModel = cpuBuf;
  info.serialNum = trimStr(runSimpleCmd("ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | awk -F'\"' '/IOPlatformSerialNumber/{print $4; exit}'"));

  size_t memLen = sizeof(info.memBytes);
  if (::sysctlbyname("hw.memsize", &info.memBytes, &memLen, nullptr, 0) == 0 && info.memBytes > 0) {
    info.ramTotalGb = static_cast<double>(info.memBytes) / (1024.0 * 1024.0 * 1024.0);
  }
  info.hasBattery = runSimpleCmd("pmset -g batt 2>/dev/null").find("InternalBattery") != std::string::npos;
  int vmmFlag = 0;
  size_t vmmLen = sizeof(vmmFlag);
  if (::sysctlbyname("kern.hv_vmm_present", &vmmFlag, &vmmLen, nullptr, 0) == 0 && vmmFlag == 1) info.isVm = true;
  if (toLowerAscii(info.model).find("virtualmac") != std::string::npos) info.isVm = true;
  info.osProductType = (toLowerAscii(info.model).rfind("xserve", 0) == 0) ? "server" : "workstation";
  (void)headlessMode;
#else
  info.osType = "linux";
  info.distroFamily = "linux";
  std::string osRel = readTextFile("/etc/os-release");
  std::string loOs = toLowerAscii(osRel);
  if (loOs.find("debian") != std::string::npos || loOs.find("ubuntu") != std::string::npos) info.distroFamily = "debian";
  else if (loOs.find("rhel") != std::string::npos || loOs.find("fedora") != std::string::npos || loOs.find("centos") != std::string::npos || loOs.find("almalinux") != std::string::npos || loOs.find("rocky") != std::string::npos) info.distroFamily = "rhel";
  else if (loOs.find("arch") != std::string::npos) info.distroFamily = "arch";
  else if (loOs.find("suse") != std::string::npos) info.distroFamily = "suse";
  else if (loOs.find("alpine") != std::string::npos) info.distroFamily = "alpine";
  {
    auto unquote = [](std::string v) {
      v = trimStr(v);
      if (v.size() >= 2 && (v.front() == '"' || v.front() == '\'') && v.back() == v.front()) v = v.substr(1, v.size() - 2);
      return v;
    };
    std::istringstream iss(osRel);
    std::string ln;
    while (std::getline(iss, ln)) {
      if (ln.rfind("PRETTY_NAME=", 0) == 0) {
        info.osVer = unquote(ln.substr(12));
      } else if (ln.rfind("ID=", 0) == 0) {
        info.osReleaseId = unquote(ln.substr(3));
      } else if (ln.rfind("VERSION_ID=", 0) == 0) {
        info.osReleaseVersionId = unquote(ln.substr(11));
      }
    }
    if (info.osVer.empty()) info.osVer = std::string("Linux ") + u.release;
  }
  {
    std::ifstream cifs("/proc/cpuinfo");
    std::string ln;
    bool gotModel = false;
    while (std::getline(cifs, ln)) {
      std::string lo = toLowerAscii(ln);
      if (!gotModel && (lo.rfind("model name", 0) == 0 || lo.rfind("hardware", 0) == 0)) {
        size_t cpos = ln.find(':');
        if (cpos != std::string::npos) {
          info.cpuModel = trimStr(ln.substr(cpos + 1));
          gotModel = true;
        }
      }
      if (ln.find("hypervisor") != std::string::npos) info.isVm = true;
    }
  }
  info.manufacturer = readDmiStr("sys_vendor");
  info.model = readDmiStr("product_name");
  info.serialNum = readDmiStr("product_serial");
  info.biosVer = readDmiStr("bios_version");
  std::string ctRaw = readDmiStr("chassis_type");
  if (!ctRaw.empty()) info.chassisType = std::atoi(ctRaw.c_str());

  if (DIR* psDir = ::opendir("/sys/class/power_supply")) {
    struct dirent* ent;
    while ((ent = ::readdir(psDir)) != nullptr) {
      if (std::strncmp(ent->d_name, "BAT", 3) == 0) {
        info.hasBattery = true;
        break;
      }
    }
    ::closedir(psDir);
  }
  std::string dv = trimStr(runSimpleCmd("systemd-detect-virt --vm 2>/dev/null"));
  if (!dv.empty() && dv != "none") {
    info.isVm = true;
    info.hvVendor = dv;
  }
  info.isHvHost = (!info.isVm) && (pathExists("/usr/bin/pveversion") || pathExists("/usr/sbin/libvirtd"));

#ifdef VITRINE_HEADLESS_ONLY
  info.osProductType = "server";
  (void)headlessMode;
#else
  if (headlessMode) {
    info.osProductType = "server";
  } else {
    bool hasGui = pathExists("/usr/bin/gnome-shell") || pathExists("/usr/bin/plasmashell") ||
                  pathExists("/usr/bin/xfce4-session") || pathExists("/usr/bin/Xorg") ||
                  pathExists("/usr/sbin/gdm3") || pathExists("/usr/sbin/gdm") ||
                  pathExists("/usr/sbin/sddm") || pathExists("/usr/sbin/lightdm");
    if (!hasGui) {
      hasGui = trimStr(runSimpleCmd("systemctl get-default 2>/dev/null")) == "graphical.target";
    }
    bool laptopChassis = (info.chassisType == 8 || info.chassisType == 9 || info.chassisType == 10 || info.chassisType == 11 ||
                          info.chassisType == 14 || info.chassisType == 30 || info.chassisType == 31 || info.chassisType == 32);
    info.osProductType = (hasGui || info.hasBattery || laptopChassis) ? "workstation" : "server";
  }
#endif
#endif
  return info;
}

inline const CachedPosixHostInfo& getCachedPosixHostInfo(bool headlessMode) {
  static CachedPosixHostInfo cached = initCachedPosixHostInfo(headlessMode);
  return cached;
}

inline bool isPosixCgnatIpv4(const std::string& ip) {
  unsigned int a = 0, b = 0, c = 0, d = 0;
  if (std::sscanf(ip.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return false;
  return a == 100 && b >= 64 && b <= 127 && c <= 255 && d <= 255;
}

inline bool isPosixVirtualIfaceName(const std::string& name) {
  std::string lo = toLowerAscii(name);
  static const char* kPrefixes[] = {
    "lo", "tun", "tap", "utun", "tailscale", "wg", "zt", "vpn", "ppp",
    "docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "cni",
    "flannel", "calico", "awdl", "llw", "gif", "stf", "ap", "p2p", "bridge",
    nullptr
  };
  for (int i = 0; kPrefixes[i]; ++i) {
    if (lo.rfind(kPrefixes[i], 0) == 0) return true;
  }
  return false;
}

inline std::string detectPosixDefaultRouteIface() {
#ifdef __linux__
  std::ifstream rifs("/proc/net/route");
  std::string ln;
  std::getline(rifs, ln);
  std::string bestIface;
  int bestMetric = 0x7FFFFFFF;
  while (std::getline(rifs, ln)) {
    std::istringstream iss(ln);
    std::string iface, dest, gw, flagsStr;
    int refcnt = 0, use = 0, metric = 0;
    if (!(iss >> iface >> dest >> gw >> flagsStr >> refcnt >> use >> metric)) continue;
    if (dest == "00000000" && !iface.empty() && iface != "lo") {
      if (metric < bestMetric) {
        bestMetric = metric;
        bestIface = iface;
      }
    }
  }
  return bestIface;
#else
  return "";
#endif
}

inline std::string detectPosixPreferredSourceIp() {
  int sock = ::socket(AF_INET, SOCK_DGRAM, 0);
  if (sock < 0) return "";
  struct sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(53);
  ::inet_pton(AF_INET, "1.1.1.1", &dst.sin_addr);
  std::string outIp;
  if (::connect(sock, reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst)) == 0) {
    struct sockaddr_in local{};
    socklen_t len = sizeof(local);
    if (::getsockname(sock, reinterpret_cast<struct sockaddr*>(&local), &len) == 0) {
      char buf[64]{};
      if (::inet_ntop(AF_INET, &local.sin_addr, buf, sizeof(buf))) {
        std::string cand(buf);
        if (cand.rfind("127.", 0) != 0 && cand.rfind("169.254.", 0) != 0) {
          outIp = cand;
        }
      }
    }
  }
  ::close(sock);
  return outIp;
}

inline std::string collectPosixNetworkAdaptersJson(std::string& outPrimaryIp, std::string& outPrimaryMac) {
  outPrimaryIp.clear();
  outPrimaryMac.clear();
  struct NetEntry {
    std::string name;
    bool isUp = false;
    bool isRunning = false;
    bool isP2P = false;
    std::string ipv4;
    std::string mac;
  };
  std::vector<NetEntry> entries;
  auto findOrCreate = [&](const std::string& name) -> NetEntry& {
    for (auto& e : entries) {
      if (e.name == name) return e;
    }
    entries.push_back(NetEntry{name, false, false, false, "", ""});
    return entries.back();
  };

  struct ifaddrs* ifas = nullptr;
  if (::getifaddrs(&ifas) == 0 && ifas) {
    for (struct ifaddrs* ifa = ifas; ifa != nullptr; ifa = ifa->ifa_next) {
      if (!ifa->ifa_name || !ifa->ifa_addr) continue;
      if (ifa->ifa_flags & IFF_LOOPBACK) continue;
      NetEntry& ent = findOrCreate(ifa->ifa_name);
      if ((ifa->ifa_flags & IFF_UP) != 0) ent.isUp = true;
      if ((ifa->ifa_flags & IFF_RUNNING) != 0) ent.isRunning = true;
      if ((ifa->ifa_flags & IFF_POINTOPOINT) != 0) ent.isP2P = true;

      if (ifa->ifa_addr->sa_family == AF_INET) {
        char ipBuf[64]{};
        auto* sin = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_addr);
        if (::inet_ntop(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf))) {
          std::string ip(ipBuf);
          if (ip.rfind("127.", 0) != 0 && ip.rfind("169.254.", 0) != 0 && ent.ipv4.empty()) {
            ent.ipv4 = ip;
          }
        }
#ifdef __APPLE__
      } else if (ifa->ifa_addr->sa_family == AF_LINK) {
        auto* sdl = reinterpret_cast<const struct sockaddr_dl*>(ifa->ifa_addr);
        if (sdl->sdl_alen >= 6 && ent.mac.empty()) {
          const uint8_t* m = reinterpret_cast<const uint8_t*>(LLADDR(sdl));
          bool allZero = (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) == 0;
          if (!allZero) {
            char mb[24];
            std::snprintf(mb, sizeof(mb), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
            ent.mac = mb;
          }
        }
#else
      } else if (ifa->ifa_addr->sa_family == AF_PACKET) {
        auto* sll = reinterpret_cast<const struct sockaddr_ll*>(ifa->ifa_addr);
        if (sll->sll_halen >= 6 && ent.mac.empty()) {
          const uint8_t* m = sll->sll_addr;
          bool allZero = (m[0] | m[1] | m[2] | m[3] | m[4] | m[5]) == 0;
          if (!allZero) {
            char mb[24];
            std::snprintf(mb, sizeof(mb), "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
            ent.mac = mb;
          }
        }
#endif
      }
    }
    ::freeifaddrs(ifas);
  }

  std::string defRouteIface = detectPosixDefaultRouteIface();
  std::string routeSrcIp = detectPosixPreferredSourceIp();

  int bestScore = -100000;
  std::string bestIp;
  std::string bestMac;
  std::string fallbackMac;

  std::string out = "[";
  bool first = true;
  for (const auto& e : entries) {
    if (e.ipv4.empty() && e.mac.empty()) continue;
    if (fallbackMac.empty() && !e.mac.empty()) fallbackMac = e.mac;

    if (!e.ipv4.empty()) {
      int score = 0;
      if (e.isUp) score += 200;
      if (e.isRunning) score += 40;
      if (!defRouteIface.empty() && e.name == defRouteIface) score += 120;
      if (!routeSrcIp.empty() && e.ipv4 == routeSrcIp) score += 60;
      if (!e.mac.empty()) score += 100;
      if (!e.isP2P) score += 60;
      else score -= 60;
      if (!isPosixVirtualIfaceName(e.name)) score += 50;
      else score -= 50;
      if (!isPosixCgnatIpv4(e.ipv4)) score += 40;
      else score -= 40;

      std::string loName = toLowerAscii(e.name);
      if (loName.rfind("eth", 0) == 0 || loName.rfind("enp", 0) == 0 ||
          loName.rfind("eno", 0) == 0 || loName.rfind("ens", 0) == 0 ||
          loName.rfind("em", 0) == 0 || loName == "en0" || loName == "en1") {
        score += 25;
      } else if (loName.rfind("en", 0) == 0 || loName.rfind("wl", 0) == 0) {
        score += 15;
      }

      if (score > bestScore) {
        bestScore = score;
        bestIp = e.ipv4;
        bestMac = e.mac;
      }
    }

    if (!first) out += ",";
    first = false;
    out += "{\"name\":\"" + jsonEscape(e.name) + "\","
           "\"mac\":\"" + jsonEscape(e.mac) + "\","
           "\"ipv4\":\"" + jsonEscape(e.ipv4) + "\"}";
  }
  outPrimaryIp = bestIp;
  outPrimaryMac = !bestMac.empty() ? bestMac : fallbackMac;
  out += "]";
  return out;
}

inline std::string collectPosixVolumesJson() {
  std::string out = "[";
  bool first = true;
  auto appendVol = [&](const std::string& mount, const std::string& fsName, uint64_t blocks, uint64_t bavail, uint64_t blkSz) {
    if (blocks == 0 || blkSz == 0) return;
    double totGb = std::round((static_cast<double>(blocks) * static_cast<double>(blkSz) / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
    double freeGb = std::round((static_cast<double>(bavail) * static_cast<double>(blkSz) / (1024.0 * 1024.0 * 1024.0)) * 100.0) / 100.0;
    uint64_t usedBlks = (blocks > bavail) ? (blocks - bavail) : 0ULL;
    double usedPct = std::round((static_cast<double>(usedBlks) / static_cast<double>(blocks)) * 1000.0) / 10.0;
    if (!first) out += ",";
    first = false;
    out += "{\"mount\":\"" + jsonEscape(mount) + "\","
           "\"label\":\"" + jsonEscape(mount) + "\","
           "\"filesystem\":\"" + jsonEscape(fsName) + "\","
           "\"totalGb\":" + fmtDoublePosix(totGb) + ","
           "\"freeGb\":" + fmtDoublePosix(freeGb) + ","
           "\"usedPct\":" + fmtDoublePosix(usedPct) + "}";
  };

#ifdef __APPLE__
  struct statfs* mnts = nullptr;
  int cnt = ::getmntinfo(&mnts, MNT_NOWAIT);
  for (int i = 0; i < cnt; ++i) {
    if ((mnts[i].f_flags & MNT_LOCAL) == 0) continue;
    std::string mp(mnts[i].f_mntonname);
    std::string fs(mnts[i].f_fstypename);
    if (fs == "devfs" || fs == "autofs") continue;
    if ((mnts[i].f_flags & MNT_DONTBROWSE) != 0 && mp != "/") continue;
    appendVol(mp, fs, mnts[i].f_blocks, mnts[i].f_bavail, mnts[i].f_bsize);
  }
#else
  std::ifstream mifs("/proc/mounts");
  std::string line;
  std::vector<std::string> seenMounts;
  while (std::getline(mifs, line)) {
    std::istringstream iss(line);
    std::string dev, mp, fs;
    if (!(iss >> dev >> mp >> fs)) continue;
    if (fs == "proc" || fs == "sysfs" || fs == "tmpfs" || fs == "devtmpfs" || fs == "devpts" ||
        fs == "cgroup" || fs == "cgroup2" || fs == "squashfs" || fs == "overlay" || fs == "debugfs" ||
        fs == "tracefs" || fs == "securityfs" || fs == "pstore" || fs == "bpf" || fs == "hugetlbfs" ||
        fs == "mqueue" || fs == "autofs" || fs == "fusectl" || fs == "configfs" || fs == "efivarfs" ||
        fs == "ramfs" || fs == "nsfs" || fs == "rpc_pipefs" || fs == "binfmt_misc") {
      continue;
    }
    if (dev.rfind("/dev/", 0) != 0 && fs != "zfs" && fs != "nfs" && fs != "nfs4" && fs != "cifs") continue;
    if (mp.rfind("/snap/", 0) == 0 || mp.rfind("/sys/", 0) == 0 || mp.rfind("/proc/", 0) == 0) continue;
    bool dup = false;
    for (const auto& s : seenMounts) if (s == mp) { dup = true; break; }
    if (dup) continue;
    seenMounts.push_back(mp);
    struct statvfs sfs{};
    if (::statvfs(mp.c_str(), &sfs) == 0 && sfs.f_blocks > 0) {
      uint64_t bsz = sfs.f_frsize ? sfs.f_frsize : sfs.f_bsize;
      appendVol(mp, fs, sfs.f_blocks, sfs.f_bavail, bsz);
    }
    if (seenMounts.size() >= 32) break;
  }
#endif
  out += "]";
  return out;
}

struct InstalledPackage {
  std::string name;
  std::string version;
  std::string sourceName;     // Debian/Ubuntu source package, Alpine origin (what OSV.dev indexes)
  std::string sourceVersion;  // Debian/Ubuntu source version, or RPM [epoch:]version-release
  InstalledPackage(std::string n, std::string v, std::string sn = "", std::string sv = "")
      : name(std::move(n)), version(std::move(v)), sourceName(std::move(sn)), sourceVersion(std::move(sv)) {}
};

static const size_t kMaxReportedPackages = 1500;

inline std::vector<InstalledPackage> collectInstalledSoftwareList(const std::string& family) {
  std::vector<InstalledPackage> items;
#ifdef __APPLE__
  (void)family;
  const char* appDirs[] = {"/Applications", "/System/Applications", nullptr};
  for (int i = 0; appDirs[i]; i++) {
    DIR* d = ::opendir(appDirs[i]);
    if (!d) continue;
    struct dirent* ent;
    while ((ent = ::readdir(d)) != nullptr && items.size() < 300) {
      std::string name = ent->d_name;
      if (name.size() > 4 && name.compare(name.size() - 4, 4, ".app") == 0) {
        items.emplace_back(name.substr(0, name.size() - 4), "installed");
      }
    }
    ::closedir(d);
  }
#else
  if (family == "alpine" || pathExists("/lib/apk/db/installed")) {
    // apk database: blank-line separated records with P: (name), V: (version), o: (origin/source)
    std::ifstream db("/lib/apk/db/installed");
    std::string line, p, v, o;
    auto flush = [&]() {
      if (!p.empty() && items.size() < kMaxReportedPackages) items.emplace_back(p, v, o, "");
      p.clear(); v.clear(); o.clear();
    };
    while (std::getline(db, line)) {
      if (line.empty()) { flush(); continue; }
      if (line.size() > 2 && line[1] == ':') {
        if (line[0] == 'P') p = line.substr(2);
        else if (line[0] == 'V') v = line.substr(2);
        else if (line[0] == 'o') o = line.substr(2);
      }
    }
    flush();
    if (!items.empty()) return items;
  }
  std::string out;
  if (family == "debian" && pathExists("/usr/bin/dpkg-query")) {
    out = runSimpleCmd("dpkg-query -W -f='${Package}\\t${Version}\\t${source:Package}\\t${source:Version}\\n' 2>/dev/null | head -n 1500");
  } else if (family == "rhel" && (pathExists("/usr/bin/rpm") || pathExists("/bin/rpm"))) {
    out = runSimpleCmd("rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t\\t%{EPOCH}\\n' 2>/dev/null | head -n 1500");
  } else if (family == "arch" && pathExists("/usr/bin/pacman")) {
    out = runSimpleCmd("pacman -Q 2>/dev/null | tr ' ' '\\t' | head -n 1500");
  }
  std::istringstream iss(out);
  std::string line;
  while (std::getline(iss, line) && items.size() < kMaxReportedPackages) {
    std::vector<std::string> cols;
    size_t start = 0;
    while (true) {
      size_t tab = line.find('\t', start);
      cols.push_back(trimStr(line.substr(start, tab == std::string::npos ? std::string::npos : tab - start)));
      if (tab == std::string::npos) break;
      start = tab + 1;
    }
    if (cols.size() < 2 || cols[0].empty()) continue;
    std::string srcName = cols.size() > 2 ? cols[2] : "";
    std::string srcVer = cols.size() > 3 ? cols[3] : "";
    if (family == "rhel") {
      // column 4 is %{EPOCH}; OSV matches on [epoch:]version-release
      std::string epoch = srcVer;
      srcVer = (epoch.empty() || epoch == "(none)" || epoch == "0") ? cols[1] : epoch + ":" + cols[1];
      srcName.clear();
    }
    items.emplace_back(cols[0], cols[1], srcName, srcVer);
  }
#endif
  return items;
}

inline std::string getChassisLabel(int ct) {
  switch (ct) {
    case 3: return "Desktop";
    case 4: return "Low Profile Desktop";
    case 5: return "Pizza Box";
    case 6: return "Mini Tower";
    case 7: return "Tower";
    case 8: return "Portable";
    case 9: return "Laptop";
    case 10: return "Notebook";
    case 11: return "Hand Held";
    case 14: return "Sub Notebook";
    case 15: return "Space-saving";
    case 17: return "Main Server Chassis";
    case 23: return "Rack Mount Chassis";
    case 28: return "Blade";
    case 30: return "Tablet";
    case 31: return "Convertible";
    case 32: return "Detachable";
    case 35: return "Mini PC";
    case 36: return "Stick PC";
    default: return ct == 0 ? "Unknown" : ("Chassis #" + std::to_string(ct));
  }
}

inline std::string collectTelemetryPayload(
    TelemetrySampler& sampler,
    const std::string& deviceId,
    bool includeFullInventory,
    bool headlessMode,
    bool forEnrollOnly = false) {
#ifdef VITRINE_HEADLESS_ONLY
  headlessMode = true;
#endif
  const CachedPosixHostInfo& hostInfo = getCachedPosixHostInfo(headlessMode);
  const std::string& hostname = hostInfo.hostname;
  const std::string& osType = hostInfo.osType;
  const std::string& osVer = hostInfo.osVer;
  const std::string& osBuild = hostInfo.osBuild;
  const std::string& arch = hostInfo.arch;
  const std::string& manufacturer = hostInfo.manufacturer;
  const std::string& model = hostInfo.model;
  const std::string& serialNum = hostInfo.serialNum;
  const std::string& biosVer = hostInfo.biosVer;
  const std::string& cpuModel = hostInfo.cpuModel;
  long cpuCores = hostInfo.cpuCores;
  double ramTotalGb = hostInfo.ramTotalGb;
  const std::string& distroFamily = hostInfo.distroFamily;
  bool hasBattery = hostInfo.hasBattery;
  bool isVm = hostInfo.isVm;
  bool isHvHost = hostInfo.isHvHost;
  const std::string& hvVendor = hostInfo.hvVendor;
  int chassisType = hostInfo.chassisType;
  const std::string& osProductType = hostInfo.osProductType;

  int cpuUsage = 10;
  int ramPct = 25;
  double ramUsedGb = 2.0;
  int diskPct = 25;
  double diskTotalGb = 64.0, diskFreeGb = 48.0;
  double netRxMbps = 0.0, netTxMbps = 0.0;
  int64_t uptimeSec = 0;

  struct statvfs stfs{};
  if (::statvfs("/", &stfs) == 0 && stfs.f_blocks > 0) {
    double blkSz = static_cast<double>(stfs.f_frsize ? stfs.f_frsize : stfs.f_bsize);
    uint64_t usedBlks = (stfs.f_blocks > stfs.f_bavail) ? (stfs.f_blocks - stfs.f_bavail) : 0ULL;
    diskTotalGb = (static_cast<double>(stfs.f_blocks) * blkSz) / (1024.0 * 1024.0 * 1024.0);
    diskFreeGb = (static_cast<double>(stfs.f_bavail) * blkSz) / (1024.0 * 1024.0 * 1024.0);
    double usedRatio = static_cast<double>(usedBlks) / static_cast<double>(stfs.f_blocks);
    diskPct = std::max(1, std::min(100, static_cast<int>(usedRatio * 100.0 + 0.5)));
  }

  std::string primaryIp, primaryMac;
  std::string adaptersJson = collectPosixNetworkAdaptersJson(primaryIp, primaryMac);
  std::string volumesJson = collectPosixVolumesJson();

  std::string loggedUser;
  bool screenLocked = false;
  bool atLoginScreen = false;
  bool isElevated = (::geteuid() == 0);
  std::string edrName;
  std::string edrStatus = "Unmonitored";
  bool encrypted = false;
  bool rebootReq = false;

#ifdef __APPLE__
  (void)sampler;
  double loads[1] = {0.0};
  if (::getloadavg(loads, 1) == 1) {
    cpuUsage = std::max(1, std::min(100, static_cast<int>((loads[0] / static_cast<double>(cpuCores)) * 100.0 + 0.5)));
  }
  struct timeval bt{};
  size_t btLen = sizeof(bt);
  if (::sysctlbyname("kern.boottime", &bt, &btLen, nullptr, 0) == 0 && bt.tv_sec > 0) {
    uptimeSec = std::max<int64_t>(0, static_cast<int64_t>(std::time(nullptr)) - bt.tv_sec);
  }
  std::string vmOut = runSimpleCmd("vm_stat 2>/dev/null");
  if (!vmOut.empty() && hostInfo.memBytes > 0) {
    uint64_t pageSize = 4096, availPages = 0;
    size_t psPos = vmOut.find("page size of ");
    if (psPos != std::string::npos) pageSize = std::strtoull(vmOut.c_str() + psPos + 13, nullptr, 10);
    if (pageSize == 0) pageSize = 4096;
    for (const char* k : {"Pages free:", "Pages speculative:", "Pages inactive:", "Pages purgeable:"}) {
      size_t kp = vmOut.find(k);
      if (kp != std::string::npos) availPages += std::strtoull(vmOut.c_str() + kp + std::strlen(k), nullptr, 10);
    }
    uint64_t availB = availPages * pageSize;
    uint64_t usedB = (hostInfo.memBytes > availB) ? (hostInfo.memBytes - availB) : 0;
    ramUsedGb = static_cast<double>(usedB) / (1024.0 * 1024.0 * 1024.0);
    ramPct = std::max(1, std::min(100, static_cast<int>((static_cast<double>(usedB) / static_cast<double>(hostInfo.memBytes)) * 100.0 + 0.5)));
  }
  encrypted = toLowerAscii(runSimpleCmd("fdesetup isactive 2>/dev/null")).find("true") != std::string::npos;
  // XProtect ships with every Mac and is not a managed EDR/AV product: report it as
  // built-in protection only, so it does not count as "EDR active" in posture/QBR figures.
  if (pathExists("/Library/Apple/System/Library/CoreServices/XProtect.bundle")) {
    edrName = "Apple XProtect";
    edrStatus = "Built-in only";
  }
  rebootReq = pathExists("/Library/Updates/ProductMetadata.plist") || pathExists("/var/db/.AppleUpgrade");
  if (!headlessMode) {
    loggedUser = trimStr(runSimpleCmd("stat -f %Su /dev/console 2>/dev/null"));
    if (loggedUser == "root" || loggedUser == "loginwindow" || loggedUser == "_windowserver") {
      if (loggedUser == "loginwindow") atLoginScreen = true;
      loggedUser.clear();
    }
    std::string lockRes = trimStr(runSimpleCmd("ioreg -n Root -d1 2>/dev/null | grep -i CGSSessionScreenIsLocked || true"));
    if (lockRes.find("Yes") != std::string::npos || lockRes.find("true") != std::string::npos) {
      screenLocked = true;
    }
  }
#else
  cpuUsage = sampler.readProcCpuPercent();
  auto netRates = sampler.readProcNetRates();
  netRxMbps = netRates.first;
  netTxMbps = netRates.second;

  {
    std::ifstream mifs("/proc/meminfo");
    std::string ln;
    uint64_t memTotalKb = 0, memAvailKb = 0, memFreeKb = 0;
    while (std::getline(mifs, ln)) {
      if (ln.rfind("MemTotal:", 0) == 0) memTotalKb = std::strtoull(ln.c_str() + 9, nullptr, 10);
      else if (ln.rfind("MemAvailable:", 0) == 0) memAvailKb = std::strtoull(ln.c_str() + 13, nullptr, 10);
      else if (ln.rfind("MemFree:", 0) == 0) memFreeKb = std::strtoull(ln.c_str() + 8, nullptr, 10);
    }
    if (memTotalKb > 0) {
      uint64_t avail = memAvailKb > 0 ? memAvailKb : memFreeKb;
      uint64_t usedKb = (memTotalKb > avail) ? (memTotalKb - avail) : 0;
      ramTotalGb = static_cast<double>(memTotalKb) / (1024.0 * 1024.0);
      ramUsedGb = static_cast<double>(usedKb) / (1024.0 * 1024.0);
      ramPct = std::max(1, std::min(100, static_cast<int>((static_cast<double>(usedKb) / static_cast<double>(memTotalKb)) * 100.0 + 0.5)));
    }
  }
  {
    std::string upStr = readTextFile("/proc/uptime");
    if (!upStr.empty()) uptimeSec = static_cast<int64_t>(std::strtod(upStr.c_str(), nullptr));
  }

  // Only real security agents count. AppArmor/SELinux are mandatory access control
  // frameworks present on most distros, not EDR/AV, so they are not reported here.
  static const std::pair<const char*, const char*> kEdrServices[] = {
      {"falcon-sensor", "CrowdStrike Falcon"},
      {"mdatp", "Microsoft Defender for Endpoint"},
      {"sentinelagent", "SentinelOne"},
      {"wazuh-agent", "Wazuh"},
      {"clamav-daemon", "ClamAV"}};
  for (const auto& svc : kEdrServices) {
    std::string rc = trimStr(runSimpleCmd(std::string("systemctl is-active ") + svc.first + " 2>/dev/null"));
    if (rc == "active") {
      edrName = svc.second;
      break;
    }
  }
  edrStatus = edrName.empty() ? "Unmonitored" : "Healthy";

  std::string ctab = readTextFile("/etc/crypttab");
  if (!ctab.empty()) {
    std::istringstream iss(ctab);
    std::string ln;
    while (std::getline(iss, ln)) {
      std::string t = trimStr(ln);
      if (!t.empty() && t[0] != '#') { encrypted = true; break; }
    }
  }
  rebootReq = pathExists("/var/run/reboot-required") || pathExists("/run/reboot-required");
  loggedUser = trimStr(runSimpleCmd(
    "(loginctl list-sessions --no-legend 2>/dev/null | awk '$3 != \"\" && $3 != \"gdm\" && $3 != \"lightdm\" && $3 != \"sddm\" {print $3}'; "
    "who 2>/dev/null | while read -r u _r; do case \"$u\" in [0-9]*) id -nu \"$u\" 2>/dev/null;; *) [ -n \"$u\" ] && printf '%s\\n' \"$u\";; esac; done) "
    "| awk 'NF && !seen[$0]++' | paste -sd ', ' -"));
  if (!headlessMode) {
    std::string lockCheck = trimStr(runSimpleCmd(
      "for s in $(loginctl list-sessions --no-legend 2>/dev/null | awk '{print $1}'); do "
      "  cls=''; locked=''; typ=''; st=''; "
      "  for kv in $(loginctl show-session \"$s\" -p Class -p LockedHint -p Type -p State 2>/dev/null); do "
      "    case \"$kv\" in "
      "      Class=*) cls=${kv#Class=};; LockedHint=*) locked=${kv#LockedHint=};; "
      "      Type=*) typ=${kv#Type=};; State=*) st=${kv#State=};; "
      "    esac; "
      "  done; "
      "  if { [ \"$typ\" = 'x11' ] || [ \"$typ\" = 'wayland' ]; } && [ \"$st\" = 'active' ]; then "
      "    [ \"$cls\" = 'greeter' ] && echo GREETER; "
      "    [ \"$cls\" = 'user' ] && [ \"$locked\" = 'yes' ] && echo LOCKED; "
      "  fi; "
      "done"));
    if (lockCheck.find("LOCKED") != std::string::npos) {
      screenLocked = true;
    }
    if (loggedUser.empty() && lockCheck.find("GREETER") != std::string::npos) {
      atLoginScreen = true;
    }
  }
#endif

  std::string variantTag = headlessMode ? "posix-headless" :
#ifdef __APPLE__
    "macos-native";
#else
    "posix-desktop";
#endif

  char rTot[32], rUse[32], dTot[32], dFree[32], nRx[32], nTx[32];
  std::snprintf(rTot, sizeof(rTot), "%.2f", ramTotalGb);
  std::snprintf(rUse, sizeof(rUse), "%.2f", ramUsedGb);
  std::snprintf(dTot, sizeof(dTot), "%.2f", diskTotalGb);
  std::snprintf(dFree, sizeof(dFree), "%.2f", diskFreeGb);
  std::snprintf(nRx, sizeof(nRx), "%.3f", netRxMbps);
  std::snprintf(nTx, sizeof(nTx), "%.3f", netTxMbps);

  std::ostringstream js;
  js << "{";
  if (!forEnrollOnly && !deviceId.empty()) js << "\"deviceId\":\"" << jsonEscape(deviceId) << "\",";
  if (!forEnrollOnly) {
    js << "\"hostname\":\"" << jsonEscape(hostname) << "\","
       << "\"osType\":\"" << jsonEscape(osType) << "\","
       << "\"companionVersion\":\"3.6.0-posix\","
       << "\"protocolVersion\":2,"
       << "\"agentVariant\":\"" << jsonEscape(variantTag) << "\",";
  } else {
    js << "\"agentVariant\":\"" << jsonEscape(variantTag) << "\",";
  }
  if (!hostInfo.osReleaseId.empty()) {
    js << "\"osRelease\":{\"id\":\"" << jsonEscape(hostInfo.osReleaseId) << "\",\"versionId\":\""
       << jsonEscape(hostInfo.osReleaseVersionId) << "\"},";
  }
  js << "\"osVersion\":\"" << jsonEscape(osVer) << "\","
     << "\"osBuild\":\"" << jsonEscape(osBuild) << "\","
     << "\"ipAddress\":\"" << jsonEscape(primaryIp) << "\","
     << "\"macAddress\":\"" << jsonEscape(primaryMac) << "\","
     << "\"manufacturer\":\"" << jsonEscape(manufacturer) << "\","
     << "\"model\":\"" << jsonEscape(model) << "\","
     << "\"serialNumber\":\"" << jsonEscape(serialNum) << "\","
     << "\"biosVersion\":\"" << jsonEscape(biosVer) << "\","
     << "\"cpuModel\":\"" << jsonEscape(cpuModel) << "\","
     << "\"cpuCores\":" << cpuCores << ","
     << "\"ramTotalGb\":" << rTot << ","
     << "\"diskTotalGb\":" << dTot << ","
     << "\"diskFreeGb\":" << dFree << ",";

  if (!forEnrollOnly) {
    js << "\"cpuUsage\":" << cpuUsage << ","
       << "\"ramUsage\":" << ramPct << ","
       << "\"ramUsedGb\":" << rUse << ","
       << "\"diskUsage\":" << diskPct << ","
       << "\"netRxMbps\":" << nRx << ","
       << "\"netTxMbps\":" << nTx << ","
       << "\"uptimeSeconds\":" << uptimeSec << ","
       << "\"loggedInUser\":\"" << jsonEscape(loggedUser) << "\","
       << "\"screenLocked\":" << (screenLocked ? "true" : "false") << ","
       << "\"atLoginScreen\":" << (atLoginScreen ? "true" : "false") << ","
       << "\"isElevated\":" << (isElevated ? "true" : "false") << ","
       << "\"edrStatus\":\"" << jsonEscape(edrStatus) << "\","
       << "\"edrName\":\"" << jsonEscape(edrName) << "\","
       << "\"avStatus\":\"" << jsonEscape(edrStatus) << "\","
       << "\"bitlockerEncrypted\":" << (encrypted ? "true" : "false") << ","
       << "\"bitlockerStatus\":\"" << (encrypted ? (distroFamily == "macos" ? "Encrypted" : "LUKS Encrypted") : "Unencrypted") << "\","
       << "\"rebootPending\":" << (rebootReq ? "true" : "false") << ","
       << "\"rebootRequired\":" << (rebootReq ? "true" : "false") << ",";
  }

  js << "\"hardwareDetails\":{"
     << "\"system\":{"
     << "\"manufacturer\":\"" << jsonEscape(manufacturer) << "\","
     << "\"model\":\"" << jsonEscape(model) << "\","
     << "\"serialNumber\":\"" << jsonEscape(serialNum) << "\","
     << "\"biosVersion\":\"" << jsonEscape(biosVer) << "\","
     << "\"chassisType\":" << chassisType << ","
     << "\"chassisLabel\":\"" << jsonEscape(getChassisLabel(chassisType)) << "\","
     << "\"hasBattery\":" << (hasBattery ? "true" : "false") << ","
     << "\"isVirtualMachine\":" << (isVm ? "true" : "false") << ","
     << "\"isHypervisorHost\":" << (isHvHost ? "true" : "false") << ","
     << "\"hypervisorVendor\":\"" << jsonEscape(hvVendor) << "\","
     << "\"osProductType\":\"" << jsonEscape(osProductType) << "\","
     << "\"distroFamily\":\"" << jsonEscape(distroFamily) << "\""
     << "},"
     << "\"os\":{"
     << "\"caption\":\"" << jsonEscape(osVer) << "\","
     << "\"version\":\"" << jsonEscape(osBuild) << "\","
     << "\"architecture\":\"" << jsonEscape(arch) << "\","
     << "\"uptimeSeconds\":" << uptimeSec << ","
     << "\"loggedInUser\":\"" << jsonEscape(loggedUser) << "\""
     << "},"
     << "\"cpu\":{"
     << "\"model\":\"" << jsonEscape(cpuModel) << "\","
     << "\"cores\":" << cpuCores << ","
     << "\"threads\":" << cpuCores
     << "},"
     << "\"memory\":{\"totalGb\":" << rTot << ",\"usedGb\":" << rUse << "},"
     << "\"storage\":{\"totalGb\":" << dTot << ",\"freeGb\":" << dFree << ","
     << "\"encryptionStatus\":\"" << (encrypted ? (distroFamily == "macos" ? "Encrypted" : "LUKS Encrypted") : "Unencrypted") << "\","
     << "\"volumes\":" << volumesJson << "},"
     << "\"network\":{\"primaryIp\":\"" << jsonEscape(primaryIp) << "\","
     << "\"primaryMac\":\"" << jsonEscape(primaryMac) << "\","
     << "\"netRxMbps\":" << nRx << ","
     << "\"netTxMbps\":" << nTx << ","
     << "\"adapters\":" << adaptersJson << "}"
     << "}";

  if (!forEnrollOnly && includeFullInventory) {
    auto sw = collectInstalledSoftwareList(distroFamily);
    js << ",\"installedSoftware\":[";
    for (size_t i = 0; i < sw.size(); i++) {
      if (i > 0) js << ",";
      js << "{\"name\":\"" << jsonEscape(sw[i].name) << "\",\"version\":\"" << jsonEscape(sw[i].version) << "\"";
      if (!sw[i].sourceName.empty()) js << ",\"sourceName\":\"" << jsonEscape(sw[i].sourceName) << "\"";
      if (!sw[i].sourceVersion.empty()) js << ",\"sourceVersion\":\"" << jsonEscape(sw[i].sourceVersion) << "\"";
      js << "}";
    }
    js << "]";
  }

  js << "}";
  return js.str();
}

}  // namespace vitrine_posix


import ApplicationServices
import Cocoa
import CoreGraphics
import CoreImage
import CoreMedia
import Darwin
import Foundation
import ImageIO
import ScreenCaptureKit

func safeHttpUrl(_ raw: String?) -> URL? {
  guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
        !trimmed.isEmpty,
        let url = URL(string: trimmed),
        let scheme = url.scheme?.lowercased(),
        (scheme == "http" || scheme == "https"),
        let host = url.host,
        !host.isEmpty else {
    return nil
  }
  return url
}

func openSafeHttpUrl(_ raw: String?) {
  guard let url = safeHttpUrl(raw) else { return }
  NSWorkspace.shared.open(url)
}

func resolveConfiguredAppearance(_ mode: String?) -> NSAppearance? {
  let m = (mode ?? "").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
  if m == "dark" { return NSAppearance(named: .darkAqua) }
  if m == "light" { return NSAppearance(named: .aqua) }
  return nil
}

func parseHexColor(_ raw: String?) -> NSColor? {
  guard var s = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { return nil }
  if s.hasPrefix("#") { s.removeFirst() }
  guard s.count == 6, let rgb = UInt64(s, radix: 16) else { return nil }
  let r = CGFloat((rgb >> 16) & 0xFF) / 255.0
  let g = CGFloat((rgb >> 8) & 0xFF) / 255.0
  let b = CGFloat(rgb & 0xFF) / 255.0
  return NSColor(srgbRed: r, green: g, blue: b, alpha: 1.0)
}

func collectPrimaryIpv4Address() -> String? {
  var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
  guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return nil }
  defer { freeifaddrs(ifaddrPtr) }

  var preferred: [String] = []
  var fallback: [String] = []
  var cursor: UnsafeMutablePointer<ifaddrs>? = first
  while let cur = cursor {
    defer { cursor = cur.pointee.ifa_next }
    let flags = Int32(cur.pointee.ifa_flags)
    if (flags & IFF_UP) == 0 || (flags & IFF_LOOPBACK) != 0 { continue }
    guard let sa = cur.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET) else { continue }
    var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
    let rc = getnameinfo(sa, socklen_t(sa.pointee.sa_len), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST)
    guard rc == 0 else { continue }
    let ip = String(cString: hostBuf)
    if ip.isEmpty || ip.hasPrefix("127.") || ip.hasPrefix("169.254.") { continue }
    let name = String(cString: cur.pointee.ifa_name)
    if name.hasPrefix("en") {
      preferred.append(ip)
    } else {
      fallback.append(ip)
    }
  }
  return preferred.first ?? fallback.first
}

final class ThemeAwareEffectView: NSVisualEffectView {
  override func viewDidChangeEffectiveAppearance() {
    super.viewDidChangeEffectiveAppearance()
    updateDynamicBorder()
  }

  override func viewDidMoveToWindow() {
    super.viewDidMoveToWindow()
    updateDynamicBorder()
  }

  func updateDynamicBorder() {
    effectiveAppearance.performAsCurrentDrawingAppearance {
      self.layer?.borderColor = NSColor.separatorColor.cgColor
    }
  }
}

func sanitizeAsciiReqId(_ raw: String) -> String {
  let mapped = raw.map { c -> Character in
    if c.isASCII && (c.isLetter || c.isNumber || c == "_" || c == "-") {
      return c
    }
    return "_"
  }
  let s = String(mapped.prefix(64))
  return s.isEmpty ? "req" : s
}

struct TrayMenuConfigItem: Codable {
  let id: String?
  let label: String
  let action: String
  let target: String?
  let enabled: Bool?

  enum CodingKeys: String, CodingKey {
    case id, label, action, type, target, enabled
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    id = try c.decodeIfPresent(String.self, forKey: .id)
    label = (try c.decodeIfPresent(String.self, forKey: .label)) ?? ""
    let act = try c.decodeIfPresent(String.self, forKey: .action)
    let typ = try c.decodeIfPresent(String.self, forKey: .type)
    action = act ?? typ ?? "open_url"
    target = try c.decodeIfPresent(String.self, forKey: .target)
    enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled)
  }

  func encode(to encoder: Encoder) throws {
    var c = encoder.container(keyedBy: CodingKeys.self)
    try c.encodeIfPresent(id, forKey: .id)
    try c.encode(label, forKey: .label)
    try c.encode(action, forKey: .action)
    try c.encodeIfPresent(target, forKey: .target)
    try c.encodeIfPresent(enabled, forKey: .enabled)
  }
}

struct TrayConfig: Codable {
  let brandName: String?
  let iconUrl: String?
  let enabled: Bool?
  let themeMode: String?
  let trayTooltip: String?
  let supportUrl: String?
  let supportPhone: String?
  let supportEmail: String?
  let menuItems: [TrayMenuConfigItem]?

  enum CodingKeys: String, CodingKey {
    case brandName, BrandName
    case iconUrl, IconUrl
    case enabled, TrayEnabled
    case themeMode, ThemeMode, trayThemeMode
    case trayTooltip, tooltip, Tooltip
    case supportUrl, SupportUrl
    case supportPhone, SupportPhone
    case supportEmail, SupportEmail
    case menuItems, MenuItems
  }

  init(from decoder: Decoder) throws {
    let c = try decoder.container(keyedBy: CodingKeys.self)
    brandName = try c.decodeIfPresent(String.self, forKey: .brandName)
      ?? c.decodeIfPresent(String.self, forKey: .BrandName)
    iconUrl = try c.decodeIfPresent(String.self, forKey: .iconUrl)
      ?? c.decodeIfPresent(String.self, forKey: .IconUrl)
    enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled)
      ?? c.decodeIfPresent(Bool.self, forKey: .TrayEnabled)
    themeMode = try c.decodeIfPresent(String.self, forKey: .themeMode)
      ?? c.decodeIfPresent(String.self, forKey: .ThemeMode)
      ?? c.decodeIfPresent(String.self, forKey: .trayThemeMode)
    trayTooltip = try c.decodeIfPresent(String.self, forKey: .trayTooltip)
      ?? c.decodeIfPresent(String.self, forKey: .tooltip)
      ?? c.decodeIfPresent(String.self, forKey: .Tooltip)
    supportUrl = try c.decodeIfPresent(String.self, forKey: .supportUrl)
      ?? c.decodeIfPresent(String.self, forKey: .SupportUrl)
    supportPhone = try c.decodeIfPresent(String.self, forKey: .supportPhone)
      ?? c.decodeIfPresent(String.self, forKey: .SupportPhone)
    supportEmail = try c.decodeIfPresent(String.self, forKey: .supportEmail)
      ?? c.decodeIfPresent(String.self, forKey: .SupportEmail)
    menuItems = try c.decodeIfPresent([TrayMenuConfigItem].self, forKey: .menuItems)
      ?? c.decodeIfPresent([TrayMenuConfigItem].self, forKey: .MenuItems)
  }

  func encode(to encoder: Encoder) throws {
    var c = encoder.container(keyedBy: CodingKeys.self)
    try c.encodeIfPresent(brandName, forKey: .brandName)
    try c.encodeIfPresent(iconUrl, forKey: .iconUrl)
    try c.encodeIfPresent(enabled, forKey: .enabled)
    try c.encodeIfPresent(themeMode, forKey: .themeMode)
    try c.encodeIfPresent(trayTooltip, forKey: .trayTooltip)
    try c.encodeIfPresent(supportUrl, forKey: .supportUrl)
    try c.encodeIfPresent(supportPhone, forKey: .supportPhone)
    try c.encodeIfPresent(supportEmail, forKey: .supportEmail)
    try c.encodeIfPresent(menuItems, forKey: .menuItems)
  }
}

struct AgentStatusInfo: Codable {
  let connected: Bool?
  let online: Bool?
  let lastSeenEpoch: Int64?
  let lastCheckinEpoch: Int64?
  let lastOkEpoch: Int64?
  let transport: String?

  var isOnline: Bool {
    return connected ?? online ?? false
  }
}

struct BannerNoticePayload: Codable {
  let id: String?
  let type: String?
  let noticeId: String?
  let bannerType: String?
  let title: String?
  let message: String?
  let body: String?
  let countdownSec: Int?
  let openUrlTarget: String?
  let allowSnooze: Bool?
  let snoozeMinutes: [Int]?
  let snoozeIntervalsMin: [Int]?
  let primaryButtonLabel: String?
  let accentColor: String?
  let nonce: String?
}

struct ConsentRequestPayload {
  let requestId: String
  let requestedBy: String
  let reason: String
  let timeoutSec: Int
  let timeoutAction: String
}

// MARK: - Native ScreenCaptureKit Pipe Streamer (--capture-stream)

@available(macOS 12.3, *)
final class ScreenCaptureStreamHandler: NSObject, SCStreamOutput, SCStreamDelegate {
  private let writeQueue = DispatchQueue(label: "com.vitrine.rmm.screencapture.io")
  private let ctlQueue = DispatchQueue(label: "com.vitrine.rmm.screencapture.ctl")
  private let outputFd: Int32
  private let onStopped: (() -> Void)?
  private let stopLock = NSLock()
  private var stopped = false
  private var stream: SCStream?
  private var configuredFps: Int = 12
  private var configuredMaxWidth: Int = 1920
  private var configuredQuality: Double = 0.75
  private var selectedMonitorIndex: Int = -1
  private var availableDisplays: [SCDisplay] = []
  private var activeDisplayId: CGDirectDisplayID = CGMainDisplayID()
  private var hasDeliveredValidScFrame = false
  private var blackFrameCount = 0
  private var fallbackStarted = false
  private var mouseButtonsMask: UInt32 = 0

  init(outputFd: Int32 = STDOUT_FILENO, onStopped: (() -> Void)? = nil) {
    self.outputFd = outputFd
    self.onStopped = onStopped
    super.init()
  }

  private func isStoppedNow() -> Bool {
    stopLock.lock()
    let s = stopped
    stopLock.unlock()
    return s
  }

  private func handleFailure(code: Int32) {
    stop()
    if outputFd == STDOUT_FILENO {
      exit(code)
    }
  }

  func stop() {
    stopLock.lock()
    if stopped {
      stopLock.unlock()
      return
    }
    stopped = true
    let sc = self.stream
    self.stream = nil
    let fd = self.outputFd
    let cb = self.onStopped
    stopLock.unlock()
    sc?.stopCapture { _ in }
    if fd != STDOUT_FILENO && fd >= 0 {
      Darwin.close(fd)
    }
    if let cb = cb {
      DispatchQueue.main.async { cb() }
    }
  }

  private static func sortScDisplays(_ displays: [SCDisplay]) -> [SCDisplay] {
    return displays.sorted { a, b in
      let aMain = CGDisplayIsMain(a.displayID) != 0
      let bMain = CGDisplayIsMain(b.displayID) != 0
      if aMain != bMain { return aMain && !bMain }
      let ab = CGDisplayBounds(a.displayID)
      let bb = CGDisplayBounds(b.displayID)
      if ab.origin.x != bb.origin.x { return ab.origin.x < bb.origin.x }
      if ab.origin.y != bb.origin.y { return ab.origin.y < bb.origin.y }
      return a.displayID < b.displayID
    }
  }

  private static func sortCgDisplayIds() -> [CGDirectDisplayID] {
    var ids = [CGDirectDisplayID](repeating: 0, count: 16)
    var count: UInt32 = 0
    guard CGGetActiveDisplayList(16, &ids, &count) == .success, count > 0 else {
      return [CGMainDisplayID()]
    }
    return ids.prefix(Int(count)).sorted { a, b in
      let aMain = CGDisplayIsMain(a) != 0
      let bMain = CGDisplayIsMain(b) != 0
      if aMain != bMain { return aMain && !bMain }
      let ab = CGDisplayBounds(a)
      let bb = CGDisplayBounds(b)
      if ab.origin.x != bb.origin.x { return ab.origin.x < bb.origin.x }
      if ab.origin.y != bb.origin.y { return ab.origin.y < bb.origin.y }
      return a < b
    }
  }

  func applyControl(fps: Int?, maxWidth: Int?, quality: Int?, monitorIndex: Int?) {
    stopLock.lock()
    if stopped {
      stopLock.unlock()
      return
    }
    if let f = fps { configuredFps = max(2, min(24, f)) }
    if let mw = maxWidth { configuredMaxWidth = max(640, min(3840, mw)) }
    if let q = quality { configuredQuality = Double(max(30, min(95, q))) / 100.0 }
    var monitorChanged = false
    if let mi = monitorIndex {
      let norm = max(-1, min(32, mi))
      if norm != selectedMonitorIndex {
        selectedMonitorIndex = norm
        monitorChanged = true
      }
    }
    let curFps = configuredFps
    let curMw = configuredMaxWidth
    let curMon = selectedMonitorIndex
    let sc = stream
    let displays = availableDisplays
    var chosenDisplay: SCDisplay?
    if !displays.isEmpty {
      let idx = (curMon >= 0 && curMon < displays.count) ? curMon : 0
      chosenDisplay = displays[idx]
      activeDisplayId = chosenDisplay!.displayID
    } else {
      let cgIds = Self.sortCgDisplayIds()
      let idx = (curMon >= 0 && curMon < cgIds.count) ? curMon : 0
      activeDisplayId = cgIds[idx]
    }
    stopLock.unlock()

    guard let streamRef = sc else { return }
    let srcW = max(64, Int(chosenDisplay?.width ?? 1920))
    let srcH = max(64, Int(chosenDisplay?.height ?? 1080))
    var outW = min(srcW, max(640, min(3840, curMw)))
    var outH = max(64, (srcH * outW) / srcW)
    outW = (outW + 1) & ~1
    outH = (outH + 1) & ~1

    let cfg = SCStreamConfiguration()
    cfg.width = outW
    cfg.height = outH
    cfg.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(max(2, min(24, curFps))))
    cfg.queueDepth = 3
    cfg.pixelFormat = kCVPixelFormatType_32BGRA
    cfg.showsCursor = true
    streamRef.updateConfiguration(cfg) { _ in }

    if monitorChanged, let targetDisp = chosenDisplay {
      let filter = SCContentFilter(display: targetDisp, excludingWindows: [])
      streamRef.updateContentFilter(filter) { _ in }
    }
  }

  private func startSocketControlReader() {
    guard outputFd != STDOUT_FILENO, outputFd >= 0 else { return }
    let fd = outputFd
    ctlQueue.async { [weak self] in
      guard let self = self else { return }
      var lineBuf = Data()
      var readBuf = [UInt8](repeating: 0, count: 4096)
      while !self.isStoppedNow() {
        var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        let pr = Darwin.poll(&pfd, 1, 200)
        if pr < 0 {
          if errno == EINTR { continue }
          break
        }
        if pr == 0 { continue }
        if (pfd.revents & Int16(POLLNVAL | POLLERR)) != 0 { break }
        if (pfd.revents & Int16(POLLIN)) != 0 {
          let n = Darwin.read(fd, &readBuf, readBuf.count)
          if n <= 0 {
            if n < 0 && errno == EINTR { continue }
            self.stop()
            break
          }
          lineBuf.append(readBuf, count: n)
          while let nl = lineBuf.firstIndex(of: 0x0A) {
            let lineData = lineBuf.subdata(in: 0..<nl)
            lineBuf.removeSubrange(0...nl)
            if let obj = (try? JSONSerialization.jsonObject(with: lineData)) as? [String: Any],
               let typ = obj["type"] as? String {
              if typ == "set_quality" || typ == "select_monitor" {
                self.applyControl(
                  fps: obj["fps"] as? Int,
                  maxWidth: obj["maxWidth"] as? Int,
                  quality: obj["quality"] as? Int,
                  monitorIndex: obj["monitorIndex"] as? Int
                )
              } else if typ == "input" {
                self.handleInjectInput(obj)
              }
            }
          }
        } else if (pfd.revents & Int16(POLLHUP)) != 0 {
          self.stop()
          break
        }
      }
    }
  }

  private static func mapDomKeyToCgKey(_ key: String) -> CGKeyCode? {
    switch key {
    case "Enter": return 0x24
    case "Tab": return 0x30
    case " ": return 0x31
    case "Backspace": return 0x33
    case "Escape": return 0x35
    case "Delete": return 0x75
    case "Insert": return 0x72
    case "Home": return 0x73
    case "End": return 0x77
    case "PageUp": return 0x74
    case "PageDown": return 0x79
    case "CapsLock": return 0x39
    case "PrintScreen": return 0x69
    case "ArrowLeft": return 0x7B
    case "ArrowRight": return 0x7C
    case "ArrowDown": return 0x7D
    case "ArrowUp": return 0x7E
    case "Shift": return 0x38
    case "Control": return 0x3B
    case "Alt": return 0x3A
    case "Meta", "Super", "Super_L": return 0x37
    case "F1": return 0x7A
    case "F2": return 0x78
    case "F3": return 0x63
    case "F4": return 0x76
    case "F5": return 0x60
    case "F6": return 0x61
    case "F7": return 0x62
    case "F8": return 0x64
    case "F9": return 0x65
    case "F10": return 0x6D
    case "F11": return 0x67
    case "F12": return 0x6F
    default: break
    }
    guard key.count == 1, let ch = key.lowercased().first else { return nil }
    let alphaNum: [Character: CGKeyCode] = [
      "a": 0x00, "s": 0x01, "d": 0x02, "f": 0x03, "h": 0x04, "g": 0x05, "z": 0x06, "x": 0x07,
      "c": 0x08, "v": 0x09, "b": 0x0B, "q": 0x0C, "w": 0x0D, "e": 0x0E, "r": 0x0F, "y": 0x10,
      "t": 0x11, "1": 0x12, "2": 0x13, "3": 0x14, "4": 0x15, "6": 0x16, "5": 0x17, "9": 0x19,
      "7": 0x1A, "8": 0x1C, "0": 0x1D, "o": 0x1F, "u": 0x20, "i": 0x22, "p": 0x23, "l": 0x25,
      "j": 0x26, "k": 0x28, "n": 0x2D, "m": 0x2E, "-": 0x1B, "=": 0x18, "[": 0x21, "]": 0x1E,
      "\\": 0x2A, ";": 0x29, "'": 0x27, ",": 0x2B, ".": 0x2F, "/": 0x2C, "`": 0x32
    ]
    return alphaNum[ch]
  }

  private static func postKeyCombo(_ kc: CGKeyCode, flags: CGEventFlags = []) {
    if let kd = CGEvent(keyboardEventSource: nil, virtualKey: kc, keyDown: true) {
      if !flags.isEmpty { kd.flags = flags }
      kd.post(tap: .cghidEventTap)
    }
    if let ku = CGEvent(keyboardEventSource: nil, virtualKey: kc, keyDown: false) {
      if !flags.isEmpty { ku.flags = flags }
      ku.post(tap: .cghidEventTap)
    }
  }

  private func handleInjectInput(_ obj: [String: Any]) {
    let kind = (obj["kind"] as? String) ?? ""
    if kind == "clipboard", let clip = obj["text"] as? String, !clip.isEmpty {
      DispatchQueue.main.async {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(clip, forType: .string)
      }
      return
    }
    if kind == "text_input", let txt = obj["text"] as? String, !txt.isEmpty {
      let postUtf16Chunk: (String) -> Void = { chunk in
        guard !chunk.isEmpty else { return }
        let units = Array(chunk.utf16)
        var off = 0
        while off < units.count {
          let take = min(16, units.count - off)
          let slice = Array(units[off..<(off + take)])
          slice.withUnsafeBufferPointer { buf in
            if let kd = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true), let base = buf.baseAddress {
              kd.keyboardSetUnicodeString(stringLength: slice.count, unicodeString: base)
              kd.post(tap: .cghidEventTap)
            }
            if let ku = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false), let base = buf.baseAddress {
              ku.keyboardSetUnicodeString(stringLength: slice.count, unicodeString: base)
              ku.post(tap: .cghidEventTap)
            }
          }
          off += take
        }
      }
      var cur = ""
      var skipNextLf = false
      for ch in txt {
        if skipNextLf && ch == "\n" {
          skipNextLf = false
          continue
        }
        skipNextLf = false
        if ch == "\r" || ch == "\n" {
          postUtf16Chunk(cur)
          cur = ""
          Self.postKeyCombo(0x24)
          if ch == "\r" { skipNextLf = true }
        } else if ch == "\t" {
          postUtf16Chunk(cur)
          cur = ""
          Self.postKeyCombo(0x30)
        } else {
          cur.append(ch)
        }
      }
      postUtf16Chunk(cur)
      return
    }
    if kind == "send_combo", let combo = obj["text"] as? String {
      switch combo {
      case "ctrl_alt_del", "ctrl_shift_esc": Self.postKeyCombo(0x35, flags: [.maskCommand, .maskAlternate])
      case "win": Self.postKeyCombo(0x31, flags: [.maskCommand])
      case "alt_tab": Self.postKeyCombo(0x30, flags: [.maskCommand])
      case "alt_f4": Self.postKeyCombo(0x0C, flags: [.maskCommand])
      case "printscreen": Self.postKeyCombo(0x69)
      case "win_l": Self.postKeyCombo(0x0C, flags: [.maskControl, .maskCommand])
      default: break
      }
      return
    }

    var modFlags: CGEventFlags = []
    if (obj["ctrl"] as? Bool) == true { modFlags.insert(.maskControl) }
    if (obj["shift"] as? Bool) == true { modFlags.insert(.maskShift) }
    if (obj["alt"] as? Bool) == true { modFlags.insert(.maskAlternate) }
    if (obj["meta"] as? Bool) == true { modFlags.insert(.maskCommand) }

    stopLock.lock()
    let dispId = self.activeDisplayId
    stopLock.unlock()
    let bounds = CGDisplayBounds(dispId)
    let dispW = max(1.0, Double(bounds.size.width))
    let dispH = max(1.0, Double(bounds.size.height))
    let fbW = max(1.0, Double((obj["fbW"] as? Int) ?? Int(dispW)))
    let fbH = max(1.0, Double((obj["fbH"] as? Int) ?? Int(dispH)))
    let evX = Double((obj["x"] as? Int) ?? 0)
    let evY = Double((obj["y"] as? Int) ?? 0)
    let px = max(Double(bounds.origin.x), min(Double(bounds.origin.x) + dispW - 1.0, Double(bounds.origin.x) + (evX * dispW) / fbW))
    let py = max(Double(bounds.origin.y), min(Double(bounds.origin.y) + dispH - 1.0, Double(bounds.origin.y) + (evY * dispH) / fbH))
    let pt = CGPoint(x: px, y: py)

    if kind == "mouse_move" {
      let et: CGEventType
      let btn: CGMouseButton
      if (mouseButtonsMask & 1) != 0 { et = .leftMouseDragged; btn = .left }
      else if (mouseButtonsMask & 2) != 0 { et = .rightMouseDragged; btn = .right }
      else if (mouseButtonsMask & 4) != 0 { et = .otherMouseDragged; btn = .center }
      else { et = .mouseMoved; btn = .left }
      if let cev = CGEvent(mouseEventSource: nil, mouseType: et, mouseCursorPosition: pt, mouseButton: btn) {
        if !modFlags.isEmpty { cev.flags = modFlags }
        cev.post(tap: .cghidEventTap)
      }
    } else if kind == "mouse_down" || kind == "mouse_up" {
      let down = (kind == "mouse_down")
      let bname = (obj["button"] as? String) ?? "left"
      let btn: CGMouseButton
      let et: CGEventType
      let bit: UInt32
      if bname == "right" {
        btn = .right; et = down ? .rightMouseDown : .rightMouseUp; bit = 2
      } else if bname == "middle" {
        btn = .center; et = down ? .otherMouseDown : .otherMouseUp; bit = 4
      } else {
        btn = .left; et = down ? .leftMouseDown : .leftMouseUp; bit = 1
      }
      if down { mouseButtonsMask |= bit } else { mouseButtonsMask &= ~bit }
      if let cev = CGEvent(mouseEventSource: nil, mouseType: et, mouseCursorPosition: pt, mouseButton: btn) {
        if !modFlags.isEmpty { cev.flags = modFlags }
        cev.post(tap: .cghidEventTap)
      }
    } else if kind == "mouse_wheel" {
      let dy = (obj["deltaY"] as? Int) ?? 0
      let delta: Int32 = (dy < 0) ? 4 : -4
      if let cev = CGEvent(scrollWheelEvent2Source: nil, units: .line, wheelCount: 1, wheel1: delta, wheel2: 0, wheel3: 0) {
        if !modFlags.isEmpty { cev.flags = modFlags }
        cev.post(tap: .cghidEventTap)
      }
    } else if kind == "key_down" || kind == "key_up" {
      let down = (kind == "key_down")
      let keyStr = (obj["key"] as? String) ?? ""
      if let kc = Self.mapDomKeyToCgKey(keyStr) {
        if let kev = CGEvent(keyboardEventSource: nil, virtualKey: kc, keyDown: down) {
          if !modFlags.isEmpty { kev.flags = modFlags }
          kev.post(tap: .cghidEventTap)
        }
      } else if keyStr.count == 1 {
        let units = Array(keyStr.utf16)
        let take = min(16, units.count)
        let slice = Array(units.prefix(take))
        slice.withUnsafeBufferPointer { buf in
          if let kev = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: down), let base = buf.baseAddress {
            if !modFlags.isEmpty { kev.flags = modFlags }
            kev.keyboardSetUnicodeString(stringLength: slice.count, unicodeString: base)
            kev.post(tap: .cghidEventTap)
          }
        }
      }
    }
  }

  private func writeAllFd(_ fd: Int32, data: Data) -> Bool {
    return data.withUnsafeBytes { rawBuf -> Bool in
      guard let base = rawBuf.baseAddress else { return true }
      var offset = 0
      while offset < data.count {
        let n = Darwin.write(fd, base.advanced(by: offset), data.count - offset)
        if n > 0 {
          offset += n
        } else if n < 0 && errno == EINTR {
          continue
        } else {
          return false
        }
      }
      return true
    }
  }

  private func sendCgImagePacket(_ image: CGImage, maxWidth: Int, quality: Double) -> Bool {
    guard let jpeg = encodeCgImageToJpeg(image, maxWidth: maxWidth, quality: quality) else { return true }
    var beLen = UInt32(jpeg.count).bigEndian
    var packet = Data(bytes: &beLen, count: 4)
    packet.append(jpeg)
    return writeAllFd(outputFd, data: packet)
  }

  private func encodeCgImageToJpeg(_ image: CGImage, maxWidth: Int, quality: Double) -> Data? {
    let srcW = image.width
    let srcH = image.height
    guard srcW > 0, srcH > 0 else { return nil }
    let clampedMax = max(640, min(3840, maxWidth))
    var outW = min(srcW, clampedMax)
    var outH = max(64, (srcH * outW) / srcW)
    outW = (outW + 1) & ~1
    outH = (outH + 1) & ~1

    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bmpInfo = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.noneSkipFirst.rawValue
    guard let ctx = CGContext(data: nil, width: outW, height: outH, bitsPerComponent: 8, bytesPerRow: outW * 4, space: colorSpace, bitmapInfo: bmpInfo) else {
      return nil
    }
    ctx.interpolationQuality = .medium
    ctx.draw(image, in: CGRect(x: 0, y: 0, width: outW, height: outH))
    guard let scaled = ctx.makeImage(),
          let mData = CFDataCreateMutable(nil, 0),
          let dest = CGImageDestinationCreateWithData(mData, "public.jpeg" as CFString, 1, nil) else {
      return nil
    }
    let qClamped = max(0.30, min(0.95, quality))
    let props: CFDictionary = [kCGImageDestinationLossyCompressionQuality: qClamped] as CFDictionary
    CGImageDestinationAddImage(dest, scaled, props)
    guard CGImageDestinationFinalize(dest) else { return nil }
    return mData as Data
  }

  private func switchToCoreGraphicsFallback() {
    stopLock.lock()
    if stopped || fallbackStarted {
      stopLock.unlock()
      return
    }
    fallbackStarted = true
    let sc = self.stream
    self.stream = nil
    let curMon = self.selectedMonitorIndex
    stopLock.unlock()

    let sortedIds = Self.sortCgDisplayIds()
    if !sortedIds.isEmpty {
      let idx = (curMon >= 0 && curMon < sortedIds.count) ? curMon : 0
      stopLock.lock()
      self.activeDisplayId = sortedIds[idx]
      stopLock.unlock()
    }

    sc?.stopCapture { _ in }
    writeQueue.async { [weak self] in
      guard let self = self else { return }
      while !self.isStoppedNow() {
        self.stopLock.lock()
        let curFps = self.configuredFps
        let curMw = self.configuredMaxWidth
        let curQual = self.configuredQuality
        let dispId = self.activeDisplayId
        self.stopLock.unlock()
        let interval = 1.0 / Double(max(2, min(24, curFps)))
        autoreleasepool {
          let img = CGDisplayCreateImage(dispId) ??
                    CGDisplayCreateImage(CGMainDisplayID()) ??
                    CGWindowListCreateImage(.infinite, .optionOnScreenOnly, kCGNullWindowID, .bestResolution)
          if let frameImg = img {
            if !self.sendCgImagePacket(frameImg, maxWidth: curMw, quality: curQual) {
              self.handleFailure(code: 0)
            }
          }
        }
        Thread.sleep(forTimeInterval: interval)
      }
    }
  }

  func start(fps: Int, maxWidth: Int, quality: Int = 75, monitorIndex: Int = -1) {
    signal(SIGPIPE, SIG_IGN)
    stopLock.lock()
    self.configuredFps = max(2, min(24, fps))
    self.configuredMaxWidth = max(640, min(3840, maxWidth))
    self.configuredQuality = Double(max(30, min(95, quality))) / 100.0
    self.selectedMonitorIndex = max(-1, min(32, monitorIndex))
    self.hasDeliveredValidScFrame = false
    self.blackFrameCount = 0
    stopLock.unlock()
    if outputFd != STDOUT_FILENO && outputFd >= 0 {
      writeQueue.async { [weak self] in
        guard let self = self, !self.isStoppedNow() else { return }
        let cap = Data("VCAP:IN1".utf8)
        var beLen = UInt32(cap.count).bigEndian
        var pkt = Data(bytes: &beLen, count: 4)
        pkt.append(cap)
        _ = self.writeAllFd(self.outputFd, data: pkt)
      }
    }
    startSocketControlReader()

    SCShareableContent.getExcludingDesktopWindows(false, onScreenWindowsOnly: true) { [weak self] content, err in
      guard let self = self else { return }
      if self.isStoppedNow() { return }
      if let err = err {
        fputs("ScreenCaptureKit shareable content error: \(err.localizedDescription)\n", stderr)
        if self.outputFd != STDOUT_FILENO {
          self.switchToCoreGraphicsFallback()
        } else {
          self.handleFailure(code: 2)
        }
        return
      }
      let sortedDisps = Self.sortScDisplays(content?.displays ?? [])
      self.stopLock.lock()
      self.availableDisplays = sortedDisps
      let monIdx = (self.selectedMonitorIndex >= 0 && self.selectedMonitorIndex < sortedDisps.count) ? self.selectedMonitorIndex : 0
      let chosen = sortedDisps.isEmpty ? nil : sortedDisps[monIdx]
      if let d = chosen { self.activeDisplayId = d.displayID }
      let curFps = self.configuredFps
      let curMw = self.configuredMaxWidth
      self.stopLock.unlock()

      guard let display = chosen else {
        fputs("ScreenCaptureKit no active display available\n", stderr)
        if self.outputFd != STDOUT_FILENO {
          self.switchToCoreGraphicsFallback()
        } else {
          self.handleFailure(code: 3)
        }
        return
      }

      let srcW = max(64, Int(display.width))
      let srcH = max(64, Int(display.height))
      var outW = min(srcW, max(640, min(3840, curMw)))
      var outH = max(64, (srcH * outW) / srcW)
      outW = (outW + 1) & ~1
      outH = (outH + 1) & ~1

      let filter = SCContentFilter(display: display, excludingWindows: [])
      let cfg = SCStreamConfiguration()
      cfg.width = outW
      cfg.height = outH
      cfg.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(max(2, min(24, curFps))))
      cfg.queueDepth = 3
      cfg.pixelFormat = kCVPixelFormatType_32BGRA
      cfg.showsCursor = true

      let sc = SCStream(filter: filter, configuration: cfg, delegate: self)
      self.stopLock.lock()
      if self.stopped {
        self.stopLock.unlock()
        return
      }
      self.stream = sc
      self.stopLock.unlock()
      do {
        try sc.addStreamOutput(self, type: .screen, sampleHandlerQueue: self.writeQueue)
        sc.startCapture { startErr in
          if let startErr = startErr {
            fputs("ScreenCaptureKit startCapture error: \(startErr.localizedDescription)\n", stderr)
            if self.outputFd != STDOUT_FILENO {
              self.switchToCoreGraphicsFallback()
            } else {
              self.handleFailure(code: 4)
            }
          }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
          guard let self = self, !self.isStoppedNow() else { return }
          self.stopLock.lock()
          let delivered = self.hasDeliveredValidScFrame
          self.stopLock.unlock()
          if !delivered {
            self.switchToCoreGraphicsFallback()
          }
        }
      } catch {
        fputs("ScreenCaptureKit setup error: \(error.localizedDescription)\n", stderr)
        if self.outputFd != STDOUT_FILENO {
          self.switchToCoreGraphicsFallback()
        } else {
          self.handleFailure(code: 5)
        }
      }
    }
  }

  func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
    stopLock.lock()
    let skip = stopped || fallbackStarted
    let curMw = configuredMaxWidth
    let curQual = configuredQuality
    stopLock.unlock()
    guard !skip, type == .screen else { return }

    if let attArr = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
       let rawStatus = attArr.first?[.status] as? Int,
       let frameStatus = SCFrameStatus(rawValue: rawStatus),
       frameStatus != .complete {
      return
    }

    guard let pixBuf = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
    CVPixelBufferLockBaseAddress(pixBuf, .readOnly)
    defer { CVPixelBufferUnlockBaseAddress(pixBuf, .readOnly) }

    let w = CVPixelBufferGetWidth(pixBuf)
    let h = CVPixelBufferGetHeight(pixBuf)
    let bpr = CVPixelBufferGetBytesPerRow(pixBuf)
    guard w > 0, h > 0, let base = CVPixelBufferGetBaseAddress(pixBuf) else { return }

    let ptr = base.assumingMemoryBound(to: UInt8.self)
    var nonBlack = false
    for row in 1...4 {
      let sy = (h * row) / 5
      for col in 1...4 {
        let sx = (w * col) / 5
        let off = sy * bpr + sx * 4
        if ptr[off] > 2 || ptr[off + 1] > 2 || ptr[off + 2] > 2 {
          nonBlack = true
          break
        }
      }
      if nonBlack { break }
    }

    if !nonBlack {
      stopLock.lock()
      blackFrameCount += 1
      let shouldFallback = (blackFrameCount >= 2)
      stopLock.unlock()
      if shouldFallback {
        switchToCoreGraphicsFallback()
      }
      return
    }

    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bmpInfo = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.premultipliedFirst.rawValue
    guard let cpuCtx = CGContext(data: base, width: w, height: h, bitsPerComponent: 8, bytesPerRow: bpr, space: colorSpace, bitmapInfo: bmpInfo),
          let frameImg = cpuCtx.makeImage() else { return }

    stopLock.lock()
    hasDeliveredValidScFrame = true
    stopLock.unlock()
    if !sendCgImagePacket(frameImg, maxWidth: curMw, quality: curQual) {
      handleFailure(code: 0)
    }
  }

  func stream(_ stream: SCStream, didStopWithError error: Error) {
    fputs("ScreenCaptureKit stopped: \(error.localizedDescription)\n", stderr)
    stopLock.lock()
    let inFallback = fallbackStarted
    stopLock.unlock()
    if !inFallback {
      handleFailure(code: 6)
    }
  }
}

func runCaptureStreamMode(args: [String]) -> Never {
  var fps = 12
  var maxWidth = 1920
  var quality = 75
  var monitorIdx = -1
  if let idx = args.firstIndex(of: "--fps"), idx + 1 < args.count, let v = Int(args[idx + 1]) {
    fps = max(2, min(24, v))
  }
  if let idx = args.firstIndex(of: "--max-width"), idx + 1 < args.count, let v = Int(args[idx + 1]) {
    maxWidth = max(640, min(3840, v))
  }
  if let idx = args.firstIndex(of: "--quality"), idx + 1 < args.count, let v = Int(args[idx + 1]) {
    quality = max(30, min(95, v))
  }
  if let idx = args.firstIndex(of: "--monitor"), idx + 1 < args.count, let v = Int(args[idx + 1]) {
    monitorIdx = max(-1, min(32, v))
  }

  signal(SIGPIPE, SIG_IGN)
  if #available(macOS 12.3, *) {
    let initialPpid = getppid()
    let handler = ScreenCaptureStreamHandler()
    handler.start(fps: fps, maxWidth: maxWidth, quality: quality, monitorIndex: monitorIdx)
    let t = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { _ in
      if initialPpid > 1 && getppid() != initialPpid { exit(0) }
    }
    RunLoop.main.add(t, forMode: .common)
    withExtendedLifetime(handler) {
      RunLoop.main.run()
    }
    exit(0)
  } else {
    // Fallback loop for macOS 12.0 - 12.2
    let interval = 1.0 / Double(fps)
    while getppid() > 1 {
      let tmpJpg = FileManager.default.temporaryDirectory.appendingPathComponent("vitrine-sc-\(UUID().uuidString).jpg").path
      autoreleasepool {
        defer {
          try? FileManager.default.removeItem(atPath: tmpJpg)
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        var scArgs = ["-x", "-t", "jpg", "-C"]
        if monitorIdx >= 0 {
          scArgs.append("-D")
          scArgs.append("\(monitorIdx + 1)")
        }
        scArgs.append(tmpJpg)
        p.arguments = scArgs
        do {
          try p.run()
          p.waitUntilExit()
          if p.terminationStatus == 0, let jpeg = try? Data(contentsOf: URL(fileURLWithPath: tmpJpg)) {
            var beLen = UInt32(jpeg.count).bigEndian
            var packet = Data(bytes: &beLen, count: 4)
            packet.append(jpeg)
            do {
              try FileHandle.standardOutput.write(contentsOf: packet)
            } catch {
              try? FileManager.default.removeItem(atPath: tmpJpg)
              exit(0)
            }
          }
        } catch {
          // Ignore transient capture launch failure; defer cleans tmpJpg
        }
      }
      Thread.sleep(forTimeInterval: interval)
    }
    exit(0)
  }
}

// MARK: - Glassmorphic Floating Banner NSPanel (NSWindow)

final class BannerPanelController: NSObject {
  private let banner: BannerNoticePayload
  private let isReboot: Bool
  private let onComplete: (_ action: String, _ snoozeMinutes: Int) -> Void

  private var panel: NSPanel!
  private var snoozePopup: NSPopUpButton?
  private var countdownLabel: NSTextField?
  private var countdownTimer: Timer?
  private var secondsRemaining: Int
  private var completed = false

  init(banner: BannerNoticePayload, onComplete: @escaping (_ action: String, _ snoozeMinutes: Int) -> Void) {
    self.banner = banner
    self.isReboot = (banner.bannerType == "reboot_prompt" || banner.type == "reboot_prompt")
    self.onComplete = onComplete
    self.secondsRemaining = max(0, banner.countdownSec ?? 0)
    super.init()
  }

  func show() {
    NSApp.activate(ignoringOtherApps: true)
    let width: CGFloat = 460
    let height: CGFloat = isReboot || secondsRemaining > 0 ? 250 : 215

    let p = NSPanel(
      contentRect: NSRect(x: 0, y: 0, width: width, height: height),
      styleMask: [.titled, .nonactivatingPanel, .utilityWindow, .fullSizeContentView],
      backing: .buffered,
      defer: false
    )
    p.isFloatingPanel = true
    p.level = .screenSaver
    p.titleVisibility = .hidden
    p.titlebarAppearsTransparent = true
    p.isMovableByWindowBackground = true
    p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
    p.backgroundColor = .clear
    p.isOpaque = false
    p.appearance = NSApp.appearance
    self.panel = p

    let vfx = ThemeAwareEffectView(frame: NSRect(x: 0, y: 0, width: width, height: height))
    vfx.material = .hudWindow
    vfx.blendingMode = .behindWindow
    vfx.state = .active
    vfx.wantsLayer = true
    vfx.layer?.cornerRadius = 14
    vfx.layer?.borderWidth = 1
    vfx.layer?.masksToBounds = true
    p.contentView = vfx
    vfx.updateDynamicBorder()

    let accentColor = parseHexColor(banner.accentColor) ?? (isReboot ? NSColor.systemRed : NSColor.systemTeal)

    // Top accent bar
    let accent = NSView(frame: NSRect(x: 0, y: height - 5, width: width, height: 5))
    accent.wantsLayer = true
    accent.layer?.backgroundColor = accentColor.cgColor
    vfx.addSubview(accent)

    let titleStr = banner.title ?? (isReboot ? "System Restart Recommended" : "IT Maintenance Notice")
    let titleField = NSTextField(labelWithString: titleStr)
    titleField.font = NSFont.boldSystemFont(ofSize: 15)
    titleField.textColor = .labelColor
    titleField.frame = NSRect(x: 20, y: height - 38, width: width - 40, height: 22)
    vfx.addSubview(titleField)

    let bodyStr = banner.message ?? banner.body ?? "IT Support sent a notification to this endpoint."
    let bodyField = NSTextField(wrappingLabelWithString: bodyStr)
    bodyField.font = NSFont.systemFont(ofSize: 13)
    bodyField.textColor = .secondaryLabelColor
    bodyField.frame = NSRect(x: 20, y: height - 122, width: width - 40, height: 76)
    vfx.addSubview(bodyField)

    var nextY: CGFloat = 58
    if secondsRemaining > 0 {
      let cLabel = NSTextField(labelWithString: countdownText(secondsRemaining))
      cLabel.font = NSFont.monospacedDigitSystemFont(ofSize: 12, weight: .semibold)
      cLabel.textColor = isReboot ? .systemOrange : accentColor
      cLabel.frame = NSRect(x: 20, y: nextY, width: width - 40, height: 18)
      vfx.addSubview(cLabel)
      self.countdownLabel = cLabel
      nextY += 22
    }

    if isReboot || (banner.allowSnooze ?? false) {
      let pop = NSPopUpButton(frame: NSRect(x: 16, y: 18, width: 108, height: 28), pullsDown: false)
      let mins: [Int]
      if let arr = banner.snoozeIntervalsMin, !arr.isEmpty {
        mins = arr
      } else if let arr = banner.snoozeMinutes, !arr.isEmpty {
        mins = arr
      } else {
        mins = [15, 30, 60, 120, 240]
      }
      for m in mins {
        pop.addItem(withTitle: "\(m) min")
        pop.lastItem?.tag = m
      }
      vfx.addSubview(pop)
      self.snoozePopup = pop

      let snoozeBtn = NSButton(title: "Snooze", target: self, action: #selector(handleSnooze))
      snoozeBtn.bezelStyle = .rounded
      snoozeBtn.frame = NSRect(x: 130, y: 18, width: 76, height: 28)
      vfx.addSubview(snoozeBtn)
    } else {
      let dismissBtn = NSButton(title: "Dismiss", target: self, action: #selector(handleDismiss))
      dismissBtn.bezelStyle = .rounded
      dismissBtn.frame = NSRect(x: 20, y: 18, width: 84, height: 28)
      vfx.addSubview(dismissBtn)
    }

    if safeHttpUrl(banner.openUrlTarget) != nil {
      let openBtn = NSButton(title: "Open Link", target: self, action: #selector(handleOpenLink))
      openBtn.bezelStyle = .rounded
      openBtn.frame = NSRect(x: width - 240, y: 18, width: 92, height: 28)
      vfx.addSubview(openBtn)
    }

    let primaryLabel = banner.primaryButtonLabel ?? (isReboot ? "Restart Now" : "Acknowledge")
    let primaryBtn = NSButton(title: primaryLabel, target: self, action: #selector(handlePrimary))
    primaryBtn.bezelStyle = .rounded
    primaryBtn.keyEquivalent = "\r"
    primaryBtn.frame = NSRect(x: width - 135, y: 18, width: 115, height: 28)
    vfx.addSubview(primaryBtn)

    if let scr = NSScreen.main {
      let vf = scr.visibleFrame
      let px = vf.maxX - width - 24
      let py = vf.maxY - height - 24
      p.setFrameOrigin(NSPoint(x: px, y: py))
    } else {
      p.center()
    }
    p.makeKeyAndOrderFront(nil)

    if secondsRemaining > 0 {
      countdownTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
        self?.tickCountdown()
      }
    }
  }

  private func countdownText(_ sec: Int) -> String {
    let m = sec / 60
    let s = sec % 60
    return isReboot
      ? String(format: "Automatic restart in %02d:%02d unless snoozed", m, s)
      : String(format: "Notice closes automatically in %02d:%02d", m, s)
  }

  @objc private func tickCountdown() {
    guard !completed else { return }
    secondsRemaining -= 1
    if secondsRemaining <= 0 {
      finish(action: isReboot ? "reboot_now" : "acknowledge", snoozeMinutes: 0)
    } else {
      countdownLabel?.stringValue = countdownText(secondsRemaining)
    }
  }

  @objc private func handlePrimary() {
    finish(action: isReboot ? "reboot_now" : "acknowledge", snoozeMinutes: 0)
  }

  @objc private func handleSnooze() {
    let mins = snoozePopup?.selectedItem?.tag ?? 60
    finish(action: "snooze", snoozeMinutes: max(1, mins))
  }

  @objc private func handleDismiss() {
    finish(action: "dismiss", snoozeMinutes: 0)
  }

  @objc private func handleOpenLink() {
    openSafeHttpUrl(banner.openUrlTarget)
    finish(action: "open_url", snoozeMinutes: 0)
  }

  private func finish(action: String, snoozeMinutes: Int) {
    guard !completed else { return }
    completed = true
    countdownTimer?.invalidate()
    countdownTimer = nil
    panel.orderOut(nil)
    panel.close()
    onComplete(action, snoozeMinutes)
  }
}

// MARK: - Glassmorphic Floating Remote Consent NSPanel

final class ConsentPanelController: NSObject {
  private let req: ConsentRequestPayload
  private let brandName: String
  private let onDecision: (_ decision: String, _ autoReason: String?) -> Void

  private var panel: NSPanel!
  private var countdownLabel: NSTextField?
  private var countdownTimer: Timer?
  private var secondsRemaining: Int
  private var completed = false

  init(req: ConsentRequestPayload, brandName: String, onDecision: @escaping (_ decision: String, _ autoReason: String?) -> Void) {
    self.req = req
    self.brandName = brandName
    self.onDecision = onDecision
    self.secondsRemaining = max(5, min(300, req.timeoutSec))
    super.init()
  }

  func show() {
    NSApp.activate(ignoringOtherApps: true)
    let width: CGFloat = 460
    let height: CGFloat = 235

    let p = NSPanel(
      contentRect: NSRect(x: 0, y: 0, width: width, height: height),
      styleMask: [.titled, .nonactivatingPanel, .utilityWindow, .fullSizeContentView],
      backing: .buffered,
      defer: false
    )
    p.isFloatingPanel = true
    p.level = .screenSaver
    p.titleVisibility = .hidden
    p.titlebarAppearsTransparent = true
    p.isMovableByWindowBackground = true
    p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
    p.backgroundColor = .clear
    p.isOpaque = false
    p.appearance = NSApp.appearance
    self.panel = p

    let vfx = ThemeAwareEffectView(frame: NSRect(x: 0, y: 0, width: width, height: height))
    vfx.material = .hudWindow
    vfx.blendingMode = .behindWindow
    vfx.state = .active
    vfx.wantsLayer = true
    vfx.layer?.cornerRadius = 14
    vfx.layer?.borderWidth = 1
    vfx.layer?.masksToBounds = true
    p.contentView = vfx
    vfx.updateDynamicBorder()

    let hdr = NSTextField(labelWithString: "\(brandName) Remote Support")
    hdr.font = NSFont.systemFont(ofSize: 12, weight: .semibold)
    hdr.textColor = NSColor.systemTeal
    hdr.frame = NSRect(x: 20, y: height - 36, width: width - 40, height: 18)
    vfx.addSubview(hdr)

    let titleLbl = NSTextField(labelWithString: "Remote Desktop Access Request")
    titleLbl.font = NSFont.systemFont(ofSize: 16, weight: .bold)
    titleLbl.textColor = NSColor.labelColor
    titleLbl.frame = NSRect(x: 20, y: height - 62, width: width - 40, height: 22)
    vfx.addSubview(titleLbl)

    let bodyLbl = NSTextField(wrappingLabelWithString: "\(req.requestedBy) is requesting permission to view and control this screen.\n\nReason: \(req.reason)")
    bodyLbl.font = NSFont.systemFont(ofSize: 13)
    bodyLbl.textColor = NSColor.labelColor
    bodyLbl.frame = NSRect(x: 20, y: 82, width: width - 40, height: 82)
    vfx.addSubview(bodyLbl)

    let defaultWord = req.timeoutAction == "allow" ? "Allow" : "Deny"
    let cntLbl = NSTextField(labelWithString: "Responding automatically (\(defaultWord)) in \(secondsRemaining)s")
    cntLbl.font = NSFont.systemFont(ofSize: 11, weight: .medium)
    cntLbl.textColor = NSColor.secondaryLabelColor
    cntLbl.frame = NSRect(x: 20, y: 54, width: width - 40, height: 16)
    vfx.addSubview(cntLbl)
    self.countdownLabel = cntLbl

    let denyBtn = NSButton(title: "Deny", target: self, action: #selector(handleDeny))
    denyBtn.bezelStyle = .rounded
    denyBtn.keyEquivalent = "\r"
    denyBtn.frame = NSRect(x: width - 235, y: 16, width: 95, height: 28)
    vfx.addSubview(denyBtn)

    let allowBtn = NSButton(title: "Allow Session", target: self, action: #selector(handleAllow))
    allowBtn.bezelStyle = .rounded
    allowBtn.keyEquivalent = ""
    allowBtn.frame = NSRect(x: width - 135, y: 16, width: 115, height: 28)
    vfx.addSubview(allowBtn)

    if let scr = NSScreen.main {
      let vf = scr.visibleFrame
      p.setFrameOrigin(NSPoint(x: vf.maxX - width - 24, y: vf.maxY - height - 24))
    } else {
      p.center()
    }
    p.makeKeyAndOrderFront(nil)
    p.makeFirstResponder(denyBtn)

    let ct = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
      self?.tick()
    }
    RunLoop.main.add(ct, forMode: .common)
    countdownTimer = ct
  }

  @objc private func tick() {
    guard !completed else { return }
    secondsRemaining -= 1
    if secondsRemaining <= 0 {
      finish(decision: req.timeoutAction == "allow" ? "approved" : "denied", autoReason: "timeout")
    } else {
      let defaultWord = req.timeoutAction == "allow" ? "Allow" : "Deny"
      countdownLabel?.stringValue = "Responding automatically (\(defaultWord)) in \(secondsRemaining)s"
    }
  }

  @objc private func handleAllow() {
    finish(decision: "approved", autoReason: nil)
  }

  @objc private func handleDeny() {
    finish(decision: "denied", autoReason: nil)
  }

  private func finish(decision: String, autoReason: String?) {
    guard !completed else { return }
    completed = true
    countdownTimer?.invalidate()
    countdownTimer = nil
    panel.orderOut(nil)
    panel.close()
    onDecision(decision, autoReason)
  }
}

// MARK: - Menu Bar Agent Delegate

final class VitrineHelperDelegate: NSObject, NSApplicationDelegate {
  private var statusItem: NSStatusItem!
  private var pollTimer: Timer?
  private var captureTimer: Timer?
  private var activeCaptureSessionId: String?
  private var activeCaptureConfigSig: String = ""
  private var activeCaptureHandler: AnyObject?
  private var baseDir: URL
  private var seenBanners = Set<String>()
  private var seenBannerOrder: [String] = []
  private var activeBannerControllers: [BannerPanelController] = []
  private var activeConsentControllers: [ConsentPanelController] = []
  private var trayConfig: TrayConfig?
  private var lastConfigSig: String = ""

  private func computeFileSig(_ url: URL) -> String {
    guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path) else {
      return "missing"
    }
    let mtime = (attrs[.modificationDate] as? Date)?.timeIntervalSince1970 ?? 0
    let size = (attrs[.size] as? NSNumber)?.int64Value ?? 0
    return "\(Int64(mtime * 1000)):\(size)"
  }

  private func currentConfigSignature() -> String {
    let a = computeFileSig(baseDir.appendingPathComponent("tray/tray-config.json"))
    let b = computeFileSig(baseDir.appendingPathComponent("companion-config.json"))
    let c = computeFileSig(baseDir.appendingPathComponent("tray/tray-icon.png"))
    let d = computeFileSig(baseDir.appendingPathComponent("tray/agent-status.json"))
    return "\(a)|\(b)|\(c)|\(d)"
  }

  override init() {
    let args = CommandLine.arguments
    if let idx = args.firstIndex(of: "--base-dir"), idx + 1 < args.count {
      self.baseDir = URL(fileURLWithPath: args[idx + 1], isDirectory: true)
    } else if let execDir = Bundle.main.executableURL?.deletingLastPathComponent() {
      self.baseDir = execDir
    } else {
      self.baseDir = URL(fileURLWithPath: "/Library/Application Support/vitrineagent", isDirectory: true)
    }
    super.init()
    loadPersistedSeenBanners()
  }

  private func seenCacheUrl() -> URL? {
    guard let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first else {
      return nil
    }
    let h = String(format: "%08llx", UInt64(bitPattern: Int64(baseDir.path.hashValue)))
    return caches.appendingPathComponent("vitrine-seen-inbox-\(h).json")
  }

  private func loadPersistedSeenBanners() {
    guard let url = seenCacheUrl(),
          let data = try? Data(contentsOf: url),
          let arr = try? JSONDecoder().decode([String].self, from: data) else {
      return
    }
    for k in arr.suffix(512) {
      if seenBanners.insert(k).inserted {
        seenBannerOrder.append(k)
      }
    }
  }

  private func persistSeenBanners() {
    guard let url = seenCacheUrl(),
          let data = try? JSONEncoder().encode(seenBannerOrder) else {
      return
    }
    try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try? data.write(to: url, options: .atomic)
  }

  func applicationDidFinishLaunching(_ notification: Notification) {
    NSApp.setActivationPolicy(.accessory)
    statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    reloadConfigAndMenu()

    let pt = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
      self?.pollInbox()
    }
    RunLoop.main.add(pt, forMode: .common)
    pollTimer = pt

    let capT = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { [weak self] _ in
      self?.pollCaptureRequest()
    }
    RunLoop.main.add(capT, forMode: .common)
    captureTimer = capT
  }

  private func stopActiveCapture() {
    if #available(macOS 12.3, *), let h = activeCaptureHandler as? ScreenCaptureStreamHandler {
      h.stop()
    }
    activeCaptureHandler = nil
    activeCaptureSessionId = nil
    activeCaptureConfigSig = ""
  }

  private func connectUnixSocket(path: String) -> Int32 {
    let utf8 = Array(path.utf8)
    guard utf8.count < 100 else { return -1 }

    var dirSt = stat()
    let parentPath = URL(fileURLWithPath: path).deletingLastPathComponent().path
    guard Darwin.lstat(parentPath, &dirSt) == 0,
          (dirSt.st_mode & S_IFMT) == S_IFDIR,
          (dirSt.st_mode & S_IFMT) != S_IFLNK,
          (dirSt.st_uid == 0 || dirSt.st_uid == getuid()) else {
      return -1
    }

    var sockSt = stat()
    guard Darwin.lstat(path, &sockSt) == 0,
          (sockSt.st_mode & S_IFMT) == S_IFSOCK,
          (sockSt.st_mode & S_IFMT) != S_IFLNK else {
      return -1
    }

    let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return -1 }
    var nosig: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout<Int32>.size))
    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
    if utf8.count >= maxLen {
      Darwin.close(fd)
      return -1
    }
    withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
      ptr.withMemoryRebound(to: CChar.self, capacity: maxLen) { buf in
        buf.initialize(repeating: 0, count: maxLen)
        for i in 0..<utf8.count {
          buf[i] = CChar(bitPattern: utf8[i])
        }
      }
    }
    let rc = withUnsafePointer(to: &addr) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
        Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
      }
    }
    if rc != 0 {
      Darwin.close(fd)
      return -1
    }
    var peerUid: uid_t = 0
    var peerGid: gid_t = 0
    guard getpeereid(fd, &peerUid, &peerGid) == 0,
          (peerUid == 0 || peerUid == getuid()) else {
      Darwin.close(fd)
      return -1
    }
    return fd
  }

  private func pollCaptureRequest() {
    guard #available(macOS 12.3, *) else { return }
    let reqUrl = baseDir.appendingPathComponent("tray/capture-req.json")
    guard let data = try? Data(contentsOf: reqUrl),
          let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
          let sessionId = obj["sessionId"] as? String, !sessionId.isEmpty,
          let sockPath = obj["socket"] as? String, !sockPath.isEmpty else {
      if activeCaptureSessionId != nil {
        stopActiveCapture()
      }
      return
    }
    let fps = max(2, min(24, (obj["fps"] as? Int) ?? 12))
    let maxWidth = max(640, min(3840, (obj["maxWidth"] as? Int) ?? 1920))
    let quality = max(30, min(95, (obj["quality"] as? Int) ?? 75))
    let monitorIdx = max(-1, min(32, (obj["monitorIndex"] as? Int) ?? -1))
    let cfgSig = "\(fps):\(maxWidth):\(quality):\(monitorIdx)"

    if sessionId == activeCaptureSessionId {
      if cfgSig != activeCaptureConfigSig, let h = activeCaptureHandler as? ScreenCaptureStreamHandler {
        activeCaptureConfigSig = cfgSig
        h.applyControl(fps: fps, maxWidth: maxWidth, quality: quality, monitorIndex: monitorIdx)
      }
      return
    }

    let uid = getuid()
    let capPrefix = "/tmp/vt-cap-\(uid)/"
    let privCapPrefix = "/private/tmp/vt-cap-\(uid)/"
    let outboxDir = baseDir.appendingPathComponent("tray/outbox").resolvingSymlinksInPath().path
    let sockUrl = URL(fileURLWithPath: sockPath)
    let resolvedSock = sockUrl.deletingLastPathComponent().resolvingSymlinksInPath().path + "/" + sockUrl.lastPathComponent
    guard sockPath.utf8.count < 100,
          (sockPath.hasPrefix(capPrefix) || resolvedSock.hasPrefix(capPrefix) ||
           resolvedSock.hasPrefix(privCapPrefix) || resolvedSock.hasPrefix(outboxDir + "/")) else {
      return
    }

    stopActiveCapture()
    let fd = connectUnixSocket(path: sockPath)
    guard fd >= 0 else { return }

    activeCaptureSessionId = sessionId
    activeCaptureConfigSig = cfgSig
    let handler = ScreenCaptureStreamHandler(outputFd: fd) { [weak self] in
      if self?.activeCaptureSessionId == sessionId {
        self?.activeCaptureHandler = nil
        self?.activeCaptureSessionId = nil
        self?.activeCaptureConfigSig = ""
      }
    }
    activeCaptureHandler = handler
    handler.start(fps: fps, maxWidth: maxWidth, quality: quality, monitorIndex: monitorIdx)
  }

  private func loadStatus() -> AgentStatusInfo? {
    let url = baseDir.appendingPathComponent("tray/agent-status.json")
    guard let data = try? Data(contentsOf: url) else { return nil }
    return try? JSONDecoder().decode(AgentStatusInfo.self, from: data)
  }

  private func readFileVaultSummary() -> String {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/fdesetup")
    p.arguments = ["status"]
    let pipe = Pipe()
    p.standardOutput = pipe
    p.standardError = pipe
    do {
      try p.run()
      p.waitUntilExit()
      let data = pipe.fileHandleForReading.readDataToEndOfFile()
      let out = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
      return out.isEmpty ? "Unknown" : out
    } catch {
      return "Unavailable"
    }
  }

  private func reloadConfigAndMenu() {
    let trayCfgUrl = baseDir.appendingPathComponent("tray/tray-config.json")
    let compCfgUrl = baseDir.appendingPathComponent("companion-config.json")
    if let data = try? Data(contentsOf: trayCfgUrl) {
      trayConfig = try? JSONDecoder().decode(TrayConfig.self, from: data)
    } else if let data = try? Data(contentsOf: compCfgUrl) {
      trayConfig = try? JSONDecoder().decode(TrayConfig.self, from: data)
    }
    let brand = trayConfig?.brandName ?? "Vitrine RMM"
    let targetAppearance = resolveConfiguredAppearance(trayConfig?.themeMode)
    if NSApp.appearance != targetAppearance {
      NSApp.appearance = targetAppearance
      for w in NSApp.windows {
        w.appearance = targetAppearance
      }
    }
    statusItem.isVisible = (trayConfig?.enabled ?? true)
    lastConfigSig = currentConfigSignature()

    if let button = statusItem.button {
      let iconFile = baseDir.appendingPathComponent("tray/tray-icon.png")
      if FileManager.default.fileExists(atPath: iconFile.path),
         let rawImg = NSImage(contentsOf: iconFile) {
        rawImg.isTemplate = false
        rawImg.size = NSSize(width: 18, height: 18)
        button.image = rawImg
        button.title = ""
      } else if #available(macOS 11.0, *), let img = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: brand) {
        img.isTemplate = true
        button.image = img
        button.title = ""
      } else {
        button.title = "◆ " + brand
      }
      button.toolTip = trayConfig?.trayTooltip ?? "\(brand) — Connected"
    }

    let menu = NSMenu()
    let status = loadStatus()
    let connLabel = (status?.isOnline ?? false) ? "Online" : "Connecting"
    let header = NSMenuItem(title: "\(brand) (\(connLabel))", action: nil, keyEquivalent: "")
    header.isEnabled = false
    menu.addItem(header)
    menu.addItem(NSMenuItem.separator())

    if let items = trayConfig?.menuItems, !items.isEmpty {
      for (index, item) in items.enumerated() {
        if item.enabled == false { continue }
        if item.action == "separator" {
          menu.addItem(NSMenuItem.separator())
          continue
        }
        let m = NSMenuItem(title: item.label.isEmpty ? "Action" : item.label, action: #selector(handleCustomMenuItem(_:)), keyEquivalent: "")
        m.tag = index
        m.target = self
        menu.addItem(m)
      }
    } else {
      let msgItem = NSMenuItem(title: "Message IT Support...", action: #selector(promptMessageSupport), keyEquivalent: "")
      msgItem.target = self
      menu.addItem(msgItem)
      let diagItem = NSMenuItem(title: "Endpoint Diagnostics...", action: #selector(showDiagnostics), keyEquivalent: "")
      diagItem.target = self
      menu.addItem(diagItem)
      if let url = trayConfig?.supportUrl, !url.isEmpty {
        let sup = NSMenuItem(title: "Open Support Portal", action: #selector(openDefaultSupport), keyEquivalent: "")
        sup.target = self
        menu.addItem(sup)
      }
    }

    menu.addItem(NSMenuItem.separator())
    let refreshItem = NSMenuItem(title: "Reload Menu Configuration", action: #selector(reloadAction), keyEquivalent: "")
    refreshItem.target = self
    menu.addItem(refreshItem)
    statusItem.menu = menu
  }

  @objc private func reloadAction() {
    reloadConfigAndMenu()
  }

  @objc private func openDefaultSupport() {
    openSafeHttpUrl(trayConfig?.supportUrl)
  }

  @objc private func promptMessageSupport() {
    NSApp.activate(ignoringOtherApps: true)
    let alert = NSAlert()
    alert.window.appearance = NSApp.appearance
    alert.messageText = "\(trayConfig?.brandName ?? "Vitrine RMM") — Message IT Support"
    alert.informativeText = "Send a direct message or support request to your IT technician team."
    let inputField = NSTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 64))
    inputField.placeholderString = "Describe what you need help with..."
    alert.accessoryView = inputField
    alert.addButton(withTitle: "Send Message")
    alert.addButton(withTitle: "Cancel")
    if alert.runModal() == .alertFirstButtonReturn {
      let msg = inputField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
      if !msg.isEmpty {
        let ts = Int64(Date().timeIntervalSince1970 * 1000)
        let rnd = UUID().uuidString.prefix(8)
        writeOutboxFile("outbox-\(ts)-\(rnd).json", body: ["action": "chat", "sender": NSUserName(), "message": msg])
      }
    }
  }

  @objc private func handleCustomMenuItem(_ sender: NSMenuItem) {
    guard let items = trayConfig?.menuItems, sender.tag >= 0, sender.tag < items.count else { return }
    let entry = items[sender.tag]
    if entry.action == "message_support" {
      promptMessageSupport()
      return
    }
    if entry.action == "endpoint_status" || entry.action == "show_diagnostics" {
      showDiagnostics()
      return
    }
    if entry.action == "copy_hostname_ip" {
      let host = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
      let copyText = collectPrimaryIpv4Address().map { "\(host) (\($0))" } ?? host
      NSPasteboard.general.clearContents()
      NSPasteboard.general.setString(copyText, forType: .string)
      return
    }
    if let t = entry.target,
       let scheme = URL(string: t.trimmingCharacters(in: .whitespacesAndNewlines))?.scheme?.lowercased(),
       entry.action == "open_url" || scheme == "http" || scheme == "https" {
      openSafeHttpUrl(t)
    } else {
      NSApp.activate(ignoringOtherApps: true)
      let alert = NSAlert()
      alert.window.appearance = NSApp.appearance
      alert.messageText = entry.label
      alert.informativeText = entry.target ?? (trayConfig?.supportPhone ?? trayConfig?.supportEmail ?? "Contact IT Support.")
      alert.runModal()
    }
  }

  @objc private func showDiagnostics() {
    NSApp.activate(ignoringOtherApps: true)
    let status = loadStatus()
    let host = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
    let osVer = ProcessInfo.processInfo.operatingSystemVersionString
    let connText = (status?.isOnline ?? false) ? "Online (\(status?.transport ?? "WSS"))" : "Disconnected"
    let screenOk = CGPreflightScreenCaptureAccess() ? "Granted" : "Needs System Settings Approval"
    let axOk = AXIsProcessTrusted() ? "Granted" : "Needs Accessibility Approval"
    let brand = trayConfig?.brandName ?? "Vitrine RMM"
    let email = trayConfig?.supportEmail ?? "Not Configured"
    let phone = trayConfig?.supportPhone ?? "Not Configured"

    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      guard let self = self else { return }
      let fvStatus = self.readFileVaultSummary()
      DispatchQueue.main.async {
        NSApp.activate(ignoringOtherApps: true)
        let alert = NSAlert()
        alert.window.appearance = NSApp.appearance
        alert.messageText = "\(brand) — Endpoint Diagnostics"
        alert.informativeText = """
        Hostname: \(host)
        macOS: \(osVer)
        Transport: \(connText)
        Screen Capture Permission: \(screenOk)
        Accessibility Input Control: \(axOk)
        FileVault: \(fvStatus)
        Support Email: \(email)
        Support Phone: \(phone)
        """
        alert.addButton(withTitle: "OK")
        alert.runModal()
      }
    }
  }

  private func recordSeenBanner(_ seenKey: String) {
    if seenBanners.insert(seenKey).inserted {
      seenBannerOrder.append(seenKey)
      while seenBannerOrder.count > 512 {
        let oldest = seenBannerOrder.removeFirst()
        seenBanners.remove(oldest)
      }
      persistSeenBanners()
    }
  }

  private func pollInbox() {
    let sigNow = currentConfigSignature()
    if sigNow != lastConfigSig {
      reloadConfigAndMenu()
    }
    guard activeBannerControllers.isEmpty && activeConsentControllers.isEmpty else {
      return
    }
    let inboxDir = baseDir.appendingPathComponent("tray/inbox")
    guard let files = try? FileManager.default.contentsOfDirectory(
      at: inboxDir,
      includingPropertiesForKeys: [.contentModificationDateKey]
    ) else {
      return
    }
    for file in files.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
      guard activeBannerControllers.isEmpty && activeConsentControllers.isEmpty else { break }
      guard file.pathExtension == "json" else { continue }
      let fname = file.lastPathComponent
      let mtime = ((try? file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? Date.distantPast).timeIntervalSince1970
      let seenKey = "\(fname):\(Int64(mtime * 1000))"
      if seenBanners.contains(seenKey) { continue }
      recordSeenBanner(seenKey)
      guard let data = try? Data(contentsOf: file) else {
        try? FileManager.default.removeItem(at: file)
        continue
      }
      try? FileManager.default.removeItem(at: file)
      if let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
         let topType = obj["type"] as? String,
         topType == "remote_consent_prompt" {
        let p = (obj["payload"] as? [String: Any]) ?? obj
        let reqId = (p["requestId"] as? String) ?? ""
        if !reqId.isEmpty {
          let consentReq = ConsentRequestPayload(
            requestId: reqId,
            requestedBy: (p["requestedBy"] as? String) ?? "Administrator",
            reason: (p["reason"] as? String) ?? "Interactive remote support session",
            timeoutSec: (p["timeoutSec"] as? Int) ?? 30,
            timeoutAction: ((p["timeoutAction"] as? String) ?? "deny").lowercased()
          )
          presentConsentPrompt(consentReq)
          break
        }
      }
      let bannerData: Data
      if let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
         var merged = obj["payload"] as? [String: Any] {
        if merged["id"] == nil, let topId = obj["id"] { merged["id"] = topId }
        if merged["nonce"] == nil, let topNonce = obj["nonce"] { merged["nonce"] = topNonce }
        if merged["bannerType"] == nil, let topType = obj["type"] as? String, topType == "reboot_prompt" {
          merged["bannerType"] = "reboot_prompt"
        }
        if let reData = try? JSONSerialization.data(withJSONObject: merged) {
          bannerData = reData
        } else {
          bannerData = data
        }
      } else {
        bannerData = data
      }
      if let payload = try? JSONDecoder().decode(BannerNoticePayload.self, from: bannerData) {
        presentInteractiveBanner(payload)
        break
      }
    }
  }

  private func presentConsentPrompt(_ req: ConsentRequestPayload) {
    weak var weakController: ConsentPanelController?
    let controller = ConsentPanelController(req: req, brandName: trayConfig?.brandName ?? "Vitrine RMM") { [weak self] decision, autoReason in
      guard let self = self else { return }
      self.writeConsentAck(requestId: req.requestId, decision: decision, autoReason: autoReason)
      if let c = weakController {
        self.activeConsentControllers.removeAll { $0 === c }
      }
    }
    weakController = controller
    activeConsentControllers.append(controller)
    controller.show()
  }

  private func writeOutboxFile(_ name: String, body: [String: Any]) {
    let outboxDir = baseDir.appendingPathComponent("tray/outbox")
    try? FileManager.default.createDirectory(
      at: outboxDir,
      withIntermediateDirectories: true,
      attributes: [.posixPermissions: 0o700]
    )
    guard let jsonData = try? JSONSerialization.data(withJSONObject: body) else { return }
    let tmpPath = outboxDir.appendingPathComponent(".tmp-\(UUID().uuidString)").path
    let dstPath = outboxDir.appendingPathComponent(name).path
    let fd = Darwin.open(tmpPath, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
    guard fd >= 0 else { return }
    var ok = jsonData.withUnsafeBytes { rawBuf -> Bool in
      guard let base = rawBuf.baseAddress else { return true }
      var off = 0
      while off < jsonData.count {
        let w = Darwin.write(fd, base.advanced(by: off), jsonData.count - off)
        if w > 0 { off += w }
        else if w < 0 && errno == EINTR { continue }
        else { return false }
      }
      return true
    }
    if ok { _ = Darwin.fsync(fd) }
    Darwin.close(fd)
    if ok {
      if Darwin.rename(tmpPath, dstPath) != 0 {
        ok = false
      }
    }
    if !ok {
      Darwin.unlink(tmpPath)
    }
  }

  private func writeConsentAck(requestId: String, decision: String, autoReason: String?) {
    let safeId = sanitizeAsciiReqId(requestId)
    var body: [String: Any] = ["action": "consent_response", "requestId": requestId, "decision": decision]
    if let r = autoReason, !r.isEmpty { body["autoReason"] = r }
    writeOutboxFile("consent-ack-\(safeId).json", body: body)
  }

  private func presentInteractiveBanner(_ banner: BannerNoticePayload) {
    weak var weakController: BannerPanelController?
    let controller = BannerPanelController(banner: banner) { [weak self] actionTaken, snoozeMinutes in
      guard let self = self else { return }
      self.postBannerAck(
        noticeId: banner.noticeId ?? banner.id ?? "",
        bannerType: banner.bannerType ?? "notice",
        action: actionTaken,
        snoozeMinutes: snoozeMinutes
      )
      if actionTaken == "reboot_now" {
        if let nonce = banner.nonce, !nonce.isEmpty {
          let ts = Int64(Date().timeIntervalSince1970 * 1000)
          self.writeOutboxFile("outbox-reboot-\(ts).json", body: ["action": "reboot", "nonce": nonce])
        } else {
          let task = Process()
          task.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
          task.arguments = ["-e", "tell application \"Finder\" to restart"]
          try? task.run()
        }
      }
      if let c = weakController {
        self.activeBannerControllers.removeAll { $0 === c }
      }
    }
    weakController = controller
    activeBannerControllers.append(controller)
    controller.show()
  }

  private func postBannerAck(noticeId: String, bannerType: String, action: String, snoozeMinutes: Int) {
    let ts = Int64(Date().timeIntervalSince1970 * 1000)
    let rnd = UUID().uuidString.prefix(8)
    let body: [String: Any] = [
      "action": "banner_ack",
      "noticeId": noticeId,
      "bannerType": bannerType,
      "bannerAction": action,
      "snoozeMinutes": snoozeMinutes,
      "acknowledgedBy": NSUserName()
    ]
    writeOutboxFile("outbox-\(ts)-\(rnd).json", body: body)
  }
}

@main
struct VitrineHelperEntry {
  static func main() {
    let args = CommandLine.arguments
    if args.contains("--version") {
      print("VitrineHelper 3.4.0")
      return
    }
    if args.contains("--check-permissions") {
      let screenOk = CGPreflightScreenCaptureAccess()
      let axOk = AXIsProcessTrusted()
      print("{\"screenCapture\":\(screenOk ? "true" : "false"),\"accessibility\":\(axOk ? "true" : "false")}")
      return
    }
    if args.contains("--capture-stream") {
      runCaptureStreamMode(args: args)
    }
    let app = NSApplication.shared
    let delegate = VitrineHelperDelegate()
    app.delegate = delegate
    app.run()
  }
}

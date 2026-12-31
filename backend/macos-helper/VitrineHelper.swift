// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Tyler Hatfield

import ApplicationServices
import AVFoundation
import Cocoa
import CommonCrypto
import CoreGraphics
import CoreImage
import CoreMedia
import CoreVideo
import Darwin
import Foundation
import ImageIO
import ScreenCaptureKit
import UniformTypeIdentifiers
import VideoToolbox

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

func isCgnatIpv4Address(_ ip: String) -> Bool {
  let parts = ip.split(separator: ".").compactMap { Int($0) }
  guard parts.count == 4 else { return false }
  return parts[0] == 100 && parts[1] >= 64 && parts[1] <= 127
}

func collectPrimaryIpv4Address() -> String? {
  var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
  guard getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else { return nil }
  defer { freeifaddrs(ifaddrPtr) }

  var bestScore = Int.min
  var bestIp: String?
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
    let name = String(cString: cur.pointee.ifa_name).lowercased()

    var score = 0
    if (flags & IFF_RUNNING) != 0 { score += 40 }
    if (flags & IFF_POINTOPOINT) == 0 { score += 60 } else { score -= 60 }
    if name.hasPrefix("en") { score += 80 }
    if name == "en0" || name == "en1" { score += 20 }
    if name.hasPrefix("utun") || name.hasPrefix("tun") || name.hasPrefix("tap") ||
       name.hasPrefix("awdl") || name.hasPrefix("llw") || name.hasPrefix("bridge") ||
       name.hasPrefix("gif") || name.hasPrefix("stf") {
      score -= 60
    }
    if !isCgnatIpv4Address(ip) { score += 40 } else { score -= 40 }

    if score > bestScore {
      bestScore = score
      bestIp = ip
    }
  }
  return bestIp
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
    brandName = try c.decodeIfPresent(String.self, forKey: .BrandName)
      ?? c.decodeIfPresent(String.self, forKey: .brandName)
    iconUrl = try c.decodeIfPresent(String.self, forKey: .IconUrl)
      ?? c.decodeIfPresent(String.self, forKey: .iconUrl)
    enabled = try c.decodeIfPresent(Bool.self, forKey: .TrayEnabled)
      ?? c.decodeIfPresent(Bool.self, forKey: .enabled)
    themeMode = try c.decodeIfPresent(String.self, forKey: .ThemeMode)
      ?? c.decodeIfPresent(String.self, forKey: .themeMode)
      ?? c.decodeIfPresent(String.self, forKey: .trayThemeMode)
    trayTooltip = try c.decodeIfPresent(String.self, forKey: .Tooltip)
      ?? c.decodeIfPresent(String.self, forKey: .trayTooltip)
      ?? c.decodeIfPresent(String.self, forKey: .tooltip)
    supportUrl = try c.decodeIfPresent(String.self, forKey: .SupportUrl)
      ?? c.decodeIfPresent(String.self, forKey: .supportUrl)
    supportPhone = try c.decodeIfPresent(String.self, forKey: .SupportPhone)
      ?? c.decodeIfPresent(String.self, forKey: .supportPhone)
    supportEmail = try c.decodeIfPresent(String.self, forKey: .SupportEmail)
      ?? c.decodeIfPresent(String.self, forKey: .supportEmail)
    menuItems = try c.decodeIfPresent([TrayMenuConfigItem].self, forKey: .MenuItems)
      ?? c.decodeIfPresent([TrayMenuConfigItem].self, forKey: .menuItems)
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

// MARK: - Privacy Controls & Policy Hold Theme Overlay

final class MacPrivacyController {
  static let shared = MacPrivacyController()
  static let vitrineInjectedEventTag: Int64 = 0x56495452

  private let stateLock = NSLock()
  private var blockInputEnabled = false
  private var inputBlockerStarting = false
  private var eventTap: CFMachPort?
  private var tapSource: CFRunLoopSource?
  private var tapRunLoop: CFRunLoop?
  private var overlayWindows: [NSWindow] = []
  private var players: [AVQueuePlayer] = []
  private var loopers: [Any] = []

  private init() {}

  func reset() {
    apply(blockInput: false, blankScreen: false, holdTheme: nil)
  }

  func apply(blockInput: Bool, blankScreen: Bool, holdTheme: [String: Any]?) {
    updateInputBlocker(enabled: blockInput)
    updateBlankOverlay(enabled: blankScreen, holdTheme: holdTheme)
  }

  private func isBlockEnabled() -> Bool {
    stateLock.lock()
    let b = blockInputEnabled
    stateLock.unlock()
    return b
  }

  private func updateInputBlocker(enabled: Bool) {
    stateLock.lock()
    blockInputEnabled = enabled
    if enabled && eventTap == nil && !inputBlockerStarting {
      inputBlockerStarting = true
      stateLock.unlock()
      let thread = Thread { [weak self] in
        guard let self = self else { return }
        defer {
          self.stateLock.lock()
          self.inputBlockerStarting = false
          self.stateLock.unlock()
        }
        let blockedTypes: [CGEventType] = [
          .keyDown, .keyUp, .flagsChanged,
          .leftMouseDown, .leftMouseUp, .leftMouseDragged,
          .rightMouseDown, .rightMouseUp, .rightMouseDragged,
          .otherMouseDown, .otherMouseUp, .otherMouseDragged,
          .mouseMoved, .scrollWheel
        ]
        let mask: CGEventMask = blockedTypes.reduce(CGEventMask(0)) { acc, ev in
          acc | (CGEventMask(1) << CGEventMask(ev.rawValue))
        }

        let cb: CGEventTapCallBack = { _, type, event, refcon in
          guard let ptr = refcon else { return Unmanaged.passUnretained(event) }
          let ctrl = Unmanaged<MacPrivacyController>.fromOpaque(ptr).takeUnretainedValue()
          if type == .tapDisabledByTimeout || type == .tapDisabledByUserInput {
            ctrl.stateLock.lock()
            let t = ctrl.eventTap
            let stillOn = ctrl.blockInputEnabled
            ctrl.stateLock.unlock()
            if stillOn, let tap = t {
              CGEvent.tapEnable(tap: tap, enable: true)
            }
            return Unmanaged.passUnretained(event)
          }
          if !ctrl.isBlockEnabled() {
            return Unmanaged.passUnretained(event)
          }
          if event.getIntegerValueField(.eventSourceUserData) == MacPrivacyController.vitrineInjectedEventTag {
            return Unmanaged.passUnretained(event)
          }
          return nil
        }

        let selfPtr = Unmanaged.passUnretained(self).toOpaque()
        guard let tap = CGEvent.tapCreate(
          tap: .cgSessionEventTap,
          place: .headInsertEventTap,
          options: .defaultTap,
          eventsOfInterest: mask,
          callback: cb,
          userInfo: selfPtr
        ) else {
          return
        }
        let src = CFMachPortCreateRunLoopSource(kCFAllocatorDefault, tap, 0)
        let rl = CFRunLoopGetCurrent()
        self.stateLock.lock()
        if !self.blockInputEnabled {
          self.stateLock.unlock()
          CGEvent.tapEnable(tap: tap, enable: false)
          CFMachPortInvalidate(tap)
          return
        }
        self.eventTap = tap
        self.tapSource = src
        self.tapRunLoop = rl
        self.inputBlockerStarting = false
        self.stateLock.unlock()

        if let s = src {
          CFRunLoopAddSource(rl, s, .commonModes)
        }
        CGEvent.tapEnable(tap: tap, enable: true)
        CFRunLoopRun()

        self.stateLock.lock()
        if self.eventTap === tap { self.eventTap = nil }
        if self.tapSource === src { self.tapSource = nil }
        if self.tapRunLoop === rl { self.tapRunLoop = nil }
        self.stateLock.unlock()
        if let s = src {
          CFRunLoopRemoveSource(rl, s, .commonModes)
        }
        CGEvent.tapEnable(tap: tap, enable: false)
        CFMachPortInvalidate(tap)
      }
      thread.name = "com.vitrine.rmm.inputblock"
      thread.start()
      return
    } else if !enabled {
      let tap = eventTap
      let rl = tapRunLoop
      eventTap = nil
      tapSource = nil
      tapRunLoop = nil
      stateLock.unlock()
      if let t = tap {
        CGEvent.tapEnable(tap: t, enable: false)
        CFMachPortInvalidate(t)
      }
      if let runLoop = rl {
        CFRunLoopStop(runLoop)
      }
      return
    }
    stateLock.unlock()
  }

  private static func parseHexColor(_ raw: String?, fallback: NSColor) -> NSColor {
    var s = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    if s.hasPrefix("#") { s.removeFirst() }
    if s.count == 3 {
      s = s.map { "\($0)\($0)" }.joined()
    }
    guard s.count == 6, let val = UInt32(s, radix: 16) else { return fallback }
    let r = CGFloat((val >> 16) & 0xFF) / 255.0
    let g = CGFloat((val >> 8) & 0xFF) / 255.0
    let b = CGFloat(val & 0xFF) / 255.0
    return NSColor(srgbRed: r, green: g, blue: b, alpha: 1.0)
  }

  private static func isSafeHoldThemeVideoPath(_ rawPath: String) -> Bool {
    guard !rawPath.isEmpty, rawPath.hasPrefix("/"), !rawPath.contains("..") else { return false }
    let fileUrl = URL(fileURLWithPath: rawPath)
    let resolved = fileUrl.resolvingSymlinksInPath().path
    var st = stat()
    guard Darwin.lstat(rawPath, &st) == 0,
          (st.st_mode & S_IFMT) == S_IFREG,
          (st.st_mode & S_IFMT) != S_IFLNK else {
      return false
    }
    let filename = URL(fileURLWithPath: resolved).lastPathComponent.lowercased()
    guard filename.hasPrefix("hold-theme-"),
          (filename.hasSuffix(".mp4") || filename.hasSuffix(".webm")) else {
      return false
    }
    let uid = getuid()
    if resolved.hasPrefix("/tmp/vt-cap-\(uid)/") ||
       resolved.hasPrefix("/private/tmp/vt-cap-\(uid)/") ||
       resolved.hasPrefix("/var/run/vitrine-cap-\(uid)/") ||
       resolved.hasPrefix("/private/var/run/vitrine-cap-\(uid)/") {
      return true
    }
    if resolved.hasPrefix("/Library/Application Support/") {
      let rest = resolved.dropFirst("/Library/Application Support/".count)
      let parts = rest.split(separator: "/")
      if parts.count == 3 && parts[1] == "hold-themes" {
        return true
      }
    }
    return false
  }

  private func updateBlankOverlay(enabled: Bool, holdTheme: [String: Any]?) {
    DispatchQueue.main.async { [weak self] in
      guard let self = self else { return }
      self.players.forEach { $0.pause(); $0.removeAllItems() }
      self.players.removeAll()
      self.loopers.removeAll()
      self.overlayWindows.forEach { $0.orderOut(nil); $0.close() }
      self.overlayWindows.removeAll()

      guard enabled else { return }
      let mode = ((holdTheme?["mode"] as? String) ?? "black").trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
      let bgColor = Self.parseHexColor(holdTheme?["backgroundColor"] as? String, fallback: mode == "black" ? .black : NSColor(srgbRed: 0.043, green: 0.067, blue: 0.125, alpha: 1.0))
      let accentColor = Self.parseHexColor(holdTheme?["accentColor"] as? String, fallback: NSColor(srgbRed: 0.231, green: 0.510, blue: 0.965, alpha: 1.0))
      let textColor = Self.parseHexColor(holdTheme?["textColor"] as? String, fallback: NSColor(srgbRed: 0.973, green: 0.980, blue: 0.988, alpha: 1.0))
      let title = (holdTheme?["title"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "Maintenance in Progress"
      let message = (holdTheme?["message"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "Your IT technician is currently working on this device."
      let localVideoPath = ((holdTheme?["localVideoPath"] as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
      let playAudio = (holdTheme?["playAudio"] as? Bool) ?? false
      let loopVideo = (holdTheme?["loopVideo"] as? Bool) ?? true
      let showMessageOverlay = (holdTheme?["showMessageOverlay"] as? Bool) ?? true
      let hasVideoFile = (mode == "video" && Self.isSafeHoldThemeVideoPath(localVideoPath))

      let screens = NSScreen.screens
      for (idx, screen) in screens.enumerated() {
        let win = NSWindow(contentRect: screen.frame, styleMask: .borderless, backing: .buffered, defer: false)
        win.isReleasedWhenClosed = false
        win.level = .screenSaver
        win.sharingType = .none
        win.ignoresMouseEvents = true
        win.isOpaque = true
        win.hasShadow = false
        win.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .ignoresCycle]
        win.backgroundColor = (mode == "black") ? .black : bgColor

        let root = NSView(frame: NSRect(origin: .zero, size: screen.frame.size))
        root.wantsLayer = true
        root.layer?.backgroundColor = ((mode == "black") ? NSColor.black : bgColor).cgColor
        win.contentView = root

        if hasVideoFile {
          let fileUrl = URL(fileURLWithPath: localVideoPath)
          let asset = AVURLAsset(url: fileUrl)
          let item = AVPlayerItem(asset: asset)
          let qp = AVQueuePlayer()
          qp.isMuted = (idx == 0) ? !playAudio : true
          if loopVideo {
            let looper = AVPlayerLooper(player: qp, templateItem: item)
            self.loopers.append(looper)
          } else {
            qp.actionAtItemEnd = .pause
            qp.insert(item, after: nil)
          }
          let plLayer = AVPlayerLayer(player: qp)
          plLayer.frame = root.bounds
          plLayer.autoresizingMask = [.layerWidthSizable, .layerHeightSizable]
          plLayer.videoGravity = .resizeAspect
          root.layer?.addSublayer(plLayer)
          qp.play()
          self.players.append(qp)

          if showMessageOverlay {
            let bw = min(680.0, max(360.0, screen.frame.width - 80.0))
            let bh: CGFloat = 96.0
            let banner = NSView(frame: NSRect(x: (screen.frame.width - bw) / 2.0, y: screen.frame.height - bh - 36.0, width: bw, height: bh))
            banner.wantsLayer = true
            banner.layer?.backgroundColor = bgColor.withAlphaComponent(0.9).cgColor
            banner.layer?.cornerRadius = 10
            banner.layer?.borderColor = accentColor.cgColor
            banner.layer?.borderWidth = 1.5

            let tLbl = NSTextField(labelWithString: title)
            tLbl.font = NSFont.systemFont(ofSize: 18, weight: .semibold)
            tLbl.textColor = textColor
            tLbl.alignment = .center
            tLbl.frame = NSRect(x: 16, y: 54, width: bw - 32, height: 26)
            banner.addSubview(tLbl)

            let mLbl = NSTextField(wrappingLabelWithString: message)
            mLbl.font = NSFont.systemFont(ofSize: 13)
            mLbl.textColor = textColor.withAlphaComponent(0.9)
            mLbl.alignment = .center
            mLbl.frame = NSRect(x: 16, y: 12, width: bw - 32, height: 38)
            banner.addSubview(mLbl)
            root.addSubview(banner)
          }
        } else if mode != "black" {
          let cw = min(720.0, max(360.0, screen.frame.width - 120.0))
          let ch: CGFloat = 220.0
          let card = NSView(frame: NSRect(x: (screen.frame.width - cw) / 2.0, y: (screen.frame.height - ch) / 2.0, width: cw, height: ch))
          card.wantsLayer = true
          card.layer?.backgroundColor = bgColor.cgColor
          card.layer?.cornerRadius = 12
          card.layer?.borderColor = accentColor.cgColor
          card.layer?.borderWidth = 2

          let stripe = NSView(frame: NSRect(x: 0, y: ch - 6, width: cw, height: 6))
          stripe.wantsLayer = true
          stripe.layer?.backgroundColor = accentColor.cgColor
          card.addSubview(stripe)

          let tLbl = NSTextField(labelWithString: title)
          tLbl.font = NSFont.systemFont(ofSize: 28, weight: .semibold)
          tLbl.textColor = textColor
          tLbl.alignment = .center
          tLbl.frame = NSRect(x: 24, y: ch - 78, width: cw - 48, height: 38)
          card.addSubview(tLbl)

          let mLbl = NSTextField(wrappingLabelWithString: message)
          mLbl.font = NSFont.systemFont(ofSize: 16)
          mLbl.textColor = textColor.withAlphaComponent(0.9)
          mLbl.alignment = .center
          mLbl.frame = NSRect(x: 28, y: 24, width: cw - 56, height: 100)
          card.addSubview(mLbl)
          root.addSubview(card)
        }

        win.orderFrontRegardless()
        self.overlayWindows.append(win)
      }
    }
  }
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
  private var useH264Codec: Bool = false
  private var forceH264Keyframe: Bool = false
  private var vtSession: VTCompressionSession?
  private var vtWidth: Int = 0
  private var vtHeight: Int = 0
  private var h264StartTime: TimeInterval = ProcessInfo.processInfo.systemUptime
  private var h264FrameIndex: Int64 = 0
  private var showRemoteCursor: Bool = true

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
    let vt = self.vtSession
    self.vtSession = nil
    let fd = self.outputFd
    let cb = self.onStopped
    stopLock.unlock()
    if let vt = vt {
      writeQueue.async {
        VTCompressionSessionInvalidate(vt)
      }
    }
    MacPrivacyController.shared.reset()
    sc?.stopCapture { _ in }
    if fd != STDOUT_FILENO && fd >= 0 {
      Darwin.shutdown(fd, SHUT_RDWR)
      let wq = self.writeQueue
      ctlQueue.async {
        wq.async {
          Darwin.close(fd)
        }
      }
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

  func applyControl(fps: Int?, maxWidth: Int?, quality: Int?, monitorIndex: Int?, codec: String? = nil, forceKey: Bool = false, showCursor: Bool? = nil) {
    var vtToInvalidate: VTCompressionSession?
    stopLock.lock()
    if stopped {
      stopLock.unlock()
      return
    }
    if let f = fps { configuredFps = max(2, min(30, f)) }
    if let mw = maxWidth { configuredMaxWidth = max(640, min(3840, mw)) }
    if let q = quality { configuredQuality = Double(max(30, min(95, q))) / 100.0 }
    if let scv = showCursor { showRemoteCursor = scv }
    if let c = codec {
      let want = (c.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "h264")
      if want != useH264Codec {
        useH264Codec = want
        forceH264Keyframe = true
        if !want, let vt = vtSession {
          vtToInvalidate = vt
          vtSession = nil
          vtWidth = 0
          vtHeight = 0
        }
      }
    }
    if forceKey {
      forceH264Keyframe = true
    }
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
    let curShowCursor = showRemoteCursor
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

    if let oldVt = vtToInvalidate {
      writeQueue.async {
        VTCompressionSessionInvalidate(oldVt)
      }
    }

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
    cfg.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(max(2, min(30, curFps))))
    cfg.queueDepth = 3
    cfg.pixelFormat = kCVPixelFormatType_32BGRA
    cfg.showsCursor = curShowCursor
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
      var discardUntilNewline = false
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
          if discardUntilNewline {
            if let nlIdx = readBuf[0..<n].firstIndex(of: 0x0A) {
              discardUntilNewline = false
              let start = nlIdx + 1
              if start < n {
                lineBuf.append(contentsOf: readBuf[start..<n])
              }
            }
            continue
          }
          lineBuf.append(readBuf, count: n)
          if lineBuf.count > 262144 {
            if let lastNl = lineBuf.lastIndex(of: 0x0A) {
              let rem = lineBuf.subdata(in: (lastNl + 1)..<lineBuf.count)
              lineBuf.removeAll(keepingCapacity: false)
              discardUntilNewline = !rem.isEmpty
            } else {
              lineBuf.removeAll(keepingCapacity: false)
              discardUntilNewline = true
            }
            continue
          }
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
              } else if typ == "set_codec" {
                self.applyControl(
                  fps: nil, maxWidth: nil, quality: nil, monitorIndex: nil,
                  codec: (obj["codec"] as? String) ?? "jpeg",
                  forceKey: true
                )
              } else if typ == "request_keyframe" {
                self.applyControl(fps: nil, maxWidth: nil, quality: nil, monitorIndex: nil, codec: nil, forceKey: true)
              } else if typ == "set_cursor_options" {
                let scv = (obj["showRemoteCursor"] as? Bool) ?? true
                self.applyControl(fps: nil, maxWidth: nil, quality: nil, monitorIndex: nil, codec: nil, forceKey: false, showCursor: scv)
              } else if typ == "set_privacy_mode" {
                let blk = (obj["blockInput"] as? Bool) ?? false
                let bnk = (obj["blankScreen"] as? Bool) ?? false
                let th = obj["holdTheme"] as? [String: Any]
                MacPrivacyController.shared.apply(blockInput: blk, blankScreen: bnk, holdTheme: th)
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
      kd.setIntegerValueField(.eventSourceUserData, value: MacPrivacyController.vitrineInjectedEventTag)
      kd.post(tap: .cghidEventTap)
    }
    if let ku = CGEvent(keyboardEventSource: nil, virtualKey: kc, keyDown: false) {
      if !flags.isEmpty { ku.flags = flags }
      ku.setIntegerValueField(.eventSourceUserData, value: MacPrivacyController.vitrineInjectedEventTag)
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
              kd.setIntegerValueField(.eventSourceUserData, value: MacPrivacyController.vitrineInjectedEventTag)
              kd.keyboardSetUnicodeString(stringLength: slice.count, unicodeString: base)
              kd.post(tap: .cghidEventTap)
            }
            if let ku = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false), let base = buf.baseAddress {
              ku.setIntegerValueField(.eventSourceUserData, value: MacPrivacyController.vitrineInjectedEventTag)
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
        cev.setIntegerValueField(.eventSourceUserData, value: MacPrivacyController.vitrineInjectedEventTag)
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
        cev.setIntegerValueField(.eventSourceUserData, value: MacPrivacyController.vitrineInjectedEventTag)
        cev.post(tap: .cghidEventTap)
      }
    } else if kind == "mouse_wheel" {
      let dy = (obj["deltaY"] as? Int) ?? 0
      let delta: Int32 = (dy < 0) ? 4 : -4
      if let cev = CGEvent(scrollWheelEvent2Source: nil, units: .line, wheelCount: 1, wheel1: delta, wheel2: 0, wheel3: 0) {
        if !modFlags.isEmpty { cev.flags = modFlags }
        cev.setIntegerValueField(.eventSourceUserData, value: MacPrivacyController.vitrineInjectedEventTag)
        cev.post(tap: .cghidEventTap)
      }
    } else if kind == "key_down" || kind == "key_up" {
      let down = (kind == "key_down")
      let keyStr = (obj["key"] as? String) ?? ""
      if let kc = Self.mapDomKeyToCgKey(keyStr) {
        if let kev = CGEvent(keyboardEventSource: nil, virtualKey: kc, keyDown: down) {
          if !modFlags.isEmpty { kev.flags = modFlags }
          kev.setIntegerValueField(.eventSourceUserData, value: MacPrivacyController.vitrineInjectedEventTag)
          kev.post(tap: .cghidEventTap)
        }
      } else if keyStr.count == 1 {
        let units = Array(keyStr.utf16)
        let take = min(16, units.count)
        let slice = Array(units.prefix(take))
        slice.withUnsafeBufferPointer { buf in
          if let kev = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: down), let base = buf.baseAddress {
            if !modFlags.isEmpty { kev.flags = modFlags }
            kev.setIntegerValueField(.eventSourceUserData, value: MacPrivacyController.vitrineInjectedEventTag)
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

  private func ensureVtSession(width: Int, height: Int, fps: Int) -> VTCompressionSession? {
    stopLock.lock()
    if let existing = vtSession, vtWidth == width, vtHeight == height {
      stopLock.unlock()
      return existing
    }
    let oldVt = vtSession
    vtSession = nil
    vtWidth = 0
    vtHeight = 0
    stopLock.unlock()
    if let oldVt = oldVt {
      VTCompressionSessionInvalidate(oldVt)
    }

    var newSession: VTCompressionSession?
    let encoderSpec: [CFString: Any] = [:]
    let srcAttrs: [CFString: Any] = [
      kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_32BGRA,
      kCVPixelBufferWidthKey: width,
      kCVPixelBufferHeightKey: height,
    ]
    let status = VTCompressionSessionCreate(
      allocator: kCFAllocatorDefault,
      width: Int32(width),
      height: Int32(height),
      codecType: kCMVideoCodecType_H264,
      encoderSpecification: encoderSpec as CFDictionary,
      imageBufferAttributes: srcAttrs as CFDictionary,
      compressedDataAllocator: nil,
      outputCallback: nil,
      refcon: nil,
      compressionSessionOut: &newSession
    )
    guard status == noErr, let sess = newSession else {
      return nil
    }
    VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
    VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)
    VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_ProfileLevel, value: kVTProfileLevel_H264_Baseline_AutoLevel)
    VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_MaxKeyFrameInterval, value: NSNumber(value: 60))
    VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_ExpectedFrameRate, value: NSNumber(value: max(2, min(24, fps))))
    let bitRate = max(600_000, min(8_000_000, width * height * 2))
    VTSessionSetProperty(sess, key: kVTCompressionPropertyKey_AverageBitRate, value: NSNumber(value: bitRate))
    VTCompressionSessionPrepareToEncodeFrames(sess)

    stopLock.lock()
    if stopped || !useH264Codec {
      stopLock.unlock()
      VTCompressionSessionInvalidate(sess)
      return nil
    }
    vtSession = sess
    vtWidth = width
    vtHeight = height
    h264StartTime = ProcessInfo.processInfo.systemUptime
    h264FrameIndex = 0
    stopLock.unlock()
    return sess
  }

  private func sendPixelBufferH264(_ pixBuf: CVPixelBuffer, width: Int, height: Int) -> Bool {
    stopLock.lock()
    let fps = configuredFps
    let wantKey = forceH264Keyframe
    forceH264Keyframe = false
    let frameIdx = h264FrameIndex
    h264FrameIndex += 1
    let startTs = h264StartTime
    stopLock.unlock()

    guard let sess = ensureVtSession(width: width, height: height, fps: fps) else {
      return false
    }
    let pts = CMTime(value: frameIdx, timescale: CMTimeScale(max(2, min(24, fps))))
    let dur = CMTime(value: 1, timescale: CMTimeScale(max(2, min(24, fps))))
    var frameProps: CFDictionary?
    if wantKey {
      frameProps = [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue] as CFDictionary
    }
    var flagsOut = VTEncodeInfoFlags()
    let encStatus = VTCompressionSessionEncodeFrame(
      sess,
      imageBuffer: pixBuf,
      presentationTimeStamp: pts,
      duration: dur,
      frameProperties: frameProps,
      infoFlagsOut: &flagsOut
    ) { [weak self] status, _, sampleBuffer in
      guard let self = self, status == noErr, let sb = sampleBuffer, !self.isStoppedNow() else { return }
      var isKey = true
      if let attArr = CMSampleBufferGetSampleAttachmentsArray(sb, createIfNecessary: false) as? [[CFString: Any]],
         let notSync = attArr.first?[kCMSampleAttachmentKey_NotSync] as? Bool {
        isKey = !notSync
      }
      var annexB = Data()
      let startCode: [UInt8] = [0x00, 0x00, 0x00, 0x01]
      if isKey, let fmt = CMSampleBufferGetFormatDescription(sb) {
        var paramCount: Int = 0
        var nalLenSize: Int32 = 0
        CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, parameterSetIndex: 0, parameterSetPointerOut: nil, parameterSetSizeOut: nil, parameterSetCountOut: &paramCount, nalUnitHeaderLengthOut: &nalLenSize)
        for pIdx in 0..<paramCount {
          var pPtr: UnsafePointer<UInt8>?
          var pSize: Int = 0
          if CMVideoFormatDescriptionGetH264ParameterSetAtIndex(fmt, parameterSetIndex: pIdx, parameterSetPointerOut: &pPtr, parameterSetSizeOut: &pSize, parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil) == noErr,
             let pPtr = pPtr, pSize > 0 {
            annexB.append(contentsOf: startCode)
            annexB.append(pPtr, count: pSize)
          }
        }
      }
      if let blockBuf = CMSampleBufferGetDataBuffer(sb) {
        var lenAtOffset: Int = 0
        var totalLen: Int = 0
        var dataPtr: UnsafeMutablePointer<Int8>?
        let status = CMBlockBufferGetDataPointer(
          blockBuf,
          atOffset: 0,
          lengthAtOffsetOut: &lenAtOffset,
          totalLengthOut: &totalLen,
          dataPointerOut: &dataPtr
        )
        let appendFromPointer: (UnsafePointer<UInt8>, Int) -> Void = { u8Ptr, len in
          var offset = 0
          while offset + 4 <= len {
            let naluLen = (Int(u8Ptr[offset]) << 24) |
                          (Int(u8Ptr[offset + 1]) << 16) |
                          (Int(u8Ptr[offset + 2]) << 8) |
                          Int(u8Ptr[offset + 3])
            offset += 4
            if naluLen <= 0 || offset + naluLen > len { break }
            annexB.append(contentsOf: startCode)
            annexB.append(u8Ptr.advanced(by: offset), count: naluLen)
            offset += naluLen
          }
        }
        if status == kCMBlockBufferNoErr, totalLen > 0 {
          if let rawPtr = dataPtr, lenAtOffset >= totalLen {
            appendFromPointer(UnsafeRawPointer(rawPtr).assumingMemoryBound(to: UInt8.self), totalLen)
          } else {
            var tmp = [UInt8](repeating: 0, count: totalLen)
            if CMBlockBufferCopyDataBytes(blockBuf, atOffset: 0, dataLength: totalLen, destination: &tmp) == kCMBlockBufferNoErr {
              tmp.withUnsafeBufferPointer { bp in
                if let base = bp.baseAddress { appendFromPointer(base, bp.count) }
              }
            }
          }
        }
      }
      guard !annexB.isEmpty else { return }
      let tsMs = UInt32(max(0, Int((ProcessInfo.processInfo.systemUptime - startTs) * 1000.0)) & 0xFFFFFFFF)
      var payload = Data("VH26".utf8)
      payload.append(isKey ? 0x01 : 0x00)
      var beW = UInt16(max(1, min(65535, width))).bigEndian
      var beH = UInt16(max(1, min(65535, height))).bigEndian
      var beTs = tsMs.bigEndian
      payload.append(Data(bytes: &beW, count: 2))
      payload.append(Data(bytes: &beH, count: 2))
      payload.append(Data(bytes: &beTs, count: 4))
      payload.append(annexB)
      var beLen = UInt32(payload.count).bigEndian
      var packet = Data(bytes: &beLen, count: 4)
      packet.append(payload)
      self.writeQueue.async { [weak self] in
        guard let self = self, !self.isStoppedNow() else { return }
        if !self.writeAllFd(self.outputFd, data: packet) {
          self.handleFailure(code: 0)
        }
      }
    }
    return encStatus == noErr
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
    let oldVt = self.vtSession
    self.vtSession = nil
    self.vtWidth = 0
    self.vtHeight = 0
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
      if let vt = oldVt {
        VTCompressionSessionInvalidate(vt)
      }
      guard let self = self else { return }
      while !self.isStoppedNow() {
        self.stopLock.lock()
        let curFps = self.configuredFps
        let curMw = self.configuredMaxWidth
        let curQual = self.configuredQuality
        let dispId = self.activeDisplayId
        self.stopLock.unlock()
        let interval = 1.0 / Double(max(2, min(30, curFps)))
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

  func start(fps: Int, maxWidth: Int, quality: Int = 75, monitorIndex: Int = -1, codec: String = "jpeg", showCursor: Bool = true) {
    signal(SIGPIPE, SIG_IGN)
    stopLock.lock()
    self.configuredFps = max(2, min(30, fps))
    self.configuredMaxWidth = max(640, min(3840, maxWidth))
    self.configuredQuality = Double(max(30, min(95, quality))) / 100.0
    self.selectedMonitorIndex = max(-1, min(32, monitorIndex))
    self.useH264Codec = (codec.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "h264")
    self.forceH264Keyframe = true
    self.showRemoteCursor = showCursor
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
      let curShowCursor = self.showRemoteCursor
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
      cfg.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(max(2, min(30, curFps))))
      cfg.queueDepth = 3
      cfg.pixelFormat = kCVPixelFormatType_32BGRA
      cfg.showsCursor = curShowCursor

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
    let wantH264 = useH264Codec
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
      let alreadyDelivered = hasDeliveredValidScFrame
      blackFrameCount += 1
      let shouldFallback = (!alreadyDelivered && blackFrameCount >= 2)
      stopLock.unlock()
      if shouldFallback {
        switchToCoreGraphicsFallback()
      }
      return
    }

    stopLock.lock()
    blackFrameCount = 0
    hasDeliveredValidScFrame = true
    stopLock.unlock()
    if wantH264 && (w & 1) == 0 && (h & 1) == 0 && sendPixelBufferH264(pixBuf, width: w, height: h) {
      return
    }
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let bmpInfo = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.premultipliedFirst.rawValue
    guard let cpuCtx = CGContext(data: base, width: w, height: h, bitsPerComponent: 8, bytesPerRow: bpr, space: colorSpace, bitmapInfo: bmpInfo),
          let frameImg = cpuCtx.makeImage() else { return }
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
  var codec = "jpeg"
  if let idx = args.firstIndex(of: "--fps"), idx + 1 < args.count, let v = Int(args[idx + 1]) {
    fps = max(2, min(30, v))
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
  if let idx = args.firstIndex(of: "--codec"), idx + 1 < args.count {
    codec = args[idx + 1]
  }

  signal(SIGPIPE, SIG_IGN)
  if #available(macOS 12.3, *) {
    let initialPpid = getppid()
    let handler = ScreenCaptureStreamHandler()
    handler.start(fps: fps, maxWidth: maxWidth, quality: quality, monitorIndex: monitorIdx, codec: codec)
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

// MARK: - Persistent Live Chat Popout Window

private struct ChatAttachmentMeta: Decodable {
  let id: String?
  let name: String?
  let mime: String?
  let size: Int64?
  let kind: String?
  let url: String?
  let localPath: String?
}

private struct ChatHistoryEntry: Decodable {
  let id: String?
  let clientId: String?
  let sender: String?
  let senderRole: String?
  let message: String?
  let createdAt: String?
  let attachment: ChatAttachmentMeta?
}

private struct PendingChatAttachment {
  let localPath: String
  let name: String
  let mime: String
  let kind: String
  let size: Int64
  let deleteAfterSend: Bool
}

private struct TechTypingPayload: Decodable {
  let active: Bool?
  let sender: String?
  let expiresAtMs: Int64?
}

private final class FlippedChatDocumentView: NSView {
  override var isFlipped: Bool { true }
}

private final class FlippedChatCardView: NSView {
  override var isFlipped: Bool { true }
}

private final class ChatInputTextView: NSTextView {
  var onEnterSend: (() -> Void)?

  override func keyDown(with event: NSEvent) {
    // Return (36) or Numpad Enter (76) without Shift sends message
    if (event.keyCode == 36 || event.keyCode == 76),
       !event.modifierFlags.contains(.shift) {
      onEnterSend?()
      return
    }
    super.keyDown(with: event)
  }
}

final class LiveChatWindowController: NSObject, NSWindowDelegate, NSTextViewDelegate {
  private let baseDir: URL
  private var brandName: String
  private let writeOutbox: (String, [String: Any]) -> Void
  private let window: NSWindow
  private let headerLabel: NSTextField
  private let scrollView: NSScrollView
  private let documentView: FlippedChatDocumentView
  private let typingLabel: NSTextField
  private let pendingBar: NSView
  private let pendingThumb: NSImageView
  private let pendingLabel: NSTextField
  private let pendingRemoveBtn: NSButton
  private let inputScroll: NSScrollView
  private let inputView: ChatInputTextView
  private let attachFileBtn: NSButton
  private let attachImgBtn: NSButton
  private let captureBtn: NSButton
  private let refreshBtn: NSButton
  private let sendBtn: NSButton

  private var refreshTimer: Timer?
  private var pendingTypingWork: DispatchWorkItem?
  private var lastTypingSentAt: TimeInterval = 0
  private var lastTypingText: String = ""
  private var lastHistorySig: String = ""
  private var dotPhase: Int = 0
  private var pendingAttachment: PendingChatAttachment?
  private var pendingLocalEntries: [ChatHistoryEntry] = []
  private var chipPathsByTag: [Int: String] = [:]

  init(baseDir: URL, brandName: String, writeOutbox: @escaping (String, [String: Any]) -> Void) {
    self.baseDir = baseDir
    self.brandName = brandName
    self.writeOutbox = writeOutbox

    let w = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 520, height: 620),
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered,
      defer: false
    )
    w.title = "Live Support Chat — \(brandName)"
    w.minSize = NSSize(width: 460, height: 500)
    w.isReleasedWhenClosed = false
    w.appearance = NSApp.appearance
    self.window = w

    self.headerLabel = NSTextField(labelWithString: "Live Support Chat — \(brandName)")
    self.headerLabel.font = NSFont.systemFont(ofSize: 15, weight: .bold)

    self.refreshBtn = NSButton(title: "Refresh", target: nil, action: nil)
    self.refreshBtn.bezelStyle = .rounded

    self.scrollView = NSScrollView(frame: .zero)
    self.scrollView.hasVerticalScroller = true
    self.scrollView.autohidesScrollers = true
    self.scrollView.borderType = .bezelBorder
    self.documentView = FlippedChatDocumentView(frame: NSRect(x: 0, y: 0, width: 480, height: 400))
    self.scrollView.documentView = self.documentView

    self.typingLabel = NSTextField(labelWithString: "")
    self.typingLabel.font = NSFont.systemFont(ofSize: 12, weight: .medium)
    self.typingLabel.textColor = NSColor.controlAccentColor
    self.typingLabel.isHidden = true

    self.pendingBar = NSView(frame: .zero)
    self.pendingBar.wantsLayer = true
    self.pendingBar.layer?.cornerRadius = 6
    self.pendingBar.isHidden = true

    self.pendingThumb = NSImageView(frame: .zero)
    self.pendingThumb.imageScaling = .scaleProportionallyDown

    self.pendingLabel = NSTextField(labelWithString: "")
    self.pendingLabel.font = NSFont.systemFont(ofSize: 12)
    self.pendingLabel.lineBreakMode = .byTruncatingMiddle

    self.pendingRemoveBtn = NSButton(title: "Remove", target: nil, action: nil)
    self.pendingRemoveBtn.bezelStyle = .rounded

    self.attachFileBtn = NSButton(title: "Attach File", target: nil, action: nil)
    self.attachFileBtn.bezelStyle = .rounded

    self.attachImgBtn = NSButton(title: "Attach Image", target: nil, action: nil)
    self.attachImgBtn.bezelStyle = .rounded

    self.captureBtn = NSButton(title: "Capture Screenshot", target: nil, action: nil)
    self.captureBtn.bezelStyle = .rounded

    self.inputScroll = NSScrollView(frame: .zero)
    self.inputScroll.hasVerticalScroller = true
    self.inputScroll.autohidesScrollers = true
    self.inputScroll.borderType = .bezelBorder

    self.inputView = ChatInputTextView(frame: NSRect(x: 0, y: 0, width: 380, height: 64))
    self.inputView.isRichText = false
    self.inputView.isEditable = true
    self.inputView.isSelectable = true
    self.inputView.font = NSFont.systemFont(ofSize: 13)
    self.inputView.isVerticallyResizable = true
    self.inputView.isHorizontallyResizable = false
    self.inputView.textContainer?.widthTracksTextView = true
    self.inputScroll.documentView = self.inputView

    self.sendBtn = NSButton(title: "Send", target: nil, action: nil)
    self.sendBtn.bezelStyle = .rounded

    super.init()

    w.delegate = self
    self.inputView.delegate = self
    self.inputView.onEnterSend = { [weak self] in
      self?.handleSend()
    }

    self.refreshBtn.target = self
    self.refreshBtn.action = #selector(handleSyncAction)
    self.pendingRemoveBtn.target = self
    self.pendingRemoveBtn.action = #selector(handleRemoveAttachment)
    self.attachFileBtn.target = self
    self.attachFileBtn.action = #selector(handleAttachFile)
    self.attachImgBtn.target = self
    self.attachImgBtn.action = #selector(handleAttachImage)
    self.captureBtn.target = self
    self.captureBtn.action = #selector(handleCaptureScreenshot)
    self.sendBtn.target = self
    self.sendBtn.action = #selector(handleSend)

    guard let content = w.contentView else { return }
    content.addSubview(headerLabel)
    content.addSubview(refreshBtn)
    content.addSubview(scrollView)
    content.addSubview(typingLabel)
    pendingBar.addSubview(pendingThumb)
    pendingBar.addSubview(pendingLabel)
    pendingBar.addSubview(pendingRemoveBtn)
    content.addSubview(pendingBar)
    content.addSubview(attachFileBtn)
    content.addSubview(attachImgBtn)
    content.addSubview(captureBtn)
    content.addSubview(inputScroll)
    content.addSubview(sendBtn)

    layoutControls()
  }

  func updateBrand(_ brand: String) {
    self.brandName = brand
    window.title = "Live Support Chat — \(brand)"
    headerLabel.stringValue = "Live Support Chat — \(brand)"
    window.appearance = NSApp.appearance
  }

  func showAndFocus() {
    window.appearance = NSApp.appearance
    NSApp.activate(ignoringOtherApps: true)
    if !window.isVisible {
      window.center()
    }
    window.makeKeyAndOrderFront(nil)
    window.makeFirstResponder(inputView)
    layoutControls()
    writeOutbox("outbox-sync-\(Int64(Date().timeIntervalSince1970 * 1000)).json", ["action": "chat_sync"])
    let stOutbox = (trayDir as NSString).appendingPathComponent("outbox")
    let stPath = (stOutbox as NSString).appendingPathComponent("chat-window-state.json")
    try? "{\"action\":\"chat_window_state\",\"open\":true}".write(toFile: stPath, atomically: true, encoding: .utf8)
    lastHistorySig = ""
    refreshChatState()
    startRefreshTimer()
  }

  func notifyNewInboundMessage() {
    if window.isVisible {
      lastHistorySig = ""
      refreshChatState()
    }
  }

  private func startRefreshTimer() {
    if refreshTimer != nil { return }
    let t = Timer.scheduledTimer(withTimeInterval: 0.3, repeats: true) { [weak self] _ in
      self?.refreshChatState()
    }
    RunLoop.main.add(t, forMode: .common)
    refreshTimer = t
  }

  private func stopRefreshTimer() {
    refreshTimer?.invalidate()
    refreshTimer = nil
  }

  func windowDidResize(_ notification: Notification) {
    layoutControls()
    lastHistorySig = ""
    refreshChatState()
  }

  func windowWillClose(_ notification: Notification) {
    stopRefreshTimer()
    pendingTypingWork?.cancel()
    pendingTypingWork = nil
    writeTypingPreview(text: "", active: false)
    let outboxDir = (trayDir as NSString).appendingPathComponent("outbox")
    let statePath = (outboxDir as NSString).appendingPathComponent("chat-window-state.json")
    try? "{\"action\":\"chat_window_state\",\"open\":false}".write(toFile: statePath, atomically: true, encoding: .utf8)
  }

  private func layoutControls() {
    guard let content = window.contentView else { return }
    let bounds = content.bounds
    let pad: CGFloat = 14
    let width = max(320, bounds.width - pad * 2)

    let topY = bounds.height - pad - 24
    headerLabel.frame = NSRect(x: pad, y: topY, width: width - 90, height: 24)
    refreshBtn.frame = NSRect(x: bounds.width - pad - 82, y: topY - 2, width: 82, height: 26)

    let sendBtnW: CGFloat = 82
    let inputH: CGFloat = 68
    let inputY: CGFloat = pad
    inputScroll.frame = NSRect(x: pad, y: inputY, width: width - sendBtnW - 8, height: inputH)
    sendBtn.frame = NSRect(x: bounds.width - pad - sendBtnW, y: inputY + 18, width: sendBtnW, height: 32)

    let toolY = inputY + inputH + 8
    let btnH: CGFloat = 26
    attachFileBtn.frame = NSRect(x: pad, y: toolY, width: 102, height: btnH)
    attachImgBtn.frame = NSRect(x: pad + 108, y: toolY, width: 112, height: btnH)
    captureBtn.frame = NSRect(x: pad + 226, y: toolY, width: 152, height: btnH)

    var bottomOfScroll = toolY + btnH + 8
    if pendingAttachment != nil {
      pendingBar.isHidden = false
      let barH: CGFloat = 46
      pendingBar.frame = NSRect(x: pad, y: bottomOfScroll, width: width, height: barH)
      pendingBar.layer?.backgroundColor = NSColor.controlAccentColor.withAlphaComponent(0.10).cgColor
      let hasThumb = !(pendingThumb.image == nil)
      pendingThumb.isHidden = !hasThumb
      let textX: CGFloat = hasThumb ? 56 : 10
      if hasThumb {
        pendingThumb.frame = NSRect(x: 6, y: 5, width: 42, height: 36)
      }
      pendingRemoveBtn.frame = NSRect(x: width - 82, y: 10, width: 74, height: 26)
      pendingLabel.frame = NSRect(x: textX, y: 14, width: max(80, width - textX - 90), height: 18)
      bottomOfScroll += barH + 6
    } else {
      pendingBar.isHidden = true
    }

    let typingH: CGFloat = 20
    typingLabel.frame = NSRect(x: pad, y: bottomOfScroll, width: width, height: typingH)
    let scrollBottom = bottomOfScroll + typingH + 4
    let scrollH = max(120, topY - 8 - scrollBottom)
    scrollView.frame = NSRect(x: pad, y: scrollBottom, width: width, height: scrollH)
  }

  private func formatBytes(_ n: Int64) -> String {
    if n < 1024 { return "\(n) B" }
    if n < 1024 * 1024 { return String(format: "%.1f KB", Double(n) / 1024.0) }
    return String(format: "%.1f MB", Double(n) / (1024.0 * 1024.0))
  }

  private func mimeForFilename(_ name: String, defaultKind: String) -> String {
    let ext = (name as NSString).pathExtension.lowercased()
    switch ext {
    case "png": return "image/png"
    case "jpg", "jpeg": return "image/jpeg"
    case "webp": return "image/webp"
    case "gif": return "image/gif"
    case "pdf": return "application/pdf"
    case "txt", "log": return "text/plain"
    case "json": return "application/json"
    case "zip": return "application/zip"
    default: return defaultKind == "image" ? "image/png" : "application/octet-stream"
    }
  }

  private func sanitizeFilename(_ raw: String) -> String {
    let base = (raw as NSString).lastPathComponent
    let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
    var out = ""
    for scalar in base.unicodeScalars {
      out.append(allowed.contains(scalar) ? Character(scalar) : "_")
    }
    if out.isEmpty { out = "attachment.bin" }
    return String(out.prefix(120))
  }

  private func writableAttachmentDir() -> (url: URL, isOutbox: Bool) {
    let attDir = baseDir.appendingPathComponent("tray/attachments", isDirectory: true)
    do {
      try FileManager.default.createDirectory(at: attDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
      if FileManager.default.isWritableFile(atPath: attDir.path) {
        return (attDir, false)
      }
    } catch {}
    let outboxDir = baseDir.appendingPathComponent("tray/outbox", isDirectory: true)
    try? FileManager.default.createDirectory(at: outboxDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    return (outboxDir, true)
  }

  private func stageAttachment(from srcUrl: URL, defaultKind: String) -> PendingChatAttachment? {
    guard let attrs = try? FileManager.default.attributesOfItem(atPath: srcUrl.path),
          let size = (attrs[.size] as? NSNumber)?.int64Value,
          size > 0,
          size <= 25 * 1024 * 1024 else {
      return nil
    }
    let cleanName = sanitizeFilename(srcUrl.lastPathComponent)
    let ts = Int64(Date().timeIntervalSince1970 * 1000)
    let target = writableAttachmentDir()
    var dstUrl = target.url.appendingPathComponent("send-\(ts)-\(cleanName)")
    var usedOutbox = target.isOutbox
    do {
      try FileManager.default.copyItem(at: srcUrl, to: dstUrl)
      try? FileManager.default.setAttributes([.posixPermissions: usedOutbox ? 0o600 : 0o644], ofItemAtPath: dstUrl.path)
    } catch {
      guard !usedOutbox else { return nil }
      let fallbackDir = baseDir.appendingPathComponent("tray/outbox", isDirectory: true)
      try? FileManager.default.createDirectory(at: fallbackDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      dstUrl = fallbackDir.appendingPathComponent("send-\(ts)-\(cleanName)")
      do {
        try FileManager.default.copyItem(at: srcUrl, to: dstUrl)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: dstUrl.path)
        usedOutbox = true
      } catch {
        return nil
      }
    }
    let mime = mimeForFilename(cleanName, defaultKind: defaultKind)
    let kind = mime.hasPrefix("image/") ? "image" : defaultKind
    return PendingChatAttachment(localPath: dstUrl.path, name: cleanName, mime: mime, kind: kind, size: size, deleteAfterSend: usedOutbox)
  }

  private func setPendingAttachment(_ att: PendingChatAttachment?) {
    pendingAttachment = att
    if let att = att {
      pendingLabel.stringValue = "Attached: \(att.name) (\(formatBytes(att.size)))"
      if att.kind == "image" {
        pendingThumb.image = NSImage(contentsOfFile: att.localPath)
      } else {
        pendingThumb.image = nil
      }
    } else {
      pendingThumb.image = nil
    }
    layoutControls()
  }

  private func writeTypingPreview(text: String, active: Bool) {
    let trimmed = String(text.prefix(1000))
    writeOutbox("typing-preview.json", [
      "action": "chat_typing_preview",
      "sender": NSUserName(),
      "text": trimmed,
      "active": active
    ])
  }

  func textDidChange(_ notification: Notification) {
    let txt = inputView.string.trimmingCharacters(in: .whitespacesAndNewlines)
    pendingTypingWork?.cancel()
    pendingTypingWork = nil
    if txt.isEmpty {
      lastTypingText = ""
      lastTypingSentAt = Date().timeIntervalSince1970
      writeTypingPreview(text: "", active: false)
      return
    }
    let now = Date().timeIntervalSince1970
    if now - lastTypingSentAt >= 0.25 {
      lastTypingSentAt = now
      lastTypingText = txt
      writeTypingPreview(text: txt, active: true)
    } else {
      let work = DispatchWorkItem { [weak self] in
        guard let self = self else { return }
        let latest = self.inputView.string.trimmingCharacters(in: .whitespacesAndNewlines)
        if latest != self.lastTypingText {
          self.lastTypingText = latest
          self.lastTypingSentAt = Date().timeIntervalSince1970
          self.writeTypingPreview(text: latest, active: !latest.isEmpty)
        }
      }
      pendingTypingWork = work
      DispatchQueue.main.asyncAfter(deadline: .now() + 0.25, execute: work)
    }
  }

  private func refreshChatState() {
    guard window.isVisible else { return }

    let histUrl = baseDir.appendingPathComponent("tray/chat-history.json")
    var entries: [ChatHistoryEntry] = []
    if let data = try? Data(contentsOf: histUrl),
       let parsed = try? JSONDecoder().decode([ChatHistoryEntry].self, from: data) {
      entries = parsed
    }

    var syncedIds = Set(entries.compactMap { $0.id })
    for c in entries.compactMap({ $0.clientId }) { syncedIds.insert(c) }
    let syncedPairs = Set(entries.map { "\($0.senderRole ?? "")|\($0.message ?? "")" })
    let syncedAttNames = Set(entries.compactMap { e -> String? in
      guard let an = e.attachment?.name, !an.isEmpty else { return nil }
      return "\(e.senderRole ?? "")|\(an)"
    })
    pendingLocalEntries.removeAll { p in
      if let pid = p.id, syncedIds.contains(pid) { return true }
      if let pcid = p.clientId, syncedIds.contains(pcid) { return true }
      if syncedPairs.contains("\(p.senderRole ?? "")|\(p.message ?? "")") { return true }
      if let pan = p.attachment?.name, !pan.isEmpty, syncedAttNames.contains("\(p.senderRole ?? "")|\(pan)") {
        return true
      }
      return false
    }
    let combined = entries + pendingLocalEntries
    let sig = combined.map {
      "\($0.id ?? ""):\($0.sender ?? ""):\($0.message ?? ""):\($0.attachment?.localPath ?? ""):\($0.attachment?.name ?? "")"
    }.joined(separator: "\n")

    if sig != lastHistorySig {
      lastHistorySig = sig
      renderTranscript(combined)
    }

    let typUrl = baseDir.appendingPathComponent("tray/tech-typing.json")
    let nowMs = Int64(Date().timeIntervalSince1970 * 1000)
    if let tdata = try? Data(contentsOf: typUrl),
       let typ = try? JSONDecoder().decode(TechTypingPayload.self, from: tdata),
       typ.active == true,
       (typ.expiresAtMs ?? 0) > nowMs {
      dotPhase = (dotPhase + 1) % 3
      let dots = ["●  ○  ○", "○  ●  ○", "○  ○  ●"][dotPhase]
      let sender = (typ.sender?.isEmpty == false) ? typ.sender! : "IT Support"
      typingLabel.stringValue = "\(sender) is typing   \(dots)"
      typingLabel.isHidden = false
    } else {
      typingLabel.isHidden = true
    }
  }

  private func renderTranscript(_ entries: [ChatHistoryEntry]) {
    for sub in documentView.subviews {
      sub.removeFromSuperview()
    }
    chipPathsByTag.removeAll()

    let viewW = max(280, scrollView.contentSize.width)
    let pad: CGFloat = 10
    var y: CGFloat = pad

    if entries.isEmpty {
      let emptyLbl = NSTextField(labelWithString: "No messages yet. Start a live chat with IT Support below.")
      emptyLbl.font = NSFont.systemFont(ofSize: 12)
      emptyLbl.textColor = .secondaryLabelColor
      emptyLbl.frame = NSRect(x: pad, y: y + 12, width: viewW - pad * 2, height: 20)
      documentView.addSubview(emptyLbl)
      y += 48
    } else {
      var chipTag = 1
      let maxCardW = min(360, viewW - 44)
      let innerPad: CGFloat = 10
      for entry in entries {
        let isUser = (entry.senderRole == "end_user")
        let sender = entry.sender ?? (isUser ? "You" : "IT Support")
        var timeShort = ""
        if let rawTs = entry.createdAt, rawTs.count >= 16 {
          let sIdx = rawTs.index(rawTs.startIndex, offsetBy: 11)
          let eIdx = rawTs.index(rawTs.startIndex, offsetBy: 16)
          timeShort = String(rawTs[sIdx..<eIdx])
        }
        let metaText = timeShort.isEmpty ? sender : "\(sender)  •  \(timeShort)"

        var cardInnerH: CGFloat = 16 // meta line
        let textW = maxCardW - innerPad * 2

        let bodyText = (entry.message ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        var bodyLbl: NSTextField? = nil
        var bodyH: CGFloat = 0
        if !bodyText.isEmpty {
          let lbl = NSTextField(wrappingLabelWithString: bodyText)
          lbl.font = NSFont.systemFont(ofSize: 13)
          lbl.isSelectable = true
          let measured = lbl.sizeThatFits(NSSize(width: textW, height: CGFloat.greatestFiniteMagnitude))
          bodyH = ceil(measured.height) + 2
          bodyLbl = lbl
          cardInnerH += 6 + bodyH
        }

        var thumbView: NSImageView? = nil
        var thumbSize = NSSize.zero
        var chipBtn: NSButton? = nil
        var missingLbl: NSTextField? = nil

        if let att = entry.attachment {
          let attName = att.name ?? "Attachment"
          let lp = att.localPath ?? ""
          let lower = attName.lowercased()
          let isImg = (att.kind == "image") || (att.mime?.hasPrefix("image/") == true) ||
                      lower.hasSuffix(".png") || lower.hasSuffix(".jpg") || lower.hasSuffix(".jpeg") ||
                      lower.hasSuffix(".webp") || lower.hasSuffix(".gif")
          if isImg, !lp.isEmpty, FileManager.default.fileExists(atPath: lp),
             let img = NSImage(contentsOfFile: lp) {
            let iw = max(1, img.size.width)
            let ih = max(1, img.size.height)
            let scale = min(240.0 / iw, 160.0 / ih, 1.0)
            thumbSize = NSSize(width: max(48, floor(iw * scale)), height: max(36, floor(ih * scale)))
            let iv = NSImageView(frame: .zero)
            iv.image = img
            iv.imageScaling = .scaleProportionallyDown
            thumbView = iv
            cardInnerH += 6 + thumbSize.height
          }
          let szStr = (att.size ?? 0) > 0 ? " (\(formatBytes(att.size ?? 0)))" : ""
          if !lp.isEmpty, FileManager.default.fileExists(atPath: lp) {
            let btn = NSButton(title: "Open \(attName)\(szStr)", target: self, action: #selector(handleOpenAttachmentChip(_:)))
            btn.bezelStyle = .rounded
            btn.font = NSFont.systemFont(ofSize: 11, weight: .medium)
            btn.tag = chipTag
            chipPathsByTag[chipTag] = lp
            chipTag += 1
            chipBtn = btn
            cardInnerH += 6 + 24
          } else {
            let ml = NSTextField(labelWithString: "Attachment: \(attName)\(szStr)")
            ml.font = NSFont.systemFont(ofSize: 11)
            ml.textColor = .secondaryLabelColor
            missingLbl = ml
            cardInnerH += 6 + 16
          }
        }

        let cardH = cardInnerH + innerPad * 2
        let cardX = isUser ? (viewW - pad - maxCardW) : pad
        let card = FlippedChatCardView(frame: NSRect(x: cardX, y: y, width: maxCardW, height: cardH))
        card.wantsLayer = true
        card.layer?.cornerRadius = 10
        card.layer?.borderWidth = 1
        if isUser {
          card.layer?.backgroundColor = NSColor.controlAccentColor.withAlphaComponent(0.14).cgColor
          card.layer?.borderColor = NSColor.controlAccentColor.withAlphaComponent(0.45).cgColor
        } else {
          card.layer?.backgroundColor = NSColor.controlBackgroundColor.cgColor
          card.layer?.borderColor = NSColor.separatorColor.cgColor
        }

        var cy = innerPad
        let metaLbl = NSTextField(labelWithString: metaText)
        metaLbl.font = NSFont.systemFont(ofSize: 11, weight: .semibold)
        metaLbl.textColor = .secondaryLabelColor
        metaLbl.frame = NSRect(x: innerPad, y: cy, width: textW, height: 16)
        card.addSubview(metaLbl)
        cy += 16

        if let b = bodyLbl {
          cy += 6
          b.frame = NSRect(x: innerPad, y: cy, width: textW, height: bodyH)
          card.addSubview(b)
          cy += bodyH
        }
        if let iv = thumbView {
          cy += 6
          iv.frame = NSRect(x: innerPad, y: cy, width: thumbSize.width, height: thumbSize.height)
          card.addSubview(iv)
          cy += thumbSize.height
        }
        if let btn = chipBtn {
          cy += 6
          btn.frame = NSRect(x: innerPad, y: cy, width: min(textW, 280), height: 24)
          card.addSubview(btn)
          cy += 24
        } else if let ml = missingLbl {
          cy += 6
          ml.frame = NSRect(x: innerPad, y: cy, width: textW, height: 16)
          card.addSubview(ml)
          cy += 16
        }

        documentView.addSubview(card)
        y += cardH + 8
      }
    }

    let docH = max(scrollView.contentSize.height, y + pad)
    documentView.frame = NSRect(x: 0, y: 0, width: viewW, height: docH)
    let scrollPt = NSPoint(x: 0, y: max(0, docH - scrollView.contentSize.height))
    documentView.scroll(scrollPt)
  }

  @objc private func handleOpenAttachmentChip(_ sender: NSButton) {
    guard let path = chipPathsByTag[sender.tag], FileManager.default.fileExists(atPath: path) else { return }
    NSWorkspace.shared.open(URL(fileURLWithPath: path))
  }

  @objc private func handleSyncAction() {
    writeOutbox("outbox-sync-\(Int64(Date().timeIntervalSince1970 * 1000)).json", ["action": "chat_sync"])
    lastHistorySig = ""
    refreshChatState()
  }

  @objc private func handleRemoveAttachment() {
    setPendingAttachment(nil)
  }

  @objc private func handleAttachFile() {
    let panel = NSOpenPanel()
    panel.canChooseFiles = true
    panel.canChooseDirectories = false
    panel.allowsMultipleSelection = false
    panel.prompt = "Attach File"
    panel.beginSheetModal(for: window) { [weak self] resp in
      guard let self = self, resp == .OK, let url = panel.url else { return }
      if let staged = self.stageAttachment(from: url, defaultKind: "file") {
        self.setPendingAttachment(staged)
      }
    }
  }

  @objc private func handleAttachImage() {
    let panel = NSOpenPanel()
    panel.canChooseFiles = true
    panel.canChooseDirectories = false
    panel.allowsMultipleSelection = false
    panel.allowedContentTypes = [.image]
    panel.prompt = "Attach Image"
    panel.beginSheetModal(for: window) { [weak self] resp in
      guard let self = self, resp == .OK, let url = panel.url else { return }
      if let staged = self.stageAttachment(from: url, defaultKind: "image") {
        self.setPendingAttachment(staged)
      }
    }
  }

  @objc private func handleCaptureScreenshot() {
    let ts = Int64(Date().timeIntervalSince1970 * 1000)
    let fileName = "screenshot-\(ts).png"
    let target = writableAttachmentDir()
    let dstUrl = target.url.appendingPathComponent(fileName)
    var ok = false
    if let cgImg = CGDisplayCreateImage(CGMainDisplayID()),
       let dest = CGImageDestinationCreateWithURL(dstUrl as CFURL, "public.png" as CFString, 1, nil) {
      CGImageDestinationAddImage(dest, cgImg, nil)
      ok = CGImageDestinationFinalize(dest)
    }
    if !ok {
      let proc = Process()
      proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
      proc.arguments = ["-x", "-t", "png", dstUrl.path]
      try? proc.run()
      proc.waitUntilExit()
      ok = (proc.terminationStatus == 0 && FileManager.default.fileExists(atPath: dstUrl.path))
    }
    if ok,
       let attrs = try? FileManager.default.attributesOfItem(atPath: dstUrl.path),
       let sz = (attrs[.size] as? NSNumber)?.int64Value,
       sz > 0 {
      try? FileManager.default.setAttributes([.posixPermissions: target.isOutbox ? 0o600 : 0o644], ofItemAtPath: dstUrl.path)
      setPendingAttachment(PendingChatAttachment(localPath: dstUrl.path, name: fileName, mime: "image/png", kind: "image", size: sz, deleteAfterSend: target.isOutbox))
    }
  }

  @objc private func handleSend() {
    let msg = inputView.string.trimmingCharacters(in: .whitespacesAndNewlines)
    let att = pendingAttachment
    if msg.isEmpty && att == nil { return }

    let sender = NSUserName()
    let ts = Int64(Date().timeIntervalSince1970 * 1000)
    let rnd = String(UUID().uuidString.prefix(8))
    let cid = "local-\(ts)-\(rnd)"

    var body: [String: Any] = [
      "action": "chat",
      "clientId": cid,
      "sender": sender,
      "message": msg
    ]
    var localAtt: ChatAttachmentMeta? = nil
    if let att = att {
      body["attachmentPath"] = att.localPath
      body["attachmentName"] = att.name
      body["attachmentMime"] = att.mime
      body["attachmentKind"] = att.kind
      body["deleteAttachmentAfterSend"] = att.deleteAfterSend
      localAtt = ChatAttachmentMeta(
        id: nil,
        name: att.name,
        mime: att.mime,
        size: att.size,
        kind: att.kind,
        url: nil,
        localPath: att.localPath
      )
    }

    pendingTypingWork?.cancel()
    pendingTypingWork = nil
    lastTypingText = ""
    writeTypingPreview(text: "", active: false)
    writeOutbox("outbox-\(ts)-\(rnd).json", body)

    let iso = ISO8601DateFormatter().string(from: Date())
    let displayMsg = msg.isEmpty ? (att.map { "[Attachment: \($0.name)]" } ?? "") : msg
    pendingLocalEntries.append(
      ChatHistoryEntry(
        id: cid,
        clientId: cid,
        sender: sender,
        senderRole: "end_user",
        message: displayMsg,
        createdAt: iso,
        attachment: localAtt
      )
    )

    inputView.string = ""
    setPendingAttachment(nil)
    lastHistorySig = ""
    refreshChatState()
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
  private var liveChatController: LiveChatWindowController?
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
    let pathBytes = Array(baseDir.path.utf8)
    var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
    CC_SHA256(pathBytes, CC_LONG(pathBytes.count), &digest)
    let h = digest.prefix(8).map { String(format: "%02x", $0) }.joined()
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

    let pt = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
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
    let fps = max(2, min(30, (obj["fps"] as? Int) ?? 12))
    let maxWidth = max(640, min(3840, (obj["maxWidth"] as? Int) ?? 1920))
    let quality = max(30, min(95, (obj["quality"] as? Int) ?? 75))
    let monitorIdx = max(-1, min(32, (obj["monitorIndex"] as? Int) ?? -1))
    let codec = (obj["codec"] as? String) ?? "jpeg"
    let showCursor = (obj["showRemoteCursor"] as? Bool) ?? true
    let cfgSig = "\(fps):\(maxWidth):\(quality):\(monitorIdx):\(codec):\(showCursor)"

    if sessionId == activeCaptureSessionId {
      if cfgSig != activeCaptureConfigSig, let h = activeCaptureHandler as? ScreenCaptureStreamHandler {
        activeCaptureConfigSig = cfgSig
        h.applyControl(fps: fps, maxWidth: maxWidth, quality: quality, monitorIndex: monitorIdx, codec: codec, showCursor: showCursor)
      }
      return
    }

    let uid = getuid()
    let privCapPrefix = "/private/tmp/vt-cap-\(uid)/"
    let varRunCapPrefix = "/private/var/run/vitrine-cap-\(uid)/"
    let sockUrl = URL(fileURLWithPath: sockPath)
    let resolvedSock = sockUrl.deletingLastPathComponent().resolvingSymlinksInPath().path + "/" + sockUrl.lastPathComponent
    guard sockPath.utf8.count < 100,
          (resolvedSock.hasPrefix(privCapPrefix) || resolvedSock.hasPrefix(varRunCapPrefix)) else {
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
    handler.start(fps: fps, maxWidth: maxWidth, quality: quality, monitorIndex: monitorIdx, codec: codec, showCursor: showCursor)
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
    var decodedConfig: TrayConfig? = nil
    if let data = try? Data(contentsOf: trayCfgUrl) {
      decodedConfig = try? JSONDecoder().decode(TrayConfig.self, from: data)
    }
    if decodedConfig == nil, let data = try? Data(contentsOf: compCfgUrl) {
      decodedConfig = try? JSONDecoder().decode(TrayConfig.self, from: data)
    }
    if let cfg = decodedConfig {
      trayConfig = cfg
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
    let brand = trayConfig?.brandName ?? "Vitrine RMM"
    if liveChatController == nil {
      liveChatController = LiveChatWindowController(baseDir: baseDir, brandName: brand) { [weak self] name, body in
        self?.writeOutboxFile(name, body: body)
      }
    } else {
      liveChatController?.updateBrand(brand)
    }
    liveChatController?.showAndFocus()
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
    let inboxDir = baseDir.appendingPathComponent("tray/inbox")
    guard let files = try? FileManager.default.contentsOfDirectory(
      at: inboxDir,
      includingPropertiesForKeys: [.contentModificationDateKey]
    ) else {
      return
    }
    for file in files.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
      guard file.pathExtension == "json" else { continue }
      let fname = file.lastPathComponent
      let mtime = ((try? file.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? Date.distantPast).timeIntervalSince1970
      let seenKey = "\(fname):\(Int64(mtime * 1000))"
      if seenBanners.contains(seenKey) {
        try? FileManager.default.removeItem(at: file)
        continue
      }
      guard let data = try? Data(contentsOf: file) else {
        try? FileManager.default.removeItem(at: file)
        continue
      }
      let topObj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
      let topType = topObj?["type"] as? String ?? ""
      if topType == "chat_message" {
        recordSeenBanner(seenKey)
        try? FileManager.default.removeItem(at: file)
        if let ctrl = liveChatController {
          ctrl.notifyNewInboundMessage()
          ctrl.showAndFocus()
        } else {
          promptMessageSupport()
        }
        continue
      }
      guard activeBannerControllers.isEmpty && activeConsentControllers.isEmpty else {
        continue
      }
      recordSeenBanner(seenKey)
      try? FileManager.default.removeItem(at: file)
      if let obj = topObj, topType == "remote_consent_prompt" {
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
      if let obj = topObj,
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
      print("VitrineHelper 3.7.0")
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

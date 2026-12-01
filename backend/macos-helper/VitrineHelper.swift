import ApplicationServices
import Cocoa
import CoreGraphics
import CoreImage
import CoreMedia
import Foundation
import ImageIO
import ScreenCaptureKit

struct TrayMenuConfigItem: Codable {
  let id: String?
  let label: String
  let action: String
  let target: String?
}

struct TrayConfig: Codable {
  let brandName: String?
  let trayTooltip: String?
  let supportUrl: String?
  let supportPhone: String?
  let supportEmail: String?
  let menuItems: [TrayMenuConfigItem]?
}

struct AgentIdentity: Codable {
  let deviceId: String?
  let agentToken: String?
  let agentAuthToken: String?
  let vitrineServerUrl: String?
  let insecureTls: Bool?
  let serviceSlug: String?
}

struct AgentStatusInfo: Codable {
  let connected: Bool?
  let lastSeenEpoch: Int64?
  let transport: String?
}

struct BannerNoticePayload: Codable {
  let id: String?
  let noticeId: String?
  let bannerType: String?
  let title: String?
  let message: String?
  let body: String?
  let countdownSec: Int?
  let openUrlTarget: String?
  let allowSnooze: Bool?
  let snoozeMinutes: [Int]?
  let primaryButtonLabel: String?
  let accentColor: String?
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
  private let ciContext = CIContext(options: [.useSoftwareRenderer: false])
  private let writeQueue = DispatchQueue(label: "com.vitrine.rmm.screencapture.io")
  private var stream: SCStream?

  func start(fps: Int, maxWidth: Int) {
    signal(SIGPIPE, SIG_IGN)
    SCShareableContent.getExcludingDesktopWindows(false, onScreenWindowsOnly: true) { [weak self] content, err in
      guard let self = self else { return }
      if let err = err {
        fputs("ScreenCaptureKit shareable content error: \(err.localizedDescription)\n", stderr)
        exit(2)
      }
      guard let display = content?.displays.first else {
        fputs("ScreenCaptureKit no active display available\n", stderr)
        exit(3)
      }

      let srcW = max(64, Int(display.width))
      let srcH = max(64, Int(display.height))
      var outW = min(srcW, max(640, min(1920, maxWidth)))
      var outH = max(64, (srcH * outW) / srcW)
      outW = (outW + 1) & ~1
      outH = (outH + 1) & ~1

      let filter = SCContentFilter(display: display, excludingWindows: [])
      let cfg = SCStreamConfiguration()
      cfg.width = outW
      cfg.height = outH
      cfg.minimumFrameInterval = CMTime(value: 1, timescale: CMTimeScale(max(2, min(15, fps))))
      cfg.queueDepth = 3
      cfg.pixelFormat = kCVPixelFormatType_32BGRA
      cfg.showsCursor = true

      let sc = SCStream(filter: filter, configuration: cfg, delegate: self)
      self.stream = sc
      do {
        try sc.addStreamOutput(self, type: .screen, sampleHandlerQueue: self.writeQueue)
        sc.startCapture { startErr in
          if let startErr = startErr {
            fputs("ScreenCaptureKit startCapture error: \(startErr.localizedDescription)\n", stderr)
            exit(4)
          }
        }
      } catch {
        fputs("ScreenCaptureKit setup error: \(error.localizedDescription)\n", stderr)
        exit(5)
      }
    }
  }

  func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
    guard type == .screen, let pixBuf = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
    let ciImg = CIImage(cvPixelBuffer: pixBuf)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    let opts: [CIImageRepresentationOption: Any] = [
      CIImageRepresentationOption(rawValue: kCGImageDestinationLossyCompressionQuality as String): 0.65
    ]
    guard let jpeg = ciContext.jpegRepresentation(of: ciImg, colorSpace: colorSpace, options: opts) else { return }
    var beLen = UInt32(jpeg.count).bigEndian
    var packet = Data(bytes: &beLen, count: 4)
    packet.append(jpeg)
    do {
      try FileHandle.standardOutput.write(contentsOf: packet)
    } catch {
      exit(0)
    }
  }

  func stream(_ stream: SCStream, didStopWithError error: Error) {
    fputs("ScreenCaptureKit stopped: \(error.localizedDescription)\n", stderr)
    exit(6)
  }
}

func runCaptureStreamMode(args: [String]) -> Never {
  var fps = 8
  var maxWidth = 1280
  if let idx = args.firstIndex(of: "--fps"), idx + 1 < args.count, let v = Int(args[idx + 1]) {
    fps = max(2, min(15, v))
  }
  if let idx = args.firstIndex(of: "--max-width"), idx + 1 < args.count, let v = Int(args[idx + 1]) {
    maxWidth = max(640, min(1920, v))
  }

  signal(SIGPIPE, SIG_IGN)
  if #available(macOS 12.3, *) {
    let handler = ScreenCaptureStreamHandler()
    handler.start(fps: fps, maxWidth: maxWidth)
    Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { _ in
      if getppid() <= 1 { exit(0) }
    }
    withExtendedLifetime(handler) {
      RunLoop.main.run()
    }
    exit(0)
  } else {
    // Fallback loop for macOS 12.0 - 12.2
    let interval = 1.0 / Double(fps)
    while getppid() > 1 {
      let tmpJpg = FileManager.default.temporaryDirectory.appendingPathComponent("vitrine-sc-\(UUID().uuidString).jpg").path
      let p = Process()
      p.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
      p.arguments = ["-x", "-t", "jpg", "-C", tmpJpg]
      try? p.run()
      p.waitUntilExit()
      if p.terminationStatus == 0, let jpeg = try? Data(contentsOf: URL(fileURLWithPath: tmpJpg)) {
        try? FileManager.default.removeItem(atPath: tmpJpg)
        var beLen = UInt32(jpeg.count).bigEndian
        var packet = Data(bytes: &beLen, count: 4)
        packet.append(jpeg)
        do {
          try FileHandle.standardOutput.write(contentsOf: packet)
        } catch {
          exit(0)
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
    self.isReboot = (banner.bannerType == "reboot_prompt")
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
    p.level = .floating
    p.titleVisibility = .hidden
    p.titlebarAppearsTransparent = true
    p.isMovableByWindowBackground = true
    p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
    p.backgroundColor = .clear
    p.isOpaque = false
    self.panel = p

    let vfx = NSVisualEffectView(frame: NSRect(x: 0, y: 0, width: width, height: height))
    vfx.material = .hudWindow
    vfx.blendingMode = .behindWindow
    vfx.state = .active
    vfx.wantsLayer = true
    vfx.layer?.cornerRadius = 14
    vfx.layer?.masksToBounds = true
    p.contentView = vfx

    // Top accent bar
    let accent = NSView(frame: NSRect(x: 0, y: height - 5, width: width, height: 5))
    accent.wantsLayer = true
    accent.layer?.backgroundColor = (isReboot ? NSColor.systemRed : NSColor.systemTeal).cgColor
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
      cLabel.textColor = isReboot ? .systemOrange : .systemTeal
      cLabel.frame = NSRect(x: 20, y: nextY, width: width - 40, height: 18)
      vfx.addSubview(cLabel)
      self.countdownLabel = cLabel
      nextY += 22
    }

    if isReboot || (banner.allowSnooze ?? false) {
      let pop = NSPopUpButton(frame: NSRect(x: 20, y: 18, width: 138, height: 28), pullsDown: false)
      let mins = (banner.snoozeMinutes?.isEmpty == false) ? banner.snoozeMinutes! : [15, 30, 60, 120, 240]
      for m in mins {
        pop.addItem(withTitle: "\(m) min")
        pop.lastItem?.tag = m
      }
      vfx.addSubview(pop)
      self.snoozePopup = pop

      let snoozeBtn = NSButton(title: "Snooze", target: self, action: #selector(handleSnooze))
      snoozeBtn.bezelStyle = .rounded
      snoozeBtn.frame = NSRect(x: 164, y: 18, width: 76, height: 28)
      vfx.addSubview(snoozeBtn)
    } else {
      let dismissBtn = NSButton(title: "Dismiss", target: self, action: #selector(handleDismiss))
      dismissBtn.bezelStyle = .rounded
      dismissBtn.frame = NSRect(x: 20, y: 18, width: 84, height: 28)
      vfx.addSubview(dismissBtn)
    }

    if let u = banner.openUrlTarget, !u.isEmpty {
      let openBtn = NSButton(title: "Open Link", target: self, action: #selector(handleOpenLink))
      openBtn.bezelStyle = .rounded
      openBtn.frame = NSRect(x: width - 235, y: 18, width: 92, height: 28)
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
    if let raw = banner.openUrlTarget, let url = URL(string: raw) {
      NSWorkspace.shared.open(url)
    }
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
    p.level = .floating
    p.titleVisibility = .hidden
    p.titlebarAppearsTransparent = true
    p.isMovableByWindowBackground = true
    p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
    p.backgroundColor = .clear
    p.isOpaque = false
    self.panel = p

    let vfx = NSVisualEffectView(frame: NSRect(x: 0, y: 0, width: width, height: height))
    vfx.material = .hudWindow
    vfx.blendingMode = .behindWindow
    vfx.state = .active
    vfx.wantsLayer = true
    vfx.layer?.cornerRadius = 14
    vfx.layer?.borderWidth = 1
    vfx.layer?.borderColor = NSColor.white.withAlphaComponent(0.18).cgColor
    p.contentView = vfx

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
    denyBtn.keyEquivalent = "\u{1b}"
    denyBtn.frame = NSRect(x: width - 235, y: 16, width: 95, height: 28)
    vfx.addSubview(denyBtn)

    let allowBtn = NSButton(title: "Allow Session", target: self, action: #selector(handleAllow))
    allowBtn.bezelStyle = .rounded
    allowBtn.keyEquivalent = "\r"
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

    countdownTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
      self?.tick()
    }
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
  private var baseDir: URL
  private var seenBanners = Set<String>()
  private var activeBannerControllers: [BannerPanelController] = []
  private var activeConsentControllers: [ConsentPanelController] = []
  private var trayConfig: TrayConfig?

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
  }

  func applicationDidFinishLaunching(_ notification: Notification) {
    NSApp.setActivationPolicy(.accessory)
    statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    reloadConfigAndMenu()

    pollTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
      self?.pollInbox()
    }
  }

  private func loadIdentity() -> AgentIdentity? {
    let url = baseDir.appendingPathComponent("agent-identity.json")
    guard let data = try? Data(contentsOf: url) else { return nil }
    return try? JSONDecoder().decode(AgentIdentity.self, from: data)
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
    let cfgUrl = baseDir.appendingPathComponent("tray/tray-config.json")
    if let data = try? Data(contentsOf: cfgUrl) {
      trayConfig = try? JSONDecoder().decode(TrayConfig.self, from: data)
    }
    let brand = trayConfig?.brandName ?? "Vitrine RMM"

    if let button = statusItem.button {
      if #available(macOS 11.0, *), let img = NSImage(systemSymbolName: "shield.lefthalf.filled", accessibilityDescription: brand) {
        img.isTemplate = true
        button.image = img
        button.title = ""
      } else {
        button.title = "◆ " + brand
      }
      button.toolTip = trayConfig?.trayTooltip ?? "\(brand) — Connected"
    }

    let menu = NSMenu()
    let header = NSMenuItem(title: "\(brand) Agent (macOS)", action: nil, keyEquivalent: "")
    header.isEnabled = false
    menu.addItem(header)
    menu.addItem(NSMenuItem.separator())

    let diagItem = NSMenuItem(title: "Endpoint Diagnostics...", action: #selector(showDiagnostics), keyEquivalent: "")
    diagItem.target = self
    menu.addItem(diagItem)

    if let items = trayConfig?.menuItems, !items.isEmpty {
      for (index, item) in items.enumerated() {
        let m = NSMenuItem(title: item.label, action: #selector(handleCustomMenuItem(_:)), keyEquivalent: "")
        m.tag = index
        m.target = self
        menu.addItem(m)
      }
    } else if let url = trayConfig?.supportUrl, !url.isEmpty {
      let sup = NSMenuItem(title: "Open Support Portal", action: #selector(openDefaultSupport), keyEquivalent: "")
      sup.target = self
      menu.addItem(sup)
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
    if let raw = trayConfig?.supportUrl, let url = URL(string: raw) {
      NSWorkspace.shared.open(url)
    }
  }

  @objc private func handleCustomMenuItem(_ sender: NSMenuItem) {
    guard let items = trayConfig?.menuItems, sender.tag >= 0, sender.tag < items.count else { return }
    let entry = items[sender.tag]
    if let t = entry.target, let url = URL(string: t), entry.action == "open_url" || t.hasPrefix("http") {
      NSWorkspace.shared.open(url)
    } else if entry.action == "show_diagnostics" {
      showDiagnostics()
    } else {
      let alert = NSAlert()
      alert.messageText = entry.label
      alert.informativeText = entry.target ?? (trayConfig?.supportPhone ?? trayConfig?.supportEmail ?? "Contact IT Support.")
      alert.runModal()
    }
  }

  @objc private func showDiagnostics() {
    let status = loadStatus()
    let host = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
    let osVer = ProcessInfo.processInfo.operatingSystemVersionString
    let connText = (status?.connected ?? false) ? "Online (\(status?.transport ?? "WSS"))" : "Disconnected"
    let screenOk = CGPreflightScreenCaptureAccess() ? "Granted" : "Needs System Settings Approval"
    let axOk = AXIsProcessTrusted() ? "Granted" : "Needs Accessibility Approval"
    let fvStatus = readFileVaultSummary()

    let alert = NSAlert()
    alert.messageText = "\(trayConfig?.brandName ?? "Vitrine RMM") — Endpoint Diagnostics"
    alert.informativeText = """
    Hostname: \(host)
    macOS: \(osVer)
    Transport: \(connText)
    Screen Capture Permission: \(screenOk)
    Accessibility Input Control: \(axOk)
    FileVault: \(fvStatus)
    Support Email: \(trayConfig?.supportEmail ?? "Not Configured")
    Support Phone: \(trayConfig?.supportPhone ?? "Not Configured")
    """
    alert.addButton(withTitle: "OK")
    alert.runModal()
  }

  private func pollInbox() {
    let inboxDir = baseDir.appendingPathComponent("tray/inbox")
    guard let files = try? FileManager.default.contentsOfDirectory(at: inboxDir, includingPropertiesForKeys: nil) else {
      return
    }
    for file in files.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
      guard file.pathExtension == "json" else { continue }
      let fname = file.lastPathComponent
      if seenBanners.contains(fname) { continue }
      seenBanners.insert(fname)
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
          continue
        }
      }
      let bannerData: Data
      if let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
         let nested = obj["payload"] as? [String: Any],
         let reData = try? JSONSerialization.data(withJSONObject: nested) {
        bannerData = reData
      } else {
        bannerData = data
      }
      if let payload = try? JSONDecoder().decode(BannerNoticePayload.self, from: bannerData) {
        presentInteractiveBanner(payload)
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

  private func writeConsentAck(requestId: String, decision: String, autoReason: String?) {
    let outboxDir = baseDir.appendingPathComponent("tray/outbox")
    try? FileManager.default.createDirectory(at: outboxDir, withIntermediateDirectories: true)
    let safeId = String(requestId.map { c in
      (c.isLetter || c.isNumber || c == "_" || c == "-") ? c : "_"
    }.prefix(64))
    var body: [String: Any] = ["requestId": requestId, "decision": decision]
    if let r = autoReason, !r.isEmpty { body["autoReason"] = r }
    if let jsonData = try? JSONSerialization.data(withJSONObject: body) {
      let tmpUrl = outboxDir.appendingPathComponent("consent-ack-\(safeId).json.tmp")
      let dstUrl = outboxDir.appendingPathComponent("consent-ack-\(safeId).json")
      try? jsonData.write(to: tmpUrl, options: .atomic)
      try? FileManager.default.removeItem(at: dstUrl)
      try? FileManager.default.moveItem(at: tmpUrl, to: dstUrl)
    }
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
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        task.arguments = ["-e", "tell application \"Finder\" to restart"]
        try? task.run()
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
    guard let ident = loadIdentity(),
          let srv = ident.vitrineServerUrl,
          let devId = ident.deviceId else { return }
    let tok = ident.agentToken ?? ident.agentAuthToken ?? ""
    guard !tok.isEmpty, let url = URL(string: "\(srv.trimmingCharacters(in: CharacterSet(charactersIn: "/")))/api/agent/banner-ack") else {
      return
    }
    var req = URLRequest(url: url)
    req.httpMethod = "POST"
    req.setValue("application/json", forHTTPHeaderField: "Content-Type")
    req.setValue(tok, forHTTPHeaderField: "x-vitrine-agent-token")
    let body: [String: Any] = [
      "deviceId": devId,
      "noticeId": noticeId,
      "bannerType": bannerType,
      "action": action,
      "snoozeMinutes": snoozeMinutes,
      "acknowledgedBy": NSUserName()
    ]
    req.httpBody = try? JSONSerialization.data(withJSONObject: body)
    let sem = DispatchSemaphore(value: 0)
    URLSession.shared.dataTask(with: req) { _, _, _ in
      sem.signal()
    }.resume()
    _ = sem.wait(timeout: .now() + 4.0)
  }
}

@main
struct VitrineHelperEntry {
  static func main() {
    let args = CommandLine.arguments
    if args.contains("--version") {
      print("VitrineHelper 3.1.0")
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

import Cocoa
import CoreGraphics
import Foundation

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
  let bannerType: String?
  let title: String?
  let message: String?
  let countdownSec: Int?
  let openUrlTarget: String?
  let allowSnooze: Bool?
  let primaryButtonLabel: String?
}

final class VitrineHelperDelegate: NSObject, NSApplicationDelegate {
  private var statusItem: NSStatusItem!
  private var pollTimer: Timer?
  private var baseDir: URL
  private var seenBanners = Set<String>()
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

    let alert = NSAlert()
    alert.messageText = "\(trayConfig?.brandName ?? "Vitrine RMM") — Endpoint Diagnostics"
    alert.informativeText = """
    Hostname: \(host)
    macOS: \(osVer)
    Transport: \(connText)
    Screen Capture Permission: \(screenOk)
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
      guard let data = try? Data(contentsOf: file),
            let payload = try? JSONDecoder().decode(BannerNoticePayload.self, from: data) else {
        try? FileManager.default.removeItem(at: file)
        continue
      }
      try? FileManager.default.removeItem(at: file)
      presentInteractiveBanner(payload)
    }
  }

  private func presentInteractiveBanner(_ banner: BannerNoticePayload) {
    NSApp.activate(ignoringOtherApps: true)
    let isReboot = (banner.bannerType == "reboot_prompt")
    let alert = NSAlert()
    alert.messageText = banner.title ?? (isReboot ? "System Restart Recommended" : "IT Maintenance Notice")
    alert.informativeText = banner.message ?? "IT Support sent a notification to this endpoint."
    alert.alertStyle = isReboot ? .warning : .informational

    alert.addButton(withTitle: banner.primaryButtonLabel ?? (isReboot ? "Restart Now" : "Acknowledge"))
    var snoozePopup: NSPopUpButton?
    if isReboot || (banner.allowSnooze ?? false) {
      alert.addButton(withTitle: "Snooze")
      let pop = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 180, height: 26), pullsDown: false)
      pop.addItems(withTitles: ["15 minutes", "60 minutes", "240 minutes"])
      alert.accessoryView = pop
      snoozePopup = pop
    }
    if let u = banner.openUrlTarget, !u.isEmpty {
      alert.addButton(withTitle: "Open Link")
    }

    let response = alert.runModal()
    var actionTaken = "acknowledged"
    var snoozeMinutes = 0
    if response == .alertFirstButtonReturn {
      actionTaken = isReboot ? "reboot_now" : "acknowledged"
    } else if response == .alertSecondButtonReturn && snoozePopup != nil {
      actionTaken = "snoozed"
      let title = snoozePopup?.titleOfSelectedItem ?? "15 minutes"
      if title.contains("240") { snoozeMinutes = 240 }
      else if title.contains("60") { snoozeMinutes = 60 }
      else { snoozeMinutes = 15 }
    } else if let u = banner.openUrlTarget, let url = URL(string: u) {
      actionTaken = "open_url"
      NSWorkspace.shared.open(url)
    }

    postBannerAck(bannerType: banner.bannerType ?? "notice", action: actionTaken, snoozeMinutes: snoozeMinutes)

    if actionTaken == "reboot_now" {
      let task = Process()
      task.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
      task.arguments = ["-e", "tell application \"Finder\" to restart"]
      try? task.run()
    }
  }

  private func postBannerAck(bannerType: String, action: String, snoozeMinutes: Int) {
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
      "bannerType": bannerType,
      "action": action,
      "snoozeMinutes": snoozeMinutes,
      "acknowledgedBy": NSUserName()
    ]
    req.httpBody = try? JSONSerialization.data(withJSONObject: body)
    URLSession.shared.dataTask(with: req).resume()
  }
}

@main
struct VitrineHelperEntry {
  static func main() {
    let args = CommandLine.arguments
    if args.contains("--version") {
      print("VitrineHelper 3.0.0")
      return
    }
    if args.contains("--check-permissions") {
      let screenOk = CGPreflightScreenCaptureAccess()
      print("{\"screenCapture\":\(screenOk ? "true" : "false")}")
      return
    }
    let app = NSApplication.shared
    let delegate = VitrineHelperDelegate()
    app.delegate = delegate
    app.run()
  }
}

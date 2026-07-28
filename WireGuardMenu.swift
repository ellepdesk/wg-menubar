// WireGuardMenu.swift — a thin menu-bar GUI wrapper around wg-quick.
//
// Why this exists: the App Store WireGuard app cannot run PostUp/PostDown
// scripts and brings tunnel IPv6 up as a /120, which blackholes all tunnel
// IPv6 (see ~/mac-wg-quick-setup.sh). wg-quick honors /128 and PostUp, so the
// real tunnel is driven by wg-quick. This app is only a status display and an
// up/down toggle on top of wg-quick — it never parses or edits configs.
//
// Privilege: wg-quick needs root. Toggling and stats go through `sudo -n`,
// which is passwordless only because install.sh drops a tightly-scoped rule in
// /etc/sudoers.d (specific tunnel names, no path wildcards). Up/down *status*
// needs no privilege — it is read from /var/run/wireguard/<name>.name exactly
// as wg-quick's own `is_up` check does.

import AppKit

// MARK: - Environment discovery

enum Env {
    // Homebrew prefix (Apple Silicon vs Intel).
    static let brewPrefix: String = {
        for p in ["/opt/homebrew", "/usr/local"] where FileManager.default.isExecutableFile(atPath: "\(p)/bin/wg-quick") {
            return p
        }
        return "/opt/homebrew"
    }()
    static var wgQuick: String { "\(brewPrefix)/bin/wg-quick" }
    static var wg: String { "\(brewPrefix)/bin/wg" }
    static var configDir: String { "\(brewPrefix)/etc/wireguard" }
    static let runDir = "/var/run/wireguard"
}

// MARK: - Shell helper

struct CmdResult { let status: Int32; let out: String; let err: String }

@discardableResult
func run(_ launchPath: String, _ args: [String], timeout: TimeInterval = 20) -> CmdResult {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: launchPath)
    p.arguments = args
    // Give wg-quick a sane PATH (it calls wireguard-go, wg, route, ...).
    var env = ProcessInfo.processInfo.environment
    env["PATH"] = "\(Env.brewPrefix)/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    p.environment = env
    let outPipe = Pipe(), errPipe = Pipe()
    p.standardOutput = outPipe
    p.standardError = errPipe
    do { try p.run() } catch {
        return CmdResult(status: -1, out: "", err: "launch failed: \(error.localizedDescription)")
    }
    // Drain pipes on background queues so a large output can't deadlock waitUntilExit.
    var outData = Data(), errData = Data()
    let g = DispatchGroup()
    g.enter(); DispatchQueue.global().async { outData = outPipe.fileHandleForReading.readDataToEndOfFile(); g.leave() }
    g.enter(); DispatchQueue.global().async { errData = errPipe.fileHandleForReading.readDataToEndOfFile(); g.leave() }
    let deadline = DispatchTime.now() + timeout
    let waiter = DispatchWorkItem { p.waitUntilExit() }
    DispatchQueue.global().async(execute: waiter)
    if waiter.wait(timeout: deadline) == .timedOut {
        p.terminate()
        return CmdResult(status: -2, out: "", err: "timed out after \(Int(timeout))s")
    }
    g.wait()
    return CmdResult(status: p.terminationStatus,
                     out: String(data: outData, encoding: .utf8) ?? "",
                     err: String(data: errData, encoding: .utf8) ?? "")
}

/// sudo -n: never prompts. Fails fast if the sudoers rule is missing.
@discardableResult
func sudo(_ args: [String], timeout: TimeInterval = 20) -> CmdResult {
    run("/usr/bin/sudo", ["-n"] + args, timeout: timeout)
}

// MARK: - Model

struct PeerStat {
    var endpoint: String = ""
    var lastHandshake: Int = 0      // unix seconds, 0 = never
    var rx: Int64 = 0
    var tx: Int64 = 0
}

struct Tunnel {
    let name: String
    var up: Bool
    var utun: String?               // real interface, if we could read it
    var stat: PeerStat?             // best-effort; nil if sudo/stats unavailable
}

// MARK: - Status collection

enum WG {
    /// Tunnel names come from the config dir (readable listing even though the
    /// .conf files themselves are root-only 600).
    static func tunnelNames() -> [String] {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(atPath: Env.configDir) else { return [] }
        return items.filter { $0.hasSuffix(".conf") }
                    .map { String($0.dropLast(5)) }
                    .sorted()
    }

    /// Up iff /var/run/wireguard/<name>.name exists — the same test wg-quick
    /// uses. Existence needs only dir-execute, not file-read, so no sudo.
    static func isUp(_ name: String) -> Bool {
        FileManager.default.fileExists(atPath: "\(Env.runDir)/\(name).name")
    }

    static func utun(_ name: String) -> String? {
        let path = "\(Env.runDir)/\(name).name"
        var raw = try? String(contentsOfFile: path, encoding: .utf8)
        if raw == nil {
            // .name is root-only (-r-------- root:daemon). Read it via the
            // scoped sudo rule (install.sh grants an exact `cat <path>` entry).
            let r = sudo(["/bin/cat", path], timeout: 5)
            if r.status == 0 { raw = r.out }
        }
        guard let s = raw else { return nil }
        let t = s.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.isEmpty ? nil : t
    }

    /// Best-effort peer stats for every up interface via one fixed call:
    /// `sudo -n wg show all dump`. A single fixed command lets the sudoers rule
    /// be an exact literal (no wildcard, which can't reliably match a variable
    /// argument count anyway). Returns utun -> aggregated peer stats.
    ///
    /// `all dump` peer lines have 9 tab-separated fields:
    ///   iface  pubkey  psk  endpoint  allowed-ips  handshake  rx  tx  keepalive
    /// interface lines have 5 (iface priv pub port fwmark) and carry no stats.
    static func allStats() -> [String: PeerStat] {
        let r = sudo([Env.wg, "show", "all", "dump"], timeout: 8)
        guard r.status == 0 else { return [:] }
        var map: [String: PeerStat] = [:]
        for line in r.out.split(separator: "\n") {
            let f = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
            guard f.count >= 9 else { continue }   // peer lines only
            let iface = f[0]
            var s = map[iface] ?? PeerStat()
            if s.endpoint.isEmpty, f[3] != "(none)" { s.endpoint = f[3] }
            s.lastHandshake = max(s.lastHandshake, Int(f[5]) ?? 0)
            s.rx += Int64(f[6]) ?? 0
            s.tx += Int64(f[7]) ?? 0
            map[iface] = s
        }
        return map
    }

    static func snapshot() -> [Tunnel] {
        let stats = allStats()
        return tunnelNames().map { name in
            let up = isUp(name)
            let ut = up ? utun(name) : nil
            let st = (up && ut != nil) ? stats[ut!] : nil
            return Tunnel(name: name, up: up, utun: ut, stat: st)
        }
    }

    /// Returns nil on success, or an error message.
    static func toggle(_ name: String, up: Bool) -> String? {
        let r = sudo([Env.wgQuick, up ? "up" : "down", name], timeout: 45)
        if r.status == 0 { return nil }
        if r.status == 1 && r.err.lowercased().contains("password") {
            return "sudo needs a password — the passwordless rule isn't installed.\nRun: sudo bash ~/wg-menubar/install.sh"
        }
        let msg = (r.err.isEmpty ? r.out : r.err).trimmingCharacters(in: .whitespacesAndNewlines)
        return msg.isEmpty ? "wg-quick exited with status \(r.status)" : msg
    }

    /// Quick probe: is `sudo -n` usable for our commands (rule installed)?
    static func sudoReady() -> Bool {
        // `sudo -n -l <cmd>` exits 0 if allowed without a password, non-zero otherwise.
        run("/usr/bin/sudo", ["-n", "-l", Env.wgQuick, "up", tunnelNames().first ?? "wg0"], timeout: 5).status == 0
    }
}

// MARK: - Formatting

func humanBytes(_ n: Int64) -> String {
    if n <= 0 { return "0 B" }
    let units = ["B", "KiB", "MiB", "GiB", "TiB"]
    var v = Double(n), i = 0
    while v >= 1024 && i < units.count - 1 { v /= 1024; i += 1 }
    return i == 0 ? "\(n) B" : String(format: "%.2f %@", v, units[i])
}

func agoString(_ unix: Int) -> String {
    if unix == 0 { return "never" }
    let d = Int(Date().timeIntervalSince1970) - unix
    if d < 0 { return "just now" }
    if d < 60 { return "\(d)s ago" }
    if d < 3600 { return "\(d / 60)m \(d % 60)s ago" }
    if d < 86400 { return "\(d / 3600)h \((d % 3600) / 60)m ago" }
    return "\(d / 86400)d ago"
}

// MARK: - App

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private let menu = NSMenu()
    private var tunnels: [Tunnel] = []
    private var sudoReady = true    // optimistic until the background probe says otherwise
    private var refreshTimer: Timer?
    private var menuTimer: Timer?
    private let workQueue = DispatchQueue(label: "wg.refresh", qos: .userInitiated)
    private var busy = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)  // no Dock icon
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        menu.delegate = self
        statusItem.menu = menu
        updateIcon()
        refresh()
        // Keep the menu-bar glyph honest even when the menu is closed.
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 10, repeats: true) { [weak self] _ in
            self?.refresh()
        }
    }

    private func updateIcon() {
        guard let button = statusItem.button else { return }
        let anyUp = tunnels.contains { $0.up }
        let symbol = anyUp ? "lock.shield.fill" : "lock.open"
        let img = NSImage(systemSymbolName: symbol, accessibilityDescription: anyUp ? "VPN on" : "VPN off")
        img?.isTemplate = true
        button.image = img
        button.toolTip = anyUp ? "WireGuard: connected" : "WireGuard: off"
    }

    private func refresh() {
        workQueue.async { [weak self] in
            let snap = WG.snapshot()
            let ready = WG.sudoReady()
            DispatchQueue.main.async {
                self?.tunnels = snap
                self?.sudoReady = ready
                self?.updateIcon()
                if self?.menu.numberOfItems ?? 0 > 0 { self?.rebuildMenu() }
            }
        }
    }

    // Rebuild every time the menu opens so it's fresh, then kick an async refresh.
    func menuNeedsUpdate(_ menu: NSMenu) {
        rebuildMenu()
        refresh()
    }

    // While the menu is open, refresh every 1s so stats stay live. The timer
    // must be added in .common mode — the default mode is suspended while a
    // menu is tracking, so a plain scheduledTimer would never fire here.
    func menuWillOpen(_ menu: NSMenu) {
        menuTimer?.invalidate()
        let t = Timer(timeInterval: 1, repeats: true) { [weak self] _ in self?.refresh() }
        RunLoop.main.add(t, forMode: .common)
        menuTimer = t
    }

    func menuDidClose(_ menu: NSMenu) {
        menuTimer?.invalidate()
        menuTimer = nil
    }

    private func rebuildMenu() {
        menu.removeAllItems()

        let title = NSMenuItem(title: "WireGuard (wg-quick)", action: nil, keyEquivalent: "")
        title.isEnabled = false
        menu.addItem(title)
        menu.addItem(.separator())

        if tunnels.isEmpty {
            let none = NSMenuItem(title: "No tunnels in \(Env.configDir)", action: nil, keyEquivalent: "")
            none.isEnabled = false
            menu.addItem(none)
        }

        for t in tunnels {
            let item = NSMenuItem(title: "\(t.up ? "●" : "○")  \(t.name)   \(t.up ? "connected" : "off")",
                                  action: #selector(toggleTunnel(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = t.name
            item.state = t.up ? .on : .off
            if busy { item.isEnabled = false }
            menu.addItem(item)

            if t.up, let s = t.stat {
                addDetail("Endpoint:  \(s.endpoint.isEmpty ? "—" : s.endpoint)")
                addDetail("Handshake:  \(agoString(s.lastHandshake))")
                addDetail("Transfer:  ↓ \(humanBytes(s.rx))   ↑ \(humanBytes(s.tx))")
                if let ut = t.utun { addDetail("Interface:  \(ut)") }
            } else if t.up {
                addDetail("(stats unavailable — re-run install.sh to refresh the sudo rule)")
            }
        }

        menu.addItem(.separator())

        if !sudoReady {
            let warn = NSMenuItem(title: "⚠︎ Passwordless sudo not set up — run install.sh",
                                  action: #selector(openInstallHelp), keyEquivalent: "")
            warn.target = self
            menu.addItem(warn)
            menu.addItem(.separator())
        }

        let refreshItem = NSMenuItem(title: "Refresh", action: #selector(manualRefresh), keyEquivalent: "r")
        refreshItem.target = self
        menu.addItem(refreshItem)

        let quit = NSMenuItem(title: "Quit", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        menu.addItem(quit)
    }

    private func addDetail(_ text: String) {
        let item = NSMenuItem(title: "    \(text)", action: nil, keyEquivalent: "")
        item.isEnabled = false
        let attr = NSAttributedString(string: "    \(text)", attributes: [
            .font: NSFont.menuFont(ofSize: NSFont.smallSystemFontSize),
            .foregroundColor: NSColor.secondaryLabelColor,
        ])
        item.attributedTitle = attr
        menu.addItem(item)
    }

    @objc private func toggleTunnel(_ sender: NSMenuItem) {
        guard let name = sender.representedObject as? String, !busy else { return }
        let current = tunnels.first { $0.name == name }?.up ?? false
        busy = true
        rebuildMenu()
        workQueue.async { [weak self] in
            let err = WG.toggle(name, up: !current)
            let snap = WG.snapshot()
            DispatchQueue.main.async {
                self?.busy = false
                self?.tunnels = snap
                self?.updateIcon()
                self?.rebuildMenu()
                if let err = err { self?.alert("Could not \(current ? "deactivate" : "activate") \(name)", err) }
            }
        }
    }

    @objc private func manualRefresh() { refresh() }

    @objc private func openInstallHelp() {
        alert("Passwordless sudo not configured",
              "Toggling tunnels needs a scoped, passwordless sudo rule.\n\nRun:\n  sudo bash ~/wg-menubar/install.sh\n\nUntil then, activating a tunnel would fail (sudo -n does not prompt).")
    }

    private func alert(_ title: String, _ info: String) {
        let a = NSAlert()
        a.messageText = title
        a.informativeText = info
        a.alertStyle = .warning
        a.addButton(withTitle: "OK")
        NSApp.activate(ignoringOtherApps: true)
        a.runModal()
    }
}

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.run()

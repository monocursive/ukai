// Ukai Menu. The signed CLI owns all authority, sessions and credentials.
import AppKit
import UserNotifications

struct Session: Decodable, Sendable {
    let id: String
    let workspace: String
    let active: Bool
    let phase: String?
    struct Recovery: Decodable, Sendable { let status: String }
    let recovery: Recovery?
    var needsAttention: Bool { recovery?.status == "incomplete" || recovery?.status == "cleanup_pending" }
    let development: Grants?
    struct Grants: Decodable, Sendable { let listen: Int? }
    var shortName: String {
        URL(fileURLWithPath: workspace).lastPathComponent + "  ·  " + id.prefix(12)
    }
}
enum CLI {
    static let executable = Bundle.main.bundleURL.deletingLastPathComponent()
        .appendingPathComponent("Ukai.app/Contents/MacOS/ukai")
    static func run(_ arguments: [String]) throws -> Data {
        let process = Process(), pipe = Pipe()
        process.executableURL = executable
        process.currentDirectoryURL = FileManager.default.homeDirectoryForCurrentUser
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardInput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        let bytes = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw NSError(domain: "Ukai", code: Int(process.terminationStatus),
                userInfo: [NSLocalizedDescriptionKey: "Ukai could not complete this action. Review the attempt in Terminal."])
        }
        return bytes
    }
    static func sessions() throws -> [Session] {
        try JSONDecoder().decode([Session].self, from: run(["sessions", "--all", "--json"]))
    }
    static func credentials() throws -> [String] {
        try JSONDecoder().decode([String].self, from: run(["auth", "ls", "--json"]))
    }
}

@MainActor final class Menu: NSObject, NSApplicationDelegate {
    private let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    private var known: Set<String>?
    private var polling = false
    private var timer: Timer?
    private let notifyKey = "notifyAfterRun"
    func applicationDidFinishLaunching(_ notification: Notification) {
        item.button?.title = "Ukai"
        refresh()
        timer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }
    func add(_ menu: NSMenu, _ text: String, _ action: Selector? = nil, _ value: String? = nil) {
        let row = NSMenuItem(title: text, action: action, keyEquivalent: "")
        row.representedObject = value
        row.target = self
        menu.addItem(row)
    }
    func refresh() {
        guard !polling else { return }
        polling = true
        Task {
            defer { polling = false }
            let menu = NSMenu()
            do {
                let rows = try await Task.detached(priority: .utility) { try CLI.sessions() }.value
                let active = rows.filter(\.active)
                let finished = rows.filter { !$0.active }
                item.button?.title = active.isEmpty ? "Ukai" : "Ukai \(active.count)"
                let unresolved = finished.filter(\.needsAttention)
                if !unresolved.isEmpty {
                    item.button?.title = "Ukai ⚠︎"
                    add(menu, "Cleanup unverified (\(unresolved.count))")
                    for row in unresolved.prefix(6) { add(menu, row.shortName, #selector(review), row.id) }
                    menu.addItem(.separator())
                }
                add(menu, active.isEmpty ? "No active attempts" : "Active attempts")
                for row in active {
                    let sub = NSMenu()
                    let parent = NSMenuItem(title: row.shortName, action: nil, keyEquivalent: "")
                    parent.submenu = sub
                    menu.addItem(parent)
                    if let port = row.development?.listen {
                        add(sub, "Open preview", #selector(openPreview), String(port))
                    }
                    add(sub, "Review", #selector(review), row.id)
                    add(sub, "Stop attempt", #selector(stop), row.id)
                }
                menu.addItem(.separator())
                add(menu, "Recent attempts")
                for row in finished.prefix(6) { add(menu, row.shortName, #selector(review), row.id) }
                if let known, UserDefaults.standard.bool(forKey: notifyKey) {
                    for row in finished.prefix(8) where !known.contains(row.id) {
                        let report = try? await Task.detached { try CLI.run(["review",row.id,"--json"]) }.value
                        let info = report.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String:Any] }
                        let details = info?["details"] as? [String:Any]
                        let denials = details?["denials"] as? [String:Int]
                        let msg = UNMutableNotificationContent()
                        msg.title = (denials?.isEmpty == false || row.phase == "refused") ? "Review Ukai permissions" : "Ukai attempt ended"
                        if row.needsAttention { msg.title = "Ukai cleanup unverified" }
                        if row.recovery?.status == "verified" { msg.title = "Ukai guardian verified cleanup" }
                        msg.body = row.shortName + " · Review in the Ukai menu."
                        try? await UNUserNotificationCenter.current().add(UNNotificationRequest(identifier: row.id, content: msg, trigger: nil))
                    }
                }
                known = Set(finished.map(\.id))
            } catch {
                add(menu,"Cannot read sessions. Check the adjacent Ukai.app.")
            }
            menu.addItem(.separator())
            add(menu, "Manage credentials…", #selector(credentials))
            add(menu, UserDefaults.standard.bool(forKey: notifyKey) ? "Disable notifications" : "Enable notifications…", #selector(toggleNotifications))
            add(menu, "Quit Ukai Menu", #selector(quit))
            item.menu = menu
        }
    }
    @objc func toggleNotifications() {
        Task {
            let enabled = UserDefaults.standard.bool(forKey: notifyKey)
            if enabled { UserDefaults.standard.set(false, forKey: notifyKey) }
            else {
                let granted = try? await UNUserNotificationCenter.current().requestAuthorization(options: .alert)
                UserDefaults.standard.set(granted == true, forKey: notifyKey)
            }
            refresh()
        }
    }
    @objc func openPreview(_ sender: NSMenuItem) {
        guard let port = sender.representedObject as? String, UInt16(port) != nil,
              let url = URL(string:"http://127.0.0.1:\(port)/") else { return }
        NSWorkspace.shared.open(url)
    }
    func execute(_ args: [String], title: String) {
        Task {
            do {
                let data = try await Task.detached {try CLI.run(args)}.value
                let alert = NSAlert()
                alert.messageText = title
                let scroll = NSScrollView(frame: NSRect(x:0,y:0,width:530,height:260))
                let text = NSTextView(frame: scroll.bounds)
                text.isEditable = false
                text.isVerticallyResizable = true
                text.font = NSFont.monospacedSystemFont(ofSize: 11, weight: .regular)
                text.string = String(decoding: data.prefix(96*1024), as: UTF8.self)
                scroll.hasVerticalScroller = true
                scroll.documentView = text
                alert.accessoryView = scroll
                NSApp.activate()
                alert.runModal()
                refresh()
            } catch { NSAlert(error:error).runModal() }
        }
    }
    @objc func review(_ sender: NSMenuItem) {
        if let id = sender.representedObject as? String { execute(["review",id], title:"Attempt review") }
    }
    @objc func stop(_ sender: NSMenuItem) {
        if let id = sender.representedObject as? String { execute(["stop",id], title:"Stop request") }
    }
    @objc func credentials() {
        Task {
            do {
                let ids = try await Task.detached { try CLI.credentials() }.value
                let alert = NSAlert()
                alert.messageText = ids.isEmpty ? "No saved credentials" : "Saved credential names"
                alert.informativeText = "Use ukai auth set in Terminal to add credentials. Removing one deletes its local source and stops future use by the vault."
                let choice = NSPopUpButton(frame:NSRect(x:0,y:0,width:290,height:30))
                choice.addItems(withTitles:ids)
                alert.addButton(withTitle:"Close")
                if !ids.isEmpty {alert.accessoryView = choice; alert.addButton(withTitle:"Remove…")}
                NSApp.activate()
                guard alert.runModal() == .alertSecondButtonReturn, let id = choice.titleOfSelectedItem else {return}
                let confirm = NSAlert()
                confirm.messageText = "Remove \(id) from this Mac?"
                confirm.addButton(withTitle:"Cancel")
                confirm.addButton(withTitle:"Remove credential")
                if confirm.runModal() == .alertSecondButtonReturn {
                    _ = try await Task.detached {try CLI.run(["auth","rm",id])}.value
                }
            } catch {NSAlert(error:error).runModal()}
        }
    }
    @objc func quit() {NSApp.terminate(nil)}
}

if CommandLine.arguments.contains("--check") {
    let rows = try CLI.sessions()
    let ids = try CLI.credentials()
    print("Ukai Menu checked \(rows.count) sessions and \(ids.count) credential names")
} else {
    let app = NSApplication.shared
    let delegate = Menu()
    app.setActivationPolicy(.accessory)
    app.delegate = delegate
    app.run()
}

// Self-test of quitting from a desktop (scripts/check_quit.sh): the real
// LoginApp with a stand-in session engine that opens a desktop and then
// reports "ended"/"quit", as ⌘Q in the desktop does. The sign-in app must quit
// on its own within a few seconds. Session Tools is pointed at a folder that
// does not exist, so quitting never asks studio Houdini to stop; the
// password file is a temporary one and the shortcut stand-ins never touch the
// system's ⌘Space.
import AppKit

let environment = ProcessInfo.processInfo.environment
let limit = Double(environment["QUIT_TEST_LIMIT"] ?? "12") ?? 12
let started = Date()
func note(_ text: String) {
    FileHandle.standardError.write("[quit +\(Int(Date().timeIntervalSince(started) * 1000)) ms] \(text)\n".data(using: .utf8)!)
}

ClaudeOverlay.shared.spotlight = SpotlightShortcut(
    isEnabled: { _ in false },
    setEnabled: { _, _ in 0 },
    getValue: { _, character, key, modifiers in character.pointee = 32; key.pointee = 49; modifiers.pointee = 0; return 0 })

final class QuitProbe: LoginApp {
    override func applicationDidFinishLaunching(_ notification: Notification) {
        super.applicationDidFinishLaunching(notification)
        note("launched; starting the stand-in engine")
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { self.startBroker() }
    }
    override func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let reply = super.applicationShouldTerminate(sender)
        note("applicationShouldTerminate -> \(reply == .terminateNow ? "now" : reply == .terminateLater ? "later" : "cancel")")
        return reply
    }
    override func applicationWillTerminate(_ notification: Notification) {
        note("applicationWillTerminate")
        super.applicationWillTerminate(notification)
    }
}

// The verdict: still running after the limit means the bug.
DispatchQueue.global().asyncAfter(deadline: .now() + limit) {
    note("FAIL: still running \(Int(limit)) s after launch")
    exit(2)
}
let app = NSApplication.shared
let delegate = QuitProbe()
app.setActivationPolicy(.regular)
app.delegate = delegate
app.run()

// Behavioural self-test of the Claude Code overlay (scripts/check_overlay.sh).
// Opens the real panel and sends prompts as if typed. A stand-in CLI records
// its arguments and the stream-json message it gets on stdin, then replays a
// recorded Claude Code run (streamed reply, a Bash tool call and its result,
// plan usage, the result). Checks the chat, the usage wheel and its
// breakdown, the model menu, point-and-ask, screenshots taken while the panel
// is open (simulated in a folder of their own) and the ⌘Space hand-off
// (stand-in Spotlight calls). Writes the panel as PNG, light and dark. This
// binary has its own defaults domain; the app's settings are not touched.
import AppKit

// Stand-in for SkyLight's symbolic hot key 64 (Spotlight): bound to ⌘Space
// (keycode 49, Command) and enabled until the overlay turns it off.
// Stand-in system hot keys: 64 Spotlight (⌘Space), 65 Finder search (⌥⌘Space).
var fakeEnabled: [Int32: Bool] = [64: true, 65: true]
var fakeModifiers: [Int32: UInt32] = [64: 0x10_0000, 65: 0x18_0000]
var fakeChanges: [String] = []
var fakeSpotlightEnabled: Bool {
    get { fakeEnabled[64]! }
    set { fakeEnabled[64] = newValue }
}
let fakeSpotlight = SpotlightShortcut(
    isEnabled: { fakeEnabled[$0] ?? false },
    setEnabled: { hotKey, on in fakeEnabled[hotKey] = on; fakeChanges.append("\(hotKey) \(on ? "on" : "off")"); return 0 },
    getValue: { hotKey, character, key, modifiers in
        character.pointee = 32; key.pointee = 49; modifiers.pointee = fakeModifiers[hotKey] ?? 0; return 0 })

let output = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : NSTemporaryDirectory()
let environment = ProcessInfo.processInfo.environment
let argumentsLog = environment["OVERLAY_ARGS"] ?? ""
let stdinLog = environment["OVERLAY_STDIN"] ?? ""
let controlLog = environment["OVERLAY_CONTROL"] ?? ""
let screenshots = environment["RUST_PCOIP_SCREENSHOT_DIR"] ?? NSTemporaryDirectory()
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let project = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("overlay-selftest-project")
try? FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
for key in ["overlayUsage", "overlayModel", "overlayDefaultModel", "overlayAppearance", "overlaySession"] { UserDefaults.standard.removeObject(forKey: key) }
UserDefaults.standard.set(project.path, forKey: "overlayProject")
// An earlier chat in this project's history (a temporary history root).
// Another project's chat, named in the app, for the chats menu.
let otherProject = URL(fileURLWithPath: NSTemporaryDirectory()).appendingPathComponent("overlay_selftest.other")
if environment["RUST_PCOIP_CLAUDE_PROJECTS"] != nil {
    try? FileManager.default.createDirectory(at: otherProject, withIntermediateDirectories: true)
    let other = ClaudeOverlay.historyFolder(for: otherProject)
    try? FileManager.default.createDirectory(at: other, withIntermediateDirectories: true)
    let lines = [
        #"{"type":"user","uuid":"root-1","cwd":"\#(otherProject.path)","message":{"role":"user","content":"Plot the spike outlines"}}"#,
        #"{"type":"assistant","uuid":"reply-1","parentUuid":"root-1","message":{"role":"assistant","content":[{"type":"text","text":"Plotted both outlines."}]}}"#,
        #"{"type":"custom-title","customTitle":"Spike outlines","sessionId":"other-chat"}"#,
    ].joined(separator: "\n") + "\n"
    try? lines.write(to: other.appendingPathComponent("other-chat.jsonl"), atomically: true, encoding: .utf8)
    // An older fork of the same conversation (same first message): not listed.
    let fork = [
        #"{"type":"user","uuid":"root-1","cwd":"\#(otherProject.path)","message":{"role":"user","content":"Plot the spike outlines"}}"#,
        #"{"type":"custom-title","customTitle":"Spike outlines","sessionId":"older-fork"}"#,
    ].joined(separator: "\n") + "\n"
    try? fork.write(to: other.appendingPathComponent("older-fork.jsonl"), atomically: true, encoding: .utf8)
    try? FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -7200)],
                                           ofItemAtPath: other.appendingPathComponent("older-fork.jsonl").path)
    try? FileManager.default.setAttributes([.modificationDate: Date(timeIntervalSinceNow: -3600)],
                                           ofItemAtPath: other.appendingPathComponent("other-chat.jsonl").path)
}
if environment["RUST_PCOIP_CLAUDE_PROJECTS"] != nil {
    let folder = ClaudeOverlay.historyFolder(for: project).path
    try? FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
    let history = [
        #"{"type":"user","message":{"role":"user","content":"Which nodes in /obj/rig cook slowest?"}}"#,
        #"{"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"The scatter chain: scatter1 takes most of the cook."}]}}"#,
    ].joined(separator: "\n") + "\n"
    try? history.write(toFile: folder + "/earlier.jsonl", atomically: true, encoding: .utf8)
}
UserDefaults.standard.set(true, forKey: "overlayAllowTools")
UserDefaults.standard.set(true, forKey: "overlaySidebarOpen")
// Stored chats load on the spot here, so the checks can read them at once.
ChatSession.loadsInBackground = false

var failures: [String] = []
func check(_ condition: Bool, _ message: String) {
    if !condition { failures.append(message) }
}
func after(_ seconds: Double, _ then: @escaping () -> Void) {
    DispatchQueue.main.asyncAfter(deadline: .now() + seconds, execute: then)
}
func whenIdle(_ then: @escaping () -> Void) {
    if ClaudeOverlay.shared.isRunning { after(0.05) { whenIdle(then) } } else { after(0.3, then) }
}
func render(_ name: String, _ appearance: NSAppearance.Name) {
    guard let view = ClaudeOverlay.shared.panelView else { return }
    view.window?.appearance = NSAppearance(named: appearance)
    view.layoutSubtreeIfNeeded()
    view.display()
    guard let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) else { return }
    NSAppearance(named: appearance)?.performAsCurrentDrawingAppearance { view.cacheDisplay(in: view.bounds, to: bitmap) }
    if let png = bitmap.representation(using: .png, properties: [:]) {
        try? png.write(to: URL(fileURLWithPath: output).appendingPathComponent(name))
    }
}
/// A screenshot as macOS saves one: a PNG with the screen-capture attribute.
func fakeScreenshot(_ name: String, marked: Bool) {
    let image = NSImage(size: NSSize(width: 320, height: 200), flipped: false) { rect in
        NSColor(srgbRed: 0.2, green: 0.5, blue: 0.9, alpha: 1).setFill()
        rect.fill()
        return true
    }
    guard let tiff = image.tiffRepresentation, let png = NSBitmapImageRep(data: tiff)?.representation(using: .png, properties: [:]) else { return }
    let path = screenshots + "/" + name
    try? png.write(to: URL(fileURLWithPath: path))
    if marked {
        let value: [UInt8] = [1]
        setxattr(path, "com.apple.metadata:kMDItemIsScreenCapture", value, value.count, 0, 0)
    }
}
func runs() -> [String] {
    ((try? String(contentsOfFile: argumentsLog, encoding: .utf8)) ?? "").split(separator: "\n").map(String.init)
}
func messages() -> [[String: Any]] {
    ((try? String(contentsOfFile: stdinLog, encoding: .utf8)) ?? "").split(separator: "\n").compactMap {
        (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any]
    }
}
/// Control requests and responses the overlay wrote to the CLI.
func controls() -> [[String: Any]] {
    ((try? String(contentsOfFile: controlLog, encoding: .utf8)) ?? "").split(separator: "\n").compactMap {
        (try? JSONSerialization.jsonObject(with: Data($0.utf8))) as? [String: Any]
    }
}
func whenAsked(_ then: @escaping () -> Void, tries: Int = 100) {
    if !ClaudeOverlay.shared.waitingPermissions.isEmpty || tries == 0 { after(0.2, then) } else { after(0.05) { whenAsked(then, tries: tries - 1) } }
}
func content(_ message: [String: Any]) -> [[String: Any]] {
    (message["message"] as? [String: Any])?["content"] as? [[String: Any]] ?? []
}

// Markdown typesetting: a reply with every kind of block, rendered on its
// own in light and dark (overlay-markdown-*.png).
let markdownSample = """
## Spike outlines

The spikes come from **two** scatter passes and a *jitter* on `@pscale`. See [the docs](https://www.sidefx.com).

1. Scatter on the gauntlet surface
2. Copy the spike asset
   - align to `@N`
   - scale by `@pscale`
3. Merge and cache

> Keep the frame range at 1001–1100.

| Node | Cook | Share |
|---|---|---|
| scatter1 | 41 ms | 62 % |
| copy_spikes | 18 ms | 27 % |

```vex
// grow the spikes over time
float t = fit(@Frame, 1001, 1100, 0, 1);
v@P += v@N * chf("length") * t; // "not a // comment"
```

---
Done.
"""
func renderView(_ view: NSView, _ name: String, _ appearance: NSAppearance.Name) {
    let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 568, height: 1000), styleMask: [.borderless], backing: .buffered, defer: false)
    let host = RoundedBox(radius: 0, fill: Palette.background, border: nil)
    window.contentView = host
    window.appearance = NSAppearance(named: appearance)
    view.translatesAutoresizingMaskIntoConstraints = false
    host.addSubview(view)
    NSLayoutConstraint.activate([
        view.leadingAnchor.constraint(equalTo: host.leadingAnchor, constant: 16),
        view.trailingAnchor.constraint(equalTo: host.trailingAnchor, constant: -16),
        view.topAnchor.constraint(equalTo: host.topAnchor, constant: 16),
    ])
    host.layoutSubtreeIfNeeded()
    let height = view.fittingSize.height + 32
    window.setContentSize(NSSize(width: 568, height: height))
    host.layoutSubtreeIfNeeded()
    guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { return }
    NSAppearance(named: appearance)?.performAsCurrentDrawingAppearance { host.cacheDisplay(in: host.bounds, to: bitmap) }
    if let png = bitmap.representation(using: .png, properties: [:]) {
        try? png.write(to: URL(fileURLWithPath: output).appendingPathComponent(name))
    }
    view.removeFromSuperview()
}
DispatchQueue.main.async {
    let kinds = Markdown.blocks(markdownSample).map { block -> String in
        switch block {
        case .text: return "text"
        case .heading(let level, _): return "h\(level)"
        case .code(let language, _): return "code:\(language)"
        case .quote: return "quote"
        case .table(let rows): return "table:\(rows.count)x\(rows.first?.count ?? 0)"
        case .rule: return "rule"
        }
    }
    print("markdown blocks: \(kinds)")
    check(kinds == ["h2", "text", "quote", "table:3x3", "code:vex", "rule", "text"], "markdown blocks are parsed wrongly: \(kinds)")
    let list = Markdown.prose("1. one\n2. two\n   - inner\n3. three").string
    check(list == "1.\tone\n2.\ttwo\n◦\tinner\n3.\tthree", "list markers are wrong: \(list.debugDescription)")
    let colours = CodeHighlighter.highlight(#"v@P += 1; // "x""#, language: "vex")
    check(colours.attribute(.foregroundColor, at: 0, effectiveRange: nil) as? NSColor == CodeHighlighter.attribute
          && colours.attribute(.foregroundColor, at: 10, effectiveRange: nil) as? NSColor == CodeHighlighter.comment,
          "VEX is not coloured (attribute, comment)")
    let reply = AssistantView()
    reply.setMarkdown(markdownSample)
    renderView(reply, "overlay-markdown-light.png", .aqua)
    renderView(reply, "overlay-markdown-dark.png", .darkAqua)
}

// Activity folding: thinking with no text and two tool calls between your
// message and the reply fold into one line once the reply comes.
DispatchQueue.main.async {
    let chat = ChatView()
    chat.addUser("Check the cache")
    chat.setWorking(true)
    chat.startThinking().finish()
    chat.startTool(id: "a", name: "Bash", summary: "ls cache")
    chat.finishTool(id: "a", ok: true, detail: nil)
    chat.startTool(id: "b", name: "Read", summary: "cache/log.txt")
    chat.finishTool(id: "b", ok: false, detail: "missing")
    let open = chat.transcript()
    check(open.contains { $0.hasPrefix("activity: ") && $0.hasSuffix("(folded)") }, "the steps are not folded by default while Claude works")
    chat.addAssistant("The cache is incomplete.")
    chat.setWorking(false)
    let folded = chat.transcript()
    print("folded: \(folded.prefix(6))")
    check(folded.contains("activity: Thought for 1 s · Bash, Read · 1 failed (folded)"), "the steps did not fold into one summary line")
}

// A stored chat loading in the background: a message sent meanwhile stays
// below the history when it arrives.
DispatchQueue.main.async {
    let file = ClaudeOverlay.historyFolder(for: project).appendingPathComponent("earlier.jsonl")
    let session = ChatSession(overlay: ClaudeOverlay.shared, project: project, id: "earlier")
    ChatSession.loadsInBackground = true
    session.loadHistory(from: file)
    ChatSession.loadsInBackground = false
    session.page.addUser("Sent while loading")
    after(1.5) {
        let lines = session.page.lines()
        check(lines.last == "user: Sent while loading" && lines.contains("user: Which nodes in /obj/rig cook slowest?")
              && !lines.contains("note: Loading…"), "background history load out of order: \(lines)")
    }
}

// Streaming feel: 60 chunks arrive at once; they should be drawn in a batch,
// and a code block before the growing text should keep its view.
let streamProbe = AssistantView()
var streamDraws = 0
var streamCodeView: NSView?
DispatchQueue.main.async {
    streamProbe.setMarkdown("```sh\necho hi\n```\nStart")
    streamCodeView = streamProbe.arrangedSubviews.first
    streamProbe.onChange = { streamDraws += 1 }
    for index in 0..<60 { streamProbe.appendStreamed(" \(index)") }
}

DispatchQueue.main.async {
    let overlay = ClaudeOverlay.shared
    // The real Spotlight calls, read only.
    print("spotlight: \(overlay.spotlightStatus)")
    check(overlay.spotlightStatus.hasPrefix("calls found: true"), "SkyLight's symbolic hot key calls are missing")
    // ⌘Space hand-off with the stand-in (the real shortcut is never touched).
    overlay.spotlight = fakeSpotlight
    overlay.isSessionProcess = { _ in true }   // a session window in front
    overlay.frontmostChanged()
    check(overlay.claimsCommandSpace && !fakeSpotlightEnabled, "⌘Space not taken over while the session is in front")
    check(overlay.claimsContextSpace && fakeEnabled[65] == false, "⌥⌘Space not taken from Finder while the session is in front")
    check(UserDefaults.standard.array(forKey: "overlaySuspendedSpotlight") as? [Int] == [64, 65], "no crash marker while Spotlight is off")
    overlay.isSessionProcess = { _ in false }  // another app in front
    overlay.frontmostChanged()
    check(!overlay.claimsCommandSpace && fakeSpotlightEnabled, "⌘Space not given back to Spotlight")
    check(!overlay.claimsContextSpace && fakeEnabled[65] == true, "⌥⌘Space not given back to Finder")
    check(UserDefaults.standard.object(forKey: "overlaySuspendedSpotlight") == nil, "crash marker left behind")
    fakeSpotlightEnabled = false
    fakeEnabled[65] = false
    UserDefaults.standard.set([64, 65], forKey: "overlaySuspendedSpotlight")
    fakeSpotlight.recoverAfterCrash()
    check(fakeSpotlightEnabled && fakeEnabled[65] == true, "Spotlight and Finder search not restored after a crash")
    fakeSpotlightEnabled = false
    UserDefaults.standard.set(true, forKey: "overlaySuspendedSpotlight")  // an older build's marker
    fakeSpotlight.recoverAfterCrash()
    check(fakeSpotlightEnabled, "Spotlight not restored from an older build's marker")
    fakeModifiers[64] = 0x4_0000  // Spotlight moved to ⌃Space: leave it alone
    fakeModifiers[65] = 0x8_0000  // Finder search moved to ⌥Space: leave it alone
    overlay.isSessionProcess = { _ in true }
    overlay.frontmostChanged()
    check(fakeSpotlightEnabled && fakeEnabled[65] == true, "a system shortcut turned off although it does not use the overlay's keys")
    overlay.isSessionProcess = { _ in false }
    overlay.frontmostChanged()
    check(!overlay.claimsCommandSpace, "⌘Space still registered")
    print("spotlight hand-off (stand-in): changes \(fakeChanges)")
    check(fakeChanges == ["64 off", "65 off", "64 on", "65 on", "64 on", "65 on", "64 on"], "unexpected system shortcut changes \(fakeChanges)")

    overlay.toggle()
    check(overlay.panelView?.window?.isVisible == true, "the panel did not open")
    check(overlay.panelView?.window?.isOpaque == true, "the panel is still translucent")
    // A new chat: nothing guessed from the project's newest file.
    let fresh = overlay.transcript()
    check(fresh.contains { $0.hasSuffix("· new chat") }, "the panel should open on a new chat")
    check(!fresh.contains { $0.hasPrefix("user: ") }, "a chat was loaded without being chosen")
    // Choose the earlier chat from the chats sidebar.
    overlay.chat?.setSidebarOpen(true, animated: false)
    let side = overlay.chat?.sidebar.transcript() ?? []
    print("sidebar: \(side)")
    check(side.first == "project: overlay-selftest-project", "the sidebar does not start on this project")
    check(side.contains("group: Today") && side.contains("chat: Which nodes in /obj/rig cook slowest?"),
          "the earlier chat is not listed under Today")
    render("overlay-sidebar-light.png", .aqua)
    render("overlay-sidebar-dark.png", .darkAqua)
    overlay.pickFromSidebar("earlier")
    check(overlay.chat?.sidebarOpen == true, "the docked sidebar closed when a chat was chosen")
    // Two different conversations with one name: each row shows its time.
    let twins = ChatSidebar()
    twins.setChats([ChatSidebar.Chat(id: "a", title: "Handoff review", date: Date(), open: false),
                    ChatSidebar.Chat(id: "b", title: "Handoff review", date: Date(timeIntervalSinceNow: -60), open: false),
                    ChatSidebar.Chat(id: "c", title: "Latency audit", date: Date(), open: false)])
    let twinRows = twins.transcript().filter { $0.hasPrefix("chat: ") }
    check(twinRows.filter { $0.hasPrefix("chat: Handoff review · ") }.count == 2 && twinRows.contains("chat: Latency audit"),
          "chats sharing a name are not told apart: \(twinRows)")
    check(ChatSidebar.dayLabel(Date(timeIntervalSinceNow: -86_400)) == "Yesterday"
          && ChatSidebar.dayLabel(Date(timeIntervalSinceNow: -3 * 86_400)) == "3 days ago", "day groups are wrong")
    let empty = overlay.transcript()
    print(empty.joined(separator: "\n"))
    check(empty.contains("user: Which nodes in /obj/rig cook slowest?")
          && empty.contains("assistant: The scatter chain: scatter1 takes most of the cook."), "the earlier chat was not loaded")
    check(empty.contains("faded rows: 0"), "earlier messages are drawn faded (grey)")
    check(empty.contains("wheel: hidden=false session=- weekly=- context=- window=-"), "the usage wheel is hidden before any usage")
    check(empty.contains("model: Default"), "the model menu does not start on Default")
    // The appearance toggle: dark, light, then back to the system's.
    check(empty.contains { $0.hasPrefix("appearance: system") }, "the panel does not start by matching the system")
    overlay.chat?.setAppearance("dark")
    check(overlay.transcript().contains("appearance: dark (window dark)"), "the panel did not switch to dark")
    overlay.chat?.setAppearance("light")
    check(overlay.transcript().contains("appearance: light (window light)"), "the panel did not switch to light")
    overlay.chat?.setAppearance("system")
    check(overlay.panelView?.window?.appearance == nil, "the panel did not go back to the system's appearance")
    render("overlay-empty-dark.png", .darkAqua)
    render("overlay-history-light.png", .aqua)
    overlay.chat?.type("Run echo overlay-check")
    overlay.chat?.submit()
    check(overlay.isRunning, "the CLI did not start")
    whenIdle {
        let first = overlay.transcript()
        print(first.joined(separator: "\n"))
        check(first.contains("user: Run echo overlay-check"), "the prompt is missing")
        print("streaming: \(streamDraws) draws for 60 chunks")
        check(streamDraws <= 2, "streamed chunks are drawn one by one (\(streamDraws) draws)")
        check(streamProbe.text.hasSuffix("Start" + (0..<60).map { " \($0)" }.joined()), "streamed text lost")
        check(streamProbe.arrangedSubviews.first === streamCodeView, "the code block was rebuilt while text streamed after it")
        check(first.contains("tool: Bash ok"), "no finished Bash tool row")
        check(first.contains("assistant: The command ran and printed `overlay-check`."), "the reply is not shown in full")
        check(first.filter { $0 == "assistant: The command ran and printed `overlay-check`." }.count == 1, "the streamed reply was duplicated")
        // From the recording: five-hour 0 %, weekly 17 %; the last request
        // used 34 370 of 1 000 000 context tokens.
        check(first.contains("wheel: hidden=false session=0.0 weekly=0.17 context=0.03437 window=1000000"),
              "the usage wheel does not show the plan and context usage")
        // A subscription login (the recording's): plan usage, no dollars.
        check(first.contains("footer: 3.7 s · 5-hour limit 0 % used"), "the footer should show time and the 5-hour limit")
        check(!first.contains { $0.contains("$") }, "dollar amounts shown on a subscription")
        check(ClaudeOverlay.isSubscription(apiKeySource: "none") && !ClaudeOverlay.isSubscription(apiKeySource: "ANTHROPIC_API_KEY"),
              "subscription and API-key logins are not told apart")
        check(first.contains("working: false"), "still shown as working")
        check(first.contains("model: Default (Opus 5.5)"), "the default model is not named from the run")
        let breakdown = overlay.chat?.usageBreakdown().map { "\($0.title): \($0.detail)" } ?? []
        print(breakdown.joined(separator: "\n"))
        check(breakdown.contains("Context: 34k of 1M tokens · 3 %"), "breakdown: context")
        check(breakdown.contains { $0.hasPrefix("Current session (5 hours): 0 % · resets ") }, "breakdown: 5-hour window")
        check(breakdown.contains { $0.hasPrefix("This week: 17 % · resets ") }, "breakdown: weekly window")
        check(!breakdown.contains { $0.hasPrefix("This chat") }, "breakdown: no cost on a subscription")
        if let run = runs().first {
            for flag in ["-p", "--input-format stream-json", "--output-format stream-json", "--verbose", "--include-partial-messages",
                         "--permission-prompt-tool stdio", "--permission-mode auto", "--resume earlier",
                         #"--settings {"permissions":{"allow":["mcp__houdini_session__*"],"ask":["mcp__houdini_session__publish_asset_package","mcp__houdini_session__publish_rig_from_mac"]}}"#,
                         "--mcp-config "] {
                check(run.contains(flag), "first run lacks \(flag)")
            }
            check(!run.contains("--continue"), "the first run should resume the chosen chat, not the newest")
            if let path = run.range(of: "--mcp-config ").map({ String(run[$0.upperBound...].prefix { $0 != " " }) }),
               let data = FileManager.default.contents(atPath: path),
               let config = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] {
                check((config["mcpServers"] as? [String: Any])?["houdini_session"] != nil && config["preferences"] == nil,
                      "the MCP config does not carry just the app's servers")
                let mode = (try? FileManager.default.attributesOfItem(atPath: path))?[.posixPermissions] as? Int
                check(mode == 0o600, "the MCP config is not owner-only")
            } else {
                failures.append("the MCP config file is missing")
            }
            check(!run.contains("--model"), "Default should not pass --model")
            check(!run.contains("Run echo"), "the prompt should go on stdin, not in the arguments")
        }
        check(controls().first.flatMap { ($0["request"] as? [String: Any])?["subtype"] as? String } == "initialize",
              "the overlay did not initialize the control protocol")
        check(overlay.engineAlive, "the Claude Code process did not stay for the next message")
        let firstMessage = messages().first.map(content) ?? []
        check(firstMessage.count == 1 && firstMessage.first?["text"] as? String == "Run echo overlay-check",
              "stdin did not carry the prompt as a text block")
        render("overlay-after-first-dark.png", .darkAqua)
        render("overlay-after-first-light.png", .aqua)
        // The breakdown the wheel opens.
        overlay.chat?.showUsageBreakdown()
        if let popover = NSApp.windows.first(where: { String(describing: type(of: $0)).contains("Popover") }),
           let view = popover.contentView, let bitmap = view.bitmapImageRepForCachingDisplay(in: view.bounds) {
            view.cacheDisplay(in: view.bounds, to: bitmap)
            try? bitmap.representation(using: .png, properties: [:])?.write(to: URL(fileURLWithPath: output + "/usage-breakdown.png"))
            popover.orderOut(nil)
        } else {
            failures.append("the usage breakdown did not open")
        }

        // Point-and-ask (G3): replies as `houdini_context.py pointer` gives them.
        let outside: [String: Any] = ["panes": [], "pointer": ["pane": NSNull()], "selected": [], "frame": 1.0]
        check(ClaudeOverlay.describe(outside, connection: "local") == nil, "a pointer outside Houdini still made context")
        let overNode: [String: Any] = ["panes": [], "selected": [], "frame": 1.0, "pointer": [
            "pane": "NetworkEditor", "network": "/obj", "node": "/obj/rust_pcoip_probe", "node_type": "geo", "part": "node"]]
        overlay.applyPointerReply(overNode, connection: "studio")
        check(overlay.transcript().contains("context: /obj/rust_pcoip_probe"), "the context chip does not name the node")

        // A screenshot taken while the panel is open, and an ordinary file.
        fakeScreenshot("Screenshot overlay-selftest.png", marked: true)
        fakeScreenshot("not-a-screenshot.png", marked: false)
        after(2.5) {
            let pending = overlay.transcript()
            check(pending.contains("attachments: Screenshot overlay-selftest (image/png)"), "the screenshot was not attached")
            render("overlay-attachment-dark.png", .darkAqua)
            // Haiku for the next message.
            overlay.chat?.setModel("haiku")
            overlay.chat?.type("And once more")
            overlay.chat?.submit()
            whenIdle {
                let second = overlay.transcript()
                print(second.joined(separator: "\n"))
                let all = runs()
                check(all.count == 2, "expected two CLI runs, got \(all.count)")
                if all.count == 2 {
                    check(all[1].contains("--resume 7fa7cdce-23b2-4125-a780-78979299f4c6"), "second run should resume the reported session")
                    check(all[1].contains("--model haiku"), "second run should use the chosen model")
                }
                let sent = messages().count == 2 ? content(messages()[1]) : []
                let text = sent.first { $0["type"] as? String == "text" }?["text"] as? String ?? ""
                check(text.hasPrefix("[Context from the live Houdini session, read when I opened this chat: pointer over node /obj/rust_pcoip_probe (geo) in the network editor; frame 1; studio Houdini]")
                      && text.hasSuffix("And once more"), "the second prompt was not sent with the pointer context")
                let image = sent.first { $0["type"] as? String == "image" }?["source"] as? [String: Any]
                check(image?["media_type"] as? String == "image/png" && (image?["data"] as? String).flatMap { Data(base64Encoded: $0) }.map {
                    NSImage(data: $0)?.size == NSSize(width: 320, height: 200) } == true,
                      "the screenshot was not sent as an image block")
                check(second.contains("user: And once more [1 image]"), "the sent image is not shown in the chat")
                check(!second.contains { $0.hasPrefix("attachments:") }, "attachments stayed after sending")
                check(second.contains("note: 📍 sent with pointer context"), "no note that context was sent")
                check(!second.contains { $0.hasPrefix("context: ") }, "the context chip stayed after sending")
                check(second.contains("footer: 3.7 s · 5-hour limit 0 % used"), "the footer after the second run")
                render("overlay-after-second-dark.png", .darkAqua)
                render("overlay-after-second-light.png", .aqua)

                // A tool that needs approval: a card, Allow, the answer back on stdin.
                overlay.chat?.type("This needs approval")
                overlay.chat?.submit()
                whenAsked {
                    let asking = overlay.transcript()
                    check(asking.contains("permission: Bash waiting"), "no permission card for the Bash command")
                    render("overlay-permission-dark.png", .darkAqua)
                    render("overlay-permission-light.png", .aqua)
                    overlay.waitingPermissions.first?.answer(true)
                    whenIdle {
                        let allowed = overlay.transcript()
                        print(allowed.suffix(14).joined(separator: "\n"))
                        check(allowed.contains("permission: Bash allowed"), "the card does not show the answer")
                        check(allowed.contains("assistant: Created it."), "the reply after the approval is missing")
                        let answer = controls().last { $0["type"] as? String == "control_response" }?["response"] as? [String: Any]
                        let decision = answer?["response"] as? [String: Any]
                        check(answer?["request_id"] as? String == "perm-1" && decision?["behavior"] as? String == "allow"
                              && (decision?["updatedInput"] as? [String: Any])?["command"] as? String == "touch made-by-overlay.txt",
                              "the approval did not go back to the CLI")
                        check(runs().count == 2, "the approval restarted the CLI")

                        // Stop: an interrupt, and the process stays.
                        overlay.chat?.type("Run echo overlay-check")
                        overlay.chat?.submit()
                        overlay.stop()
                        whenIdle {
                            let stopped = overlay.transcript()
                            check(controls().contains { ($0["request"] as? [String: Any])?["subtype"] as? String == "interrupt" },
                                  "stop did not send an interrupt")
                            check(stopped.contains("note: Stopped."), "no note that the answer was stopped")
                            check(overlay.engineAlive && runs().count == 2, "stop ended or restarted the process")

                            // Thinking: one collapsed row, finished, not repeated by the complete message.
                            overlay.chat?.type("Please think first")
                            overlay.chat?.submit()
                            check(overlay.transcript().contains("working: true"), "not shown as working")
                            whenIdle {
                                let thought = overlay.transcript()
                                print(thought.suffix(8).joined(separator: "\n"))
                                check(thought.filter { $0.hasPrefix("thinking: ") } == ["thinking: done"], "thinking is not one finished row")
                                check(thought.contains("assistant: Short answer."), "the answer after thinking is missing")

                                // Steering: a message sent while Claude works is queued, then taken in.
                                let runsBefore = runs().count
                                overlay.chat?.type("Run echo overlay-check")
                                overlay.chat?.submit()
                                overlay.chat?.type("Also mention bananas")
                                overlay.chat?.submit()
                                check(overlay.transcript().contains("user: Also mention bananas [queued]"), "a message sent while working is not shown queued")
                                check(overlay.isRunning, "sending while working stopped the answer")
                                whenIdle {
                                    let steered = overlay.transcript()
                                    check(steered.contains("user: Also mention bananas"), "the queued message was not taken in")
                                    check(runs().count == runsBefore, "steering restarted the CLI")
                                    check(messages().last.map(content)?.first?["text"] as? String == "Also mention bananas",
                                          "the queued message did not reach the CLI")
                                    // Steps between messages fold into one line once the reply comes.
                                    let folded = steered.filter { $0.hasPrefix("activity: ") }
                                    print("activity rows: \(folded)")
                                    render("overlay-steering-light.png", .aqua)
                                render("overlay-thinking-light.png", .aqua)

                // Retry the newest message: Claude Code restarts cut just before it.
                let userRows = overlay.chat?.page.userRows ?? []
                let sentRows = userRows.filter { $0.messageID != nil }
                check(userRows.last?.offers == ["retry", "edit"] && sentRows.dropLast().allSatisfy { $0.offers == ["edit"] }
                      && userRows.first?.offers == [], "Retry should be offered on the newest message only, Edit on messages with ids")
                let lastRow = userRows.last
                let retryAnchor = lastRow?.anchor ?? "?"
                let runsBeforeRetry = runs().count
                lastRow?.pressRetry()
                whenIdle {
                    let retried = overlay.transcript()
                    check(runs().count == runsBeforeRetry + 1, "retry did not restart Claude Code")
                    check(runs().last?.contains("--resume-session-at \(retryAnchor)") == true, "retry did not resume before the message")
                    check(retried.filter { $0.hasPrefix("user: Also mention bananas") }.count == 1, "retry left the old message behind")
                    // Edit an earlier message: it and what followed are replaced.
                    let rows = overlay.chat?.page.userRows ?? []
                    let target = rows.first { $0.text == "Please think first" }
                    let editAnchor = target?.anchor ?? "?"
                    target?.pressEdit()
                    check(overlay.chat?.isEditing == true, "Edit did not put the message in the composer")
                    overlay.chat?.type("Please think twice")
                    overlay.chat?.submit()
                    whenIdle {
                        let edited = overlay.transcript()
                        check(runs().last?.contains("--resume-session-at \(editAnchor)") == true, "edit did not resume before the message")
                        check(!edited.contains("user: Please think first") && !edited.contains { $0.hasPrefix("user: Also mention bananas") }
                              && edited.contains("user: Please think twice"), "edit did not replace the message and what followed")
                        check(overlay.chat?.isEditing == false, "still editing after sending")
                        render("overlay-edit-light.png", .aqua)

                // The sidebar's project picker: the other project's named chat.
                overlay.chat?.setSidebarOpen(true, animated: false)
                overlay.fillSidebar(browsing: otherProject.path)
                let otherSide = overlay.chat?.sidebar.transcript() ?? []
                print("sidebar (other project): \(otherSide)")
                check(otherSide.first == "project: " + otherProject.lastPathComponent, "the picker does not show the other project")
                check(otherSide.contains("chat: Spike outlines"), "the other project's named chat is not listed")
                check(otherSide.filter { $0 == "chat: Spike outlines" }.count == 1, "an older fork of a chat is listed again")
                do {
                    overlay.pickFromSidebar("other-chat")
                    let opened = overlay.transcript()
                    check(opened.contains("assistant: Plotted both outlines."), "the chosen chat's history is not shown")
                    check(UserDefaults.standard.string(forKey: "overlayProject") == otherProject.path, "choosing the chat did not switch the project")
                    check(opened.contains { $0.contains("Spike outlines") }, "the header does not name the chosen chat")
                }
                // The chat that was answering keeps its process in the background;
                // switching back is instant, with its rows as they were.
                check(!overlay.engineAlive && overlay.liveEngines == 1, "switching chats ended the other chat's process")
                let before = overlay.sessions.first { $0.id == "7fa7cdce-23b2-4125-a780-78979299f4c6" }
                if let back = before {
                    let switchStart = Date()
                    overlay.activate(back)
                    let elapsed = Date().timeIntervalSince(switchStart)
                    print(String(format: "switch back: %.3f s", elapsed))
                    check(overlay.transcript().contains("user: Please think twice") && overlay.engineAlive,
                          "switching back did not bring the running chat back as it was")
                    check(elapsed < 0.2, "switching back took \(elapsed) s")
                } else {
                    failures.append("the earlier chat's session is gone")
                }
                // Nothing on screen may hold the panel wider than it is: closing
                // the sidebar shrinks it by exactly the sidebar's width, with long
                // content everywhere (a long activity line fought the animation and
                // crashed the app on 2026-10-12).
                if let chat = overlay.chat, let window = chat.window {
                    let long = String(repeating: "very_long_name_", count: 12)
                    chat.setWorking(true)
                    for index in 0..<40 {
                        chat.startTool(id: "wide-\(index)", name: "mcp__houdini_session__\(long)\(index)", summary: "x")
                    }
                    chat.setWorking(true, label: "Using \(long)…")
                    chat.setContext("/obj/" + long + "/" + long)
                    for _ in 0..<15 { chat.addAttachment(NSImage(size: NSSize(width: 64, height: 64)), name: long) }
                    chat.setFooter(long + long)
                    chat.addAssistant("```" + long + "\nprint('x')\n```")
                    chat.sidebar.setProjects([ChatSidebar.Project(name: long + long, path: "/" + long)], selected: 0)
                    let open = window.frame.width
                    chat.setSidebarOpen(false, animated: false)
                    let closed = window.frame.width
                    // The chat must fit the window (a view refusing to shrink makes
                    // it overflow while the frame still says 600).
                    chat.layoutSubtreeIfNeeded()
                    let windowWidth = window.contentView?.bounds.width ?? 0
                    let chatWidth = chat.bounds.width
                    // Views that refuse to shrink and are wider than the chat (code
                    // inside code blocks scrolls sideways, so it is left out).
                    var holders: [String] = []
                    let room = windowWidth - 32
                    func walk(_ view: NSView) {
                        if let scroll = view as? NSScrollView, scroll.hasHorizontalScroller { return }
                        if view.isHidden { return }
                        if !(view.superview is NSButton), view.contentCompressionResistancePriority(for: .horizontal).rawValue >= 500,
                           view.intrinsicContentSize.width > room {
                            holders.append("\(type(of: view)) \(Int(view.intrinsicContentSize.width))")
                        }
                        view.subviews.forEach(walk)
                    }
                    walk(chat)
                    chat.setSidebarOpen(true, animated: false)
                    print("panel width: open \(open), closed \(closed) (chat \(chatWidth) in \(windowWidth)), reopened \(window.frame.width); holders \(holders)")
                    check(chatWidth <= windowWidth + 0.5, "the chat overflows the panel (\(chatWidth) in \(windowWidth))")
                    check(closed == open - ChatSidebar.width && window.frame.width == open,
                          "the panel did not shrink and grow by the sidebar's width (open \(open), closed \(closed))")
                    check(holders.isEmpty, "views hold the panel wider than the chat: \(holders)")
                    chat.setWorking(false)
                }
                // Writing to a Claude Code process that has exited fails quietly.
                ClaudeOverlay.ignoreBrokenPipes()
                let pipe = Pipe()
                try? pipe.fileHandleForReading.close()
                let wrote = (try? pipe.fileHandleForWriting.write(contentsOf: Data("x\n".utf8))) != nil
                check(!wrote, "writing to a closed pipe should fail, not succeed")
                print(failures.isEmpty ? "PASS overlay self-test" : "FAIL overlay self-test:\n- " + failures.joined(separator: "\n- "))
                exit(failures.isEmpty ? 0 : 1)
                    }
                }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
app.run()

import AppKit
import Carbon

/// Claude Code over the remote desktop (IDEAS.md F1). ⌘Space while the
/// session is in front (or ⌥⌘K anywhere) shows a chat panel above every
/// window, including the fullscreen session; ⌥⌘Space (⇧⌥⌘K) also offers what
/// the pointer is over as context. Each chat is a `ChatSession`: its own
/// `claude` CLI process in streaming mode inside the chat's project folder (by
/// default Houdini Session Tools), with the Claude app's MCP servers — the
/// Houdini tools — and its permission prompts answered here (Allow / Deny
/// cards). Chats run side by side; the sidebar switches the one on screen. The
/// hot key is consumed by the system, so it never reaches the remote desktop;
/// while the panel is key, typing goes to it, not to Linux. Esc hides it.
final class ClaudeOverlay: NSObject, NSWindowDelegate {
    static let shared = ClaudeOverlay()

    private var panel: OverlayPanel?
    private(set) var chat: ChatView?
    /// What the remote pointer is over when the panel opened (IDEAS.md G3).
    private var pointerContext: (summary: String, at: Date)?
    /// The chats this run has opened, and the one on screen.
    private(set) var sessions: [ChatSession] = []
    private(set) var current: ChatSession?
    private var hotKey: EventHotKeyRef?
    private var spaceHotKey: EventHotKeyRef?
    private var shiftSpaceHotKey: EventHotKeyRef?
    private var contextHotKey: EventHotKeyRef?
    private var previous: NSRunningApplication?
    /// Processes whose windows count as "the session" (the desktop and the
    /// offline test desktop), set by the sign-in app.
    var isSessionProcess: (pid_t) -> Bool = { _ in false }
    /// Spotlight's shortcut hand-off (the self-test puts in stand-in calls,
    /// so the real system shortcut is never touched).
    var spotlight = SpotlightShortcut()
    /// How long an idle chat keeps its process.
    static var idleSeconds: TimeInterval = 20 * 60
    /// Signed in with a Claude subscription (not an API key): usage counts
    /// against the plan's limits, so dollar amounts are not shown. Claude Code
    /// reports `apiKeySource: none` for that login, and only it gets plan
    /// limit events.
    var subscription = UserDefaults.standard.object(forKey: "overlaySubscription") as? Bool ?? true {
        didSet { UserDefaults.standard.set(subscription, forKey: "overlaySubscription") }
    }
    static func isSubscription(apiKeySource: String?) -> Bool { apiKeySource == nil || apiKeySource == "none" }
    /// Plan and context usage for the wheel, kept between launches.
    var usage: UsageWheel.Usage = {
        guard let data = UserDefaults.standard.data(forKey: "overlayUsage") else { return .init() }
        return (try? JSONDecoder().decode(UsageWheel.Usage.self, from: data)) ?? .init()
    }() {
        didSet {
            chat?.setUsage(usage)
            if let data = try? JSONEncoder().encode(usage) { UserDefaults.standard.set(data, forKey: "overlayUsage") }
        }
    }

    /// The Claude Code CLI (`RUST_PCOIP_CLAUDE` replaces it in the self-test).
    var claudeURL: URL {
        URL(fileURLWithPath: ProcessInfo.processInfo.environment["RUST_PCOIP_CLAUDE"] ?? NSHomeDirectory() + "/.local/bin/claude")
    }
    /// The Spotlight hand-off's read-only state (self-test).
    var spotlightStatus: String { spotlight.status }
    /// ⌘Space is registered for the overlay right now.
    var claimsCommandSpace: Bool { spaceHotKey != nil }
    /// ⌥⌘Space (open with pointer context) is registered right now.
    var claimsContextSpace: Bool { shiftSpaceHotKey != nil }
    /// The chat on screen is answering.
    var isRunning: Bool { current?.turnRunning ?? false }
    /// The chat on screen has its Claude Code process (between messages too).
    var engineAlive: Bool { current?.engineAlive ?? false }
    /// Chats whose process is alive, on screen or not (self-test).
    var liveEngines: Int { sessions.filter(\.engineAlive).count }
    /// Questions waiting for Allow / Deny in the chat on screen (self-test).
    var waitingPermissions: [PermissionCard] { current?.waitingPermissions ?? [] }
    /// The open chat's contents (`native/selftest`).
    func transcript() -> [String] { chat?.transcript() ?? [] }
    /// The panel, once built.
    var panelView: NSView? { panel?.contentView }
    private var projectURL: URL {
        if let saved = UserDefaults.standard.string(forKey: "overlayProject"),
           FileManager.default.fileExists(atPath: saved) {
            return URL(fileURLWithPath: saved)
        }
        let houdini = NSHomeDirectory() + "/Documents/Codex/Houdini-Session-Tools"
        return URL(fileURLWithPath: FileManager.default.fileExists(atPath: houdini) ? houdini : NSHomeDirectory())
    }

    /// Writing to a Claude Code process that has exited must not kill the app
    /// (and the desktop session with it): ignore SIGPIPE, so the write fails
    /// with EPIPE instead (the session then notices the process ended).
    static func ignoreBrokenPipes() { signal(SIGPIPE, SIG_IGN) }

    /// Hot key ids: 1 ⌥⌘K, 2 ⌘Space, 3 ⌥⌘Space, 4 ⇧⌥⌘K (3 and 4 add context).
    private static let signature = OSType(0x5250_4F43) // "RPOC"

    /// Register ⌥⌘K and ⇧⌥⌘K for the whole system.
    func install() {
        Self.ignoreBrokenPipes()
        var type = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
        InstallEventHandler(GetApplicationEventTarget(), { _, event, _ in
            var id = EventHotKeyID()
            GetEventParameter(event, EventParamName(kEventParamDirectObject), EventParamType(typeEventHotKeyID),
                              nil, MemoryLayout<EventHotKeyID>.size, nil, &id)
            let withContext = id.id == 3 || id.id == 4
            DispatchQueue.main.async { ClaudeOverlay.shared.hotKeyPressed(withContext: withContext) }
            return noErr
        }, 1, &type, nil, nil)
        RegisterEventHotKey(UInt32(kVK_ANSI_K), UInt32(cmdKey | optionKey), EventHotKeyID(signature: Self.signature, id: 1),
                            GetApplicationEventTarget(), 0, &hotKey)
        RegisterEventHotKey(UInt32(kVK_ANSI_K), UInt32(cmdKey | optionKey | shiftKey), EventHotKeyID(signature: Self.signature, id: 4),
                            GetApplicationEventTarget(), 0, &contextHotKey)
        // ⌘Space belongs to Spotlight and ⌥⌘Space to Finder's search window;
        // take them only while the session (or this panel) is in front, and
        // give them back the moment anything else is.
        spotlight.recoverAfterCrash()
        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(frontmostChanged),
            name: NSWorkspace.didActivateApplicationNotification, object: nil)
        frontmostChanged()
    }

    private var spaceClaimed = false

    /// Claim ⌘Space while one of our windows is in front, release it otherwise.
    @objc func frontmostChanged() {
        let front = NSWorkspace.shared.frontmostApplication?.processIdentifier ?? 0
        let ours = front == ProcessInfo.processInfo.processIdentifier || isSessionProcess(front)
            || (panel?.isVisible ?? false)
        if ours, !spaceClaimed {
            spaceClaimed = true
            spotlight.suspend()
            RegisterEventHotKey(UInt32(kVK_Space), UInt32(cmdKey), EventHotKeyID(signature: Self.signature, id: 2),
                                GetApplicationEventTarget(), 0, &spaceHotKey)
            RegisterEventHotKey(UInt32(kVK_Space), UInt32(cmdKey | optionKey), EventHotKeyID(signature: Self.signature, id: 3),
                                GetApplicationEventTarget(), 0, &shiftSpaceHotKey)
        } else if !ours, spaceClaimed {
            spaceClaimed = false
            releaseSpaceKeys()
            spotlight.restore()
        }
    }

    private func releaseSpaceKeys() {
        if let key = spaceHotKey { UnregisterEventHotKey(key); spaceHotKey = nil }
        if let key = shiftSpaceHotKey { UnregisterEventHotKey(key); shiftSpaceHotKey = nil }
    }

    /// Give ⌘Space back to Spotlight (app quitting).
    func releaseShortcuts() {
        releaseSpaceKeys()
        spotlight.restore()
    }

    /// ⌘Space / ⌥⌘K toggle the panel; with ⇧ they open it (or, when it is
    /// already open, refresh it) with what the pointer is over as context.
    func hotKeyPressed(withContext: Bool) {
        guard withContext else { toggle(); return }
        if let panel = panel, panel.isVisible {
            readPointerContext()
            panel.makeKey()
            chat?.focusComposer()
        } else {
            show(withContext: true)
        }
    }

    @objc func toggle() {
        if let panel = panel, panel.isVisible { hide() } else { show(withContext: false) }
    }

    private func show(withContext: Bool) {
        let panel = self.panel ?? build()
        self.panel = panel
        previous = NSWorkspace.shared.frontmostApplication
        // Open on the screen under the pointer, at its right edge.
        let mouse = NSEvent.mouseLocation
        let screen = NSScreen.screens.first { NSMouseInRect(mouse, $0.frame, false) } ?? NSScreen.main
        if let area = screen?.visibleFrame {
            let size = panel.frame.size
            panel.setFrameOrigin(NSPoint(x: area.maxX - size.width - 24, y: area.maxY - size.height - 24))
        }
        updateHeader()
        if withContext {
            readPointerContext()
        } else {
            pointerContext = nil
            chat?.setContext(nil)
        }
        watchScreenshots()
        panel.orderFrontRegardless()
        panel.makeKey()
        chat?.focusComposer()
        chat?.scrollToBottom()
    }

    private func hide() {
        stopWatchingScreenshots()
        panel?.orderOut(nil)
        // Give the keyboard back to whatever had it (the session window).
        if let previous = previous, previous != NSRunningApplication.current {
            previous.activate()
        }
        frontmostChanged()
    }

    private func updateHeader() {
        guard let session = current else { return }
        let state = session.turnRunning ? "working" : session.title ?? (session.id == nil ? "new chat" : "this chat")
        chat?.setHeader(project: session.project.lastPathComponent, detail: state)
    }

    private func build() -> OverlayPanel {
        let sidebarOpen = UserDefaults.standard.object(forKey: "overlaySidebarOpen") as? Bool ?? true
        let panel = OverlayPanel(contentRect: NSRect(x: 0, y: 0, width: 600, height: 760),
                                 styleMask: [.nonactivatingPanel, .titled, .closable, .resizable, .fullSizeContentView],
                                 backing: .buffered, defer: false)
        panel.level = .floating
        // Above the fullscreen session window, on every Space.
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.becomesKeyOnlyIfNeeded = false
        panel.titleVisibility = .hidden
        panel.titlebarAppearsTransparent = true
        panel.isMovableByWindowBackground = true
        panel.isReleasedWhenClosed = false
        panel.minSize = NSSize(width: 420, height: 420)
        panel.delegate = self
        panel.onEscape = { [weak self] in
            if self?.chat?.isEditing == true { self?.chat?.cancelEditing() } else { self?.hide() }
        }
        panel.onToggleSidebar = { [weak self] in self?.chat?.toggleSidebar() }
        // Opaque, in the Claude apps' colours (no translucent material).
        panel.isOpaque = true
        panel.backgroundColor = Palette.background
        let background = RoundedBox(radius: 0, fill: Palette.background, border: nil)
        panel.contentView = background
        let chat = ChatView()
        chat.translatesAutoresizingMaskIntoConstraints = false
        background.addSubview(chat)
        NSLayoutConstraint.activate([
            chat.leadingAnchor.constraint(equalTo: background.leadingAnchor),
            chat.trailingAnchor.constraint(equalTo: background.trailingAnchor),
            chat.topAnchor.constraint(equalTo: background.topAnchor),
            chat.bottomAnchor.constraint(equalTo: background.bottomAnchor),
        ])
        chat.onSend = { [weak self] text, images in self?.send(text, images: images) }
        chat.setModel(UserDefaults.standard.string(forKey: "overlayModel"))
        chat.setDefaultModel(UserDefaults.standard.string(forKey: "overlayDefaultModel"))
        chat.onModelChanged = { alias in UserDefaults.standard.set(alias, forKey: "overlayModel") }
        chat.onStop = { [weak self] in self?.current?.stop() }
        chat.onNewChat = { [weak self] in self?.newChat() }
        chat.onSidebarToggled = { [weak self] open in
            UserDefaults.standard.set(open, forKey: "overlaySidebarOpen")
            if open { self?.refreshSidebar() }
        }
        chat.sidebar.onPick = { [weak self] id in self?.pickFromSidebar(id) }
        chat.sidebar.onBrowseProject = { [weak self] index in
            guard let self = self, self.sidebarProjects.indices.contains(index) else { return }
            self.fillSidebar(browsing: self.sidebarProjects[index].path)
        }
        chat.sidebar.onNewChat = { [weak self] in self?.newChatFromSidebar() }
        chat.sidebar.onChooseFolder = { [weak self] in self?.chooseProject() }
        chat.onClose = { [weak self] in self?.hide() }
        chat.onAppearanceChanged = { choice in UserDefaults.standard.set(choice, forKey: "overlayAppearance") }
        chat.setAllowTools(UserDefaults.standard.bool(forKey: "overlayAllowTools"))
        chat.onAllowToolsChanged = { on in UserDefaults.standard.set(on, forKey: "overlayAllowTools") }
        self.chat = chat
        chat.setUsage(usage)
        chat.setAppearance(UserDefaults.standard.string(forKey: "overlayAppearance") ?? "system")
        restoreSession()
        if sidebarOpen { chat.setSidebarOpen(true, animated: false) }
        refreshSidebar()
        return panel
    }

    private func chooseProject() {
        let open = NSOpenPanel()
        open.canChooseDirectories = true
        open.canChooseFiles = false
        open.directoryURL = projectURL
        open.message = "Choose the project folder whose Claude Code chat the overlay continues."
        open.level = .floating
        if open.runModal() == .OK, let url = open.url {
            UserDefaults.standard.set(url.path, forKey: "overlayProject")
            newChat()
        }
    }

    /// A fresh chat in the current project. The chat on screen keeps running
    /// in the background if it is answering.
    private func newChat() {
        if let session = current, session.isBlank, session.project == projectURL { return }
        activate(ChatSession(overlay: self, project: projectURL))
    }

    /// Put a chat on screen: its page (already drawn), header and footer.
    func activate(_ session: ChatSession) {
        chat?.endEditing()
        if !sessions.contains(where: { $0 === session }) { sessions.append(session) }
        current = session
        UserDefaults.standard.set(session.project.path, forKey: "overlayProject")
        chat?.show(session.page)
        chat?.setFooter(session.footer)
        updateHeader()
        saveSession()
        pruneSessions()
        refreshSidebar()
        chat?.focusComposer()
    }

    /// Keep the 12 most recent chats; older idle ones are let go (their
    /// history stays in Claude Code and reopens from the sidebar).
    private func pruneSessions() {
        let idle = sessions.filter { $0 !== current && !$0.engineAlive && !$0.turnRunning }
            .sorted { $0.lastUsed < $1.lastUsed }
        let extra = sessions.count - 12
        guard extra > 0 else { return }
        let drop = idle.prefix(extra)
        sessions.removeAll { session in drop.contains { $0 === session } }
    }

    /// The chat the panel was on last time (in this project), so it picks up
    /// where it left off; otherwise a new chat. It never guesses from the
    /// project's newest file, which may be a thread open in the Claude app.
    private func restoreSession() {
        if let saved = UserDefaults.standard.dictionary(forKey: "overlaySession") as? [String: String],
           saved["project"] == projectURL.path, let id = saved["id"] {
            let file = Self.historyFolder(for: projectURL).appendingPathComponent(id + ".jsonl")
            if FileManager.default.fileExists(atPath: file.path) {
                let session = ChatSession(overlay: self, project: projectURL, id: id, title: Self.chatInfo(file).title)
                activate(session)
                session.loadHistory(from: file)
                return
            }
        }
        activate(ChatSession(overlay: self, project: projectURL))
    }
    private func saveSession() {
        if let session = current, let id = session.id {
            UserDefaults.standard.set(["id": id, "project": session.project.path], forKey: "overlaySession")
        } else {
            UserDefaults.standard.removeObject(forKey: "overlaySession")
        }
    }

    /// A chat got its id (first answer) or a new one.
    func sessionChanged(_ session: ChatSession) {
        if session === current { saveSession() }
        refreshSidebar()
    }
    /// A chat started or finished answering, or asked or got an answer.
    func sessionStatusChanged(_ session: ChatSession) {
        if session === current { updateHeader() }
        refreshSidebar()
    }
    /// A chat asks before using a tool: bring the panel up; a chat that is
    /// not on screen shows "needs you" in the sidebar.
    func permissionAsked(_ session: ChatSession) {
        refreshSidebar()
        if let panel = panel, !panel.isVisible { panel.orderFrontRegardless() }
    }

    // MARK: Chats

    /// Claude Code's history root (`RUST_PCOIP_CLAUDE_PROJECTS` in the self-test).
    static var historyRoot: URL {
        URL(fileURLWithPath: ProcessInfo.processInfo.environment["RUST_PCOIP_CLAUDE_PROJECTS"]
            ?? NSHomeDirectory() + "/.claude/projects")
    }
    /// The history folder Claude Code keeps for a project: its path with every
    /// character other than a letter or digit replaced by "-".
    static func historyFolder(for project: URL) -> URL {
        let name = String(project.path.unicodeScalars.map {
            ($0.isASCII && CharacterSet.alphanumerics.contains($0)) ? Character($0) : "-" })
        return historyRoot.appendingPathComponent(name)
    }

    /// One saved conversation: its session id (the file's name), title, last
    /// change and working folder.
    struct ChatEntry {
        let id: String
        let file: URL
        let title: String
        let date: Date
        let folder: String?
    }

    /// A folder's conversations, newest first, one per conversation. The
    /// Claude app saves each fork of a conversation as a file of its own that
    /// starts with the same messages; only the newest fork is listed.
    static func chats(in folder: URL, limit: Int) -> [ChatEntry] {
        let files = (try? FileManager.default.contentsOfDirectory(
            at: folder, includingPropertiesForKeys: [.contentModificationDateKey, .fileSizeKey], options: [.skipsHiddenFiles])) ?? []
        let dated = files.filter { $0.pathExtension == "jsonl" }.map { url in
            (url, (try? url.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast)
        }.sorted { $0.1 > $1.1 }
        var entries: [ChatEntry] = []
        var roots = Set<String>()
        for (url, date) in dated.prefix(max(limit * 6, 60)) where entries.count < limit {
            let info = chatInfo(url)
            guard let title = info.title else { continue }  // no messages yet
            if let root = info.root, !roots.insert(root).inserted { continue }  // an older fork
            entries.append(ChatEntry(id: url.deletingPathExtension().lastPathComponent, file: url, title: title,
                                     date: date, folder: info.folder))
        }
        return entries
    }

    /// What `chatInfo` read, by file, while the file is unchanged.
    private static var infoCache: [String: (stamp: String, info: (title: String?, folder: String?, root: String?))] = [:]

    /// A conversation's title (the name it was given, else its first prompt),
    /// working folder and root (its first message's id, shared by its forks),
    /// read from the start of the file and its last title.
    static func chatInfo(_ url: URL) -> (title: String?, folder: String?, root: String?) {
        let values = try? url.resourceValues(forKeys: [.contentModificationDateKey, .fileSizeKey])
        let stamp = "\(values?.contentModificationDate?.timeIntervalSince1970 ?? 0)-\(values?.fileSize ?? 0)"
        if let cached = infoCache[url.path], cached.stamp == stamp { return cached.info }
        guard let data = try? Data(contentsOf: url, options: .alwaysMapped) else { return (nil, nil, nil) }
        var named: String?
        if let marker = #""type":"custom-title""#.data(using: .utf8),
           let found = data.range(of: marker, options: .backwards) {
            let start = data[..<found.lowerBound].lastIndex(of: 10).map { $0 + 1 } ?? data.startIndex
            let end = data[found.upperBound...].firstIndex(of: 10) ?? data.endIndex
            if let entry = (try? JSONSerialization.jsonObject(with: data[start..<end])) as? [String: Any] {
                named = entry["customTitle"] as? String
            }
        }
        var first: String?, folder: String?, root: String?
        for line in data.prefix(512 * 1024).split(separator: 10) {
            guard let entry = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else { continue }
            if folder == nil { folder = entry["cwd"] as? String }
            let kind = entry["type"] as? String
            if root == nil, kind == "user" || kind == "assistant", let id = entry["uuid"] as? String { root = id }
            if first == nil, kind == "user", let text = promptText(entry["message"]),
               !text.hasPrefix("<") { first = text }
            if folder != nil, first != nil, root != nil { break }
        }
        let title = (named ?? first).map { text -> String in
            let line = text.split(separator: "\n").first.map(String.init) ?? text
            return line.count > 70 ? String(line.prefix(70)) + "…" : line
        }
        let info = (title: title, folder: folder, root: root)
        infoCache[url.path] = (stamp, info)
        return info
    }

    /// The text of a user or assistant message (string or text blocks).
    static func promptText(_ message: Any?) -> String? {
        guard let message = message as? [String: Any] else { return nil }
        let words: String
        if let string = message["content"] as? String {
            words = string
        } else if let blocks = message["content"] as? [[String: Any]] {
            words = blocks.compactMap { $0["type"] as? String == "text" ? $0["text"] as? String : nil }.joined(separator: "\n")
        } else { return nil }
        let trimmed = words.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    // MARK: Sidebar

    /// The projects the sidebar offers (this one first, then the others with
    /// chats, most recently used first) and the one being browsed.
    private var sidebarProjects: [ChatSidebar.Project] = []
    private var browsedProject = ""
    private var browsedChats: [ChatEntry] = []

    /// Fill the sidebar: projects, and the browsed project's chats (by
    /// default this project's), newest first.
    func fillSidebar(browsing: String?) {
        guard let sidebar = chat?.sidebar else { return }
        let projectURL = current?.project ?? self.projectURL
        let currentFolder = Self.historyFolder(for: projectURL)
        var projects = [ChatSidebar.Project(name: projectURL.lastPathComponent, path: projectURL.path)]
        let folders = ((try? FileManager.default.contentsOfDirectory(
            at: Self.historyRoot, includingPropertiesForKeys: [.contentModificationDateKey], options: [.skipsHiddenFiles])) ?? [])
            .filter { $0.standardizedFileURL != currentFolder.standardizedFileURL }
            .map { ($0, (try? $0.resourceValues(forKeys: [.contentModificationDateKey]))?.contentModificationDate ?? .distantPast) }
            .sorted { $0.1 > $1.1 }
        for (folder, _) in folders where projects.count < 16 {
            guard let path = Self.chats(in: folder, limit: 3).compactMap(\.folder)
                    .first(where: { FileManager.default.fileExists(atPath: $0) }),
                  !projects.contains(where: { $0.path == path }) else { continue }
            projects.append(ChatSidebar.Project(name: (path as NSString).lastPathComponent, path: path))
        }
        sidebarProjects = projects
        browsedProject = browsing ?? projectURL.path
        sidebar.setProjects(projects, selected: projects.firstIndex { $0.path == browsedProject } ?? 0)
        browsedChats = Self.chats(in: Self.historyFolder(for: URL(fileURLWithPath: browsedProject)), limit: 80)
        var rows = browsedChats.map { entry -> ChatSidebar.Chat in
            let session = sessions.first { $0.id == entry.id }
            return ChatSidebar.Chat(id: entry.id, title: session?.title ?? entry.title, date: entry.date,
                                    open: entry.id == current?.id, status: session === current ? nil : session?.status)
        }
        // Chats of this run not saved by Claude Code yet (a new chat's first
        // answer) or no longer among the newest files still show.
        for session in sessions where session.id != nil && session.project.path == browsedProject
            && !rows.contains(where: { $0.id == session.id }) && !session.page.isEmpty {
            rows.insert(ChatSidebar.Chat(id: session.id!, title: session.title ?? "New chat", date: session.lastUsed,
                                         open: session === current, status: session === current ? nil : session.status), at: 0)
        }
        sidebar.setChats(rows)
    }
    /// Fill the sidebar again, keeping the project being browsed.
    func refreshSidebar() {
        guard chat?.sidebarOpen == true else { return }
        fillSidebar(browsing: browsedProject.isEmpty ? nil : browsedProject)
    }

    /// A chat chosen in the sidebar (switching project if it is another's).
    func pickFromSidebar(_ id: String) {
        if let session = sessions.first(where: { $0.id == id }) {
            if session !== current { activate(session) }
            return
        }
        guard let entry = browsedChats.first(where: { $0.id == id }) else { return }
        openChat(entry)
    }

    private func newChatFromSidebar() {
        if browsedProject != projectURL.path, FileManager.default.fileExists(atPath: browsedProject) {
            UserDefaults.standard.set(browsedProject, forKey: "overlayProject")
        }
        newChat()
    }

    /// Continue a saved conversation (in its own project folder). A chat this
    /// run already has comes back as it is (instant, still running if it
    /// was); otherwise its history loads in the background.
    func openChat(_ entry: ChatEntry) {
        if let session = sessions.first(where: { $0.id == entry.id }) {
            activate(session)
            return
        }
        let folder = entry.folder.flatMap { FileManager.default.fileExists(atPath: $0) ? URL(fileURLWithPath: $0) : nil }
        let session = ChatSession(overlay: self, project: folder ?? projectURL, id: entry.id, title: entry.title)
        activate(session)
        session.loadHistory(from: entry.file)
    }

    // MARK: Engine

    /// The Claude app's MCP servers (the Houdini tools), as an `--mcp-config`
    /// file of the app's own `mcpServers`, written owner-only (it may hold
    /// server settings) beside the app's other files.
    private func mcpConfigPath() -> String? {
        let source = ProcessInfo.processInfo.environment["RUST_PCOIP_CLAUDE_APP_CONFIG"]
            ?? NSHomeDirectory() + "/Library/Application Support/Claude/claude_desktop_config.json"
        guard let data = FileManager.default.contents(atPath: source),
              let config = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let servers = config["mcpServers"] as? [String: Any], !servers.isEmpty,
              let out = try? JSONSerialization.data(withJSONObject: ["mcpServers": servers], options: [.sortedKeys]) else { return nil }
        let folder = ProcessInfo.processInfo.environment["RUST_PCOIP_SUPPORT_DIR"]
            ?? NSHomeDirectory() + "/Library/Application Support/Rust PCoIP"
        try? FileManager.default.createDirectory(atPath: folder, withIntermediateDirectories: true)
        let path = folder + "/overlay-mcp.json"
        guard FileManager.default.createFile(atPath: path, contents: out, attributes: [.posixPermissions: 0o600]) else { return nil }
        return path
    }

    /// Model, permission rules and servers: what the process is started with.
    /// The app's threads run in `auto` permission mode; publishing always asks.
    func engineArguments() -> [String] {
        guard let chat = chat else { return [] }
        var arguments = ["--permission-mode", "auto"]
        if let model = chat.selectedModel { arguments += ["--model", model] }
        var permissions: [String: Any] = ["ask": ["mcp__houdini_session__publish_asset_package",
                                                  "mcp__houdini_session__publish_rig_from_mac"]]
        if chat.allowsTools { permissions["allow"] = ["mcp__houdini_session__*"] }
        if let settings = try? JSONSerialization.data(withJSONObject: ["permissions": permissions], options: [.sortedKeys]),
           let text = String(data: settings, encoding: .utf8) {
            arguments += ["--settings", text]
        }
        if let mcp = mcpConfigPath() { arguments += ["--mcp-config", mcp] }
        return arguments
    }

    /// Quitting: end every chat's process.
    func shutdown() {
        sessions.forEach { $0.shutdown() }
    }

    /// Send a prompt (and images) to the chat on screen, as if typed into the
    /// composer, with the pointer context when the chip offers it.
    func send(_ prompt: String, images: [ChatView.Attachment] = []) {
        guard let chat = chat, let session = current else { return }
        guard FileManager.default.isExecutableFile(atPath: claudeURL.path) else {
            chat.addNote("Claude Code CLI not found at ~/.local/bin/claude.")
            return
        }
        var message = prompt
        var note = false
        if chat.contextShown, let context = pointerContext, Date().timeIntervalSince(context.at) < 300 {
            message = "[Context from the live Houdini session, read when I opened this chat: \(context.summary)]\n\n" + prompt
            note = true
            pointerContext = nil
            chat.setContext(nil)
        }
        session.send(shown: prompt, message: message, images: images)
        if note { chat.addNote("📍 sent with pointer context") }
    }
    /// Stop the answer in progress in the chat on screen.
    func stop() { current?.stop() }

    /// Plan usage windows, as the Claude Code app's usage wheel shows.
    func applyRateLimits(_ info: [String: Any]) {
        let windows = info["unifiedWindows"] as? [String: [String: Any]] ?? [:]
        let date = { (value: Any?) in (value as? Double).map { Date(timeIntervalSince1970: $0) } }
        var next = usage
        if let session = windows["five_hour"] {
            next.session = session["utilization"] as? Double
            next.sessionResets = date(session["resetsAt"])
        }
        if let weekly = windows["seven_day"] {
            next.weekly = weekly["utilization"] as? Double
            next.weeklyResets = date(weekly["resetsAt"])
        }
        let others = windows.filter { !["five_hour", "seven_day"].contains($0.key) }
            .compactMapValues { $0["utilization"] as? Double }
        next.otherWindows = others.isEmpty ? nil : others
        next.asOf = Date()
        usage = next
        subscription = true
    }
    /// Context used by the latest request, out of the model's window.
    func applyContextUsage(_ result: [String: Any]) {
        let iterations = (result["usage"] as? [String: Any])?["iterations"] as? [[String: Any]] ?? []
        let models = result["modelUsage"] as? [String: [String: Any]] ?? [:]
        guard let last = iterations.last, let window = models.values.compactMap({ $0["contextWindow"] as? Int }).max(), window > 0 else { return }
        let tokens = ["input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens", "output_tokens"]
            .compactMap { last[$0] as? Int }.reduce(0, +)
        var next = usage
        next.context = Double(tokens) / Double(window)
        next.contextWindow = window
        next.asOf = Date()
        usage = next
    }

    /// A short line describing a tool's input, as the Claude Code app shows.
    static func summary(_ input: [String: Any]) -> String {
        for key in ["command", "path", "paths", "file_path", "query", "pattern", "node_path", "code", "url"] {
            if let value = input[key] {
                let text: String
                if let string = value as? String { text = string }
                else if let list = value as? [String] { text = list.joined(separator: ", ") }
                else { text = "\(value)" }
                let line = text.split(separator: "\n").first.map(String.init) ?? text
                return line.count > 90 ? String(line.prefix(90)) + "…" : line
            }
        }
        if let connection = input["connection"] as? String { return connection }
        return ""
    }

    /// Ask Houdini (studio during a session, else the Mac's) what is under the
    /// mouse pointer: the pane, the node in a network editor, the selection
    /// and frame. Read-only, through the bundled helper and Session Tools.
    private func readPointerContext() {
        pointerContext = nil
        chat?.setContext(nil)
        let tools = ProcessInfo.processInfo.environment["HOUDINI_SESSION_TOOLS"]
            ?? NSHomeDirectory() + "/Documents/Codex/Houdini-Session-Tools"
        let python = tools + "/.venv/bin/python"
        guard let helper = Bundle.main.resourceURL?.appendingPathComponent("houdini_context.py"),
              FileManager.default.isExecutableFile(atPath: python) else { return }
        let front = NSWorkspace.shared.frontmostApplication?.processIdentifier ?? 0
        let connection = isSessionProcess(front) ? "studio" : "local"
        DispatchQueue.global().async { [weak self] in
            let process = Process()
            process.executableURL = URL(fileURLWithPath: python)
            process.arguments = ["-I", helper.path, "pointer", "--connection", connection]
            process.environment = ["HOME": NSHomeDirectory(), "HOUDINI_SESSION_TOOLS": tools]
            let output = Pipe()
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            guard (try? process.run()) != nil else { return }
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard let reply = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return }
            DispatchQueue.main.async { self?.applyPointerReply(reply, connection: connection) }
        }
    }

    // MARK: Screenshots

    /// Screenshots taken while the panel is open are attached to the next
    /// message (shown as thumbnails; remove before sending if unwanted). macOS
    /// marks them with a screen-capture attribute in its save folder.
    private var screenshotWatch: DispatchSourceFileSystemObject?
    private var watchingSince = Date()
    private var seenScreenshots: Set<String> = []
    private var screenshotFolder: URL {
        if let folder = ProcessInfo.processInfo.environment["RUST_PCOIP_SCREENSHOT_DIR"] { return URL(fileURLWithPath: folder) }
        let saved = UserDefaults(suiteName: "com.apple.screencapture")?.string(forKey: "location")
        return URL(fileURLWithPath: saved.map { ($0 as NSString).expandingTildeInPath } ?? NSHomeDirectory() + "/Desktop")
    }
    private func watchScreenshots() {
        stopWatchingScreenshots()
        watchingSince = Date()
        let descriptor = open(screenshotFolder.path, O_EVTONLY)
        guard descriptor >= 0 else { return }
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: descriptor, eventMask: .write, queue: .main)
        source.setEventHandler { [weak self] in
            // The attribute can land just after the file: look again shortly.
            for delay in [0.0, 0.5, 1.5] {
                DispatchQueue.main.asyncAfter(deadline: .now() + delay) { self?.collectScreenshots() }
            }
        }
        source.setCancelHandler { close(descriptor) }
        source.resume()
        screenshotWatch = source
    }
    private func stopWatchingScreenshots() {
        screenshotWatch?.cancel()
        screenshotWatch = nil
    }
    private func collectScreenshots() {
        guard screenshotWatch != nil else { return }
        let files = (try? FileManager.default.contentsOfDirectory(
            at: screenshotFolder, includingPropertiesForKeys: [.creationDateKey], options: [.skipsHiddenFiles])) ?? []
        for url in files where !seenScreenshots.contains(url.path) {
            guard let created = (try? url.resourceValues(forKeys: [.creationDateKey]))?.creationDate,
                  created >= watchingSince.addingTimeInterval(-1),
                  getxattr(url.path, "com.apple.metadata:kMDItemIsScreenCapture", nil, 0, 0, 0) >= 0,
                  let image = NSImage(contentsOf: url) else { continue }
            seenScreenshots.insert(url.path)
            chat?.addAttachment(image, name: url.deletingPathExtension().lastPathComponent)
        }
    }

    /// Offer what the pointer is over as context (the chip above the composer).
    func applyPointerReply(_ reply: [String: Any], connection: String) {
        guard let summary = ClaudeOverlay.describe(reply, connection: connection) else { return }
        pointerContext = (summary, Date())
        chat?.setContext(ClaudeOverlay.chipText(reply) ?? summary)
    }

    /// The chip's short text: the node or pane under the pointer.
    static func chipText(_ reply: [String: Any]) -> String? {
        guard let pointer = reply["pointer"] as? [String: Any] else { return nil }
        if let node = pointer["node"] as? String { return node }
        if let owner = pointer["parameters_of"] as? String { return "parameters of " + owner }
        return (pointer["pane"] as? String).map { "Houdini " + $0 }
    }

    /// A one-line description of the helper's `pointer` reply.
    /// Nil when it says nothing useful (pointer outside Houdini, nothing selected).
    static func describe(_ reply: [String: Any], connection: String) -> String? {
        guard reply["error"] == nil, let pointer = reply["pointer"] as? [String: Any] else { return nil }
        var parts: [String] = []
        let pane = pointer["pane"] as? String
        if let node = pointer["node"] as? String {
            parts.append("pointer over node \(node) (\(pointer["node_type"] as? String ?? "?")) in the network editor")
        } else if let network = pointer["network"] as? String {
            parts.append("pointer over empty space in the network editor at \(network)")
        } else if let owner = pointer["parameters_of"] as? String {
            parts.append("pointer over the parameters of \(owner)")
        } else if let pane = pane {
            parts.append("pointer over the \(pane) pane")
        }
        if let selected = reply["selected"] as? [String], !selected.isEmpty {
            parts.append("selected: " + selected.prefix(5).joined(separator: ", ") + (selected.count > 5 ? "…" : ""))
        }
        guard !parts.isEmpty else { return nil }
        if let frame = reply["frame"] as? Double { parts.append("frame \(Int(frame))") }
        parts.append("\(connection) Houdini")
        return parts.joined(separator: "; ")
    }
}

/// Spotlight's ⌘Space (symbolic hot key 64) and Finder's search window's
/// ⌥⌘Space (65), switched off only while the remote session is in front so
/// those keys can open the overlay there. Uses the private SkyLight calls
/// remote-desktop clients use for shortcut capture. The state is not saved by
/// macOS, but a crash while suspended would leave the shortcuts off until
/// logout, so a marker in the app's defaults (the suspended hot keys) lets
/// the next launch turn them back on.
final class SpotlightShortcut {
    typealias IsEnabled = @convention(c) (Int32) -> Bool
    typealias SetEnabled = @convention(c) (Int32, Bool) -> Int32
    typealias GetValue = @convention(c) (Int32, UnsafeMutablePointer<UInt16>,
                                         UnsafeMutablePointer<UInt16>, UnsafeMutablePointer<UInt32>) -> Int32
    private let isEnabled: IsEnabled?
    private let setEnabled: SetEnabled?
    private let getValue: GetValue?
    /// System hot key → the Space modifiers the overlay needs from it.
    static let taken: [(hotKey: Int32, modifiers: UInt32)] = [(64, 0x10_0000), (65, 0x18_0000)]
    private static let marker = "overlaySuspendedSpotlight"

    init() {
        let sky = dlopen("/System/Library/PrivateFrameworks/SkyLight.framework/SkyLight", RTLD_LAZY)
        isEnabled = dlsym(sky, "CGSIsSymbolicHotKeyEnabled").map { unsafeBitCast($0, to: IsEnabled.self) }
        setEnabled = dlsym(sky, "CGSSetSymbolicHotKeyEnabled").map { unsafeBitCast($0, to: SetEnabled.self) }
        getValue = dlsym(sky, "CGSGetSymbolicHotKeyValue").map { unsafeBitCast($0, to: GetValue.self) }
    }
    /// Stand-in calls instead of SkyLight's (self-test).
    init(isEnabled: @escaping IsEnabled, setEnabled: @escaping SetEnabled, getValue: @escaping GetValue) {
        self.isEnabled = isEnabled
        self.setEnabled = setEnabled
        self.getValue = getValue
    }
    /// The system hot key is enabled and bound to Space (keycode 49) with
    /// exactly these modifiers.
    private func claims(_ hotKey: Int32, _ wanted: UInt32) -> Bool {
        guard let isEnabled = isEnabled, let getValue = getValue, isEnabled(hotKey) else { return false }
        var character: UInt16 = 0, key: UInt16 = 0, modifiers: UInt32 = 0
        return getValue(hotKey, &character, &key, &modifiers) == 0 && key == 49 && modifiers == wanted
    }
    /// The hot keys switched off now (an older build saved `true` for Spotlight).
    private var suspended: [Int32] {
        let saved = UserDefaults.standard.object(forKey: Self.marker)
        if let list = saved as? [Int] { return list.map(Int32.init) }
        return (saved as? Bool) == true ? [64] : []
    }
    func suspend() {
        guard let setEnabled = setEnabled else { return }
        let off = Self.taken.filter { claims($0.hotKey, $0.modifiers) }.map(\.hotKey)
        guard !off.isEmpty else { return }
        UserDefaults.standard.set(Array(Set(suspended + off)).sorted().map(Int.init), forKey: Self.marker)
        for hotKey in off { _ = setEnabled(hotKey, false) }
    }
    func restore() {
        let off = suspended
        guard !off.isEmpty, let setEnabled = setEnabled else { return }
        for hotKey in off { _ = setEnabled(hotKey, true) }
        UserDefaults.standard.removeObject(forKey: Self.marker)
    }
    /// A previous run that quit without restoring (crash) left the marker.
    func recoverAfterCrash() { restore() }
    /// Read-only state for the self-test: the private calls were found, and
    /// whether Spotlight and Finder own ⌘Space and ⌥⌘Space now. Changes nothing.
    var status: String {
        "calls found: \(isEnabled != nil && setEnabled != nil && getValue != nil); Spotlight owns ⌘Space: \(claims(64, 0x10_0000)); Finder search owns ⌥⌘Space: \(claims(65, 0x18_0000))"
    }
}

/// A panel that can take the keyboard while another app stays frontmost.
final class OverlayPanel: NSPanel {
    var onEscape: (() -> Void)?
    var onToggleSidebar: (() -> Void)?
    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        if event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .command,
           event.charactersIgnoringModifiers == "b" {
            onToggleSidebar?()
            return true
        }
        return super.performKeyEquivalent(with: event)
    }
    override var canBecomeKey: Bool { true }
    override func cancelOperation(_ sender: Any?) { onEscape?() }
}

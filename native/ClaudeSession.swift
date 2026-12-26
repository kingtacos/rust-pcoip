import AppKit

/// One chat: its Claude Code process (kept for the next message, started with
/// `--resume` when the chat already exists), its page, and the state of the
/// answer in progress. Chats run side by side: switching to another chat only
/// changes which page is on screen, so an answer keeps going in the
/// background and switching back is instant.
final class ChatSession {
    unowned let overlay: ClaudeOverlay
    let page = ChatPage()
    /// The folder Claude Code runs in (and keeps the chat's history for).
    let project: URL
    /// Claude Code's session id (nil until a new chat's first answer starts).
    var id: String? {
        didSet { if id != oldValue { overlay.sessionChanged(self) } }
    }
    var title: String?
    private(set) var footer = ""
    private(set) var loadingHistory = false

    /// The process, its stdin, and the arguments it was started with (a change
    /// of model or tool rules restarts it between answers).
    private var engine: Process?
    private var engineInput: FileHandle?
    private var engineConfig: [String] = []
    private let writeQueue = DispatchQueue(label: "overlay.claude.stdin")
    /// A message is being answered.
    private(set) var turnRunning = false
    private var stopRequested = false
    private var idleTimer: Timer?
    private var permissionCards: [String: PermissionCard] = [:]
    /// Messages sent while Claude works (steering), by uuid, until Claude
    /// Code reports them started; and whether it reports that at all.
    private var queuedMessages: [String: () -> Void] = [:]
    private var lifecycleSeen = false
    /// The reply being streamed, tool calls and thinking by content-block
    /// index, and this message's thinking rows (so the complete message does
    /// not add them again).
    private var streaming: AssistantView?
    private var streamingTools: [Int: String] = [:]
    private var streamingThinking: [Int: ThinkingRow] = [:]
    private var messageThinking: [ThinkingRow] = []
    private var totalCost = 0.0
    private var costBeforeEngine = 0.0
    private var engineCost = 0.0
    /// When the chat was last used (for keeping recent chats).
    private(set) var lastUsed = Date()

    /// The next start resumes cut after this message (edit / retry).
    private var resumeAt: String?

    init(overlay: ClaudeOverlay, project: URL, id: String? = nil, title: String? = nil) {
        self.overlay = overlay
        self.project = project
        self.id = id
        self.title = title
        page.onEdit = { [weak self] row in
            guard let self = self, self.isCurrent else { return }
            self.overlay.chat?.beginEditing(row.text) { [weak self, weak row] text in
                guard let self = self, let row = row else { return }
                self.rewind(to: row, text: text, attachments: [])
            }
        }
        page.onRetry = { [weak self] row in self?.rewind(to: row, text: row.text, attachments: row.attachments) }
    }

    /// Edit or retry one of your messages: it and everything after it go,
    /// and Claude Code continues the same chat from the message before it
    /// (`--resume-session-at`; the old turns stay in the file as another
    /// branch). Editing the first message starts the chat afresh.
    func rewind(to row: UserMessageRow, text: String, attachments: [ChatView.Attachment]) {
        guard !turnRunning, page.userRows.contains(where: { $0 === row }) else { return }
        let anchor = row.anchor
        page.truncate(from: row)
        stopEngine()
        if let anchor = anchor, id != nil {
            resumeAt = anchor
        } else {
            id = nil
        }
        page.lastMessageID = anchor
        send(shown: text, message: text, images: attachments)
    }

    var isCurrent: Bool { overlay.current === self }
    var engineAlive: Bool { engine?.isRunning ?? false }
    var waitingPermissions: [PermissionCard] { permissionCards.values.filter { $0.state == "waiting" } }
    /// Nothing in it yet: a fresh chat that can be reused for "New chat".
    var isBlank: Bool { id == nil && page.isEmpty && !turnRunning && !loadingHistory }
    /// How the sidebar marks it while it is not on screen.
    var status: String? {
        if !waitingPermissions.isEmpty { return "needs you" }
        return turnRunning ? "working…" : nil
    }

    private func setFooter(_ text: String) {
        footer = text
        if isCurrent { overlay.chat?.setFooter(text) }
    }
    private func statusChanged() {
        lastUsed = Date()
        overlay.sessionStatusChanged(self)
    }

    // MARK: History

    enum HistoryItem {
        /// Your message, its id and the id of the message before it.
        case user(String, id: String?, anchor: String?)
        case assistant(String), thinking(String), tool(id: String, name: String, summary: String)
    }
    struct History {
        var items: [HistoryItem] = []
        var results: [String: (ok: Bool, detail: String?)] = [:]
        /// The newest message's id (where the next message follows on).
        var lastMessageID: String?
    }
    /// Load and draw the stored conversation, read off the main thread.
    static var loadsInBackground = true

    func loadHistory(from file: URL) {
        loadingHistory = true
        let note = page.addNote("Loading…")
        let finish = { [weak self] (history: History?) in
            guard let self = self else { return }
            self.loadingHistory = false
            self.page.remove(note)
            guard let history = history, !history.items.isEmpty else { return }
            // Anything you sent meanwhile stays below the stored chat.
            self.page.batchAtTop { self.show(history) }
            if self.page.lastMessageID == nil { self.page.lastMessageID = history.lastMessageID }
        }
        if Self.loadsInBackground {
            DispatchQueue.global(qos: .userInitiated).async {
                let history = Self.parseHistory(file)
                DispatchQueue.main.async { finish(history) }
            }
        } else {
            finish(Self.parseHistory(file))
        }
    }

    private func show(_ history: History) {
        let shown = history.items.suffix(80)
        page.addDivider(shown.count < history.items.count
            ? "Earlier in this chat (latest \(shown.count) of \(history.items.count))" : "Earlier in this chat")
        for item in shown {
            switch item {
            case .user(let text, let id, let anchor): page.addUser(text, id: id, anchor: anchor)
            case .assistant(let text): page.addAssistant(text)
            case .thinking(let text): page.addThinking(text)
            case .tool(let id, let name, let summary):
                page.startTool(id: id, name: name, summary: summary)
                if let result = history.results[id] { page.finishTool(id: id, ok: result.ok, detail: result.detail) }
            }
        }
    }

    /// The conversation as Claude Code stored it: the branch that ends at its
    /// latest entry (followed back through `parentUuid`, so rewound or edited
    /// turns do not appear), with tool calls and their outcomes. Internal
    /// entries (meta, side chains, tags such as command wrappers) are left out.
    static func parseHistory(_ file: URL) -> History? {
        guard let data = try? Data(contentsOf: file) else { return nil }
        var rows: [[String: Any]] = []
        var byID: [String: Int] = [:]
        for line in data.split(separator: 10) {
            guard let entry = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] else { continue }
            if let id = entry["uuid"] as? String { byID[id] = rows.count }
            rows.append(entry)
        }
        let isMessage = { (entry: [String: Any]) in
            ["user", "assistant"].contains(entry["type"] as? String ?? "") && entry["isSidechain"] as? Bool != true
        }
        // Entries without ids (older or hand-written files) are read in order.
        var chain: [[String: Any]]
        if let last = rows.lastIndex(where: { isMessage($0) && $0["uuid"] != nil }) {
            chain = []
            var index: Int? = last
            var seen = Set<Int>()
            while let at = index, !seen.contains(at) {
                seen.insert(at)
                chain.append(rows[at])
                index = (rows[at]["parentUuid"] as? String).flatMap { byID[$0] }
            }
            chain.reverse()
        } else {
            chain = rows
        }
        var history = History()
        var previous: String?
        let clip = { (text: String) in text.count > 4000 ? String(text.prefix(4000)) + "…" : text }
        let hidden = { (text: String) in text.isEmpty || text.hasPrefix("<") || text.hasPrefix("[Request interrupted") }
        for entry in chain where isMessage(entry) {
            // The message before each of yours is where an edit resumes.
            let anchor = previous
            let entryID = entry["uuid"] as? String
            defer { if let entryID = entryID { previous = entryID; history.lastMessageID = entryID } }
            guard entry["isMeta"] as? Bool != true else { continue }
            let user = entry["type"] as? String == "user"
            let content = (entry["message"] as? [String: Any])?["content"]
            if let text = content as? String {
                let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
                if !hidden(trimmed) {
                    history.items.append(user ? .user(clip(trimmed), id: entryID, anchor: anchor) : .assistant(clip(trimmed)))
                }
                continue
            }
            for block in content as? [[String: Any]] ?? [] {
                switch block["type"] as? String {
                case "text":
                    let text = (block["text"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    if !hidden(text) {
                        history.items.append(user ? .user(clip(text), id: entryID, anchor: anchor) : .assistant(clip(text)))
                    }
                case "thinking":
                    let text = (block["thinking"] as? String ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    if !text.isEmpty { history.items.append(.thinking(clip(text))) }
                case "tool_use":
                    if let id = block["id"] as? String {
                        history.items.append(.tool(id: id, name: block["name"] as? String ?? "tool",
                                                   summary: ClaudeOverlay.summary(block["input"] as? [String: Any] ?? [:])))
                    }
                case "tool_result":
                    if let id = block["tool_use_id"] as? String {
                        var detail = block["content"] as? String
                        if detail == nil, let parts = block["content"] as? [[String: Any]] {
                            detail = parts.compactMap { $0["text"] as? String }.joined(separator: "\n")
                        }
                        history.results[id] = (block["is_error"] as? Bool != true, detail)
                    }
                default: break
                }
            }
        }
        return history
    }

    // MARK: Engine

    /// Start the chat's process (resuming its session when there is one) and
    /// tell it this panel answers its permission prompts.
    private func startEngine(_ config: [String]) -> Bool {
        var arguments = ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose",
                         "--include-partial-messages", "--permission-prompt-tool", "stdio", "--replay-user-messages"] + config
        if let id = id {
            arguments += ["--resume", id]
            if let at = resumeAt { arguments += ["--resume-session-at", at] }
        }
        resumeAt = nil
        let process = Process()
        process.executableURL = overlay.claudeURL
        process.arguments = arguments
        process.currentDirectoryURL = project
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        let input = Pipe()
        process.standardInput = input
        var buffer = Data()
        output.fileHandleForReading.readabilityHandler = { [weak self, weak process] handle in
            let chunk = handle.availableData
            guard !chunk.isEmpty else { handle.readabilityHandler = nil; return }
            buffer.append(chunk)
            while let newline = buffer.firstIndex(of: 10) {
                let line = buffer.prefix(upTo: newline)
                buffer.removeSubrange(...newline)
                if let event = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] {
                    DispatchQueue.main.async {
                        guard let self = self, let process = process, process === self.engine else { return }
                        self.handle(event)
                    }
                }
            }
        }
        process.terminationHandler = { [weak self] finished in
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { self?.engineEnded(finished) }
        }
        do {
            try process.run()
        } catch {
            return false
        }
        engine = process
        engineInput = input.fileHandleForWriting
        engineConfig = config
        costBeforeEngine = totalCost
        engineCost = 0
        write(["type": "control_request", "request_id": "overlay-init", "request": ["subtype": "initialize"]])
        return true
    }

    /// One line of stream-json to the process, in order, off the main thread
    /// (images can be large).
    private func write(_ object: [String: Any]) {
        guard let input = engineInput,
              let data = try? JSONSerialization.data(withJSONObject: object) else { return }
        writeQueue.async { try? input.write(contentsOf: data + Data([10])) }
    }

    /// End the chat's process (other settings, idle, quitting). Claude Code
    /// keeps the session; the next message resumes it.
    func stopEngine() {
        idleTimer?.invalidate()
        idleTimer = nil
        dropQueued()
        for card in permissionCards.values { card.cancel() }
        permissionCards = [:]
        guard let process = engine else { return }
        engine = nil
        let input = engineInput
        writeQueue.async { try? input?.close() }
        engineInput = nil
        engineConfig = []
        if turnRunning {
            turnRunning = false
            streaming = nil
            page.setWorking(false)
        }
        // Closing stdin ends it; make sure.
        DispatchQueue.main.asyncAfter(deadline: .now() + 2) { if process.isRunning { process.terminate() } }
        statusChanged()
    }

    private func engineEnded(_ process: Process) {
        guard process === engine else { return }
        dropQueued()
        engine = nil
        engineInput = nil
        engineConfig = []
        for card in permissionCards.values { card.cancel() }
        permissionCards = [:]
        if turnRunning {
            turnRunning = false
            streaming = nil
            page.setWorking(false)
            page.addNote(process.terminationReason == .uncaughtSignal ? "Stopped."
                         : "Claude Code stopped (exit \(process.terminationStatus)).")
        }
        statusChanged()
    }

    /// Queued messages the process will never take in (it ended).
    private func dropQueued() {
        if !queuedMessages.isEmpty { page.addNote("Queued message not sent: Claude Code stopped first.") }
        queuedMessages = [:]
    }

    /// Stop the answer in progress with an interrupt, as the Claude app's
    /// stop button does; the process stays for the next message. If it does
    /// not finish the turn, it is ended (the session resumes next time).
    func stop() {
        guard turnRunning, let process = engine else { return }
        stopRequested = true
        for card in permissionCards.values { card.cancel() }
        write(["type": "control_request", "request_id": "overlay-interrupt-\(UUID().uuidString)",
               "request": ["subtype": "interrupt"]])
        DispatchQueue.main.asyncAfter(deadline: .now() + 5) { [weak self] in
            guard let self = self, self.turnRunning, self.engine === process else { return }
            process.terminate()
        }
    }

    /// Quitting: end the process now.
    func shutdown() {
        let process = engine
        stopEngine()
        process?.terminate()
    }

    /// Send a message: `shown` in the chat, `message` (with any pointer
    /// context) to Claude. While Claude is working it is queued: Claude Code
    /// takes it in after the step it is on and steers the same answer.
    func send(shown: String, message: String, images: [ChatView.Attachment]) {
        lastUsed = Date()
        let steering = turnRunning && engine?.isRunning == true
        let uuid = UUID().uuidString.lowercased()
        let markTaken = page.addUser(shown, images: images.map(\.image), queued: steering,
                                     id: uuid, anchor: page.lastMessageID, attachments: images)
        page.lastMessageID = uuid
        if !steering {
            // A changed model or tool rule restarts the process (between answers only).
            let config = overlay.engineArguments()
            if engine?.isRunning != true || config != engineConfig {
                stopEngine()
                guard startEngine(config) else {
                    page.addNote("Could not start Claude Code.")
                    return
                }
            }
        }
        idleTimer?.invalidate()
        var content: [[String: Any]] = message.isEmpty ? [] : [["type": "text", "text": message]]
        content += images.map { image in
            ["type": "image", "source": ["type": "base64", "media_type": image.mediaType, "data": image.data.base64EncodedString()]]
        }
        write(["type": "user", "uuid": uuid, "message": ["role": "user", "content": content]])
        if steering {
            queuedMessages[uuid] = markTaken
            return
        }
        turnRunning = true
        stopRequested = false
        page.setWorking(true)
        statusChanged()
    }

    /// Claude Code asks whether a tool may run: a card in the chat; the answer
    /// goes back as the control response.
    private func askPermission(_ requestID: String, _ request: [String: Any]) {
        let tool = request["tool_name"] as? String ?? "tool"
        let input = request["input"] as? [String: Any] ?? [:]
        var lines: [String] = []
        if let description = request["description"] as? String, !description.isEmpty { lines.append(description) }
        if tool.hasPrefix("mcp__") {
            // Houdini and other server tools: every argument (a publish is
            // approved here, so all of it is shown).
            if !input.isEmpty, let json = try? JSONSerialization.data(withJSONObject: input, options: [.prettyPrinted, .sortedKeys]),
               let text = String(data: json, encoding: .utf8) { lines.append(text) }
        } else {
            let summary = ClaudeOverlay.summary(input)
            if !summary.isEmpty, !lines.contains(summary) { lines.append(summary) }
        }
        if let path = request["blocked_path"] as? String { lines.append("Outside the project: " + path) }
        let card = page.addPermission(tool: tool, title: request["display_name"] as? String,
                                      detail: lines.joined(separator: "\n")) { [weak self] allowed in
            guard let self = self else { return }
            self.permissionCards[requestID] = nil
            let answer: [String: Any] = allowed
                ? ["behavior": "allow", "updatedInput": input]
                : ["behavior": "deny", "message": "The user denied this in the overlay."]
            self.write(["type": "control_response",
                        "response": ["subtype": "success", "request_id": requestID, "response": answer]])
            self.statusChanged()
        }
        permissionCards[requestID] = card
        overlay.permissionAsked(self)
    }

    /// One `stream-json` event: streamed text and tool calls as they happen,
    /// the complete message to finish them, tool results, permission
    /// questions, and the result.
    private func handle(_ event: [String: Any]) {
        switch event["type"] as? String {
        case "control_request":
            guard let requestID = event["request_id"] as? String else { return }
            let request = event["request"] as? [String: Any] ?? [:]
            if request["subtype"] as? String == "can_use_tool" {
                askPermission(requestID, request)
            } else {
                // Nothing else is expected from the CLI; answer rather than leave it waiting.
                write(["type": "control_response",
                       "response": ["subtype": "error", "request_id": requestID, "error": "not supported by the overlay"]])
            }
        case "command_lifecycle":
            lifecycleSeen = true
            guard let uuid = event["command_uuid"] as? String else { return }
            if event["state"] as? String == "started", let markTaken = queuedMessages.removeValue(forKey: uuid) {
                markTaken()
                // Taken in after the answer ended: a new turn for it.
                if !turnRunning {
                    turnRunning = true
                    stopRequested = false
                    idleTimer?.invalidate()
                    page.setWorking(true)
                    statusChanged()
                }
            }
        case "control_cancel_request":
            if let requestID = event["request_id"] as? String {
                permissionCards.removeValue(forKey: requestID)?.cancel()
                statusChanged()
            }
        case "system":
            if let session = event["session_id"] as? String { id = session }
            if event["subtype"] as? String == "init" {
                overlay.subscription = ClaudeOverlay.isSubscription(apiKeySource: event["apiKeySource"] as? String)
                if overlay.chat?.selectedModel == nil, let model = event["model"] as? String {
                    UserDefaults.standard.set(model, forKey: "overlayDefaultModel")
                    overlay.chat?.setDefaultModel(model)
                }
            }
        case "stream_event":
            guard let inner = event["event"] as? [String: Any] else { return }
            let index = inner["index"] as? Int ?? 0
            switch inner["type"] as? String {
            case "message_start":
                messageThinking = []
            case "content_block_stop":
                streamingThinking.removeValue(forKey: index)?.finish()
            case "content_block_start":
                let block = inner["content_block"] as? [String: Any] ?? [:]
                if block["type"] as? String == "thinking" {
                    let row = page.startThinking()
                    streamingThinking[index] = row
                    messageThinking.append(row)
                    streaming = nil
                }
                if block["type"] as? String == "tool_use", let toolID = block["id"] as? String {
                    streamingTools[index] = toolID
                    page.startTool(id: toolID, name: block["name"] as? String ?? "tool", summary: "")
                    streaming = nil
                }
            case "content_block_delta":
                let delta = inner["delta"] as? [String: Any] ?? [:]
                if delta["type"] as? String == "thinking_delta", let text = delta["thinking"] as? String {
                    streamingThinking[index]?.append(text)
                }
                if delta["type"] as? String == "text_delta", let text = delta["text"] as? String {
                    if page.isWorking { page.setWorking(true) }
                    if streaming == nil { streaming = page.addAssistant("") }
                    streaming?.appendStreamed(text)
                }
            default: break
            }
        case "assistant":
            if let messageID = event["uuid"] as? String { page.lastMessageID = messageID }
            // The complete message: final text (replaces the streamed copy)
            // and the tool calls with their inputs.
            let blocks = (event["message"] as? [String: Any])?["content"] as? [[String: Any]] ?? []
            for block in blocks {
                switch block["type"] as? String {
                case "thinking":
                    // Streamed already: give the row its final text; otherwise add it.
                    let text = block["thinking"] as? String ?? ""
                    if !messageThinking.isEmpty {
                        messageThinking.removeFirst().finish(text)
                    } else if !text.isEmpty {
                        page.addThinking(text)
                    }
                case "text":
                    if let text = block["text"] as? String, !text.isEmpty {
                        if let view = streaming { view.setMarkdown(text) } else { page.addAssistant(text) }
                    }
                    streaming = nil
                case "tool_use":
                    if let toolID = block["id"] as? String {
                        page.startTool(id: toolID, name: block["name"] as? String ?? "tool",
                                       summary: ClaudeOverlay.summary(block["input"] as? [String: Any] ?? [:]))
                    }
                default: break
                }
            }
            streamingTools = [:]
        case "user":
            let blocks = (event["message"] as? [String: Any])?["content"] as? [[String: Any]] ?? []
            // Tool results are messages too (an edit after them resumes there).
            if let messageID = event["uuid"] as? String, blocks.contains(where: { $0["type"] as? String == "tool_result" }) {
                page.lastMessageID = messageID
            }
            for block in blocks where block["type"] as? String == "tool_result" {
                guard let toolID = block["tool_use_id"] as? String else { continue }
                var detail = block["content"] as? String
                if detail == nil, let parts = block["content"] as? [[String: Any]] {
                    detail = parts.compactMap { $0["text"] as? String }.joined(separator: "\n")
                }
                page.finishTool(id: toolID, ok: block["is_error"] as? Bool != true, detail: detail)
            }
        case "rate_limit_event":
            overlay.applyRateLimits(event["rate_limit_info"] as? [String: Any] ?? [:])
        case "result":
            if let session = event["session_id"] as? String { id = session }
            overlay.applyContextUsage(event)
            // The CLI reports the process's cost so far; earlier processes'
            // costs are kept in costBeforeEngine.
            engineCost = event["total_cost_usd"] as? Double ?? engineCost
            totalCost = costBeforeEngine + engineCost
            let subscription = overlay.subscription
            if isCurrent { overlay.chat?.setChatCost(subscription ? nil : totalCost) }
            let seconds = (event["duration_ms"] as? Double).map { String(format: "%.1f s", $0 / 1000) } ?? ""
            // A subscription shows how much of the 5-hour limit is used; an
            // API key shows what the chat has cost.
            let spend = subscription
                ? overlay.usage.session.map { "5-hour limit \(Int(($0 * 100).rounded())) % used" } ?? ""
                : String(format: "$%.3f this chat", totalCost)
            setFooter([seconds, spend].filter { !$0.isEmpty }.joined(separator: " · "))
            if stopRequested {
                page.addNote("Stopped.")
            } else if event["is_error"] as? Bool == true {
                page.addNote("Claude finished with an error.")
            }
            streaming = nil
            // A queued message not yet taken in starts its own turn: keep working.
            if lifecycleSeen, !queuedMessages.isEmpty, !stopRequested {
                statusChanged()
                return
            }
            for card in permissionCards.values { card.cancel() }
            permissionCards = [:]
            turnRunning = false
            stopRequested = false
            page.setWorking(false)
            statusChanged()
            // An idle chat lets its process (and MCP servers) go; the next
            // message resumes the session.
            idleTimer?.invalidate()
            idleTimer = Timer.scheduledTimer(withTimeInterval: ClaudeOverlay.idleSeconds, repeats: false) { [weak self] _ in
                self?.stopEngine()
            }
        default: break
        }
    }
}

import AppKit

/// One chat's contents: its messages, tool calls, activity, permission cards
/// and working indicator. Each chat session keeps its page, so a chat keeps
/// drawing while another is on screen and switching back is instant; the chat
/// view shows one page at a time (`ChatView.show(_:)`).
final class ChatPage: NSObject {
    let document = FlippedView()
    let list = NSStackView()
    private let working = NSStackView()
    /// Claude's mark, turning while it works (Enchanted's loader in place of
    /// its logo; the Claude app's spinning ✻), at the end of the chat.
    private let workingSpinner = SparkView()
    private let workingLabel = NSTextField(labelWithString: "Claude is working…")
    private var tools: [String: ToolRow] = [:]
    private(set) var isWorking = false
    /// You are at the bottom of the chat: new content keeps it there. Scrolling
    /// up to read stops that until you scroll back down.
    var following = true
    /// Where you were when the page was taken off screen (while not following).
    var savedOrigin: NSPoint?
    /// The scroll view showing this page, while it is on screen.
    weak var scroll: NSScrollView?
    /// Working started or stopped (the composer's Send/Stop follows the page on screen).
    var onWorkingChanged: (() -> Void)?
    /// The id of the newest message in the chat (what an edit or retry of the
    /// next message resumes after).
    var lastMessageID: String?
    /// Edit or retry pressed on one of your messages.
    var onEdit: ((UserMessageRow) -> Void)?
    var onRetry: ((UserMessageRow) -> Void)?
    /// Your messages, oldest first (the newest offers Retry).
    var userRows: [UserMessageRow] { list.arrangedSubviews.compactMap { $0 as? UserMessageRow } }

    override init() {
        super.init()
        list.orientation = .vertical
        list.alignment = .leading
        list.spacing = 12
        list.edgeInsets = NSEdgeInsets(top: 8, left: 2, bottom: 8, right: 2)
        list.translatesAutoresizingMaskIntoConstraints = false
        document.translatesAutoresizingMaskIntoConstraints = false
        document.addSubview(list)
        NSLayoutConstraint.activate([
            list.leadingAnchor.constraint(equalTo: document.leadingAnchor),
            list.trailingAnchor.constraint(equalTo: document.trailingAnchor),
            list.topAnchor.constraint(equalTo: document.topAnchor),
            list.bottomAnchor.constraint(equalTo: document.bottomAnchor),
        ])
        workingSpinner.translatesAutoresizingMaskIntoConstraints = false
        workingSpinner.widthAnchor.constraint(equalToConstant: 18).isActive = true
        workingSpinner.heightAnchor.constraint(equalToConstant: 18).isActive = true
        workingLabel.font = .systemFont(ofSize: 12)
        workingLabel.textColor = Palette.secondary
        workingLabel.lineBreakMode = .byTruncatingTail
        workingLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        working.setViews([workingSpinner, workingLabel], in: .leading)
        working.orientation = .horizontal
        working.spacing = 8
        working.edgeInsets = NSEdgeInsets(top: 2, left: 2, bottom: 2, right: 0)
    }

    var isEmpty: Bool { list.arrangedSubviews.filter { $0 !== working }.isEmpty }

    func setWorking(_ value: Bool, label: String = "Claude is working…") {
        let changed = value != isWorking
        isWorking = value
        workingLabel.stringValue = label
        if value {
            if working.superview == nil {
                list.addArrangedSubview(working)
                follow()
            }
            workingSpinner.isAnimating = true
        } else {
            workingSpinner.isAnimating = false
            if working.superview != nil { list.removeArrangedSubview(working); working.removeFromSuperview() }
            endActivity()
        }
        if changed { onWorkingChanged?() }
    }

    func clear() {
        group = nil
        for view in list.arrangedSubviews { list.removeArrangedSubview(view); view.removeFromSuperview() }
        if isWorking { setWorking(true, label: workingLabel.stringValue) }
        tools = [:]
    }

    /// Your message; `queued` (sent while Claude works) shows "Queued" beside
    /// it until Claude Code takes it in. Returns what marks it taken in.
    @discardableResult
    func addUser(_ text: String, images: [NSImage] = [], queued: Bool = false,
                 id: String? = nil, anchor: String? = nil, attachments: [ChatView.Attachment] = []) -> () -> Void {
        let label = Self.selectableLabel(NSAttributedString(string: text, attributes: [
            .font: NSFont.systemFont(ofSize: 14), .foregroundColor: Palette.text]))
        // A soft pill, as Enchanted draws your messages.
        let bubble = RoundedBox(radius: 18, fill: Palette.bubble, border: nil)
        bubble.translatesAutoresizingMaskIntoConstraints = false
        // Sent images as thumbnails above the text.
        let pictures = NSStackView(views: images.map { image in
            let view = NSImageView(image: image)
            view.imageScaling = .scaleProportionallyUpOrDown
            view.translatesAutoresizingMaskIntoConstraints = false
            view.widthAnchor.constraint(equalToConstant: 96).isActive = true
            view.heightAnchor.constraint(equalToConstant: 72).isActive = true
            return view
        })
        pictures.spacing = 6
        let content = NSStackView(views: images.isEmpty ? [label] : text.isEmpty ? [pictures] : [pictures, label])
        content.orientation = .vertical
        content.alignment = .trailing
        content.spacing = 6
        content.translatesAutoresizingMaskIntoConstraints = false
        content.identifier = NSUserInterfaceItemIdentifier("user:\(images.count)")
        bubble.addSubview(content)
        NSLayoutConstraint.activate([
            content.leadingAnchor.constraint(equalTo: bubble.leadingAnchor, constant: 16),
            content.trailingAnchor.constraint(equalTo: bubble.trailingAnchor, constant: -16),
            content.topAnchor.constraint(equalTo: bubble.topAnchor, constant: 10),
            content.bottomAnchor.constraint(equalTo: bubble.bottomAnchor, constant: -10),
        ])
        // Right-aligned, at most 82 % of the width.
        let tag = NSTextField(labelWithString: "Queued")
        tag.font = .systemFont(ofSize: 11, weight: .medium)
        tag.textColor = Palette.tertiary
        tag.identifier = NSUserInterfaceItemIdentifier("queued")
        tag.isHidden = !queued
        tag.toolTip = "Claude takes this in after the step it is on."
        bubble.alphaValue = queued ? 0.7 : 1
        let row = UserMessageRow(text: text, id: id, anchor: anchor, attachments: attachments, page: self)
        row.setViews([NSView(), row.actions, tag, bubble], in: .leading)
        row.orientation = .horizontal
        row.alignment = .centerY
        if insertion == nil { following = true }  // your own message brings you back down
        append(row)
        bubble.widthAnchor.constraint(lessThanOrEqualTo: row.widthAnchor, multiplier: 0.82).isActive = true
        return { [weak tag, weak bubble] in
            tag?.isHidden = true
            bubble?.alphaValue = 1
        }
    }

    /// A Claude reply; returns its view so streamed text can be added.
    @discardableResult
    func addAssistant(_ text: String) -> AssistantView {
        let view = AssistantView()
        view.setMarkdown(text)
        append(view)
        view.onChange = { [weak self] in self?.follow() }
        return view
    }

    @discardableResult
    func addNote(_ text: String) -> NSTextField {
        let label = Self.selectableLabel(NSAttributedString(string: text, attributes: [
            .font: NSFont.systemFont(ofSize: 11.5), .foregroundColor: Palette.secondary]))
        append(label)
        return label
    }

    func addDivider(_ text: String) {
        let label = NSTextField(labelWithString: text.uppercased())
        label.font = .systemFont(ofSize: 10, weight: .semibold)
        label.textColor = Palette.tertiary
        append(label)
    }

    func remove(_ view: NSView) {
        list.removeArrangedSubview(view)
        view.removeFromSuperview()
    }

    /// Edit or retry: the message and everything after it go (Claude Code
    /// continues from the message before it).
    func truncate(from row: NSView) {
        guard let index = list.arrangedSubviews.firstIndex(of: row) else { return }
        endActivity()
        for view in list.arrangedSubviews[index...] where view !== working {
            list.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        tools = tools.filter { $0.value.isDescendant(of: list) }
    }

    func startTool(id: String, name: String, summary: String) {
        if let row = tools[id] { row.update(summary: summary); group?.refresh(); return }
        let row = ToolRow(name: name, summary: summary)
        tools[id] = row
        appendActivity(row)
        if isWorking { setWorking(true, label: "Using \(ToolRow.pretty(name))…") }
    }
    func finishTool(id: String, ok: Bool, detail: String?) {
        tools[id]?.finish(ok: ok, detail: detail)
        group?.refresh()
        if isWorking { setWorking(true, label: "Claude is working…") }
    }

    /// Claude's thinking: a row in the current activity ("Thinking…", then
    /// "Thought for 4 s"; click to read it). Thinking with no text to show
    /// only counts towards the activity's summary.
    func startThinking() -> ThinkingRow {
        let row = ThinkingRow(text: "", done: false)
        row.onChange = { [weak self] in self?.group?.refresh() }
        appendActivity(row)
        setWorking(true, label: "Thinking…")
        return row
    }
    func addThinking(_ text: String) {
        guard !text.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        appendActivity(ThinkingRow(text: text, done: true))
    }

    // MARK: Activity

    /// Thinking and tool calls between two messages, folded into one line
    /// ("Thought for 9 s · 3 tool calls") once the reply comes, as the
    /// Claude Code CLI folds its thinking; open while Claude is working.
    private var group: ActivityGroup?
    private func appendActivity(_ row: NSView) {
        if group == nil {
            let new = ActivityGroup()
            append(new)
            group = new
        }
        group?.add(row)
        follow()
    }
    /// The activity is over (a message, a card, or the end of the turn).
    private func endActivity() {
        group?.close()
        group = nil
    }

    /// Claude Code asks before using a tool: Allow / Deny in the chat.
    @discardableResult
    func addPermission(tool: String, title: String?, detail: String, decide: @escaping (Bool) -> Void) -> PermissionCard {
        let card = PermissionCard(tool: tool, title: title, detail: detail, decide: { [weak self] allowed in
            decide(allowed)
            if self?.isWorking == true { self?.setWorking(true, label: "Claude is working…") }
        })
        append(card)
        if isWorking { setWorking(true, label: "Waiting for your approval…") }
        scrollToBottom()
        return card
    }

    // MARK: Layout

    /// While a stored chat is put in front of messages already on the page,
    /// rows go in at this index instead of the end.
    private var insertion: Int?

    private func append(_ view: NSView) {
        if !(view is ActivityGroup) { endActivity() }
        if let index = insertion {
            list.insertArrangedSubview(view, at: index)
            insertion = index + 1
        } else if let index = list.arrangedSubviews.firstIndex(of: working) {
            // New rows go above the working indicator, which stays last.
            list.insertArrangedSubview(view, at: index)
        } else {
            list.addArrangedSubview(view)
        }
        view.widthAnchor.constraint(equalTo: list.widthAnchor, constant: -4).isActive = true
        follow()
    }

    /// Keep the newest content in view while you are following the chat.
    func follow() { if following, batching == 0 { scrollToBottom() } }
    /// Many rows at once (a stored chat): one layout and scroll at the end,
    /// not one per row (that made opening a long chat take seconds).
    private var batching = 0
    func batch(_ body: () -> Void) {
        batching += 1
        body()
        batching -= 1
        if batching == 0 { scrollToBottom() }
    }
    /// A stored chat arriving after you already sent something: it goes above.
    func batchAtTop(_ body: () -> Void) {
        let savedGroup = group
        group = nil
        insertion = 0
        let wasFollowing = following
        batch(body)
        insertion = nil
        endActivity()
        group = savedGroup
        if wasFollowing { scrollToBottom() }
    }

    func scrolled() {
        guard !scrollingToBottom, let scroll = scroll, scroll.documentView === document else { return }
        following = scroll.contentView.bounds.maxY >= document.bounds.height - 40
    }
    private var scrollingToBottom = false

    func scrollToBottom() {
        guard let scroll = scroll, scroll.documentView === document else { return }
        scroll.superview?.layoutSubtreeIfNeeded()
        let y = max(0, document.bounds.height - scroll.contentView.bounds.height)
        scrollingToBottom = true
        scroll.contentView.scroll(to: NSPoint(x: 0, y: y))
        scroll.reflectScrolledClipView(scroll.contentView)
        scrollingToBottom = false
        following = true
    }

    /// The page, one line per row (`native/selftest`).
    func lines() -> [String] {
        func line(_ view: NSView) -> [String] {
            switch view {
            case let activity as ActivityGroup:
                return ["activity: \(activity.summary)" + (activity.isFolded ? " (folded)" : "")] + activity.rows.flatMap(line)
            default: return [single(view)]
            }
        }
        func single(_ view: NSView) -> String {
            switch view {
            case let thinking as ThinkingRow: return "thinking: \(thinking.isDone ? "done" : "running")"
            case let reply as AssistantView: return "assistant: \(reply.text)"
            case let tool as ToolRow:
                return "tool: \(tool.toolName) \(tool.succeeded.map { $0 ? "ok" : "failed" } ?? "running")"
            case let card as PermissionCard: return "permission: \(card.toolName) \(card.state)"
            case let label as NSTextField: return "note: \(label.stringValue)"
            default:
                let content = view.subviews.flatMap(\.subviews).first { $0.identifier?.rawValue.hasPrefix("user:") == true }
                let text = (content?.subviews ?? []).compactMap { ($0 as? NSTextField)?.stringValue }.joined()
                let images = Int(content?.identifier?.rawValue.dropFirst(5) ?? "0") ?? 0
                let queued = view.subviews.contains { $0.identifier?.rawValue == "queued" && !$0.isHidden }
                return "user: \(text)" + (images > 0 ? " [\(images) image\(images == 1 ? "" : "s")]" : "")
                    + (queued ? " [queued]" : "")
            }
        }
        return list.arrangedSubviews.filter { $0 !== working }.flatMap(line)
    }
    var fadedRows: Int {
        list.arrangedSubviews.filter { row in
            row !== working && (row.alphaValue < 1
                || row.subviews.contains { $0.alphaValue < 1 && $0.identifier?.rawValue != "actions" })
        }.count
    }

    static func selectableLabel(_ text: NSAttributedString) -> NSTextField {
        let label = NSTextField(labelWithAttributedString: text)
        label.isSelectable = true
        label.lineBreakMode = .byWordWrapping
        label.maximumNumberOfLines = 0
        label.cell?.wraps = true
        label.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        label.translatesAutoresizingMaskIntoConstraints = false
        return label
    }
}

/// One of your messages: the pill, and Edit / Retry beside it while the
/// pointer is over it (Retry on the newest only; neither while Claude works).
/// Remembers its id and the id of the message before it, which is where Claude
/// Code resumes for an edit or retry.
final class UserMessageRow: NSStackView {
    let text: String
    let messageID: String?
    let anchor: String?
    let attachments: [ChatView.Attachment]
    let actions = NSStackView()
    private weak var page: ChatPage?
    private let edit = BounceButton()
    private let retry = BounceButton()

    init(text: String, id: String?, anchor: String?, attachments: [ChatView.Attachment], page: ChatPage) {
        self.text = text
        self.messageID = id
        self.anchor = anchor
        self.attachments = attachments
        self.page = page
        super.init(frame: .zero)
        for (button, symbol, tip, action) in [(edit, "pencil", "Edit — replaces this message and what came after", #selector(editPressed)),
                                              (retry, "arrow.clockwise", "Retry — ask again from here", #selector(retryPressed))] {
            button.image = NSImage(systemSymbolName: symbol, accessibilityDescription: tip)?
                .withSymbolConfiguration(.init(pointSize: 11, weight: .medium))
            button.isBordered = false
            button.contentTintColor = Palette.tertiary
            button.toolTip = tip
            button.target = self
            button.action = action
        }
        actions.setViews([retry, edit], in: .leading)
        actions.identifier = NSUserInterfaceItemIdentifier("actions")
        actions.spacing = 6
        actions.alphaValue = 0
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    /// What hovering would offer now (self-test): "edit", "retry".
    var offers: [String] {
        guard let page = page, !page.isWorking, messageID != nil else { return [] }
        return page.userRows.last === self ? ["retry", "edit"] : ["edit"]
    }
    func pressEdit() { page?.onEdit?(self) }
    func pressRetry() { page?.onRetry?(self) }

    override func updateTrackingAreas() {
        trackingAreas.forEach(removeTrackingArea)
        addTrackingArea(NSTrackingArea(rect: bounds, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect], owner: self))
    }
    override func mouseEntered(with event: NSEvent) {
        let offers = self.offers
        retry.isHidden = !offers.contains("retry")
        edit.isHidden = !offers.contains("edit")
        fade(offers.isEmpty ? 0 : 1)
    }
    override func mouseExited(with event: NSEvent) { fade(0) }
    private func fade(_ alpha: CGFloat) {
        NSAnimationContext.runAnimationGroup { context in
            context.duration = 0.2
            actions.animator().alphaValue = alpha
        }
    }
    @objc private func editPressed() { pressEdit() }
    @objc private func retryPressed() { pressRetry() }
}

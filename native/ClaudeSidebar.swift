import AppKit

/// The overlay's chat list, after Enchanted's sidebar: a column beside the
/// chat (the header's sidebar button or ⌘B hides it), chats grouped by day
/// with a dot on the open one and a mark on chats that are working or waiting
/// for you, a project picker and search on top, and the project folder below.
final class ChatSidebar: NSView, NSSearchFieldDelegate {
    struct Chat {
        let id: String
        let title: String
        let date: Date
        let open: Bool
        /// A chat running in the background: "working…", or "needs you"
        /// when it waits for an Allow / Deny.
        var status: String? = nil
    }
    struct Project {
        let name: String
        let path: String
    }

    static let width: CGFloat = 270
    /// A chat was chosen (its id, in the project being browsed).
    var onPick: ((String) -> Void)?
    /// Another project was chosen in the picker: give its chats back.
    var onBrowseProject: ((Int) -> Void)?
    /// New chat in the project being browsed.
    var onNewChat: (() -> Void)?
    var onChooseFolder: (() -> Void)?

    private let projectButton = NSPopUpButton(frame: .zero, pullsDown: false)
    private let search = NSSearchField()
    private let list = NSStackView()
    private let scroll = NSScrollView()
    private var chats: [Chat] = []

    override init(frame: NSRect) {
        super.init(frame: frame)
        wantsLayer = true
        build()
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    override func updateLayer() {
        layer?.backgroundColor = Palette.sidebar.cgColor
    }
    override var wantsUpdateLayer: Bool { true }

    private func build() {
        let title = NSTextField(labelWithString: "Chats")
        title.font = .systemFont(ofSize: 15, weight: .semibold)
        title.textColor = Palette.text
        let new = Self.iconButton("square.and.pencil", "New chat in this project", self, #selector(newPressed))
        let top = NSStackView(views: [title, NSView(), new])
        top.orientation = .horizontal
        top.spacing = 8

        projectButton.target = self
        projectButton.action = #selector(projectChosen)
        projectButton.controlSize = .regular
        // The column has a fixed width: long project names are cut.
        projectButton.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        (projectButton.cell as? NSPopUpButtonCell)?.lineBreakMode = .byTruncatingMiddle
        search.placeholderString = "Search chats"
        search.delegate = self
        search.sendsSearchStringImmediately = true

        list.orientation = .vertical
        list.alignment = .leading
        list.spacing = 2
        list.edgeInsets = NSEdgeInsets(top: 4, left: 0, bottom: 8, right: 0)
        list.translatesAutoresizingMaskIntoConstraints = false
        let document = FlippedView()
        document.translatesAutoresizingMaskIntoConstraints = false
        document.addSubview(list)
        scroll.documentView = document
        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.contentView.postsBoundsChangedNotifications = true
        NotificationCenter.default.addObserver(self, selector: #selector(scrolled),
                                               name: NSView.boundsDidChangeNotification, object: scroll.contentView)
        NSLayoutConstraint.activate([
            list.leadingAnchor.constraint(equalTo: document.leadingAnchor),
            list.trailingAnchor.constraint(equalTo: document.trailingAnchor),
            list.topAnchor.constraint(equalTo: document.topAnchor),
            list.bottomAnchor.constraint(equalTo: document.bottomAnchor),
            document.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor),
        ])

        let divider = NSBox()
        divider.boxType = .separator
        let folder = SidebarButton(symbol: "folder", title: "Choose Project Folder…", target: self, action: #selector(folderPressed))

        let stack = NSStackView(views: [top, projectButton, search, scroll, divider, folder])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 14),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -14),
            stack.topAnchor.constraint(equalTo: topAnchor, constant: 34),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -12),
            top.widthAnchor.constraint(equalTo: stack.widthAnchor),
            projectButton.widthAnchor.constraint(equalTo: stack.widthAnchor),
            search.widthAnchor.constraint(equalTo: stack.widthAnchor),
            scroll.widthAnchor.constraint(equalTo: stack.widthAnchor),
            divider.widthAnchor.constraint(equalTo: stack.widthAnchor),
            folder.widthAnchor.constraint(equalTo: stack.widthAnchor),
        ])
    }

    static func iconButton(_ symbol: String, _ tip: String, _ target: AnyObject, _ action: Selector) -> NSButton {
        let button = BounceButton()
        button.image = NSImage(systemSymbolName: symbol, accessibilityDescription: tip)
        button.isBordered = false
        button.bezelStyle = .regularSquare
        button.contentTintColor = Palette.secondary
        button.toolTip = tip
        button.target = target
        button.action = action
        return button
    }

    // MARK: Contents

    func setProjects(_ projects: [Project], selected: Int) {
        projectButton.removeAllItems()
        for project in projects {
            projectButton.addItem(withTitle: project.name)
            projectButton.lastItem?.toolTip = project.path
        }
        if selected < projects.count { projectButton.selectItem(at: selected) }
    }

    func setChats(_ chats: [Chat]) {
        self.chats = chats
        showChats()
    }

    func focusSearch() { window?.makeFirstResponder(search) }
    func clearSearch() { search.stringValue = "" }

    func controlTextDidChange(_ notification: Notification) { showChats() }

    /// Enchanted's day groups: Today, Yesterday, then days ago.
    static func dayLabel(_ date: Date, now: Date = Date()) -> String {
        let calendar = Calendar.current
        let days = calendar.dateComponents([.day], from: calendar.startOfDay(for: date), to: calendar.startOfDay(for: now)).day ?? 0
        switch days {
        case ..<1: return "Today"
        case 1: return "Yesterday"
        case 2..<7: return "\(days) days ago"
        default:
            let format = DateFormatter()
            format.setLocalizedDateFormatFromTemplate(calendar.isDate(date, equalTo: now, toGranularity: .year) ? "MMMMd" : "yMMMd")
            return format.string(from: date)
        }
    }

    private func showChats() {
        for view in list.arrangedSubviews { list.removeArrangedSubview(view); view.removeFromSuperview() }
        let query = search.stringValue.trimmingCharacters(in: .whitespaces)
        let shown = query.isEmpty ? chats : chats.filter { $0.title.localizedCaseInsensitiveContains(query) }
        if shown.isEmpty {
            let empty = NSTextField(labelWithString: query.isEmpty ? "No chats in this project yet." : "No chats match.")
            empty.font = .systemFont(ofSize: 12)
            empty.textColor = Palette.tertiary
            list.addArrangedSubview(empty)
            return
        }
        // Different conversations can share a name: those rows show their time.
        let repeated = Set(Dictionary(grouping: shown, by: \.title).filter { $0.value.count > 1 }.keys)
        let time = DateFormatter()
        time.setLocalizedDateFormatFromTemplate("jmm")
        var group: String?
        for chat in shown {
            let label = Self.dayLabel(chat.date)
            if label != group {
                group = label
                let heading = NSTextField(labelWithString: label)
                heading.font = .systemFont(ofSize: 11.5, weight: .semibold)
                heading.textColor = Palette.tertiary
                if list.arrangedSubviews.isEmpty == false { list.setCustomSpacing(12, after: list.arrangedSubviews.last!) }
                list.addArrangedSubview(heading)
                list.setCustomSpacing(4, after: heading)
            }
            let row = ChatRow(chat: chat, detail: chat.status ?? (repeated.contains(chat.title) ? time.string(from: chat.date) : nil)) { [weak self] in
                self?.onPick?(chat.id)
            }
            row.onHover = { [weak self] row, inside in self?.hover(row, inside) }
            list.addArrangedSubview(row)
            row.widthAnchor.constraint(equalTo: list.widthAnchor).isActive = true
        }
    }

    /// One row highlighted at a time: entering a row clears the last one, so
    /// a missed exit (fast moves, scrolling) never leaves a trail behind.
    private weak var hovered: ChatRow?
    private func hover(_ row: ChatRow, _ inside: Bool) {
        if inside {
            if hovered !== row { hovered?.hovering = false }
            hovered = row
            row.hovering = true
        } else if hovered === row {
            row.hovering = false
            hovered = nil
        }
    }
    @objc private func scrolled() {
        hovered?.hovering = false
        hovered = nil
    }

    /// What the sidebar shows, one line per row (`native/selftest`).
    func transcript() -> [String] {
        ["project: \(projectButton.titleOfSelectedItem ?? "-")"] + list.arrangedSubviews.map { view in
            if let row = view as? ChatRow {
                return "chat: \(row.chat.open ? "• " : "")\(row.chat.title)" + (row.detail.map { " · " + $0 } ?? "")
            }
            return "group: \((view as? NSTextField)?.stringValue ?? "?")"
        }
    }

    @objc private func projectChosen() { onBrowseProject?(projectButton.indexOfSelectedItem) }
    @objc private func newPressed() { onNewChat?() }
    @objc private func folderPressed() { onChooseFolder?() }
}

/// One chat: a dot when it is the open chat, its title, highlight on hover.
final class ChatRow: NSView {
    let chat: ChatSidebar.Chat
    /// Shown after the title when another chat has the same name (its time).
    let detail: String?
    private let action: () -> Void
    var hovering = false { didSet { if hovering != oldValue { needsDisplay = true } } }
    var onHover: ((ChatRow, Bool) -> Void)?

    init(chat: ChatSidebar.Chat, detail: String? = nil, action: @escaping () -> Void) {
        self.chat = chat
        self.detail = detail
        self.action = action
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        let dot = NSTextField(labelWithString: "●")
        dot.font = .systemFont(ofSize: 7)
        dot.textColor = ChatView.accent
        dot.alphaValue = chat.open ? 1 : 0
        let title = NSTextField(labelWithString: chat.title)
        title.font = .systemFont(ofSize: 13.5, weight: chat.open ? .medium : .regular)
        title.textColor = Palette.text
        title.lineBreakMode = .byTruncatingTail
        title.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        let when = NSTextField(labelWithString: detail ?? "")
        when.font = .monospacedDigitSystemFont(ofSize: 11.5, weight: .regular)
        when.textColor = chat.status == "needs you" ? ChatView.accent : Palette.tertiary
        when.isHidden = detail == nil
        when.setContentCompressionResistancePriority(.required, for: .horizontal)
        let row = NSStackView(views: [dot, title, when])
        row.orientation = .horizontal
        row.spacing = 6
        row.translatesAutoresizingMaskIntoConstraints = false
        addSubview(row)
        NSLayoutConstraint.activate([
            row.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 4),
            row.trailingAnchor.constraint(lessThanOrEqualTo: trailingAnchor, constant: -6),
            row.topAnchor.constraint(equalTo: topAnchor, constant: 5),
            row.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -5),
        ])
        let format = RelativeDateTimeFormatter()
        format.unitsStyle = .full
        toolTip = chat.title + "\n" + format.localizedString(for: chat.date, relativeTo: Date())
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    override func updateTrackingAreas() {
        trackingAreas.forEach(removeTrackingArea)
        addTrackingArea(NSTrackingArea(rect: bounds, options: [.mouseEnteredAndExited, .activeAlways, .inVisibleRect], owner: self))
    }
    override func mouseEntered(with event: NSEvent) { onHover?(self, true) }
    override func mouseExited(with event: NSEvent) { onHover?(self, false) }
    override func mouseDown(with event: NSEvent) {}
    override func mouseUp(with event: NSEvent) {
        if bounds.contains(convert(event.locationInWindow, from: nil)) { action() }
    }
    override func draw(_ dirtyRect: NSRect) {
        guard hovering || chat.open else { return }
        Palette.bubble.setFill()
        NSBezierPath(roundedRect: bounds, xRadius: 6, yRadius: 6).fill()
    }
    /// Pressed as if clicked (self-test).
    func press() { action() }
}

/// Enchanted's sidebar buttons: icon and title, the whole row clickable.
final class SidebarButton: NSButton {
    init(symbol: String, title: String, target: AnyObject, action: Selector) {
        super.init(frame: .zero)
        self.title = title
        image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)
        imagePosition = .imageLeading
        alignment = .left
        isBordered = false
        bezelStyle = .regularSquare
        font = .systemFont(ofSize: 13)
        contentTintColor = Palette.text
        self.target = target
        self.action = action
    }
    required init?(coder: NSCoder) { fatalError("not used") }
}

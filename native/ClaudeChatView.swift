import AppKit

/// The Claude apps' warm neutrals, light and dark, on an opaque background:
/// text at full contrast instead of system grey on a translucent material.
enum Palette {
    static func dynamic(_ light: UInt32, _ dark: UInt32) -> NSColor {
        NSColor(name: nil) { appearance in
            let hex = appearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua ? dark : light
            return NSColor(srgbRed: CGFloat(hex >> 16 & 255) / 255, green: CGFloat(hex >> 8 & 255) / 255,
                           blue: CGFloat(hex & 255) / 255, alpha: 1)
        }
    }
    static let background = dynamic(0xFAF9F5, 0x262624)
    /// Composer, code blocks, popovers.
    static let surface = dynamic(0xFFFFFF, 0x30302E)
    /// Your messages.
    static let bubble = dynamic(0xEFEDE4, 0x3B3B38)
    static let border = dynamic(0xDAD8CE, 0x4C4B47)
    static let text = dynamic(0x141413, 0xFAF9F5)
    static let secondary = dynamic(0x3D3D3A, 0xDAD8CF)
    static let tertiary = dynamic(0x55544F, 0xBAB8AF)
    static let track = dynamic(0xD5D3C9, 0x55544F)
}

/// The overlay's chat interface, styled after the Claude Code app: user
/// messages in bubbles, Claude's replies as rendered Markdown streamed as they
/// are written, code blocks with a copy button, tool calls as expandable rows
/// with live status, and a growing composer with send/stop.
final class ChatView: NSView, NSTextViewDelegate {
    static let accent = NSColor(srgbRed: 0.851, green: 0.467, blue: 0.341, alpha: 1) // Claude orange

    /// The text and any attached images.
    var onSend: ((String, [Attachment]) -> Void)?
    var onModelChanged: ((String?) -> Void)?
    var onStop: (() -> Void)?
    var onNewChat: (() -> Void)?
    /// The chats sidebar was shown or hidden (the panel grows or shrinks by
    /// its width so the chat keeps its size).
    var onSidebarToggled: ((Bool) -> Void)?
    var onClose: (() -> Void)?
    /// "system", "light" or "dark".
    var onAppearanceChanged: ((String) -> Void)?
    private(set) var appearanceChoice = "system"
    var onAllowToolsChanged: ((Bool) -> Void)?

    private let title = NSTextField(labelWithString: "Claude Code")
    private let subtitle = NSTextField(labelWithString: "")
    private let scroll = NSScrollView()
    /// The chat on screen; each chat session has its own page.
    private(set) var page = ChatPage()
    private var pageWidth: NSLayoutConstraint?
    /// Enchanted's input: a rounded outline on the panel, no filled box.
    private let composerBox = RoundedBox(radius: 18, fill: nil, border: Palette.border)
    private let composer = ComposerTextView()
    private var composerHeight: NSLayoutConstraint!
    private let placeholder = NSTextField(labelWithString: "Ask Claude…")
    private let sendButton = BounceButton()
    private let usage = UsageWheel()
    private let attachmentStrip = NSStackView()
    private let modelButton = NSPopUpButton(frame: .zero, pullsDown: false)
    /// API-priced cost of this chat; nil on a subscription (not billed per message).
    private var chatCost: Double?
    private(set) var attachments: [Attachment] = []
    private let contextChip = NSButton()
    private let allowTools = NSButton(checkboxWithTitle: "Houdini tools without asking (publishing always asks)", target: nil, action: nil)
    private let footer = NSTextField(labelWithString: "")
    /// Shown above the text while you edit one of your messages.
    private let editBar = NSTextField(labelWithString: "")
    private var editCommit: ((String) -> Void)?
    var isWorking: Bool { page.isWorking }

    override init(frame: NSRect) {
        super.init(frame: frame)
        build()
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    // MARK: Layout

    private func build() {
        let spark = NSTextField(labelWithString: "✻")
        spark.font = .systemFont(ofSize: 20, weight: .bold)
        spark.textColor = Self.accent
        title.font = .systemFont(ofSize: 14, weight: .semibold)
        title.textColor = Palette.text
        subtitle.font = .systemFont(ofSize: 11)
        subtitle.textColor = Palette.secondary
        subtitle.lineBreakMode = .byTruncatingMiddle
        let titles = NSStackView(views: [title, subtitle])
        titles.orientation = .vertical
        titles.alignment = .leading
        titles.spacing = 1
        let look = iconButton("circle.lefthalf.filled", "Appearance: match the system, light or dark", #selector(appearancePressed))
        let chats = iconButton("sidebar.left", "Chats (⌘B)", #selector(sidebarPressed))
        let newChat = iconButton("square.and.pencil", "New chat", #selector(newChatPressed))
        let close = iconButton("xmark", "Hide (Esc)", #selector(closePressed))
        let header = NSStackView(views: [chats, spark, titles, NSView(), look, newChat, close])
        header.orientation = .horizontal
        header.spacing = 8
        titles.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)

        scroll.hasVerticalScroller = true
        scroll.autohidesScrollers = true
        scroll.drawsBackground = false
        scroll.translatesAutoresizingMaskIntoConstraints = false
        scroll.contentView.postsBoundsChangedNotifications = true
        NotificationCenter.default.addObserver(self, selector: #selector(scrolled),
                                               name: NSView.boundsDidChangeNotification, object: scroll.contentView)

        // Composer, as in the Claude Code app: attachments and the pointer
        // context above the text; attach, model, usage and send below it.
        composerBox.translatesAutoresizingMaskIntoConstraints = false
        composer.delegate = self
        composer.font = .systemFont(ofSize: 14)
        composer.textColor = Palette.text
        composer.insertionPointColor = Palette.text
        // Typed text takes the typing attributes, not textColor.
        composer.typingAttributes = [.font: NSFont.systemFont(ofSize: 14), .foregroundColor: Palette.text]
        composer.drawsBackground = false
        composer.isRichText = false
        composer.allowsUndo = true
        composer.textContainerInset = NSSize(width: 0, height: 4)
        composer.onSubmit = { [weak self] in self?.submit() }
        composer.onPasteImages = { [weak self] images in images.forEach { self?.addAttachment($0, name: "Pasted image") } }
        let composerScroll = NSScrollView()
        composerScroll.documentView = composer
        composerScroll.drawsBackground = false
        composerScroll.hasVerticalScroller = false
        composerScroll.translatesAutoresizingMaskIntoConstraints = false
        composer.autoresizingMask = [.width]
        composer.isVerticallyResizable = true
        composer.textContainer?.widthTracksTextView = true
        placeholder.font = .systemFont(ofSize: 14)
        placeholder.translatesAutoresizingMaskIntoConstraints = false
        sendButton.bezelStyle = .regularSquare
        sendButton.isBordered = false
        sendButton.target = self
        sendButton.action = #selector(sendOrStop)
        sendButton.translatesAutoresizingMaskIntoConstraints = false
        contextChip.bezelStyle = .recessed
        contextChip.controlSize = .small
        contextChip.font = .systemFont(ofSize: 11)
        contextChip.contentTintColor = Self.accent
        contextChip.target = self
        contextChip.action = #selector(clearContext)
        contextChip.toolTip = "Sent with your next message. Click to remove."
        // Long node paths are cut, never widen the panel.
        contextChip.lineBreakMode = .byTruncatingMiddle
        contextChip.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        contextChip.isHidden = true
        attachmentStrip.orientation = .horizontal
        attachmentStrip.spacing = 8
        // Many screenshots clip at the edge instead of widening the panel.
        attachmentStrip.setClippingResistancePriority(.defaultLow, for: .horizontal)
        attachmentStrip.isHidden = true
        let attach = iconButton("paperclip", "Attach images (or paste, drop, or take a screenshot)", #selector(attachPressed))
        modelButton.isBordered = false
        modelButton.controlSize = .small
        modelButton.font = .systemFont(ofSize: 12, weight: .medium)
        modelButton.contentTintColor = Palette.secondary
        modelButton.toolTip = "Model for the next message"
        for model in Self.models { modelButton.addItem(withTitle: model.title) }
        modelButton.target = self
        modelButton.action = #selector(modelChosen)
        usage.translatesAutoresizingMaskIntoConstraints = false
        usage.onClick = { [weak self] in self?.showUsageBreakdown() }
        let toolbar = NSStackView(views: [attach, modelButton, NSView(), sendButton])
        toolbar.orientation = .horizontal
        toolbar.spacing = 8
        editBar.font = .systemFont(ofSize: 11.5, weight: .medium)
        editBar.textColor = Self.accent
        editBar.stringValue = "Editing your message — it and everything after it will be replaced. Esc cancels."
        editBar.isHidden = true
        editBar.lineBreakMode = .byTruncatingTail
        editBar.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        let inner = NSStackView(views: [editBar, attachmentStrip, contextChip, composerScroll, toolbar])
        inner.orientation = .vertical
        inner.alignment = .leading
        inner.spacing = 6
        inner.detachesHiddenViews = true
        inner.translatesAutoresizingMaskIntoConstraints = false
        composerBox.addSubview(inner)
        composerBox.addSubview(placeholder)
        composerHeight = composerScroll.heightAnchor.constraint(equalToConstant: 26)
        NSLayoutConstraint.activate([
            inner.leadingAnchor.constraint(equalTo: composerBox.leadingAnchor, constant: 12),
            inner.trailingAnchor.constraint(equalTo: composerBox.trailingAnchor, constant: -10),
            inner.topAnchor.constraint(equalTo: composerBox.topAnchor, constant: 10),
            inner.bottomAnchor.constraint(equalTo: composerBox.bottomAnchor, constant: -8),
            composerScroll.widthAnchor.constraint(equalTo: inner.widthAnchor),
            toolbar.widthAnchor.constraint(equalTo: inner.widthAnchor),
            composerHeight,
            placeholder.leadingAnchor.constraint(equalTo: composerScroll.leadingAnchor, constant: 5),
            placeholder.topAnchor.constraint(equalTo: composerScroll.topAnchor, constant: 4),
            usage.widthAnchor.constraint(equalToConstant: 20),
            usage.heightAnchor.constraint(equalToConstant: 20),
            sendButton.widthAnchor.constraint(equalToConstant: 28),
            sendButton.heightAnchor.constraint(equalToConstant: 28),
        ])
        updateSendButton()
        // Images can be dropped anywhere on the chat.
        registerForDraggedTypes([.fileURL, .png, .tiff])

        placeholder.textColor = Palette.tertiary
        allowTools.font = .systemFont(ofSize: 11)
        allowTools.contentTintColor = Palette.secondary
        allowTools.attributedTitle = NSAttributedString(string: allowTools.title, attributes: [
            .font: NSFont.systemFont(ofSize: 11), .foregroundColor: Palette.secondary])
        allowTools.target = self
        allowTools.action = #selector(allowToolsToggled)
        footer.font = .systemFont(ofSize: 11)
        footer.textColor = Palette.tertiary
        footer.lineBreakMode = .byTruncatingTail
        footer.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        // The usage wheel sits in the bottom-right corner, after the footer.
        let bottom = NSStackView(views: [allowTools, NSView(), footer, usage])
        bottom.orientation = .horizontal
        bottom.spacing = 8

        let stack = NSStackView(views: [header, scroll, composerBox, bottom])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        // The chats sidebar sits beside the chat (Enchanted's column), behind a hairline.
        sidebar.translatesAutoresizingMaskIntoConstraints = false
        separator.boxType = .separator
        separator.translatesAutoresizingMaskIntoConstraints = false
        addSubview(sidebar)
        addSubview(separator)
        // Always its full width; hiding slides it out past the left edge (its
        // contents are never squeezed to nothing).
        sidebarLeading = sidebar.leadingAnchor.constraint(equalTo: leadingAnchor, constant: -ChatSidebar.width - 1)
        sidebar.isHidden = true
        separator.isHidden = true
        NSLayoutConstraint.activate([
            sidebarLeading,
            sidebar.topAnchor.constraint(equalTo: topAnchor),
            sidebar.bottomAnchor.constraint(equalTo: bottomAnchor),
            sidebar.widthAnchor.constraint(equalToConstant: ChatSidebar.width),
            separator.leadingAnchor.constraint(equalTo: sidebar.trailingAnchor),
            separator.topAnchor.constraint(equalTo: topAnchor),
            separator.bottomAnchor.constraint(equalTo: bottomAnchor),
            separator.widthAnchor.constraint(equalToConstant: 1),
            stack.leadingAnchor.constraint(equalTo: separator.trailingAnchor, constant: 16),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -16),
            stack.topAnchor.constraint(equalTo: topAnchor, constant: 30),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -12),
            header.widthAnchor.constraint(equalTo: stack.widthAnchor),
            scroll.widthAnchor.constraint(equalTo: stack.widthAnchor),
            composerBox.widthAnchor.constraint(equalTo: stack.widthAnchor),
            bottom.widthAnchor.constraint(equalTo: stack.widthAnchor),
            scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 180),
        ])
        show(page)
    }

    // MARK: Sidebar

    let sidebar = ChatSidebar()
    private let separator = NSBox()
    private var sidebarLeading: NSLayoutConstraint!
    private(set) var sidebarOpen = false

    /// Show or hide the chats column beside the chat. The panel grows or
    /// shrinks by its width (left edge moves) so the chat keeps its size.
    func setSidebarOpen(_ open: Bool, animated: Bool = true) {
        guard open != sidebarOpen else { return }
        sidebarOpen = open
        sidebar.isHidden = false
        separator.isHidden = false
        let finish = { [weak self] in
            guard let self = self, !self.sidebarOpen else { return }
            self.sidebar.isHidden = true
            self.separator.isHidden = true
        }
        let delta = open ? ChatSidebar.width : -ChatSidebar.width
        var frame = window?.frame ?? .zero
        frame.origin.x -= delta
        frame.size.width += delta
        if animated, let window = window {
            NSAnimationContext.runAnimationGroup({ context in
                context.duration = 0.2
                context.timingFunction = CAMediaTimingFunction(name: .easeOut)
                context.allowsImplicitAnimation = true
                sidebarLeading.animator().constant = open ? 0 : -ChatSidebar.width - 1
                window.animator().setFrame(frame, display: true)
            }, completionHandler: finish)
        } else {
            sidebarLeading.constant = open ? 0 : -ChatSidebar.width - 1
            window?.setFrame(frame, display: true)
            layoutSubtreeIfNeeded()
            finish()
        }
        onSidebarToggled?(open)
    }
    func toggleSidebar() { setSidebarOpen(!sidebarOpen) }

    // MARK: Pages

    /// Put a chat's page on screen (instant: its rows are already drawn).
    func show(_ page: ChatPage) {
        let old = self.page
        if old !== page, old.scroll === scroll {
            old.savedOrigin = old.following ? nil : scroll.contentView.bounds.origin
            old.scroll = nil
        }
        pageWidth?.isActive = false
        scroll.documentView = page.document
        pageWidth = page.document.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor)
        pageWidth?.isActive = true
        page.scroll = scroll
        self.page = page
        page.onWorkingChanged = { [weak self, weak page] in
            if let self = self, page === self.page { self.updateSendButton() }
        }
        layoutSubtreeIfNeeded()
        if let origin = page.savedOrigin, !page.following {
            scroll.contentView.scroll(to: origin)
            scroll.reflectScrolledClipView(scroll.contentView)
        } else {
            page.scrollToBottom()
        }
        updateSendButton()
    }

    private func iconButton(_ symbol: String, _ tip: String, _ action: Selector) -> NSButton {
        let button = BounceButton()
        button.image = NSImage(systemSymbolName: symbol, accessibilityDescription: tip)
        button.isBordered = false
        button.bezelStyle = .regularSquare
        button.contentTintColor = Palette.secondary
        button.toolTip = tip
        button.target = self
        button.action = action
        return button
    }

    // MARK: Public API

    func setHeader(project: String, detail: String) {
        subtitle.stringValue = "\(project) · \(detail)"
    }
    func setFooter(_ text: String) { footer.stringValue = text }
    func setUsage(_ value: UsageWheel.Usage) { usage.usage = value }
    func setChatCost(_ value: Double?) { chatCost = value }

    // MARK: Model

    /// The model menu: the CLI's aliases for the latest models.
    static let models: [(title: String, alias: String?)] = [
        ("Default", nil), ("Fable 5.1", "fable"), ("Opus 5.5", "opus"), ("Sonnet 5.5", "sonnet"), ("Haiku 5.5", "haiku"),
    ]
    /// The alias to pass as --model (nil: Claude Code's default).
    var selectedModel: String? { Self.models[max(0, modelButton.indexOfSelectedItem)].alias }
    func setModel(_ alias: String?) {
        modelButton.selectItem(at: Self.models.firstIndex { $0.alias == alias } ?? 0)
    }
    /// Name the default's actual model ("Default (Opus 5.5)").
    func setDefaultModel(_ id: String?) {
        modelButton.item(at: 0)?.title = id.map { "Default (\(Self.modelName($0)))" } ?? "Default"
    }
    /// claude-opus-5-5 → Opus 5.5.
    static func modelName(_ id: String) -> String {
        let parts = id.split(separator: "-").filter { $0 != "claude" }
        guard let family = parts.first else { return id }
        let version = parts.dropFirst().prefix { $0.allSatisfy(\.isNumber) }.joined(separator: ".")
        return family.capitalized + (version.isEmpty ? "" : " " + version)
    }
    @objc private func modelChosen() { onModelChanged?(selectedModel) }

    // MARK: Attachments

    /// An image to send with the next message, prepared for the API
    /// (longest side at most 2000 px; PNG, or JPEG when the PNG is large).
    struct Attachment {
        let image: NSImage
        let data: Data
        let mediaType: String
        let name: String
    }
    func addAttachment(_ image: NSImage, name: String) {
        guard let (data, type) = Self.encode(image) else { return }
        attachments.append(Attachment(image: image, data: data, mediaType: type, name: name))
        showAttachments()
        updateSendButton()
    }
    func removeAttachment(at index: Int) {
        guard attachments.indices.contains(index) else { return }
        attachments.remove(at: index)
        showAttachments()
        updateSendButton()
    }
    private func showAttachments() {
        for view in attachmentStrip.arrangedSubviews { attachmentStrip.removeArrangedSubview(view); view.removeFromSuperview() }
        for (index, attachment) in attachments.enumerated() {
            let tile = RoundedBox(radius: 8, fill: Palette.bubble, border: Palette.border)
            tile.translatesAutoresizingMaskIntoConstraints = false
            tile.toolTip = attachment.name
            let picture = NSImageView(image: attachment.image)
            picture.imageScaling = .scaleProportionallyUpOrDown
            picture.translatesAutoresizingMaskIntoConstraints = false
            let remove = NSButton(image: NSImage(systemSymbolName: "xmark.circle.fill", accessibilityDescription: "Remove") ?? NSImage(),
                                  target: self, action: #selector(removePressed(_:)))
            remove.isBordered = false
            remove.tag = index
            remove.contentTintColor = Palette.secondary
            remove.translatesAutoresizingMaskIntoConstraints = false
            tile.addSubview(picture)
            tile.addSubview(remove)
            NSLayoutConstraint.activate([
                tile.widthAnchor.constraint(equalToConstant: 64),
                tile.heightAnchor.constraint(equalToConstant: 64),
                picture.leadingAnchor.constraint(equalTo: tile.leadingAnchor, constant: 4),
                picture.trailingAnchor.constraint(equalTo: tile.trailingAnchor, constant: -4),
                picture.topAnchor.constraint(equalTo: tile.topAnchor, constant: 4),
                picture.bottomAnchor.constraint(equalTo: tile.bottomAnchor, constant: -4),
                remove.topAnchor.constraint(equalTo: tile.topAnchor, constant: 2),
                remove.trailingAnchor.constraint(equalTo: tile.trailingAnchor, constant: -2),
            ])
            attachmentStrip.addArrangedSubview(tile)
        }
        attachmentStrip.isHidden = attachments.isEmpty
    }
    @objc private func removePressed(_ sender: NSButton) { removeAttachment(at: sender.tag) }
    @objc private func attachPressed() {
        let open = NSOpenPanel()
        open.allowedContentTypes = [.image]
        open.allowsMultipleSelection = true
        open.message = "Images to send to Claude"
        guard open.runModal() == .OK else { return }
        for url in open.urls { if let image = NSImage(contentsOf: url) { addAttachment(image, name: url.lastPathComponent) } }
    }
    static func encode(_ image: NSImage) -> (Data, String)? {
        guard let source = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else { return nil }
        let scale = min(1, 2000 / Double(max(source.width, source.height)))
        let (width, height) = (max(1, Int(Double(source.width) * scale)), max(1, Int(Double(source.height) * scale)))
        guard let bitmap = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: width, pixelsHigh: height, bitsPerSample: 8,
                                            samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB,
                                            bytesPerRow: 0, bitsPerPixel: 0),
              let context = NSGraphicsContext(bitmapImageRep: bitmap) else { return nil }
        context.imageInterpolation = .high
        context.cgContext.draw(source, in: CGRect(x: 0, y: 0, width: width, height: height))
        context.flushGraphics()
        if let png = bitmap.representation(using: .png, properties: [:]), png.count <= 3_500_000 { return (png, "image/png") }
        return bitmap.representation(using: .jpeg, properties: [.compressionFactor: 0.85]).map { ($0, "image/jpeg") }
    }

    // Drag and drop of images onto the chat.
    override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
        guard sender.draggingPasteboard.canReadObject(forClasses: [NSImage.self], options: nil) else { return [] }
        showDropTarget(true)
        return .copy
    }
    override func draggingExited(_ sender: NSDraggingInfo?) { showDropTarget(false) }
    override func concludeDragOperation(_ sender: NSDraggingInfo?) { showDropTarget(false) }
    /// The composer outlines itself in the accent while an image is dragged over.
    private func showDropTarget(_ on: Bool) {
        composerBox.border = on || isEditing ? Self.accent : Palette.border
        composerBox.borderWidth = on ? 2 : 1
    }
    override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
        let images = sender.draggingPasteboard.readObjects(forClasses: [NSImage.self], options: nil) as? [NSImage] ?? []
        images.forEach { addAttachment($0, name: "Dropped image") }
        return !images.isEmpty
    }

    // MARK: Usage breakdown

    /// The breakdown the wheel opens: context, the plan's 5-hour and weekly
    /// windows with their resets, and this chat's cost.
    func usageBreakdown() -> [(title: String, fraction: Double?, detail: String)] {
        let value = usage.usage
        let time = DateFormatter()
        time.dateStyle = .none
        time.timeStyle = .short
        let day = DateFormatter()
        day.setLocalizedDateFormatFromTemplate("EEE d MMM HH:mm")
        let percent = { (fraction: Double?) in fraction.map { "\(Int(($0 * 100).rounded())) %" } ?? "–" }
        var rows: [(String, Double?, String)] = []
        var context = percent(value.context)
        if let fraction = value.context, let window = value.contextWindow {
            let used = Int((fraction * Double(window)).rounded())
            let size = { (tokens: Int) in tokens >= 1_000_000 ? String(format: "%gM", Double(tokens) / 1_000_000) : "\(tokens / 1000)k" }
            context = "\(size(used)) of \(size(window)) tokens · " + context
        }
        rows.append(("Context", value.context, context))
        rows.append(("Current session (5 hours)", value.session,
                     percent(value.session) + (value.sessionResets.map { " · resets \(time.string(from: $0))" } ?? "")))
        rows.append(("This week", value.weekly,
                     percent(value.weekly) + (value.weeklyResets.map { " · resets \(day.string(from: $0))" } ?? "")))
        for (name, fraction) in (value.otherWindows ?? [:]).sorted(by: { $0.key < $1.key }) {
            rows.append((name.replacingOccurrences(of: "_", with: " ").capitalized, fraction, percent(fraction)))
        }
        if let cost = chatCost { rows.append(("This chat", nil, String(format: "$%.3f", cost))) }
        return rows
    }
    // MARK: Appearance

    static let appearances: [(title: String, choice: String)] = [("Match System", "system"), ("Light", "light"), ("Dark", "dark")]
    /// Light or dark for this panel only, or follow the Mac.
    func setAppearance(_ choice: String) {
        appearanceChoice = Self.appearances.contains { $0.choice == choice } ? choice : "system"
        window?.appearance = switch appearanceChoice {
        case "light": NSAppearance(named: .aqua)
        case "dark": NSAppearance(named: .darkAqua)
        default: nil
        }
    }
    @objc private func appearancePressed(_ sender: NSButton) {
        let menu = NSMenu()
        for (title, choice) in Self.appearances {
            let item = NSMenuItem(title: title, action: #selector(appearanceChosen(_:)), keyEquivalent: "")
            item.target = self
            item.representedObject = choice
            item.state = choice == appearanceChoice ? .on : .off
            menu.addItem(item)
        }
        menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.height + 4), in: sender)
    }
    @objc private func appearanceChosen(_ item: NSMenuItem) {
        guard let choice = item.representedObject as? String else { return }
        setAppearance(choice)
        onAppearanceChanged?(choice)
    }

    func showUsageBreakdown() {
        let rows = usageBreakdown()
        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.edgeInsets = NSEdgeInsets(top: 14, left: 16, bottom: 14, right: 16)
        let heading = NSTextField(labelWithString: "Usage")
        heading.font = .systemFont(ofSize: 13, weight: .semibold)
        heading.textColor = Palette.text
        stack.addArrangedSubview(heading)
        for row in rows {
            let title = NSTextField(labelWithString: row.title)
            title.font = .systemFont(ofSize: 12, weight: .medium)
            title.textColor = Palette.text
            let detail = NSTextField(labelWithString: row.detail)
            detail.font = .systemFont(ofSize: 11.5)
            detail.textColor = Palette.secondary
            var views: [NSView] = [title, detail]
            if row.title != "This chat" {
                let bar = UsageBar(fraction: row.fraction)
                bar.translatesAutoresizingMaskIntoConstraints = false
                bar.widthAnchor.constraint(equalToConstant: 240).isActive = true
                bar.heightAnchor.constraint(equalToConstant: 6).isActive = true
                views.insert(bar, at: 1)
            }
            let group = NSStackView(views: views)
            group.orientation = .vertical
            group.alignment = .leading
            group.spacing = 4
            stack.addArrangedSubview(group)
        }
        let note = NSTextField(labelWithString: usage.usage.asOf.map {
            "Updated \(DateFormatter.localizedString(from: $0, dateStyle: .none, timeStyle: .short)), after each message"
        } ?? "Shown after your first message")
        note.font = .systemFont(ofSize: 10.5)
        note.textColor = Palette.tertiary
        stack.addArrangedSubview(note)
        let content = RoundedBox(radius: 0, fill: Palette.surface, border: nil)
        stack.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor),
            stack.topAnchor.constraint(equalTo: content.topAnchor),
            stack.bottomAnchor.constraint(equalTo: content.bottomAnchor),
        ])
        content.widthAnchor.constraint(equalToConstant: 272).isActive = true
        content.layoutSubtreeIfNeeded()
        let controller = NSViewController()
        controller.view = content
        controller.preferredContentSize = content.fittingSize
        let popover = NSPopover()
        popover.contentViewController = controller
        popover.behavior = .transient
        popover.appearance = window?.effectiveAppearance
        popover.show(relativeTo: usage.bounds, of: usage, preferredEdge: .maxY)
    }
    func setAllowTools(_ on: Bool) { allowTools.state = on ? .on : .off }
    var allowsTools: Bool { allowTools.state == .on }
    func focusComposer() { window?.makeFirstResponder(composer) }

    /// The context the chip offers (nil when hidden).
    private(set) var contextText: String?
    func setContext(_ text: String?) {
        contextText = text
        contextChip.title = text.map { "📍 " + $0 + "  ×" } ?? ""
        contextChip.isHidden = text == nil
    }

    // The chat on screen (its page).
    func setWorking(_ value: Bool, label: String = "Claude is working…") { page.setWorking(value, label: label) }
    func clear() { page.clear() }
    @discardableResult
    func addUser(_ text: String, images: [NSImage] = [], queued: Bool = false) -> () -> Void {
        page.addUser(text, images: images, queued: queued)
    }
    @discardableResult
    func addAssistant(_ text: String) -> AssistantView { page.addAssistant(text) }
    func addNote(_ text: String) { page.addNote(text) }
    func addDivider(_ text: String) { page.addDivider(text) }
    func startTool(id: String, name: String, summary: String) { page.startTool(id: id, name: name, summary: summary) }
    func finishTool(id: String, ok: Bool, detail: String?) { page.finishTool(id: id, ok: ok, detail: detail) }
    func startThinking() -> ThinkingRow { page.startThinking() }
    func addThinking(_ text: String) { page.addThinking(text) }
    @discardableResult
    func addPermission(tool: String, title: String?, detail: String, decide: @escaping (Bool) -> Void) -> PermissionCard {
        page.addPermission(tool: tool, title: title, detail: detail, decide: decide)
    }
    func follow() { page.follow() }
    func batch(_ body: () -> Void) { page.batch(body) }
    func scrollToBottom() { page.scrollToBottom() }
    @objc private func scrolled() { page.scrolled() }

    /// What the chat shows, one line per row, plus the wheel and the footer
    /// (`native/selftest`).
    func transcript() -> [String] {
        var lines = page.lines()
        let wheel = usage.usage
        lines.append("wheel: hidden=\(usage.isHidden) session=\(wheel.session.map { String($0) } ?? "-") weekly=\(wheel.weekly.map { String($0) } ?? "-") context=\(wheel.context.map { String(format: "%.5f", $0) } ?? "-") window=\(wheel.contextWindow.map(String.init) ?? "-")")
        if contextShown, let context = contextText { lines.append("context: \(context)") }
        if !attachments.isEmpty { lines.append("attachments: " + attachments.map { "\($0.name) (\($0.mediaType))" }.joined(separator: ", ")) }
        lines.append("model: \(modelButton.titleOfSelectedItem ?? "?")")
        lines.append("header: \(subtitle.stringValue)")
        lines.append("footer: \(footer.stringValue)")
        lines.append("working: \(isWorking)")
        lines.append("appearance: \(appearanceChoice) (window \(window?.effectiveAppearance.bestMatch(from: [.aqua, .darkAqua]) == .darkAqua ? "dark" : "light"))")
        lines.append("faded rows: \(page.fadedRows)")
        return lines
    }

    func textDidChange(_ notification: Notification) {
        placeholder.isHidden = !composer.string.isEmpty
        if let manager = composer.layoutManager, let container = composer.textContainer {
            manager.ensureLayout(for: container)
            let height = min(max(26, manager.usedRect(for: container).height + 8), 150)
            if height != composerHeight.constant {
                // The box grows smoothly as you type (Enchanted animates it too).
                NSAnimationContext.runAnimationGroup { context in
                    context.duration = 0.15
                    context.allowsImplicitAnimation = true
                    composerHeight.animator().constant = height
                    window?.contentView?.layoutSubtreeIfNeeded()
                }
            }
        }
        updateSendButton()
    }

    private func updateSendButton() {
        let stops = isWorking && !hasDraft
        let symbol = stops ? "stop.circle.fill" : "arrow.up.circle.fill"
        let configuration = NSImage.SymbolConfiguration(pointSize: 22, weight: .semibold)
        sendButton.image = NSImage(systemSymbolName: symbol, accessibilityDescription: stops ? "Stop" : "Send")?
            .withSymbolConfiguration(configuration)
        let ready = isWorking || hasDraft
        sendButton.contentTintColor = Self.accent
        sendButton.toolTip = stops ? "Stop" : isWorking ? "Send now — Claude takes it in after the step it is on (Return)" : "Send (Return)"
        // Send appears once there is something to send; Stop while working.
        sendButton.isEnabled = ready
        NSAnimationContext.runAnimationGroup { context in
            context.duration = 0.15
            sendButton.animator().alphaValue = ready ? 1 : 0
        }
    }

    // MARK: Editing

    /// Edit one of your messages: its text goes into the composer; sending
    /// hands the new text to `commit`; Esc (or `endEditing`) cancels.
    func beginEditing(_ text: String, commit: @escaping (String) -> Void) {
        editCommit = commit
        editBar.isHidden = false
        composerBox.border = Self.accent
        composer.string = text
        textDidChange(Notification(name: NSText.didChangeNotification))
        focusComposer()
        composer.selectAll(nil)
    }
    var isEditing: Bool { editCommit != nil }
    func endEditing() {
        guard editCommit != nil else { return }
        editCommit = nil
        editBar.isHidden = true
        composerBox.border = Palette.border
    }
    /// Esc while editing: back to an empty composer.
    func cancelEditing() {
        endEditing()
        composer.string = ""
        textDidChange(Notification(name: NSText.didChangeNotification))
    }

    /// Put text in the composer as if typed (self-test).
    func type(_ text: String) {
        composer.string = text
        textDidChange(Notification(name: NSText.didChangeNotification))
    }
    /// Send what the composer holds, as Return does.
    func submit() {
        let text = composer.string.trimmingCharacters(in: .whitespacesAndNewlines)
        if let commit = editCommit {
            guard !text.isEmpty else { return }
            composer.string = ""
            textDidChange(Notification(name: NSText.didChangeNotification))
            endEditing()
            commit(text)
            return
        }
        // Allowed while Claude works: the message is queued and steers it.
        guard !text.isEmpty || !attachments.isEmpty else { return }
        let images = attachments
        composer.string = ""
        attachments = []
        showAttachments()
        textDidChange(Notification(name: NSText.didChangeNotification))
        onSend?(text, images)
    }

    /// Send when there is something to send (queued while Claude works), else Stop.
    @objc private func sendOrStop() { if isWorking && !hasDraft { onStop?() } else { submit() } }
    private var hasDraft: Bool {
        !attachments.isEmpty || !composer.string.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
    @objc private func newChatPressed() { onNewChat?() }
    @objc private func sidebarPressed() { toggleSidebar() }
    @objc private func closePressed() { onClose?() }
    @objc private func clearContext() { setContext(nil) }
    @objc private func allowToolsToggled() { onAllowToolsChanged?(allowTools.state == .on) }
    var contextShown: Bool { !contextChip.isHidden }
}

/// The usage wheel, as in the Claude Code app: the outer ring is the plan's
/// 5-hour window (amber from 75 %, red from 90 %), the inner ring the context
/// used by the latest request. Hover for details and reset times.
final class UsageWheel: NSView {
    struct Usage: Codable, Equatable {
        var session: Double?
        var sessionResets: Date?
        var weekly: Double?
        var weeklyResets: Date?
        var context: Double?
        var contextWindow: Int?
        var asOf: Date?
        /// Further plan windows the CLI reports (e.g. a per-model weekly limit).
        var otherWindows: [String: Double]? = nil
    }
    var usage = Usage() {
        didSet {
            toolTip = describe()
            needsDisplay = true
        }
    }
    /// Opens the breakdown.
    var onClick: (() -> Void)?
    override init(frame: NSRect) {
        super.init(frame: frame)
        toolTip = describe()
    }
    override func mouseDown(with event: NSEvent) { onClick?() }
    required init?(coder: NSCoder) { fatalError("not used") }

    override func draw(_ dirtyRect: NSRect) {
        let centre = NSPoint(x: bounds.midX, y: bounds.midY)
        func ring(radius: CGFloat, width: CGFloat, fraction: Double?, color: NSColor) {
            let track = NSBezierPath()
            track.appendArc(withCenter: centre, radius: radius, startAngle: 0, endAngle: 360)
            track.lineWidth = width
            Palette.track.setStroke()
            track.stroke()
            guard let fraction = fraction, fraction > 0 else { return }
            let arc = NSBezierPath()
            // Clockwise from the top, like a clock.
            arc.appendArc(withCenter: centre, radius: radius, startAngle: 90,
                          endAngle: 90 - 360 * CGFloat(min(fraction, 1)), clockwise: true)
            arc.lineWidth = width
            arc.lineCapStyle = .round
            color.setStroke()
            arc.stroke()
        }
        let session = usage.session ?? 0
        let sessionColor: NSColor = session >= 0.9 ? .systemRed : session >= 0.75 ? .systemOrange : ChatView.accent
        ring(radius: bounds.width / 2 - 2, width: 3, fraction: usage.session, color: sessionColor)
        ring(radius: bounds.width / 2 - 6.5, width: 2.5, fraction: usage.context, color: Palette.secondary)
    }

    private func describe() -> String {
        let time = DateFormatter()
        time.dateStyle = .none
        time.timeStyle = .short
        let day = DateFormatter()
        day.setLocalizedDateFormatFromTemplate("EEE d MMM HH:mm")
        var lines: [String] = []
        if let session = usage.session {
            lines.append("5-hour usage: \(Int((session * 100).rounded())) %"
                         + (usage.sessionResets.map { " · resets \(time.string(from: $0))" } ?? ""))
        }
        if let weekly = usage.weekly {
            lines.append("Weekly usage: \(Int((weekly * 100).rounded())) %"
                         + (usage.weeklyResets.map { " · resets \(day.string(from: $0))" } ?? ""))
        }
        if let context = usage.context {
            let window = usage.contextWindow.map { " of \($0 >= 1_000_000 ? "\($0 / 1_000_000)M" : "\($0 / 1000)k") tokens" } ?? ""
            lines.append("Context: \(String(format: "%.1f", context * 100)) %\(window)")
        }
        if let asOf = usage.asOf { lines.append("As of \(time.string(from: asOf))") }
        lines.append(lines.isEmpty ? "Usage: shown after your first message. Click for details." : "Click for details.")
        return lines.joined(separator: "\n")
    }
}

/// A horizontal usage bar for the breakdown (amber from 75 %, red from 90 %).
final class UsageBar: NSView {
    private let fraction: Double?
    init(fraction: Double?) {
        self.fraction = fraction
        super.init(frame: .zero)
    }
    required init?(coder: NSCoder) { fatalError("not used") }
    override func draw(_ dirtyRect: NSRect) {
        let radius = bounds.height / 2
        Palette.track.setFill()
        NSBezierPath(roundedRect: bounds, xRadius: radius, yRadius: radius).fill()
        guard let fraction = fraction, fraction > 0 else { return }
        (fraction >= 0.9 ? NSColor.systemRed : fraction >= 0.75 ? .systemOrange : ChatView.accent).setFill()
        let filled = NSRect(x: 0, y: 0, width: max(bounds.height, bounds.width * CGFloat(min(fraction, 1))), height: bounds.height)
        NSBezierPath(roundedRect: filled, xRadius: radius, yRadius: radius).fill()
    }
}

/// Return sends, ⇧Return inserts a new line, Esc is handled by the panel;
/// pasted images become attachments.
final class ComposerTextView: NSTextView {
    var onSubmit: (() -> Void)?
    var onPasteImages: (([NSImage]) -> Void)?
    override func paste(_ sender: Any?) {
        let board = NSPasteboard.general
        let types = board.types ?? []
        let imageFirst = types.contains(.fileURL) || !types.contains(.string)
        if imageFirst, board.canReadObject(forClasses: [NSImage.self], options: nil),
           let images = board.readObjects(forClasses: [NSImage.self], options: nil) as? [NSImage], !images.isEmpty {
            onPasteImages?(images)
            return
        }
        super.paste(sender)
    }
    override func keyDown(with event: NSEvent) {
        let isReturn = event.keyCode == 36 || event.keyCode == 76
        if isReturn && !event.modifierFlags.contains(.shift) {
            onSubmit?()
            return
        }
        super.keyDown(with: event)
    }
}

/// A rounded panel whose fill and border follow light/dark mode: layer
/// colours are resolved in `updateLayer`, which runs in the view's effective
/// appearance (a CGColor taken once would stay in the creation appearance).
class RoundedBox: NSView {
    private let fill: NSColor?
    private let fillAlpha: CGFloat
    /// The outline (changed to show a drop target, for example).
    var border: NSColor? {
        didSet { layer?.borderWidth = border == nil ? 0 : borderWidth; needsDisplay = true }
    }
    var borderWidth: CGFloat = 1 {
        didSet { if border != nil { layer?.borderWidth = borderWidth } }
    }
    /// `fillAlpha` is applied when drawing: `withAlphaComponent` on a system
    /// colour would freeze it in the appearance current at creation.
    init(radius: CGFloat, fill: NSColor?, fillAlpha: CGFloat = 1, border: NSColor?) {
        self.fill = fill
        self.fillAlpha = fillAlpha
        self.border = border
        super.init(frame: .zero)
        wantsLayer = true
        layer?.cornerRadius = radius
        layer?.borderWidth = border == nil ? 0 : 1
    }
    required init?(coder: NSCoder) { fatalError("not used") }
    override var wantsUpdateLayer: Bool { true }
    override func updateLayer() {
        layer?.backgroundColor = fill.map { $0.cgColor.copy(alpha: $0.cgColor.alpha * fillAlpha) ?? $0.cgColor }
        layer?.borderColor = border?.cgColor
    }
    override func viewDidChangeEffectiveAppearance() {
        super.viewDidChangeEffectiveAppearance()
        needsDisplay = true
    }
}

/// Claude's ✻ drawn as rays in the accent colour; it turns and breathes
/// while `isAnimating`.
final class SparkView: NSView {
    var isAnimating = false {
        didSet {
            guard isAnimating != oldValue else { return }
            timer?.invalidate()
            timer = nil
            if isAnimating {
                let timer = Timer(timeInterval: 1.0 / 30, repeats: true) { [weak self] _ in
                    self?.phase += 1.0 / 30
                    self?.needsDisplay = true
                }
                RunLoop.main.add(timer, forMode: .common)
                self.timer = timer
            }
            needsDisplay = true
        }
    }
    private var timer: Timer?
    private var phase: CGFloat = 0
    deinit { timer?.invalidate() }
    override func draw(_ dirtyRect: NSRect) {
        let center = NSPoint(x: bounds.midX, y: bounds.midY)
        let radius = min(bounds.width, bounds.height) / 2
        let breathe = isAnimating ? 0.86 + 0.14 * sin(phase * 4) : 1
        let turn = phase * 1.6
        let path = NSBezierPath()
        path.lineCapStyle = .round
        path.lineWidth = max(1.4, radius * 0.17)
        let lengths: [CGFloat] = [1, 0.72, 0.9, 0.66, 0.96, 0.7, 0.88, 0.74, 0.94, 0.68]
        for (index, length) in lengths.enumerated() {
            let angle = turn + CGFloat(index) * .pi * 2 / CGFloat(lengths.count)
            let reach = (radius - path.lineWidth / 2) * length * breathe
            path.move(to: NSPoint(x: center.x + cos(angle) * reach * 0.12, y: center.y + sin(angle) * reach * 0.12))
            path.line(to: NSPoint(x: center.x + cos(angle) * reach, y: center.y + sin(angle) * reach))
        }
        ChatView.accent.setStroke()
        path.stroke()
    }
}

/// Claude's thinking, collapsed to one line with a bar beside it (Enchanted's
/// think row): "Thinking…" while it streams, then "Thought for N s"; click to
/// read it.
final class ThinkingRow: NSView {
    private let title = NSTextField(labelWithString: "")
    private let chevron = NSImageView()
    private let body = NSTextField(wrappingLabelWithString: "")
    private let started = Date()
    private(set) var isDone: Bool
    private(set) var text: String
    private var expanded = false
    var onChange: (() -> Void)?

    init(text: String, done: Bool) {
        self.text = text
        self.isDone = done
        super.init(frame: .zero)
        translatesAutoresizingMaskIntoConstraints = false
        let bar = RoundedBox(radius: 1.5, fill: Palette.border, border: nil)
        bar.translatesAutoresizingMaskIntoConstraints = false
        title.font = .systemFont(ofSize: 12.5, weight: .medium)
        title.textColor = Palette.tertiary
        chevron.image = NSImage(systemSymbolName: "chevron.right", accessibilityDescription: nil)
        chevron.contentTintColor = Palette.tertiary
        chevron.symbolConfiguration = .init(pointSize: 9, weight: .semibold)
        body.font = .systemFont(ofSize: 12.5)
        body.textColor = Palette.secondary
        body.isSelectable = true
        body.isHidden = true
        let head = NSStackView(views: [title, chevron])
        head.orientation = .horizontal
        head.spacing = 4
        let stack = NSStackView(views: [head, body])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 6
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(bar)
        addSubview(stack)
        NSLayoutConstraint.activate([
            bar.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 2),
            bar.widthAnchor.constraint(equalToConstant: 3),
            bar.topAnchor.constraint(equalTo: topAnchor),
            bar.bottomAnchor.constraint(equalTo: bottomAnchor),
            stack.leadingAnchor.constraint(equalTo: bar.trailingAnchor, constant: 10),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor),
            stack.topAnchor.constraint(equalTo: topAnchor, constant: 2),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -2),
            body.widthAnchor.constraint(equalTo: stack.widthAnchor),
        ])
        addGestureRecognizer(NSClickGestureRecognizer(target: self, action: #selector(toggle)))
        refresh()
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    func append(_ more: String) {
        text += more
        refresh()
    }
    /// Thinking finished (with its final text when the complete message has it).
    func finish(_ final: String? = nil) {
        if let final = final, !final.isEmpty { text = final }
        if !isDone { seconds = max(1, Int(Date().timeIntervalSince(started).rounded())) }
        isDone = true
        refresh()
    }
    private(set) var seconds: Int?
    private func refresh() {
        // Finished thinking with nothing to read only counts in the summary.
        isHidden = isDone && text.isEmpty
        defer { onChange?() }
        title.stringValue = !isDone ? "Thinking…" : seconds.map { "Thought for \($0) s" } ?? "Thought"
        chevron.isHidden = text.isEmpty
        chevron.image = NSImage(systemSymbolName: expanded ? "chevron.down" : "chevron.right", accessibilityDescription: nil)
        body.stringValue = text
        body.isHidden = !expanded || text.isEmpty
    }
    @objc private func toggle() {
        guard !text.isEmpty else { return }
        expanded.toggle()
        refresh()
    }
}

/// A button that grows a little while pressed (Enchanted's GrowingButton).
final class BounceButton: NSButton {
    override func mouseDown(with event: NSEvent) {
        scale(1.18)
        super.mouseDown(with: event)
        scale(1)
    }
    /// Scale about the centre without moving the layer's anchor (AppKit owns
    /// a view layer's geometry).
    private func scale(_ factor: CGFloat) {
        wantsLayer = true
        guard let layer = layer else { return }
        let width = layer.bounds.width / 2, height = layer.bounds.height / 2
        var transform = CATransform3DMakeTranslation(width, height, 0)
        transform = CATransform3DScale(transform, factor, factor, 1)
        transform = CATransform3DTranslate(transform, -width, -height, 0)
        CATransaction.begin()
        CATransaction.setAnimationDuration(0.15)
        layer.transform = transform
        CATransaction.commit()
        CATransaction.flush()
    }
}

/// The steps between two messages: thinking and tool calls, folded into one
/// line ("Thought for 9 s · Bash ×2, Read ›") that opens on click — folded
/// from the start, also while Claude works (the ✻ row says what it is doing).
/// A single step is shown as its own (collapsed) row.
final class ActivityGroup: NSStackView {
    private let header = NSButton()
    private let body = NSStackView()
    private(set) var isCollapsed = true

    init() {
        super.init(frame: .zero)
        orientation = .vertical
        alignment = .leading
        spacing = 6
        translatesAutoresizingMaskIntoConstraints = false
        header.isBordered = false
        header.imagePosition = .imageTrailing
        // Never wider than the chat: a long summary is cut, it does not push
        // the window wider (that fought the sidebar animation and crashed).
        header.lineBreakMode = .byTruncatingTail
        header.cell?.truncatesLastVisibleLine = true
        header.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        header.target = self
        header.action = #selector(toggle)
        header.isHidden = true
        body.orientation = .vertical
        body.alignment = .leading
        body.spacing = 8
        body.detachesHiddenViews = true
        addArrangedSubview(header)
        addArrangedSubview(body)
        body.widthAnchor.constraint(equalTo: widthAnchor).isActive = true
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    var rows: [NSView] { body.arrangedSubviews }
    func add(_ row: NSView) {
        body.addArrangedSubview(row)
        row.widthAnchor.constraint(equalTo: body.widthAnchor).isActive = true
        refresh()
    }
    /// The reply came (or the turn ended): fold it again.
    func close() {
        isCollapsed = true
        refresh()
    }
    private var visibleRows: Int { rows.filter { !$0.isHidden }.count }
    /// Shown as one folded line (more than one step, not opened).
    var isFolded: Bool { visibleRows > 1 && isCollapsed }

    /// "Thought for 9 s · Bash ×2, Read · 1 failed" (one tool: its name and
    /// what it ran).
    var summary: String {
        let thinking = rows.compactMap { ($0 as? ThinkingRow)?.seconds }.reduce(0, +)
        let tools = rows.compactMap { $0 as? ToolRow }
        let failed = tools.filter { $0.succeeded == false }.count
        var parts: [String] = []
        if thinking > 0 { parts.append("Thought for \(thinking) s") }
        if tools.count == 1, let tool = tools.first {
            let what = tool.summaryText.count > 48 ? String(tool.summaryText.prefix(48)) + "…" : tool.summaryText
            parts.append(what.isEmpty ? tool.toolName : tool.toolName + " " + what)
        } else if !tools.isEmpty {
            var counts: [(String, Int)] = []
            for tool in tools {
                if let index = counts.firstIndex(where: { $0.0 == tool.toolName }) { counts[index].1 += 1 }
                else { counts.append((tool.toolName, 1)) }
            }
            let named = counts.prefix(3).map { $0.1 > 1 ? "\($0.0) ×\($0.1)" : $0.0 }
            parts.append(named.joined(separator: ", ") + (counts.count > 3 ? ", …" : ""))
        }
        if failed > 0 { parts.append("\(failed) failed") }
        return parts.isEmpty ? "Worked" : parts.joined(separator: " · ")
    }

    func refresh() {
        let foldable = visibleRows > 1
        header.isHidden = !foldable
        body.isHidden = (foldable && isCollapsed) || visibleRows == 0
        header.attributedTitle = NSAttributedString(string: summary + " ", attributes: [
            .font: NSFont.systemFont(ofSize: 12.5, weight: .medium), .foregroundColor: Palette.tertiary])
        header.image = NSImage(systemSymbolName: isCollapsed ? "chevron.right" : "chevron.down", accessibilityDescription: nil)?
            .withSymbolConfiguration(.init(pointSize: 9, weight: .semibold))
        header.contentTintColor = Palette.tertiary
    }
    @objc private func toggle() {
        isCollapsed.toggle()
        refresh()
    }
}

final class FlippedView: NSView {
    override var isFlipped: Bool { true }
}

/// A Claude reply: Markdown text, with fenced code blocks as separate panels.
final class AssistantView: NSStackView {
    private var streamed = ""
    /// The reply's text as shown (self-test transcript).
    var text: String { streamed }
    init() {
        super.init(frame: .zero)
        orientation = .vertical
        alignment = .leading
        spacing = 12
        translatesAutoresizingMaskIntoConstraints = false
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    /// Called after the reply grew (the chat follows it if you are at the bottom).
    var onChange: (() -> Void)?
    private var shown: [Markdown.Block] = []
    private var pending = ""
    private var flushScheduled = false
    /// Streamed chunks are drawn together about every 80 ms, as Enchanted
    /// does (it throttles at 100 ms), not one re-layout per token.
    static var streamInterval: TimeInterval = 0.08

    /// Streamed text: buffered and drawn at the stream interval.
    func appendStreamed(_ text: String) {
        pending += text
        guard !flushScheduled else { return }
        flushScheduled = true
        DispatchQueue.main.asyncAfter(deadline: .now() + Self.streamInterval) { [weak self] in self?.flush() }
    }
    private func flush() {
        flushScheduled = false
        guard !pending.isEmpty else { return }
        let text = streamed + pending
        pending = ""
        update(text)
    }

    /// The complete text (replaces whatever was streamed).
    func setMarkdown(_ text: String) {
        pending = ""
        update(text)
    }

    /// Only what changed is redrawn: blocks before the first difference keep
    /// their views, and a block that grew (text or code) is updated in place.
    private func update(_ text: String) {
        streamed = text
        let blocks = Markdown.blocks(text)
        var first = 0
        while first < min(blocks.count, shown.count), blocks[first] == shown[first] { first += 1 }
        let views = arrangedSubviews
        if first < blocks.count, first < shown.count, first < views.count,
           Markdown.update(views[first], from: shown[first], to: blocks[first]) {
            first += 1
        }
        for view in views.dropFirst(first) { removeArrangedSubview(view); view.removeFromSuperview() }
        for block in blocks.dropFirst(first) {
            let view = Markdown.view(for: block)
            view.translatesAutoresizingMaskIntoConstraints = false
            addArrangedSubview(view)
            view.widthAnchor.constraint(equalTo: widthAnchor).isActive = true
        }
        shown = blocks
        onChange?()
    }
}

/// A tool call: icon, name, short summary and a running/✓/✕ status; click to
/// see the details.
final class ToolRow: RoundedBox {
    private let status = NSImageView()
    private let spinner = NSProgressIndicator()
    private let summaryLabel = NSTextField(labelWithString: "")
    private let detail = NSTextField(wrappingLabelWithString: "")
    private var expanded = false

    static func pretty(_ name: String) -> String {
        if name.hasPrefix("mcp__") {
            let parts = name.split(separator: "_", omittingEmptySubsequences: true)
            // mcp__server__tool → "Server · tool"
            let pieces = name.components(separatedBy: "__")
            if pieces.count >= 3 {
                let server = pieces[1].replacingOccurrences(of: "_", with: " ").replacingOccurrences(of: "session", with: "").trimmingCharacters(in: .whitespaces).capitalized
                return "\(server) · \(pieces[2].replacingOccurrences(of: "_", with: " "))"
            }
            return parts.last.map(String.init) ?? name
        }
        return name
    }
    private static func symbol(_ name: String) -> String {
        let lower = name.lowercased()
        if lower.contains("bash") { return "terminal" }
        if lower.contains("read") || lower.contains("inspect") || lower.contains("search") || lower.contains("grep") { return "doc.text.magnifyingglass" }
        if lower.contains("edit") || lower.contains("write") { return "pencil" }
        if lower.contains("houdini") { return "cube.transparent" }
        return "hammer"
    }

    init(name: String, summary: String) {
        super.init(radius: 8, fill: Palette.surface, border: Palette.border)
        let icon = NSImageView(image: NSImage(systemSymbolName: Self.symbol(name), accessibilityDescription: nil) ?? NSImage())
        icon.contentTintColor = Palette.secondary
        toolName = Self.pretty(name)
        let title = NSTextField(labelWithString: Self.pretty(name))
        // Below the window's size (500), above the summary: cut last, never widen the panel.
        title.lineBreakMode = .byTruncatingTail
        title.setContentCompressionResistancePriority(NSLayoutConstraint.Priority(490), for: .horizontal)
        title.font = .systemFont(ofSize: 12, weight: .semibold)
        title.textColor = Palette.text
        summaryLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        summaryLabel.textColor = Palette.secondary
        summaryLabel.lineBreakMode = .byTruncatingTail
        summaryLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        summaryLabel.stringValue = summary
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.startAnimation(nil)
        status.isHidden = true
        let row = NSStackView(views: [icon, title, summaryLabel, NSView(), spinner, status])
        row.orientation = .horizontal
        row.spacing = 6
        detail.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        detail.textColor = Palette.secondary
        detail.isSelectable = true
        detail.isHidden = true
        let stack = NSStackView(views: [row, detail])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 4
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 10),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -10),
            stack.topAnchor.constraint(equalTo: topAnchor, constant: 6),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -6),
            row.widthAnchor.constraint(equalTo: stack.widthAnchor),
            detail.widthAnchor.constraint(equalTo: stack.widthAnchor),
        ])
        let click = NSClickGestureRecognizer(target: self, action: #selector(toggle))
        addGestureRecognizer(click)
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    func update(summary: String) { if !summary.isEmpty { summaryLabel.stringValue = summary } }
    var summaryText: String { summaryLabel.stringValue }

    /// The tool's display name, and whether it succeeded (nil while running).
    private(set) var toolName = ""
    private(set) var succeeded: Bool?
    func finish(ok: Bool, detail text: String?) {
        succeeded = ok
        spinner.stopAnimation(nil)
        spinner.isHidden = true
        status.image = NSImage(systemSymbolName: ok ? "checkmark.circle.fill" : "xmark.circle.fill", accessibilityDescription: ok ? "Done" : "Failed")
        status.contentTintColor = ok ? .systemGreen : .systemRed
        status.isHidden = false
        if let text = text, !text.isEmpty {
            detail.stringValue = text.count > 1200 ? String(text.prefix(1200)) + "…" : text
        }
    }
    @objc private func toggle() {
        guard !detail.stringValue.isEmpty else { return }
        expanded.toggle()
        detail.isHidden = !expanded
    }
}

/// A tool waiting for approval: what Claude wants to run, then Deny / Allow.
/// Once answered (or no longer needed) the buttons give way to the outcome.
final class PermissionCard: RoundedBox {
    private(set) var toolName = ""
    /// "waiting", "allowed", "denied" or "cancelled".
    private(set) var state = "waiting"
    private var decide: ((Bool) -> Void)?
    private let buttons = NSStackView()
    private let outcome = NSTextField(labelWithString: "")

    init(tool: String, title: String?, detail: String, decide: @escaping (Bool) -> Void) {
        self.decide = decide
        super.init(radius: 10, fill: Palette.surface, border: ChatView.accent)
        toolName = ToolRow.pretty(tool)
        let icon = NSImageView(image: NSImage(systemSymbolName: "hand.raised", accessibilityDescription: nil) ?? NSImage())
        icon.contentTintColor = ChatView.accent
        let heading = NSTextField(labelWithString: "Allow \(title ?? toolName)?")
        heading.font = .systemFont(ofSize: 13, weight: .semibold)
        heading.textColor = Palette.text
        heading.lineBreakMode = .byTruncatingTail
        heading.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        let top = NSStackView(views: [icon, heading])
        top.orientation = .horizontal
        top.spacing = 6
        let body = NSTextField(wrappingLabelWithString: detail.count > 1500 ? String(detail.prefix(1500)) + "…" : detail)
        body.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        body.textColor = Palette.secondary
        body.isSelectable = true
        body.isHidden = detail.isEmpty
        let deny = NSButton(title: "Deny", target: self, action: #selector(denyPressed))
        deny.bezelStyle = .rounded
        let allow = NSButton(title: "Allow", target: self, action: #selector(allowPressed))
        allow.bezelStyle = .rounded
        allow.bezelColor = ChatView.accent
        allow.contentTintColor = .white
        buttons.setViews([NSView(), deny, allow], in: .leading)
        buttons.orientation = .horizontal
        buttons.spacing = 8
        outcome.font = .systemFont(ofSize: 11.5, weight: .medium)
        outcome.textColor = Palette.secondary
        outcome.isHidden = true
        let stack = NSStackView(views: [top, body, buttons, outcome])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: leadingAnchor, constant: 12),
            stack.trailingAnchor.constraint(equalTo: trailingAnchor, constant: -12),
            stack.topAnchor.constraint(equalTo: topAnchor, constant: 10),
            stack.bottomAnchor.constraint(equalTo: bottomAnchor, constant: -10),
            top.widthAnchor.constraint(equalTo: stack.widthAnchor),
            body.widthAnchor.constraint(equalTo: stack.widthAnchor),
            buttons.widthAnchor.constraint(equalTo: stack.widthAnchor),
        ])
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    /// Answer as if a button was pressed (also used by the self-test).
    func answer(_ allowed: Bool) {
        guard let decide = decide else { return }
        self.decide = nil
        finish(allowed ? "allowed" : "denied", allowed ? "✓ Allowed" : "✕ Denied")
        decide(allowed)
    }
    /// The request went away (the turn was stopped or the chat changed).
    func cancel() {
        guard decide != nil else { return }
        decide = nil
        finish("cancelled", "No longer needed")
    }
    private func finish(_ newState: String, _ text: String) {
        state = newState
        buttons.isHidden = true
        outcome.stringValue = text
        outcome.isHidden = false
    }
    @objc private func allowPressed() { answer(true) }
    @objc private func denyPressed() { answer(false) }
}

private extension NSLayoutConstraint {
    func withPriority(_ priority: NSLayoutConstraint.Priority) -> NSLayoutConstraint {
        self.priority = priority
        return self
    }
}

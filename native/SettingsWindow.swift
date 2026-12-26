import AppKit
import CoreGraphics

/// Rust PCoIP ▸ Settings… (⌘,): the desktop options, stored in the same files
/// the desktop's own Displays and Keyboard menus use (Application Support),
/// so either place changes them. The desktop reads them when it opens; while
/// one is open, its menus change them live.
final class SettingsWindow: NSObject, NSWindowDelegate {
    static let shared = SettingsWindow()

    /// Displays ▸ Desktop Size in the desktop (rust/src/desktop.rs
    /// DESKTOP_SIZES): file value, title, desktop pixels per point (nil:
    /// the panel's own pixels).
    static let sizes: [(value: String, title: String, perPoint: Double?)] = [
        ("actual", "Actual Pixels (Sharpest, Smallest)", nil),
        ("medium", "Medium", 1.25),
        ("mac", "Like the Mac", 1.0),
        ("large", "Large", 0.8),
    ]
    static let defaultSize = "mac"
    /// Network ▸ Bandwidth Limit (rust/src/desktop.rs BANDWIDTH_LIMITS).
    static let bandwidths: [(value: String, title: String)] = [
        ("auto", "Automatic (full; 10 Mbit/s on hotspots, Low Data Mode, Low Power Mode)"),
        ("50", "50 Mbit/s"), ("20", "20 Mbit/s"), ("10", "10 Mbit/s"), ("5", "5 Mbit/s"),
    ]
    /// On/off options: file, title, default, file values for on/off.
    static let options: [(file: String, title: String, defaultOn: Bool, on: String, off: String)] = [
        ("live-dock-icon", "Show the desktop live in the Dock icon", true, "on", "off"),
        ("hardware-decoding", "Hardware video decoding", true, "on", "off"),
        ("predict-scrolling", "Hide scroll latency", true, "on", "off"),
        ("swipe-tumbles", "Two-finger swipe tumbles in Houdini", false, "on", "off"),
        ("keyboard-shortcuts", "Mac shortcuts (⌘ acts as Ctrl)", false, "mac", "pc"),
        ("pause-hidden-video", "Pause video while every desktop window is hidden", true, "on", "off"),
        ("keep-houdini-on-screen", "Keep Houdini on screen when displays change (studio bridge)", false, "on", "off"),
        ("play-sound", "Play the workstation's sound", true, "on", "off"),
        ("microphone", "Send the Mac's microphone when the workstation asks for it", true, "on", "off"),
        ("uncompressed-audio", "Uncompressed audio (16-bit PCM when the connection allows; next connection)", false, "on", "off"),
        ("mcp-bridge", "MCP bridge: audio carries Houdini MCP data; replaces the microphone (next connection)", false, "on", "off"),
    ]

    static var folder: URL {
        URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support/Rust PCoIP")
    }
    static func read(_ file: String) -> String? {
        (try? String(contentsOf: folder.appendingPathComponent(file), encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
    static func write(_ file: String, _ value: String) {
        try? FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try? (value + "\n").write(to: folder.appendingPathComponent(file), atomically: true, encoding: .utf8)
    }
    static var desktopSize: String {
        get {
            guard let value = read("desktop-size"), sizes.contains(where: { $0.value == value }) else { return defaultSize }
            return value
        }
        set { write("desktop-size", newValue) }
    }
    static func isOn(_ option: (file: String, title: String, defaultOn: Bool, on: String, off: String)) -> Bool {
        switch read(option.file) {
        case option.on?: return true
        case option.off?: return false
        default: return option.defaultOn
        }
    }

    private(set) var window: NSWindow?
    let sizePopup = NSPopUpButton()
    let bandwidthPopup = NSPopUpButton()
    let preview = NSTextField(wrappingLabelWithString: "")
    var boxes: [NSButton] = []

    func show() {
        if window == nil { build() }
        refresh()
        window?.center()
        window?.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func build() {
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 520, height: 420),
                              styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = "Rust PCoIP Settings"
        window.isReleasedWhenClosed = false
        window.delegate = self
        let stack = NSStackView()
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 10
        stack.translatesAutoresizingMaskIntoConstraints = false
        let content = NSView()
        window.contentView = content
        content.addSubview(stack)
        NSLayoutConstraint.activate([
            stack.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -24),
            stack.topAnchor.constraint(equalTo: content.topAnchor, constant: 20),
            stack.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -20),
        ])
        func heading(_ text: String) -> NSTextField {
            let label = NSTextField(labelWithString: text)
            label.font = .systemFont(ofSize: 13, weight: .semibold)
            return label
        }
        stack.addArrangedSubview(heading("Desktop size"))
        let explanation = NSTextField(wrappingLabelWithString: "The workstation draws its interface at a fixed pixel size. Fewer, larger pixels make it bigger but softer. Sizes follow each Mac display's own scale setting (System Settings ▸ Displays).")
        explanation.textColor = .secondaryLabelColor
        explanation.preferredMaxLayoutWidth = 472
        stack.addArrangedSubview(explanation)
        sizePopup.removeAllItems()
        sizePopup.addItems(withTitles: SettingsWindow.sizes.map(\.title))
        sizePopup.target = self
        sizePopup.action = #selector(sizeChanged)
        stack.addArrangedSubview(sizePopup)
        preview.font = .monospacedDigitSystemFont(ofSize: 11, weight: .regular)
        preview.textColor = .secondaryLabelColor
        preview.preferredMaxLayoutWidth = 472
        stack.addArrangedSubview(preview)
        stack.setCustomSpacing(18, after: preview)
        stack.addArrangedSubview(heading("Bandwidth limit"))
        let bandwidthNote = NSTextField(wrappingLabelWithString: "Caps how much video the workstation sends. The Network menu in a desktop shows the limit in force and why.")
        bandwidthNote.textColor = .secondaryLabelColor
        bandwidthNote.preferredMaxLayoutWidth = 472
        stack.addArrangedSubview(bandwidthNote)
        bandwidthPopup.removeAllItems()
        bandwidthPopup.addItems(withTitles: SettingsWindow.bandwidths.map(\.title))
        bandwidthPopup.target = self
        bandwidthPopup.action = #selector(bandwidthChanged)
        stack.addArrangedSubview(bandwidthPopup)
        stack.setCustomSpacing(18, after: bandwidthPopup)
        stack.addArrangedSubview(heading("Desktop window"))
        boxes = SettingsWindow.options.enumerated().map { index, option in
            let box = NSButton(checkboxWithTitle: option.title, target: self, action: #selector(optionChanged(_:)))
            box.tag = index
            stack.addArrangedSubview(box)
            return box
        }
        let note = NSTextField(wrappingLabelWithString: "Changes apply to the next desktop you open. While a desktop is open, its Displays, Keyboard, Network and Sound menus change them right away.")
        note.font = .systemFont(ofSize: 11)
        note.textColor = .tertiaryLabelColor
        note.preferredMaxLayoutWidth = 472
        stack.setCustomSpacing(16, after: boxes.last!)
        stack.addArrangedSubview(note)
        content.layoutSubtreeIfNeeded()
        window.setContentSize(NSSize(width: 520, height: stack.fittingSize.height + 40))
        self.window = window
    }

    /// Show the stored values (the desktop's menus may have changed them).
    func refresh() {
        let size = SettingsWindow.desktopSize
        sizePopup.selectItem(at: SettingsWindow.sizes.firstIndex { $0.value == size } ?? 0)
        let bandwidth = SettingsWindow.read("bandwidth-limit") ?? "auto"
        bandwidthPopup.selectItem(at: SettingsWindow.bandwidths.firstIndex { $0.value == bandwidth } ?? 0)
        for (box, option) in zip(boxes, SettingsWindow.options) {
            box.state = SettingsWindow.isOn(option) ? .on : .off
        }
        updatePreview()
    }

    @objc func sizeChanged() {
        let index = sizePopup.indexOfSelectedItem
        guard SettingsWindow.sizes.indices.contains(index) else { return }
        SettingsWindow.desktopSize = SettingsWindow.sizes[index].value
        updatePreview()
    }
    @objc func bandwidthChanged() {
        let index = bandwidthPopup.indexOfSelectedItem
        guard SettingsWindow.bandwidths.indices.contains(index) else { return }
        SettingsWindow.write("bandwidth-limit", SettingsWindow.bandwidths[index].value)
    }
    @objc func optionChanged(_ sender: NSButton) {
        let option = SettingsWindow.options[sender.tag]
        SettingsWindow.write(option.file, sender.state == .on ? option.on : option.off)
    }

    /// What a full-screen desktop would be on each of the Mac's displays.
    func updatePreview() {
        let perPoint = SettingsWindow.sizes[max(0, sizePopup.indexOfSelectedItem)].perPoint
        let lines = NSScreen.screens.map { screen -> String in
            let points = screen.frame.size
            let density = SettingsWindow.panelDensity(screen)
            let scale = min(perPoint ?? density, density)
            let pixels = (Int((points.width * scale).rounded()), Int((points.height * scale).rounded()))
            // The remote desktop is at most 4096×2160 per display.
            let fit = min(1, 4096 / Double(pixels.0), 2160 / Double(pixels.1))
            let shown = (Int(Double(pixels.0) * fit) & ~1, Int(Double(pixels.1) * fit) & ~1)
            // One desktop pixel is 1/scale points: the workstation's interface
            // is that fraction of a Mac app's size.
            return "\(screen.localizedName): full screen \(shown.0)×\(shown.1), interface \(Int((100 / scale).rounded()))% of Mac size"
        }
        preview.stringValue = lines.joined(separator: "\n")
    }

    /// Physical panel pixels per point (the native mode's width over the
    /// screen's width in points), as the desktop measures it.
    static func panelDensity(_ screen: NSScreen) -> Double {
        let backing = Double(screen.backingScaleFactor)
        guard let number = screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber,
              let modes = CGDisplayCopyAllDisplayModes(CGDirectDisplayID(number.uint32Value),
                                                       [kCGDisplayShowDuplicateLowResolutionModes: true] as CFDictionary)
                as? [CGDisplayMode] else { return backing }
        let native = modes.filter { $0.ioFlags & UInt32(kDisplayModeNativeFlag) != 0 }.map(\.pixelWidth).max()
            ?? modes.map(\.pixelWidth).max()
        guard let width = native, screen.frame.width >= 1 else { return backing }
        let ratio = Double(width) / Double(screen.frame.width)
        return (0.5...4.0).contains(ratio) ? ratio : backing
    }
}

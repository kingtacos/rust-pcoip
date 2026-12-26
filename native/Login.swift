import AppKit
import Foundation

final class PipeReader {
    var received = Data()
}

// AppKit owns the login UI; the Rust child owns the authenticated connection.
// Credentials go through a private pipe, never process arguments or preferences.
final class LoginApp: NSObject, NSApplicationDelegate, NSWindowDelegate, NSTextFieldDelegate {
    var window: NSWindow!
    let server = NSTextField()
    let username = NSTextField()
    let domain = NSTextField()
    let password = NSSecureTextField()
    let savedList = NSPopUpButton()
    let rememberUser = NSButton(checkboxWithTitle: "Remember username and domain", target: nil, action: nil)
    let rememberPassword = NSButton(checkboxWithTitle: "Remember password on this Mac", target: nil, action: nil)
    /// One-click sign-in: Sign in goes straight to the remembered desktop, and
    /// a dropped connection reconnects. (The defaults key keeps its old name.)
    let connectAutomatically = NSButton(checkboxWithTitle: "Go straight to my last desktop, and reconnect if it drops", target: nil, action: nil)
    /// Option was held while the app opened: sign in at once instead of
    /// waiting for the click.
    var optionAtLaunch = false
    /// This sign-in opens the remembered desktop without asking (one click).
    var openRememberedDesktop = false
    /// A desktop was already asked for in this sign-in. The broker (2.1,
    /// HP security gateway) answers a second allocation in the same sign-in
    /// without its session-id (every reconnect 10-16 to 10-30 failed), so a
    /// later Connect signs in afresh with the saved password and code.
    var allocatedInSignIn = false
    /// With a saved password only the server and Sign in are shown (one-click
    /// sign-in); Option-click Sign in shows the details again. Saved details
    /// are kept either way.
    var showDetails = false
    var layout: NSStackView!
    /// True while a sign-in or connection runs without the user (launch
    /// auto-connect or reconnect): the remembered desktop is chosen for them.
    var automatic = false
    var reconnectAttempt = 0
    var reconnectWork: DispatchWorkItem?
    /// The password of the sign-in in progress, kept only until the broker
    /// accepts or rejects it, so it can be saved on success.
    var pendingPassword: String?
    /// Challenges answered automatically during this sign-in. One attempt
    /// per challenge, at most three per sign-in, and never after the server
    /// reports an error, so a wrong secret cannot loop into a lockout.
    var automaticChallenges: Set<Int> = []
    var savedServers: [SavedServer] = []
    let savedPane = NSStackView()
    let loginPane = NSStackView()
    let desktopPane = NSStackView()
    let desktopList = NSPopUpButton()
    let title = NSTextField(labelWithString: "Connect to your desktop")
    let subtitle = NSTextField(wrappingLabelWithString: "Sign in with your PCoIP broker account.")
    let status = NSTextField(wrappingLabelWithString: "Enter your broker address to get started.")
    let primary = NSButton(title: "Sign in", target: nil, action: nil)
    let secondary = NSButton(title: "Cancel", target: nil, action: nil)
    let spinner = NSProgressIndicator()
    let caLabel = NSTextField(labelWithString: "Use system trust")
    let caButton = NSButton(title: "Choose CA…", target: nil, action: nil)
    let caRemove = NSButton(title: "Remove", target: nil, action: nil)
    var caPath = ""
    var desktops: [[String: Any]] = []
    var broker: Process?
    var retiringBrokers: [Process] = []
    var input: Pipe?
    /// Hosted by Rust PCoIP (`gui_session::run_app`, artist 2026-10-29: one Dock
    /// tile): this app has no Dock tile or menu bar; the app that started it is
    /// the session engine, reached through this process's stdin/stdout.
    static let hosted = ProcessInfo.processInfo.environment["RUST_PCOIP_HOSTED"] == "1"
    /// The generation the engine's messages are for (hosted).
    var hostedToken: UUID?
    var hostWatch: DispatchSourceProcess?
    /// A sign-in is in progress with the engine (its own process, or the hosting app).
    var engineConnected: Bool { LoginApp.hosted ? hostedToken == generation : broker != nil }
    var generation = UUID()
    var signedIn = false
    var busy = false
    var errorReceived = false
    var sessionFrames = 0
    var authenticationDialog: AuthenticationDialog?
    let readerQueue = DispatchQueue(label: "local.pcoip.login.pipe")

    func applicationDidFinishLaunching(_ notification: Notification) {
        optionAtLaunch = NSEvent.modifierFlags.contains(.option)
        LaunchTrace.start()
        installMenu()
        if LoginApp.hosted { readHostEngine() }
        // Swift Claude overlay disabled in favor of the Rust CLI drawer.
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 750),
                          styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        window.title = "Rust PCoIP"
        window.delegate = self
        window.isReleasedWhenClosed = false
        window.center()
        let content = NSView()
        window.contentView = content
        let layout = NSStackView()
        self.layout = layout
        layout.orientation = .vertical
        layout.alignment = .leading
        layout.spacing = 18
        layout.detachesHiddenViews = true
        layout.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(layout)
        NSLayoutConstraint.activate([
            layout.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 32),
            layout.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -32),
            layout.topAnchor.constraint(equalTo: content.topAnchor, constant: 30),
            layout.bottomAnchor.constraint(lessThanOrEqualTo: content.bottomAnchor, constant: -24)
        ])
        let badge = NSStackView()
        badge.orientation = .horizontal
        badge.spacing = 10
        let icon = NSImageView(image: NSImage(systemSymbolName: "display", accessibilityDescription: "Remote desktop")!)
        icon.contentTintColor = .controlAccentColor
        icon.widthAnchor.constraint(equalToConstant: 30).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 30).isActive = true
        let brand = NSTextField(labelWithString: "Rust PCoIP")
        brand.font = .systemFont(ofSize: 17, weight: .semibold)
        badge.addArrangedSubview(icon)
        badge.addArrangedSubview(brand)
        if LoginApp.hosted {
            // No menu bar of its own: its menu is a … button (artist 2026-10-29).
            let spacer = NSView()
            spacer.setContentHuggingPriority(.defaultLow, for: .horizontal)
            badge.addArrangedSubview(spacer)
            let more = NSButton(image: NSImage(systemSymbolName: "ellipsis.circle", accessibilityDescription: "More")!,
                                target: self, action: #selector(showOptionsMenu(_:)))
            more.isBordered = false
            more.toolTip = "Settings, Claude overlay, test desktops, Quit"
            badge.addArrangedSubview(more)
        }
        layout.addArrangedSubview(badge)
        if LoginApp.hosted { badge.widthAnchor.constraint(equalTo: layout.widthAnchor).isActive = true }
        title.font = .systemFont(ofSize: 27, weight: .bold)
        layout.addArrangedSubview(title)
        subtitle.font = .systemFont(ofSize: 13)
        subtitle.textColor = .secondaryLabelColor
        layout.addArrangedSubview(subtitle)
        // The saved servers stay visible in the compact (one-click) sign-in too,
        // so another broker is one pick away (artist 2026-10-23).
        for pane in [savedPane, loginPane, desktopPane] {
            pane.orientation = .vertical
            pane.alignment = .leading
            pane.spacing = 13
            pane.translatesAutoresizingMaskIntoConstraints = false
            layout.addArrangedSubview(pane)
            pane.widthAnchor.constraint(equalTo: layout.widthAnchor).isActive = true
        }
        server.delegate = self
        server.placeholderString = "broker.example.com or https://broker.example.com"
        username.placeholderString = "Your username"
        domain.placeholderString = "Optional"
        password.placeholderString = "Your password"
        let savedLabel = NSTextField(labelWithString: "Saved servers")
        savedLabel.font = .systemFont(ofSize: 13, weight: .medium)
        savedPane.spacing = 6
        savedPane.addArrangedSubview(savedLabel)
        savedPane.addArrangedSubview(savedList)
        savedList.widthAnchor.constraint(equalTo: savedPane.widthAnchor).isActive = true
        savedList.target = self
        savedList.action = #selector(selectSavedServer)
        field("Broker address", server)
        field("Username", username)
        field("Domain", domain)
        field("Password", password)
        loginPane.addArrangedSubview(rememberUser)
        loginPane.addArrangedSubview(rememberPassword)
        rememberPassword.target = self
        rememberPassword.action = #selector(rememberPasswordChanged)
        loginPane.addArrangedSubview(connectAutomatically)
        connectAutomatically.state = (UserDefaults.standard.object(forKey: "connectAutomatically") as? Bool ?? true) ? .on : .off
        connectAutomatically.target = self
        connectAutomatically.action = #selector(connectAutomaticallyChanged)
        connectAutomatically.toolTip = "Sign in, answer the code and open your last desktop with one click. Hold Option while the app opens to do it without the click."
        let trust = NSStackView()
        trust.orientation = .horizontal
        trust.spacing = 8
        caButton.target = self
        caButton.action = #selector(chooseCA)
        caButton.bezelStyle = .rounded
        caLabel.font = .systemFont(ofSize: 11)
        caLabel.textColor = .secondaryLabelColor
        caLabel.lineBreakMode = .byTruncatingMiddle
        caLabel.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        caRemove.target = self
        caRemove.action = #selector(removeCA)
        caRemove.bezelStyle = .rounded
        caRemove.isHidden = true
        trust.addArrangedSubview(caButton)
        trust.addArrangedSubview(caLabel)
        trust.addArrangedSubview(caRemove)
        loginPane.addArrangedSubview(trust)
        trust.widthAnchor.constraint(equalTo: loginPane.widthAnchor).isActive = true
        let desktopLabel = NSTextField(labelWithString: "Desktop")
        desktopLabel.font = .systemFont(ofSize: 13, weight: .medium)
        desktopPane.addArrangedSubview(desktopLabel)
        desktopPane.addArrangedSubview(desktopList)
        desktopList.widthAnchor.constraint(equalTo: desktopPane.widthAnchor).isActive = true
        let explanation = NSTextField(wrappingLabelWithString: "Connect opens a remote session window. Focus it to use your keyboard and mouse; close it to return here.")
        explanation.textColor = .secondaryLabelColor
        explanation.preferredMaxLayoutWidth = 496 // measured for fitWindow
        desktopPane.addArrangedSubview(explanation)
        desktopPane.isHidden = true
        let actions = NSStackView()
        actions.orientation = .horizontal
        actions.spacing = 10
        primary.bezelStyle = .rounded
        primary.keyEquivalent = "\r"
        primary.target = self
        primary.action = #selector(primaryAction)
        secondary.bezelStyle = .rounded
        secondary.target = self
        secondary.action = #selector(secondaryAction)
        secondary.isHidden = true
        actions.addArrangedSubview(primary)
        actions.addArrangedSubview(secondary)
        layout.addArrangedSubview(actions)
        spinner.style = .spinning
        spinner.controlSize = .small
        spinner.isDisplayedWhenStopped = false
        let feedback = NSStackView()
        feedback.orientation = .horizontal
        feedback.alignment = .top
        feedback.spacing = 8
        feedback.addArrangedSubview(spinner)
        feedback.addArrangedSubview(status)
        status.font = .systemFont(ofSize: 12)
        status.textColor = .secondaryLabelColor
        layout.addArrangedSubview(feedback)
        feedback.widthAnchor.constraint(equalTo: layout.widthAnchor).isActive = true
        let scope = NSTextField(wrappingLabelWithString: "Video + keyboard/mouse · Audio and clipboard off")
        scope.font = .systemFont(ofSize: 11)
        scope.preferredMaxLayoutWidth = 496
        scope.textColor = .tertiaryLabelColor
        layout.addArrangedSubview(scope)
        server.nextKeyView = username
        username.nextKeyView = domain
        domain.nextKeyView = password
        password.nextKeyView = primary
        loadSavedServers()
        // Everything the window shows is settled before it appears: the
        // status used to be rewritten as it came up (and again 0.5 s later),
        // which reflowed the text — a visible flicker at launch.
        updateConnectionAvailability()
        if readyToSignIn { showStatus(readyMessage) }
        updateCompact(animate: false)
        // Typing goes to the first empty field; in the one-click view the
        // fields are hidden and Return presses Sign in.
        window.initialFirstResponder = loginPane.isHidden ? nil
            : [server, username, password].first { $0.stringValue.isEmpty } ?? password
        if #available(macOS 14.0, *) { NSApp.activate() } else { NSApp.activate(ignoringOtherApps: true) }
        window.makeKeyAndOrderFront(nil)
        LaunchTrace.watch(self)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { [weak self] in self?.launchSignIn() }
    }
    /// A saved password and a valid address: one click signs in.
    var readyToSignIn: Bool {
        !busy && !signedIn && !engineConnected && !password.stringValue.isEmpty && brokerAddressAllowed()
    }
    var readyMessage: String {
        connectAutomatically.state == .on
            ? "Ready. Click Sign in (or press Return) to open your desktop. Option-click Sign in to change your details."
            : "Ready. Click Sign in (or press Return). Option-click Sign in to change your details."
    }

    @objc func connectAutomaticallyChanged() {
        UserDefaults.standard.set(connectAutomatically.state == .on, forKey: "connectAutomatically")
    }
    /// The remembered desktop for the current account.
    var accountKey: String {
        "\(SavedServer.address(server.stringValue) ?? server.stringValue)|\(domain.stringValue)|\(username.stringValue)"
    }
    var lastDesktopID: String? {
        get { (UserDefaults.standard.dictionary(forKey: "lastDesktops") as? [String: String])?[accountKey] }
        set {
            var all = UserDefaults.standard.dictionary(forKey: "lastDesktops") as? [String: String] ?? [:]
            all[accountKey] = newValue
            UserDefaults.standard.set(all, forKey: "lastDesktops")
        }
    }
    /// The account automatic sign-in protection is kept for.
    var guardAccount: String {
        PasswordStore.account(server: server.stringValue, domain: domain.stringValue, username: username.stringValue)
            ?? server.stringValue + "|" + username.stringValue
    }
    /// An automatic sign-in (password, and code if set up) may start: not
    /// paused after rejections, and at most three in 15 minutes.
    func automaticSignInAllowed() -> Bool {
        if SignInGuard.allowAutomaticSignIn(account: guardAccount) { return true }
        automatic = false
        showStatus(SignInGuard.paused(account: guardAccount)
            ? "Automatic sign-in is paused after a rejected password or code. Sign in yourself to resume it."
            : "Automatic sign-in paused: three attempts in 15 minutes. Sign in yourself to continue.", error: true)
        return false
    }
    /// At launch everything is filled in and one click signs in. Holding
    /// Option while the app opens signs in and opens the last desktop at once.
    /// Option held at launch signs in at once (the window already shows
    /// the ready state otherwise).
    func launchSignIn() {
        guard readyToSignIn, optionAtLaunch || NSEvent.modifierFlags.contains(.option) else { return }
        guard automaticSignInAllowed() else { return }
        automatic = true
        primaryAction()
    }
    /// The desktop to open without asking: the remembered one, or the only one.
    func automaticDesktopIndex() -> Int? {
        if let id = lastDesktopID, let index = desktops.firstIndex(where: { $0["id"] as? String == id }) {
            return index
        }
        return desktops.count == 1 ? 0 : nil
    }
    /// Retry after a lost connection with growing pauses (1 s … 30 s, at most
    /// 30 attempts). Cancel stops it.
    func scheduleReconnect(_ action: @escaping () -> Void) {
        reconnectAttempt += 1
        guard reconnectAttempt <= 30 else {
            automatic = false
            reconnectAttempt = 0
            showWindow()
            showStatus("Could not reconnect. Sign in again when your network is back.", error: true)
            return
        }
        let delays: [Double] = [1, 2, 5, 10, 20, 30]
        let delay = delays[min(reconnectAttempt - 1, delays.count - 1)]
        automatic = true
        showWindow()
        setBusy(true)
        showStatus("Connection lost. Reconnecting in \(Int(delay)) s (attempt \(reconnectAttempt))…")
        let work = DispatchWorkItem { [weak self] in
            guard let self = self, self.automatic else { return }
            action()
        }
        reconnectWork?.cancel()
        reconnectWork = work
        DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
    }
    /// Ask the broker for the same desktop again; no new sign-in or code.
    func reconnectDesktop(_ id: String) {
        guard engineConnected, signedIn, !allocatedInSignIn else { reconnectSignIn(); return }
        sessionFrames = 0
        showStatus("Reconnecting to your desktop…")
        allocatedInSignIn = true
        send(["resource_id": id])
    }
    /// Full sign-in with the saved password (and automatic code, if set up).
    func reconnectSignIn() {
        stopBroker()
        returnToLogin()
        guard !password.stringValue.isEmpty else {
            automatic = false
            showStatus("Connection lost. Sign in again to reconnect.", error: true)
            return
        }
        guard automaticSignInAllowed() else { return }
        automatic = true
        primaryAction()
    }

    func field(_ name: String, _ control: NSTextField) {
        let group = NSStackView()
        group.orientation = .vertical
        group.alignment = .leading
        group.spacing = 5
        let label = NSTextField(labelWithString: name)
        label.font = .systemFont(ofSize: 13, weight: .medium)
        group.addArrangedSubview(label)
        control.font = .systemFont(ofSize: 14)
        control.controlSize = .large
        control.translatesAutoresizingMaskIntoConstraints = false
        group.addArrangedSubview(control)
        loginPane.addArrangedSubview(group)
        group.widthAnchor.constraint(equalTo: loginPane.widthAnchor).isActive = true
        control.widthAnchor.constraint(equalTo: group.widthAnchor).isActive = true
        control.heightAnchor.constraint(greaterThanOrEqualToConstant: 30).isActive = true
        control.setAccessibilityLabel(name)
    }

    func installMenu() {
        let menu = NSMenu()
        let appItem = NSMenuItem()
        menu.addItem(appItem)
        let appMenu = NSMenu()
        let settings = NSMenuItem(title: "Settings…", action: #selector(showSettings), keyEquivalent: ",")
        settings.target = self
        appMenu.addItem(settings)
        appMenu.addItem(.separator())
        appMenu.addItem(withTitle: "Quit Rust PCoIP", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
        appItem.submenu = appMenu
        let editItem = NSMenuItem()
        menu.addItem(editItem)
        let edit = NSMenu(title: "Edit")
        edit.addItem(withTitle: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.addItem(withTitle: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.addItem(withTitle: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.addItem(withTitle: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        editItem.submenu = edit
        let testItem = NSMenuItem()
        menu.addItem(testItem)
        let test = NSMenu(title: "Test")
        let offline = NSMenuItem(title: "Open Offline Test Desktop", action: #selector(openOfflineDesktop), keyEquivalent: "t")
        offline.target = self
        test.addItem(offline)
        let delayed = NSMenuItem(title: "Open Offline Test Desktop — 120 ms Delay",
                                 action: #selector(openOfflineDesktopDelayed), keyEquivalent: "T")
        delayed.target = self
        test.addItem(delayed)
        let echo = NSMenuItem(title: "Open Offline Test Desktop — Microphone Echo (Headphones)",
                              action: #selector(openOfflineDesktopMicrophone), keyEquivalent: "")
        echo.target = self
        test.addItem(echo)
        test.addItem(.separator())
        let houdini = NSMenuItem(title: "Open Simulated Houdini — Trackpad Gestures",
                                 action: #selector(openSimulatedHoudini), keyEquivalent: "t")
        houdini.keyEquivalentModifierMask = [.command, .option]
        houdini.target = self
        test.addItem(houdini)
        let houdiniDelayed = NSMenuItem(title: "Open Simulated Houdini — 40 ms Delay",
                                        action: #selector(openSimulatedHoudiniDelayed), keyEquivalent: "")
        houdiniDelayed.target = self
        test.addItem(houdiniDelayed)
        testItem.submenu = test
        NSApp.mainMenu = menu
    }
    @objc func showSettings() { SettingsWindow.shared.show() }
    /// Simulated server on this Mac for testing the desktop window (resizing,
    /// fullscreen, pointer, cursor shapes, keyboard). No network connection.
    var offlineDesktop: Process?
    @objc func openOfflineDesktop() { launchOfflineDesktop(environment: [:]) }
    /// The same simulated server one 120 ms round trip away (scrolling the
    /// right-hand pane shows the latency hider).
    @objc func openOfflineDesktopDelayed() {
        launchOfflineDesktop(environment: ["PCOIP_OFFLINE_LATENCY_MS": "120"])
    }
    /// The simulated server starts the microphone, as the workstation does
    /// when an application records, and plays back what it receives: the
    /// whole capture → packet → decode path, heard about a tenth of a second late.
    @objc func openOfflineDesktopMicrophone() {
        launchOfflineDesktop(environment: ["PCOIP_MIC_TEST": "echo"])
    }
    /// A simulated Houdini (viewport, network editor, parameters) that reports
    /// its own pane map and navigates on the translated trackpad gestures, for
    /// judging how they feel: swipe pans, ⇧ swipe tumbles, pinch dollies/zooms.
    @objc func openSimulatedHoudini() {
        launchOfflineDesktop(environment: ["PCOIP_OFFLINE_HOUDINI": "1"])
    }
    /// The same one 40 ms round trip away, like a studio connection; network
    /// editor pans are shifted locally by the latency hider.
    @objc func openSimulatedHoudiniDelayed() {
        launchOfflineDesktop(environment: ["PCOIP_OFFLINE_HOUDINI": "1", "PCOIP_OFFLINE_LATENCY_MS": "40"])
    }
    func launchOfflineDesktop(environment: [String: String]) {
        if let running = offlineDesktop, running.isRunning { return }
        let process = Process()
        process.executableURL = LoginApp.engineURL
        process.arguments = ["offline-desktop"]
        process.environment = ProcessInfo.processInfo.environment.merging(environment) { _, new in new }
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        // Like a real session: the test desktop is the one Rust PCoIP in the
        // Dock while it runs, and this window returns when it closes.
        process.terminationHandler = { [weak self] finished in
            DispatchQueue.main.async {
                guard let self = self else { return }
                // Quit chosen in the test desktop (pcoip-rs exit status 3).
                if finished.terminationStatus == 3 {
                    LoginApp.quit()
                    return
                }
                self.showWindow()
                self.showStatus("Offline test desktop closed.")
            }
        }
        do {
            try process.run()
            offlineDesktop = process
            window.orderOut(nil)
            setDesktopOpen(true)
        } catch {
            showStatus("Could not open the offline test desktop.", error: true)
        }
    }

    @objc func chooseCA() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.message = "Choose the trusted CA certificate for your broker."
        panel.beginSheetModal(for: window) { [weak self] answer in
            guard answer == .OK, let url = panel.url, let self = self else { return }
            self.caPath = url.path
            self.caLabel.stringValue = url.lastPathComponent
            self.caRemove.isHidden = false
        }
    }
    @objc func removeCA() {
        caPath = ""
        caLabel.stringValue = "Use system trust"
        caRemove.isHidden = true
    }
    func showStatus(_ message: String, error: Bool = false) {
        LaunchTrace.note("status ← \(message.prefix(48))")
        status.stringValue = message
        status.textColor = error ? .systemRed : .secondaryLabelColor
        if window?.isVisible == true { fitWindow(animate: false, growOnly: true) }
    }
    func setBusy(_ value: Bool) {
        busy = value
        for control in [server, username, domain, password] { control.isEnabled = !value }
        caButton.isEnabled = !value
        caRemove.isEnabled = !value
        savedList.isEnabled = !value
        rememberUser.isEnabled = !value
        primary.isEnabled = !value && (!signedIn || !desktops.isEmpty) && brokerAddressAllowed()
        desktopList.isEnabled = !value
        secondary.isHidden = !value && !signedIn
        secondary.title = value ? "Cancel" : "Sign out"
        if value { spinner.startAnimation(nil) } else { spinner.stopAnimation(nil) }
    }
    func brokerAddressAllowed() -> Bool {
        guard let text = SavedServer.address(server.stringValue), let host = URLComponents(string: text)?.host else { return false }
        return !host.isEmpty
    }
    func updateConnectionAvailability() {
        if !busy && !signedIn {
            primary.isEnabled = brokerAddressAllowed()
            if !primary.isEnabled { showStatus("Enter a valid broker address.") }
            else if password.stringValue.isEmpty { showStatus("Enter your password to sign in.") }
            else if status.stringValue.hasPrefix("Enter") { showStatus("Click Sign in (or press Return).") }
        }
    }
    func controlTextDidChange(_ notification: Notification) { updateConnectionAvailability() }
    func loadSavedServers() {
        savedServers = SavedServer.load()
        savedList.removeAllItems()
        for (index, item) in savedServers.enumerated() {
            let display = item.name.isEmpty ? item.server : "\(item.name) — \(item.server)"
            savedList.addItem(withTitle: "\(index + 1). \(display)")
        }
        savedList.addItem(withTitle: "New server…")
        if !savedServers.isEmpty {
            savedList.selectItem(at: 0)
            selectSavedServer()
            showStatus("Loaded saved servers from your PCoIP client. Enter your password to sign in.")
        }
    }
    @objc func selectSavedServer() {
        let index = savedList.indexOfSelectedItem
        password.stringValue = ""
        caPath = ""
        caLabel.stringValue = "Use system trust"
        caRemove.isHidden = true
        if savedServers.indices.contains(index) {
            let item = savedServers[index]
            server.stringValue = item.server
            username.stringValue = item.username
            domain.stringValue = item.domain
            rememberUser.state = item.username.isEmpty && item.domain.isEmpty ? .off : .on
            if let saved = PasswordStore.load(server: item.server, domain: item.domain, username: item.username) {
                password.stringValue = saved
                rememberPassword.state = .on
                showStatus("Saved password filled in. Click Sign in.")
            } else {
                rememberPassword.state = .off
                showStatus("Enter your password to sign in to the selected server.")
            }
        } else {
            server.stringValue = ""
            username.stringValue = ""
            domain.stringValue = ""
            rememberUser.state = .off
            rememberPassword.state = .off
            showStatus("Enter your broker address to get started.")
        }
        updateConnectionAvailability()
        // A server with a saved password stays one click; one without opens the form.
        if layout != nil { updateCompact(animate: window.isVisible) }
    }
    @objc func rememberPasswordChanged() {
        if rememberPassword.state == .on {
            // The saved password is found again through the saved username.
            rememberUser.state = .on
        } else {
            PasswordStore.delete(server: server.stringValue, domain: domain.stringValue, username: username.stringValue)
        }
    }
    func rememberSuccessfulServer() {
        // Signed in: the password and code were right.
        SignInGuard.signedIn(account: guardAccount)
        if let secret = pendingPassword {
            if rememberPassword.state == .on {
                if !PasswordStore.save(secret, server: server.stringValue, domain: domain.stringValue,
                                       username: username.stringValue) {
                    showStatus("Signed in, but the password could not be saved.", error: true)
                }
            } else {
                PasswordStore.delete(server: server.stringValue, domain: domain.stringValue, username: username.stringValue)
            }
        }
        pendingPassword = nil
        guard let address = SavedServer.address(server.stringValue) else { return }
        let existing = savedServers.first(where: { $0.server == address })
        let entry = SavedServer(name: existing?.name ?? "", server: address,
            username: rememberUser.state == .on ? username.stringValue : "",
            domain: rememberUser.state == .on ? domain.stringValue : "")
        var recent = UserDefaults.standard.array(forKey: "recentServers") as? [[String: String]] ?? []
        recent.removeAll { SavedServer.address($0["server"] ?? "") == address }
        recent.insert(entry.dictionary, at: 0)
        UserDefaults.standard.set(Array(recent.prefix(20)), forKey: "recentServers")
        // Existing Teradici preferences are read-only; updates belong to our app.
    }
    @objc func primaryAction() {
        guard !busy else { return }
        if !signedIn, !automatic, loginPane.isHidden, NSApp.currentEvent?.modifierFlags.contains(.option) == true {
            showDetails = true
            updateCompact(animate: true)
            showStatus("Change your sign-in details, then click Sign in. Your saved password stays saved.")
            window.makeFirstResponder(server)
            return
        }
        if signedIn {
            let index = desktopList.indexOfSelectedItem
            guard desktops.indices.contains(index), let id = desktops[index]["id"] as? String else { return }
            lastDesktopID = id
            if allocatedInSignIn {
                // Sign in again, then open this desktop (see allocatedInSignIn).
                stopBroker()
                returnToLogin()
                if password.stringValue.isEmpty {
                    showDetails = true
                    updateCompact(animate: false)
                    showStatus("Enter your password to reconnect.")
                    window.makeFirstResponder(password)
                    return
                }
                openRememberedDesktop = true
                submitSignIn(openDesktop: true)
                return
            }
            sessionFrames = 0
            setBusy(true)
            showStatus("Preparing your desktop…")
            allocatedInSignIn = true
            send(["resource_id": id])
            return
        }
        submitSignIn(openDesktop: connectAutomatically.state == .on)
    }
    private func submitSignIn(openDesktop: Bool) {
        var address = server.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        if address.isEmpty { showStatus("Enter your broker address.", error: true); window.makeFirstResponder(server); return }
        if !address.contains("://") { address = "https://" + address }
        guard let url = URLComponents(string: address), url.scheme == "https", url.host != nil,
              url.user == nil, url.password == nil else {
            showStatus("Use an HTTPS broker address without credentials in the URL.", error: true)
            return
        }
        guard brokerAddressAllowed() else { updateConnectionAvailability(); return }
        server.stringValue = address
        guard address.utf8.count < 2048, username.stringValue.utf8.count < 2048,
              domain.stringValue.utf8.count < 2048, password.stringValue.utf8.count < 8192 else {
            showStatus("A login field is too long.", error: true); return
        }
        let deviceID = "" // Rust derives native identifiers from the local route.
        let login: [String: Any] = ["server":address, "username":username.stringValue,
            "domain":domain.stringValue, "password":password.stringValue, "ca":caPath,
            "hostname":Host.current().localizedName ?? "Mac", "device_id":deviceID]
        startBroker()
        guard engineConnected else { return }
        setBusy(true)
        showStatus("Contacting broker…")
        pendingPassword = password.stringValue
        automaticChallenges = []
        openRememberedDesktop = openDesktop
        send(login)
        password.stringValue = ""
    }
    func startBroker() {
        stopBroker()
        errorReceived = false
        let token = generation
        if LoginApp.hosted {
            // The engine is the app that started this one; nothing to launch.
            hostedToken = token
            return
        }
        let process = Process()
        process.executableURL = LoginApp.engineURL
        process.arguments = ["gui-session"]
        let incoming = Pipe()
        let outgoing = Pipe()
        process.standardInput = incoming
        process.standardOutput = outgoing
        process.standardError = FileHandle.nullDevice
        input = incoming
        broker = process
        let reader = PipeReader()
        outgoing.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let chunk = handle.availableData
            guard !chunk.isEmpty else { handle.readabilityHandler = nil; return }
            self?.readerQueue.async { [weak self] in
                guard let self = self else { return }
                reader.received.append(chunk)
                if reader.received.count > 2 * 1024 * 1024 { reader.received.removeAll(); return }
                while let newline = reader.received.firstIndex(of: 10) {
                    let line = reader.received.prefix(upTo: newline)
                    reader.received.removeSubrange(...newline)
                    if let message = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] {
                        DispatchQueue.main.async { [weak self] in
                            guard let self = self, self.generation == token else { return }
                            self.handle(message)
                        }
                    }
                }
            }
        }
        process.terminationHandler = { [weak self] _ in
            // The read callback dispatches final messages before this fallback.
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.3) { [weak self] in
                guard let self = self, self.generation == token else { return }
                if !self.errorReceived {
                    self.showStatus("Connection ended. Sign in again to reconnect.", error: self.busy)
                    self.returnToLogin()
                }
            }
        }
        do { try process.run() }
        catch {
            stopBroker()
            showStatus("Cannot launch the bundled connection client.", error: true)
        }
    }
    func send(_ message: [String: Any]) {
        do {
            var data = try JSONSerialization.data(withJSONObject: message)
            data.append(10)
            let writer = LoginApp.hosted ? (hostedToken == generation ? FileHandle.standardOutput : nil)
                                         : input?.fileHandleForWriting
            guard data.count <= 16384, let writer = writer else { throw CocoaError(.fileWriteUnknown) }
            try writer.write(contentsOf: data)
        } catch {
            stopBroker()
            returnToLogin()
            showStatus("The connection client stopped. Please sign in again.", error: true)
        }
    }
    func handle(_ message: [String: Any]) {
        switch message["event"] as? String {
        case "progress": showStatus(message["message"] as? String ?? "Connecting…")
        case "authentication_challenge":
            guard let challengeID = message["challenge_id"] as? Int else { return }
            if !(message["error_text"] as? String ?? "").isEmpty {
                SignInGuard.recordRejection(account: guardAccount)
            }
            authenticationDialog?.close()
            if answerAutomatically(challengeID, message) { return }
            let account = (server.stringValue, domain.stringValue, username.stringValue)
            let hasSecret = PasswordStore.loadTOTP(server: account.0, domain: account.1, username: account.2)
                .flatMap(TOTP.init) != nil
            showStatus(hasSecret && SignInGuard.paused(account: guardAccount)
                ? "Automatic codes are paused after a rejected answer. Enter your code, or answer with your authenticator."
                : "Your server requires additional authentication.")
            // Automatic codes are sent straight to the server: the dialog
            // never shows the code or the password.
            let automation = AuthenticationDialog.Automation(
                isSetUp: {
                    PasswordStore.loadTOTP(server: account.0, domain: account.1, username: account.2).flatMap(TOTP.init) != nil
                },
                setUp: { secret, passwordFirst in
                    let trimmed = secret.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard TOTP(trimmed) != nil,
                          PasswordStore.saveTOTP(trimmed, server: account.0, domain: account.1, username: account.2)
                    else { return false }
                    PasswordStore.setPasswordBeforeCode(passwordFirst, server: account.0, domain: account.1, username: account.2)
                    return true
                },
                remove: {
                    PasswordStore.deleteTOTP(server: account.0, domain: account.1, username: account.2)
                },
                passwordFirst: {
                    PasswordStore.passwordBeforeCode(server: account.0, domain: account.1, username: account.2)
                        ?? AuthenticationDialog.asksForPasswordAndCode(message)
                },
                setPasswordFirst: { on in
                    PasswordStore.setPasswordBeforeCode(on, server: account.0, domain: account.1, username: account.2)
                },
                knowsPassword: { [weak self] in !(self?.signInPassword() ?? "").isEmpty },
                usePassword: { [weak self] password in self?.pendingPassword = password },
                answerNow: { [weak self] in
                    guard let self = self else { return }
                    self.authenticationDialog = nil
                    if !self.sendAutomaticAnswer(challengeID, message) {
                        self.showStatus("Your authenticator could not answer this prompt. Please sign in again.", error: true)
                    }
                })
            authenticationDialog = AuthenticationDialog(parent: window, message: message, server: server.stringValue,
                automation: automation,
                submitted: { [weak self] button, fields in
                    guard let self = self else { return }
                    self.authenticationDialog = nil
                    self.showStatus("Verifying additional authentication…")
                    self.send(["challenge_id": challengeID, "button_id": button, "fields": fields])
                }, cancelled: { [weak self] in self?.secondaryAction() })
        case "desktops":
            rememberSuccessfulServer()
            desktops = message["items"] as? [[String: Any]] ?? []
            desktopList.removeAllItems()
            for (index, desktop) in desktops.enumerated() {
                // Prefix with the index so duplicate desktop names remain selectable.
                desktopList.addItem(withTitle: "\(index + 1). \(desktop["name"] as? String ?? "Desktop")")
            }
            signedIn = true
            allocatedInSignIn = false
            // The list starts on the desktop used last.
            if let index = automaticDesktopIndex() { desktopList.selectItem(at: index) }
            // One desktop (or the remembered one): open it without showing
            // the chooser; the window stays on the sign-in screen until the
            // desktop opens.
            let straight = automatic || openRememberedDesktop || desktops.count == 1
            openRememberedDesktop = false
            if straight, let index = automaticDesktopIndex() {
                desktopList.selectItem(at: index)
                setBusy(false)
                primaryAction()
                return
            }
            automatic = false
            showDesktopChooser()
        case "opening_desktop":
            window.orderOut(nil)
            setDesktopOpen(true)
        case "session_result":
            sessionFrames = message["frames"] as? Int ?? 0
            if sessionFrames > 0 { reconnectAttempt = 0 }
        case "ended":
            setBusy(false)
            // Quit chosen in the desktop: the whole app quits.
            if message["reason"] as? String == "quit" {
                LoginApp.quit()
                return
            }
            // Only a lost connection reconnects; a closed window or a server
            // that ended the session (for example another device took it
            // over) must not be fought over.
            if message["reason"] as? String == "connection-lost", connectAutomatically.state == .on,
               let id = lastDesktopID, desktops.contains(where: { $0["id"] as? String == id }) {
                scheduleReconnect { [weak self] in self?.reconnectDesktop(id) }
                return
            }
            automatic = false
            reconnectAttempt = 0
            // Still signed in: reconnecting is one click on Connect.
            if signedIn { showDesktopChooser() }
            showWindow()
            showStatus(sessionFrames > 0 ? "Session ended. Click Connect to reconnect." : "Connection cancelled before video arrived.")
        case "error":
            errorReceived = true
            if message["authentication_failed"] as? Bool == true {
                SignInGuard.recordRejection(account: guardAccount)
                showDetails = true // a rejected saved password needs the form
            }
            let retryable = message["retryable"] as? Bool ?? false
            returnToLogin()
            if automatic, retryable, connectAutomatically.state == .on, !password.stringValue.isEmpty {
                scheduleReconnect { [weak self] in self?.reconnectSignIn() }
                return
            }
            automatic = false
            reconnectAttempt = 0
            showStatus(message["message"] as? String ?? "Connection failed.", error: true)
        default: break
        }
    }
    /// The sign-in password: the one being signed in with, else the saved one.
    func signInPassword() -> String? {
        pendingPassword ?? PasswordStore.load(server: server.stringValue, domain: domain.stringValue,
                                              username: username.stringValue)
    }
    /// Answer a one-time-code challenge from the saved authenticator secret
    /// without showing it. Once per challenge, at most three per sign-in, and
    /// never after a rejection (the dialog then asks).
    func answerAutomatically(_ challengeID: Int, _ message: [String: Any]) -> Bool {
        guard message["kind"] as? String != "disclaimer",
              (message["error_text"] as? String ?? "").isEmpty,
              !SignInGuard.paused(account: guardAccount),
              !automaticChallenges.contains(challengeID), automaticChallenges.count < 3 else { return false }
        guard sendAutomaticAnswer(challengeID, message) else { return false }
        automaticChallenges.insert(challengeID)
        return true
    }
    /// Send the authenticator's answer to a challenge: the code, or the
    /// sign-in password followed by the code (no space) for servers that want
    /// both. False when it cannot be answered (no secret, no code field, or
    /// the password is needed but not known).
    func sendAutomaticAnswer(_ challengeID: Int, _ message: [String: Any]) -> Bool {
        let account = (server.stringValue, domain.stringValue, username.stringValue)
        guard let secret = PasswordStore.loadTOTP(server: account.0, domain: account.1, username: account.2),
              let totp = TOTP(secret),
              let target = AuthenticationDialog.codeFieldID(message),
              let button = AuthenticationDialog.defaultButtonID(message) else { return false }
        // Per account; defaults to what the prompt asks for.
        let passwordFirst = PasswordStore.passwordBeforeCode(server: account.0, domain: account.1, username: account.2)
            ?? AuthenticationDialog.asksForPasswordAndCode(message)
        let signInPassword = self.signInPassword()
        if AuthenticationDialog.automaticAnswer(code: "", password: signInPassword, passwordFirst: passwordFirst) == nil {
            return false
        }
        showStatus("Entering your authentication code automatically…")
        // Avoid a code that expires in transit, and never resend a code
        // already answered automatically, even by an earlier launch (a quick
        // relaunch or reconnect): wait for the next period.
        let guardAccount = self.guardAccount
        let delay = SignInGuard.waitBeforeAnswering(account: guardAccount, period: totp.period)
        if delay > 3 { showStatus("Waiting for a fresh authentication code…") }
        let current = generation
        DispatchQueue.main.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self = self, self.generation == current, self.engineConnected else { return }
            let editable = (message["fields"] as? [[String: Any]] ?? []).filter { !($0["read_only"] as? Bool ?? false) }
            let code = totp.code()
            SignInGuard.recordPeriod(Int(Date().timeIntervalSince1970) / totp.period, account: guardAccount)
            let answer = AuthenticationDialog.automaticAnswer(code: code, password: signInPassword, passwordFirst: passwordFirst) ?? code
            let fields: [[String: String]] = editable.compactMap { item in
                guard let id = item["id"] as? String else { return nil }
                return ["id": id, "text": id == target ? answer : (item["value"] as? String ?? "")]
            }
            self.showStatus("Verifying additional authentication…")
            self.send(["challenge_id": challengeID, "button_id": button, "fields": fields])
        }
        return true
    }
    /// The signed-in screen: the desktop list and Connect.
    func showDesktopChooser() {
        savedPane.isHidden = true
        loginPane.isHidden = true
        desktopPane.isHidden = false
        title.stringValue = "Choose your desktop"
        subtitle.stringValue = "Signed in to \(server.stringValue)"
        primary.title = "Connect"
        setBusy(false)
        fitWindow(animate: window.isVisible)
        showStatus(desktops.isEmpty ? "No PCoIP desktops are available for this account." : "Choose a desktop, then click Connect.")
    }
    /// One-click sign-in: with a saved password the form is hidden and only
    /// the server is shown. The window fits its content.
    func updateCompact(animate: Bool) {
        let compact = !showDetails && rememberPassword.state == .on && !password.stringValue.isEmpty
        if !signedIn {
            savedPane.isHidden = savedServers.isEmpty
            loginPane.isHidden = compact
            subtitle.stringValue = compact
                ? (URLComponents(string: server.stringValue.contains("://") ? server.stringValue : "https://" + server.stringValue)?.host
                    ?? server.stringValue)
                : "Sign in with your PCoIP broker account."
        }
        fitWindow(animate: animate)
    }
    func fitWindow(animate: Bool, growOnly: Bool = false) {
        guard let content = window.contentView, layout != nil else { return }
        // Wrapping labels measure at the width they get (the layout is 64 pt
        // narrower than the window; the status sits beside the spinner).
        let width = content.frame.width - 64
        subtitle.preferredMaxLayoutWidth = width
        status.preferredMaxLayoutWidth = width - 24
        content.layoutSubtreeIfNeeded()
        let height = (layout.fittingSize.height + 54).rounded()
        if growOnly && height <= content.frame.height { return }
        var frame = window.frame
        let size = window.frameRect(forContentRect: NSRect(x: 0, y: 0, width: content.frame.width, height: height)).size
        guard abs(size.height - frame.height) > 1 else { return }
        frame.origin.y += frame.height - size.height
        frame.size.height = size.height
        window.setFrame(frame, display: true, animate: animate)
    }
    func showWindow() {
        setDesktopOpen(false)
        window.makeKeyAndOrderFront(nil)
        if #available(macOS 14.0, *) { NSApp.activate() } else { NSApp.activate(ignoringOtherApps: true) }
    }
    /// The desktop runs as its own app inside this one
    /// (Contents/Helpers/Rust PCoIP Desktop.app), named and drawn like it.
    static var engineURL: URL {
        LoginApp.hosted
            // Rust PCoIP.app/Contents/Helpers/<this>.app → Rust PCoIP.app/Contents/MacOS/pcoip-rs
            ? Bundle.main.bundleURL.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("MacOS/pcoip-rs")
            : Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/Rust PCoIP Desktop.app/Contents/MacOS/pcoip-rs")
    }
    /// While a desktop is open, the desktop app is the one Rust PCoIP in the
    /// Dock, menu bar and ⌘Tab (its icon shows the desktop live); this
    /// sign-in app steps out of the Dock until its window returns.
    func setDesktopOpen(_ open: Bool) {
        if LoginApp.hosted { return }   // never in the Dock; the engine is
        let policy: NSApplication.ActivationPolicy = open ? .accessory : .regular
        if NSApp.activationPolicy() != policy { NSApp.setActivationPolicy(policy) }
    }
    /// A click on this app's Dock tile while a desktop is open (when the app
    /// is kept in the Dock) brings the desktop forward.
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        guard NSApp.activationPolicy() == .accessory, let pid = broker?.processIdentifier,
              let desktop = NSRunningApplication(processIdentifier: pid) else { return true }
        if #available(macOS 14.0, *) {
            NSApp.yieldActivation(to: desktop)
            desktop.activate()
        } else {
            desktop.activate(options: [.activateIgnoringOtherApps])
        }
        return false
    }
    func returnToLogin() {
        authenticationDialog?.close()
        authenticationDialog = nil
        signedIn = false
        desktops = []
        desktopPane.isHidden = true
        title.stringValue = "Connect to your desktop"
        primary.title = "Sign in"
        password.stringValue = ""
        pendingPassword = nil
        openRememberedDesktop = false
        if rememberPassword.state == .on,
           let saved = PasswordStore.load(server: server.stringValue, domain: domain.stringValue, username: username.stringValue) {
            password.stringValue = saved
        }
        updateCompact(animate: window.isVisible)
        setBusy(false)
        showWindow()
    }
    func stopBroker() {
        authenticationDialog?.close()
        authenticationDialog = nil
        if LoginApp.hosted, hostedToken == generation {
            // Ends this sign-in in the engine without closing the pipe.
            try? FileHandle.standardOutput.write(contentsOf: Data("{\"control\":\"stop\"}\n".utf8))
        }
        generation = UUID()
        try? input?.fileHandleForWriting.close()
        input = nil
        // EOF lets Rust send broker bye and release its authentication state.
        // A blocked login/allocation/desktop operation gets a bounded fallback.
        if let process = broker, process.isRunning {
            retiringBrokers.append(process)
            process.terminationHandler = { [weak self] finished in
                DispatchQueue.main.async {
                    self?.retiringBrokers.removeAll { $0 === finished }
                }
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + 3) {
                if process.isRunning { process.terminate() }
            }
        }
        broker = nil
    }
    @objc func secondaryAction() {
        reconnectWork?.cancel()
        reconnectWork = nil
        automatic = false
        reconnectAttempt = 0
        stopBroker()
        returnToLogin()
        showStatus("Enter your password to sign in again.")
    }
    func windowShouldClose(_ sender: NSWindow) -> Bool {
        // Hosted, with a sign-in or desktop running, closing only hides the
        // window (the Dock tile brings it back). With nothing running it quits
        // the whole app: this app's pipe closes and Rust PCoIP ends with it.
        if LoginApp.hosted, engineConnected { sender.orderOut(nil); return false }
        if LoginApp.hosted { LoginApp.quit(); return false }
        NSApp.terminate(nil)
        return true
    }
    /// Hosted: read the engine's messages from stdin for the whole run. Its
    /// end means the app is quitting.
    func readHostEngine() {
        // The app quitting ends this one even while a child it started (the
        // Houdini helper) still holds the pipe open.
        let parent = getppid()
        if parent <= 1 { LoginApp.quit(); return }
        let exit = DispatchSource.makeProcessSource(identifier: parent, eventMask: .exit, queue: .main)
        exit.setEventHandler { LoginApp.quit() }
        exit.resume()
        hostWatch = exit
        let reader = PipeReader()
        FileHandle.standardInput.readabilityHandler = { [weak self] handle in
            let chunk = handle.availableData
            guard !chunk.isEmpty else {
                handle.readabilityHandler = nil
                DispatchQueue.main.async { LoginApp.quit() }
                return
            }
            self?.readerQueue.async { [weak self] in
                guard self != nil else { return }
                reader.received.append(chunk)
                if reader.received.count > 2 * 1024 * 1024 { reader.received.removeAll(); return }
                while let newline = reader.received.firstIndex(of: 10) {
                    let line = reader.received.prefix(upTo: newline)
                    reader.received.removeSubrange(...newline)
                    if let message = (try? JSONSerialization.jsonObject(with: line)) as? [String: Any] {
                        DispatchQueue.main.async { [weak self] in
                            guard let self = self else { return }
                            if message["event"] as? String == "show_window" {
                                self.showWindow()
                            } else if self.hostedToken == self.generation {
                                self.handle(message)
                            }
                        }
                    }
                }
            }
        }
    }
    /// The … button: what the menu bar holds when this app has one.
    @objc func showOptionsMenu(_ sender: NSButton) {
        let menu = NSMenu()
        let settings = NSMenuItem(title: "Settings…", action: #selector(showSettings), keyEquivalent: "")
        settings.target = self
        menu.addItem(settings)
        let testItem = NSMenuItem(title: "Test", action: nil, keyEquivalent: "")
        let test = NSMenu(title: "Test")
        for (title, action) in [("Open Offline Test Desktop", #selector(openOfflineDesktop)),
                                ("Open Offline Test Desktop — 120 ms Delay", #selector(openOfflineDesktopDelayed)),
                                ("Open Offline Test Desktop — Microphone Echo (Headphones)", #selector(openOfflineDesktopMicrophone)),
                                ("Open Simulated Houdini — Trackpad Gestures", #selector(openSimulatedHoudini)),
                                ("Open Simulated Houdini — 40 ms Delay", #selector(openSimulatedHoudiniDelayed))] {
            let item = NSMenuItem(title: title, action: action, keyEquivalent: "")
            item.target = self
            test.addItem(item)
        }
        testItem.submenu = test
        menu.addItem(testItem)
        menu.addItem(.separator())
        menu.addItem(withTitle: "Quit Rust PCoIP", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "")
        menu.popUp(positioning: nil, at: NSPoint(x: 0, y: sender.bounds.height + 4), in: sender)
    }
    /// Quit from code that runs on the main dispatch queue (engine messages,
    /// process ends). terminate: waits for applicationShouldTerminate's
    /// .terminateLater reply in a nested run loop, and while a main-queue
    /// block is running no other main-queue block can run: the reply, the
    /// broker's 3 s fallback and every later quit request were stuck behind
    /// it, so the app idled forever after its desktop quit (open bug
    /// 2026-10-11; scripts/check_quit.sh). The run loop runs it instead.
    static func quit() {
        RunLoop.main.perform { NSApp.terminate(nil) }
        CFRunLoopWakeUp(CFRunLoopGetMain())
    }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        stopBroker()
        var processes = retiringBrokers.filter { $0.isRunning }
        // Close any open studio Houdini bridge with the client, so remote
        // control never outlives the session (Session Tools' own stop).
        if let bridgeStop = stopStudioBridge() { processes.append(bridgeStop) }
        guard !processes.isEmpty else { return .terminateNow }
        DispatchQueue.global().async {
            let deadline = Date().addingTimeInterval(8)
            for process in processes {
                while process.isRunning && Date() < deadline { Thread.sleep(forTimeInterval: 0.05) }
                if process.isRunning { process.terminate() }
            }
            // Through the run loop, not the main queue: terminate: may have
            // been called from a main-queue block, which the queue can't
            // interrupt (see quit()).
            RunLoop.main.perform(inModes: [.common, .modalPanel]) { sender.reply(toApplicationShouldTerminate: true) }
            CFRunLoopWakeUp(CFRunLoopGetMain())
        }
        return .terminateLater
    }
    /// Ask studio Houdini to stop its Session Tools connection (no-op when it
    /// is offline). Runs the bundled helper with the Session Tools' Python.
    func stopStudioBridge() -> Process? {
        let tools = ProcessInfo.processInfo.environment["HOUDINI_SESSION_TOOLS"]
            ?? NSHomeDirectory() + "/Documents/Codex/Houdini-Session-Tools"
        let python = tools + "/.venv/bin/python"
        guard let helper = Bundle.main.resourceURL?.appendingPathComponent("houdini_context.py"),
              FileManager.default.isExecutableFile(atPath: python),
              FileManager.default.fileExists(atPath: helper.path) else { return nil }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: python)
        process.arguments = ["-I", helper.path, "stop", "--connection", "studio"]
        process.environment = ["HOME": NSHomeDirectory(), "HOUDINI_SESSION_TOOLS": tools]
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        return (try? process.run()) != nil ? process : nil
    }
    func applicationWillTerminate(_ notification: Notification) {
        ClaudeOverlay.shared.releaseShortcuts()
        ClaudeOverlay.shared.shutdown()
        stopBroker()
        if let process = offlineDesktop, process.isRunning { process.terminate() }
    }
}

@main
enum Launcher {
    static func main() {
        let app = NSApplication.shared
        let delegate = LoginApp()
        app.setActivationPolicy(LoginApp.hosted ? .accessory : .regular)
        app.delegate = delegate
        app.run()
    }
}

/// `RUST_PCOIP_LAUNCH_TRACE=1`: what the sign-in window does in its first
/// second (frame, key and active state, first responder, status), sampled
/// every few milliseconds and logged when it changes, then quit. For launch
/// flicker reports; logs no field contents.
enum LaunchTrace {
    static let enabled = ProcessInfo.processInfo.environment["RUST_PCOIP_LAUNCH_TRACE"] == "1"
    static var started = Date()
    static var last = ""
    static func start() {
        guard enabled else { return }
        started = Date()
        note("launched")
    }
    static func note(_ text: String) {
        guard enabled else { return }
        FileHandle.standardError.write("[launch +\(Int(Date().timeIntervalSince(started) * 1000)) ms] \(text)\n".data(using: .utf8)!)
    }
    static func watch(_ app: LoginApp) {
        guard enabled else { return }
        let timer = Timer(timeInterval: 0.004, repeats: true) { timer in
            let window = app.window!
            let responder = window.firstResponder.map { String(describing: type(of: $0)) } ?? "nil"
            let state = "visible=\(window.isVisible) frame=\(Int(window.frame.minX)),\(Int(window.frame.minY)) \(Int(window.frame.width))x\(Int(window.frame.height)) key=\(window.isKeyWindow) active=\(NSApp.isActive) responder=\(responder) alpha=\(window.alphaValue) status=\(app.status.stringValue.prefix(32))"
            if state != last {
                last = state
                note(state)
            }
            if Date().timeIntervalSince(started) > 1.5 {
                timer.invalidate()
                NSApp.terminate(nil)
            }
        }
        RunLoop.main.add(timer, forMode: .common)
    }
}

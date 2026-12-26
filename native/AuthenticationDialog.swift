import AppKit

final class AuthenticationClipView: NSClipView {
    override var isFlipped: Bool { true }
}
final class AuthenticationForm: NSStackView {
    override var isFlipped: Bool { true }
}

// The broker defines field labels and buttons. In particular, do not invent a
// password/OTP separator or split a combined response into separate fields.
final class AuthenticationDialog: NSObject {
    let window: NSWindow
    var fields: [(String, NSTextField)] = []
    var controls: [NSButton] = []
    let submitted: (String, [[String: String]]) -> Void
    let cancelled: () -> Void
    /// Automatic two-factor answers, supplied by the sign-in window. Answers
    /// are sent without filling the form: the user never sees the code or
    /// the password going in.
    struct Automation {
        /// An authenticator secret is saved for this account.
        var isSetUp: () -> Bool
        /// Save a secret and whether the server wants the password before the
        /// code; false when the secret cannot be read.
        var setUp: (_ secret: String, _ passwordFirst: Bool) -> Bool
        /// Forget the secret: answer by hand from now on.
        var remove: () -> Void
        /// The server wants the password before the code (saved, or what the
        /// prompt asks for), and changing it.
        var passwordFirst: () -> Bool
        var setPasswordFirst: (Bool) -> Void
        /// The sign-in password is known for this sign-in; use another one
        /// for its answers (typed in the setup sheet).
        var knowsPassword: () -> Bool
        var usePassword: (String) -> Void
        /// Answer this challenge now from the authenticator, invisibly.
        var answerNow: () -> Void
    }
    var automation: Automation?
    var codeFieldID: String?
    var passwordFirstBox: NSButton?

    /// What goes in the code field: the code, or the sign-in password
    /// straight before it. Nil when the password is needed but unknown.
    static func automaticAnswer(code: String, password: String?, passwordFirst: Bool) -> String? {
        guard passwordFirst else { return code }
        guard let password = password, !password.isEmpty else { return nil }
        return password + code
    }
    /// The prompt or the code field asks for the password too ("password
    /// followed by your code"): the default for password-before-code.
    static func asksForPasswordAndCode(_ message: [String: Any]) -> Bool {
        let field = codeFieldID(message).flatMap { id in
            (message["fields"] as? [[String: Any]] ?? []).first { $0["id"] as? String == id }?["label"] as? String
        } ?? ""
        let text = ((message["prompt"] as? String ?? "") + " " + field).lowercased()
        return (text.contains("password") || text.contains("pin")) && ["code", "passcode", "token", "otp"].contains { text.contains($0) }
    }

    /// The field to receive a one-time code: the only editable field, or the
    /// first whose label names a code. Nil when unclear; never guess.
    static func codeFieldID(_ message: [String: Any]) -> String? {
        let editable = (message["fields"] as? [[String: Any]] ?? []).filter { !($0["read_only"] as? Bool ?? false) }
        if editable.count == 1 { return editable[0]["id"] as? String }
        let words = ["code", "passcode", "token", "otp", "one-time", "verification", "authenticator", "2fa", "mfa"]
        return editable.first { item in
            let label = (item["label"] as? String ?? "").lowercased()
            return words.contains { label.contains($0) }
        }?["id"] as? String
    }
    /// The broker's default button, or its first button.
    static func defaultButtonID(_ message: [String: Any]) -> String? {
        let buttons = message["buttons"] as? [[String: Any]] ?? []
        return (buttons.first { $0["is_default"] as? Bool == true } ?? buttons.first)?["id"] as? String
    }

    init(parent: NSWindow, message: [String: Any], server: String,
         automation: Automation? = nil,
         submitted: @escaping (String, [[String: String]]) -> Void, cancelled: @escaping () -> Void) {
        self.submitted = submitted
        self.cancelled = cancelled
        self.automation = automation
        window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 500, height: 570),
                          styleMask: [.titled], backing: .buffered, defer: false)
        super.init()
        let disclaimer = message["kind"] as? String == "disclaimer"
        window.title = disclaimer ? "Server notice" : "Additional authentication"
        window.isReleasedWhenClosed = false
        let content = NSView()
        window.contentView = content
        let layout = NSStackView()
        layout.orientation = .vertical
        layout.alignment = .leading
        layout.spacing = 14
        layout.translatesAutoresizingMaskIntoConstraints = false
        content.addSubview(layout)
        NSLayoutConstraint.activate([
            layout.leadingAnchor.constraint(equalTo: content.leadingAnchor, constant: 24),
            layout.trailingAnchor.constraint(equalTo: content.trailingAnchor, constant: -24),
            layout.topAnchor.constraint(equalTo: content.topAnchor, constant: 24),
            layout.bottomAnchor.constraint(equalTo: content.bottomAnchor, constant: -24)
        ])
        let heading = NSTextField(labelWithString: disclaimer ? "Review the server notice" : "Complete your sign-in")
        heading.font = .systemFont(ofSize: 21, weight: .semibold)
        layout.addArrangedSubview(heading)
        let origin = NSTextField(wrappingLabelWithString: server)
        origin.font = .systemFont(ofSize: 11)
        origin.textColor = .secondaryLabelColor
        layout.addArrangedSubview(origin)
        let scroll = NSScrollView()
        scroll.contentView = AuthenticationClipView()
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        layout.addArrangedSubview(scroll)
        scroll.widthAnchor.constraint(equalTo: layout.widthAnchor).isActive = true
        scroll.heightAnchor.constraint(greaterThanOrEqualToConstant: 270).isActive = true
        let form = AuthenticationForm()
        form.orientation = .vertical
        form.alignment = .leading
        form.spacing = 12
        form.translatesAutoresizingMaskIntoConstraints = false
        scroll.documentView = form
        NSLayoutConstraint.activate([
            form.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor),
            form.topAnchor.constraint(equalTo: scroll.contentView.topAnchor),
            form.leadingAnchor.constraint(equalTo: scroll.contentView.leadingAnchor)
        ])
        let prompt = NSTextField(wrappingLabelWithString: message["prompt"] as? String ?? "Enter the information requested by your server.")
        form.addArrangedSubview(prompt)
        prompt.widthAnchor.constraint(equalTo: form.widthAnchor, constant: -12).isActive = true
        let error = message["error_text"] as? String ?? ""
        if !error.isEmpty {
            let feedback = NSTextField(wrappingLabelWithString: error)
            feedback.textColor = .systemRed
            form.addArrangedSubview(feedback)
            feedback.widthAnchor.constraint(equalTo: prompt.widthAnchor).isActive = true
        }
        for item in message["fields"] as? [[String: Any]] ?? [] {
            guard let id = item["id"] as? String else { continue }
            let label = item["label"] as? String ?? "Response"
            let readOnly = item["read_only"] as? Bool ?? false
            let hidden = item["hidden"] as? Bool ?? true
            let group = NSStackView()
            group.orientation = .vertical
            group.alignment = .leading
            group.spacing = 5
            let caption = NSTextField(wrappingLabelWithString: label)
            caption.font = .systemFont(ofSize: 13, weight: .medium)
            group.addArrangedSubview(caption)
            let control: NSTextField
            if readOnly {
                control = NSTextField(wrappingLabelWithString: hidden ? "••••••" : (item["value"] as? String ?? ""))
            } else {
                // The code field is always hidden when it may hold the password.
                let mayHoldPassword = automation?.passwordFirst() == true && id == AuthenticationDialog.codeFieldID(message)
                control = hidden || mayHoldPassword ? NSSecureTextField() : NSTextField()
                control.stringValue = item["value"] as? String ?? ""
                control.font = .systemFont(ofSize: 14)
                control.controlSize = .large
                control.heightAnchor.constraint(greaterThanOrEqualToConstant: 30).isActive = true
                fields.append((id, control))
            }
            control.setAccessibilityLabel(label)
            group.addArrangedSubview(control)
            form.addArrangedSubview(group)
            group.widthAnchor.constraint(equalTo: prompt.widthAnchor).isActive = true
            caption.widthAnchor.constraint(equalTo: group.widthAnchor).isActive = true
            control.widthAnchor.constraint(equalTo: group.widthAnchor).isActive = true
        }
        if !disclaimer, let automation = automation, let target = AuthenticationDialog.codeFieldID(message),
           fields.contains(where: { $0.0 == target }) {
            codeFieldID = target
            // Automatic codes: answer with the saved authenticator, or set it
            // up once (then every later prompt is answered without this window).
            let buttons: [NSButton]
            if automation.isSetUp() {
                let answer = NSButton(title: "Answer with my authenticator", target: self, action: #selector(answerWithAuthenticator))
                let stop = NSButton(title: "Stop answering automatically", target: self, action: #selector(stopAutomatic))
                buttons = [answer, stop]
            } else {
                buttons = [NSButton(title: "Answer automatically from now on…", target: self, action: #selector(setUpAutomatic))]
            }
            for button in buttons { button.bezelStyle = .rounded }
            let row = NSStackView(views: buttons)
            row.orientation = .horizontal
            form.addArrangedSubview(row)
            let box = NSButton(checkboxWithTitle: "My server wants my password before the code (no space)", target: self,
                               action: #selector(passwordFirstToggled(_:)))
            box.state = automation.passwordFirst() ? .on : .off
            passwordFirstBox = box
            form.addArrangedSubview(box)
        }
        let actions = NSStackView()
        actions.orientation = .vertical
        actions.alignment = .trailing
        actions.spacing = 8
        layout.addArrangedSubview(actions)
        actions.widthAnchor.constraint(equalTo: layout.widthAnchor).isActive = true
        var hasDefault = false
        for item in message["buttons"] as? [[String: Any]] ?? [] {
            guard let id = item["id"] as? String else { continue }
            let button = NSButton(title: item["label"] as? String ?? "Continue", target: self, action: #selector(submit(_:)))
            button.identifier = NSUserInterfaceItemIdentifier(id)
            button.bezelStyle = .rounded
            if !hasDefault && item["is_default"] as? Bool == true { button.keyEquivalent = "\r"; hasDefault = true }
            actions.addArrangedSubview(button)
            controls.append(button)
        }
        let cancel = NSButton(title: "Cancel sign-in", target: self, action: #selector(cancelSignIn))
        cancel.bezelStyle = .rounded
        cancel.keyEquivalent = "\u{1b}"
        actions.addArrangedSubview(cancel)
        parent.beginSheet(window)
        if let control = fields.first?.1 { window.makeFirstResponder(control) }
    }
    @objc func submit(_ sender: NSButton) {
        guard let id = sender.identifier?.rawValue else { return }
        let answers = fields.map { ["id": $0.0, "text": $0.1.stringValue] }
        guard answers.allSatisfy({ ($0["text"] ?? "").utf8.count <= 8192 }) else { return }
        close()
        submitted(id, answers)
    }
    @objc func cancelSignIn() { close(); cancelled() }
    @objc func passwordFirstToggled(_ sender: NSButton) {
        automation?.setPasswordFirst(sender.state == .on)
    }
    /// Answer from the saved authenticator: the window closes and the answer
    /// goes straight to the server.
    @objc func answerWithAuthenticator() {
        guard let automation = automation else { return }
        if automation.passwordFirst() && !automation.knowsPassword() {
            setUpAutomatic() // asks for the password
            return
        }
        close()
        automation.answerNow()
    }
    @objc func stopAutomatic() {
        automation?.remove()
        let note = NSAlert()
        note.messageText = "Automatic codes are off."
        note.informativeText = "Enter your code yourself. Use “Answer automatically from now on…” next time to turn them back on."
        note.beginSheetModal(for: window, completionHandler: nil)
    }
    /// One sheet: the authenticator secret, whether the server wants the
    /// password first, and the password when it is not known. Saving answers
    /// at once.
    @objc func setUpAutomatic() {
        guard let automation = automation else { return }
        let alert = NSAlert()
        let saved = automation.isSetUp()
        if saved {
            alert.messageText = "Enter your sign-in password"
            alert.informativeText = "Your server wants your password before the code. The app sends both for you; the password is kept only for this sign-in unless you chose to remember it."
        } else {
            alert.messageText = "Answer codes automatically"
            alert.informativeText = "Paste your authenticator secret: the base32 key, or the otpauth:// link from the setup QR code. The app then answers this and later code prompts by itself. The secret is saved in plain text in a private file on this Mac, next to your saved password, so anyone with that file has both factors."
        }
        let secret = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        secret.placeholderString = "Secret or otpauth:// link"
        let first = NSButton(checkboxWithTitle: "My server wants my password before the code (no space)", target: nil, action: nil)
        first.state = (passwordFirstBox?.state ?? (automation.passwordFirst() ? .on : .off))
        let password = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 320, height: 24))
        password.placeholderString = "Your sign-in password (not shown or logged)"
        let needsPassword = !automation.knowsPassword()
        let views = (saved ? [] : [secret]) + [first] + (needsPassword ? [password] : [])
        let stack = NSStackView(views: views)
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 8
        stack.frame = NSRect(x: 0, y: 0, width: 320, height: CGFloat(views.count * 24 + (views.count - 1) * 8))
        alert.accessoryView = stack
        alert.addButton(withTitle: "Save and Continue")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = saved ? password : secret
        alert.beginSheetModal(for: window) { [weak self] response in
            guard let self = self else { return }
            let values = (saved ? nil : secret.stringValue, first.state == .on, password.stringValue)
            secret.stringValue = ""
            password.stringValue = ""
            guard response == .alertFirstButtonReturn else { return }
            if let problem = self.setUp(secret: values.0, passwordFirst: values.1, password: values.2) {
                let failure = NSAlert()
                failure.messageText = problem
                failure.beginSheetModal(for: self.window, completionHandler: nil)
            }
        }
    }
    /// Save the setup and answer this challenge invisibly. Returns what is
    /// missing or wrong instead, leaving the window open.
    func setUp(secret: String?, passwordFirst: Bool, password: String) -> String? {
        guard let automation = automation else { return "Automatic codes are not available here." }
        if !password.isEmpty { automation.usePassword(password) }
        if passwordFirst && !automation.knowsPassword() { return "Enter your sign-in password: this server wants it before the code." }
        if let secret = secret {
            guard !secret.isEmpty, automation.setUp(secret, passwordFirst) else {
                return "That secret could not be read. Use the base32 key (letters A–Z and digits 2–7) or the full otpauth://totp/ link."
            }
        } else {
            automation.setPasswordFirst(passwordFirst)
        }
        close()
        automation.answerNow()
        return nil
    }
    func close() {
        for (_, control) in fields { control.stringValue = "" }
        if let parent = window.sheetParent { parent.endSheet(window) }
        window.orderOut(nil)
    }
}

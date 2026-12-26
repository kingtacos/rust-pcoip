// Self-test of automatic two-factor answers for servers that want the
// sign-in password typed straight before the code (scripts/check_mfa.sh).
// Builds the real AuthenticationDialog with a temporary password file and the
// RFC 6238 test secret; the user's saved-passwords file is never touched.
import AppKit

var failures: [String] = []
func check(_ condition: Bool, _ message: String) { if !condition { failures.append(message) } }

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // RFC 6238 test key
let (server, domain, user, password) = ("broker.example.test", "STUDIO", "artist", "fixture-pass")
check(PasswordStore.file.path == ProcessInfo.processInfo.environment["RUST_PCOIP_PASSWORD_FILE"], "not using the temporary password file")
check(PasswordStore.saveTOTP(secret, server: server, domain: domain, username: user), "could not save the test secret")

// Prompt detection.
func challenge(_ prompt: String, label: String, hidden: Bool = true) -> [String: Any] {
    ["prompt": prompt, "buttons": [["id": "verify", "label": "Verify", "is_default": true]],
     "fields": [["id": "account", "label": "Account", "read_only": true, "value": user],
                ["id": "combined", "label": label, "hidden": hidden, "value": ""]]]
}
let combined = challenge("Enter your password followed by your 6-digit code, no spaces.", label: "Response", hidden: false)
check(AuthenticationDialog.asksForPasswordAndCode(combined), "a password-then-code prompt was not recognised")
check(AuthenticationDialog.asksForPasswordAndCode(challenge("Verify", label: "Password + code")), "a 'Password + code' field was not recognised")
check(!AuthenticationDialog.asksForPasswordAndCode(challenge("Enter the code from your authenticator app.", label: "Code")),
      "a code-only prompt was taken for password + code")
// The answer.
check(AuthenticationDialog.automaticAnswer(code: "123456", password: password, passwordFirst: true) == "fixture-pass123456", "password + code")
check(AuthenticationDialog.automaticAnswer(code: "123456", password: password, passwordFirst: false) == "123456", "code only")
check(AuthenticationDialog.automaticAnswer(code: "123456", password: nil, passwordFirst: true) == nil, "password needed but missing")

// The dialog, wired as Login.swift wires it. Automatic answers are never put
// in the form: they go straight to the server (answerNow).
let parent = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 560, height: 700), styleMask: [.titled], backing: .buffered, defer: false)
var signInPassword: String? = password
var answered = 0
let automation = AuthenticationDialog.Automation(
    isSetUp: { PasswordStore.loadTOTP(server: server, domain: domain, username: user).flatMap(TOTP.init) != nil },
    setUp: { secret, first in
        let trimmed = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        guard TOTP(trimmed) != nil, PasswordStore.saveTOTP(trimmed, server: server, domain: domain, username: user) else { return false }
        PasswordStore.setPasswordBeforeCode(first, server: server, domain: domain, username: user)
        return true
    },
    remove: { PasswordStore.deleteTOTP(server: server, domain: domain, username: user) },
    passwordFirst: {
        PasswordStore.passwordBeforeCode(server: server, domain: domain, username: user) ?? AuthenticationDialog.asksForPasswordAndCode(combined)
    },
    setPasswordFirst: { on in PasswordStore.setPasswordBeforeCode(on, server: server, domain: domain, username: user) },
    knowsPassword: { !(signInPassword ?? "").isEmpty },
    usePassword: { signInPassword = $0 },
    answerNow: { answered += 1 })
func makeDialog() -> AuthenticationDialog {
    AuthenticationDialog(parent: parent, message: combined, server: server, automation: automation,
                         submitted: { _, _ in }, cancelled: {})
}
// Secret saved: the field stays empty and hidden; one button answers.
let dialog = makeDialog()
let field = dialog.fields.first { $0.0 == "combined" }?.1
check(field is NSSecureTextField, "the code field shows the password in plain text")
check(field?.stringValue == "", "the dialog filled the field the user can see")
check(dialog.passwordFirstBox?.state == .on, "password-first was not detected from the prompt")
dialog.passwordFirstBox?.state = .off
dialog.passwordFirstToggled(dialog.passwordFirstBox!)
check(PasswordStore.passwordBeforeCode(server: server, domain: domain, username: user) == false, "turning it off was not saved")
dialog.passwordFirstBox?.state = .on
dialog.passwordFirstToggled(dialog.passwordFirstBox!)
check(PasswordStore.passwordBeforeCode(server: server, domain: domain, username: user) == true, "turning it on was not saved")
check(field?.stringValue == "", "toggling filled the field")
dialog.answerWithAuthenticator()
check(answered == 1, "answering with the authenticator did not send")
check(!dialog.window.isVisible, "the dialog stayed open after answering")
// No secret yet: giving it one saves it and answers at once.
PasswordStore.deleteTOTP(server: server, domain: domain, username: user)
let fresh = makeDialog()
check(fresh.setUp(secret: "not a secret!", passwordFirst: true, password: "") != nil, "an unreadable secret was accepted")
check(answered == 1 && !automation.isSetUp(), "an unreadable secret answered or was saved")
check(fresh.setUp(secret: " " + secret + "\n", passwordFirst: true, password: "") == nil, "setting up did not succeed")
check(answered == 2 && automation.isSetUp(), "setting up did not save and answer at once")
check(fresh.fields.allSatisfy { $0.1.stringValue.isEmpty }, "setting up filled the form")
// Password needed but not known (a saved-password-less sign-in): it is asked
// for in the setup sheet and used for the answer, never put in the form.
PasswordStore.deleteTOTP(server: server, domain: domain, username: user)
signInPassword = nil
let asks = makeDialog()
check(asks.setUp(secret: secret, passwordFirst: true, password: "") != nil, "password-first without a password answered")
check(answered == 2, "answered without the password")
check(asks.setUp(secret: secret, passwordFirst: true, password: "typed-pass") == nil && answered == 3, "the typed password did not answer")
check(signInPassword == "typed-pass", "the typed password was not used for the answer")
check(asks.fields.allSatisfy { $0.1.stringValue.isEmpty }, "the typed password went into the form")
// Code-only servers need no password.
signInPassword = nil
check(makeDialog().setUp(secret: secret, passwordFirst: false, password: "") == nil && answered == 4, "a code-only setup asked for a password")
check(PasswordStore.passwordBeforeCode(server: server, domain: domain, username: user) == false, "the code-only choice was not saved")
PasswordStore.setPasswordBeforeCode(true, server: server, domain: domain, username: user)
let saved = (try? String(contentsOf: PasswordStore.file, encoding: .utf8)) ?? ""
check(saved.contains("totp-format:") && saved.contains("password+code"), "the choice is not in the password file")
// Lockout protection, in a throwaway defaults domain.
let suite = "local.pcoip.rust-client.selftest.\(getpid())"
SignInGuard.defaults = UserDefaults(suiteName: suite)!
let who = "broker.example.test|studio|artist"
let t0 = Date(timeIntervalSince1970: 1_800_000_015) // 15 s into a 30 s period
check(SignInGuard.waitBeforeAnswering(account: who, period: 30, now: t0) == 0, "a fresh period should be answered at once")
SignInGuard.recordPeriod(1_800_000_015 / 30, account: who)
let wait = SignInGuard.waitBeforeAnswering(account: who, period: 30, now: t0.addingTimeInterval(5))
check(wait > 9 && wait < 11, "a used period must wait for the next one (got \(wait))")
check(SignInGuard.waitBeforeAnswering(account: who, period: 30, now: Date(timeIntervalSince1970: 1_800_000_028)) > 0,
      "a code about to expire must wait")
// Automatic sign-ins: three in 15 minutes, then a pause.
check((0..<3).allSatisfy { SignInGuard.allowAutomaticSignIn(account: who, now: t0.addingTimeInterval(Double($0))) },
      "the first three automatic sign-ins should be allowed")
check(!SignInGuard.allowAutomaticSignIn(account: who, now: t0.addingTimeInterval(60)), "a fourth within 15 minutes was allowed")
check(SignInGuard.allowAutomaticSignIn(account: who, now: t0.addingTimeInterval(16 * 60)), "15 minutes later it should be allowed again")
// Two rejections pause everything automatic; a sign-in clears them.
SignInGuard.signedIn(account: who)
SignInGuard.recordRejection(account: who, now: t0)
check(!SignInGuard.paused(account: who, now: t0), "one rejection should not pause")
SignInGuard.recordRejection(account: who, now: t0.addingTimeInterval(30))
check(SignInGuard.paused(account: who, now: t0.addingTimeInterval(31)), "two rejections should pause")
check(!SignInGuard.allowAutomaticSignIn(account: who, now: t0.addingTimeInterval(32)), "paused, yet an automatic sign-in was allowed")
check(!SignInGuard.paused(account: who, now: t0.addingTimeInterval(16 * 60)), "rejections should expire after 15 minutes")
SignInGuard.signedIn(account: who)
check(!SignInGuard.paused(account: who, now: t0.addingTimeInterval(32)), "a successful sign-in should clear the pause")
UserDefaults.standard.removePersistentDomain(forName: suite)
print(failures.isEmpty ? "PASS MFA self-test" : "FAIL MFA self-test:\n- " + failures.joined(separator: "\n- "))
exit(failures.isEmpty ? 0 : 1)

import CryptoKit
import Foundation

/// Keeps automatic sign-in (saved password, automatic codes, auto-connect and
/// reconnects) from locking the account, especially while the client is
/// being tested and relaunched often. Kept per account across launches:
/// - the last code period answered automatically, so a relaunch inside the
///   same 30 s never resends a code the server just accepted (servers count a
///   reused code as a failure);
/// - rejections (a wrong code or password): two within 15 minutes pause all
///   automatic answers and sign-ins until a sign-in succeeds;
/// - automatic full sign-ins (password + code): at most three per 15 minutes.
/// Stores no secrets: the account name is hashed, the rest are times.
enum SignInGuard {
    static var defaults = UserDefaults.standard
    static let window: TimeInterval = 15 * 60
    static let maximumRejections = 2
    static let maximumAutomaticSignIns = 3

    private static func key(_ account: String) -> String {
        let digest = SHA256.hash(data: Data(account.utf8))
        return "signInGuard." + digest.prefix(12).map { String(format: "%02x", $0) }.joined()
    }
    private static func state(_ account: String) -> [String: Any] {
        defaults.dictionary(forKey: key(account)) ?? [:]
    }
    private static func update(_ account: String, _ change: (inout [String: Any]) -> Void) {
        var value = state(account)
        change(&value)
        defaults.set(value, forKey: key(account))
    }
    private static func recent(_ account: String, _ name: String, now: Date) -> [Double] {
        (state(account)[name] as? [Double] ?? []).filter { now.timeIntervalSince1970 - $0 < window }
    }
    private static func append(_ account: String, _ name: String, now: Date) {
        let kept = recent(account, name, now: now) + [now.timeIntervalSince1970]
        update(account) { $0[name] = kept }
    }

    // MARK: Codes

    /// The code period (time / period length) last answered automatically.
    static func lastPeriod(_ account: String) -> Int? { state(account)["period"] as? Int }
    static func recordPeriod(_ period: Int, account: String) { update(account) { $0["period"] = period } }
    /// Seconds to wait before answering automatically: until a period that has
    /// not been used yet, and away from the end of the current one.
    static func waitBeforeAnswering(account: String, period: Int, now: Date = Date()) -> Double {
        let seconds = now.timeIntervalSince1970
        let current = Int(seconds) / period
        let untilNext = Double((current + 1) * period) - seconds
        if let last = lastPeriod(account), current <= last { return untilNext + 0.25 }
        return untilNext < 3 ? untilNext + 0.25 : 0
    }

    // MARK: Rejections

    static func recordRejection(account: String, now: Date = Date()) { append(account, "rejections", now: now) }
    /// Automatic answers and sign-ins are paused after repeated rejections.
    static func paused(account: String, now: Date = Date()) -> Bool {
        recent(account, "rejections", now: now).count >= maximumRejections
    }
    /// A successful sign-in shows the password and code are right.
    static func signedIn(account: String) { update(account) { $0["rejections"] = [Double](); $0["signIns"] = [Double]() } }

    // MARK: Automatic sign-ins

    /// Whether another automatic full sign-in may start now, and record it.
    static func allowAutomaticSignIn(account: String, now: Date = Date()) -> Bool {
        guard !paused(account: account, now: now),
              recent(account, "signIns", now: now).count < maximumAutomaticSignIns else { return false }
        append(account, "signIns", now: now)
        return true
    }
}

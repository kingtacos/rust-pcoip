import Foundation

/// Broker passwords the user chose to remember. Debugging convenience (user
/// request): stored in a private file instead of the Keychain, because every
/// ad-hoc rebuild changes the code signature and re-triggers Keychain access
/// prompts. The file lives outside the project, is readable only by the user
/// (0600, directory 0700) and is never logged. It is plain text: move to the
/// Keychain once builds are stable.
enum PasswordStore {
    static var file: URL {
        // RUST_PCOIP_PASSWORD_FILE: another file (self-tests never touch the real one).
        if let path = ProcessInfo.processInfo.environment["RUST_PCOIP_PASSWORD_FILE"] { return URL(fileURLWithPath: path) }
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        return base.appendingPathComponent("Rust PCoIP", isDirectory: true)
            .appendingPathComponent("saved-passwords.json")
    }

    static func account(server: String, domain: String, username: String) -> String? {
        guard let address = SavedServer.address(server), !username.isEmpty else { return nil }
        return "\(address)|\(domain.lowercased())|\(username)"
    }

    private static func read() -> [String: String] {
        guard let data = try? Data(contentsOf: file),
              let items = try? JSONSerialization.jsonObject(with: data) as? [String: String] else { return [:] }
        return items
    }

    private static func write(_ items: [String: String]) -> Bool {
        let manager = FileManager.default
        let directory = file.deletingLastPathComponent()
        do {
            try manager.createDirectory(at: directory, withIntermediateDirectories: true,
                                        attributes: [.posixPermissions: 0o700])
            try manager.setAttributes([.posixPermissions: 0o700], ofItemAtPath: directory.path)
            if items.isEmpty {
                try? manager.removeItem(at: file)
                return true
            }
            let data = try JSONSerialization.data(withJSONObject: items, options: [.sortedKeys])
            // Create with owner-only permissions before any secret is written.
            if !manager.fileExists(atPath: file.path) {
                guard manager.createFile(atPath: file.path, contents: nil,
                                         attributes: [.posixPermissions: 0o600]) else { return false }
            }
            try manager.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
            let handle = try FileHandle(forWritingTo: file)
            defer { try? handle.close() }
            try handle.truncate(atOffset: 0)
            try handle.write(contentsOf: data)
            return true
        } catch {
            return false
        }
    }

    static func load(server: String, domain: String, username: String) -> String? {
        guard let account = account(server: server, domain: domain, username: username) else { return nil }
        return read()[account]
    }

    @discardableResult
    static func save(_ password: String, server: String, domain: String, username: String) -> Bool {
        guard let account = account(server: server, domain: domain, username: username), !password.isEmpty else {
            return false
        }
        var items = read()
        items[account] = password
        return write(items)
    }

    static func delete(server: String, domain: String, username: String) {
        guard let account = account(server: server, domain: domain, username: username) else { return }
        var items = read()
        if items.removeValue(forKey: account) != nil { _ = write(items) }
    }

    // Authenticator (TOTP) secrets for automatic two-factor entry, stored in
    // the same owner-only file under a separate key.
    private static func totpKey(server: String, domain: String, username: String) -> String? {
        account(server: server, domain: domain, username: username).map { "totp:" + $0 }
    }

    static func loadTOTP(server: String, domain: String, username: String) -> String? {
        guard let key = totpKey(server: server, domain: domain, username: username) else { return nil }
        return read()[key]
    }

    @discardableResult
    static func saveTOTP(_ secret: String, server: String, domain: String, username: String) -> Bool {
        guard let key = totpKey(server: server, domain: domain, username: username), !secret.isEmpty else {
            return false
        }
        var items = read()
        items[key] = secret
        return write(items)
    }

    // Servers that want the sign-in password typed straight before the code
    // ("password123456", no space) in the code field, per account.
    private static func formatKey(server: String, domain: String, username: String) -> String? {
        account(server: server, domain: domain, username: username).map { "totp-format:" + $0 }
    }
    static func passwordBeforeCode(server: String, domain: String, username: String) -> Bool? {
        guard let key = formatKey(server: server, domain: domain, username: username),
              let value = read()[key] else { return nil }
        return value == "password+code"
    }
    @discardableResult
    static func setPasswordBeforeCode(_ on: Bool, server: String, domain: String, username: String) -> Bool {
        guard let key = formatKey(server: server, domain: domain, username: username) else { return false }
        var items = read()
        items[key] = on ? "password+code" : "code"
        return write(items)
    }

    static func deleteTOTP(server: String, domain: String, username: String) {
        guard let key = totpKey(server: server, domain: domain, username: username) else { return }
        var items = read()
        if items.removeValue(forKey: key) != nil { _ = write(items) }
    }
}

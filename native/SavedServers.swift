import Foundation

struct SavedServer {
    var name: String
    var server: String
    var username: String
    var domain: String

    var dictionary: [String: String] {
        ["name": name, "server": server, "username": username, "domain": domain]
    }
    static func address(_ value: String) -> String? {
        var text = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, text.utf8.count <= 2048 else { return nil }
        if !text.contains("://") { text = "https://" + text }
        guard var parts = URLComponents(string: text),
              ["http", "https"].contains(parts.scheme?.lowercased() ?? ""),
              let host = parts.host, !host.isEmpty, parts.user == nil, parts.password == nil else { return nil }
        // The original client's connection plist on this Mac stores its port
        // 443 broker with an http scheme. Import the origin using verified TLS.
        parts.scheme = "https"
        // Native broker HTTP and SNI retain hostname spelling. Foundation
        // preserves it here; only deduplication may ignore DNS letter case.
        // The Rust broker always uses /pcoip-broker/xml. Deduplicate on origin.
        parts.path = ""
        parts.query = nil
        parts.fragment = nil
        if parts.port == 443 { parts.port = nil }
        return parts.string
    }
    static func plist(_ name: String) -> [String: Any] {
        let url = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Preferences/" + name + ".plist")
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let size = attrs[.size] as? NSNumber, size.intValue <= 1024 * 1024,
              let data = try? Data(contentsOf: url),
              let object = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let dictionary = object as? [String: Any] else { return [:] }
        return dictionary
    }
    static func load() -> [SavedServer] {
        var result: [SavedServer] = []
        func append(_ item: SavedServer) {
            guard let address = address(item.server) else { return }
            if let index = result.firstIndex(where: { $0.server.caseInsensitiveCompare(address) == .orderedSame }) {
                if result[index].username.isEmpty { result[index].username = item.username }
                if result[index].domain.isEmpty { result[index].domain = item.domain }
                return
            }
            var normalized = item
            normalized.server = address
            result.append(normalized)
        }
        // Our own successful connections come first. Never read a password key.
        for item in UserDefaults.standard.array(forKey: "recentServers") as? [[String: String]] ?? [] {
            append(SavedServer(name: item["name"] ?? "", server: item["server"] ?? "",
                               username: item["username"] ?? "", domain: item["domain"] ?? ""))
        }
        // Qt QSettings native macOS array: connection.N.info, one-based N.
        // ARM64 reader 0x4f8098 accepts 6+ strings: name, URL, username, domain,
        // desktop nickname, connection type, then an optional boolean.
        let connections = plist("com.teradici.PCoIP Client Connection Info")
        let count = min(max((connections["connection.size"] as? NSNumber)?.intValue ?? 0, 0), 1000)
        if count > 0 {
            for index in 1...count {
                guard let fields = connections["connection.\(index).info"] as? [String], fields.count >= 6 else { continue }
                // Empty URLs are stale/incomplete entries; the desktop nickname
                // at index four is not a broker address and must not be used.
                append(SavedServer(name: fields[0], server: fields[1], username: fields[2], domain: fields[3]))
            }
        }
        // The older settings store also keeps a server MRU and a global pair of
        // username/domain strings. Associate that pair with its first MRU entry.
        let settings = plist("com.teradici.Teradici PCoIP Client")
        let mru = settings["mru_connection_servers"] as? [String] ?? []
        let login = settings["mru_domain_login_details"] as? [String] ?? []
        for (index, server) in mru.prefix(1000).enumerated() {
            append(SavedServer(name: "", server: server,
                username: index == 0 && login.count == 2 ? login[0] : "",
                domain: index == 0 && login.count == 2 ? login[1] : ""))
        }
        return Array(result.prefix(1000))
    }
}

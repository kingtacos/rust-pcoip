import Foundation
import CryptoKit

/// RFC 6238 time-based one-time passwords for automatic two-factor entry.
/// Accepts a base32 secret or an `otpauth://totp/...` URI (secret, digits,
/// period and algorithm parameters).
struct TOTP {
    let secret: Data
    let digits: Int
    let period: Int
    let algorithm: String

    init?(_ text: String) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        var secretText = trimmed
        var digits = 6
        var period = 30
        var algorithm = "SHA1"
        if trimmed.lowercased().hasPrefix("otpauth://") {
            guard let components = URLComponents(string: trimmed), components.host?.lowercased() == "totp" else {
                return nil
            }
            let items = components.queryItems ?? []
            func value(_ name: String) -> String? { items.first { $0.name.lowercased() == name }?.value }
            guard let secret = value("secret") else { return nil }
            secretText = secret
            if let text = value("digits") { guard let number = Int(text) else { return nil }; digits = number }
            if let text = value("period") { guard let number = Int(text) else { return nil }; period = number }
            if let text = value("algorithm") { algorithm = text.uppercased() }
        }
        guard (6...8).contains(digits), (10...300).contains(period),
              ["SHA1", "SHA256", "SHA512"].contains(algorithm),
              let secret = TOTP.base32(secretText), secret.count >= 10 else { return nil }
        self.secret = secret
        self.digits = digits
        self.period = period
        self.algorithm = algorithm
    }

    init(secret: Data, digits: Int, period: Int, algorithm: String) {
        self.secret = secret
        self.digits = digits
        self.period = period
        self.algorithm = algorithm
    }

    /// RFC 4648 base32, case-insensitive, ignoring spaces, dashes and padding.
    static func base32(_ text: String) -> Data? {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        var buffer: UInt64 = 0
        var bits = 0
        var output = Data()
        for character in text.uppercased() where !" -=\t".contains(character) {
            guard let index = alphabet.firstIndex(of: character) else { return nil }
            buffer = (buffer << 5) | UInt64(index)
            bits += 5
            if bits >= 8 {
                bits -= 8
                output.append(UInt8((buffer >> UInt64(bits)) & 0xff))
            }
        }
        return output
    }

    func code(at date: Date = Date()) -> String {
        let counter = UInt64(max(0, date.timeIntervalSince1970)) / UInt64(period)
        let message = withUnsafeBytes(of: counter.bigEndian) { Data($0) }
        let key = SymmetricKey(data: secret)
        let mac: Data
        switch algorithm {
        case "SHA256": mac = Data(HMAC<SHA256>.authenticationCode(for: message, using: key))
        case "SHA512": mac = Data(HMAC<SHA512>.authenticationCode(for: message, using: key))
        default: mac = Data(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: key))
        }
        let offset = Int(mac[mac.count - 1] & 0x0f)
        let value = (UInt32(mac[offset] & 0x7f) << 24) | (UInt32(mac[offset + 1]) << 16)
            | (UInt32(mac[offset + 2]) << 8) | UInt32(mac[offset + 3])
        var modulo: UInt32 = 1
        for _ in 0..<digits { modulo *= 10 }
        let number = String(value % modulo)
        return String(repeating: "0", count: digits - number.count) + number
    }

    func secondsRemaining(at date: Date = Date()) -> Int {
        period - Int(max(0, date.timeIntervalSince1970)) % period
    }
}

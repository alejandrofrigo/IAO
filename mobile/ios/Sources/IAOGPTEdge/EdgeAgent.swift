import Foundation
import CryptoKit

public enum EdgeClientError: Error {
    case consentRequired
    case invalidDigest
    case invalidCiphertext
    case hashMismatch
    case quotaExceeded
    case unsafePath
    case invalidFrame
    case transportNotRunning
    case identityUnavailable
    case batteryLimitNotMet
}

/// Consent is local and explicit; absence of the preference means disabled.
public final class EdgeConsentStore {
    private let defaults: UserDefaults
    private let key = "iaogpt.edge.storage.consent.v1"

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    public var isEnabled: Bool { defaults.bool(forKey: key) }

    public func enableByOwnerAction() { defaults.set(true, forKey: key) }

    public func pauseAndRevoke() { defaults.set(false, forKey: key) }
}

/// Storage-only encrypted shard vault. The mobile profile is capped at 500,000 bytes total. It never decrypts or executes content.
public final class EdgeShardVault {
    private let root: URL
    private let maxBytes: Int
    private let maxObjects: Int

    public init(root: URL, maxBytes: Int = 500_000, maxObjects: Int = 256) throws {
        guard maxBytes > 0, maxBytes <= 500_000, maxObjects > 0 else { throw EdgeClientError.quotaExceeded }
        self.root = root
        self.maxBytes = maxBytes
        self.maxObjects = maxObjects
        try FileManager.default.createDirectory(
            at: root, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
    }

    @discardableResult
    public func store(digest: String, ciphertext: Data, consent: EdgeConsentStore) throws -> Bool {
        guard consent.isEnabled else { throw EdgeClientError.consentRequired }
        guard digest.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
            throw EdgeClientError.invalidDigest
        }
        guard (33...(256 * 1024 + 64)).contains(ciphertext.count) else {
            throw EdgeClientError.invalidCiphertext
        }
        let actual = SHA256.hash(data: ciphertext).map { String(format: "%02x", $0) }.joined()
        guard actual == digest else { throw EdgeClientError.hashMismatch }

        let target = root.appendingPathComponent(digest, isDirectory: false)
        if FileManager.default.fileExists(atPath: target.path) {
            let existing = try Data(contentsOf: target)
            guard existing == ciphertext else { throw EdgeClientError.hashMismatch }
            return false
        }
        let entries = try FileManager.default.contentsOfDirectory(
            at: root, includingPropertiesForKeys: [.fileSizeKey], options: []
        )
        let used = try entries.reduce(0) { total, url in
            total + (try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0)
        }
        guard entries.count < maxObjects, used + ciphertext.count <= maxBytes else {
            throw EdgeClientError.quotaExceeded
        }
        try ciphertext.write(to: target, options: [.atomic])
        #if os(iOS)
        try FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.completeUnlessOpen],
            ofItemAtPath: target.path
        )
        #endif
        return true
    }

    public func remove(digest: String) throws {
        guard digest.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
            throw EdgeClientError.invalidDigest
        }
        let target = root.appendingPathComponent(digest, isDirectory: false)
        if FileManager.default.fileExists(atPath: target.path) {
            try FileManager.default.removeItem(at: target)
        }
    }
}

/// Four-byte big-endian length prefix followed by UTF-8 JSON, matching IAOGPT.
public enum EdgeProtocolFrame {
    public static let maxBytes = 1024 * 1024

    public static func encode(_ object: [String: Any]) throws -> Data {
        let body = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
        guard !body.isEmpty, body.count <= maxBytes else { throw EdgeClientError.invalidFrame }
        var result = Data([
            UInt8((body.count >> 24) & 255), UInt8((body.count >> 16) & 255),
            UInt8((body.count >> 8) & 255), UInt8(body.count & 255)
        ])
        result.append(body)
        return result
    }

    public static func decode(_ frame: Data) throws -> [String: Any] {
        guard frame.count >= 5 else { throw EdgeClientError.invalidFrame }
        let size = (Int(frame[0]) << 24) | (Int(frame[1]) << 16) |
            (Int(frame[2]) << 8) | Int(frame[3])
        guard size > 0, size <= maxBytes, frame.count == size + 4 else {
            throw EdgeClientError.invalidFrame
        }
        let object = try JSONSerialization.jsonObject(with: frame.subdata(in: 4..<frame.count))
        guard let dictionary = object as? [String: Any] else { throw EdgeClientError.invalidFrame }
        return dictionary
    }
}

/// A real libp2p adapter must be supplied by the platform transport target.
/// No HTTP/server fallback is provided by this protocol.
public protocol EdgeP2PTransport {
    func advertiseAndServeCiphertext() async throws
}

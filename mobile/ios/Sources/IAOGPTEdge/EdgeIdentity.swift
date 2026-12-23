import Foundation
import CryptoKit
import Security

public enum EdgeIdentityError: Error {
    case keychain(OSStatus)
    case invalidSeed
    case invalidOffer
}

/// Device-local Ed25519 identity backed by the platform Keychain.
public final class EdgeIdentityStore {
    private let service = "org.iaogpt.edge.identity.v1"
    private let account = "ed25519-seed"

    public init() {}

    public func loadOrCreatePrivateKey() throws -> Curve25519.Signing.PrivateKey {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let data = item as? Data {
            do { return try Curve25519.Signing.PrivateKey(rawRepresentation: data) }
            catch { throw EdgeIdentityError.invalidSeed }
        }
        guard status == errSecItemNotFound else { throw EdgeIdentityError.keychain(status) }

        let key = Curve25519.Signing.PrivateKey()
        let seed = key.rawRepresentation
        query = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecValueData as String: seed,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        ]
        let addStatus = SecItemAdd(query as CFDictionary, nil)
        guard addStatus == errSecSuccess || addStatus == errSecDuplicateItem else {
            throw EdgeIdentityError.keychain(addStatus)
        }
        return try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
    }

    public func createStorageOffer(
        consent: EdgeConsentStore,
        now: Int = Int(Date().timeIntervalSince1970),
        leaseSeconds: Int = 3600,
        storageBytes: Int = 500_000,
        batteryMinPercent: Int = 35,
        nonce: String = Data((0..<32).map { _ in UInt8.random(in: 0...255) }).map { String(format: "%02x", $0) }.joined(),
        privateKey suppliedPrivateKey: Curve25519.Signing.PrivateKey? = nil
    ) throws -> [String: Any] {
        guard consent.isEnabled else { throw EdgeClientError.consentRequired }
        guard (60...604_800).contains(leaseSeconds),
              (0...500_000).contains(storageBytes),
              (0...100).contains(batteryMinPercent) else {
            throw EdgeIdentityError.invalidOffer
        }
        guard nonce.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
            throw EdgeIdentityError.invalidOffer
        }
        let key: Curve25519.Signing.PrivateKey
        if let suppliedPrivateKey {
            key = suppliedPrivateKey
        } else {
            key = try loadOrCreatePrivateKey()
        }
        let publicKey = key.publicKey.rawRepresentation
        let body: [String: Any] = [
            "schema": "iaogpt-edge-resource-offer",
            "version": 1,
            "node_id": SHA256.hash(data: publicKey).map { String(format: "%02x", $0) }.joined(),
            "public_key": publicKey.map { String(format: "%02x", $0) }.joined(),
            "role": "storage",
            "storage_bytes": storageBytes,
            "memory_bytes": 0,
            "cpu_percent": 0,
            "bandwidth_bps": 0,
            "battery_min_percent": batteryMinPercent,
            "consent": true,
            "compute_opt_in": false,
            "issued_at": now,
            "expires_at": now + leaseSeconds,
            "nonce": nonce,
            "remote_code_execution": false,
            "private_data_access": false
        ]
        var canonical = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes])
        canonical.insert(contentsOf: Data("IAOGPT_EDGE_RESOURCE_OFFER_V1\0".utf8), at: 0)
        let signature = try key.signature(for: canonical)
        var offer = body
        offer["signature"] = signature.map { String(format: "%02x", $0) }.joined()
        return offer
    }

    public func encodeOffer(_ offer: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: offer, options: [.sortedKeys, .withoutEscapingSlashes])
    }
}


public extension EdgeIdentityStore {
    /// Build a signed owner revocation; transport delivery is performed by the P2P host.
    func createRevocation(
        now: Int = Int(Date().timeIntervalSince1970),
        requestId: String = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
        nonce: String = Data((0..<32).map { _ in UInt8.random(in: 0...255) }).map { String(format: "%02x", $0) }.joined(),
        privateKey suppliedPrivateKey: Curve25519.Signing.PrivateKey? = nil
    ) throws -> [String: Any] {
        guard requestId.range(of: "^[a-f0-9]{32}$", options: .regularExpression) != nil,
              nonce.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else {
            throw EdgeIdentityError.invalidOffer
        }
        let key = try suppliedPrivateKey ?? loadOrCreatePrivateKey()
        let publicKey = key.publicKey.rawRepresentation
        let body: [String: Any] = [
            "schema": "iaogpt-edge-resource-revocation",
            "version": 1,
            "node_id": SHA256.hash(data: publicKey).map { String(format: "%02x", $0) }.joined(),
            "public_key": publicKey.map { String(format: "%02x", $0) }.joined(),
            "request_id": requestId,
            "issued_at": now,
            "nonce": nonce
        ]
        var canonical = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes])
        canonical.insert(contentsOf: Data("IAOGPT_EDGE_RESOURCE_REVOCATION_V1\0".utf8), at: 0)
        let signature = try key.signature(for: canonical)
        var revocation = body
        revocation["signature"] = signature.map { String(format: "%02x", $0) }.joined()
        return revocation
    }
}

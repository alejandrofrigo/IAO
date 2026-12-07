import Foundation
import CryptoKit
import Security
import CoreFoundation

public struct VerifiedStorageAdmission {
    public let nodeID: String
    public let storageBytes: UInt64
    public let ownerPublicKeyHex: String
    public let expiresAt: Int64
    public let bandwidthBps: UInt64
    public let batteryOptIn: Bool
    public let batteryMinPercent: Int
}

public enum EdgeAdmissionOfferError: Error {
    case malformed
    case invalidSignature
    case invalidIdentity
    case invalidPolicy
    case expired
}

public enum EdgeResourceOffer {
    private static let domain = Data("IAOGPT_EDGE_RESOURCE_OFFER_V1\0".utf8)

    public static func publicKeyHex(seed: Data) throws -> String {
        guard seed.count == 32 else { throw EdgeAdmissionOfferError.invalidIdentity }
        return try Curve25519.Signing.PrivateKey(rawRepresentation: seed).publicKey.rawRepresentation.hexString
    }

    public static func createStorageOffer(
        seed: Data,
        nowSeconds: Int64 = Int64(Date().timeIntervalSince1970),
        leaseSeconds: Int64 = 3600,
        storageBytes: UInt64 = 500_000,
        batteryMinPercent: Int = 35,
        bandwidthBps: UInt64 = 0,
        batteryOptIn: Bool = false
    ) throws -> Data {
        guard seed.count == 32, leaseSeconds >= 60, leaseSeconds <= 604_800,
              storageBytes > 0, storageBytes <= 500_000,
              (0...100).contains(batteryMinPercent),
              bandwidthBps <= 10_000_000_000 else {
            throw EdgeAdmissionOfferError.invalidPolicy
        }
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        let publicKey = privateKey.publicKey.rawRepresentation
        let body: [String: Any] = [
            "schema": "iaogpt-edge-resource-offer",
            "version": 1,
            "node_id": SHA256.hash(data: publicKey).map { String(format: "%02x", $0) }.joined(),
            "public_key": publicKey.hexString,
            "role": "storage",
            "storage_bytes": storageBytes,
            "memory_bytes": 0,
            "cpu_percent": 0,
            "bandwidth_bps": bandwidthBps,
            "battery_min_percent": batteryMinPercent,
            "battery_opt_in": batteryOptIn,
            "consent": true,
            "compute_opt_in": false,
            "issued_at": nowSeconds,
            "expires_at": nowSeconds + leaseSeconds,
            "nonce": try secureRandomData(count: 32).hexString,
            "remote_code_execution": false,
            "private_data_access": false
        ]
        let canonical = try JSONSerialization.data(
            withJSONObject: body,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
        var signed = domain
        signed.append(canonical)
        let signature = try privateKey.signature(for: signed)
        var document = body
        document["signature"] = signature.hexString
        return try JSONSerialization.data(
            withJSONObject: document,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
    }

    public static func verifyStorageOffer(
        _ data: Data,
        nowSeconds: Int64 = Int64(Date().timeIntervalSince1970)
    ) throws -> VerifiedStorageAdmission {
        guard data.count > 0, data.count <= 16_384,
              let document = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw EdgeAdmissionOfferError.malformed
        }
        let required: Set<String> = [
            "schema", "version", "node_id", "public_key", "role", "storage_bytes",
            "memory_bytes", "cpu_percent", "bandwidth_bps", "battery_min_percent",
            "battery_opt_in", "consent", "compute_opt_in", "issued_at", "expires_at", "nonce",
            "remote_code_execution", "private_data_access", "signature"
        ]
        guard Set(document.keys) == required,
              document["schema"] as? String == "iaogpt-edge-resource-offer",
              integer(document["version"]) == 1,
              document["role"] as? String == "storage",
              boolean(document["consent"]) == true,
              boolean(document["compute_opt_in"]) == false,
              boolean(document["remote_code_execution"]) == false,
              boolean(document["private_data_access"]) == false,
              integer(document["memory_bytes"]) == 0,
              integer(document["cpu_percent"]) == 0,
              let bandwidth = integer(document["bandwidth_bps"]), bandwidth >= 0, bandwidth <= 10_000_000_000,
              let batteryOptIn = boolean(document["battery_opt_in"]),
              let storage = integer(document["storage_bytes"]), storage > 0, storage <= 500_000,
              let battery = integer(document["battery_min_percent"]), (0...100).contains(battery),
              let issued = integer(document["issued_at"]),
              let expires = integer(document["expires_at"]),
              expires > nowSeconds, issued <= nowSeconds + 60,
              (60...604_800).contains(expires - issued),
              let nonce = document["nonce"] as? String, nonce.isLowerHex(count: 64),
              let publicHex = document["public_key"] as? String,
              let publicKey = Data(hex: publicHex), publicKey.count == 32,
              let signatureHex = document["signature"] as? String,
              let signature = Data(hex: signatureHex), signature.count == 64,
              let nodeID = document["node_id"] as? String,
              SHA256.hash(data: publicKey).map({ String(format: "%02x", $0) }).joined() == nodeID else {
            throw EdgeAdmissionOfferError.invalidPolicy
        }
        var unsigned = document
        unsigned.removeValue(forKey: "signature")
        let canonical = try JSONSerialization.data(
            withJSONObject: unsigned,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
        var message = domain
        message.append(canonical)
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
        guard key.isValidSignature(signature, for: message) else {
            throw EdgeAdmissionOfferError.invalidSignature
        }
        return VerifiedStorageAdmission(
            nodeID: nodeID,
            storageBytes: UInt64(storage),
            ownerPublicKeyHex: publicHex,
            expiresAt: expires,
            bandwidthBps: UInt64(bandwidth),
            batteryOptIn: batteryOptIn,
            batteryMinPercent: Int(battery)
        )
    }
}

private func secureRandomData(count: Int) throws -> Data {
    var data = Data(count: count)
    let status = data.withUnsafeMutableBytes {
        SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!)
    }
    guard status == errSecSuccess else { throw EdgeAdmissionOfferError.malformed }
    return data
}

private func integer(_ value: Any?) -> Int64? {
    guard let number = value as? NSNumber, CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
    let double = number.doubleValue
    guard double.isFinite, double.rounded() == double,
          double >= Double(Int64.min), double <= Double(Int64.max) else { return nil }
    return number.int64Value
}

private func boolean(_ value: Any?) -> Bool? {
    guard let number = value as? NSNumber, CFGetTypeID(number) == CFBooleanGetTypeID() else { return nil }
    return number.boolValue
}

private extension Data {
    var hexString: String { map { String(format: "%02x", $0) }.joined() }
    init?(hex: String) {
        guard hex.count.isMultiple(of: 2), hex.isLowerHex(count: hex.count) else { return nil }
        var output = Data()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            output.append(byte)
            index = next
        }
        self = output
    }
}

private extension String {
    func isLowerHex(count: Int) -> Bool {
        self.count == count && unicodeScalars.allSatisfy {
            CharacterSet(charactersIn: "0123456789abcdef").contains($0)
        }
    }
}

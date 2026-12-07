import Foundation
import CryptoKit
import CoreFoundation

/// Verifies an IAOGPT storage receipt against the public key pinned by the
/// authenticated libp2p attestation. Receipt self-asserted keys are never trusted.
public enum EdgeReplicaReceiptVerifier {
    public static func verify(
        _ receipt: [String: Any],
        expectedPublicKeyHex: String,
        expectedManifestID: String,
        expectedShardIndex: Int,
        expectedShardSHA256: String,
        expectedPeerID: String
    ) -> Bool {
        let required: Set<String> = [
            "schema", "version", "manifest_id", "shard_index", "shard_sha256",
            "peer_id", "public_key", "stored_at", "signature"
        ]
        guard Set(receipt.keys) == required,
              receipt["schema"] as? String == "iaogpt-edge-replica-receipt",
              let version = receipt["version"] as? NSNumber,
              CFGetTypeID(version) != CFBooleanGetTypeID(), version.intValue == 1,
              let manifestID = receipt["manifest_id"] as? String,
              manifestID == expectedManifestID, isLowerHex(manifestID, count: 64),
              let shardIndex = receipt["shard_index"] as? NSNumber,
              CFGetTypeID(shardIndex) != CFBooleanGetTypeID(),
              shardIndex.intValue == expectedShardIndex,
              let shardHash = receipt["shard_sha256"] as? String,
              shardHash == expectedShardSHA256, isLowerHex(shardHash, count: 64),
              let peerID = receipt["peer_id"] as? String,
              peerID == expectedPeerID, !peerID.isEmpty, peerID.count <= 256,
              peerID.unicodeScalars.allSatisfy({
                  CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789:_-").contains($0)
              }),
              let publicHex = receipt["public_key"] as? String,
              publicHex == expectedPublicKeyHex,
              let publicData = Data(hex: publicHex), publicData.count == 32,
              let signatureHex = receipt["signature"] as? String,
              let signature = Data(hex: signatureHex), signature.count == 64,
              let storedAt = receipt["stored_at"] as? NSNumber,
              CFGetTypeID(storedAt) != CFBooleanGetTypeID()
        else { return false }

        // libp2p Ed25519 PeerId uses an identity multihash over the
        // protobuf-encoded public key, then base58btc (not SHA-256 hex).
        var protobufKey = Data([0x08, 0x01, 0x12, 0x20])
        protobufKey.append(publicData)
        var peerMultihash = Data([0x00, UInt8(protobufKey.count)])
        peerMultihash.append(protobufKey)
        guard base58BTC(peerMultihash) == expectedPeerID,
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicData)
        else { return false }

        var unsigned = receipt
        unsigned.removeValue(forKey: "signature")
        guard let canonical = try? JSONSerialization.data(
            withJSONObject: unsigned,
            options: [.sortedKeys, .withoutEscapingSlashes]
        ) else { return false }
        var message = Data("IAOGPT_EDGE_REPLICA_RECEIPT_V1\0".utf8)
        message.append(canonical)
        return key.isValidSignature(signature, for: message)
    }

    private static func base58BTC(_ data: Data) -> String {
        let alphabet = Array("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".utf8)
        let bytes = [UInt8](data)
        let leadingZeroes = bytes.prefix(while: { $0 == 0 }).count
        var digits = [UInt8](repeating: 0, count: bytes.count * 2)
        var length = 0
        for byte in bytes.dropFirst(leadingZeroes) {
            var carry = Int(byte)
            var index = 0
            while index < length {
                carry += Int(digits[index]) * 256
                digits[index] = UInt8(carry % 58)
                carry /= 58
                index += 1
            }
            while carry > 0 {
                digits[length] = UInt8(carry % 58)
                length += 1
                carry /= 58
            }
        }
        var result = [UInt8](repeating: alphabet[0], count: leadingZeroes)
        if length > 0 {
            for digit in digits[..<length].reversed() {
                result.append(alphabet[Int(digit)])
            }
        }
        return String(decoding: result, as: UTF8.self)
    }

    private static func isLowerHex(_ value: String, count: Int) -> Bool {
        value.count == count && value.unicodeScalars.allSatisfy {
            CharacterSet(charactersIn: "0123456789abcdef").contains($0)
        }
    }
}

private extension Data {
    init?(hex: String) {
        guard hex.count.isMultiple(of: 2) else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}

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

        let derivedPeerID = SHA256.hash(data: publicData).map { String(format: "%02x", $0) }.joined()
        guard derivedPeerID == expectedPeerID,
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

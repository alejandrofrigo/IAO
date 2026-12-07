import XCTest
import CryptoKit
@testable import IAOGPTEdge

final class EdgeAgentTests: XCTestCase {

    func testVerifiesSignedReplicaReceiptAndRejectsBindingChanges() throws {
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: Data(repeating: 19, count: 32))
        let publicKey = privateKey.publicKey.rawRepresentation
        let publicHex = publicKey.map { String(format: "%02x", $0) }.joined()
        let peerID = SHA256.hash(data: publicKey).map { String(format: "%02x", $0) }.joined()
        let manifestID = String(repeating: "a", count: 64)
        let shardHash = String(repeating: "b", count: 64)
        let body: [String: Any] = [
            "schema": "iaogpt-edge-replica-receipt",
            "version": 1,
            "manifest_id": manifestID,
            "shard_index": 2,
            "shard_sha256": shardHash,
            "peer_id": peerID,
            "public_key": publicHex,
            "stored_at": 1_800_000_000
        ]
        let canonical = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes])
        var message = Data("IAOGPT_EDGE_REPLICA_RECEIPT_V1\\0".utf8)
        message.append(canonical)
        let signature = try privateKey.signature(for: message)
        var receipt = body
        receipt["signature"] = signature.map { String(format: "%02x", $0) }.joined()

        XCTAssertTrue(EdgeReplicaReceiptVerifier.verify(
            receipt, expectedPublicKeyHex: publicHex, expectedManifestID: manifestID,
            expectedShardIndex: 2, expectedShardSHA256: shardHash, expectedPeerID: peerID
        ))
        XCTAssertFalse(EdgeReplicaReceiptVerifier.verify(
            receipt, expectedPublicKeyHex: publicHex, expectedManifestID: manifestID,
            expectedShardIndex: 3, expectedShardSHA256: shardHash, expectedPeerID: peerID
        ))
    }

    func testFrameRoundTrip() throws {
        let encoded = try EdgeProtocolFrame.encode(["type": "edge.shard.fetch", "shard_index": 2])
        let decoded = try EdgeProtocolFrame.decode(encoded)
        XCTAssertEqual(decoded["type"] as? String, "edge.shard.fetch")
        XCTAssertEqual(decoded["shard_index"] as? Int, 2)
    }

    func testMatchesSharedAndroidAndPythonWireFixture() throws {
        let encoded = try EdgeProtocolFrame.encode([
            "shard_index": 2,
            "type": "edge.shard.fetch"
        ])
        let actual = encoded.map { String(format: "%02x", $0) }.joined()
        let expected = "0000002b7b2273686172645f696e646578223a322c2274797065223a22656467652e73686172642e6665746368227d"
        XCTAssertEqual(actual, expected)
    }

    func testFrameRejectsTruncation() {
        XCTAssertThrowsError(try EdgeProtocolFrame.decode(Data([0, 0, 0])))
    }

    func testVaultRejectsQuotaAboveHalfMegabyte() {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        XCTAssertThrowsError(try EdgeShardVault(root: root, maxBytes: 500_001))
    }

    func testVaultRequiresConsentAndStoresOnlyDigestVerifiedCiphertext() throws {
        let suite = "iaogpt-edge-tests-" + UUID().uuidString
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let consent = EdgeConsentStore(defaults: defaults)
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let vault = try EdgeShardVault(root: root)
        let bytes = Data(repeating: 0xA7, count: 128)
        let digest = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
        XCTAssertThrowsError(try vault.store(digest: digest, ciphertext: bytes, consent: consent))
        consent.enableByOwnerAction()
        XCTAssertTrue(try vault.store(digest: digest, ciphertext: bytes, consent: consent))
        XCTAssertFalse(try vault.store(digest: digest, ciphertext: bytes, consent: consent))
        consent.pauseAndRevoke()
        XCTAssertFalse(consent.isEnabled)
    }
}

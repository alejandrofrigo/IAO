import XCTest
import CryptoKit
@testable import IAOGPTEdge

final class EdgeAgentTests: XCTestCase {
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

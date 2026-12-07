import XCTest
import CryptoKit
@testable import IAOGPTEdge

final class EdgeIdentityTests: XCTestCase {
    func testStorageOfferUsesPythonSchemaAndValidEd25519Signature() throws {
        let suite = "iaogpt-edge-identity-tests"
        let defaults = UserDefaults(suiteName: suite)!
        defaults.removePersistentDomain(forName: suite)
        let consent = EdgeConsentStore(defaults: defaults)
        consent.enableByOwnerAction()
        let store = EdgeIdentityStore()
        let offer = try store.createStorageOffer(
            consent: consent, now: 1_800_000_000, leaseSeconds: 3600,
            storageBytes: 500_000, batteryMinPercent: 35
        )
        XCTAssertEqual(offer["schema"] as? String, "iaogpt-edge-resource-offer")
        XCTAssertEqual(offer["role"] as? String, "storage")
        XCTAssertEqual(offer["storage_bytes"] as? Int, 500_000)
        XCTAssertEqual(offer["cpu_percent"] as? Int, 0)
        XCTAssertEqual(offer["memory_bytes"] as? Int, 0)
        XCTAssertEqual(offer["compute_opt_in"] as? Bool, false)
        XCTAssertEqual(offer["remote_code_execution"] as? Bool, false)
        XCTAssertEqual(offer["private_data_access"] as? Bool, false)

        let key = try store.loadOrCreatePrivateKey()
        let signatureHex = try XCTUnwrap(offer["signature"] as? String)
        let signature = Data(stride(from: 0, to: signatureHex.count, by: 2).map {
            let start = signatureHex.index(signatureHex.startIndex, offsetBy: $0)
            let end = signatureHex.index(start, offsetBy: 2)
            return UInt8(signatureHex[start..<end], radix: 16)!
        })
        var body = offer
        body.removeValue(forKey: "signature")
        var canonical = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes])
        canonical.insert(contentsOf: Data("IAOGPT_EDGE_RESOURCE_OFFER_V1\0".utf8), at: 0)
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: canonical))
    }
}

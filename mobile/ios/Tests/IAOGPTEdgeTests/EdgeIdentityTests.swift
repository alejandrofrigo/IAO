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
            storageBytes: 500_000, batteryMinPercent: 35,
            nonce: String(repeating: "11", count: 32),
            privateKey: try Curve25519.Signing.PrivateKey(rawRepresentation: Data((0..<32).map { UInt8($0) }))
        )
        XCTAssertEqual(offer["schema"] as? String, "iaogpt-edge-resource-offer")
        XCTAssertEqual(offer["role"] as? String, "storage")
        XCTAssertEqual(offer["storage_bytes"] as? Int, 500_000)
        XCTAssertEqual(offer["cpu_percent"] as? Int, 0)
        XCTAssertEqual(offer["memory_bytes"] as? Int, 0)
        XCTAssertEqual(offer["compute_opt_in"] as? Bool, false)
        XCTAssertEqual(offer["remote_code_execution"] as? Bool, false)
        XCTAssertEqual(offer["private_data_access"] as? Bool, false)

        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: Data((0..<32).map { UInt8($0) }))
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
        var actualBody = offer
        actualBody.removeValue(forKey: "signature")
        let encodedBody = try store.encodeOffer(actualBody)
        XCTAssertEqual(String(data: encodedBody, encoding: .utf8), "{\"bandwidth_bps\":0,\"battery_min_percent\":35,\"compute_opt_in\":false,\"consent\":true,\"cpu_percent\":0,\"expires_at\":1800003600,\"issued_at\":1800000000,\"memory_bytes\":0,\"node_id\":\"56475aa75463474c0285df5dbf2bcab73da651358839e9b77481b2eab107708c\",\"nonce\":\"1111111111111111111111111111111111111111111111111111111111111111\",\"private_data_access\":false,\"public_key\":\"03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8\",\"remote_code_execution\":false,\"role\":\"storage\",\"schema\":\"iaogpt-edge-resource-offer\",\"storage_bytes\":500000,\"version\":1}")
        let pythonSignatureHex = "e974745376001bd054f5b4462096a717471e45e4531bd5e458f70c65ab07c7e6bc20a03a956e4d1824bf007cfd61621cf1bc6a990a0aff18a64f511f98a87702"
        let pythonSignature = Data(stride(from: 0, to: pythonSignatureHex.count, by: 2).map {
            let start = pythonSignatureHex.index(pythonSignatureHex.startIndex, offsetBy: $0)
            let end = pythonSignatureHex.index(start, offsetBy: 2)
            return UInt8(pythonSignatureHex[start..<end], radix: 16)!
        })
        XCTAssertTrue(key.publicKey.isValidSignature(pythonSignature, for: canonical))
    }

    func testOwnerRevocationUsesPythonCompatibleSignedSchema() throws {
        let seed = Data((0..<32).map { UInt8($0) })
        let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        let revocation = try EdgeIdentityStore().createRevocation(
            now: 1_800_000_000,
            requestId: String(repeating: "22", count: 16),
            nonce: String(repeating: "33", count: 32),
            privateKey: key
        )
        XCTAssertEqual(revocation["schema"] as? String, "iaogpt-edge-resource-revocation")
        XCTAssertEqual(revocation["request_id"] as? String, String(repeating: "22", count: 16))
        XCTAssertEqual(revocation["nonce"] as? String, String(repeating: "33", count: 32))
        XCTAssertEqual((revocation["node_id"] as? String)?.count, 64)
        let signatureHex = try XCTUnwrap(revocation["signature"] as? String)
        let signature = Data(stride(from: 0, to: signatureHex.count, by: 2).map {
            let start = signatureHex.index(signatureHex.startIndex, offsetBy: $0)
            let end = signatureHex.index(start, offsetBy: 2)
            return UInt8(signatureHex[start..<end], radix: 16)!
        })
        var body = revocation
        body.removeValue(forKey: "signature")
        var canonical = try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys, .withoutEscapingSlashes])
        canonical.insert(contentsOf: Data("IAOGPT_EDGE_RESOURCE_REVOCATION_V1\0".utf8), at: 0)
        XCTAssertTrue(key.publicKey.isValidSignature(signature, for: canonical))
    }

}


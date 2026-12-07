import XCTest
@testable import IAOGPTEdge

final class EdgeAdmissionOfferTests: XCTestCase {
    func testOwnerSignedStorageOfferVerifiesAndCapsQuota() throws {
        let seed = Data((0..<32).map { UInt8($0) })
        let offer = try EdgeResourceOffer.createStorageOffer(
            seed: seed,
            nowSeconds: 1_800_000_000,
            leaseSeconds: 3600,
            storageBytes: 500_000,
            batteryMinPercent: 35,
            bandwidthBps: 1_000_000,
            batteryOptIn: true
        )
        let verified = try EdgeResourceOffer.verifyStorageOffer(
            offer,
            nowSeconds: 1_800_000_001
        )
        XCTAssertEqual(verified.storageBytes, 500_000)
        XCTAssertEqual(verified.expiresAt, 1_800_003_600)
        XCTAssertEqual(verified.nodeID.count, 64)
        XCTAssertEqual(verified.bandwidthBps, 1_000_000)
        XCTAssertTrue(verified.batteryOptIn)
        XCTAssertEqual(verified.batteryMinPercent, 35)
    }

    func testTamperedAndExpiredOffersAreRejected() throws {
        let seed = Data((0..<32).map(UInt8.init))
        let offer = try EdgeResourceOffer.createStorageOffer(
            seed: seed,
            nowSeconds: 1_800_000_000,
            leaseSeconds: 3600,
            storageBytes: 500_000,
            batteryMinPercent: 35
        )
        var document = try XCTUnwrap(
            JSONSerialization.jsonObject(with: offer) as? [String: Any]
        )
        document["storage_bytes"] = 500_001
        let tampered = try JSONSerialization.data(
            withJSONObject: document,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
        XCTAssertThrowsError(try EdgeResourceOffer.verifyStorageOffer(
            tampered, nowSeconds: 1_800_000_001
        ))
        XCTAssertThrowsError(try EdgeResourceOffer.verifyStorageOffer(
            offer, nowSeconds: 1_800_100_000
        ))
    }
}

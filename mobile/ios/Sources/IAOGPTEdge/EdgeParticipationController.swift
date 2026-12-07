import Foundation
#if os(iOS)
import UIKit
#endif
import iaogpt_mobile_edge_coreFFI

/// iOS owner-consent lifecycle for the shared Rust/libp2p edge node.
/// No automatic enrollment occurs: enableByOwnerAction must be called by an owner-facing UI action.
public final class EdgeParticipationController {
    private let consent: EdgeConsentStore
    private let transport: RustLibp2pEdgeTransport
    private let identityStore: EdgeIdentityKeychain
    private let storageRoot: URL
    private let defaults: UserDefaults
    private let offerURL: URL

    private let activeKey = "iaogpt.edge.rust-consent.active.v1"
    private let quotaKey = "iaogpt.edge.rust-consent.quota.v1"
    private let publisherKey = "iaogpt.edge.rust-consent.publisher.v1"

    public init(
        consent: EdgeConsentStore,
        transport: RustLibp2pEdgeTransport,
        storageRoot: URL,
        identityStore: EdgeIdentityKeychain = EdgeIdentityKeychain(),
        defaults: UserDefaults = .standard
    ) throws {
        self.consent = consent
        self.transport = transport
        self.identityStore = identityStore
        self.defaults = defaults
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        ).standardizedFileURL.resolvingSymlinksInPath()
        let approvedRoot = support.appendingPathComponent("iaogpt-edge-shards", isDirectory: true)
            .standardizedFileURL
        let requestedRoot = storageRoot.standardizedFileURL
        guard requestedRoot == approvedRoot else {
            throw EdgeClientError.unsafePath
        }
        try FileManager.default.createDirectory(
            at: requestedRoot, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let canonicalRoot = requestedRoot.resolvingSymlinksInPath()
        guard canonicalRoot == approvedRoot.resolvingSymlinksInPath() else {
            throw EdgeClientError.unsafePath
        }
        self.storageRoot = canonicalRoot
        self.offerURL = support.appendingPathComponent("iaogpt-edge-resource-offer.json")
    }

    @discardableResult
    public func enableByOwnerAction(
        offeredBytes: UInt64 = 500_000,
        bandwidthBps: UInt64,
        batteryOptIn: Bool,
        batteryMinPercent: Int = 35,
        trustedManifestKeyHex: String
    ) throws -> VerifiedStorageAdmission {
        guard offeredBytes > 0, offeredBytes <= 500_000,
              bandwidthBps > 0, bandwidthBps <= 10_000_000_000,
              batteryOptIn, (0...100).contains(batteryMinPercent),
              trustedManifestKeyHex.isLowerHex(count: 64) else {
            throw EdgeClientError.quotaExceeded
        }
        guard batteryAboveMinimum(batteryMinPercent) else {
            throw EdgeClientError.batteryLimitNotMet
        }
        var seed = try identityStore.loadOrCreateSeed()
        defer { seed.resetBytes(in: 0..<seed.count) }
        let signedOffer = try EdgeResourceOffer.createStorageOffer(
            seed: seed,
            storageBytes: offeredBytes,
            batteryMinPercent: batteryMinPercent,
            bandwidthBps: bandwidthBps,
            batteryOptIn: batteryOptIn
        )
        let verified = try EdgeResourceOffer.verifyStorageOffer(signedOffer)
        guard verified.ownerPublicKeyHex == (try EdgeResourceOffer.publicKeyHex(seed: seed)) else {
            throw EdgeAdmissionOfferError.invalidIdentity
        }
        try signedOffer.write(to: offerURL, options: [.atomic])
        defaults.set(Int64(offeredBytes), forKey: quotaKey)
        defaults.set(trustedManifestKeyHex, forKey: publisherKey)
        defaults.set(true, forKey: activeKey)
        defaults.synchronize()
        consent.enableByOwnerAction()
        do {
            try transport.start()
            try transport.enableStorageAfterOwnerConsent(
                offeredBytes: offeredBytes,
                trustedManifestKeyHex: trustedManifestKeyHex
            )
            return verified
        } catch {
            defaults.set(false, forKey: activeKey)
            defaults.removeObject(forKey: quotaKey)
            defaults.removeObject(forKey: publisherKey)
            defaults.synchronize()
            try? FileManager.default.removeItem(at: offerURL)
            consent.pauseAndRevoke()
            try? transport.pauseAndRevoke()
            try? FileManager.default.removeItem(at: storageRoot)
            throw error
        }
    }

    /// Restores only a previously signed, unexpired offer bound to this Keychain identity.
    public func resumePreviouslyConsentedNode() -> Bool {
        guard defaults.bool(forKey: activeKey),
              let quota = defaults.object(forKey: quotaKey) as? Int64,
              quota > 0, quota <= 500_000,
              let publisher = defaults.string(forKey: publisherKey),
              publisher.isLowerHex(count: 64) else {
            failClosed()
            return false
        }

        var seed: Data?
        defer { seed?.resetBytes(in: 0..<(seed?.count ?? 0)) }
        do {
            let offer = try Data(contentsOf: offerURL)
            let verified = try EdgeResourceOffer.verifyStorageOffer(offer)
            seed = try identityStore.loadOrCreateSeed()
            guard verified.storageBytes == UInt64(quota),
                  verified.bandwidthBps > 0, verified.batteryOptIn,
                  verified.ownerPublicKeyHex == (try EdgeResourceOffer.publicKeyHex(seed: seed!)) else {
                failClosed()
                return false
            }
            guard batteryAboveMinimum(verified.batteryMinPercent) else {
                try? transport.pauseForBatteryLimit()
                return false
            }
            consent.enableByOwnerAction()
            try transport.start()
            try transport.enableStorageAfterOwnerConsent(
                offeredBytes: UInt64(quota),
                trustedManifestKeyHex: publisher
            )
            return true
        } catch {
            failClosed()
            return false
        }
    }

    public func bootstrapPeer(_ multiaddress: String) throws {
        guard consent.isEnabled else { throw EdgeClientError.consentRequired }
        try transport.bootstrapPeer(multiaddress)
    }

    public func status() -> EdgeNodeStatus {
        transport.status()
    }

    public func pauseAndRevoke() throws {
        defaults.set(false, forKey: activeKey)
        defaults.removeObject(forKey: quotaKey)
        defaults.removeObject(forKey: publisherKey)
        defaults.synchronize()
        try? FileManager.default.removeItem(at: offerURL)
        consent.pauseAndRevoke()
        // Stop the Swarm before erasing only the app-private ciphertext vault.
        defer { try? FileManager.default.removeItem(at: storageRoot) }
        try transport.pauseAndRevoke()
    }

    private func batteryAboveMinimum(_ minimum: Int) -> Bool {
        #if os(iOS)
        UIDevice.current.isBatteryMonitoringEnabled = true
        let level = UIDevice.current.batteryLevel
        return level >= 0 && Int(level * 100) >= minimum
        #else
        // macOS has no iPhone battery; this target is used for package tests.
        return true
        #endif
    }

    private func failClosed() {
        defaults.set(false, forKey: activeKey)
        defaults.removeObject(forKey: quotaKey)
        defaults.removeObject(forKey: publisherKey)
        defaults.synchronize()
        try? FileManager.default.removeItem(at: offerURL)
        consent.pauseAndRevoke()
        try? transport.pauseAndRevoke()
        try? FileManager.default.removeItem(at: storageRoot)
    }
}

private extension String {
    func isLowerHex(count: Int) -> Bool {
        self.count == count && unicodeScalars.allSatisfy {
            CharacterSet(charactersIn: "0123456789abcdef").contains($0)
        }
    }
}

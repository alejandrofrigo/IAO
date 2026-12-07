import Foundation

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
        self.storageRoot = storageRoot
        self.identityStore = identityStore
        self.defaults = defaults
        let support = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        self.offerURL = support.appendingPathComponent("iaogpt-edge-resource-offer.json")
    }

    @discardableResult
    public func enableByOwnerAction(
        offeredBytes: UInt64 = 500_000,
        trustedManifestKeyHex: String
    ) throws -> VerifiedStorageAdmission {
        guard offeredBytes > 0, offeredBytes <= 500_000,
              trustedManifestKeyHex.isLowerHex(count: 64) else {
            throw EdgeClientError.quotaExceeded
        }
        let seed = try identityStore.loadOrCreateSeed()
        let signedOffer = try EdgeResourceOffer.createStorageOffer(
            seed: seed,
            storageBytes: offeredBytes
        )
        let verified = try EdgeResourceOffer.verifyStorageOffer(signedOffer)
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
            consent.pauseAndRevoke()
            try? transport.pauseAndRevoke()
            throw error
        }
    }

    /// Restores only a previously signed, unexpired offer and its exact pinned publisher key.
    public func resumePreviouslyConsentedNode() -> Bool {
        guard defaults.bool(forKey: activeKey),
              let quota = defaults.object(forKey: quotaKey) as? Int64,
              quota > 0, quota <= 500_000,
              let publisher = defaults.string(forKey: publisherKey),
              publisher.isLowerHex(count: 64),
              let offer = try? Data(contentsOf: offerURL),
              let verified = try? EdgeResourceOffer.verifyStorageOffer(offer),
              verified.storageBytes == UInt64(quota) else {
            failClosed()
            return false
        }
        consent.enableByOwnerAction()
        do {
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
        consent.pauseAndRevoke()
        try transport.pauseAndRevoke()
    }

    private func failClosed() {
        defaults.set(false, forKey: activeKey)
        defaults.removeObject(forKey: quotaKey)
        defaults.removeObject(forKey: publisherKey)
        defaults.synchronize()
        consent.pauseAndRevoke()
        try? transport.pauseAndRevoke()
    }
}

private extension String {
    func isLowerHex(count: Int) -> Bool {
        self.count == count && unicodeScalars.allSatisfy {
            CharacterSet(charactersIn: "0123456789abcdef").contains($0)
        }
    }
}

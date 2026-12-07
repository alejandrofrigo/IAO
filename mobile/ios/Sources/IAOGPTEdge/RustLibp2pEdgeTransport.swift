#if canImport(iaogpt_mobile_edge_coreFFI)
import Foundation
import Security
import iaogpt_mobile_edge_coreFFI

/// Native iOS adapter for the shared Rust/libp2p Swarm.
/// Storage remains disabled until the owner explicitly enables consent.
public final class RustLibp2pEdgeTransport: EdgeP2PTransport {
    private let node: EdgeNode
    private let consent: EdgeConsentStore
    private let storageRoot: URL

    public init(
        consent: EdgeConsentStore,
        storageRoot: URL,
        identityStore: EdgeIdentityKeychain = EdgeIdentityKeychain()
    ) throws {
        self.consent = consent
        self.storageRoot = storageRoot
        self.node = try EdgeNode(identitySeed: Array(identityStore.loadOrCreateSeed()))
    }

    @discardableResult
    public func start() throws -> EdgeNodeStatus {
        try node.startNode()
    }

    public func status() -> EdgeNodeStatus {
        node.status()
    }

    public func enableStorageAfterOwnerConsent(
        offeredBytes: UInt64,
        trustedManifestKeyHex: String
    ) throws {
        guard consent.isEnabled else { throw EdgeClientError.consentRequired }
        guard offeredBytes > 0, offeredBytes <= 500_000 else {
            throw EdgeClientError.quotaExceeded
        }
        try node.enableStorage(
            root: storageRoot.path,
            offeredBytes: offeredBytes,
            trustedManifestKeyHex: trustedManifestKeyHex
        )
    }

    public func bootstrapPeer(_ multiaddr: String) throws {
        guard consent.isEnabled else { throw EdgeClientError.consentRequired }
        try node.bootstrapPeer(multiaddr: multiaddr)
    }

    /// Requests a circuit-relay v2 reservation through an explicitly selected relay peer.
    public func enableRelay(_ multiaddr: String) throws {
        try node.enableRelay(relayMultiaddr: multiaddr)
    }

    public func findShardProviders(
        manifestID: String,
        shardIndex: UInt32
    ) throws -> [String] {
        try node.findShardProviders(manifestId: manifestID, shardIndex: shardIndex)
    }

    public func storeCiphertext(
        on peerID: String,
        manifestJSON: String,
        shardIndex: UInt32,
        ciphertext: Data
    ) throws -> String {
        guard consent.isEnabled else { throw EdgeClientError.consentRequired }
        return try node.storeShardOnPeer(
            peerId: peerID,
            manifestJson: manifestJSON,
            shardIndex: shardIndex,
            ciphertext: Array(ciphertext)
        )
    }

    public func fetchCiphertext(
        from peerID: String,
        manifestID: String,
        shardIndex: UInt32,
        expectedSHA256: String,
        expectedBytes: UInt64
    ) throws -> Data {
        guard consent.isEnabled else { throw EdgeClientError.consentRequired }
        return Data(try node.fetchShardFromPeer(
            peerId: peerID,
            manifestId: manifestID,
            shardIndex: shardIndex,
            expectedSha256: expectedSHA256,
            expectedBytes: expectedBytes
        ))
    }

    public func advertiseAndServeCiphertext() async throws {
        guard consent.isEnabled else { throw EdgeClientError.consentRequired }
        guard node.status().running else { throw EdgeClientError.transportNotRunning }
        // Serving is performed by the Rust Swarm; no extra compute loop is started.
    }

    public func pauseForBatteryLimit() throws {
        try node.disableStorage()
        if node.status().running {
            try node.stopNode()
        }
    }

    public func pauseAndRevoke() throws {
        try node.disableStorage()
        consent.pauseAndRevoke()
        if node.status().running {
            try node.stopNode()
        }
    }
}

/// A random Ed25519 seed is retained only in this device's Keychain.
public final class EdgeIdentityKeychain {
    private let service: String
    private let account = "iaogpt.libp2p.ed25519.seed.v1"

    public init(service: String = "org.iaogpt.mobile-edge") {
        self.service = service
    }

    public func loadOrCreateSeed() throws -> Data {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecSuccess, let seed = result as? Data, seed.count == 32 {
            return seed
        }
        guard status == errSecItemNotFound else {
            throw EdgeClientError.identityUnavailable
        }

        var seed = Data(count: 32)
        let randomStatus = seed.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!)
        }
        guard randomStatus == errSecSuccess else { throw EdgeClientError.identityUnavailable }

        var insert = query
        insert.removeValue(forKey: kSecReturnData as String)
        insert.removeValue(forKey: kSecMatchLimit as String)
        insert[kSecValueData as String] = seed
        guard SecItemAdd(insert as CFDictionary, nil) == errSecSuccess else {
            throw EdgeClientError.identityUnavailable
        }
        return seed
    }
}
#endif

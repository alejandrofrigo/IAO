#if canImport(SwiftUI)
import SwiftUI

/// Native IAOGPT Edge update/participation surface. Activation is an owner action.
public struct EdgeConsentView: View {
    private let store: EdgeConsentStore
    @State private var enabled: Bool
    @State private var revocationQueued = false

    private var offerURL: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("iaogpt-edge-resource-offer.json")
    }

    public init(store: EdgeConsentStore = EdgeConsentStore()) {
        self.store = store
        _enabled = State(initialValue: store.isEnabled)
        let outbox = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("iaogpt-edge-revocation-outbox.json")
        _revocationQueued = State(initialValue: FileManager.default.fileExists(atPath: outbox.path))
    }

    private var revocationURL: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("iaogpt-edge-revocation-outbox.json")
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("IAOGPT — actualización ligera del nodo").font(.title2).bold()
            Text("IAOGPT solicita habilitar su módulo de almacenamiento descentralizado. Tras activarlo una vez, este dispositivo podrá conservar automáticamente fragmentos cifrados de IAOGPT, con un máximo total de 0,5 MB (500.000 bytes).")
            Text("Los fragmentos son opacos, no se ejecutan y no permiten acceder a tus archivos personales. Este módulo no utiliza CPU para procesar IA. La instalación y las actualizaciones de la aplicación usan los mecanismos oficiales de esta plataforma.")
            Text(enabled ? "Consentimiento local activado. Cuota máxima: 500.000 bytes. El transporte P2P nativo todavía no está disponible en esta compilación; este dispositivo aún no está conectado a la federación." : "Participación desactivada. No se almacena ningún fragmento ni se inicia participación de red.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            if revocationQueued {
                Text("Revocación firmada en cola local. Se enviará cuando exista transporte P2P; ningún peer remoto ha confirmado todavía.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            Button(enabled ? "Pausar y revocar participación" : "Activar almacenamiento IAOGPT") {
                if enabled {
                    store.pauseAndRevoke()
                    try? FileManager.default.removeItem(at: offerURL)
                    enabled = false
                    do {
                        let revocation = try EdgeIdentityStore().createRevocation()
                        let data = try JSONSerialization.data(withJSONObject: revocation, options: [.sortedKeys, .withoutEscapingSlashes])
                        let directory = revocationURL.deletingLastPathComponent()
                        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
                        try data.write(to: revocationURL, options: [.atomic])
                        revocationQueued = true
                    } catch {
                        revocationQueued = false
                    }
                } else {
                    store.enableByOwnerAction()
                    do {
                        let offer = try EdgeIdentityStore().createStorageOffer(consent: store)
                        let data = try EdgeIdentityStore().encodeOffer(offer)
                        let directory = offerURL.deletingLastPathComponent()
                        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
                        try data.write(to: offerURL, options: [.atomic])
                        enabled = true
                    } catch {
                        store.pauseAndRevoke()
                        try? FileManager.default.removeItem(at: offerURL)
                        enabled = false
                    }
                }
            }
        }
        .padding()
    }
}
#endif

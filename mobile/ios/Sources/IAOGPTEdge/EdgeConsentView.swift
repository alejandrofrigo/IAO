#if canImport(SwiftUI)
import SwiftUI

/// Native IAOGPT Edge update/participation surface. Activation is an owner action.
public struct EdgeConsentView: View {
    private let store: EdgeConsentStore
    @State private var enabled: Bool

    public init(store: EdgeConsentStore = EdgeConsentStore()) {
        self.store = store
        _enabled = State(initialValue: store.isEnabled)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("IAOGPT — actualización ligera del nodo").font(.title2).bold()
            Text("IAOGPT solicita habilitar su módulo de almacenamiento descentralizado. Tras activarlo una vez, este dispositivo podrá conservar automáticamente fragmentos cifrados de IAOGPT, con un máximo total de 0,5 MB (500.000 bytes).")
            Text("Los fragmentos son opacos, no se ejecutan y no permiten acceder a tus archivos personales. Este módulo no utiliza CPU para procesar IA. La instalación y las actualizaciones de la aplicación usan los mecanismos oficiales de esta plataforma.")
            Text(enabled ? "Participación activada. Cuota máxima: 500.000 bytes. El transporte P2P nativo todavía no está disponible en esta compilación." : "Participación desactivada. No se almacena ningún fragmento ni se inicia participación de red.")
                .font(.footnote)
                .foregroundStyle(.secondary)
            Button(enabled ? "Pausar y revocar participación" : "Activar almacenamiento IAOGPT") {
                if enabled {
                    store.pauseAndRevoke()
                    enabled = false
                } else {
                    store.enableByOwnerAction()
                    do {
                        let offer = try EdgeIdentityStore().createStorageOffer(consent: store)
                        let data = try EdgeIdentityStore().encodeOffer(offer)
                        let directory = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
                        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
                        try data.write(to: directory.appendingPathComponent("iaogpt-edge-resource-offer.json"), options: [.atomic])
                        enabled = true
                    } catch {
                        store.pauseAndRevoke()
                        enabled = false
                    }
                }
            }
        }
        .padding()
    }
}
#endif

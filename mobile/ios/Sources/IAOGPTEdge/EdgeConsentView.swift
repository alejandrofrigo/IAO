#if canImport(SwiftUI)
import SwiftUI

/// Minimal native consent surface; enabling storage is always an owner action.
public struct EdgeConsentView: View {
    private let store: EdgeConsentStore
    @State private var enabled: Bool

    public init(store: EdgeConsentStore = EdgeConsentStore()) {
        self.store = store
        _enabled = State(initialValue: store.isEnabled)
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("IAOGPT Edge node").font(.title)
            Text("This device may store opaque encrypted fragments only. It will not execute received content or access personal data.")
            Text(enabled ? "Storage participation is enabled on this device." : "Participation is disabled.")
            Button(enabled ? "Pause and revoke" : "Enable voluntary storage") {
                enabled.toggle()
                if enabled {
                    store.enableByOwnerAction()
                } else {
                    store.pauseAndRevoke()
                }
            }
        }
        .padding()
    }
}
#endif

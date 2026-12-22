// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
import AppKit
import CommonLibrary
import SwiftUI

/// Shared by Preferences and MenuBarExtra. Keep an explicit off action
/// available even when NetworkGuard cannot answer the verification probe.
public struct KillSwitchControl: View {
    @Environment(MacSettings.self)
    private var settings

    private let coordinator: NetworkProtectionCoordinator

    public init(_ coordinator: NetworkProtectionCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        switch coordinator.packetExtensionStatus {
        case .success:
            Text("Network Extension approved")
        case .needsApproval:
            Text("Approve Passepartout in System Settings → General → Login Items & Extensions.")
        case .requiresRestart:
            Text("Restart required for the Network Extension")
        case .unknown:
            if let code = coordinator.packetExtensionErrorCode {
                Text("Network Extension error \(code)")
            }
            if coordinator.enforcement == .off {
                Button("Register Network Extension") { coordinator.requestExtensionRegistration() }
            }
        }
        if coordinator.tailscaleCheckFailed {
            Text("Kill switch is off. Couldn’t verify Tailscale connections. Retry when Tailscale is connected.")
        }
        if coordinator.packetGuardDisableFailed {
            Text("Couldn’t confirm that the kill switch is off. Try again.")
        }
        if coordinator.isDisablingPacketGuard {
            Text("Turning off kill switch…")
        } else {
            switch coordinator.enforcement {
            case .armed, .lockdown, .off:
                Toggle("Kill Switch", isOn: Binding {
                    coordinator.enforcement != .off
                } set: { enabled in
                    if enabled {
                        coordinator.requestPacketGuardActivation()
                    } else {
                        confirmDisable()
                    }
                })
            case .installing:
                Text("Checking kill switch…")
            case .unavailable, .failed:
                Button("Enable Kill Switch") { coordinator.requestPacketGuardActivation() }
                Button("Turn Off Kill Switch…", action: confirmDisable)
            }
        }
        Toggle("Show Kill Switch Banner", isOn: settings.binding(\.showsKillSwitchBanner))
    }

    private func confirmDisable() {
        // A menu closes after its action returns. Present independently of
        // that transient view so the confirmation remains on screen.
        Task { @MainActor in
            let alert = NSAlert()
            alert.messageText = String(localized: "Turn off the kill switch?")
            alert.informativeText = String(localized: "This leaves your VPN connection unchanged. Without the kill switch, traffic can use the internet directly if the VPN disconnects.")
            alert.addButton(withTitle: String(localized: "Cancel"))
            alert.addButton(withTitle: String(localized: "Turn Off")).hasDestructiveAction = true
            alert.alertStyle = .warning
            NSApp.activate()
            if alert.runModal() == .alertSecondButtonReturn {
                coordinator.requestPacketGuardDeactivation(confirmed: true)
            }
        }
    }
}
#endif

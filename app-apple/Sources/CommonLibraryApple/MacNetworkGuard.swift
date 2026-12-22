// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
import Foundation
@preconcurrency import NetworkExtension
import Partout

/// Only the build containing the signed packet filter opts into this lifecycle.
/// The filter stays enabled while the tunnel is up. A status callback never opens the firewall.
@available(macOS 27, *)
@MainActor
public final class MacNetworkGuard {
    private typealias Config = NetworkGuardPrototypeConfiguration
    private let app: String
    private let group: String
    private let identifier: String
    private let version: String
    private let build: Int
    private let manager = NEFilterManager.shared()
    private var awaitingApprovalUntil: ContinuousClock.Instant?
    private var extensionReady = false
    private var failedSave: String?

    public init?(bundle: Bundle = .main) {
        guard let app = bundle.bundleIdentifier,
              let identifier = try? Config.providerBundleIdentifier(for: app),
              let metadata = bundle.infoDictionary?["AppConfig"] as? [String: Any],
              let group = metadata["groupId"] as? String,
              let version = bundle.infoDictionary?["CFBundleShortVersionString"] as? String,
              let number = bundle.infoDictionary?["CFBundleVersion"] as? String,
              let build = Int(number),
              FileManager.default.fileExists(atPath: bundle.bundleURL
                .appendingPathComponent("Contents/Library/SystemExtensions/\(identifier).systemextension").path)
        else { return nil }
        self.app = app
        self.group = group
        self.identifier = identifier
        self.version = version
        self.build = build
    }

    public func monitor(
        coordinator: NetworkProtectionCoordinator,
        selectedProfile: () -> Profile?
    ) async {
        coordinator.observePacketGuard(.installing)
        while !Task.isCancelled {
            do {
                let verified = try await reconcile(selectedProfile, coordinator: coordinator)
                let lockdown = manager.providerConfiguration?.vendorConfiguration?["lockdown"] as? Bool == true
                coordinator.observePacketGuard(verified ? (lockdown ? .lockdown : .armed) : .unavailable)
            } catch {
                coordinator.observePacketGuard(.failed)
                NSLog("NetworkGuard unavailable (%@ %ld)", (error as NSError).domain, (error as NSError).code)
            }
            try? await Task.sleep(for: .seconds(3))
        }
        coordinator.observePacketGuard(.unavailable)
    }

    private func reconcile(_ selectedProfile: () -> Profile?, coordinator: NetworkProtectionCoordinator) async throws -> Bool {
        // An OS-disabled filter stays disabled until an explicit menu action.
        let requested = coordinator.takeActivationRequest()
        if requested {
            coordinator.observePacketGuard(.installing)
            extensionReady = false
            awaitingApprovalUntil = nil
        }
        if !extensionReady {
            let installer = SystemExtensionManager(identifier: identifier, version: version, build: build)
            if try await installer.load() != .success {
                guard requested else { return false }
                let activation = SystemExtensionManager(identifier: identifier, version: version, build: build)
                switch try await activation.install() {
                case .success: break
                case .needsApproval:
                    awaitingApprovalUntil = .now.advanced(by: .seconds(120))
                    return false
                default: return false
                }
            }
            extensionReady = true
        }
        let authorized = requested || (awaitingApprovalUntil.map { $0 > .now } ?? false)
        awaitingApprovalUntil = nil
        try await manager.loadFromPreferences()
        if let saved = manager.providerConfiguration,
           saved.filterPacketProviderBundleIdentifier != identifier { return false }
        guard manager.isEnabled || authorized else { return false }
        // During startup verify the existing policy without clearing its endpoints.
        // A new installation without a profile starts in lockdown.
        let profile = selectedProfile()
        if profile == nil, manager.isEnabled, manager.providerConfiguration != nil {
            return await verifySavedPolicy(coordinator)
        }
        let desired = try Self.desiredConfiguration(app: app, profile: profile)
        if !matches(desired) {
            if !authorized {
                // A user may have disabled the system extension while the
                // saved filter preference still says enabled.
                let installer = SystemExtensionManager(identifier: identifier, version: version, build: build)
                guard try await installer.load() == .success else {
                    extensionReady = false
                    return false
                }
            }
            // Do not repeat a declined system prompt on every monitor tick.
            let key = profile?.id.uuidString ?? "lockdown"
            guard authorized || failedSave != key else { return false }
            failedSave = key
            coordinator.observePacketGuard(.installing)
            manager.providerConfiguration = desired
            manager.localizedDescription = "Passepartout Network Guard"
            manager.grade = .firewall
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            guard matches(desired) else { return false }
        }
        failedSave = nil
        return await verifySavedPolicy(coordinator)
    }

    private func verifySavedPolicy(_ coordinator: NetworkProtectionCoordinator) async -> Bool {
        guard manager.isEnabled, let saved = manager.providerConfiguration,
              saved.filterPackets, !saved.filterSockets,
              saved.filterPacketProviderBundleIdentifier == identifier,
              let nonce = saved.vendorConfiguration?["generation"] as? String else { return false }
        let needsBinding = coordinator.tunnel == .connected && saved.vendorConfiguration?["lockdown"] as? Bool != true
        let verified = await NetworkGuardProbe.verify(group: group, identifier: identifier, nonce: nonce, requireTunnel: needsBinding)
        // A connection completed while the probe was in flight. Wait for a
        // fresh probe with a live tunnel binding before reporting recovery.
        return verified && (needsBinding || coordinator.tunnel != .connected || saved.vendorConfiguration?["lockdown"] as? Bool == true)
    }

    private func matches(_ desired: NEFilterProviderConfiguration) -> Bool {
        guard manager.isEnabled, let saved = manager.providerConfiguration,
              saved.filterPackets, !saved.filterSockets,
              saved.filterPacketProviderBundleIdentifier == identifier,
              let data = saved.vendorConfiguration,
              data["schemaVersion"] as? Int == 1,
              data["generation"] is String,
              let expiration = data["expiresAt"] as? Double,
              expiration > Date().addingTimeInterval(86400).timeIntervalSince1970,
              let current = data["endpointExceptions"] as? NSArray,
              let expected = desired.vendorConfiguration?["endpointExceptions"] as? NSArray else { return false }
        return current == expected
    }

    static func desiredConfiguration(app: String, profile: Profile?) throws -> NEFilterProviderConfiguration {
        if let profile, let valid = try? configuration(app: app, profile: profile) { return valid }
        return try Config.lockdown(app: app)
    }

    static func configuration(app: String, profile: Profile) throws -> NEFilterProviderConfiguration {
        try NETunnelProtection.requireVPN.validate(profile)
        let endpoints: [Config.Endpoint]
        if let module = profile.activeModules.compactMap({ $0 as? WireGuardModule }).first,
           let peers = module.configuration?.peers {
            endpoints = try peers.compactMap(\.endpoint).map {
                try Config.Endpoint(address: $0.address.rawValue, transport: .udp, port: $0.port)
            }
        } else if let module = profile.activeModules.compactMap({ $0 as? OpenVPNModule }).first,
                  let remotes = module.configuration?.remotes {
            endpoints = try remotes.map {
                let transport: Config.Transport
                switch $0.proto.socketType {
                case .udp, .udp4, .udp6: transport = .udp
                case .tcp, .tcp4, .tcp6: transport = .tcp
                }
                return try Config.Endpoint(address: $0.address.rawValue, transport: transport, port: $0.proto.port)
            }
        } else {
            throw Config.ConfigurationError.invalidEndpoint
        }
        let config = try Config.make(applicationBundleIdentifier: app, endpoints: endpoints,
                                     expiresAt: Date().addingTimeInterval(30 * 86400))
        config.vendorConfiguration?["generation"] = UUID().uuidString
        return config
    }
}
#endif

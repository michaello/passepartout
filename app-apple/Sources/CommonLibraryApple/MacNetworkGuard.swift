// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
import Foundation
import Network
@preconcurrency import NetworkExtension
import OSLog
import Partout

@MainActor
protocol PacketGuardPreferences: AnyObject {
    var isEnabled: Bool { get set }
    var providerConfiguration: NEFilterProviderConfiguration? { get set }
    var localizedDescription: String? { get set }
    var grade: NEFilterManager.Grade { get set }
    func loadFromPreferences() async throws
    func saveToPreferences() async throws
}

extension NEFilterManager: PacketGuardPreferences {}

/// Only the build containing the signed packet filter opts into this lifecycle.
/// The filter stays enabled while the tunnel is up. A status callback never opens the firewall.
@available(macOS 26, *)
@MainActor
public final class MacNetworkGuard {
    private typealias Config = NetworkGuardPrototypeConfiguration
    private let app: String
    private let group: String
    private let identifier: String
    private let version: String
    private let build: Int
    private let manager: any PacketGuardPreferences
    private let checkTailscale: @Sendable () -> Bool
    private let loadExtension: @MainActor () async throws -> ExtensionInstallerResult
    private let verifyFilter: @MainActor (String, String, String, Bool) async -> Bool
    // A confirmed pause lasts only until the next launch, including login.
    private var wantsProtection: Bool
    private var submittedActivation = false
    private var extensionReady = false
    private var pendingApproval: SystemExtensionManager?
    private var nextCheck = ContinuousClock.now
    private let diagnostics = Bundle.main.object(forInfoDictionaryKey: "NetworkGuardDiagnostics") as? String == "YES"
    private var failedSave: NSArray?
    private var retryAfter = ContinuousClock.now

    // The endpoint list is empty only for lockdown. Generation and expiry change every poll.
    static func saveKey(_ configuration: NEFilterProviderConfiguration) -> NSArray? {
        configuration.vendorConfiguration?["endpointExceptions"] as? NSArray
    }

    public convenience init?(bundle: Bundle = .main) {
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
        self.init(app: app, group: group, identifier: identifier, version: version, build: build,
                  manager: NEFilterManager.shared())
    }

    init(app: String, group: String, identifier: String, version: String, build: Int,
         manager: any PacketGuardPreferences, wantsProtection: Bool = true,
         checkTailscale: @escaping @Sendable () -> Bool = { TailscaleSocketSnapshot.preflight() },
         loadExtension: (@MainActor () async throws -> ExtensionInstallerResult)? = nil,
         verifyFilter: @escaping @MainActor (String, String, String, Bool) async -> Bool = NetworkGuardProbe.verify) {
        self.manager = manager
        self.wantsProtection = wantsProtection
        self.checkTailscale = checkTailscale
        self.loadExtension = loadExtension ?? {
            try await SystemExtensionManager(identifier: identifier, version: version, build: build).load()
        }
        self.verifyFilter = verifyFilter
        self.app = app
        self.group = group
        self.identifier = identifier
        self.version = version
        self.build = build
    }
}

@available(macOS 26, *)
extension MacNetworkGuard {
    public func monitor(
        coordinator: NetworkProtectionCoordinator,
        selectedProfile: () -> Profile?
    ) async {
        coordinator.observePacketGuard(.installing)
        let logger = Logger(subsystem: app, category: "NetworkGuard")
        let path = NWPathMonitor()
        path.pathUpdateHandler = { _ in }
        path.start(queue: DispatchQueue(label: "NetworkGuard.reachability"))
        defer { path.cancel() }
        var recovery = GuardRecoverySchedule()
        var lastState: String?
        while !Task.isCancelled {
            await refresh(coordinator: coordinator, selectedProfile: selectedProfile)
            let register = coordinator.takeRegistrationRequest()
            if !coordinator.isDisablingPacketGuard,
               register || .now >= nextCheck || pendingApproval != nil {
                await checkExtension(coordinator, register: register && coordinator.enforcement == .off)
            }
            let state = "enforcement=\(coordinator.enforcement) tunnel=\(coordinator.tunnel)"
            if state != lastState {
                logger.notice("NetworkGuard \(state, privacy: .public)")
                lastState = state
            }
            if diagnostics {
                NSLog("GuardDiagnostics poll extension=%@ enforcement=%@ tunnel=%@ preference=%d sockets=%d packets=%d",
                      String(describing: coordinator.packetExtensionStatus), String(describing: coordinator.enforcement),
                      String(describing: coordinator.tunnel), manager.isEnabled, manager.providerConfiguration?.filterSockets == true,
                      manager.providerConfiguration?.filterPackets == true)
            }
            if let strategy = coordinator.onDemandStrategy, let profile = selectedProfile(),
               let mode = recovery.next(coordinator, online: path.currentPath.status == .satisfied),
               let desired = try? Self.configuration(app: app, profile: profile), matches(desired) {
                do {
                    try await strategy.maintainOnDemand(profile, connected: mode == .checkStall,
                                                        recoveryMessage: TunnelWriteRecovery.request())
                } catch {
                    logger.error("On Demand recovery deferred (code \((error as NSError).code))")
                }
            }
            await coordinator.waitForPacketGuardPoll()
        }
        coordinator.observePacketGuard(.unavailable)
    }
}

@available(macOS 26, *)
extension MacNetworkGuard {
    // Extension approval and the filter preference are independent. This path
    // never saves NEFilterManager or touches the packet tunnel.
    private func checkExtension(_ coordinator: NetworkProtectionCoordinator, register: Bool) async {
        nextCheck = .now.advanced(by: .seconds(15))
        do {
            if pendingApproval?.currentResult == .requiresRestart {
                coordinator.observeExtension(.requiresRestart)
                return
            }
            let query = SystemExtensionManager(identifier: identifier, version: version, build: build)
            var status = try await query.load()
            if status != .needsApproval { pendingApproval = nil }
            if register, status == .unknown, !manager.isEnabled, !coordinator.isDisablingPacketGuard {
                let installer = SystemExtensionManager(identifier: identifier, version: version, build: build)
                status = try await installer.install()
                if status == .needsApproval || status == .requiresRestart { pendingApproval = installer }
            }
            if status != .success { extensionReady = false }
            coordinator.observeExtension(status)
        } catch {
            coordinator.observeExtension(.unknown, errorCode: (error as NSError).code)
        }
    }

    // Single writer for both directions. Even a failed XPC probe or an outdated
    // system extension must leave the user able to turn the packet filter off.
    func refresh(coordinator: NetworkProtectionCoordinator, selectedProfile: () -> Profile?) async {
        let disabling = coordinator.isDisablingPacketGuard
        let requested = coordinator.takeActivationRequest()
        if disabling || requested {
            extensionReady = false
            submittedActivation = false
            failedSave = nil
        }
        if requested {
            wantsProtection = true
            coordinator.observePacketGuard(.installing)
        }
        do {
            try await manager.loadFromPreferences()
            if disabling {
                try await disableLoadedFilter()
                wantsProtection = false
                coordinator.finishPacketGuardDeactivation(succeeded: true)
                return
            }
            guard !coordinator.isDisablingPacketGuard else { return }
            if !manager.isEnabled, !wantsProtection {
                coordinator.observePacketGuard(.off)
                return
            }
            // The provider verifies each Tailscale exception independently.
            // An unavailable socket table must not leave direct traffic open.
            coordinator.observeTailscaleAvailability(checkTailscale())
            if !manager.isEnabled { extensionReady = false }
            let verified = try await reconcile(selectedProfile, coordinator: coordinator)
            let lockdown = manager.providerConfiguration?.vendorConfiguration?["lockdown"] as? Bool == true
            coordinator.observePacketGuard(verified ? (lockdown ? .lockdown : .armed) : .unavailable)
        } catch {
            if disabling {
                coordinator.finishPacketGuardDeactivation(succeeded: false)
            } else {
                coordinator.observePacketGuard(.failed)
            }
            NSLog("NetworkGuard unavailable (%@ %ld)", (error as NSError).domain, (error as NSError).code)
        }
    }

    private enum FilterError: Error { case unexpectedProvider, stillEnabled }

    private func disableLoadedFilter() async throws {
        guard manager.isEnabled else { return }
        guard let saved = manager.providerConfiguration,
              saved.filterPackets, !saved.filterSockets || saved.filterDataProviderBundleIdentifier == identifier,
              saved.filterPacketProviderBundleIdentifier == identifier else {
            throw FilterError.unexpectedProvider
        }
        manager.isEnabled = false
        try await manager.saveToPreferences()
        try await manager.loadFromPreferences()
        guard !manager.isEnabled else { throw FilterError.stillEnabled }
    }

    private func reconcile(_ selectedProfile: () -> Profile?, coordinator: NetworkProtectionCoordinator) async throws -> Bool {
        if !extensionReady {
            if try await loadExtension() != .success {
                // Allow late approval without submitting another prompt on each poll.
                guard wantsProtection, !submittedActivation, !coordinator.isDisablingPacketGuard else { return false }
                submittedActivation = true
                let activation = SystemExtensionManager(identifier: identifier, version: version, build: build)
                switch try await activation.install() {
                case .success: break
                case .needsApproval:
                    pendingApproval = activation
                    coordinator.observeExtension(.needsApproval)
                    return false
                case .requiresRestart:
                    pendingApproval = activation
                    coordinator.observeExtension(.requiresRestart)
                    return false
                default: return false
                }
            }
            coordinator.observeExtension(.success)
            pendingApproval = nil
            submittedActivation = false
            extensionReady = true
            try await manager.loadFromPreferences()
        }
        guard !coordinator.isDisablingPacketGuard else { return false }
        if let saved = manager.providerConfiguration,
           saved.filterPacketProviderBundleIdentifier != identifier { return false }
        guard manager.isEnabled || wantsProtection else { return false }
        // During startup verify the existing policy without clearing its endpoints.
        // A new installation without a profile starts in lockdown.
        let profile = selectedProfile()
        if profile == nil, manager.isEnabled, manager.providerConfiguration != nil {
            return await verifySavedPolicy(coordinator)
        }
        let desired = try Self.desiredConfiguration(app: app, profile: profile)
        if !matches(desired) {
            if manager.isEnabled {
                // A user may have disabled the system extension while the
                // saved filter preference still says enabled.
                guard try await loadExtension() == .success else {
                    extensionReady = false
                    return false
                }
            }
            // Do not repeat a declined system prompt on every monitor tick.
            guard let key = Self.saveKey(desired), !coordinator.isDisablingPacketGuard,
                  manager.isEnabled || failedSave == nil,
                  failedSave != key || (manager.isEnabled && .now >= retryAfter) else { return false }
            retryAfter = .now.advanced(by: .seconds(30))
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
              saved.filterPackets, saved.filterSockets, saved.filterDataProviderBundleIdentifier == identifier,
              saved.vendorConfiguration?["tailscale"] as? Bool == true,
              saved.filterPacketProviderBundleIdentifier == identifier,
              let nonce = saved.vendorConfiguration?["generation"] as? String else { return false }
        let needsBinding = coordinator.tunnel == .connected && saved.vendorConfiguration?["lockdown"] as? Bool != true
        let verified = await verifyFilter(group, identifier, nonce, needsBinding)
        if diagnostics { NSLog("GuardDiagnostics XPC verified=%d requireTunnel=%d", verified, needsBinding) }
        if !verified { nextCheck = .now }
        // A connection completed while the probe was in flight. Wait for a
        // fresh probe with a live tunnel binding before reporting recovery.
        return verified && (needsBinding || coordinator.tunnel != .connected || saved.vendorConfiguration?["lockdown"] as? Bool == true)
    }

    private func matches(_ desired: NEFilterProviderConfiguration) -> Bool {
        guard manager.isEnabled, let saved = manager.providerConfiguration,
              saved.filterPackets, saved.filterSockets, saved.filterDataProviderBundleIdentifier == identifier,
              saved.vendorConfiguration?["tailscale"] as? Bool == true,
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

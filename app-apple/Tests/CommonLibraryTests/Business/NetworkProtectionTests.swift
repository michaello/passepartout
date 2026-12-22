// SPDX-FileCopyrightText: 2026 Davide De Rosa
//
// SPDX-License-Identifier: GPL-3.0

import CommonLibrary
@testable import CommonLibraryApple
import Foundation
import Partout
import Testing

@MainActor
struct NetworkProtectionTests {
    private enum Failure: Error { case unavailable }

    private func temporaryStore() -> LocalNetworkProtectionPolicyStore {
        LocalNetworkProtectionPolicyStore(url: FileManager.default.temporaryDirectory
            .appendingPathComponent("require-vpn-\(UUID())", isDirectory: true)
            .appendingPathComponent("policy.plist"))
    }

#if os(macOS)
    @available(macOS 26, *)
    @Test
    func guardBindsOnlyToNumericWireGuardTransport() throws {
        var local = WireGuard.LocalInterface.Builder(privateKey: Data(repeating: 1, count: 32).base64EncodedString())
        local.addresses = ["10.8.0.2/24"]
        var peer = WireGuard.RemoteInterface.Builder(publicKey: Data(repeating: 2, count: 32).base64EncodedString())
        peer.allowedIPs = ["0.0.0.0/0"]
        func profile(_ endpoint: String) throws -> Profile {
            peer.endpoint = endpoint
            let configuration = try WireGuard.Configuration.Builder(interface: local, peers: [peer]).build()
            let module = WireGuardModule(id: UniqueID(), configuration: configuration)
            return try Profile.Builder(modules: [module], activatingModules: true).build()
        }
        let app = "com.example.VPN"
        for unavailable in [nil, try profile("vpn.example.test:51820")] {
            let locked = try MacNetworkGuard.desiredConfiguration(app: app, profile: unavailable)
            #expect(locked.vendorConfiguration?["lockdown"] as? Bool == true)
            #expect((locked.vendorConfiguration?["endpointExceptions"] as? NSArray)?.count == 0)
        }
        let config = try MacNetworkGuard.configuration(app: app, profile: profile("192.0.2.1:51820"))
        #expect(config.filterPackets)
        #expect(config.filterSockets)
        #expect(config.filterDataProviderBundleIdentifier == app + ".NetworkGuard")
        #expect(config.filterPacketProviderBundleIdentifier == app + ".NetworkGuard")
        let settings = try #require(config.vendorConfiguration)
        #expect(settings["generation"] is String)
        let endpoints = try #require(settings["endpointExceptions"] as? [[String: Any]])
        #expect(endpoints.count == 1)
        #expect(endpoints.first?["address"] as? String == "192.0.2.1")
        #expect(endpoints.first?["port"] as? Int == 51820)
        #expect(endpoints.first?["protocolNumber"] as? Int == 17)
        #expect(throws: NETunnelProtectionError.numericEndpointRequired) {
            try MacNetworkGuard.configuration(app: app, profile: profile("vpn.example.test:51820"))
        }
    }
#endif

    @Test
    func packetGuardNeedsFreshEvidenceEvenForExistingProfiles() throws {
        let store = temporaryStore()
        let coordinator = NetworkProtectionCoordinator(store: store)
        #expect(coordinator.status == .unprotected)
        coordinator.observePacketGuard(.installing)
        #expect(coordinator.status == .protectionUnavailable)
        coordinator.observePacketGuard(.armed)
        #expect(coordinator.status == .networkBlocked)
        coordinator.updateTunnel(.connected)
        #expect(coordinator.status == .vpnConnected)
        coordinator.observePacketGuard(.lockdown)
        #expect(coordinator.status == .networkBlocked)
        coordinator.observePacketGuard(.armed)
        coordinator.updateTunnel(.reconnecting)
        #expect(coordinator.status == .networkBlocked)
        coordinator.observePacketGuard(.unavailable)
        #expect(coordinator.status == .protectionUnavailable)
        coordinator.updateTunnel(.disconnected)
        #expect(coordinator.status == .protectionUnavailable)
        coordinator.observePacketGuard(.failed)
        #expect(coordinator.status == .protectionUnavailable)
        #expect(try store.load() == .disabled)
    }

    @Test
    func policyPersistsAcrossCoordinatorInstancesAndIsExcludedFromBackup() throws {
        let store = temporaryStore()
        defer { try? FileManager.default.removeItem(at: store.url.deletingLastPathComponent()) }
        #expect(try store.load() == .disabled)
        try store.save(.requireVPN)
        let restarted = NetworkProtectionCoordinator(store: store)
        #expect(restarted.policy == .requireVPN)
        #expect(restarted.enforcement == .unavailable)
        #expect(restarted.status == .protectionUnavailable)
        let values = try store.url.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(values.isExcludedFromBackup == true)
        let attributes = try FileManager.default.attributesOfItem(atPath: store.url.path)
        #expect(attributes[.posixPermissions] as? Int == 0o600)
    }

    @Test
    func corruptPolicyNeverBecomesPermissionToBypass() throws {
        let store = temporaryStore()
        defer { try? FileManager.default.removeItem(at: store.url.deletingLastPathComponent()) }
        try store.save(.requireVPN)
        try Data("corrupt".utf8).write(to: store.url)
        #expect(throws: (any Error).self) { try store.load() }
        let coordinator = NetworkProtectionCoordinator(store: store)
        #expect(coordinator.policy == .requireVPN)
        #expect(coordinator.enforcement == .failed)
        coordinator.updateTunnel(.connected)
        #expect(coordinator.status == .protectionUnavailable)
    }

    @Test
    func failedActivationRetainsIntentAndDoesNotClaimBlocking() async throws {
        let store = temporaryStore()
        defer { try? FileManager.default.removeItem(at: store.url.deletingLastPathComponent()) }
        let coordinator = NetworkProtectionCoordinator(store: store)
        await #expect(throws: Failure.self) {
            try await coordinator.requireVPN {
                #expect(try store.load() == .requireVPN)
                throw Failure.unavailable
            }
        }
        #expect(coordinator.policy == .requireVPN)
        #expect(coordinator.enforcement == .failed)
        #expect(coordinator.status == .protectionUnavailable)
        #expect(try store.load() == .requireVPN)
    }

    @Test
    func connectedTunnelDoesNotArmGuardAndArmedGuardBlocksWhenDisconnected() async throws {
        let store = temporaryStore()
        defer { try? FileManager.default.removeItem(at: store.url.deletingLastPathComponent()) }
        let coordinator = NetworkProtectionCoordinator(store: store)
        try await coordinator.requireVPN {
            #expect(coordinator.enforcement == .installing)
            #expect(coordinator.status == .protectionUnavailable)
        }
        #expect(coordinator.status == .networkBlocked)
        coordinator.updateTunnel(.connected)
        #expect(coordinator.status == .vpnConnected)
        coordinator.updateTunnel(.reconnecting)
        #expect(coordinator.policy == .requireVPN)
        #expect(coordinator.status == .networkBlocked)
    }

    @Test
    func disablingRequiresConfirmationAndCannotRaceActivation() async throws {
        let store = temporaryStore()
        defer { try? FileManager.default.removeItem(at: store.url.deletingLastPathComponent()) }
        let coordinator = NetworkProtectionCoordinator(store: store)
        try await coordinator.requireVPN {
            await #expect(throws: NetworkProtectionCoordinator.TransitionError.operationInProgress) {
                try await coordinator.allowUnprotectedInternet(confirmed: true) {
                    Issue.record("Concurrent disable must not reach enforcement")
                }
            }
        }
        await #expect(throws: NetworkProtectionCoordinator.TransitionError.confirmationRequired) {
            try await coordinator.allowUnprotectedInternet(confirmed: false) {
                Issue.record("Unconfirmed disable must not reach enforcement")
            }
        }
        #expect(try store.load() == .requireVPN)
        try await coordinator.allowUnprotectedInternet(confirmed: true) { () async throws in
            #expect(try store.load() == .disabled)
        }
        #expect(coordinator.status == .unprotected)
    }
}

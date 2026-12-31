// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
@testable import CommonLibraryApple
import NetworkExtension
import Partout
import Testing

private struct ReadOnlyTunnelPolicy: NetworkProtectionPolicyStoring {
    func load() throws -> NETunnelProtection { .requireVPN }
    func save(_ policy: NETunnelProtection) throws {
        Issue.record("The kill switch must never rewrite the VPN policy")
    }
}

@MainActor
private final class FilterPreferences: PacketGuardPreferences {
    enum Failure: Error, CaseIterable { case load, save, reload, ignoredSave }

    var providerConfiguration: NEFilterProviderConfiguration?
    var grade = NEFilterManager.Grade.firewall
    var localizedDescription: String? = "Test filter"
    var isEnabled = true
    var persisted = true
    var failure: Failure?
    var loads = 0
    var writes: [Bool] = []
    var duringLoad: (() -> Void)?

    func loadFromPreferences() async throws {
        loads += 1
        if failure == .load || (loads == 2 && failure == .reload) { throw Failure.load }
        isEnabled = persisted
        duringLoad?()
    }

    func saveToPreferences() async throws {
        writes.append(isEnabled)
        if failure == .save { throw Failure.save }
        if failure != .ignoredSave { persisted = isEnabled }
    }
}

@MainActor
struct KillSwitchTests {
    private let filter = FilterPreferences()
    private let coordinator = NetworkProtectionCoordinator(store: ReadOnlyTunnelPolicy())
    private let app = "com.example.Offline"

    init() throws {
        if #available(macOS 26, *) {
            filter.providerConfiguration = try NetworkGuardPrototypeConfiguration.lockdown(app: app)
        }
        coordinator.updateTunnel(.connected)
        coordinator.observePacketGuard(.armed)
    }

    @Test
    func reconnectRequiresVerifiedGuardAndReadyPath() {
        var schedule = GuardRecoverySchedule()
        let now = ContinuousClock.now
        #expect(schedule.next(coordinator, online: true, now: now) == .checkStall)
        coordinator.updateTunnel(.disconnected)
        #expect(schedule.next(coordinator, online: false, now: now) == nil)
        #expect(schedule.next(coordinator, online: true, now: now) == .start)
        #expect(schedule.next(coordinator, online: true, now: now) == nil)
        #expect(schedule.next(coordinator, online: true, now: now.advanced(by: .seconds(16))) == .start)
        coordinator.updateTunnel(.connecting)
        #expect(schedule.next(coordinator, online: true) == nil)
        coordinator.updateTunnel(.connected)
        for state in [NetworkProtectionCoordinator.Enforcement.off, .unavailable, .failed, .installing, .lockdown] {
            coordinator.observePacketGuard(state)
            #expect(schedule.next(coordinator, online: true) == nil)
        }
        coordinator.observePacketGuard(.armed)
        coordinator.requestPacketGuardDeactivation(confirmed: true)
        #expect(schedule.next(coordinator, online: true) == nil)
    }

    @available(macOS 26, *)
    private func refresh() async {
        let driver = MacNetworkGuard(app: app, group: "test", identifier: app + ".NetworkGuard",
                                     version: "1", build: 1, manager: filter, wantsProtection: false)
        await driver.refresh(coordinator: coordinator) {
            Issue.record("Disabling must not select or install a VPN profile")
            return nil
        }
        #expect(coordinator.policy == .requireVPN)
        #expect(coordinator.tunnel == .connected)
    }

    @available(macOS 26, *)
    @Test
    func missingTailscaleOwnershipStillArmsWithoutStoppingVPN() async {
        filter.persisted = false
        await refresh()
        coordinator.requestPacketGuardActivation()
        let driver = MacNetworkGuard(app: app, group: "test", identifier: app + ".NetworkGuard",
                                     version: "1", build: 1, manager: filter, checkTailscale: { false },
                                     loadExtension: { .success }, verifyFilter: { _, _, _, _ in true })
        await driver.refresh(coordinator: coordinator) { nil }
        #expect(filter.writes == [true])
        #expect(coordinator.tailscaleCheckFailed)
        #expect(coordinator.enforcement == .lockdown)
        #expect(coordinator.status == .networkBlocked)
        #expect(coordinator.tunnel == .connected)
        #expect(coordinator.policy == .requireVPN)
        coordinator.observeTailscaleAvailability(true)
        #expect(!coordinator.tailscaleCheckFailed)
    }

    @available(macOS 26, *)
    @Test
    func offlineLaunchRearmsAfterSessionPause() async throws {
        func launch(verified: Bool = true) -> MacNetworkGuard {
            MacNetworkGuard(app: app, group: "test", identifier: app + ".NetworkGuard",
                            version: "1", build: 1, manager: filter,
                            checkTailscale: { true }, loadExtension: { .success },
                            verifyFilter: { _, _, nonce, binding in verified && !nonce.isEmpty && !binding })
        }
        coordinator.updateTunnel(.disconnected)
        filter.persisted = false
        filter.providerConfiguration = nil
        let driver = launch()
        await driver.refresh(coordinator: coordinator) { nil }
        #expect(coordinator.status == .networkBlocked)
        #expect(coordinator.enforcement == .lockdown)
        #expect(filter.writes == [true])
        filter.persisted = false
        await driver.refresh(coordinator: coordinator) { nil }
        #expect(filter.writes == [true, true])
        await launch(verified: false).refresh(coordinator: coordinator) { nil }
        #expect(coordinator.status == .protectionUnavailable)
        #expect(filter.persisted)
        coordinator.requestPacketGuardDeactivation(confirmed: true)
        await driver.refresh(coordinator: coordinator) { nil }
        await driver.refresh(coordinator: coordinator) { nil }
        #expect(coordinator.enforcement == .off)
        #expect(filter.writes == [true, true, false])
        await launch().refresh(coordinator: coordinator) { nil }
        #expect(coordinator.enforcement == .lockdown)
        #expect(coordinator.tunnel == .disconnected)
        filter.persisted = false
        await launch().refresh(coordinator: coordinator) { nil }
        #expect(filter.writes == [true, true, false, true, true])
        #expect(coordinator.status == .networkBlocked)
    }

    @available(macOS 26, *)
    @Test
    func saveKeyTracksEndpointChangesOnly() throws {
        func key(_ address: String) throws -> NSArray? {
            let endpoint = try NetworkGuardPrototypeConfiguration.Endpoint(address: address, transport: .udp, port: 51820)
            let config = try NetworkGuardPrototypeConfiguration.make(applicationBundleIdentifier: app, endpoints: [endpoint], expiresAt: Date().addingTimeInterval(60))
            config.vendorConfiguration?["generation"] = UUID().uuidString
            return MacNetworkGuard.saveKey(config)
        }
        let old = try key("192.0.2.1")
        #expect(old != nil)
        #expect(try old == key("192.0.2.1"))
        #expect(try old != key("192.0.2.2"))
    }

    @available(macOS 26, *)
    @Test
    func failedSaveNeverClaimsBlockingOrLoopsPrompts() async throws {
        let driver = MacNetworkGuard(app: app, group: "test", identifier: app + ".NetworkGuard",
                                     version: "1", build: 1, manager: filter,
                                     checkTailscale: { true }, loadExtension: { .success })
        filter.persisted = false
        filter.failure = .save
        for _ in 0..<3 {
            await driver.refresh(coordinator: coordinator) { nil }
            #expect(coordinator.status == .protectionUnavailable)
        }
        #expect(filter.writes == [true])
        #expect(!filter.persisted)
    }

    @available(macOS 26, *)
    @Test
    func registrationIsIndependentOfFilterActivation() async {
        filter.persisted = false
        await refresh()
        coordinator.requestExtensionRegistration()
        #expect(!coordinator.takeActivationRequest())
        #expect(coordinator.takeRegistrationRequest())
        #expect(!coordinator.takeRegistrationRequest())
        coordinator.observeExtension(.success)
        coordinator.requestExtensionRegistration()
        #expect(!coordinator.takeRegistrationRequest())
        await refresh()
        #expect(coordinator.enforcement == .off)
        #expect(filter.writes.isEmpty)
        #expect(coordinator.tunnel == .connected)
    }

    @available(macOS 26, *)
    @Test
    func disablingRetainsVPNAndStaysOff() async {
        let configuration = filter.providerConfiguration
        coordinator.requestPacketGuardDeactivation(confirmed: true)
        await refresh()
        #expect(filter.loads == 2)
        #expect(filter.writes == [false])
        #expect(filter.providerConfiguration === configuration)
        #expect(!filter.persisted)
        #expect(coordinator.enforcement == .off)
        #expect(coordinator.status == .vpnConnected)
        await refresh()
        #expect(filter.writes == [false])
        coordinator.updateTunnel(.disconnected)
        #expect(coordinator.status == .unprotected)
        coordinator.requestPacketGuardActivation()
        #expect(coordinator.takeActivationRequest())
    }

    @available(macOS 26, *)
    @Test
    func cancelPreservesGuardAndDisableOverridesPendingEnable() async {
        coordinator.requestPacketGuardDeactivation(confirmed: false)
        #expect(!coordinator.isDisablingPacketGuard)
        #expect(coordinator.enforcement == .armed)
        coordinator.observePacketGuard(.unavailable)
        coordinator.requestPacketGuardActivation()
        coordinator.requestPacketGuardDeactivation(confirmed: true)
        coordinator.requestPacketGuardActivation()
        #expect(!coordinator.takeActivationRequest())
        await refresh()
        #expect(coordinator.enforcement == .off)
        #expect(filter.writes == [false])
    }

    @available(macOS 26, *)
    @Test
    func disableDuringLoadWinsBeforeActivation() async {
        coordinator.observePacketGuard(.off)
        coordinator.requestPacketGuardActivation()
        filter.persisted = false
        filter.duringLoad = { [coordinator] in
            coordinator.requestPacketGuardDeactivation(confirmed: true)
        }
        await refresh()
        #expect(coordinator.isDisablingPacketGuard)
        filter.duringLoad = nil
        await refresh()
        #expect(coordinator.enforcement == .off)
        #expect(filter.writes.isEmpty)
    }

    @available(macOS 26, *)
    @Test
    func foreignFilterIsNeverDisabled() async {
        filter.providerConfiguration?.filterPacketProviderBundleIdentifier = "com.example.Other"
        coordinator.requestPacketGuardDeactivation(confirmed: true)
        await refresh()
        #expect(filter.writes.isEmpty)
        #expect(coordinator.packetGuardDisableFailed)
        #expect(coordinator.enforcement == .failed)
    }

    @available(macOS 26, *)
    @Test(arguments: FilterPreferences.Failure.allCases)
    private func failureNeverClaimsOff(_ failure: FilterPreferences.Failure) async {
        filter.failure = failure
        coordinator.observePacketGuard(.lockdown)
        coordinator.requestPacketGuardDeactivation(confirmed: true)
        await refresh()
        #expect(coordinator.packetGuardDisableFailed)
        #expect(!coordinator.isDisablingPacketGuard)
        #expect(coordinator.enforcement == .failed)
        filter.failure = nil
        coordinator.requestPacketGuardDeactivation(confirmed: true)
        await refresh()
        #expect(!coordinator.packetGuardDisableFailed)
        #expect(coordinator.enforcement == .off)
        #expect(!filter.writes.contains(true))
    }
}
#endif

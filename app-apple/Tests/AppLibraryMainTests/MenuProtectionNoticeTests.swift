// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
@testable import AppLibraryMain
import CommonLibrary
@testable import CommonLibraryApple
import Foundation
import Testing

@MainActor
struct MenuProtectionNoticeTests {
    @Test
    func disconnectedAloneNeverClaimsBlocking() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let coordinator = NetworkProtectionCoordinator(store: LocalNetworkProtectionPolicyStore(url: url))
        #expect(MenuProtectionNotice(coordinator) == nil)
        coordinator.observePacketGuard(.installing)
        #expect(MenuProtectionNotice(coordinator) == .unavailable)
        coordinator.observePacketGuard(.unavailable)
        #expect(MenuProtectionNotice(coordinator) == .unavailable)
        coordinator.observePacketGuard(.armed)
        #expect(MenuProtectionNotice(coordinator) == .blocked)
        coordinator.updateTunnel(.connected)
        #expect(MenuProtectionNotice(coordinator) == nil)
        coordinator.updateTunnel(.reconnecting)
        #expect(MenuProtectionNotice(coordinator) == .blocked)
        coordinator.observePacketGuard(.lockdown)
        #expect(MenuProtectionNotice(coordinator) == .lockdown)
        coordinator.observePacketGuard(.failed)
        #expect(MenuProtectionNotice(coordinator) == .unavailable)
    }

    @Test
    func bannerPreferencePersistsIndependentlyOfEnforcement() throws {
        let suite = "test.banner.\(UUID())"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let settings = MacSettings(defaults: defaults)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let coordinator = NetworkProtectionCoordinator(store: LocalNetworkProtectionPolicyStore(url: url))
        var banner = MenuProtectionBannerState()
        func update() -> MenuProtectionBannerState.Change {
            banner.update(coordinator, enabled: settings.showsKillSwitchBanner)
        }
        #expect(settings.showsKillSwitchBanner)
        coordinator.observePacketGuard(.armed)
        #expect(update() == .show(.blocked))
        settings.showsKillSwitchBanner = false
        #expect(update() == .dismiss)
        #expect(!MacSettings(defaults: defaults).showsKillSwitchBanner)
        #expect(coordinator.enforcement == .armed)
        #expect(!coordinator.isDisablingPacketGuard)
        #expect(MenuProtectionNotice(coordinator) == .blocked)
        coordinator.updateTunnel(.connected)
        #expect(update() == .unchanged)
        coordinator.updateTunnel(.disconnected)
        #expect(update() == .unchanged)
        coordinator.observePacketGuard(.lockdown)
        #expect(update() == .unchanged)
        settings.showsKillSwitchBanner = true
        #expect(MacSettings(defaults: defaults).showsKillSwitchBanner)
        #expect(update() == .show(.lockdown))
        #expect(update() == .unchanged)
    }

    @Test
    func intentionalOffDismissesAndRearmsTheBubble() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let coordinator = NetworkProtectionCoordinator(store: LocalNetworkProtectionPolicyStore(url: url))
        var banner = MenuProtectionBannerState()
        coordinator.observePacketGuard(.armed)
        #expect(banner.update(coordinator) == .show(.blocked))
        coordinator.requestPacketGuardDeactivation(confirmed: true)
        #expect(banner.update(coordinator) == .dismiss)
        coordinator.finishPacketGuardDeactivation(succeeded: true)
        #expect(MenuProtectionNotice(coordinator) == nil)
        #expect(banner.update(coordinator) == .unchanged)
        coordinator.observePacketGuard(.armed)
        #expect(banner.update(coordinator) == .show(.blocked))
    }

    @Test
    func retriesStayInMenuAndOnlyRecoveryRearmsTheBubble() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let coordinator = NetworkProtectionCoordinator(store: LocalNetworkProtectionPolicyStore(url: url))
        var banner = MenuProtectionBannerState()
        func update() -> MenuProtectionBannerState.Change {
            banner.update(coordinator)
        }
        for _ in 0..<5 {
            for state in [NetworkProtectionCoordinator.Enforcement.installing, .unavailable, .failed] {
                coordinator.observePacketGuard(state)
                #expect(MenuProtectionNotice(coordinator) == .unavailable)
                let change = update()
                #expect(change == .dismiss || change == .unchanged)
            }
        }
        coordinator.observePacketGuard(.armed)
        #expect(update() == .show(.blocked))
        #expect(update() == .unchanged)
        coordinator.observePacketGuard(.installing)
        #expect(update() == .dismiss)
        coordinator.observePacketGuard(.lockdown)
        #expect(update() == .dismiss)
        coordinator.observePacketGuard(.armed)
        #expect(update() == .dismiss)
        coordinator.updateTunnel(.connected)
        #expect(update() == .dismiss)
        coordinator.updateTunnel(.reconnecting)
        #expect(update() == .show(.blocked))
    }
}
#endif

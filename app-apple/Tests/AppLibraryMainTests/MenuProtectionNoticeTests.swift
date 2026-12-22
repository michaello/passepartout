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
        #expect(MenuProtectionNotice(coordinator) == nil)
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
}
#endif

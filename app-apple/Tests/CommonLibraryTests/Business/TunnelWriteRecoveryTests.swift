// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
@testable import CommonLibraryApple
import Foundation
import Testing

struct TunnelWriteRecoveryTests {
    @Test
    func recoveryRequiresFreshStallAndGuardThenHonorsCooldown() throws {
        let suite = "io.partout.recovery.test.\(UUID().uuidString)"
        let defaults = try #require(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let recovery = TunnelWriteRecovery(defaults: defaults)
        func post(_ name: String) {
            // Same local Core Foundation center used by the Go bridge.
            CFNotificationCenterPostNotification(CFNotificationCenterGetLocalCenter(),
                CFNotificationName("io.partout.wireguard.\(name)" as CFString), nil, nil, true)
        }
        let stale = TunnelWriteRecovery.request(now: ProcessInfo.processInfo.systemUptime - 30)
        recovery.start()
        #expect(!recovery.consume(TunnelWriteRecovery.request()))
        post("utunStalled")
        #expect(!recovery.consume(stale))
        #expect(!recovery.consume(Data("other".utf8)))
        post("utunDrained")
        #expect(!recovery.consume(TunnelWriteRecovery.request()))
        post("utunStalled")
        let later = ProcessInfo.processInfo.systemUptime + 9
        #expect(!recovery.consume(TunnelWriteRecovery.request(now: later), now: later))
        recovery.stop()
        post("utunStalled")
        recovery.start()
        #expect(!recovery.consume(TunnelWriteRecovery.request()))
        post("utunStalled")
        #expect(recovery.consume(TunnelWriteRecovery.request()))
        #expect(!recovery.consume(TunnelWriteRecovery.request()))
        recovery.stop()
        let next = TunnelWriteRecovery(defaults: defaults)
        next.start()
        post("utunStalled")
        #expect(!next.consume(TunnelWriteRecovery.request()))
        next.stop()
    }
}
#endif

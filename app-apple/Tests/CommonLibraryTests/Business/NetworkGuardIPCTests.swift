// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
@testable import CommonLibraryApple
import Foundation
import Testing

private final class TestGuard: NSObject, NSXPCListenerDelegate, GuardLiveness {
    let (events, stream) = AsyncStream<String>.makeStream()

    let acceptTunnel: Bool

    init(acceptTunnel: Bool = false) {
        self.acceptTunnel = acceptTunnel
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: GuardLiveness.self)
        connection.exportedObject = self
        if acceptTunnel {
            connection.invalidationHandler = { [stream] in
                stream.yield("invalidated")
                stream.finish()
            }
        }
        connection.resume()
        return true
    }

    func verifyGeneration(_ generation: String, requireTunnel: Bool, reply: @escaping (Bool) -> Void) {
        if generation == "timeout" { return }
        reply(generation == "active" && !requireTunnel)
    }

    func checkWasSent(_ reply: @escaping (Bool) -> Void) { reply(true) }

    func beginDirectCheck(_ index: UInt32, port: UInt16, reply: @escaping (Bool) -> Void) {
        reply(index == 14 && port == 53000)
    }

    func bindTunnel(_ name: String, index: UInt32, reply: @escaping (Bool) -> Void) {
        stream.yield(name)
        reply(acceptTunnel && index == 30)
    }
}

@MainActor
struct NetworkGuardIPCTests {
    @Test
    func proxyRepliesAndTimeout() async {
        let listener = NSXPCListener.anonymous()
        let service = TestGuard()
        listener.delegate = service
        listener.resume()
        defer {
            listener.invalidate()
            withExtendedLifetime(service) {}
        }
        for (nonce, needsTunnel, expected) in [("active", false, true), ("active", true, false),
                                               ("stale", false, false), ("timeout", false, false)] {
            let result = await NetworkGuardProbe.verify(connection: NSXPCConnection(listenerEndpoint: listener.endpoint),
                                                        nonce: nonce, requireTunnel: needsTunnel)
            #expect(result == expected)
        }
        await NetworkGuardTunnel.bind(NSXPCConnection(listenerEndpoint: listener.endpoint), name: "utun11", index: 30)
        service.stream.finish()
        var received: [String] = []
        for await value in service.events { received.append(value) }
        #expect(received == ["utun11"])
    }

    @Test
    func acceptedTunnelReleasesConnectionOnStop() async {
        let listener = NSXPCListener.anonymous()
        let service = TestGuard(acceptTunnel: true)
        listener.delegate = service
        listener.resume()
        let timeout = Task {
            do { try await Task.sleep(for: .seconds(5)) } catch { return }
            service.stream.finish()
        }
        let registration = Task {
            await NetworkGuardTunnel.bind(NSXPCConnection(listenerEndpoint: listener.endpoint), name: "utun11", index: 30)
        }
        defer {
            registration.cancel()
            timeout.cancel()
            listener.invalidate()
        }
        var events = service.events.makeAsyncIterator()
        #expect(await events.next() == "utun11")
        registration.cancel()
        await registration.value
        #expect(await events.next() == "invalidated")
    }

    @Test
    func enablingRequiresAnExplicitRequestAndConsumesItOnce() {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let coordinator = NetworkProtectionCoordinator(store: LocalNetworkProtectionPolicyStore(url: url))
        coordinator.observePacketGuard(.unavailable)
        #expect(!coordinator.takeActivationRequest())
        coordinator.requestPacketGuardActivation()
        #expect(coordinator.takeActivationRequest())
        #expect(!coordinator.takeActivationRequest())
        coordinator.observePacketGuard(.armed)
        coordinator.requestPacketGuardActivation()
        #expect(!coordinator.takeActivationRequest())
    }
}
#endif

#if os(macOS)
@MainActor
struct NetworkCheckTests {
    @Test
    func requireExplicitGrantAndSentConfirmation() async {
        let listener = NSXPCListener.anonymous()
        let service = TestGuard()
        listener.delegate = service
        listener.resume()
        defer { listener.invalidate() }
        var calls = 0
        for (index, port, expected) in [(14, 53000, NetworkCheck.Result.passed), (15, 53000, .blocked), (14, 53001, .blocked)] {
            let result = await NetworkCheck.withPermit(connection: NSXPCConnection(listenerEndpoint: listener.endpoint),
                                                       index: UInt32(index), port: UInt16(port)) {
                calls += 1
                return .passed
            }
            #expect(result == expected)
        }
        #expect(calls == 1)
    }

    @Test
    func profileResultsCannotCarryOverAcrossConnections() {
        let session = UUID()
        let original = NetworkCheck.Session(Data("utun6:26:\(session)".utf8))
        #expect(original != nil)
        #expect(original != NetworkCheck.Session(Data("utun6:26:\(UUID())".utf8)))
        #expect(original != NetworkCheck.Session(Data("utun6:25:\(session)".utf8)))
        for invalid in ["en0:14", "utun6:0", "utun:1", "utun6:1:extra"] {
            #expect(NetworkCheck.Session(Data("\(invalid):\(session)".utf8)) == nil)
        }
        #expect(NetworkCheck.combined(.passed, .passed) == .passed)
        #expect(NetworkCheck.combined(.passed, .failed) == .partial)
        #expect(NetworkCheck.combined(.failed, .failed) == .failed)
        #expect(NetworkCheck.combined(.failed, .uncertain) == .uncertain)
        var history = NetworkCheck.History()
        let old = UUID()
        let recent = UUID()
        history.record(id: old, name: "AU-285", result: .failed)
        history.record(id: recent, name: "AU-133", result: .passed)
        history.record(id: recent, name: "AU-133", result: .uncertain)
        #expect(history.entries.map(\.id) == [recent, old])
        #expect(history.entries[0].line.contains("AU-133   2/2"))
        #expect(history.entries[1].line.contains("AU-285   0/2"))
        history.record(id: old, name: "AU-285", result: .partial)
        #expect(history.entries.map(\.id) == [old, recent])
        #expect(history.entries[0].line.contains("1/2"))
        for _ in 0..<7 { history.record(id: UUID(), name: "test", result: .passed) }
        #expect(history.entries.count == 5)
    }

    @Test
    func distinguishUncertainRoutesAndServiceOutages() {
        typealias Outcome = NetworkCheck.Result
        let pairs: [((Outcome, Outcome), String)] = [
            ((.passed, .failed), "Wi-Fi worked, the VPN check failed"),
            ((.passed, .skipped), "Direct Wi-Fi access works"),
            ((.passed, .passed), "Both paths reached Cloudflare"),
            ((.failed, .failed), "Internet access could not be confirmed"),
            ((.blocked, .failed), "Direct connection could not be verified"),
            ((.failed, .passed), "The VPN works")
        ]
        for ((wifi, vpn), title) in pairs {
            let report = NetworkCheck.report(wifi: wifi, tunnel: vpn, changed: false)
            #expect(report.title == title)
            #expect(report.details.contains("carrier"))
            #expect(NetworkCheck.report(wifi: wifi, tunnel: vpn, changed: true).title == "Network changed during the check")
        }
    }
}
#endif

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

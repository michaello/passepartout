// SPDX-License-Identifier: GPL-3.0

import Foundation

// Anonymous in-process XPC only. No system filter, VPN or network sockets.
private final class OfflineGuard: NSObject, NSXPCListenerDelegate, GuardLiveness {
    let delivered: Bool

    init(delivered: Bool) { self.delivered = delivered }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection client: NSXPCConnection) -> Bool {
        client.setCodeSigningRequirement(
            "anchor apple generic and identifier \"com.crispytoast.Passepartout.NetworkCheck\" and certificate leaf[subject.OU] = \"U7F9A739R2\""
        )
        client.exportedInterface = NSXPCInterface(with: GuardLiveness.self)
        client.exportedObject = self
        client.resume()
        return true
    }

    func verifyGeneration(_ generation: String, requireTunnel: Bool, reply: @escaping (Bool) -> Void) { reply(false) }
    func bindTunnel(_ name: String, index: UInt32, reply: @escaping (Bool) -> Void) { reply(false) }
    func beginDirectCheck(_ index: UInt32, port: UInt16, reply: @escaping (Bool) -> Void) {
        reply(index == 14 && port == 53000)
    }
    func checkWasSent(_ reply: @escaping (Bool) -> Void) { reply(delivered) }
}

extension VPNCheck {
    static func offline() async -> Bool {
        for delivered in [true, false] {
            let listener = NSXPCListener.anonymous()
            let guardService = OfflineGuard(delivered: delivered)
            listener.delegate = guardService
            listener.resume()
            defer {
                listener.invalidate()
                withExtendedLifetime(guardService) {}
            }
            var attempts = 0
            for index: UInt32 in [15, 14] {
                let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
                let result = await NetworkCheck.withPermit(connection: connection, index: index, port: 53000) {
                    attempts += 1
                    return .passed
                }
                guard result == (index == 14 && delivered ? .passed : .blocked) else { return false }
            }
            guard attempts == 1 else { return false }
        }
        let listener = NSXPCListener.anonymous()
        let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
        listener.invalidate()
        var calls = 0
        let outcome = await NetworkCheck.withPermit(connection: connection, index: 14, port: 53000) {
            calls += 1
            return .failed
        }
        return calls == 1 && outcome == .uncertain
    }
}

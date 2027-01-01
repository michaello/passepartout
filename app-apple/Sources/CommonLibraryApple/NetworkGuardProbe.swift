// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
import Foundation

// The system extension is a separate executable. Keep this selector identical on both sides.
@objc(PSPNetworkGuardLiveness)
protocol GuardLiveness {
    @objc(verifyGeneration:requireTunnel:reply:)
    func verifyGeneration(_ generation: String, requireTunnel: Bool, reply: @escaping (Bool) -> Void)
    @objc(checkWasSent:)
    func checkWasSent(_ reply: @escaping (Bool) -> Void)
    @objc(beginDirectCheck:port:reply:)
    func beginDirectCheck(_ index: UInt32, port: UInt16, reply: @escaping (Bool) -> Void)
    @objc(bindTunnel:index:reply:)
    func bindTunnel(_ name: String, index: UInt32, reply: @escaping (Bool) -> Void)
}

public enum NetworkGuardProbe {
    /// Verify the running provider's loaded policy, independently of the saved NE preferences.
    @MainActor
    public static func verify(group: String, identifier: String, nonce: String, requireTunnel: Bool) async -> Bool {
        guard !Task.isCancelled, !nonce.isEmpty,
              let app = Bundle.main.bundleIdentifier,
              identifier == app + ".NetworkGuard",
              let config = Bundle.main.object(forInfoDictionaryKey: "AppConfig") as? [String: Any],
              config["groupId"] as? String == group,
              let team = group.split(separator: ".").first,
              team.wholeMatch(of: /[A-Z0-9]{10}/) != nil,
              identifier.wholeMatch(of: /[a-zA-Z0-9.-]+/) != nil else { return false }

        let connection = NSXPCConnection(machServiceName: group + ".NetworkGuard", options: .privileged)
        connection.setCodeSigningRequirement(
            "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(team)\""
        )
        return await verify(connection: connection, nonce: nonce, requireTunnel: requireTunnel)
    }

    @MainActor
    static func verify(connection: NSXPCConnection, nonce: String, requireTunnel: Bool) async -> Bool {
        connection.remoteObjectInterface = NSXPCInterface(with: GuardLiveness.self)
        let (results, result) = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingOldest(1))
        connection.interruptionHandler = { @Sendable in result.finish() }
        connection.invalidationHandler = { @Sendable in result.finish() }
        connection.resume()
        let timeout = Task {
            try? await Task.sleep(for: .seconds(2))
            result.finish()
        }
        defer {
            timeout.cancel()
            connection.invalidate()
            result.finish()
        }
        // NSXPC's forwarding proxy is not a Swift protocol existential.
        // Dispatch the Objective-C selector without a dynamic protocol cast.
        let provider = connection.remoteObjectProxyWithErrorHandler({ @Sendable _ in
            result.finish()
        }) as AnyObject
        provider.verifyGeneration?(nonce, requireTunnel: requireTunnel, reply: { @Sendable verified in
            result.yield(verified)
            result.finish()
        })
        for await verified in results {
            return verified && !Task.isCancelled
        }
        return false
    }
}
#endif

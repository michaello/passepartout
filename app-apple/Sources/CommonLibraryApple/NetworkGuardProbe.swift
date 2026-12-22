// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
import Foundation

// The system extension is a separate executable. Keep this selector identical on both sides.
@objc(PSPNetworkGuardLiveness)
private protocol GuardLiveness {
    @objc(verifyGeneration:reply:)
    func verifyGeneration(_ generation: String, reply: @escaping (Bool) -> Void)
}

public enum NetworkGuardProbe {
    /// Verify the running provider's loaded policy, independently of the saved NE preferences.
    @MainActor
    public static func verify(group: String, identifier: String, nonce: String) async -> Bool {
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
        connection.remoteObjectInterface = NSXPCInterface(with: GuardLiveness.self)
        let (results, result) = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingOldest(1))
        connection.interruptionHandler = { result.finish() }
        connection.invalidationHandler = { result.finish() }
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
        guard let provider = connection.remoteObjectProxyWithErrorHandler({ _ in
            result.finish()
        }) as? GuardLiveness else { return false }
        provider.verifyGeneration(nonce) { verified in
            result.yield(verified)
            result.finish()
        }
        for await verified in results {
            return verified && !Task.isCancelled
        }
        return false
    }
}
#endif

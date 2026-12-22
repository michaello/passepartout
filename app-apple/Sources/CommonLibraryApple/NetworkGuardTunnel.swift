// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
import Foundation

/// Register NEPacketTunnelProvider.virtualInterface for the lifetime of the
/// authenticated connection. Never infer ownership from the default route.
public final class NetworkGuardTunnel: @unchecked Sendable {
    private let lock = NSLock()
    private var worker: Task<Void, Never>?

    public init() {}

    public func start(name: String, index: UInt32) {
        guard index != 0, name.hasPrefix("utun"),
              let id = Bundle.main.bundleIdentifier, id.hasSuffix(".Tunnel"),
              let config = Bundle.main.object(forInfoDictionaryKey: "AppConfig") as? [String: Any],
              let group = config["groupId"] as? String, let team = group.split(separator: ".").first,
              team.wholeMatch(of: /[A-Z0-9]{10}/) != nil,
              id.wholeMatch(of: /[a-zA-Z0-9.-]+/) != nil else { return }
        let diagnostics = Bundle.main.object(forInfoDictionaryKey: "NetworkGuardDiagnostics") as? String == "YES"
        if diagnostics { NSLog("GuardDiagnostics binding tunnel interface=%@ index=%u", name, index) }
        let guardID = id.dropLast(".Tunnel".count) + ".NetworkGuard"
        lock.withLock {
            worker?.cancel()
            worker = Task {
                while !Task.isCancelled {
                    if if_nametoindex(name) == index {
                        let connection = NSXPCConnection(machServiceName: group + ".NetworkGuard", options: .privileged)
                        connection.setCodeSigningRequirement(
                            "anchor apple generic and identifier \"\(guardID)\" and certificate leaf[subject.OU] = \"\(team)\""
                        )
                        await Self.bind(connection, name: name, index: index, diagnostics: diagnostics)
                        if diagnostics { NSLog("GuardDiagnostics tunnel binding ended") }
                    }
                    try? await Task.sleep(for: .seconds(2))
                }
            }
        }
    }

    public func stop() {
        lock.withLock {
            worker?.cancel()
            worker = nil
        }
    }

    deinit { stop() }

    static func bind(_ connection: NSXPCConnection, name: String, index: UInt32, diagnostics: Bool = false) async {
        let (events, ended) = AsyncStream<Void>.makeStream()
        connection.remoteObjectInterface = NSXPCInterface(with: GuardLiveness.self)
        connection.invalidationHandler = { ended.finish() }
        connection.interruptionHandler = { ended.finish() }
        connection.resume()
        let timeout = Task {
            do { try await Task.sleep(for: .seconds(2)) } catch { return }
            ended.finish()
        }
        defer {
            timeout.cancel()
            connection.invalidate()
        }
        let proxy = connection.remoteObjectProxyWithErrorHandler { @Sendable _ in ended.finish() } as AnyObject
        guard proxy.bindTunnel?(name, index: index, reply: { @Sendable accepted in
            timeout.cancel()
            if diagnostics { NSLog("GuardDiagnostics tunnel binding accepted=%d", accepted) }
            if !accepted { ended.finish() }
        }) != nil else { return }
        for await _ in events {}
    }
}
#endif

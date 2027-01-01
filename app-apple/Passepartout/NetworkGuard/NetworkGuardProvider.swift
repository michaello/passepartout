// SPDX-License-Identifier: GPL-3.0

import Foundation
import Network
import NetworkExtension
import Security
import os

final class NetworkGuardProvider: NEFilterPacketProvider {
    private let logger = Logger(subsystem: Bundle.main.bundleIdentifier ?? "Passepartout", category: "NetworkGuard")
    private let diagnostics = Bundle.main.object(forInfoDictionaryKey: "NetworkGuardDiagnostics") as? String == "YES"
    private var reporting: DispatchSourceTimer?
    private var observation: NSKeyValueObservation?
    private var liveness: GuardLivenessService?

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        liveness?.stop()
        liveness = nil
        observation?.invalidate()
        let policy = LiveGuardPolicy()
        observation = observe(\.filterConfiguration, options: [.initial, .new]) { provider, _ in
            policy.reload { provider.filterConfiguration.vendorConfiguration }
        }
        reporting?.cancel()
        reporting = nil
        let observations = diagnostics ? PacketObservations() : nil
        let logger = logger
        if let observations {
            let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
            timer.schedule(deadline: .now() + 5, repeating: 5)
            timer.setEventHandler {
                logger.notice("GuardDiagnostics \(observations.summary(), privacy: .public) \(TailscaleFlows.shared.summary(), privacy: .public)")
            }
            reporting = timer
            timer.resume()
        }
        let binding = TunnelBinding()
        packetHandler = { _, interface, direction, bytes, length in
            guard direction == .outbound || direction == .inbound else { return .drop }
            let frame = UnsafeRawBufferPointer(start: bytes, count: length)
            let name = String(cString: nw_interface_get_name(interface))
            let allowed = policy.current.allows(frame, outbound: direction == .outbound, name: name,
                                        index: nw_interface_get_index(interface), binding: binding)
            if observations?.record(interface: name, outbound: direction == .outbound, allowed: allowed) == true {
                // Metadata only; never log packet content, addresses, or credentials.
                logger.notice("First packet: interface=\(name, privacy: .public) outbound=\(direction == .outbound) allowed=\(allowed) length=\(length)")
            }
            return allowed ? .allow : .drop
        }
        liveness = GuardLivenessService(provider: self, policy: policy, binding: binding)
        completionHandler(nil)
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        liveness?.stop()
        liveness = nil
        observation?.invalidate()
        observation = nil
        packetHandler = { _, _, _, _, _ in .drop }
        // Leave the drop-capable handler installed for the remainder of our lifetime.
        // The OS behavior after process termination is an explicit release gate.
        reporting?.cancel()
        reporting = nil
        if diagnostics { logger.notice("GuardDiagnostics packet filter stopping reason=\(reason.rawValue)") }
        completionHandler()
    }
}

private final class PacketObservations {
    private let lock = NSLock()
    private var counts: [String: UInt64] = [:]

    /// One diagnostic per interface/direction/verdict, with bounded storage.
    func record(interface: String, outbound: Bool, allowed: Bool) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let key = "\(interface):\(outbound ? "out" : "in"):\(allowed ? "allow" : "drop")"
        if let count = counts[key] {
            counts[key] = count == .max ? .max : count + 1
            return false
        }
        guard counts.count < 256 else { return false }
        counts[key] = 1
        return true
    }

    func summary() -> String {
        lock.lock()
        defer { lock.unlock() }
        return counts.keys.sorted().map { "\($0)=\(counts[$0]!)" }.joined(separator: ",")
    }
}

// The containing app uses the same Objective-C selector in NetworkGuardProbe.
@objc(PSPNetworkGuardLiveness)
private protocol GuardLiveness {
    @objc(verifyGeneration:requireTunnel:reply:)
    func verifyGeneration(_ generation: String, requireTunnel: Bool, reply: @escaping (Bool) -> Void)
    @objc(checkWasSent:)
    func checkWasSent(_ reply: @escaping (Bool) -> Void)
    @objc(beginDirectCheck:port:reply:)
    func beginDirectCheck(_ index: UInt32, port: UInt16, reply: @escaping (Bool) -> Void)
    @objc(bindTunnel:index:reply:)
    func bindTunnel(_ name: String, index: UInt32, reply: @escaping (Bool) -> Void)
}

private final class GuardLivenessService: NSObject, NSXPCListenerDelegate {
    private weak var provider: NetworkGuardProvider?
    private let listener: NSXPCListener
    private let originalClients: String
    private let checkClient: String
    private let binding: TunnelBinding
    private let policy: LiveGuardPolicy
    private let lock = NSLock()
    private var active = true
    private let connections = NSHashTable<NSXPCConnection>.weakObjects()

    init?(provider: NetworkGuardProvider, policy: LiveGuardPolicy, binding: TunnelBinding) {
        self.binding = binding
        let suffix = ".NetworkGuard"
        guard let identifier = Bundle.main.bundleIdentifier, identifier.hasSuffix(suffix),
              let config = Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any],
              let service = config["NEMachServiceName"] as? String, service.hasSuffix(suffix),
              let team = service.split(separator: ".").first,
              team.wholeMatch(of: #/[A-Z0-9]{10}/#) != nil,
              identifier.wholeMatch(of: #/[a-zA-Z0-9.-]+/#) != nil else { return nil }
        self.provider = provider
        self.policy = policy
        listener = NSXPCListener(machServiceName: service)
        let client = identifier.dropLast(suffix.count)
        let signer = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\""
        originalClients = "\(signer) and (identifier \"\(client)\" or identifier \"\(client).Tunnel\")"
        checkClient = "\(signer) and identifier \"\(client).NetworkCheck\""
        super.init()
        listener.delegate = self
        listener.resume()
    }

    private func isCheckClient(_ pid: pid_t) -> Bool {
        var code: SecCode?
        var requirement: SecRequirement?
        let attributes = [kSecGuestAttributePid as String: pid] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString(checkClient as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        // PID lookup only selects a role. XPC authenticates every message
        // against that role before dispatch, including after PID reuse.
        let pid = connection.processIdentifier
        let cli = isCheckClient(pid)
        connection.setCodeSigningRequirement(cli ? checkClient : originalClients)
        connection.exportedInterface = NSXPCInterface(with: GuardLiveness.self)
        let peer = GuardPeer(service: self, binding: cli ? nil : binding, pid: pid)
        connection.exportedObject = peer
        connection.invalidationHandler = { peer.invalidate() }
        connection.interruptionHandler = { peer.invalidate() }
        return lock.withLock {
            guard active else { return false }
            connections.add(connection)
            connection.resume()
            return true
        }
    }

    func verifyGeneration(_ generation: String, requireTunnel: Bool, reply: @escaping (Bool) -> Void) {
        // A probe can race KVO delivery. Only read policy from the system provider.
        policy.reload { provider?.filterConfiguration.vendorConfiguration }
        guard provider?.packetHandler != nil, policy.current.generation == generation,
              !requireTunnel || binding.hasLiveInterface,
              TailscaleFlows.shared.running(generation: generation) else {
            reply(false)
            return
        }
        reply(lock.withLock { active })
    }

    func beginDirectCheck(owner: UUID, pid: pid_t, index: UInt32, port: UInt16) -> Bool {
        guard lock.withLock({ active }), provider?.packetHandler != nil,
              let generation = policy.current.generation,
              TailscaleFlows.shared.running(generation: generation) else { return false }
        return DirectCheckPermit.shared.begin(owner: owner, pid: pid, generation: generation,
                                              index: index, port: port)
    }

    func stop() {
        let pending = lock.withLock {
            active = false
            return connections.allObjects
        }
        listener.invalidate()
        for connection in pending { connection.invalidate() }
    }
}

private final class GuardPeer: NSObject, GuardLiveness, @unchecked Sendable {
    private let service: GuardLivenessService
    private let binding: TunnelBinding?
    private let owner = UUID()
    private let lock = NSLock()
    private var valid = true

    private let pid: pid_t

    init(service: GuardLivenessService, binding: TunnelBinding?, pid: pid_t) {
        self.pid = pid
        self.service = service
        self.binding = binding
    }

    func verifyGeneration(_ generation: String, requireTunnel: Bool, reply: @escaping (Bool) -> Void) {
        guard binding != nil else { reply(false); return }
        service.verifyGeneration(generation, requireTunnel: requireTunnel, reply: reply)
    }

    func checkWasSent(_ reply: @escaping (Bool) -> Void) {
        reply(DirectCheckPermit.shared.wasSent(owner: owner))
    }

    func beginDirectCheck(_ index: UInt32, port: UInt16, reply: @escaping (Bool) -> Void) {
        reply(lock.withLock {
            valid && service.beginDirectCheck(owner: owner, pid: pid, index: index, port: port)
        })
    }

    func bindTunnel(_ name: String, index: UInt32, reply: @escaping (Bool) -> Void) {
        reply(lock.withLock {
            valid && if_nametoindex(name) == index && binding?.bind(owner: owner, name: name, index: index) == true
        })
    }

    func invalidate() {
        lock.withLock {
            valid = false
            binding?.revoke(owner: owner)
            DirectCheckPermit.shared.revoke(owner: owner)
        }
    }
}

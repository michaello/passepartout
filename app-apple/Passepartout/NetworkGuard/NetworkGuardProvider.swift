// SPDX-License-Identifier: GPL-3.0

import Foundation
import Network
import NetworkExtension
import os

final class NetworkGuardProvider: NEFilterPacketProvider {
    private let logger = Logger(subsystem: Bundle.main.bundleIdentifier ?? "Passepartout", category: "NetworkGuard")
    private let observations = PacketObservations()
    private var liveness: GuardLivenessService?

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        // Capture an immutable, OS-persisted policy before installing the handler.
        // No app connection or VPN-status notification can turn this into allow-all.
        liveness?.stop()
        liveness = nil
        let configuration = filterConfiguration.vendorConfiguration
        let policy = NetworkGuardPolicy(configuration: configuration)
        let observations = observations
        let logger = logger
        packetHandler = { _, interface, direction, bytes, length in
            guard direction == .outbound || direction == .inbound else { return .drop }
            let frame = UnsafeRawBufferPointer(start: bytes, count: length)
            let allowed = policy.allows(frame, outbound: direction == .outbound)
            let name = String(cString: nw_interface_get_name(interface))
            if observations.record(interface: name, outbound: direction == .outbound, allowed: allowed) {
                // Metadata only; never log packet content, addresses, or credentials.
                logger.notice("First packet: interface=\(name, privacy: .public) outbound=\(direction == .outbound) allowed=\(allowed) length=\(length)")
            }
            return allowed ? .allow : .drop
        }
        if !policy.endpoints.isEmpty || configuration?["lockdown"] as? Bool == true,
           let generation = configuration?["generation"] as? String,
           let expiry = configuration?["expiresAt"] as? Double {
            liveness = GuardLivenessService(provider: self, generation: generation, expiry: expiry)
        }
        logger.notice("Packet handler installed with \(policy.endpoints.count) endpoint exceptions.")
        completionHandler(nil)
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        liveness?.stop()
        liveness = nil
        // Leave the drop-capable handler installed for the remainder of our lifetime.
        // The OS behavior after process termination is an explicit release gate.
        logger.warning("Packet filter stopping, reason=\(reason.rawValue) observations=\(self.observations.summary(), privacy: .public)")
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
    @objc(verifyGeneration:reply:)
    func verifyGeneration(_ generation: String, reply: @escaping (Bool) -> Void)
}

private final class GuardLivenessService: NSObject, NSXPCListenerDelegate, GuardLiveness {
    private weak var provider: NetworkGuardProvider?
    private let listener: NSXPCListener
    private let generation: String
    private let expiry: Double
    private let lock = NSLock()
    private var active = true

    init?(provider: NetworkGuardProvider, generation: String, expiry: Double) {
        let suffix = ".NetworkGuard"
        guard !generation.isEmpty, expiry > Date().timeIntervalSince1970,
              let identifier = Bundle.main.bundleIdentifier, identifier.hasSuffix(suffix),
              let config = Bundle.main.object(forInfoDictionaryKey: "NetworkExtension") as? [String: Any],
              let service = config["NEMachServiceName"] as? String, service.hasSuffix(suffix),
              let team = service.split(separator: ".").first,
              team.wholeMatch(of: #/[A-Z0-9]{10}/#) != nil,
              identifier.wholeMatch(of: #/[a-zA-Z0-9.-]+/#) != nil else { return nil }
        self.provider = provider
        self.generation = generation
        self.expiry = expiry
        listener = NSXPCListener(machServiceName: service)
        super.init()
        let client = identifier.dropLast(suffix.count)
        listener.setConnectionCodeSigningRequirement(
            "anchor apple generic and identifier \"\(client)\" and certificate leaf[subject.OU] = \"\(team)\""
        )
        listener.delegate = self
        listener.resume()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard lock.withLock({ active }) else { return false }
        connection.exportedInterface = NSXPCInterface(with: GuardLiveness.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func verifyGeneration(_ generation: String, reply: @escaping (Bool) -> Void) {
        guard let provider, provider.packetHandler != nil,
              generation == self.generation,
              expiry > Date().timeIntervalSince1970,
              let config = provider.filterConfiguration.vendorConfiguration,
              config["generation"] as? String == generation,
              (!NetworkGuardPolicy(configuration: config).endpoints.isEmpty || config["lockdown"] as? Bool == true) else {
            reply(false)
            return
        }
        reply(lock.withLock { active })
    }

    func stop() {
        lock.withLock { active = false }
        listener.invalidate()
    }
}

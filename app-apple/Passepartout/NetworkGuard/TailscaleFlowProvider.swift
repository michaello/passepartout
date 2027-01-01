// SPDX-License-Identifier: GPL-3.0

import Foundation
import Network
import NetworkExtension
import os

// Both filter providers run in NetworkGuard. The socket provider supplies
// identity only. The packet provider still decides which frames may leave.
final class TailscaleFlowProvider: NEFilterDataProvider {
    private let owner = UUID()
    private let diagnostics = Bundle.main.object(forInfoDictionaryKey: "NetworkGuardDiagnostics") as? String == "YES"
    private let registry = TailscaleFlows.shared
    private let sampling = DispatchQueue(label: "NetworkGuard.TailscaleSockets", qos: .utility)
    private var observation: NSKeyValueObservation?
    private var socketTimer: DispatchSourceTimer?
    private let logger = Logger(subsystem: Bundle.main.bundleIdentifier ?? "Passepartout", category: "Tailscale")

    override func startFilter(completionHandler: @escaping @Sendable (Error?) -> Void) {
        guard let generation = filterConfiguration.vendorConfiguration?["generation"] as? String,
              !generation.isEmpty else {
            completionHandler(CocoaError(.coderInvalidValue))
            return
        }
        observation?.invalidate()
        registry.start(owner: owner, generation: generation)
        observation = observe(\.filterConfiguration, options: [.initial, .new]) { [registry, owner] provider, _ in
            registry.refreshGeneration(owner: owner) {
                NetworkGuardPolicy(configuration: provider.filterConfiguration.vendorConfiguration).generation
            }
        }
        // Seed existing DERP connections before returning from startup. Poll
        // off the packet path so no network stack locks are held during lookup.
        socketTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: sampling)
        let refresh: @Sendable () -> Void = { [registry, owner] in
            USBDeviceLinks.shared.refresh()
            WirelessDeviceLinks.shared.refresh()
            let sampled = ContinuousClock.now
            registry.update(owner: owner, sockets: TailscaleSocketSnapshot.capture(includingDevices: true), sampledAt: sampled)
        }
        refresh()
        timer.setEventHandler(handler: refresh)
        timer.schedule(deadline: .now() + .milliseconds(200), repeating: .milliseconds(200), leeway: .milliseconds(20))
        socketTimer = timer
        timer.resume()
        let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
        apply(settings) { [registry, owner, logger, diagnostics] error in
            if error != nil {
                timer.cancel()
                registry.stop(owner: owner)
            }
            if diagnostics { logger.notice("GuardDiagnostics socket attribution ready=\(error == nil)") }
            completionHandler(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        observation?.invalidate()
        observation = nil
        socketTimer?.cancel()
        socketTimer = nil
        registry.stop(owner: owner)
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow,
              socket.socketProtocol == IPPROTO_TCP || socket.socketProtocol == IPPROTO_UDP else { return .allow() }
        if socket.socketProtocol == IPPROTO_TCP,
           case .hostPort(let remoteHost, let remotePort) = socket.remoteFlowEndpoint,
           remotePort.rawValue == 443, Self.address(remoteHost) == DirectCheckPermit.destination,
           case .hostPort(let localHost, let localPort) = socket.localFlowEndpoint,
           let local = Self.address(localHost) {
            let pid = flow.sourceProcessAuditToken.flatMap { data -> pid_t? in
                guard flow.direction == .outbound, data.count == MemoryLayout<audit_token_t>.size else { return nil }
                return data.withUnsafeBytes { audit_token_to_pid($0.loadUnaligned(as: audit_token_t.self)) }
            }
            if DirectCheckPermit.shared.identify(flow: flow.identifier, pid: pid, local: local, port: localPort.rawValue) {
                let verdict = NEFilterNewFlowVerdict.allow()
                verdict.shouldReport = true
                return verdict
            }
        }
        if let device = Self.deviceKey(socket) {
            if flow.direction == .outbound && TailscaleSocketSnapshot.verifiedDevice(token: flow.sourceProcessAuditToken) {
                registry.recordDevice(owner: owner, id: flow.identifier, key: device)
                let verdict = NEFilterNewFlowVerdict.allow()
                verdict.shouldReport = true
                verdict.statisticsReportFrequency = .medium
                return verdict
            }
            registry.revokeDevice(owner: owner, matching: device)
        }
        let key = Self.key(socket)
        let trusted = flow.direction == .outbound && TailscaleSocketSnapshot.verified(token: flow.sourceProcessAuditToken)
        if diagnostics && (trusted || key != nil) {
            logger.notice("GuardDiagnostics socket proto=\(socket.socketProtocol) auditToken=\(flow.sourceProcessAuditToken != nil) tailscale=\(trusted) tuple=\(key != nil)")
        }
        guard trusted else {
            if let key { registry.revoke(owner: owner, matching: key) }
            return .allow()
        }
        // Waiting for a TCP write cannot authorize the initial SYN. The
        // kernel snapshot includes sockets while a handshake is in progress.
        let verdict: NEFilterNewFlowVerdict
        if let key {
            registry.record(owner: owner, id: flow.identifier, key: key)
            verdict = .allow()
        } else if socket.socketProtocol == IPPROTO_TCP {
            verdict = .allow()
        } else {
            verdict = .filterDataVerdict(withFilterInbound: false, peekInboundBytes: 0,
                                         filterOutbound: true, peekOutboundBytes: 1)
        }
        verdict.shouldReport = true
        verdict.statisticsReportFrequency = .medium
        return verdict
    }

    override func handleOutboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int,
                                     readBytes: Data) -> NEFilterDataVerdict {
        if let socket = flow as? NEFilterSocketFlow, let key = Self.key(socket),
           TailscaleSocketSnapshot.verified(token: flow.sourceProcessAuditToken) {
            registry.record(owner: owner, id: flow.identifier, key: key)
        }
        if diagnostics { logger.notice("GuardDiagnostics socket first write, endpoint rechecked") }
        let verdict = NEFilterDataVerdict.allow()
        verdict.shouldReport = true
        verdict.statisticsReportFrequency = .medium
        return verdict
    }

    override func handle(_ report: NEFilterReport) {
        guard let flow = report.flow else { return }
        switch report.event {
        case .flowClosed:
            DirectCheckPermit.shared.close(flow: flow.identifier)
            registry.remove(owner: owner, id: flow.identifier)
        case .statistics: registry.refresh(owner: owner, id: flow.identifier)
        default: break
        }
    }

    private static func deviceKey(_ socket: NEFilterSocketFlow) -> TailscaleFlows.DeviceKey? {
        guard case .hostPort(let remoteHost, let remotePort) = socket.remoteFlowEndpoint,
              remotePort.rawValue >= 49152,
              case .hostPort(let localHost, let localPort) = socket.localFlowEndpoint,
              let local = address(localHost), let remote = address(remoteHost),
              let proto = UInt8(exactly: socket.socketProtocol) else { return nil }
        return TailscaleFlows.DeviceKey(local: local, localPort: localPort.rawValue, remote: remote,
                                       remotePort: remotePort.rawValue, proto: proto)
    }

    private static func key(_ socket: NEFilterSocketFlow) -> TailscaleFlows.Key? {
        guard case .hostPort(let localHost, let localPort) = socket.localFlowEndpoint,
              case .hostPort(let remoteHost, let remotePort) = socket.remoteFlowEndpoint,
              let local = address(localHost), let remote = address(remoteHost),
              let proto = UInt8(exactly: socket.socketProtocol) else { return nil }
        return TailscaleFlows.Key(local: local, localPort: localPort.rawValue, remote: remote,
                                  remotePort: remotePort.rawValue, proto: proto)
    }

    private static func address(_ host: Network.NWEndpoint.Host) -> Data? {
        switch host {
        case .ipv4(let v4): return v4.rawValue
        case .ipv6(let v6): return v6.asIPv4?.rawValue ?? v6.rawValue
        case .name(let literal, _):
            return IPv4Address(literal)?.rawValue ?? IPv6Address(literal)?.rawValue
        @unknown default: return nil
        }
    }
}

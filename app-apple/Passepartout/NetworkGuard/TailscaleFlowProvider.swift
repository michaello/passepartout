// SPDX-License-Identifier: GPL-3.0

import Foundation
import Network
import NetworkExtension
@preconcurrency import Security
import os

// Both filter providers run in NetworkGuard. The socket provider supplies
// identity only. The packet provider still decides which frames may leave.
final class TailscaleFlowProvider: NEFilterDataProvider {
    private let owner = UUID()
    private let diagnostics = Bundle.main.object(forInfoDictionaryKey: "NetworkGuardDiagnostics") as? String == "YES"
    private let registry = TailscaleFlows.shared
    private let logger = Logger(subsystem: Bundle.main.bundleIdentifier ?? "Passepartout", category: "Tailscale")

    override func startFilter(completionHandler: @escaping @Sendable (Error?) -> Void) {
        guard let generation = filterConfiguration.vendorConfiguration?["generation"] as? String,
              !generation.isEmpty else {
            completionHandler(CocoaError(.coderInvalidValue))
            return
        }
        registry.start(owner: owner, generation: generation)
        let settings = NEFilterSettings(rules: [], defaultAction: .filterData)
        apply(settings) { [registry, owner, logger, diagnostics] error in
            if error != nil { registry.stop(owner: owner) }
            if diagnostics { logger.notice("GuardDiagnostics socket attribution ready=\(error == nil)") }
            completionHandler(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        registry.stop(owner: owner)
        completionHandler()
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow,
              socket.socketProtocol == IPPROTO_TCP || socket.socketProtocol == IPPROTO_UDP else { return .allow() }
        let key = Self.key(socket)
        let trusted = flow.direction == .outbound && Self.isTailscale(flow.sourceProcessAuditToken)
        if diagnostics && (trusted || key != nil) {
            logger.notice("GuardDiagnostics socket proto=\(socket.socketProtocol) auditToken=\(flow.sourceProcessAuditToken != nil) tailscale=\(trusted) tuple=\(key != nil)")
        }
        guard trusted else {
            if let key { registry.revoke(owner: owner, matching: key) }
            return .allow()
        }
        // Some socket endpoints are assigned after the initial callback.
        // Recheck on the first write, without interpreting or logging data.
        let verdict: NEFilterNewFlowVerdict
        if let key {
            registry.record(owner: owner, id: flow.identifier, key: key)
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
           Self.isTailscale(flow.sourceProcessAuditToken) {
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
        case .flowClosed: registry.remove(owner: owner, id: flow.identifier)
        case .statistics: registry.refresh(owner: owner, id: flow.identifier)
        default: break
        }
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
        default: return nil
        }
    }

    // Match the signed network extensions of both the Mac App Store and
    // standalone distributions. Neither an app name nor a port proves identity.
    static let requirementText = """
    anchor apple generic and
    ((identifier "io.tailscale.ipn.macos.network-extension" and
      certificate leaf[field.1.2.840.113635.100.6.1.9] exists) or
     (identifier "io.tailscale.ipn.macsys.network-extension" and
      certificate 1[field.1.2.840.113635.100.6.2.6] exists and
      certificate leaf[field.1.2.840.113635.100.6.1.13] exists and
      certificate leaf[subject.OU] = "W5364U7YZB"))
    """
    private static let requirement: SecRequirement? = {
        var value: SecRequirement?
        guard SecRequirementCreateWithString(requirementText as CFString, [], &value) == errSecSuccess else { return nil }
        return value
    }()

    static func isTailscale(_ token: Data?) -> Bool {
        guard let token, token.count == MemoryLayout<audit_token_t>.size, let requirement else { return false }
        var code: SecCode?
        let attributes = [kSecGuestAttributeAudit as String: token] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }
}

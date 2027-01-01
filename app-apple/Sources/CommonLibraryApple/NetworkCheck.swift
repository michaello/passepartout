// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
import CoreWLAN
import Foundation
import Network
import Security

/// On demand only. No URL, HTTP request, DNS lookup, persistent history or VPN mutation.
@MainActor
public enum NetworkCheck {
    enum Result: String, Sendable {
        case passed = "TLS verified"
        case partial = "One of two sites replied"
        case failed = "No verified reply"
        case blocked = "No verified permission from the filter"
        case uncertain = "Could not confirm the route"
        case skipped = "Skipped"
    }

    struct Link: Equatable {
        let name: String
        let index: UInt32
        let address: IPv4Address
    }

    public struct Report {
        public let title: String
        public let details: String
    }

    static func report(wifi: Result, tunnel: Result, changed: Bool) -> Report {
        let title: String
        let advice: String
        if changed {
            title = "Network changed during the check"
            advice = "Run again when Wi-Fi and the VPN are stable."
        } else if wifi == .blocked || wifi == .uncertain {
            title = "Direct connection could not be verified"
            advice = "The filter or routing policy may have prevented the test."
        } else if wifi == .passed {
            switch tunnel {
            case .passed:
                title = "Both paths reached Cloudflare"
                advice = "If apps still fail, DNS or a specific service may be affected. This test uses an IP address."
            case .partial:
                title = "The VPN reached one site"
                advice = "At least one destination worked. A single failed check cannot establish a VPN outage."
            case .failed:
                title = "Wi-Fi worked, the VPN check failed"
                advice = "The VPN path or server may be stalled. The direct connection worked during this test."
            case .skipped:
                title = "Direct Wi-Fi access works"
                advice = "The VPN was not connected. The kill switch can block other traffic until it connects."
            default:
                title = "Direct Wi-Fi access works"
                advice = "Could not confirm which tunnel handled the other check."
            }
        } else if tunnel == .passed || tunnel == .partial {
            title = tunnel == .passed ? "The VPN works" : "The VPN reached one site"
            advice = "The direct test may be blocked by the network or routing policy."
        } else {
            title = "Internet access could not be confirmed"
            advice = "Check the hotspot, mobile signal and data balance. A blocked test server or captive portal can give the same result."
        }
        return Report(title: title, details: "Direct Wi-Fi: \(wifi.rawValue)\nVPN: \(tunnel.rawValue)\n\n\(advice)\n\nOnly your carrier can confirm remaining data.")
    }

    static func addresses() -> [Link] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let head else { return [] }
        defer { freeifaddrs(head) }
        return sequence(first: head, next: { $0.pointee.ifa_next }).compactMap { ptr in
            let flags = Int32(bitPattern: ptr.pointee.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0,
                  let sa = ptr.pointee.ifa_addr, Int32(sa.pointee.sa_family) == AF_INET else { return nil }
            let name = String(cString: ptr.pointee.ifa_name)
            var ip = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
            let data = Data(bytes: &ip, count: 4)
            guard data[0] != 0, !data.starts(with: [169, 254]), let address = IPv4Address(data) else { return nil }
            let index = if_nametoindex(name)
            return index == 0 ? nil : Link(name: name, index: index, address: address)
        }
    }

    public static func localIssue() -> Report? {
        guard let radio = CWWiFiClient.shared().interface() else {
            return Report(title: "Wi-Fi interface unavailable", details: "macOS did not report a Wi-Fi interface. No traffic sent.")
        }
        guard radio.powerOn() else {
            return Report(title: "Wi-Fi is off", details: "Turn on Wi-Fi and join your network or hotspot. No traffic sent.")
        }
        guard addresses().contains(where: { $0.name == radio.interfaceName }) else {
            return Report(title: "Wi-Fi has no usable IPv4 address", details: "Check that the hotspot is connected and assigning addresses. This check needs IPv4. No traffic sent.")
        }
        return nil
    }

    public nonisolated static let interfaceRequest = Data("io.partout.diagnostics.interface.v1".utf8)

    struct Session: Equatable {
        let name: String
        let index: UInt32
        let id: UUID

        init?(_ data: Data) {
            guard data.count < 80 else { return nil }
            let parts = String(decoding: data, as: UTF8.self).split(separator: ":", omittingEmptySubsequences: false)
            guard parts.count == 3, parts[0].wholeMatch(of: /utun[0-9]+/) != nil,
                  let index = UInt32(parts[1]), index > 0, let id = UUID(uuidString: String(parts[2])) else { return nil }
            self.name = String(parts[0])
            self.index = index
            self.id = id
        }
    }

    struct History {
        private(set) var entries: [(id: UUID, line: String)] = []

        mutating func record(id: UUID, name: String, result: Result, at date: Date = Date()) {
            guard result == .passed || result == .failed || result == .partial else { return }
            entries.removeAll { $0.id == id }
            let count = result == .passed ? 2 : result == .partial ? 1 : 0
            let time = date.formatted(date: .abbreviated, time: .standard)
            entries.insert((id, "\(name)   \(count)/2   \(time)"), at: 0)
            if entries.count > 5 { entries.removeLast() }
        }
    }

    #if !VPNCHECK_CLI
    // Ask the selected tunnel itself. A second VPN such as Tailscale can own
    // another utun and an interface number can be reused after disconnect.
    private static func session(_ coordinator: NetworkProtectionCoordinator, id: UUID) async -> Session? {
        guard let strategy = coordinator.onDemandStrategy, coordinator.checkProfile()?.id == id else { return nil }
        let (stream, reply) = AsyncStream<Data>.makeStream(bufferingPolicy: .bufferingOldest(1))
        let request = Task {
            defer { reply.finish() }
            if let data = try? await strategy.sendMessage(interfaceRequest, to: id) { reply.yield(data) }
        }
        let timeout = Task {
            try? await Task.sleep(for: .seconds(2))
            reply.finish()
        }
        defer { timeout.cancel(); request.cancel() }
        for await data in stream { return Session(data) }
        return nil
    }

    #endif

    static func interface(_ link: Link) async -> NWInterface? {
        let monitor = NWPathMonitor()
        let (stream, reply) = AsyncStream<NWPath>.makeStream(bufferingPolicy: .bufferingOldest(1))
        monitor.pathUpdateHandler = { @Sendable path in reply.yield(path); reply.finish() }
        monitor.start(queue: DispatchQueue(label: "NetworkCheck.Interface"))
        let timeout = Task {
            try? await Task.sleep(for: .seconds(1))
            reply.finish()
        }
        defer { monitor.cancel(); timeout.cancel() }
        for await path in stream {
            return path.availableInterfaces.first { $0.name == link.name && $0.index == Int(link.index) }
        }
        return nil
    }

    static func combined(_ first: Result, _ second: Result) -> Result {
        if first == .passed && second == .passed { return .passed }
        if first == .passed || second == .passed { return .partial }
        if first == .failed && second == .failed { return .failed }
        return .uncertain
    }

    struct Probes {
        let cloudflare: Result
        let google: Result

        var summary: String {
            "Cloudflare: \(cloudflare.rawValue)\nGoogle: \(google.rawValue)\n"
        }
    }

    static func testTunnel(_ link: Link) async -> Probes {
        guard link.name.hasPrefix("utun"), let interface = await interface(link) else {
            return Probes(cloudflare: .uncertain, google: .uncertain)
        }
        async let first = handshake(link: link, interface: interface, port: nil)
        async let second = handshake(link: link, interface: interface, port: nil, google: true)
        return await Probes(cloudflare: first, google: second)
    }

    #if !VPNCHECK_CLI
    static func run(_ coordinator: NetworkProtectionCoordinator, includeDirect: Bool) async -> Report {
        if includeDirect, let issue = localIssue() { return issue }
        let state = coordinator.tunnel
        let enforcement = coordinator.enforcement
        let profile = coordinator.checkProfile()
        let radio = CWWiFiClient.shared().interface()?.interfaceName
        let wifi = addresses().first { $0.name == radio }
        var vpn: Result = state == .connected ? .uncertain : .skipped
        var probes = ""
        var original: Session?
        if state == .connected, let profile, let current = await session(coordinator, id: profile.id),
           let link = addresses().first(where: { $0.name == current.name && $0.index == current.index }) {
            original = current
            let results = await testTunnel(link)
            vpn = combined(results.cloudflare, results.google)
            probes = results.summary
        }
        func stable() -> Bool {
            !Task.isCancelled && coordinator.enforcement == enforcement && coordinator.tunnel == state &&
                !coordinator.isDisablingPacketGuard && coordinator.checkProfile()?.id == profile?.id &&
                addresses().first(where: { $0.name == radio }) == wifi
        }
        var direct = Result.skipped
        if includeDirect, let wifi, stable() {
            let port = UInt16.random(in: 49152...65535)
            switch enforcement {
            case .off: direct = await handshake(link: wifi, interface: nil, port: port)
            case .armed, .lockdown: direct = await guardedCheck(link: wifi, port: port)
            default: direct = .blocked
            }
        }
        if let profile, let original, await session(coordinator, id: profile.id) != original {
            return report(wifi: .skipped, tunnel: .skipped, changed: true)
        }
        guard stable() else { return report(wifi: .skipped, tunnel: .skipped, changed: true) }
        if let profile {
            coordinator.checks.record(id: profile.id, name: profile.name, result: vpn)
        }
        let prior = coordinator.checks.entries.map(\.line).joined(separator: "\n")
        let history = prior.isEmpty ? "" : "\n\nLatest VPN checks this session\n" + prior
        let label = profile.map { $0.name + "\n" } ?? ""
        if includeDirect {
            let result = report(wifi: direct, tunnel: vpn, changed: false)
            return Report(title: result.title, details: label + probes + result.details + history)
        }
        let title: String
        switch vpn {
        case .passed: title = "VPN reached both sites"
        case .partial: title = "VPN reached one of two sites"
        case .failed: title = "Neither site replied through this VPN"
        default: title = "Could not verify the active VPN interface"
        }
        let note = vpn == .passed ? "DNS and individual apps may still fail." :
            "Use Compare VPN and Wi-Fi to check the underlying connection. This result alone cannot confirm a Proton outage."
        return Report(title: title, details: label + probes + note + history)
    }
    #endif
}

// MARK: - Scoped connections

extension NetworkCheck {
    static func guardedCheck(link: Link, port: UInt16) async -> Result {
        #if VPNCHECK_CLI
        let app = "com.crispytoast.Passepartout"
        let team = "U7F9A739R2"
        let group = team + ".group." + app
        #else
        guard let app = Bundle.main.bundleIdentifier, app.wholeMatch(of: /[a-zA-Z0-9.-]+/) != nil,
              let config = Bundle.main.object(forInfoDictionaryKey: "AppConfig") as? [String: Any],
              let group = config["groupId"] as? String, let team = group.split(separator: ".").first,
              team.wholeMatch(of: /[A-Z0-9]{10}/) != nil else { return .blocked }
        #endif
        let connection = NSXPCConnection(machServiceName: group + ".NetworkGuard", options: .privileged)
        connection.setCodeSigningRequirement(
            "anchor apple generic and identifier \"\(app).NetworkGuard\" and certificate leaf[subject.OU] = \"\(team)\""
        )
        return await withPermit(connection: connection, index: link.index, port: port) {
            await handshake(link: link, interface: nil, port: port)
        }
    }

    static func withPermit(connection: NSXPCConnection, index: UInt32, port: UInt16,
                           check: () async -> Result) async -> Result {
        connection.remoteObjectInterface = NSXPCInterface(with: GuardLiveness.self)
        connection.resume()
        defer { connection.invalidate() }
        func ask(begin: Bool) async -> Bool? {
            let (stream, answer) = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingOldest(1))
            let timeout = Task {
                try? await Task.sleep(for: .seconds(1))
                answer.finish()
            }
            defer { timeout.cancel(); answer.finish() }
            let proxy = connection.remoteObjectProxyWithErrorHandler { @Sendable _ in answer.finish() } as AnyObject
            let reply: @Sendable (Bool) -> Void = { answer.yield($0); answer.finish() }
            if begin {
                proxy.beginDirectCheck?(index, port: port, reply: reply)
            } else {
                proxy.checkWasSent?(reply)
            }
            for await value in stream { return value && !Task.isCancelled }
            return nil
        }
        let permission = await ask(begin: true)
        #if VPNCHECK_CLI
        // A disabled filter has no XPC service. Only the CLI's explicit direct
        // mode may try the same single socket under the existing OS rules.
        // A refusal is final. A failed transmission is never retried.
        if permission == nil, !Task.isCancelled {
            return await check() == .passed ? .passed : .uncertain
        }
        #endif
        guard permission == true else { return .blocked }
        let result = await check()
        return await ask(begin: false) == true ? result : .blocked
    }

    static func handshake(link: Link, interface: NWInterface?, port: UInt16?, google: Bool = false) async -> Result {
        let server = google ? "dns.google" : "one.one.one.one"
        let tls = NWProtocolTLS.Options()
        let queue = DispatchQueue(label: "NetworkCheck.TLS")
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_tls_server_name(options, server)
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
        sec_protocol_options_set_verify_block(options, { @Sendable _, trust, complete in
            let chain = sec_trust_copy_ref(trust).takeRetainedValue()
            let policy = SecPolicyCreateSSL(true, server as CFString)
            complete(SecTrustSetNetworkFetchAllowed(chain, false) == errSecSuccess &&
                     SecTrustSetPolicies(chain, policy) == errSecSuccess && SecTrustEvaluateWithError(chain, nil))
        }, queue)
        let params = NWParameters(tls: tls)
        params.preferNoProxies = true
        if let interface {
            guard port == nil, link.name.hasPrefix("utun"), interface.name == link.name,
                  interface.index == Int(link.index) else { return .uncertain }
            params.requiredInterface = interface
            params.requiredLocalEndpoint = .hostPort(host: .ipv4(link.address), port: .any)
        } else {
            guard !google, link.name.hasPrefix("en"), let port, port >= 49152,
                  let bound = NWEndpoint.Port(rawValue: port) else { return .blocked }
            params.requiredInterfaceType = .wifi
            params.requiredLocalEndpoint = .hostPort(host: .ipv4(link.address), port: bound)
        }
        guard addresses().contains(link), !Task.isCancelled else { return .uncertain }
        let ip = IPv4Address(google ? "8.8.8.8" : "1.1.1.1")!
        let connection = NWConnection(host: .ipv4(ip), port: .https, using: params)
        let (stream, result) = AsyncStream<IPv4Address>.makeStream(bufferingPolicy: .bufferingOldest(1))
        connection.stateUpdateHandler = { @Sendable status in
            switch status {
            case .ready:
                if case .hostPort(.ipv4(let address), _) = connection.currentPath?.localEndpoint {
                    result.yield(address)
                }
                result.finish()
            case .failed, .cancelled: result.finish()
            default: break
            }
        }
        let timeout = Task {
            try? await Task.sleep(for: .seconds(5))
            result.finish()
        }
        defer {
            timeout.cancel()
            connection.stateUpdateHandler = nil
            connection.cancel()
        }
        connection.start(queue: queue)
        for await address in stream {
            return address.rawValue == link.address.rawValue && addresses().contains(link) ? .passed : .uncertain
        }
        return .failed
    }
}
#endif

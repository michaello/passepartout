// SPDX-License-Identifier: GPL-3.0

import Foundation
import Network

// Apple TN3158. CoreDevice uses a restricted USB network interface, separate
// from iPhone tethering. Resolve the flag outside the packet callback.
final class USBDeviceLinks: @unchecked Sendable {
    static let shared = USBDeviceLinks()
    private let lock = NSLock()
    private var links: [String: UInt32] = [:]
    private var expiry = ContinuousClock.now

    static func isDirect(_ name: String) -> Bool {
        guard name.utf8.count < IFNAMSIZ else { return false }
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        var request = ifreq()
        _ = withUnsafeMutableBytes(of: &request.ifr_name) {
            strlcpy($0.baseAddress!.assumingMemoryBound(to: CChar.self), name, $0.count)
        }
        // Swift cannot import SIOCGIFDIRECTLINK = _IOWR('i', 222, struct ifreq).
        let query = UInt(0xc00069de) | (UInt(MemoryLayout<ifreq>.size) << 16)
        return ioctl(fd, query, &request) == 0 && request.ifr_ifru.ifru_is_directlink == 1
    }

    func refresh() {
        let now = ContinuousClock.now
        var found: [String: UInt32] = [:]
        var first: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&first) == 0, let first {
            defer { freeifaddrs(first) }
            for item in sequence(first: first, next: { $0.pointee.ifa_next }) {
                guard let addr = item.pointee.ifa_addr, Int32(addr.pointee.sa_family) == AF_LINK else { continue }
                let name = String(cString: item.pointee.ifa_name)
                guard name.hasPrefix("anri"), Self.isDirect(name) else { continue }
                found[name] = if_nametoindex(name)
            }
        }
        update(found, at: now)
    }

    func update(_ found: [String: UInt32], at now: ContinuousClock.Instant) {
        lock.withLock {
            links = found
            expiry = now.advanced(by: .seconds(1))
        }
    }

    func matches(_ name: String, _ index: UInt32) -> Bool {
        index != 0 && lock.withLock { ContinuousClock.now < expiry && links[name] == index }
    }
}

// One user-initiated TLS handshake. The signed XPC client chooses a port
// before connecting. The socket provider must independently identify that
// same process and port. No wildcard, DNS, or general network exception.
final class DirectCheckPermit: @unchecked Sendable {
    static let shared = DirectCheckPermit()
    static let destination = Data([1, 1, 1, 1])
    private struct Request {
        let owner: UUID
        let pid: pid_t
        let generation: String
        let index: UInt32
        let port: UInt16
        let until: ContinuousClock.Instant
        var flow: UUID?
        var local: Data?
        var sent = false
    }

    private let lock = NSLock()
    private var request: Request?

    func begin(owner: UUID, pid: pid_t, generation: String, index: UInt32, port: UInt16,
               now: ContinuousClock.Instant = .now) -> Bool {
        lock.withLock {
            guard pid > 0, !generation.isEmpty, index > 0, port >= 49152 else { return false }
            if let request, request.until > now { return false }
            request = Request(owner: owner, pid: pid, generation: generation, index: index,
                              port: port, until: now.advanced(by: .seconds(8)))
            return true
        }
    }

    func identify(flow: UUID, pid: pid_t?, local: Data, port: UInt16) -> Bool {
        lock.withLock {
            guard let current = request, current.port == port, current.until > .now else { return false }
            guard current.pid == pid, current.flow == nil, local.count == 4,
                  local[0] != 0, local[0] != 127, local[0] < 224 else {
                request = nil
                return false
            }
            request?.flow = flow
            request?.local = local
            return true
        }
    }

    func allows(link: WirelessDeviceLinks.Link, local: Data, port: UInt16,
                outbound: Bool, generation: String, now: ContinuousClock.Instant = .now) -> Bool {
        lock.withLock {
            guard let current = request, current.generation == generation, current.until > now,
                  current.index == link.index, link.name.hasPrefix("en"), current.local == local,
                  current.port == port, current.flow != nil, outbound || current.sent else { return false }
            if outbound { request?.sent = true }
            return true
        }
    }

    func close(flow: UUID) {
        lock.withLock { if request?.flow == flow { request?.local = nil } }
    }

    func wasSent(owner: UUID) -> Bool {
        lock.withLock { request?.owner == owner && request?.sent == true }
    }

    func revoke(owner: UUID) {
        lock.withLock { if request?.owner == owner { request = nil } }
    }
}

/// An interface number can be reused. Scope the binding to the authenticated
/// XPC connection and revoke it as soon as that connection goes away.
final class TunnelBinding: @unchecked Sendable {
    private let lock = NSLock()
    private var current: (owner: UUID, name: String, index: UInt32)?

    func bind(owner: UUID, name: String, index: UInt32) -> Bool {
        guard index != 0, let number = UInt32(name.dropFirst(4)),
              name == "utun\(number)" else { return false }
        lock.withLock { current = (owner, name, index) }
        return true
    }

    func revoke(owner: UUID) {
        lock.withLock { if current?.owner == owner { current = nil } }
    }

    var hasLiveInterface: Bool {
        lock.withLock {
            guard let current else { return false }
            return if_nametoindex(current.name) == current.index
        }
    }

    func matches(name: String, index: UInt32) -> Bool {
        lock.withLock { current?.name == name && current?.index == index }
    }
}

// Each callback reads one complete revision. Serialize reads of the OS source too,
// so overlapping notifications cannot put an older revision back.
final class LiveGuardPolicy: @unchecked Sendable {
    private let lock = NSLock()
    private var value = NetworkGuardPolicy.blockAll

    var current: NetworkGuardPolicy { lock.withLock { value } }

    func reload(_ read: () -> [String: Any]?) {
        lock.withLock {
            let configuration = read()
            let next = NetworkGuardPolicy(configuration: configuration)
            value = next.generation == nil ? .blockAll : next
        }
    }
}

struct NetworkGuardPolicy {
    struct Endpoint {
        let address: Data
        let protocolNumber: UInt8
        let port: UInt16

        init?(address: String, protocolNumber: UInt8, port: UInt16) {
            guard [6, 17].contains(protocolNumber), port != 0,
                  let bytes = IPv4Address(address)?.rawValue ?? IPv6Address(address)?.rawValue else {
                return nil
            }
            self.address = bytes
            self.protocolNumber = protocolNumber
            self.port = port
        }
    }

    let endpoints: [Endpoint]

    private let expiresAt: Date
    private var tailscaleGeneration: String?
    var generation: String? { Date() < expiresAt ? tailscaleGeneration : nil }

    static let blockAll = NetworkGuardPolicy(endpoints: [])

    /// Read only the OS-saved filter configuration. A missing, unknown, expired,
    /// or partially invalid policy grants no endpoint exceptions.
    init(configuration: [String: Any]?, now: Date = Date()) {
        guard let configuration,
              configuration["schemaVersion"] as? Int == 1,
              let expiresAt = configuration["expiresAt"] as? Double,
              expiresAt.isFinite, expiresAt > now.timeIntervalSince1970,
              let entries = configuration["endpointExceptions"] as? [[String: Any]],
              !entries.isEmpty || configuration["lockdown"] as? Bool == true,
              entries.count <= 32 else {
            endpoints = []
            self.expiresAt = .distantPast
            return
        }
        var decoded: [Endpoint] = []
        for entry in entries {
            guard let address = entry["address"] as? String,
                  let number = entry["protocolNumber"] as? Int,
                  let protocolNumber = UInt8(exactly: number),
                  let portNumber = entry["port"] as? Int,
                  let port = UInt16(exactly: portNumber),
                  let endpoint = Endpoint(address: address, protocolNumber: protocolNumber, port: port) else {
                endpoints = []
                self.expiresAt = .distantPast
                return
            }
            decoded.append(endpoint)
        }
        if configuration["tailscale"] as? Bool == true,
           let generation = configuration["generation"] as? String, !generation.isEmpty {
            tailscaleGeneration = generation
        }
        endpoints = decoded
        self.expiresAt = Date(timeIntervalSince1970: expiresAt)
    }

    init(endpoints: [Endpoint]) {
        self.endpoints = endpoints
        expiresAt = .distantFuture
    }

    func allows(_ frame: UnsafeRawBufferPointer, outbound: Bool, name: String,
                index: UInt32, binding: TunnelBinding) -> Bool {
        if name.hasPrefix("anri"), USBDeviceLinks.shared.matches(name, index),
           allowsDeviceIPv6(frame) { return true }
        if name.hasPrefix("utun") {
            guard Date() < expiresAt else { return false }
            if !endpoints.isEmpty && binding.matches(name: name, index: index) { return true }
            guard let generation = tailscaleGeneration else { return false }
            if frame.count >= 40, frame[0] >> 4 == 6, frame[8] == 0xfd, frame[24] == 0xfd,
               allowsIPv6(frame, outbound: outbound, link: .init(name: name, index: index)) { return true }
            return TailscaleFlows.shared.allowsOverlay(frame, outbound: outbound, name: name,
                                                       index: index, generation: generation)
        }
        let link = name.hasPrefix("en") ? WirelessDeviceLinks.Link(name: name, index: index) : nil
        return allows(frame, outbound: outbound, link: link)
    }

    private func allowsDeviceIPv6(_ frame: UnsafeRawBufferPointer) -> Bool {
        // The provider may present an Ethernet frame or the IPv6 packet itself.
        let offset = frame.count >= 54 && word(frame, 12) == 0x86dd ? 14 : 0
        guard frame.count >= offset + 40, frame[offset] >> 4 == 6,
              frame.count >= offset + 40 + Int(word(frame, offset + 4)) else { return false }
        let src = offset + 8, dst = offset + 24
        func local(_ start: Int) -> Bool {
            frame[start] == 0xfe && frame[start + 1] & 0xc0 == 0x80
        }
        return local(src) && (local(dst) || word(frame, dst) == 0xff02)
    }

    func allows(_ frame: UnsafeRawBufferPointer, outbound: Bool, link: WirelessDeviceLinks.Link? = nil) -> Bool {
        guard frame.count >= 14 else { return false }
        var type = word(frame, 12)
        var offset = 14
        for _ in 0..<2 where type == 0x8100 || type == 0x88a8 {
            guard frame.count >= offset + 4 else { return false }
            type = word(frame, offset + 2)
            offset += 4
        }
        if type == 0x0806 {
            // Ethernet/IPv4 ARP request or reply, including Ethernet padding.
            return frame.count >= offset + 28 && frame.count <= offset + 46
                && word(frame, offset) == 1 && word(frame, offset + 2) == 0x0800
                && frame[offset + 4] == 6 && frame[offset + 5] == 4
                && [1, 2].contains(word(frame, offset + 6))
        }
        let bytes = UnsafeRawBufferPointer(rebasing: frame[offset...])
        switch type {
        case 0x0800: return allowsIPv4(bytes, outbound: outbound, link: link)
        case 0x86dd: return allowsIPv6(bytes, outbound: outbound, link: link)
        default: return false
        }
    }

    private func allowsIPv4(_ bytes: UnsafeRawBufferPointer, outbound: Bool, link: WirelessDeviceLinks.Link?) -> Bool {
        guard bytes.count >= 20, bytes[0] >> 4 == 4 else { return false }
        let headerLength = Int(bytes[0] & 15) * 4
        let length = Int(word(bytes, 2))
        guard headerLength == 20, length >= headerLength, bytes.count >= length,
              word(bytes, 6) & 0xbfff == 0 else { return false }
        let packet = UnsafeRawBufferPointer(rebasing: bytes[..<length])
        let transport = UnsafeRawBufferPointer(rebasing: packet[headerLength...])
        let proto = bytes[9]
        guard validTransport(transport, protocolNumber: proto) else { return false }
        if proto == 17 {
            // DHCPv4 client/server only. Broadcast request or local server reply.
            let sourcePort = word(transport, 0)
            let destinationPort = word(transport, 2)
            if outbound && sourcePort == 68 && destinationPort == 67
                && Array(bytes[16..<20]) == [255, 255, 255, 255] { return true }
            if !outbound && sourcePort == 67 && destinationPort == 68 { return true }
        }
        return permitsTransport(bytes, addresses: 12..<20, transport: transport,
                                proto: proto, outbound: outbound, link: link)
    }

    private func allowsIPv6(_ bytes: UnsafeRawBufferPointer, outbound: Bool, link: WirelessDeviceLinks.Link?) -> Bool {
        guard bytes.count >= 40, bytes[0] >> 4 == 6 else { return false }
        let length = 40 + Int(word(bytes, 4))
        guard length > 40, bytes.count >= length else { return false }
        let packet = UnsafeRawBufferPointer(rebasing: bytes[..<length])
        let transport = UnsafeRawBufferPointer(rebasing: packet[40...])
        let proto = bytes[6]
        if proto == 58, link?.name.hasPrefix("utun") != true {
            return allowsNeighborDiscovery(packet, message: transport)
        }
        guard validTransport(transport, protocolNumber: proto) else { return false }
        if proto == 17, transport.count >= 12 {
            // RFC 8415 sections 7.1/7.2: permit direct on-link DHCPv6
            // discovery and replies, not arbitrary UDP using a DHCP port.
            // Global-address server-unicast and relay traffic remain unsupported.
            let source = Array(bytes[8..<24])
            let destination = Array(bytes[24..<40])
            let dhcpMulticast: [UInt8] = [0xff, 0x02] + Array(repeating: 0, count: 11) + [1, 0, 2]
            if outbound, word(transport, 0) == 546, word(transport, 2) == 547,
               isLinkLocal(source), destination == dhcpMulticast || isLinkLocal(destination),
               [1, 3, 4, 5, 6, 8, 9, 11].contains(transport[8]) { return true }
            if !outbound, word(transport, 0) == 547, word(transport, 2) == 546,
               isLinkLocal(source), isLinkLocal(destination),
               [2, 7, 10].contains(transport[8]) { return true }
        }
        return permitsTransport(bytes, addresses: 8..<40, transport: transport,
                                proto: proto, outbound: outbound, link: link)
    }

    private func permitsTransport(_ packet: UnsafeRawBufferPointer, addresses: Range<Int>,
                                  transport: UnsafeRawBufferPointer, proto: UInt8, outbound: Bool,
                                  link: WirelessDeviceLinks.Link?) -> Bool {
        let mid = addresses.lowerBound + addresses.count / 2
        let source = addresses.lowerBound..<mid
        let destination = mid..<addresses.upperBound
        let remote = Data(packet[outbound ? destination : source])
        let port = word(transport, outbound ? 2 : 0)
        let inner = link?.name.hasPrefix("utun") == true
        if !inner, matches(remote, protocolNumber: proto, port: port) { return true }
        guard let generation else { return false }
        let local = Data(packet[outbound ? source : destination])
        let localPort = word(transport, outbound ? 0 : 2)
        if let link, !inner, proto == 6, port == 443, remote == DirectCheckPermit.destination,
           TailscaleFlows.shared.running(generation: generation),
           DirectCheckPermit.shared.allows(link: link, local: local, port: localPort,
                                           outbound: outbound, generation: generation) { return true }
        if let link, WirelessDeviceLinks.shared.allows(link, local: local, localPort: localPort,
                remote: remote, remotePort: port, proto: proto, outbound: outbound,
                hops: packet[addresses.count == 8 ? 8 : 7], transport: transport, generation: generation) {
            return true
        }
        guard !inner, let key = TailscaleFlows.Key(local: local, localPort: localPort,
                                                   remote: remote, remotePort: port, proto: proto) else { return false }
        return TailscaleFlows.shared.allows(key, generation: generation)
    }

    private func allowsNeighborDiscovery(_ packet: UnsafeRawBufferPointer, message: UnsafeRawBufferPointer) -> Bool {
        // RFC 4861 sections 4 and 7.1: NS/NA sources may be assigned global
        // unicast addresses. Requiring link-local for every ND message breaks
        // resolution of a host's global address. RA sources must be link-local.
        let minimumLengths: [UInt8: Int] = [133: 8, 134: 16, 135: 24, 136: 24]
        guard message.count >= 8, packet[7] == 255, message[1] == 0,
              let minimum = minimumLengths[message[0]], message.count >= minimum else { return false }
        let source = Array(packet[8..<24])
        let destination = Array(packet[24..<40])
        let unspecifiedSource = source.allSatisfy { $0 == 0 }
        let allNodes: [UInt8] = [0xff, 0x02] + Array(repeating: 0, count: 13) + [1]
        let allRouters: [UInt8] = [0xff, 0x02] + Array(repeating: 0, count: 13) + [2]
        var optionOffset = minimum
        while optionOffset < message.count {
            guard message.count >= optionOffset + 2 else { return false }
            let optionLength = Int(message[optionOffset + 1]) * 8
            guard optionLength != 0, optionLength <= message.count - optionOffset else { return false }
            // DAD and initial RS must not claim a source link-layer address.
            guard !(unspecifiedSource && message[optionOffset] == 1) else { return false }
            optionOffset += optionLength
        }
        switch message[0] {
        case 133:
            return (unspecifiedSource || isUnicast(source))
                && (destination == allRouters || isLinkLocal(destination))
        case 134:
            return isLinkLocal(source) && (destination == allNodes || isUnicast(destination))
        case 135:
            let target = Array(message[8..<24])
            guard isUnicast(target), unspecifiedSource || isUnicast(source) else { return false }
            let solicitedNode: [UInt8] = [0xff, 0x02] + Array(repeating: 0, count: 9) + [1, 0xff] + target.suffix(3)
            return destination == solicitedNode || (!unspecifiedSource && destination == target)
        case 136:
            guard isUnicast(source), isUnicast(Array(message[8..<24])) else { return false }
            return isUnicast(destination) || (destination == allNodes && message[4] & 0x40 == 0)
        default:
            return false
        }
    }

    private func isLinkLocal(_ address: [UInt8]) -> Bool {
        address[0] == 0xfe && address[1] & 0xc0 == 0x80
    }

    private func isUnicast(_ address: [UInt8]) -> Bool {
        address[0] != 0xff && address.contains(where: { $0 != 0 })
            && address != Array(repeating: 0, count: 15) + [1]
    }

    private func validTransport(_ bytes: UnsafeRawBufferPointer, protocolNumber: UInt8) -> Bool {
        switch protocolNumber {
        case 6:
            guard bytes.count >= 20 else { return false }
            let headerLength = Int(bytes[12] >> 4) * 4
            return headerLength >= 20 && headerLength <= bytes.count
        case 17:
            guard bytes.count >= 8 else { return false }
            return word(bytes, 4) >= 8 && Int(word(bytes, 4)) == bytes.count
        default: return false
        }
    }

    private func matches(_ address: Data, protocolNumber: UInt8, port: UInt16) -> Bool {
        guard Date() < expiresAt else { return false }
        return endpoints.contains { $0.address == address && $0.protocolNumber == protocolNumber && $0.port == port }
    }

    private func word(_ bytes: UnsafeRawBufferPointer, _ offset: Int) -> UInt16 {
        UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }
}

/// The packet API lacks process identity. Combine authenticated flow callbacks
/// with short-lived, independently checked kernel socket ownership.
final class TailscaleFlows: @unchecked Sendable {
    static let shared = TailscaleFlows()
    typealias Instant = ContinuousClock.Instant

    typealias Key = TailscaleSocketSnapshot.Key

    private let lock = NSLock()
    private var active: (owner: UUID, generation: String)?
    typealias DeviceKey = TailscaleSocketSnapshot.DeviceKey
    private enum Grant: Hashable {
        case tailscale(Key)
        case device(DeviceKey)
    }
    private var flows: [UUID: Grant] = [:]
    private var matchedTCP: UInt64 = 0
    private var matchedUDP: UInt64 = 0
    private var matchedOverlay: UInt64 = 0
    private var sockets: (state: TailscaleSocketSnapshot, until: Instant)?

    func update(owner: UUID, sockets snapshot: TailscaleSocketSnapshot?, sampledAt: Instant) {
        lock.withLock {
            guard active?.owner == owner else { return }
            sockets = snapshot.map { ($0, sampledAt.advanced(by: .milliseconds(500))) }
        }
    }

    private func currentSockets(at now: Instant) -> TailscaleSocketSnapshot? {
        guard let sockets, sockets.until > now else { return nil }
        return sockets.state
    }

    func summary() -> String {
        lock.withLock {
            let now = Instant.now
            let live = permits.filter { key, grant in
                if case .tailscale = key { return grant.until > now }
                return false
            }.count
            let snapshot = currentSockets(at: now)
            return "socketProvider=\(active != nil) activeFlows=\(live) kernelTCP=\(snapshot?.tcp.count ?? -1) kernelUDP=\(snapshot?.udpAddresses.count ?? -1) tailscaleTCP=\(matchedTCP) tailscaleUDP=\(matchedUDP) tailnet=\(matchedOverlay)"
        }
    }
    private var permits: [Grant: (id: UUID, until: Instant)] = [:]
    private var overlay: (name: String, index: UInt32, addresses: Set<Data>, until: Instant)?

    func start(owner: UUID, generation: String) {
        lock.withLock {
            active = (owner, generation)
            clear()
        }
    }

    private func clear() {
        sockets = nil
        flows.removeAll()
        permits.removeAll()
        overlay = nil
        matchedTCP = 0
        matchedUDP = 0
        matchedOverlay = 0
    }

    func refreshGeneration(owner: UUID, read: () -> String?) {
        lock.withLock {
            guard active?.owner == owner else { return }
            let generation = read() ?? ""
            guard active?.generation != generation else { return }
            clear()
            active = (owner, generation)
        }
    }

    func stop(owner: UUID) {
        lock.withLock {
            guard active?.owner == owner else { return }
            active = nil
            clear()
        }
    }

    func running(generation: String) -> Bool {
        lock.withLock { active?.generation == generation }
    }

    func record(owner: UUID, id: UUID, key: Key, now: Instant = .now) {
        record(owner: owner, id: id, grant: .tailscale(key), now: now)
    }

    func recordDevice(owner: UUID, id: UUID, key: DeviceKey, now: Instant = .now) {
        record(owner: owner, id: id, grant: .device(key), now: now)
    }

    private func record(owner: UUID, id: UUID, grant key: Grant, now: Instant) {
        lock.withLock {
            guard active?.owner == owner else { return }
            if let old = flows.removeValue(forKey: id) { permits.removeValue(forKey: old) }
            if let old = permits.removeValue(forKey: key) { flows.removeValue(forKey: old.id) }
            if permits.count >= 2048 {
                for (tuple, grant) in permits where grant.until <= now {
                    permits.removeValue(forKey: tuple)
                    flows.removeValue(forKey: grant.id)
                }
            }
            guard permits.count < 2048 else { return }
            flows[id] = key
            permits[key] = (id, now.advanced(by: .seconds(15)))
        }
    }

    func refresh(owner: UUID, id: UUID, now: Instant = .now) {
        lock.withLock {
            guard active?.owner == owner, let key = flows[id], permits[key]?.id == id else { return }
            permits[key] = (id, now.advanced(by: .seconds(15)))
        }
    }

    func remove(owner: UUID, id: UUID) {
        lock.withLock {
            guard active?.owner == owner, let key = flows.removeValue(forKey: id) else { return }
            permits.removeValue(forKey: key)
        }
    }

    func revoke(owner: UUID, matching key: Key) {
        lock.withLock {
            guard active?.owner == owner else { return }
            if sockets?.state.allows(key) == true {
                if key.proto == 6 { sockets?.state.tcp.remove(key) }
                else { sockets?.state.udpAddresses.removeAll() }
            }
            guard let grant = permits.removeValue(forKey: .tailscale(key)) else { return }
            flows.removeValue(forKey: grant.id)
        }
    }

    func revokeDevice(owner: UUID, matching key: DeviceKey) {
        lock.withLock {
            guard active?.owner == owner else { return }
            sockets?.state.devices.remove(key)
            guard let grant = permits.removeValue(forKey: .device(key)) else { return }
            flows.removeValue(forKey: grant.id)
        }
    }

    func allowsDevice(_ key: DeviceKey, generation: String, now: Instant = .now) -> Bool {
        lock.withLock {
            active?.generation == generation && ((permits[.device(key)]?.until ?? now) > now
                || currentSockets(at: now)?.devices.contains(key) == true)
        }
    }

    func allows(_ key: Key, generation: String, now: Instant = .now) -> Bool {
        lock.withLock {
            guard active?.generation == generation,
                  (permits[.tailscale(key)]?.until ?? now) > now || currentSockets(at: now)?.allows(key) == true else { return false }
            if key.proto == 6 { matchedTCP &+= 1 } else { matchedUDP &+= 1 }
            return true
        }
    }

    // Tailnet packets may also be presented on a separate utun. Limit them
    // to the assigned interface addresses and the two Tailscale IP ranges.
    func allowsOverlay(_ packet: UnsafeRawBufferPointer, outbound: Bool, name: String,
                       index: UInt32, generation: String) -> Bool {
        guard index > 0, name.hasPrefix("utun"), let pair = Self.overlayPair(packet, outbound: outbound) else { return false }
        let now = Instant.now
        return lock.withLock {
            guard active?.generation == generation,
                  currentSockets(at: now)?.udpAddresses.isEmpty == false ||
                  permits.contains(where: { key, grant in
                      if case .tailscale = key { return grant.until > now }
                      return false
                  }) else { return false }
            if overlay?.name != name || overlay?.index != index || (overlay?.until ?? now) <= now {
                let addresses = Self.overlayAddresses(name: name, index: index)
                overlay = (name, index, addresses, now.advanced(by: .seconds(2)))
            }
            guard overlay?.addresses.contains(pair.local) == true else { return false }
            matchedOverlay &+= 1
            return true
        }
    }

    private static func inTailnet(_ address: Data) -> Bool {
        if address.count == 4 { return address[0] == 100 && address[1] & 0xc0 == 64 }
        return address.count == 16 && address.starts(with: [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0])
    }

    static func overlayPair(_ bytes: UnsafeRawBufferPointer, outbound: Bool) -> (local: Data, remote: Data)? {
        guard !bytes.isEmpty else { return nil }
        let src: Data, dst: Data
        switch bytes[0] >> 4 {
        case 4:
            guard bytes.count >= 20 else { return nil }
            src = Data(bytes[12..<16])
            dst = Data(bytes[16..<20])
        case 6:
            guard bytes.count >= 40 else { return nil }
            src = Data(bytes[8..<24])
            dst = Data(bytes[24..<40])
        default: return nil
        }
        guard inTailnet(src), inTailnet(dst) else { return nil }
        return outbound ? (src, dst) : (dst, src)
    }

    private static func overlayAddresses(name: String, index: UInt32) -> Set<Data> {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard if_nametoindex(name) == index, getifaddrs(&head) == 0, let head else { return [] }
        defer { freeifaddrs(head) }
        var addresses: Set<Data> = []
        for item in sequence(first: head, next: { $0.pointee.ifa_next }) {
            guard String(cString: item.pointee.ifa_name) == name,
                  let sa = item.pointee.ifa_addr else { continue }
            let address: Data
            switch Int32(sa.pointee.sa_family) {
            case AF_INET:
                var ip = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
                address = Data(bytes: &ip, count: 4)
            case AF_INET6:
                var ip = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
                address = Data(bytes: &ip, count: 16)
            default: continue
            }
            if inTailnet(address) { addresses.insert(address) }
        }
        guard addresses.contains(where: { $0.count == 16 }) else { return [] }
        return addresses
    }
}

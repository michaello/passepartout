// SPDX-License-Identifier: GPL-3.0

import Foundation

// Only the named physical link can carry discovery. The inner CoreDevice
// tunnel can carry attributed peer traffic, never discovery or Internet IPs.
final class WirelessDeviceLinks: @unchecked Sendable {
    typealias Key = TailscaleSocketSnapshot.DeviceKey
    static let shared = WirelessDeviceLinks()

    struct Link: Hashable {
        let name: String
        let index: UInt32
    }

    struct Address {
        let ip: Data
        let mask: Data

        func contains(_ peer: Data) -> Bool {
            guard peer != ip, peer.count == ip.count, mask.count == ip.count,
                  Key.isPrivate(peer), Key.isPrivate(ip) else { return false }
            if ip.count == 16 { return peer.prefix(8) == ip.prefix(8) }
            guard mask[0] == 255, mask[1] == 255 else { return false }
            var host: UInt8 = 0, inverse: UInt8 = 0
            for i in 0..<4 {
                guard (ip[i] ^ peer[i]) & mask[i] == 0 else { return false }
                host |= peer[i] & ~mask[i]
                inverse |= ~peer[i] & ~mask[i]
            }
            return host != 0 && inverse != 0
        }
    }

    private let lock = NSLock()
    private var links = [Link: [Address]]()
    private var expiry = ContinuousClock.now

    func refresh() {
        let now = ContinuousClock.now
        var found = [Link: [Address]]()
        var head: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&head) == 0, let head {
            defer { freeifaddrs(head) }
            for item in sequence(first: head, next: { $0.pointee.ifa_next }) {
                let flags = Int32(bitPattern: item.pointee.ifa_flags)
                guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0, flags & IFF_LOOPBACK == 0,
                      let sa = item.pointee.ifa_addr, let mask = item.pointee.ifa_netmask else { continue }
                let name = String(cString: item.pointee.ifa_name)
                let tunnel = name.hasPrefix("utun") && flags & IFF_POINTOPOINT != 0
                guard tunnel || (name.hasPrefix("en") && flags & IFF_POINTOPOINT == 0 &&
                    flags & IFF_MULTICAST != 0) else { continue }
                let address: Address
                switch Int32(sa.pointee.sa_family) {
                case AF_INET where !tunnel:
                    var ip = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
                    var net = UnsafeRawPointer(mask).assumingMemoryBound(to: sockaddr_in.self).pointee.sin_addr
                    address = Address(ip: Data(bytes: &ip, count: 4), mask: Data(bytes: &net, count: 4))
                case AF_INET6:
                    var ip = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in6.self).pointee.sin6_addr
                    let local = Key.normalized(Data(bytes: &ip, count: 16))
                    guard !tunnel || local.first == 0xfd else { continue }
                    address = Address(ip: local, mask: Data(repeating: 0xff, count: 8) + Data(count: 8))
                default: continue
                }
                guard Key.isPrivate(address.ip) else { continue }
                let index = if_nametoindex(name)
                if index != 0 { found[Link(name: name, index: index), default: []].append(address) }
            }
        }
        update(found, at: now)
    }

    func update(_ found: [Link: [Address]], at now: ContinuousClock.Instant) {
        lock.withLock {
            links = found
            expiry = now.advanced(by: .seconds(1))
        }
    }

    func allows(_ link: Link, local: Data, localPort: UInt16, remote: Data, remotePort: UInt16,
                proto: UInt8, outbound: Bool, hops: UInt8, transport: UnsafeRawBufferPointer,
                generation: String) -> Bool {
        let discovery = proto == 17 && localPort == 5353 && remotePort == 5353
        guard discovery || remotePort >= 49152, link.index > 0,
              let addresses = lock.withLock({ ContinuousClock.now < expiry ? links[link] : nil }) else { return false }
        if discovery {
            guard link.name.hasPrefix("en"), hops == 255, transport.count >= 20,
                  TailscaleFlows.shared.running(generation: generation) else { return false }
            let group = local.count == 4 ? Data([224, 0, 0, 251]) : Data([255, 2]) + Data(count: 13) + Data([251])
            if outbound {
                return remote == group && addresses.contains { $0.ip == local }
                    && Self.deviceQuery(UnsafeRawBufferPointer(rebasing: transport[8...]))
            }
            return transport[10] & 0xf8 == 0x80 && (transport[14] != 0 || transport[15] != 0)
                && addresses.contains { (local == group || local == $0.ip) && $0.contains(remote) }
        }
        guard let key = Key(local: local, localPort: localPort, remote: remote, remotePort: remotePort, proto: proto),
              addresses.contains(where: { $0.ip == key.local && $0.contains(key.remote) }) else { return false }
        return TailscaleFlows.shared.allowsDevice(key, generation: generation)
    }

    private static let services: Set<String> = [
        "_apple-mobdev", "_apple-mobdev2", "_apple-pairable", "_remoted", "_remotepairing",
        "_remotepairing-manual-pairing", "_remotepairing-pairable-host", "_rp-tunnel"
    ]

    // Bonjour can batch questions and compress shared suffixes. Match the
    // question labels only. Never persist names, answers or packet contents.
    static func deviceQuery(_ dns: UnsafeRawBufferPointer) -> Bool {
        guard dns.count >= 12, dns[0] == 0, dns[1] == 0, dns[2] & 0xf8 == 0,
              dns[4] == 0, (1...64).contains(dns[5]) else { return false }
        var next = 12
        var found = false
        for _ in 0..<dns[5] {
            var cursor = next, resume: Int?
            var labels = [String]()
            var steps = 0
            while true {
                guard cursor < dns.count, steps < 32 else { return false }
                steps += 1
                let length = Int(dns[cursor])
                cursor += 1
                if length == 0 { break }
                if length & 0xc0 == 0xc0 {
                    guard cursor < dns.count else { return false }
                    let target = (length & 63) * 256 + Int(dns[cursor])
                    guard target >= 12, target < cursor - 1 else { return false }
                    if resume == nil { resume = cursor + 1 }
                    cursor = target
                } else {
                    guard length <= 63, cursor + length <= dns.count else { return false }
                    labels.append(String(decoding: dns[cursor..<(cursor + length)], as: UTF8.self).lowercased())
                    cursor += length
                }
            }
            next = resume ?? cursor
            guard next + 4 <= dns.count else { return false }
            let n = labels.count
            if (3...5).contains(n), labels[n-1] == "local", ["_tcp", "_udp"].contains(labels[n-2]),
               services.contains(labels[n-3]), dns[next] == 0, [12, 16, 33, 255].contains(dns[next+1]),
               dns[next+2] & 0x7f == 0, dns[next+3] == 1 { found = true }
            next += 4
        }
        return found
    }
}

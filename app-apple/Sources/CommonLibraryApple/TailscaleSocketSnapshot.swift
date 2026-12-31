// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
import Foundation
import LightweightCodeRequirements
@preconcurrency import Security

// The packet filter sees a TCP SYN before the socket callback necessarily has
// the local address and port. Established sockets can precede the filter too.
// Use the kernel's current ownership records, independent of callback ordering.
struct TailscaleSocketSnapshot: Sendable {
    var tcp = Set<Key>()
    var udpAddresses = Set<Data>()
    var tailnetPresent = false
    var devices = Set<DeviceKey>()
    var ready: Bool { !tcp.isEmpty && !udpAddresses.isEmpty }

    func allows(_ key: Key) -> Bool {
        if key.proto == 6 { return tcp.contains(key) }
        return key.proto == 17 && key.localPort == 41641 && key.remotePort >= 1024
            && udpAddresses.contains(key.local)
    }

    static func capture(includingDevices: Bool = false) -> Self? {
        guard let links = interfaces(),
              let udp = readTable(tcp: false, includingDevices: includingDevices) else { return nil }
        var result = Self(tailnetPresent: links.tailnet)
        let bindings = udp.filter { $0.localPort == 41641 }
        // Tailscale uses exclusive IPv4 and IPv6 wildcard UDP sockets on
        // these Macs. A sharing option, ambiguous owner or other binding
        // on this port invalidates the port exception.
        let pid = bindings.first?.pid ?? -1
        let hasRelay = pid > 0 && bindings.allSatisfy { $0.pid == pid && $0.exclusiveWildcard }
            && Set(bindings.map { $0.local.count }).count == bindings.count && verified(pid: pid)
        guard hasRelay || includingDevices else { return result }
        let tcp = readTable(tcp: true, owner: hasRelay ? pid : -1, includingDevices: includingDevices)
        // Device connections can predate the filter or still be waiting for
        // a SYN. Check them independently of whether Tailscale is running.
        if includingDevices {
            var verifiedOwners = [Int32: Bool]()
            for (rows, proto) in [(udp, UInt8(17)), (tcp ?? [], UInt8(6))] {
                for socket in rows where socket.pid > 0 {
                    guard let key = DeviceKey(local: socket.local, localPort: socket.localPort,
                                              remote: socket.remote, remotePort: socket.remotePort,
                                              proto: proto) else { continue }
                    if verifiedOwners[socket.pid] == nil {
                        verifiedOwners[socket.pid] = matches([kSecGuestAttributePid as String: socket.pid] as CFDictionary,
                                                             against: deviceRequirement)
                    }
                    if verifiedOwners[socket.pid] == true { result.devices.insert(key) }
                }
            }
        }
        guard hasRelay else { return result }
        guard let tcp else { return includingDevices ? result : nil }
        result.udpAddresses = links.local.filter { address in
            bindings.contains { $0.local.count == address.count }
        }
        for socket in tcp where socket.pid == pid {
            if let key = Key(local: socket.local, localPort: socket.localPort,
                             remote: socket.remote, remotePort: socket.remotePort, proto: 6) {
                result.tcp.insert(key)
            }
        }
        return result
    }

    static func preflight() -> Bool {
        guard let links = interfaces() else { return false }
        // An offline tailnet can retain its utun but have no connected relay.
        // This only permits arming. Packet exceptions still require live ownership.
        if !links.tailnet || !links.hasUplink { return true }
        return capture()?.ready == true
    }

    static func isUplinkAddress(_ address: Data) -> Bool {
        guard address.contains(where: { $0 != 0 }) else { return false }
        if address.count == 4 { return !address.starts(with: [169, 254]) }
        // AWDL and other peer interfaces keep link-local IPv6 even with Wi-Fi off.
        return address.count != 16 || address.first != 0xfe || address[address.startIndex + 1] & 0xc0 != 0x80
    }

    struct Socket: Sendable {
        let pid: Int32
        let local: Data
        let localPort: UInt16
        let remote: Data
        let remotePort: UInt16
        let options: UInt32

        var exclusiveWildcard: Bool {
            options & UInt32(SO_REUSEADDR | SO_REUSEPORT) == 0 && remotePort == 0 &&
                !local.contains(where: { $0 != 0 }) && !remote.contains(where: { $0 != 0 })
        }
    }

    // Darwin's pcblist_n is a version-specific XNU interface. Only decode the
    // checked 64-bit layouts. Unknown, truncated and inconsistent tables
    // confer no permission. Never retain unrelated socket addresses.
    private static func readTable(tcp: Bool, owner: Int32? = nil, includingDevices: Bool = false) -> [Socket]? {
        let name = tcp ? "net.inet.tcp.pcblist_n" : "net.inet.udp.pcblist_n"
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0, size <= 16_777_216 else { return nil }
        size += 16_384
        var data = Data(count: size)
        guard data.withUnsafeMutableBytes({ bytes in
            sysctlbyname(name, bytes.baseAddress, &size, nil, 0)
        }) == 0, size <= data.count else { return nil }
        return data.withUnsafeBytes { decode(UnsafeRawBufferPointer(rebasing: $0[..<size]), tcp: tcp, owner: owner, includingDevices: includingDevices) }
    }

    static func decode(_ bytes: UnsafeRawBufferPointer, tcp: Bool, owner pid: Int32? = nil, includingDevices: Bool = false) -> [Socket]? {
        func value(_ offset: Int) -> UInt32 { bytes.loadUnaligned(fromByteOffset: offset, as: UInt32.self) }
        func port(_ offset: Int) -> UInt16 { UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1]) }
        let header = 24
        guard bytes.count >= header, value(0) == header else { return nil }
        if bytes.count == header { return value(4) == 0 ? [] : nil }
        var offset = header
        var rows = [Socket]()
        let end = bytes.count - header
        guard end >= header, value(end) == header else { return nil }
        while offset < end {
            let address = offset
            // Each xinpcb_n must be followed by its own xsocket_n.
            guard end - offset >= 208, value(address) == 104, value(address + 4) == 16 else { return nil }
            let socket = address + 104
            guard value(socket) == 104, value(socket + 4) == 1,
                  value(address + 8) == value(socket + 28),
                  value(address + 12) == value(socket + 32) else { return nil }
            offset += 208
            for kind: UInt32 in (tcp ? [2, 4, 8, 32] : [2, 4, 8]) {
                guard end - offset >= 8, value(offset + 4) == kind else { return nil }
                let count = Int(value(offset))
                guard count >= 8, count <= end - offset else { return nil }
                offset += (count + 7) & ~7
            }
            let localPort = port(address + 18), remotePort = port(address + 16)
            let tailscale = tcp ? (remotePort == 443 || remotePort == 80) : localPort == 41641
            guard tailscale || (includingDevices && remotePort >= 49152 && localPort >= 1024) else { continue }
            let owner = Int32(bitPattern: value(socket + 68))
            if tcp, tailscale, let pid, owner != pid { continue }
            let family = value(socket + 40)
            guard value(socket + 36) == (tcp ? IPPROTO_TCP : IPPROTO_UDP),
                  family == AF_INET || family == AF_INET6 else {
                // An unknown TCP record cannot authorize a tuple. For UDP it
                // could share the wildcard port, so reject the entire set.
                if tcp || !tailscale { continue }
                return nil
            }
            let length = family == AF_INET ? 4 : 16
            let delegated = Int32(bitPattern: value(socket + 72))
            let remote = Data(bytes[(address + 64 - length)..<(address + 64)])
            guard tailscale || DeviceKey.isPrivate(remote) else { continue }
            rows.append(Socket(pid: delegated == 0 || delegated == owner ? owner : -1,
                               local: Data(bytes[(address + 80 - length)..<(address + 80)]),
                               localPort: localPort,
                               remote: remote,
                               remotePort: remotePort, options: value(socket + 20)))
        }
        return offset == end ? rows : nil
    }

    private static func interfaces() -> (local: Set<Data>, tailnet: Bool, hasUplink: Bool)? {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let head else { return nil }
        defer { freeifaddrs(head) }
        var local = Set<Data>()
        var tailnet = false
        var hasUplink = false
        for entry in sequence(first: head, next: { $0.pointee.ifa_next }) {
            let flags = Int32(bitPattern: entry.pointee.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0, let sa = entry.pointee.ifa_addr else { continue }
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
            if String(cString: entry.pointee.ifa_name).hasPrefix("utun") {
                if address.starts(with: [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0]) { tailnet = true }
            } else {
                if !hasUplink { hasUplink = isUplinkAddress(address) }
                if flags & IFF_POINTOPOINT == 0 { local.insert(address) }
            }
        }
        return (local, tailnet, hasUplink)
    }

    private static func verified(pid: Int32) -> Bool {
        matches([kSecGuestAttributePid as String: pid] as CFDictionary)
    }

    static func verified(token: Data?) -> Bool {
        guard let token, token.count == MemoryLayout<audit_token_t>.size else { return false }
        return matches([kSecGuestAttributeAudit as String: token] as CFDictionary)
    }

    private static func matches(_ attributes: CFDictionary, against requirement: SecRequirement? = requirement) -> Bool {
        var code: SecCode?
        guard let requirement, SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess,
              let code else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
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

    private static let deviceServices = [
        "com.apple.remoted", "com.apple.usbmuxd", "com.apple.CoreDevice.remotepairingd",
        "com.apple.CoreDevice.CoreDeviceService"
    ]
    static let deviceRequirementText = "anchor apple and (" +
        deviceServices.map { "identifier \"\($0)\"" }.joined(separator: " or ") + ")"

    @available(macOS 14.4, *)
    static let deviceProcessRequirement = try? ProcessCodeRequirement.allOf {
        ValidationCategory(.platform)
        SigningIdentifier.in(deviceServices)
    }

    private static let deviceRequirement: SecRequirement? = {
        var value: SecRequirement?
        guard SecRequirementCreateWithString(deviceRequirementText as CFString, [], &value) == errSecSuccess else { return nil }
        return value
    }()

    static func verifiedDevice(token: Data?) -> Bool {
        guard let token, token.count == MemoryLayout<audit_token_t>.size else { return false }
        // Looking up a protected daemon by PID can fail in the app sandbox.
        // Check the kernel-provided flow token directly, including PID version.
        if #available(macOS 14.4, *), let requirement = deviceProcessRequirement,
           let task = SecTaskCreateWithAuditToken(nil, token.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }),
           (try? SecTaskValidateForRequirement(task: task, requirement: requirement)) == true { return true }
        return matches([kSecGuestAttributeAudit as String: token] as CFDictionary, against: deviceRequirement)
    }

    struct DeviceKey: Hashable, Sendable {
        let local: Data
        let localPort: UInt16
        let remote: Data
        let remotePort: UInt16
        let proto: UInt8

        static func isPrivate(_ ip: Data) -> Bool {
            if ip.count == 4 {
                return ip[0] == 10 || ip.starts(with: [192, 168]) || ip.starts(with: [169, 254])
                    || (ip[0] == 172 && ip[1] & 0xf0 == 16)
            }
            return ip.count == 16 && (ip.starts(with: [0xfe, 0x80]) ||
                (ip[0] == 0xfd && !ip.starts(with: [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0])))
        }

        static func normalized(_ ip: Data) -> Data {
            // Darwin embeds the interface scope in some link-local addresses.
            guard ip.count == 16, ip.starts(with: [0xfe, 0x80]) else { return ip }
            var result = ip
            result[2] = 0
            result[3] = 0
            return result
        }

        init?(local: Data, localPort: UInt16, remote: Data, remotePort: UInt16, proto: UInt8) {
            guard remotePort >= 49152, localPort >= 1024, proto == 6 || proto == 17,
                  local.count == remote.count, Self.isPrivate(local), Self.isPrivate(remote) else { return nil }
            self.local = Self.normalized(local)
            self.remote = Self.normalized(remote)
            self.localPort = localPort
            self.remotePort = remotePort
            self.proto = proto
        }
    }

    struct Key: Hashable, Sendable {
        let local: Data
        let localPort: UInt16
        let remote: Data
        let remotePort: UInt16
        let proto: UInt8

        init?(local: Data, localPort: UInt16, remote: Data, remotePort: UInt16, proto: UInt8) {
            guard [4, 16].contains(local.count), local.count == remote.count,
                  local.contains(where: { $0 != 0 }), remote.contains(where: { $0 != 0 }),
                  localPort != 0, remotePort != 0,
                  (proto == 6 && [80, 443].contains(remotePort)) ||
                  (proto == 17 && (localPort == 41641 || remotePort == 3478)) else { return nil }
            self.local = local
            self.localPort = localPort
            self.remote = remote
            self.remotePort = remotePort
            self.proto = proto
        }
    }
}
#endif

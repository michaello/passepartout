// SPDX-License-Identifier: GPL-3.0

import Foundation
import Network

// Standalone deterministic packet tests. These do not activate a host filter or
// establish any boot, crash, update, or physical-network leakage guarantee.
var checks = 0
@MainActor
func check(_ condition: @autoclosure () -> Bool, _ message: String) {
    precondition(condition(), message)
    checks += 1
}
func allows(_ policy: NetworkGuardPolicy, _ bytes: [UInt8], outbound: Bool = true) -> Bool {
    bytes.withUnsafeBytes { policy.allows($0, outbound: outbound) }
}
func writeWord(_ bytes: inout [UInt8], _ offset: Int, _ value: Int) {
    bytes[offset] = UInt8(value >> 8)
    bytes[offset + 1] = UInt8(value & 255)
}
func ethernet(_ payload: [UInt8], type: Int) -> [UInt8] {
    var header = Array(repeating: UInt8(0), count: 14)
    writeWord(&header, 12, type)
    return header + payload
}
func transport(proto: UInt8, source: Int = 50000, destination: Int = 1194) -> [UInt8] {
    var bytes = Array(repeating: UInt8(0), count: proto == 6 ? 20 : 8)
    writeWord(&bytes, 0, source)
    writeWord(&bytes, 2, destination)
    if proto == 6 { bytes[12] = 0x50 } else { writeWord(&bytes, 4, bytes.count) }
    return bytes
}
func ipv4(proto: UInt8 = 17, destination: String = "198.51.100.4", source: String = "192.0.2.2", sourcePort: Int = 50000, destinationPort: Int = 1194) -> [UInt8] {
    let body = transport(proto: proto, source: sourcePort, destination: destinationPort)
    var bytes = Array(repeating: UInt8(0), count: 20)
    bytes[0] = 0x45
    bytes[9] = proto
    writeWord(&bytes, 2, bytes.count + body.count)
    bytes.replaceSubrange(12..<16, with: IPv4Address(source)!.rawValue)
    bytes.replaceSubrange(16..<20, with: IPv4Address(destination)!.rawValue)
    return ethernet(bytes + body, type: 0x0800)
}
func ipv6(proto: UInt8 = 17, destination: String = "2001:db8::4", source: String = "2001:db8::2", body: [UInt8]? = nil) -> [UInt8] {
    let body = body ?? transport(proto: proto)
    var bytes = Array(repeating: UInt8(0), count: 40)
    bytes[0] = 0x60
    bytes[6] = proto
    bytes[7] = 255
    writeWord(&bytes, 4, body.count)
    bytes.replaceSubrange(8..<24, with: IPv6Address(source)!.rawValue)
    bytes.replaceSubrange(24..<40, with: IPv6Address(destination)!.rawValue)
    return ethernet(bytes + body, type: 0x86dd)
}

let endpoint = NetworkGuardPolicy.Endpoint(address: "198.51.100.4", protocolNumber: 17, port: 1194)!
let policy = NetworkGuardPolicy(endpoints: [endpoint])
let packet = ipv4()
check(allows(policy, packet), "Exact endpoint must be allowed")
check(!allows(.blockAll, packet), "Missing policy must not allow an endpoint")
check(!allows(policy, ipv4(destination: "198.51.100.5")), "Adjacent address must be blocked")
check(!allows(policy, ipv4(destinationPort: 443)), "Other port must be blocked")
check(!allows(policy, ipv4(proto: 6)), "Other transport must be blocked")
check(!allows(policy, ipv4(destination: "8.8.8.8", destinationPort: 53)), "Direct DNS must be blocked")
check(allows(policy, ipv4(destination: "192.0.2.2", source: "198.51.100.4", sourcePort: 1194, destinationPort: 50000), outbound: false), "Endpoint response must be allowed")
check(!allows(policy, ipv4(destination: "192.0.2.2", source: "198.51.100.5", sourcePort: 1194, destinationPort: 50000), outbound: false), "Other source response must be blocked")
for length in 0..<packet.count {
    check(!allows(policy, Array(packet.prefix(length))), "Truncated endpoint packet must be blocked")
}
var invalid = packet
invalid[20] = 0x20
check(!allows(policy, invalid), "First fragment must be blocked")
invalid = packet
invalid[20] = 0x80
check(!allows(policy, invalid), "Reserved fragmentation flag must be blocked")
invalid = packet
invalid[21] = 1
check(!allows(policy, invalid), "Later fragment must be blocked")
invalid = packet
invalid[14] = 0x44
check(!allows(policy, invalid), "Invalid IPv4 header length must be blocked")
invalid = packet
invalid[39] = 9
check(!allows(policy, invalid), "Truncated UDP payload must be blocked")
check(!allows(policy, Array(packet.dropFirst(14))), "Raw IP must not be mistaken for Ethernet")
var vlan = Array(packet.prefix(12)) + [UInt8(0x81), 0, 0, 1] + Array(packet.dropFirst(12))
check(allows(policy, vlan), "VLAN endpoint must be parsed")
vlan.insert(contentsOf: [0x88, 0xa8, 0, 2], at: 12)
check(allows(policy, vlan), "Double VLAN endpoint must be parsed")
vlan.insert(contentsOf: [0x81, 0, 0, 3], at: 12)
check(!allows(policy, vlan), "Unknown deeper encapsulation must be blocked")

let tcp = NetworkGuardPolicy(endpoints: [NetworkGuardPolicy.Endpoint(address: "198.51.100.4", protocolNumber: 6, port: 1194)!])
check(allows(tcp, ipv4(proto: 6)), "Exact TCP endpoint must be allowed")
invalid = ipv4(proto: 6)
invalid[46] = 0xf0
check(!allows(tcp, invalid), "Truncated TCP options must be blocked")
let v6 = NetworkGuardPolicy(endpoints: [NetworkGuardPolicy.Endpoint(address: "2001:db8::4", protocolNumber: 17, port: 1194)!])
check(allows(v6, ipv6()), "Exact IPv6 endpoint must be allowed")
check(!allows(v6, ipv6(destination: "2001:db8::5")), "Other IPv6 destination must be blocked")
invalid = ipv6()
invalid[20] = 44
check(!allows(v6, invalid), "IPv6 fragments must be blocked")
invalid[20] = 0
check(!allows(v6, invalid), "Unknown IPv6 extension headers must be blocked")

let now = Date().timeIntervalSince1970
let good: [String: Any] = ["schemaVersion": 1, "expiresAt": now + 60, "endpointExceptions": [["address": "198.51.100.4", "protocolNumber": 17, "port": 1194]]]
let live = LiveGuardPolicy()
var revision = good
revision["tailscale"] = true
revision["generation"] = "A"
live.reload { revision }
check(allows(live.current, packet), "First revision should allow A")
revision["generation"] = "B"
revision["endpointExceptions"] = [["address": "198.51.100.5", "protocolNumber": 17, "port": 1194]]
live.reload { revision }
check(!allows(live.current, packet) && live.current.generation == "B", "Revoke A without restarting")
check(allows(live.current, ipv4(destination: "198.51.100.5")), "Allow B immediately")
revision["generation"] = "lockdown"
revision["lockdown"] = true
revision["endpointExceptions"] = []
live.reload { revision }
check(live.current.endpoints.isEmpty, "Enter lockdown")
revision = good
revision["tailscale"] = true
revision["generation"] = "renewed"
revision["expiresAt"] = now + 86400
live.reload { revision }
check(allows(live.current, packet) && live.current.generation == "renewed", "Leave lockdown")
revision["expiresAt"] = now - 1
live.reload { revision }
check(!allows(live.current, packet) && live.current.generation == nil, "Fail closed on expired update")
live.reload { nil }
check(live.current.generation == nil, "Reject missing policy")
check(allows(NetworkGuardPolicy(configuration: good), packet), "Valid saved policy must load")
check(!allows(NetworkGuardPolicy(configuration: nil), packet), "Missing saved policy must block")
for field in ["schemaVersion", "expiresAt", "endpointExceptions"] {
    var missing = good
    missing.removeValue(forKey: field)
    check(!allows(NetworkGuardPolicy(configuration: missing), packet), "Incomplete policy must block")
}
var stale = good
stale["expiresAt"] = now - 1
check(!allows(NetworkGuardPolicy(configuration: stale), packet), "Expired policy must block")
stale = good
stale["schemaVersion"] = 2
check(!allows(NetworkGuardPolicy(configuration: stale), packet), "Unknown schema must block")
var partial = good
partial["endpointExceptions"] = [["address": "198.51.100.4", "protocolNumber": 17, "port": 1194], ["address": "vpn.example.com", "protocolNumber": 17, "port": 1194]]
check(!allows(NetworkGuardPolicy(configuration: partial), packet), "Partially invalid policy must block atomically")
check(NetworkGuardPolicy.Endpoint(address: "vpn.example.com", protocolNumber: 17, port: 1194) == nil, "Hostname endpoint must be rejected")
check(NetworkGuardPolicy.Endpoint(address: "198.51.100.4", protocolNumber: 1, port: 1194) == nil, "Unsupported endpoint transport must be rejected")
check(NetworkGuardPolicy.Endpoint(address: "198.51.100.4", protocolNumber: 17, port: 0) == nil, "Zero port must be rejected")

check(allows(.blockAll, ipv4(destination: "255.255.255.255", source: "0.0.0.0", sourcePort: 68, destinationPort: 67)), "DHCP broadcast must be allowed")
check(!allows(.blockAll, ipv4(destination: "198.51.100.4", sourcePort: 68, destinationPort: 67)), "DHCP port is not a general endpoint exception")
var nd = Array(repeating: UInt8(0), count: 24)
nd[0] = 135
nd.replaceSubrange(8..<24, with: IPv6Address("2001:db8::1")!.rawValue)
check(allows(.blockAll, ipv6(proto: 58, destination: "ff02::1:ff00:1", source: "fe80::2", body: nd)), "Link-local neighbor solicitation must be allowed")
check(!allows(.blockAll, ipv6(proto: 58, destination: "2001:db8::9", source: "fe80::2", body: nd)), "NS destination must match its target")
invalid = ipv6(proto: 58, destination: "ff02::1:ff00:1", source: "fe80::2", body: nd)
invalid[21] = 254
check(!allows(.blockAll, invalid), "Forwarded neighbor discovery must be blocked")
check(allows(.blockAll, ipv6(proto: 58, destination: "ff02::1:ff00:1", source: "2001:db8::2", body: nd)), "NS may use an assigned global source")
check(allows(.blockAll, ipv6(proto: 58, destination: "2001:db8::1", source: "2001:db8::2", body: nd)), "Unicast neighbor reachability probes must be allowed")
check(allows(.blockAll, ipv6(proto: 58, destination: "ff02::1:ff00:1", source: "::", body: nd)), "DAD must be allowed for the solicited-node group")
check(!allows(.blockAll, ipv6(proto: 58, destination: "2001:db8::1", source: "::", body: nd)), "DAD must not use unicast destination")
check(!allows(.blockAll, ipv6(proto: 58, destination: "ff02::1:ff00:2", source: "::", body: nd)), "DAD must use the target's solicited-node group")
var malformedND = nd + [1, 1, 0, 0, 0, 0, 0, 0]
check(!allows(.blockAll, ipv6(proto: 58, destination: "ff02::1:ff00:1", source: "::", body: malformedND)), "DAD must not claim a source link-layer address")
malformedND = nd + [1, 0]
check(!allows(.blockAll, ipv6(proto: 58, destination: "ff02::1:ff00:1", source: "fe80::2", body: malformedND)), "Zero-length ND option must be blocked")
malformedND = nd + [1, 2, 0, 0, 0, 0, 0, 0]
check(!allows(.blockAll, ipv6(proto: 58, destination: "ff02::1:ff00:1", source: "fe80::2", body: malformedND)), "Truncated ND option must be blocked")
malformedND = nd
malformedND.replaceSubrange(8..<24, with: IPv6Address("ff02::1")!.rawValue)
check(!allows(.blockAll, ipv6(proto: 58, destination: "ff02::1", source: "fe80::2", body: malformedND)), "Multicast ND target must be blocked")
var na = nd
na[0] = 136
na[4] = 0x60
check(allows(.blockAll, ipv6(proto: 58, destination: "fe80::2", source: "2001:db8::1", body: na)), "NA must allow an assigned global source")
check(allows(.blockAll, ipv6(proto: 58, destination: "2001:db8::2", source: "2001:db8::1", body: na), outbound: false), "NA may be delivered to a global address on this link")
check(!allows(.blockAll, ipv6(proto: 58, destination: "ff02::1", source: "2001:db8::1", body: na)), "Solicited NA must not use a multicast destination")
na[4] = 0x20
check(allows(.blockAll, ipv6(proto: 58, destination: "ff02::1", source: "2001:db8::1", body: na)), "Unsolicited NA to all-nodes must be allowed")
check(!allows(.blockAll, ipv6(proto: 58, destination: "ff02::2", source: "2001:db8::1", body: na)), "NA must not use an unrelated multicast destination")
check(!allows(.blockAll, ipv6(proto: 58, destination: "ff02::1", source: "::", body: na)), "NA must not have an unspecified source")
var rs = Array(repeating: UInt8(0), count: 8)
rs[0] = 133
check(allows(.blockAll, ipv6(proto: 58, destination: "ff02::2", source: "::", body: rs)), "Initial RS must be allowed")
check(!allows(.blockAll, ipv6(proto: 58, destination: "2001:db8::2", source: "::", body: rs)), "RS must not permit arbitrary global traffic")
var ra = Array(repeating: UInt8(0), count: 16)
ra[0] = 134
check(allows(.blockAll, ipv6(proto: 58, destination: "2001:db8::2", source: "fe80::1", body: ra), outbound: false), "Router may answer a global-source RS with a unicast RA")
check(!allows(.blockAll, ipv6(proto: 58, destination: "ff02::1", source: "2001:db8::1", body: ra)), "RA source must be link-local")
var redirect = Array(repeating: UInt8(0), count: 40)
redirect[0] = 137
check(!allows(.blockAll, ipv6(proto: 58, destination: "fe80::2", source: "fe80::1", body: redirect)), "Redirects remain blocked")
var echo = Array(repeating: UInt8(0), count: 8)
echo[0] = 128
check(!allows(.blockAll, ipv6(proto: 58, destination: "2001:db8::2", source: "2001:db8::1", body: echo)), "Ordinary ICMPv6 is not a maintenance exception")
var dhcp = transport(proto: 17, source: 546, destination: 547) + [1, 0, 0, 1]
writeWord(&dhcp, 4, dhcp.count)
check(allows(.blockAll, ipv6(destination: "ff02::1:2", source: "fe80::2", body: dhcp)), "DHCPv6 multicast Solicit must be allowed")
check(!allows(.blockAll, ipv6(destination: "2001:db8::9", source: "fe80::2", body: dhcp)), "DHCPv6 must not be a general global UDP exception")
check(!allows(.blockAll, ipv6(destination: "ff02::1:2", source: "2001:db8::2", body: dhcp)), "Initial DHCPv6 prototype requires a link-local client")
dhcp[8] = 5
check(allows(.blockAll, ipv6(destination: "fe80::1", source: "fe80::2", body: dhcp)), "DHCPv6 may renew with an on-link server")
writeWord(&dhcp, 0, 547)
writeWord(&dhcp, 2, 546)
dhcp[8] = 7
check(allows(.blockAll, ipv6(destination: "fe80::2", source: "fe80::1", body: dhcp), outbound: false), "DHCPv6 server Reply must be allowed")
check(!allows(.blockAll, ipv6(destination: "fe80::2", source: "2001:db8::1", body: dhcp), outbound: false), "Global DHCPv6 server traffic remains unsupported")
check(!allows(.blockAll, ipv6(destination: "2001:db8::2", source: "fe80::1", body: dhcp), outbound: false), "Global DHCPv6 client traffic remains unsupported")
check(!allows(.blockAll, ipv6(destination: "fe80::2", source: "fe80::1", body: dhcp)), "Outbound traffic cannot claim to be a DHCPv6 server Reply")
dhcp[8] = 1
check(!allows(.blockAll, ipv6(destination: "fe80::2", source: "fe80::1", body: dhcp), outbound: false), "Inbound client message is not a DHCPv6 reply")

// Deterministic malformed-frame fuzzing checks parser bounds without networking.
var state: UInt64 = 4
for length in 0..<256 {
    var bytes: [UInt8] = []
    for _ in 0..<length {
        state = state &* 6364136223846793005 &+ 1
        bytes.append(UInt8(truncatingIfNeeded: state >> 32))
    }
    _ = allows(policy, bytes)
    _ = allows(policy, bytes, outbound: false)
    checks += 2
}
print("NetworkGuardPolicy: \(checks) checks passed; no live enforcement or persistence claim")

if #available(macOS 26.0, *) {
    let endpoint = try NetworkGuardPrototypeConfiguration.Endpoint(address: "198.51.100.4", transport: .udp, port: 1194)
    let configuration = try NetworkGuardPrototypeConfiguration.make(applicationBundleIdentifier: "com.test.Passepartout", endpoints: [endpoint], expiresAt: Date().addingTimeInterval(60))
    check(configuration.filterPackets && configuration.filterSockets, "Socket attribution and packet enforcement must be active")
    check(configuration.filterPacketProviderBundleIdentifier == "com.test.Passepartout.NetworkGuard", "Provider identifier must match the app being installed")
    let ownTeam = try NetworkGuardPrototypeConfiguration.make(applicationBundleIdentifier: "com.crispytoast.Passepartout", endpoints: [endpoint], expiresAt: Date().addingTimeInterval(60))
    check(ownTeam.filterPacketProviderBundleIdentifier == "com.crispytoast.Passepartout.NetworkGuard", "Provisioned app identifier must not select the upstream guard")
    for invalidIdentifier in ["", "com.test.*", "com..test", ".com.test", "com.test.", "com.test/other"] {
        do {
            _ = try NetworkGuardPrototypeConfiguration.make(applicationBundleIdentifier: invalidIdentifier, endpoints: [endpoint], expiresAt: Date().addingTimeInterval(60))
            preconditionFailure("Invalid application identifier accepted")
        } catch { checks += 1 }
    }
    check(allows(NetworkGuardPolicy(configuration: configuration.vendorConfiguration), packet), "Builder and provider schemas must interoperate")
    for invalidAddress in ["vpn.example.com", "", "198.51.100.999"] {
        do {
            _ = try NetworkGuardPrototypeConfiguration.Endpoint(address: invalidAddress, transport: .udp, port: 1194)
            preconditionFailure("Invalid endpoint accepted")
        } catch { checks += 1 }
    }
    do {
        _ = try NetworkGuardPrototypeConfiguration.make(applicationBundleIdentifier: "com.test.Passepartout", endpoints: [], expiresAt: Date().addingTimeInterval(60))
        preconditionFailure("Empty configuration accepted")
    } catch { checks += 1 }
    do {
        _ = try NetworkGuardPrototypeConfiguration.make(applicationBundleIdentifier: "com.test.Passepartout", endpoints: [endpoint], expiresAt: .distantPast)
        preconditionFailure("Expired configuration accepted")
    } catch { checks += 1 }
    print("NetworkGuard configuration builder: checks passed; total \(checks)")
}

// Reproduce a VPN carrying packets over Wi-Fi alongside another virtual tunnel.
let binding = TunnelBinding()
let firstOwner = UUID()
let secondOwner = UUID()
@MainActor
func checkInterface(_ name: String, _ index: UInt32, _ outbound: Bool, _ expected: Bool,
                    _ testPolicy: NetworkGuardPolicy = policy) {
    let inner = Array(ipv4(destination: "192.0.2.44", destinationPort: 443).dropFirst(14))
    let allowed = inner.withUnsafeBytes {
        testPolicy.allows($0, outbound: outbound, name: name, index: index, binding: binding)
    }
    check(allowed == expected, "Unexpected interface decision for \(name)")
}
check(!binding.bind(owner: firstOwner, name: "en0", index: 14), "Never register physical interfaces")
check(!binding.bind(owner: firstOwner, name: "utun11", index: 0), "Never register missing interfaces")
checkInterface("utun11", 30, true, false)
check(binding.bind(owner: firstOwner, name: "utun11", index: 30), "Bind owned interface")
for outbound in [true, false] {
    checkInterface("utun11", 30, outbound, true)
    checkInterface("utun10", 29, outbound, false)
    checkInterface("utun11", 31, outbound, false)
    checkInterface("utun11", 30, outbound, false, .blockAll)
    checkInterface("en0", 14, outbound, false)
}
check(packet.withUnsafeBytes { policy.allows($0, outbound: true, name: "en0", index: 14, binding: binding) },
      "VPN transport must pass the physical interface")
let direct = ipv4(destination: "8.8.8.8", destinationPort: 53)
check(!direct.withUnsafeBytes { policy.allows($0, outbound: true, name: "en0", index: 14, binding: binding) },
      "Binding must not open direct DNS")
check(binding.bind(owner: secondOwner, name: "utun12", index: 32), "Reconnect")
binding.revoke(owner: firstOwner)
checkInterface("utun11", 30, true, false)
checkInterface("utun12", 32, true, true)
binding.revoke(owner: secondOwner)
checkInterface("utun12", 32, true, false)
print("Including tunnel binding checks: \(checks)")

let usb = USBDeviceLinks.shared
let deviceTCP = ipv6(proto: 6, destination: "fe80::2", source: "fe80::1",
                     body: transport(proto: 6, destination: 58783))
func deviceAllows(_ bytes: [UInt8], _ name: String, _ index: UInt32, outbound: Bool = true) -> Bool {
    bytes.withUnsafeBytes {
        NetworkGuardPolicy.blockAll.allows($0, outbound: outbound, name: name, index: index, binding: binding)
    }
}
check(!deviceAllows(deviceTCP, "anri0", 43), "Name alone cannot grant access")
usb.update(["anri0": 43, "en0": 14], at: .now)
for outbound in [true, false] {
    check(deviceAllows(deviceTCP, "anri0", 43, outbound: outbound), "USB link-local TCP")
    check(deviceAllows(Array(deviceTCP.dropFirst(14)), "anri0", 43, outbound: outbound), "USB raw IPv6")
    check(deviceAllows(ipv6(destination: "ff02::fb", source: "fe80::1"), "anri0", 43, outbound: outbound), "USB discovery")
    check(!deviceAllows(deviceTCP, "anri0", 44, outbound: outbound), "Reused device name")
    check(!deviceAllows(deviceTCP, "anri1", 43, outbound: outbound), "Reused interface index")
    check(!deviceAllows(deviceTCP, "en0", 14, outbound: outbound), "No Wi-Fi exception")
    check(!deviceAllows(deviceTCP, "en25", 43, outbound: outbound), "No tethering exception")
    check(!deviceAllows(ipv4(proto: 6, destinationPort: 443), "anri0", 43, outbound: outbound), "No USB IPv4")
    check(!deviceAllows(ipv6(source: "fe80::1"), "anri0", 43, outbound: outbound), "No global IPv6")
    check(!deviceAllows(ipv6(destination: "fe80::2"), "anri0", 43, outbound: outbound), "No global source")
    check(!deviceAllows(ipv6(destination: "ff0e::1", source: "fe80::1"), "anri0", 43, outbound: outbound), "No global multicast")
}
usb.update(["anri0": 43], at: .now.advanced(by: .seconds(-2)))
check(!deviceAllows(deviceTCP, "anri0", 43), "Expired USB link")
usb.update([:], at: .now)
if CommandLine.arguments.contains("--live-usb") {
    usb.refresh()
    let index = if_nametoindex("anri0")
    check(index > 0 && deviceAllows(deviceTCP, "anri0", index), "Connected iPhone direct link")
    check(!USBDeviceLinks.isDirect("en0"), "Wi-Fi must not be direct")
    print("Sandbox verified iPhone USB at anri0, index \(index), and rejected Wi-Fi")
}

// Shrimpy used Tailscale over DERP and UDP alongside a separate VPN.
let flowStore = TailscaleFlows.shared
let flowOwner = UUID()
let generation = UUID().uuidString
let tcpFlow = UUID()
let udpFlow = UUID()
var trustedSettings = good
trustedSettings["generation"] = generation
trustedSettings["tailscale"] = true
let attributed = NetworkGuardPolicy(configuration: trustedSettings)
let tlsFrame = ipv4(proto: 6, destinationPort: 443)
let udpFrame = ipv4(destination: "198.51.100.7", sourcePort: 41641, destinationPort: 37429)
let localIP = IPv4Address("192.0.2.2")!.rawValue
let tlsKey = TailscaleFlows.Key(local: localIP, localPort: 50000, remote: IPv4Address("198.51.100.4")!.rawValue,
                               remotePort: 443, proto: 6)!
let udpKey = TailscaleFlows.Key(local: localIP, localPort: 41641, remote: IPv4Address("198.51.100.7")!.rawValue,
                               remotePort: 37429, proto: 17)!
flowStore.start(owner: flowOwner, generation: generation)
check(!allows(attributed, tlsFrame), "Port 443 alone cannot authorize traffic")
check(!allows(attributed, udpFrame), "Port 41641 alone cannot authorize traffic")
flowStore.record(owner: UUID(), id: tcpFlow, key: tlsKey)
check(!allows(attributed, tlsFrame), "A stopped provider cannot grant new access")
flowStore.record(owner: flowOwner, id: tcpFlow, key: tlsKey)
flowStore.record(owner: flowOwner, id: udpFlow, key: udpKey)
check(allows(attributed, tlsFrame), "Verified relay connection")
check(allows(attributed, udpFrame), "Verified peer UDP")
check(allows(attributed, ipv4(proto: 6, destination: "192.0.2.2", source: "198.51.100.4",
                              sourcePort: 443, destinationPort: 50000), outbound: false), "Relay return direction")
check(!allows(attributed, ipv4(proto: 6, sourcePort: 50001, destinationPort: 443)), "Wrong local port")
check(!allows(attributed, ipv4(proto: 6, source: "192.0.2.3", destinationPort: 443)), "Wrong local IP")
check(!allows(attributed, ipv4(proto: 6, destination: "198.51.100.5", destinationPort: 443)), "Wrong remote IP")
check(!allows(attributed, ipv4(destination: "198.51.100.7", sourcePort: 41641, destinationPort: 37430)), "Wrong peer port")
check(!allows(attributed, ipv4(sourcePort: 41641, destinationPort: 53)), "UDP source port cannot grant DNS")
check(!allows(attributed, ipv4(destinationPort: 3478)), "STUN requires ownership")
check(!allows(.blockAll, tlsFrame), "Malformed policy cannot opt in")
check(!allows(NetworkGuardPolicy(configuration: good), tlsFrame), "Previous config cannot inherit flows")
check(!flowStore.allows(tlsKey, generation: "old"), "Policy generations are isolated")
check(!flowStore.allows(tlsKey, generation: generation, now: .now.advanced(by: .seconds(16))), "Stale lease")
flowStore.revoke(owner: flowOwner, matching: tlsKey)
flowStore.refresh(owner: flowOwner, id: tcpFlow)
check(!allows(attributed, tlsFrame), "Reused socket revokes old permission")
flowStore.remove(owner: flowOwner, id: udpFlow)
check(!allows(attributed, udpFrame), "Closed flow")
let v6Key = TailscaleFlows.Key(local: IPv6Address("2001:db8::2")!.rawValue, localPort: 50000,
                              remote: IPv6Address("2001:db8::4")!.rawValue, remotePort: 443, proto: 6)!
let v6Frame = ipv6(proto: 6, body: transport(proto: 6, destination: 443))
flowStore.record(owner: flowOwner, id: UUID(), key: v6Key)
check(allows(attributed, v6Frame), "Exact IPv6 socket")
flowStore.stop(owner: flowOwner)
check(!allows(attributed, v6Frame), "Stop clears permissions")
func innerTailnet(_ frame: [UInt8]) -> Bool {
    frame.dropFirst(14).withUnsafeBytes { TailscaleFlows.overlayPair($0, outbound: true) != nil }
}
check(innerTailnet(ipv4(destination: "100.89.0.2", source: "100.64.0.1")), "Tailnet address pair")
check(!innerTailnet(ipv4(destination: "1.1.1.1", source: "100.64.0.1")), "No exit node bypass")
check(innerTailnet(ipv6(destination: "fd7a:115c:a1e0::2", source: "fd7a:115c:a1e0::1")), "Tailnet IPv6")
check(!innerTailnet(ipv6(destination: "2001:db8::2", source: "fd7a:115c:a1e0::1")), "No IPv6 exit bypass")
print("Including Tailscale isolation: \(checks)")

for host in ["0.0.0.0", "169.254.1.1", "::", "fe80::1", "febf::42"] {
    let address = IPv4Address(host)?.rawValue ?? IPv6Address(host)!.rawValue
    check(!TailscaleSocketSnapshot.isUplinkAddress(address), "Offline link: \(host)")
}
for host in ["192.168.0.3", "10.1.2.3", "2001:db8::1", "fd12::1"] {
    let address = IPv4Address(host)?.rawValue ?? IPv6Address(host)!.rawValue
    check(TailscaleSocketSnapshot.isUplinkAddress(address), "Require ownership on \(host)")
}
flowStore.start(owner: flowOwner, generation: generation)
check(!allows(attributed, tlsFrame), "Offline activation alone grants no TCP access")
check(!allows(attributed, udpFrame), "Offline activation alone grants no UDP access")
flowStore.stop(owner: flowOwner)

// Reproduce 4226: the data provider is running, but it receives no usable
// tuples. A pre-existing relay and the exclusive peer socket must still work.
flowStore.start(owner: flowOwner, generation: generation)
let captured = TailscaleSocketSnapshot(tcp: [tlsKey], udpAddresses: [localIP], tailnetPresent: true)
let sampledAt = ContinuousClock.now
flowStore.update(owner: UUID(), sockets: captured, sampledAt: sampledAt)
check(!allows(attributed, tlsFrame), "Old socket monitor must not publish")
flowStore.update(owner: flowOwner, sockets: captured, sampledAt: sampledAt)
check(allows(attributed, tlsFrame), "Existing relay connection")
check(allows(attributed, udpFrame), "Exclusive UDP socket")
check(allows(attributed, ipv4(proto: 6, destination: "192.0.2.2", source: "198.51.100.4",
                              sourcePort: 443, destinationPort: 50000), outbound: false), "Return relay data")
check(allows(attributed, ipv4(destination: "192.0.2.2", source: "198.51.100.7",
                              sourcePort: 37429, destinationPort: 41641), outbound: false), "Return peer data")
check(!allows(attributed, ipv4(sourcePort: 41641, destinationPort: 53)), "No DNS from a peer port")
check(!allows(attributed, ipv4(proto: 6, sourcePort: 50001, destinationPort: 443)), "Other TLS connection")
check(!allows(attributed, ipv4(source: "192.0.2.3", sourcePort: 41641, destinationPort: 37429)), "Wrong interface IP")
check(!allows(attributed, ipv4(sourcePort: 41642, destinationPort: 37429)), "Other UDP app")
check(!flowStore.allows(udpKey, generation: generation, now: sampledAt.advanced(by: .milliseconds(500))), "Expired")
flowStore.refreshGeneration(owner: UUID()) { "obsolete owner" }
check(flowStore.running(generation: generation), "Ignore late socket callback")
flowStore.refreshGeneration(owner: flowOwner) { "replacement" }
check(!allows(attributed, udpFrame), "Retire old generation")
check(!flowStore.allows(udpKey, generation: "replacement"), "Do not inherit socket grants")
flowStore.refreshGeneration(owner: flowOwner) { generation }
flowStore.update(owner: flowOwner, sockets: captured, sampledAt: .now)
check(allows(attributed, udpFrame), "Fresh socket sample restores grant")
flowStore.revoke(owner: flowOwner, matching: udpKey)
check(!allows(attributed, udpFrame), "Conflicting flow invalidates UDP ownership")
flowStore.update(owner: flowOwner, sockets: nil, sampledAt: .now)
check(!allows(attributed, tlsFrame), "Failed table read clears stale state")
flowStore.stop(owner: flowOwner)

// Darwin records use native endian lengths and network endian ports.
func tableFixture() -> [UInt8] {
    var b = [UInt8](repeating: 0, count: 24)
    b[0] = 24
    b[4] = 1
    for (kind, size) in [(16, 104), (1, 104), (2, 32), (4, 32), (8, 136), (32, 204)] {
        let i = b.count
        b += [UInt8](repeating: 0, count: (size + 7) & ~7)
        b[i] = UInt8(size)
        b[i + 4] = UInt8(kind)
    }
    writeWord(&b, 24 + 16, 443)
    writeWord(&b, 24 + 18, 50000)
    b.replaceSubrange(84..<88, with: tlsKey.remote)
    b.replaceSubrange(100..<104, with: tlsKey.local)
    b[128 + 36] = 6
    b[128 + 40] = 2
    b[128 + 68] = 77
    b += b.prefix(24)
    return b
}
let fixture = tableFixture()
let row = fixture.withUnsafeBytes { TailscaleSocketSnapshot.decode($0, tcp: true, owner: 77)?.first }
check(row?.local == tlsKey.local && row?.remote == tlsKey.remote, "Decoded addresses")
check(row?.localPort == 50000 && row?.remotePort == 443, "Decoded ports")
check(fixture.withUnsafeBytes { TailscaleSocketSnapshot.decode($0, tcp: true, owner: 78)?.isEmpty == true }, "Wrong PID")
for n in 0..<fixture.count {
    check(fixture.prefix(n).withUnsafeBytes { TailscaleSocketSnapshot.decode($0, tcp: true)?.isEmpty != false },
          "Truncated table cannot grant access")
}
for position in [0, 24, 28, 32, 128, 132, 232, 236, fixture.count - 24] {
    var corrupt = fixture
    corrupt[position] = 255
    check(corrupt.withUnsafeBytes { TailscaleSocketSnapshot.decode($0, tcp: true)?.isEmpty != false }, "Unknown record")
}
print("Including kernel socket ownership: \(checks)")

// Opt-in test uses local Tailscale ownership metadata only. No real packets
// are transmitted. Evaluate the actual packet verdicts with the VPN absent.
if CommandLine.arguments.contains("--live-sockets") {
    guard let live = TailscaleSocketSnapshot.capture(), live.ready, live.tailnetPresent else {
        print("Tailscale transport unavailable")
        exit(2)
    }
    flowStore.start(owner: flowOwner, generation: generation)
    flowStore.update(owner: flowOwner, sockets: live, sampledAt: .now)
    var locked = trustedSettings
    locked["lockdown"] = true
    locked["endpointExceptions"] = [[String: Any]]()
    let noVPN = NetworkGuardPolicy(configuration: locked)
    for key in live.tcp {
        func frame(_ local: Data, _ remote: Data, _ source: UInt16, _ destination: UInt16) -> [UInt8] {
            if local.count == 4 {
                return ipv4(proto: 6, destination: IPv4Address(remote)!.debugDescription,
                            source: IPv4Address(local)!.debugDescription, sourcePort: Int(source), destinationPort: Int(destination))
            }
            return ipv6(proto: 6, destination: IPv6Address(remote)!.debugDescription,
                        source: IPv6Address(local)!.debugDescription,
                        body: transport(proto: 6, source: Int(source), destination: Int(destination)))
        }
        check(allows(noVPN, frame(key.local, key.remote, key.localPort, key.remotePort)), "Live relay")
        check(allows(noVPN, frame(key.remote, key.local, key.remotePort, key.localPort), outbound: false), "Live reply")
        check(!allows(noVPN, frame(key.local, key.remote, 1, key.remotePort)), "Unrelated connection")
    }
    for ip in live.udpAddresses where ip.count == 4 {
        check(allows(noVPN, ipv4(source: IPv4Address(ip)!.debugDescription, sourcePort: 41641, destinationPort: 37429)), "Peer")
        check(!allows(noVPN, ipv4(source: IPv4Address(ip)!.debugDescription, sourcePort: 41642, destinationPort: 37429)), "Wrong port")
    }
    check(!allows(noVPN, direct), "Direct DNS during lockdown")
    check(!allows(noVPN, packet), "Unconfigured endpoint during lockdown")
    check(!allows(noVPN, tlsFrame), "Direct web during lockdown")
    print("Sandboxed transport checks passed, relay sockets=\(live.tcp.count), local UDP addresses=\(live.udpAddresses.count)")
    flowStore.stop(owner: flowOwner)
}

// Wi-Fi pairing and an inner CoreDevice peer, isolated from the live filter.
let wireless = WirelessDeviceLinks.shared
let wifi = WirelessDeviceLinks.Link(name: "en0", index: 14)
let innerLink = WirelessDeviceLinks.Link(name: "utun15", index: 44)
let wifiIP = IPv4Address("192.168.0.5")!.rawValue
let phoneIP = IPv4Address("192.168.0.23")!.rawValue
let linkIP = IPv6Address("fe80::1")!.rawValue
let innerIP = IPv6Address("fd12:3456::2")!.rawValue
let mask64 = Data(repeating: 255, count: 8) + Data(count: 8)
let testLinks: [WirelessDeviceLinks.Link: [WirelessDeviceLinks.Address]] = [
    wifi: [.init(ip: wifiIP, mask: Data([255, 255, 255, 0])), .init(ip: linkIP, mask: mask64)],
    innerLink: [.init(ip: innerIP, mask: mask64)]
]
@MainActor
func wirelessAllows(_ frame: [UInt8], _ link: WirelessDeviceLinks.Link = wifi,
                    outbound: Bool = true, policy: NetworkGuardPolicy = attributed) -> Bool {
    frame.withUnsafeBytes {
        policy.allows($0, outbound: outbound, name: link.name, index: link.index, binding: binding)
    }
}
func question(_ service: String) -> [UInt8] {
    var dns: [UInt8] = [0,0,0,0,0,1,0,0,0,0,0,0]
    for label in [service, "_tcp", "local"] {
        dns.append(UInt8(label.utf8.count))
        dns += label.utf8
    }
    return dns + [0,0,12,128,1]
}
func bonjour(_ dns: [UInt8], source: String = "192.168.0.5", destination: String = "224.0.0.251") -> [UInt8] {
    var packet = ipv4(destination: destination, source: source, sourcePort: 5353, destinationPort: 5353) + dns
    packet[22] = 255
    writeWord(&packet, 16, packet.count - 14)
    writeWord(&packet, 38, packet.count - 34)
    return packet
}
let pairing = question("_remotepairing")
let discover = bonjour(pairing)
wireless.update(testLinks, at: .now)
check(!wirelessAllows(discover), "No active socket provider")
flowStore.start(owner: flowOwner, generation: generation)
check(wirelessAllows(discover), "Pairing discovery")
check(wirelessAllows(bonjour(question("_apple-mobdev2"))), "MobileDevice discovery")
check(!wirelessAllows(discover, policy: .blockAll), "Invalid policy")
check(!wirelessAllows(discover, .init(name: "en0", index: 15)), "Reused name")
check(!wirelessAllows(discover, .init(name: "en1", index: 14)), "Reused index")
check(!wirelessAllows(discover, innerLink), "No tunnel discovery")
check(!wirelessAllows(bonjour(question("_http"))), "Unrelated discovery")
check(!wirelessAllows(bonjour(pairing, destination: "192.168.0.23")), "Unicast query")
check(!wirelessAllows(bonjour(pairing, source: "192.168.0.23")), "Foreign source")
var wrongTTL = discover
wrongTTL[22] = 254
check(!wirelessAllows(wrongTTL), "Forwarded multicast")
var response = pairing
response[2] = 0x84
response[7] = 1
response += [192,12,0,12,0,1,0,0,0,30,0,2,192,12]
check(!wirelessAllows(bonjour(response)), "No service advertisements")
check(wirelessAllows(bonjour(response, source: "192.168.0.23"), outbound: false), "Local answer")
check(wirelessAllows(bonjour(response, source: "192.168.0.23", destination: "192.168.0.5"), outbound: false), "QU reply")
check(!wirelessAllows(bonjour(response, source: "192.168.1.23"), outbound: false), "Off-link answer")
var mixed = question("_http")
mixed[5] = 2
mixed += [14] + Array("_remotepairing".utf8) + [192,18,0,12,0,1]
check(wirelessAllows(bonjour(mixed)), "Batched compressed question")
var cycle = pairing
cycle[12] = 192
cycle[13] = 12
check(!wirelessAllows(bonjour(cycle)), "Compression cycle")
for i in 0..<pairing.count {
    check(!wirelessAllows(bonjour(Array(pairing.prefix(i)))), "Truncated question")
}
var mdns6 = transport(proto: 17, source: 5353, destination: 5353) + pairing
writeWord(&mdns6, 4, mdns6.count)
check(wirelessAllows(ipv6(destination: "ff02::fb", source: "fe80::1", body: mdns6)), "IPv6 pairing")
check(!wirelessAllows(ipv6(destination: "ff02::1", source: "fe80::1", body: mdns6)), "Other group")
let deviceID = UUID()
let pairingTCP = ipv4(proto: 6, destination: "192.168.0.23", source: "192.168.0.5", destinationPort: 62078)
let pairingKey = TailscaleFlows.DeviceKey(local: wifiIP, localPort: 50000, remote: phoneIP, remotePort: 62078, proto: 6)!
check(!wirelessAllows(pairingTCP), "No port-only trust")
check(!TailscaleSocketSnapshot.verifiedDevice(token: nil), "Missing identity")
if #available(macOS 14.4, *) {
    check(TailscaleSocketSnapshot.deviceProcessRequirement != nil, "Platform signing requirement")
}
check(!TailscaleSocketSnapshot.verifiedDevice(token: Data(count: 12)), "Truncated token")
flowStore.recordDevice(owner: UUID(), id: deviceID, key: pairingKey)
check(!wirelessAllows(pairingTCP), "Stale owner")
flowStore.recordDevice(owner: flowOwner, id: deviceID, key: pairingKey)
check(wirelessAllows(pairingTCP), "Apple device session")
check(wirelessAllows(ipv4(proto: 6, destination: "192.168.0.5", source: "192.168.0.23",
                          sourcePort: 62078, destinationPort: 50000), outbound: false), "Phone response")
check(!wirelessAllows(ipv4(destination: "192.168.0.23", source: "192.168.0.5", destinationPort: 62078)), "Wrong transport")
check(!wirelessAllows(ipv4(proto: 6, destination: "192.168.0.23", source: "192.168.0.5",
                           sourcePort: 50001, destinationPort: 62078)), "Unrelated app")
check(!wirelessAllows(ipv4(destination: "192.168.0.1", source: "192.168.0.5", destinationPort: 53)), "Router DNS")
check(!wirelessAllows(ipv4(proto: 6, destination: "192.168.0.1", source: "192.168.0.5", destinationPort: 443)), "Router web")
check(!flowStore.allowsDevice(pairingKey, generation: generation, now: .now.advanced(by: .seconds(16))), "Expired")
flowStore.remove(owner: flowOwner, id: deviceID)
check(!wirelessAllows(pairingTCP), "Closed flow")
for host in ["192.168.0.0", "192.168.0.255", "192.168.1.23", "192.168.0.5"] {
    let key = TailscaleFlows.DeviceKey(local: wifiIP, localPort: 50000, remote: IPv4Address(host)!.rawValue,
                                       remotePort: 62078, proto: 6)!
    flowStore.recordDevice(owner: flowOwner, id: deviceID, key: key)
    check(!wirelessAllows(ipv4(proto: 6, destination: host, source: "192.168.0.5", destinationPort: 62078)), host)
}
check(TailscaleFlows.DeviceKey(local: wifiIP, localPort: 50000, remote: IPv4Address("8.8.8.8")!.rawValue,
                               remotePort: 62078, proto: 6) == nil, "Public destination")
let remote6 = IPv6Address("fe80::2")!.rawValue
let scoped = IPv6Address("fe80:e::1")!.rawValue
let linkKey = TailscaleFlows.DeviceKey(local: scoped, localPort: 50000, remote: remote6, remotePort: 58783, proto: 6)!
flowStore.recordDevice(owner: flowOwner, id: deviceID, key: linkKey)
check(wirelessAllows(deviceTCP), "Scoped link-local TCP")
let quicKey = TailscaleFlows.DeviceKey(local: linkIP, localPort: 50000, remote: remote6, remotePort: 58783, proto: 17)!
flowStore.recordDevice(owner: flowOwner, id: deviceID, key: quicKey)
check(!wirelessAllows(deviceTCP), "Previous tuple gone")
check(wirelessAllows(ipv6(destination: "fe80::2", source: "fe80::1",
                          body: transport(proto: 17, destination: 58783))), "QUIC")
let innerFrame = Array(ipv6(proto: 6, destination: "fd12:3456::1", source: "fd12:3456::2",
                            body: transport(proto: 6, destination: 58783)).dropFirst(14))
let innerKey = TailscaleFlows.DeviceKey(local: innerIP, localPort: 50000, remote: IPv6Address("fd12:3456::1")!.rawValue,
                                        remotePort: 58783, proto: 6)!
check(!wirelessAllows(innerFrame, innerLink), "Foreign tunnel")
flowStore.recordDevice(owner: flowOwner, id: deviceID, key: innerKey)
check(wirelessAllows(innerFrame, innerLink), "Signed device tunnel")
check(!wirelessAllows(innerFrame, .init(name: "utun14", index: 44)), "Different tunnel")
var deviceFixture = fixture
writeWord(&deviceFixture, 40, 62078)
deviceFixture.replaceSubrange(84..<88, with: phoneIP)
deviceFixture.replaceSubrange(100..<104, with: wifiIP)
check(deviceFixture.withUnsafeBytes { TailscaleSocketSnapshot.decode($0, tcp: true)?.isEmpty == true }, "Ordinary preflight")
check(deviceFixture.withUnsafeBytes { TailscaleSocketSnapshot.decode($0, tcp: true, includingDevices: true)?.first?.pid == 77 },
      "Kernel ownership candidate")
check(deviceFixture.withUnsafeBytes {
    TailscaleSocketSnapshot.decode($0, tcp: true, owner: -1, includingDevices: true)?.first?.pid == 77
}, "Device independent of relay")
check(fixture.withUnsafeBytes {
    TailscaleSocketSnapshot.decode($0, tcp: true, owner: -1, includingDevices: true)?.isEmpty == true
}, "Exclude unrelated HTTPS sockets")
flowStore.update(owner: flowOwner, sockets: TailscaleSocketSnapshot(devices: [pairingKey]), sampledAt: .now)
check(wirelessAllows(pairingTCP), "Kernel attribution before SYN")
flowStore.revokeDevice(owner: flowOwner, matching: pairingKey)
check(!wirelessAllows(pairingTCP), "Reused socket")
wireless.update(testLinks, at: .now.advanced(by: .seconds(-2)))
check(!wirelessAllows(discover) && !wirelessAllows(innerFrame, innerLink), "Stale interface")
wireless.update(testLinks, at: .now)
flowStore.refreshGeneration(owner: flowOwner) { "changed" }
check(!wirelessAllows(discover) && !wirelessAllows(innerFrame, innerLink), "Retired generation")
flowStore.stop(owner: flowOwner)
print("Including wireless device checks: \(checks)")

// A signed caller and its own single TCP socket must agree on one port.
// No operation here creates a real connection.
let directPermit = DirectCheckPermit.shared
let checkOwner = UUID()
let checkFlow = UUID()
let checkTime = ContinuousClock.now
let checkFrame = ipv4(proto: 6, destination: "1.1.1.1", source: "192.168.0.5", sourcePort: 53000, destinationPort: 443)
let checkReply = ipv4(proto: 6, destination: "192.168.0.5", source: "1.1.1.1", sourcePort: 443, destinationPort: 53000)
flowStore.start(owner: flowOwner, generation: generation)
check(!wirelessAllows(checkFrame), "No direct access by default")
check(!directPermit.begin(owner: checkOwner, pid: 7, generation: generation, index: 14, port: 443), "Privileged port")
check(!directPermit.begin(owner: checkOwner, pid: 0, generation: generation, index: 14, port: 53000), "Invalid owner")
check(directPermit.begin(owner: checkOwner, pid: 7, generation: generation, index: 14, port: 53000), "Begin check")
check(!wirelessAllows(checkFrame), "No access without socket attribution")
check(!directPermit.identify(flow: checkFlow, pid: 8, local: wifiIP, port: 53000), "Different process")
check(!directPermit.identify(flow: checkFlow, pid: 7, local: wifiIP, port: 53000), "Conflicting tuple revoked")
check(directPermit.begin(owner: checkOwner, pid: 7, generation: generation, index: 14, port: 53000, now: checkTime), "Retry")
check(!directPermit.begin(owner: UUID(), pid: 8, generation: generation, index: 14, port: 53000), "No parallel grant")
check(directPermit.identify(flow: checkFlow, pid: 7, local: wifiIP, port: 53000), "Verified socket")
check(!wirelessAllows(checkReply, outbound: false), "Cannot initiate inbound")
check(!directPermit.wasSent(owner: checkOwner), "No packet yet")
check(!wirelessAllows(checkFrame, .init(name: "en1", index: 16)), "Another link")
check(!wirelessAllows(checkFrame, policy: .blockAll), "Invalid policy")
check(!allows(attributed, checkFrame), "No link identity")
check(wirelessAllows(checkFrame), "Only the exact TCP connection")
check(directPermit.wasSent(owner: checkOwner), "Check admitted")
check(!directPermit.wasSent(owner: UUID()), "Private permit status")
check(wirelessAllows(checkReply, outbound: false), "Matching response")
for frame in [
    ipv4(proto: 6, destination: "1.1.1.2", source: "192.168.0.5", sourcePort: 53000, destinationPort: 443),
    ipv4(proto: 6, destination: "1.1.1.1", source: "192.168.0.6", sourcePort: 53000, destinationPort: 443),
    ipv4(proto: 6, destination: "1.1.1.1", source: "192.168.0.5", sourcePort: 53001, destinationPort: 443),
    ipv4(proto: 6, destination: "1.1.1.1", source: "192.168.0.5", sourcePort: 53000, destinationPort: 53),
    ipv4(proto: 17, destination: "1.1.1.1", source: "192.168.0.5", sourcePort: 53000, destinationPort: 443)
] { check(!wirelessAllows(frame), "Different host, local IP, port, DNS or UDP") }
check(!directPermit.allows(link: wifi, local: wifiIP, port: 53000, outbound: true, generation: "other"), "Policy replaced")
check(!directPermit.allows(link: wifi, local: wifiIP, port: 53000, outbound: true, generation: generation,
                           now: checkTime.advanced(by: .seconds(8))), "Hard expiry")
directPermit.revoke(owner: UUID())
check(wirelessAllows(checkFrame), "Unrelated XPC disconnect")
directPermit.close(flow: checkFlow)
check(!wirelessAllows(checkFrame) && directPermit.wasSent(owner: checkOwner), "Close invalidates port")
directPermit.revoke(owner: checkOwner)
check(!directPermit.wasSent(owner: checkOwner), "Client exit clears status")
check(directPermit.begin(owner: checkOwner, pid: 7, generation: generation, index: 14, port: 53000), "New client")
check(directPermit.identify(flow: checkFlow, pid: 7, local: wifiIP, port: 53000), "New socket")
directPermit.revoke(owner: checkOwner)
check(!wirelessAllows(checkFrame), "No grant after XPC invalidation")
flowStore.stop(owner: flowOwner)
print("Including one-shot connectivity checks: \(checks)")

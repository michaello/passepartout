// SPDX-License-Identifier: GPL-3.0

import CoreWLAN
import Foundation

@main @MainActor
struct VPNCheck {
    struct Profile: Equatable {
        let id: String
        let name: String
        let status: String
    }

    struct Active: Equatable {
        let profile: Profile
        let link: NetworkCheck.Link
        let since: String
    }

    enum Failure: Error { case unavailable, changed }

    static func read(_ arguments: [String]) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/scutil")
        process.arguments = ["--nc"] + arguments
        process.environment = ["LC_ALL": "C"]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw Failure.unavailable }
        return String(decoding: data, as: UTF8.self)
    }

    static func parse(_ text: String) -> [Profile] {
        text.split(separator: "\n").compactMap { line in
            guard let match = line.firstMatch(of: #/\(([^)]+)\)\s+([A-Fa-f0-9-]{36})\s+VPN \(com\.crispytoast\.Passepartout\)\s+"(.+)"\s+\[/#),
                  UUID(uuidString: String(match.2)) != nil else { return nil }
            let name = match.3.unicodeScalars.filter { !CharacterSet.controlCharacters.contains($0) }
            return Profile(id: String(match.2), name: String(name), status: String(match.1))
        }
    }

    static func profiles() throws -> [Profile] {
        let items = parse(try read(["list"]))
        guard !items.isEmpty else { throw Failure.unavailable }
        return items
    }

    static func active(_ items: [Profile]) throws -> Active? {
        let connected = items.filter { $0.status == "Connected" }
        guard !connected.isEmpty else { return nil }
        guard connected.count == 1, let profile = connected.first else { throw Failure.changed }
        let lines = try read(["status", profile.id]).components(separatedBy: .newlines)
        func field(_ key: String) -> String? {
            let values = Set(lines.compactMap { line -> String? in
                let field = line.trimmingCharacters(in: .whitespaces)
                guard field.hasPrefix(key + " : ") else { return nil }
                return String(field.dropFirst(key.count + 3))
            })
            return values.count == 1 ? values.first : nil
        }
        guard lines.first == "Connected", let name = field("InterfaceName"),
              name.wholeMatch(of: /utun[0-9]+/) != nil, let since = field("LastStatusChangeTime"),
              let link = NetworkCheck.addresses().first(where: { $0.name == name }) else { throw Failure.changed }
        return Active(profile: profile, link: link, since: since)
    }

    static func wifi() -> NetworkCheck.Link? {
        guard let radio = CWWiFiClient.shared().interface(), radio.powerOn() else { return nil }
        return NetworkCheck.addresses().first { $0.name == radio.interfaceName }
    }

    static func check(name: String?, direct: Bool, history: inout NetworkCheck.History) async throws -> Int32 {
        let items = try profiles()
        let current = try active(items)
        if let name {
            let matching = items.filter { $0.name == name || $0.id.caseInsensitiveCompare(name) == .orderedSame }
            guard matching.count == 1, matching.first == current?.profile else {
                print("Profile unavailable, ambiguous or inactive. Run vpncheck list. No connection changed.")
                return 2
            }
        }
        let physical = wifi()
        var tunnel = NetworkCheck.Result.skipped
        var probes = ""
        if let current {
            let test = await NetworkCheck.testTunnel(current.link)
            tunnel = NetworkCheck.combined(test.cloudflare, test.google)
            probes = test.summary
        } else if !direct {
            print("No connected Passepartout profile. Inactive profiles are untested.")
            return 2
        }
        guard try active(profiles()) == current, wifi() == physical else { throw Failure.changed }
        var outside = NetworkCheck.Result.skipped
        if direct, let link = physical {
            print("One direct TLS check to Cloudflare (1.1.1.1). Cloudflare can see your public IP.")
            let port = UInt16.random(in: 49152...65535)
            outside = await NetworkCheck.guardedCheck(link: link, port: port)
        }
        guard try active(profiles()) == current, wifi() == physical else { throw Failure.changed }
        if let current, let id = UUID(uuidString: current.profile.id) {
            print(current.profile.name, Date.now.formatted(date: .abbreviated, time: .standard))
            print(probes, terminator: "")
            history.record(id: id, name: current.profile.name, result: tunnel)
        }
        if direct {
            if let issue = NetworkCheck.localIssue() {
                print(issue.title)
                return 2
            }
            let result = NetworkCheck.report(wifi: outside, tunnel: tunnel, changed: false)
            print(result.title)
            print(result.details)
        }
        if tunnel == .uncertain || outside == .uncertain || outside == .blocked { return 2 }
        if direct && outside != .passed { return 1 }
        return tunnel == .passed || (direct && tunnel == .skipped) ? 0 : 1
    }

    static func run(_ args: [String]) async throws -> Int32 {
        var history = NetworkCheck.History()
        switch args {
        case ["list"]:
            for item in try profiles() {
                print(item.status, item.name, item.id)
            }
        case ["wifi"]:
            if let issue = NetworkCheck.localIssue() { print(issue.title); return 1 }
            print("Wi-Fi is on with an IPv4 address. No internet traffic sent.")
        case [], ["test"]:
            return try await check(name: nil, direct: false, history: &history)
        case ["compare", "--allow-direct"]:
            return try await check(name: nil, direct: true, history: &history)
        case ["all"]:
            let items = try profiles()
            var outcomes = [UUID: Int32]()
            repeat {
                let result = try await check(name: nil, direct: false, history: &history)
                if result != 2, let id = history.entries.first?.id { outcomes[id] = result }
                for item in items {
                    print(history.entries.first { $0.id.uuidString == item.id.uppercased() }?.line ?? item.name + "   untested")
                }
                if history.entries.count == items.count { break }
                print("Switch profiles yourself, then press Return to test. Type q to finish.")
            } while readLine() == ""
            guard outcomes.count == items.count else { return 2 }
            return outcomes.values.allSatisfy { $0 == 0 } ? 0 : 1
        case ["self-test"]:
            let id = UUID()
            let row = "* (Connected)   \(id) VPN (com.crispytoast.Passepartout) \"VPN with spaces\" [VPN:test]"
            guard parse(row).first == Profile(id: id.uuidString, name: "VPN with spaces", status: "Connected"),
                  parse(row.replacingOccurrences(of: "crispytoast", with: "another")).isEmpty,
                  NetworkCheck.combined(.passed, .failed) == .partial,
                  NetworkCheck.combined(.failed, .failed) == .failed,
                  NetworkCheck.combined(.passed, .passed) == .passed else { return 1 }
            guard await offline() else { print("Offline permission tests failed."); return 1 }
            print("Profile parsing, verdicts and isolated permission checks passed.")
        default:
            if args.count == 2 && args[0] == "test" {
                return try await check(name: args[1], direct: false, history: &history)
            }
            print("""
            vpncheck list                    List Passepartout profiles
            vpncheck wifi                    Check the radio and IPv4 locally
            vpncheck test [name or UUID]     Test the current VPN against Cloudflare and Google
            vpncheck all                     Compare profiles as you switch, keeping results in memory
            vpncheck compare --allow-direct  Also contact Cloudflare over Wi-Fi, exposing your public IP
            vpncheck self-test               Run local parser and verdict tests
            vpncheck policy-test             Run offline packet and guard tests
            vpncheck build                   Rebuild only the signed checker
            No command changes the VPN or kill switch. Test exits 0 for success, 1 for failure, 2 for inconclusive.
            """)
            return args == ["--help"] ? 0 : 2
        }
        return 0
    }

    static func main() async {
        do { exit(try await run(Array(CommandLine.arguments.dropFirst()))) }
        catch Failure.changed { print("Network or profile changed, or the tunnel interface could not be verified. Result discarded.") }
        catch { print("Cannot read installed Passepartout profiles.") }
        exit(2)
    }
}

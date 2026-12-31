// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
import Foundation

/// The existing guard poll is the only recovery driver. A failed probe or a
/// pending pause must never authorize tunnel teardown.
@MainActor
struct GuardRecoverySchedule {
    enum Mode { case checkStall, start }
    private var nextStart: ContinuousClock.Instant?

    mutating func next(_ coordinator: NetworkProtectionCoordinator, online: Bool,
                       now: ContinuousClock.Instant = .now) -> Mode? {
        guard coordinator.enforcement == .armed, !coordinator.isDisablingPacketGuard else { return nil }
        switch coordinator.tunnel {
        case .connected:
            nextStart = nil
            return .checkStall
        case .disconnected:
            guard online, now >= (nextStart ?? now) else { return nil }
            nextStart = now.advanced(by: .seconds(15))
            return .start
        case .connecting, .reconnecting:
            return nil
        }
    }
}

/// Process-local signals from the WireGuard writer. No packet data crosses this boundary.
public final class TunnelWriteRecovery: @unchecked Sendable {
    private static let prefix = Data("io.partout.recoverUtun.v1:".utf8)
    private static let cooldownKey = "lastUtunRecovery"
    private let lock = NSLock()
    private let defaults: UserDefaults
    private var observers: [NSObjectProtocol] = []
    private var stalledAt: TimeInterval?
    private var session: UUID?

    public init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
    }

    public static func request(now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Data {
        prefix + Data(String(now).utf8)
    }

    public static func isRequest(_ data: Data) -> Bool {
        data.starts(with: prefix)
    }

    public func start() {
        stop()
        let id = UUID()
        lock.withLock {
            session = id
            for stalled in [true, false] {
                let name = Notification.Name(stalled ? "io.partout.wireguard.utunStalled" : "io.partout.wireguard.utunDrained")
                let observer = NotificationCenter.default.addObserver(forName: name, object: nil, queue: nil) { [weak self] _ in
                    guard let self else { return }
                    self.lock.withLock {
                        guard self.session == id else { return }
                        self.stalledAt = stalled ? ProcessInfo.processInfo.systemUptime : nil
                    }
                }
                observers.append(observer)
            }
        }
    }

    public func stop() {
        let tokens = lock.withLock {
            session = nil
            stalledAt = nil
            defer { observers.removeAll() }
            return observers
        }
        for token in tokens { NotificationCenter.default.removeObserver(token) }
    }

    deinit { stop() }

    public func consume(_ data: Data, now: TimeInterval = ProcessInfo.processInfo.systemUptime) -> Bool {
        guard Self.isRequest(data), data.count <= Self.prefix.count + 32,
              let sent = Double(String(decoding: data.dropFirst(Self.prefix.count), as: UTF8.self)),
              (0...4).contains(now - sent) else { return false }
        return lock.withLock {
            guard session != nil, let stalledAt, (0...7).contains(now - stalledAt) else { return false }
            let last = defaults.double(forKey: Self.cooldownKey)
            guard last == 0 || last > now || now - last >= 120 else { return false }
            defaults.set(now, forKey: Self.cooldownKey)
            self.stalledAt = nil
            return true
        }
    }
}
#endif

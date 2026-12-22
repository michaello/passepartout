// SPDX-FileCopyrightText: 2026 Davide De Rosa
//
// SPDX-License-Identifier: GPL-3.0

#if os(macOS)
import AppKit
import CommonLibrary
import Observation
import SwiftUI

enum MenuProtectionNotice: Equatable {
    case blocked
    case lockdown
    case unavailable

    @MainActor
    init?(_ coordinator: NetworkProtectionCoordinator?) {
        guard let coordinator, !coordinator.isDisablingPacketGuard else { return nil }
        switch coordinator.status {
        case .networkBlocked:
            self = coordinator.enforcement == .lockdown ? .lockdown : .blocked
        case .protectionUnavailable:
            self = .unavailable
        case .vpnConnected, .unprotected:
            return nil
        }
    }

    var title: String {
        switch self {
        case .blocked, .lockdown: String(localized: "Network blocked")
        case .unavailable: String(localized: "VPN protection unavailable")
        }
    }

    var detail: String {
        switch self {
        case .blocked: String(localized: "Traffic is blocked because the VPN is disconnected.")
        case .lockdown: String(localized: "Traffic is blocked. Select a VPN profile with a numeric server address.")
        case .unavailable: String(localized: "Passepartout can’t verify that traffic is blocked.")
        }
    }

    var symbol: String {
        self == .unavailable ? "exclamationmark.triangle.fill" : "lock.shield.fill"
    }
}

/// A retry can briefly interrupt verification during the same outage.
/// Keep the warning in the menu and only rearm the bubble after recovery.
@MainActor
struct MenuProtectionBannerState {
    enum Change: Equatable {
        case show(MenuProtectionNotice)
        case dismiss
        case unchanged
    }

    private var current: MenuProtectionNotice?
    private var announcedBlock = false

    mutating func update(_ coordinator: NetworkProtectionCoordinator, enabled: Bool = true) -> Change {
        guard enabled else {
            announcedBlock = false
            guard current != nil else { return .unchanged }
            current = nil
            return .dismiss
        }
        if coordinator.status == .vpnConnected || coordinator.enforcement == .off { announcedBlock = false }
        let notice = MenuProtectionNotice(coordinator)
        guard notice != current else { return .unchanged }
        current = notice
        guard let notice, notice != .unavailable, !announcedBlock else { return .dismiss }
        announcedBlock = true
        return .show(notice)
    }
}

/// Observe independently of the menu content, which only exists while the menu is open.
@MainActor
public final class MenuProtectionBanner {
    public static let shared = MenuProtectionBanner()

    private var state = MenuProtectionBannerState()
    private var panel: NSPanel?
    private var dismissal: Task<Void, Never>?

    private init() {}

    public func observe(_ coordinator: NetworkProtectionCoordinator?, settings: MacSettings) {
        guard let coordinator else { return }
        let change = withObservationTracking {
            state.update(coordinator, enabled: settings.showsKillSwitchBanner)
        } onChange: { [weak self, weak coordinator] in
            Task { @MainActor in
                self?.observe(coordinator, settings: settings)
            }
        }
        guard change != .unchanged else { return }
        dismissal?.cancel()
        panel?.orderOut(nil)
        panel = nil
        guard case .show(let notice) = change, let screen = NSScreen.main else { return }

        let content = NSHostingView(rootView: ProtectionBubble(notice: notice))
        let frame = screen.visibleFrame
        let size = content.fittingSize
        let rect = NSRect(
            x: frame.maxX - size.width - 12,
            y: frame.maxY - size.height - 12,
            width: size.width,
            height: size.height
        )
        let panel = NSPanel(contentRect: rect, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        panel.backgroundColor = .clear
        panel.isOpaque = false
        panel.hidesOnDeactivate = false
        panel.ignoresMouseEvents = true
        panel.contentView = content
        panel.orderFrontRegardless()
        self.panel = panel
        dismissal = Task { @MainActor [weak self] in
            try? await Task.sleep(for: .seconds(7))
            guard !Task.isCancelled else { return }
            self?.panel?.orderOut(nil)
            self?.panel = nil
        }
    }
}

private struct ProtectionBubble: View {
    let notice: MenuProtectionNotice

    var body: some View {
        HStack(spacing: 12) {
            Image(systemName: notice.symbol)
                .font(.title)
                .foregroundStyle(notice == .blocked ? Color.primary : Color.orange)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 3) {
                Text(notice.title).font(.headline)
                Text(notice.detail).foregroundStyle(.secondary)
            }
        }
        .padding(16)
        .frame(width: 320, alignment: .leading)
        .fixedSize(horizontal: false, vertical: true)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
        .accessibilityElement(children: .combine)
    }
}
#endif

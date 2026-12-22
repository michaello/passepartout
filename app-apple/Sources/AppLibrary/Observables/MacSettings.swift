// SPDX-FileCopyrightText: 2026 Davide De Rosa
//
// SPDX-License-Identifier: GPL-3.0

#if os(macOS)

import AppKit
import CommonLibrary
import ServiceManagement

@MainActor @Observable
public final class MacSettings {
    private let appService: SMAppService?
    private let defaults: UserDefaults
    private static let bannerKey = "showsKillSwitchBanner"

    public var showsKillSwitchBanner: Bool {
        didSet { defaults.set(showsKillSwitchBanner, forKey: Self.bannerKey) }
    }

    public var isStartedFromLoginItem: Bool {
        NSApp.isHidden
    }

    public var launchesOnLogin: Bool {
        didSet {
            guard let appService else { return }
            do {
                if launchesOnLogin {
                    try appService.register()
                } else {
                    try appService.unregister()
                }
            } catch {
                pspLog(.app, .error, "Unable to (un)register login item: \(error)")
            }
        }
    }

    public init(loginItemId: String? = nil, defaults: UserDefaults = .standard) {
        self.defaults = defaults
        showsKillSwitchBanner = defaults.object(forKey: Self.bannerKey) as? Bool ?? true
        appService = loginItemId.map { SMAppService.loginItem(identifier: $0) }
        launchesOnLogin = appService?.status == .enabled
    }
}

#endif

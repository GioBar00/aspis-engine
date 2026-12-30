// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// What a rule is about: kinds of files, pages and frames. In the order of the names that WebKit has for them.
public struct ResourceTypes: OptionSet, Hashable, Sendable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let page = Self(rawValue: 1 << 0), frame = Self(rawValue: 1 << 1)
    public static let fetch = Self(rawValue: 1 << 2), font = Self(rawValue: 1 << 3), image = Self(rawValue: 1 << 4), media = Self(rawValue: 1 << 5)
    public static let other = Self(rawValue: 1 << 6), ping = Self(rawValue: 1 << 7), popup = Self(rawValue: 1 << 8)
    /// Any of fetch, websocket, ping and other. Only a rule without a type of its own uses it.
    static let raw = Self(rawValue: 1 << 9)
    public static let script = Self(rawValue: 1 << 10), styleSheet = Self(rawValue: 1 << 11)
    static let svgDocument = Self(rawValue: 1 << 12)
    public static let websocket = Self(rawValue: 1 << 13)

    static let documents: Self = [.page, .frame]
    static let all = Self(rawValue: 1 << 14 - 1)

    /// Those for pages and frames. WebKit also has one name for both.
    private static let webKitNames = [
        "top-document", "child-document", "fetch", "font", "image", "media", "other", "ping", "popup", "raw", "script", "style-sheet", "svg-document", "websocket"
    ]

    /// The names in WebKit, in order. Those for only pages or only frames are too new for iOS 18.0: it would refuse all rules of the blocker.
    var webKitNames: [String] {
        let areBoth = isSuperset(of: .documents)
        let others = areBoth ? subtracting(.documents) : self
        return (areBoth ? ["document"] : []) + Self.webKitNames.enumerated().filter { others.rawValue & 1 << $0.offset != 0 }.map(\.element)
    }

    /// How an older WebKit tells pages from frames: the type `document` with this context.
    var loadContext: String? {
        switch self {
        case .page: "top-frame"
        case .frame: "child-frame"
        default: nil
        }
    }
}

/// First-party vs third-party request origin constraint.
public enum LoadType: String, Sendable, Hashable {
    case firstParty = "first-party"
    case thirdParty = "third-party"
}

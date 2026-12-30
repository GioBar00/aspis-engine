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

    /// For WebKit a page and a frame are the same type, told apart by the context they are loaded in.
    private static let webKitNames = [
        "document", "document", "fetch", "font", "image", "media", "other", "ping", "popup", "raw", "script", "style-sheet", "svg-document", "websocket"
    ]

    /// The names in WebKit, each once and in order.
    var webKitNames: [String] {
        var names: [String] = []
        for (bit, name) in Self.webKitNames.enumerated() where rawValue & 1 << bit != 0 && names.last != name { names.append(name) }
        return names
    }
}

/// First-party vs third-party request origin constraint.
public enum LoadType: String, Sendable, Hashable {
    case firstParty = "first-party"
    case thirdParty = "third-party"
}

/// The kind of frame a content blocker's rule is about.
enum LoadContext: String {
    case topFrame = "top-frame"
    case childFrame = "child-frame"
}

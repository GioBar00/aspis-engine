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

/// An option that asks for more than a block or an exception. A rule with one that Aspis cannot apply is left out, because without it the
/// rule would do too much.
public struct Modifier: Hashable, Sendable {
    public enum Kind: String, Sendable {
        case removeParam, redirect, redirectRule, contentPolicy, urlSkip
        /// The hosts a request goes to, and those it does not go to.
        case to, denyAllow
        /// Which hiding rules an exception turns off.
        case genericHide, specificHide, elementHide
        /// Not for Aspis. The value is the whole option.
        case other
    }

    public let kind: Kind
    /// What is behind the `=`, nil without one.
    public let value: String?

    /// The parts of the value, without empty ones.
    func words(separator: Character) -> [String] { value?.split(separator: separator).map(String.init) ?? [] }
}

/// What an option of a network rule means.
enum FilterOption {
    /// With `~` in front it leaves the type out.
    case type(ResourceTypes)
    case party(LoadType)
    case sites
    case everyType
    case important, badFilter, matchCase
    /// Says something to people only.
    case remark
    case modifier(Modifier.Kind)

    /// Every option of uBlock Origin and AdGuard, also those Aspis has no use for: they tell where the options of a rule begin.
    private static let named: [String: FilterOption] = {
        var options: [String: FilterOption] = [
            "script": .type(.script), "image": .type(.image), "stylesheet": .type(.styleSheet), "css": .type(.styleSheet),
            "xmlhttprequest": .type(.fetch), "xhr": .type(.fetch), "fetch": .type(.fetch),
            "font": .type(.font), "media": .type(.media), "popup": .type(.popup), "ping": .type(.ping), "beacon": .type(.ping),
            "websocket": .type(.websocket), "other": .type(.other), "object": .type(.other), "object-subrequest": .type(.other),
            "document": .type(.page), "doc": .type(.page), "subdocument": .type(.frame), "frame": .type(.frame),
            "third-party": .party(.thirdParty), "3p": .party(.thirdParty), "first-party": .party(.firstParty), "1p": .party(.firstParty),
            "domain": .sites, "from": .sites, "all": .everyType,
            "important": .important, "badfilter": .badFilter, "match-case": .matchCase, "reason": .remark,
            "removeparam": .modifier(.removeParam), "redirect": .modifier(.redirect), "redirect-rule": .modifier(.redirectRule),
            "csp": .modifier(.contentPolicy), "urlskip": .modifier(.urlSkip), "to": .modifier(.to), "denyallow": .modifier(.denyAllow),
            "generichide": .modifier(.genericHide), "ghide": .modifier(.genericHide),
            "specifichide": .modifier(.specificHide), "shide": .modifier(.specificHide),
            "elemhide": .modifier(.elementHide), "ehide": .modifier(.elementHide),
        ]
        for name in [
            "popunder", "strict3p", "strict1p", "ipaddress", "method", "header", "app", "network", "inline-script", "inline-font", "empty", "mp4",
            "webrtc", "genericblock", "content", "jsinject", "urlblock", "extension", "stealth", "cname", "cookie", "hls", "jsonprune", "xmlprune",
            "permissions", "rewrite", "queryprune", "removeheader", "replace", "uritransform"
        ] { options[name] = .modifier(.other) }
        return options
    }()

    private static let longestName = named.keys.map(\.utf8.count).max() ?? 0

    /// Nil for a name that no blocker has.
    init?(named name: Bytes) {
        guard !name.isEmpty, name.count <= Self.longestName, let option = Self.named[String(name).lowercased()] else { return nil }
        self = option
    }
}

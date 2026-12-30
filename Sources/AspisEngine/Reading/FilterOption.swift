// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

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

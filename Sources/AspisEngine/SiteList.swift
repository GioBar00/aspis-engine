// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// One entry in the website list of a rule: what stands before `##`, or behind `$domain=`.
public enum Site: Hashable, Sendable {
    /// A website with all below it, an address, or the ending of many names.
    case domain(String)
    /// `google.*`
    case entity(EntityDomain)
    /// `/manga[0-9]+\.net/`
    case pattern(DomainPattern)
    /// `example.com>>`: the frames inside pages of this website or entity, whatever they show. Only Aspis: Extra can tell.
    case framesWithin(String)
    /// Nothing that Aspis understands. It is kept, because a rule without it could apply on more websites.
    case unknown

    /// The entry as the lists write it, which is also how Aspis: Extra knows it.
    var key: String? {
        switch self {
        case .domain(let name): name
        case .entity(let entity): entity.name + ".*"
        case .pattern(let pattern): pattern.key
        case .framesWithin(let site): site + ">>"
        case .unknown: nil
        }
    }
}

/// The websites a rule names, and those it leaves out: `google.*,~mail.google.com`.
public struct SiteList: Hashable, Sendable {
    public var included: [Site] = []
    public var excluded: [Site] = []

    public static let everywhere = SiteList()

    public var includedDomains: [String] { included.compactMap(\.domain) }
    public var excludedDomains: [String] { excluded.compactMap(\.domain) }
    var includedEntities: [EntityDomain] { included.compactMap(\.entity) }
    var excludedEntities: [EntityDomain] { excluded.compactMap(\.entity) }
    var patterns: [DomainPattern] { included.compactMap(\.pattern) }

    /// The included domains, with each entity under the common suffixes.
    var expandedDomains: [String] { includedDomains + includedEntities.flatMap(\.expandedDomains) }

    var includedKeys: [String] { included.compactMap(\.key) }
    var excludedKeys: [String] { excluded.compactMap(\.key) }

    /// Whether every entry is a plain domain.
    public var hasOnlyDomains: Bool { (included + excluded).allSatisfy { $0.domain != nil } }

    /// Whether the rule would apply on more websites if only its plain domains counted.
    public var widensWithoutOthers: Bool {
        excluded.contains { $0.domain == nil } || (!included.isEmpty && !included.contains { $0.domain != nil })
    }

    /// Whether Aspis: Extra, which knows every entry with a key, would still apply the rule on more websites.
    var widensInExtension: Bool { excluded.contains(.unknown) || (!included.isEmpty && included.allSatisfy { $0 == .unknown }) }

    /// The same for Safari's content blockers, which cannot tell what frame is in what page either.
    var widensInSafari: Bool {
        excluded.contains(.unknown) || (!included.isEmpty && included.allSatisfy { site in
            switch site {
            case .framesWithin, .unknown: true
            case .domain, .entity, .pattern: false
            }
        })
    }

    /// The same list whatever order it was written in.
    var sorted: SiteList {
        func sorted(_ sites: [Site]) -> [Site] { sites.count < 2 ? sites : sites.sorted { $0.key ?? "" < $1.key ?? "" } }
        return SiteList(included: sorted(included), excluded: sorted(excluded))
    }
}

private extension Site {
    var domain: String? { if case .domain(let name) = self { name } else { nil } }
    var entity: EntityDomain? { if case .entity(let entity) = self { entity } else { nil } }
    var pattern: DomainPattern? { if case .pattern(let pattern) = self { pattern } else { nil } }
}

extension SiteList {
    /// Adds the entries of a list as a rule has it.
    mutating func append(_ list: Bytes, separator: UInt8) {
        var start = 0
        var index = 0
        var isInPattern = false
        while index <= list.count {
            let byte = index < list.count ? list[index] : separator
            if index == list.count || (byte == separator && !isInPattern) {
                append(entry: list.extracting(list.trimmed(start..<min(index, list.count))), separator: separator)
                start = index + 1
            } else if byte == .backslash {
                index = min(index + 1, list.count - 1)
            } else if byte == .slash {
                // A regular expression can contain the separator.
                isInPattern = !isInPattern && list.extracting(start..<index).allSatisfy { $0 == .tilde || $0 == .space }
            }
            index += 1
        }
    }

    private mutating func append(entry: Bytes, separator: UInt8) {
        guard let first = entry.first else { return }
        if first == .tilde {
            let name = entry.extracting(1..<entry.count)
            let site = Site(name)
            // Neither a pattern nor frames can be left out.
            excluded.append(site ?? .unknown)
        } else if first == .slash {
            let escaped = "\\" + String(UnicodeScalar(separator))
            included.append(DomainPattern(token: String(entry).replacing(escaped, with: String(UnicodeScalar(separator)))).map(Site.pattern) ?? .unknown)
        } else if entry.ends(with: ">>") {
            included.append(Site(entry.extracting(0..<entry.count - 2))?.key.map(Site.framesWithin) ?? .unknown)
        } else {
            included.append(Site(entry) ?? .unknown)
        }
    }
}

private extension Site {
    /// A domain or an entity.
    init?(_ name: Bytes) {
        if DomainNormalizer.isNormalized(name) {
            self = .domain(String(name))
        } else if name.contains(.star) {
            guard let entity = EntityDomain(token: String(name)) else { return nil }
            self = .entity(entity)
        } else {
            guard let domain = DomainNormalizer.ruleScope(String(name)) else { return nil }
            self = .domain(domain)
        }
    }
}

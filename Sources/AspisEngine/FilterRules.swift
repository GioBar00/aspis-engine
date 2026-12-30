// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

@_exported import AspisRuleSlots
import Foundation

/// The kind of frame a content blocker's rule is about.
enum LoadContext: String {
    case topFrame = "top-frame"
    case childFrame = "child-frame"
}

/// A rule about addresses: a block, an exception (`@@`), or one that cancels another (`$badfilter`).
public struct NetworkRule: Hashable, Sendable {
    public var pattern: String
    public var isException = false
    public var isImportant = false
    public var isBadFilter = false
    public var isRegex = false
    public var isCaseSensitive = false
    /// `$all`: every type, pages and popups included, even for a pattern that is not a whole host.
    public var matchesAllTypes = false
    /// Both `$third-party` and `$first-party`.
    public var hasConflictingLoadType = false
    public var loadType: LoadType?
    /// Empty for a rule that names none.
    public var types: ResourceTypes = []
    public var excludedTypes: ResourceTypes = []
    public var sites = SiteList()
    public var modifiers: [Modifier] = []

    /// `@@…$document`: the rule turns blocking off on the pages it matches.
    var isPageException: Bool { isException && types.contains(.page) && !excludedTypes.contains(.page) }

    /// The domain of a `||domain^` rule that has no conditions, whatever it does there.
    var unconditionalDomain: String? {
        guard !isRegex, types.subtracting(.page).isEmpty, excludedTypes.isEmpty, loadType == nil, sites == .everywhere, modifiers.isEmpty else { return nil }
        return WebKitRegexTranslator.extractPureDomain(from: pattern)
    }

    /// The sites (with their subdomains) whose pages an `@@…$generichide` / `$specifichide` / `$elemhide`
    /// rule applies to: `@@||host^`, `@@||name.*^` (the entity under common suffixes), or a rule without
    /// a pattern limited by `$domain=`. `nil` for any other form, which cannot be told apart by site.
    var cosmeticFilteringHosts: [String]? {
        guard sites.excluded.isEmpty, loadType == nil, !isRegex else { return nil }
        let pattern = pattern.lowercased()
        if pattern.isEmpty || pattern == "*" {
            return sites.included.isEmpty || sites.included.contains(.unknown) ? nil : sites.expandedDomains
        }
        guard sites.included.isEmpty, pattern.hasPrefix("||") else { return nil }
        var body = pattern.dropFirst(2)
        if body.hasSuffix("^") { body = body.dropLast() }
        if body.hasSuffix(".*") {
            return EntityDomain(token: String(body)).map(\.expandedDomains)
        }
        return WebKitRegexTranslator.extractPureDomain(from: pattern).map { [$0] }
    }

    /// The rule as a `$badfilter` rule that cancels it has it, whatever order and letters the two are written in.
    var badFilterKey: NetworkRule {
        var key = self
        if !isCaseSensitive { key.pattern = pattern.lowercased() }
        key.isBadFilter = false
        key.isImportant = false
        key.hasConflictingLoadType = false
        key.sites = sites.sorted
        key.modifiers.sort { ($0.kind.rawValue, $0.value ?? "") < ($1.kind.rawValue, $1.value ?? "") }
        return key
    }

    /// What an `@@…$generichide`, `$specifichide` or `$elemhide` rule turns off on the pages it matches, or `nil` for any other rule.
    var cosmeticFilteringException: CosmeticFilteringException? {
        guard isException, !isBadFilter, !modifiers.isEmpty, types.isEmpty, excludedTypes.isEmpty else { return nil }
        var hides = CosmeticFilteringException()
        for modifier in modifiers {
            guard modifier.value == nil else { return nil }
            switch modifier.kind {
            case .genericHide: hides.generic = true
            case .specificHide: hides.specific = true
            case .elementHide: hides = CosmeticFilteringException(generic: true, specific: true)
            default: return nil
            }
        }
        return hides
    }
}

/// The hiding rules that an `@@…$generichide` / `$specifichide` / `$elemhide` rule turns off.
struct CosmeticFilteringException {
    /// Rules without a domain (`##.ad`).
    var generic = false
    /// Rules for named sites (`example.com##.ad`).
    var specific = false
}

/// A rule about parts of a page: `##selector`, or `#@#selector` for an exception.
public struct CosmeticRule: Hashable, Sendable {
    public let selector: String
    public let isException: Bool
    public let sites: SiteList
}

/// A rule about parts of a page that only Aspis: Extra can find, such as `##.post:has-text(Ad)`.
public struct ProceduralRule: Hashable, Sendable {
    public let selector: String
    /// What the selector says, for each of its alternatives.
    let chains: [CompiledProceduralChain]
    public let isException: Bool
    public let sites: SiteList
}

/// A rule that runs a scriptlet: `domain##+js(name, arg1, arg2)`.
public struct ScriptletRule: Hashable, Sendable {
    public let name: String
    public let arguments: [String]
    public let isException: Bool
    public let sites: SiteList
}

/// Why a rule is not in Safari's content blockers.
public enum SkipReason: String, Codable, Sendable, Hashable {
    case htmlFilter
    case unsupportedModifier
    case unsupportedRegex
    case nonASCIIDomainOrPattern
    case invalidSelector
    /// Hides whatever happens to be at one place of the page.
    case positionOnly
    case mixedDomainConstraints
    case unsupportedDomainConstraint
    case unsupportedExtendedSyntax
    case emptyPattern
    case cancelledByBadFilter
    case slotRuleLimitExceeded
}

/// The rules of one list, each as its kind.
public struct ParsedFilterList: Sendable {
    /// The `listID` of the rules someone wrote in Aspis.
    public static let ownRulesID = "user-custom-rules"

    public let listID: String
    public let slot: ContentBlockerSlot
    public internal(set) var networkRules: [NetworkRule] = []
    /// Those that Safari itself can apply.
    public internal(set) var cosmeticRules: [CosmeticRule] = []
    public internal(set) var proceduralRules: [ProceduralRule] = []
    public internal(set) var scriptletRules: [ScriptletRule] = []
    /// Names from a hosts file or a list of names. Each is a block for Safari and a name for the DNS Shield.
    public internal(set) var hosts: [String] = []
    /// How many rules were left out, and why.
    public internal(set) var skipped: [SkipReason: Int] = [:]

    mutating func skip(_ reason: SkipReason) { skipped[reason, default: 0] += 1 }
}

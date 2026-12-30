// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md
import AspisRuleSlots

/// A selector whose elements are hidden.
struct Hide: Sendable {
    let selector: String
    /// Whether it can share a rule with others: see `CSSSelectorValidator`.
    let isChunkSafe: Bool
}

/// Where hiding rules apply. Those with the same scope share native rules.
struct HidingScope: Hashable, Comparable, Sendable {
    /// The frames a rule for named websites is about. WebKit's `if-domain` looks at the top page, while uBlock Origin applies a site's rules
    /// in the frames that show that site, which a `url-filter` on the frame's own address does.
    enum Frame: Hashable, Sendable {
        case host
        case entity(EntityDomain)
        /// One of the expressions of a `DomainPattern`, which is its name, too.
        case pattern
    }

    /// Empty for a rule that applies on every page.
    let name: String
    /// Nil for a rule that applies on every page.
    let frame: Frame?
    /// As in `unless-domain`, which looks at the top page.
    let unlessDomain: [String]
    /// Whether someone hides it themselves, and only on named websites. Those rules have a place of their own.
    var isOwn = false

    init(name: String = "", frame: Frame? = nil, unless names: some Collection<String>) {
        self.name = name
        self.frame = frame
        unlessDomain = names.isEmpty ? [] : SafariContentBlockerRule.domains(names)
    }

    var urlFilter: String {
        switch frame {
        case nil: ".*"
        case .host: WebKitRegexTranslator.regexForDomain(name)
        case .entity(let entity): entity.urlFilter
        case .pattern: name
        }
    }

    static func < (one: Self, other: Self) -> Bool {
        one.name == other.name ? one.unlessDomain.lexicographicallyPrecedes(other.unlessDomain) : one.name < other.name
    }
}

/// The `#@#` rules of all lists.
struct HidingExceptions: Sendable {
    /// What the rules for one selector leave out.
    struct Exception: Sendable {
        /// `#@#.ad`
        var isEverywhere = false
        /// `example.com#@#.ad`
        var hosts: Set<String> = []
        var entities: Set<EntityDomain> = []
        /// `~example.com#@#.ad` turns the selector off everywhere except here. Never treated as global.
        var onlyKeptOn: Set<String> = []
    }

    private var bySelector: [String: Exception] = [:]
    /// How many rules name websites in a way Safari cannot.
    private(set) var unsupportedCount = 0

    init(_ lists: [ParsedFilterList]) {
        for list in lists { for rule in list.cosmeticRules where rule.isException { add(rule) } }
    }

    subscript(selector: String) -> Exception? { bySelector[selector] }

    private mutating func add(_ rule: CosmeticRule) {
        let hosts = rule.sites.includedDomains, entities = rule.sites.includedEntities
        let hasOnlyOthers = !rule.sites.included.isEmpty && hosts.isEmpty && entities.isEmpty
        if rule.sites.widensInSafari || !rule.sites.excludedEntities.isEmpty || hasOnlyOthers {
            unsupportedCount += 1
        } else if !rule.sites.included.isEmpty {
            bySelector[rule.selector, default: .init()].hosts.formUnion(hosts)
            bySelector[rule.selector, default: .init()].entities.formUnion(entities)
        } else if rule.sites.excluded.isEmpty {
            bySelector[rule.selector, default: .init()].isEverywhere = true
        } else {
            bySelector[rule.selector, default: .init()].onlyKeptOn.formUnion(rule.sites.excludedDomains)
        }
    }
}

extension SafariPart {
    mutating func add(_ rule: CosmeticRule) {
        if rule.sites.widensInSafari { return skip(.unsupportedDomainConstraint) }
        let exception = exceptions.hiding[rule.selector]
        if exception?.isEverywhere == true { return }
        let check = CSSSelectorValidator.check(rule.selector)
        guard check.isValid else { return skip(.invalidSelector) }

        let hide = Hide(selector: rule.selector, isChunkSafe: check.isChunkSafe)
        if rule.sites == .everywhere, exception == nil {
            hides.append((HidingScope(unless: []), hide))
        } else {
            for var scope in scopes(for: rule.sites, exception: exception ?? .init()) {
                scope.isOwn = isOwn && scope.frame != nil
                hides.append((scope, hide))
            }
        }
    }

    /// One scope for each site a rule names. Exceptions that WebKit can express go into `unless-domain`.
    private func scopes(for sites: SiteList, exception: HidingExceptions.Exception) -> [HidingScope] {
        var hosts = sites.includedDomains
        var entities = sites.includedEntities
        let excludedHosts = Set(sites.excludedDomains).union(exception.hosts)
        let excludedEntities = Set(sites.excludedEntities).union(exception.entities)

        let keepOnly = exception.onlyKeptOn
        if !keepOnly.isEmpty {
            if sites.included.isEmpty {
                hosts = keepOnly.sorted()
            } else {
                hosts = hosts.filter { host in keepOnly.contains { DomainNormalizer.domain(host, matchesScope: $0) } }
                entities = []
            }
        } else if sites.included.isEmpty {
            return [HidingScope(unless: excludedHosts.union(excludedEntities.flatMap(\.expandedDomains)))]
        }

        let sitesWithoutHides = exceptions.sitesWithoutHides
        var scopes: [HidingScope] = []
        for host in hosts.count < 2 ? hosts : Set(hosts).sorted() where !sitesWithoutHides.covers(host) {
            var unless = sitesWithoutHides.hosts(below: host)
            if !excludedHosts.isEmpty || !excludedEntities.isEmpty {
                if excludedHosts.contains(where: { DomainNormalizer.domain(host, matchesScope: $0) })
                    || excludedEntities.contains(where: { $0.matches(host: host) }) { continue }
                unless += (excludedHosts.union(excludedEntities.flatMap(\.expandedDomains))).filter { DomainNormalizer.domain($0, matchesScope: host) }
            }
            scopes.append(HidingScope(name: host, frame: .host, unless: unless))
        }
        for entity in Set(entities).sorted() {
            if excludedEntities.contains(where: { entity.isCovered(by: $0) })
                || (!sitesWithoutHides.isEmpty && entity.expandedDomains.allSatisfy(sitesWithoutHides.covers)) { continue }
            let unless = excludedHosts.filter { entity.matches(host: $0) }
                .union(sitesWithoutHides.hosts(of: entity))
                .union(excludedEntities.filter { $0.isCovered(by: entity) }.flatMap(\.expandedDomains))
            scopes.append(HidingScope(name: entity.name + ".*", frame: .entity(entity), unless: unless))
        }
        let patterns = keepOnly.isEmpty ? Set(sites.patterns.flatMap(\.urlFilters)).sorted() : []
        return scopes + patterns.map { HidingScope(name: $0, frame: .pattern, unless: excludedHosts) }
    }
}

/// The native hiding rules of one blocker.
///
/// Selectors with the same scope share rules of a limited size, which saves tens of thousands of rules with the large lists. WebKit drops a
/// whole `css-display-none` rule when one selector in it fails to parse, so a selector that is not `isChunkSafe` gets a rule of its own: if a
/// WebKit release rejects it, only that selector is lost.
struct HidingRules: Sendable {
    /// For every page.
    private(set) var generic: [WrittenRule] = []
    /// For named sites.
    private(set) var specific: [WrittenRule] = []
    /// Those someone hides themselves on named sites.
    private(set) var own: [WrittenRule] = []

    init(_ parts: [SafariPart], maxSelectors: Int, maxBytes: Int) {
        var groups: [HidingScope: [Hide]] = [:]
        for part in parts { for (scope, hide) in part.hides { groups[scope, default: []].append(hide) } }
        let sorted = groups.sorted { $0.key < $1.key }
        let rules = sorted.concurrentMap(chunk: 256) { Self.rules(for: $0.value, in: $0.key, maxSelectors: maxSelectors, maxBytes: maxBytes) }
        for (group, rules) in zip(sorted, rules) {
            if group.key.isOwn { own += rules } else if group.key.frame == nil { generic += rules } else { specific += rules }
        }
    }

    private static func rules(for hides: [Hide], in scope: HidingScope, maxSelectors: Int, maxBytes: Int) -> [WrittenRule] {
        // A site's hides match only the frame's own document load: WebKit adds a hiding rule's selectors for every load it matches, so a
        // widget's image on another site would otherwise bring the widget's hides there. Generic hides keep no type: only a rule with no
        // condition at all also applies to frames a script writes (`about:blank`), which have no load of their own.
        let trigger = SafariContentBlockerRule.Trigger(
            urlFilter: scope.urlFilter, unlessDomain: scope.unlessDomain.isEmpty ? nil : scope.unlessDomain, resourceType: scope.frame == nil ? nil : ["document"]
        )
        var writer = JSONWriter()
        var rules: [WrittenRule] = []
        func write(_ selectors: String) {
            rules.append(WrittenRule(.init(trigger: trigger, action: .init(type: .cssDisplayNone, selector: selectors)), with: &writer))
        }

        var shared = "", count = 0, last: String?
        for hide in hides.count < 2 ? hides : hides.sorted(by: { $0.selector < $1.selector }) where hide.selector != last {
            last = hide.selector
            guard hide.isChunkSafe else {
                write(hide.selector)
                continue
            }
            if count > 0, count >= maxSelectors || shared.utf8.count + 2 + hide.selector.utf8.count > maxBytes {
                write(shared)
                (shared, count) = ("", 0)
            }
            if count > 0 { shared += ", " }
            shared += hide.selector
            count += 1
        }
        if count > 0 { write(shared) }
        return rules
    }
}

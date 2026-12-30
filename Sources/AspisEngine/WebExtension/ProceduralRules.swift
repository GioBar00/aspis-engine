// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// The procedural hiding rules of all lists, such as `##.post:has-text(Ad)`, by website.
struct ProceduralRules {
    private(set) var bySite: [String: Unique<CompiledProceduralRule>] = [:]
    /// Those for every website.
    private(set) var global = Unique<CompiledProceduralRule>()

    /// The `#@#` rules for one selector.
    private struct Exception {
        var sites = SiteExceptions()
        var names: Set<String> = []
        /// `~example.com#@#…` turns the selector off everywhere except here.
        var onlyKeptOn: Set<String> = []
    }

    private enum Outcome {
        case none
        case global([CompiledProceduralRule])
        case sites([(site: String, rules: [CompiledProceduralRule])])
    }

    init(_ lists: [ParsedFilterList], badFilters: BadFilters, exemptSites: Set<String>) {
        let hideExceptions = CosmeticFilteringExceptions(lists, badFilters: badFilters)
        let sitesWithoutGeneric = exemptSites.union(hideExceptions.genericHosts)
        add(
            lists.filter { !$0.isOwn }, exceptions: lists,
            sitesWithoutGeneric: sitesWithoutGeneric, sitesWithoutSpecific: exemptSites.union(hideExceptions.specificHosts)
        )

        // What someone hides themselves on a website stays hidden, whatever the lists except.
        let own = lists.filter(\.isOwn), ownBadFilters = BadFilters(own)
        let ownSitesWithoutSpecific = CosmeticFilteringExceptions(own, badFilters: ownBadFilters).specificHosts
            .union(WebExtensionCompiler.exemptSites(in: own, badFilters: ownBadFilters))
        add(own, exceptions: own, sitesWithoutGeneric: sitesWithoutGeneric, sitesWithoutSpecific: ownSitesWithoutSpecific)
    }

    /// - Parameter exceptionLists: Those whose `#@#` rules count.
    /// - Parameter sitesWithoutGeneric: Without the rules for every website, for example because of `@@||host^$generichide`. Other patterns cannot
    ///   be told apart by host here.
    /// - Parameter sitesWithoutSpecific: Without the rules for named websites, because of `$specifichide` or `$document`.
    private mutating func add(
        _ lists: [ParsedFilterList], exceptions exceptionLists: [ParsedFilterList], sitesWithoutGeneric: Set<String>, sitesWithoutSpecific: Set<String>
    ) {
        let rules = lists.flatMap(\.proceduralRules)
        let exceptions = Self.exceptions(in: exceptionLists.lazy.flatMap(\.proceduralRules).filter(\.isException))
        let sortedSitesWithoutGeneric = sitesWithoutGeneric.sortedOrNil
        let sitesWithoutSpecific = SiteExceptions(sitesWithoutSpecific)

        let outcomes = rules.filter { !$0.isException }.concurrentMap(chunk: 32) { rule -> Outcome in
            let exception = exceptions[rule.selector]
            if exception?.sites.isEverywhere == true { return .none }
            func compiled(excluding sites: [String]?) -> [CompiledProceduralRule] {
                rule.chains.map { .init(raw: "##\(rule.selector)", baseSelector: $0.baseSelector, steps: $0.steps, excludedDomains: sites) }
            }

            var includes = rule.sites.includedKeys
            if let keepOnly = exception?.onlyKeptOn, !keepOnly.isEmpty {
                if includes.isEmpty {
                    includes = keepOnly.sorted()
                } else {
                    includes = includes.filter { SiteKey($0).scopes.contains(where: keepOnly.contains) }
                    if includes.isEmpty { return .none }
                }
            }
            let excludes = rule.sites.excludedKeys

            if includes.isEmpty {
                let own = Set(excludes).union(exception?.names ?? [])
                return .global(compiled(excluding: own.isEmpty ? sortedSitesWithoutGeneric : own.union(sitesWithoutGeneric).sorted()))
            }
            let all = [sitesWithoutSpecific, exception?.sites, excludes.isEmpty ? nil : SiteExceptions(excludes)].compactMap(\.self)
            return .sites(includes.compactMap { site in
                let key = SiteKey(site)
                // Exact or parent-domain `#@#` exception suppresses this domain
                if all.contains(where: { $0.cover(key) }) { return nil }
                // Retain only subdomain exclusions relevant to `domain`
                return (site, compiled(excluding: Set(all.flatMap { $0.narrowing(key) }).sortedOrNil))
            })
        }
        for outcome in outcomes {
            switch outcome {
            case .none: break
            case .global(let rules): for rule in rules { global.append(rule) }
            case .sites(let sites): for (site, rules) in sites { for rule in rules { bySite[site, default: .init()].append(rule) } }
            }
        }
    }

    private static func exceptions(in rules: some Sequence<ProceduralRule>) -> [String: Exception] {
        var exceptions: [String: Exception] = [:]
        for rule in rules {
            var exception = exceptions[rule.selector] ?? .init()
            let names = rule.sites.includedKeys, others = rule.sites.excludedKeys
            if !names.isEmpty {
                for name in names { exception.sites.insert(name) }
                exception.names.formUnion(names)
            } else if others.isEmpty {
                exception.sites.isEverywhere = true
            } else {
                exception.onlyKeptOn.formUnion(others)
            }
            exceptions[rule.selector] = exception
        }
        return exceptions
    }
}

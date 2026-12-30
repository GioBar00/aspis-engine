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

    /// - Parameter exemptSites: Those without any procedural rule.
    /// - Parameter hideExceptions: `@@||host^$generichide` turns off the generic rules on `host`, `$specifichide` the site-specific ones, and
    ///   `$elemhide` both. Other patterns cannot be told apart by host here.
    init(_ lists: [ParsedFilterList], exemptSites: Set<String>, hideExceptions: CosmeticFilteringExceptions) {
        let rules = lists.flatMap(\.proceduralRules)
        let exceptions = Self.exceptions(in: rules.lazy.filter(\.isException))
        let sitesWithoutGeneric = exemptSites.union(hideExceptions.genericHosts)
        let sortedSitesWithoutGeneric = sitesWithoutGeneric.sortedOrNil
        let sitesWithoutSpecific = SiteExceptions(exemptSites.union(hideExceptions.specificHosts))

        let outcomes = rules.filter { !$0.isException && !$0.sites.widensInExtension }.concurrentMap(chunk: 32) { rule -> Outcome in
            let exception = exceptions[rule.selector]
            if exception?.sites.isEverywhere == true { return .none }
            guard let chains = ProceduralSelectorParser.chains(of: rule.selector) else { return .none }
            func compiled(excluding sites: [String]?) -> [CompiledProceduralRule] {
                chains.map { .init(raw: "##\(rule.selector)", baseSelector: $0.baseSelector, steps: $0.steps, excludedDomains: sites) }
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
                // Only allow global procedural rules with a concrete, non-wildcard base selector
                guard chains.allSatisfy({ !$0.baseSelector.isEmpty && $0.baseSelector != "*" }) else { return .none }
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

    private static func exceptions(in rules: some Sequence<CosmeticRule>) -> [String: Exception] {
        var exceptions: [String: Exception] = [:]
        for rule in rules where !rule.sites.widensInExtension {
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

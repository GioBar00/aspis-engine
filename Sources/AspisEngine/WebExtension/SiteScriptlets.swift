// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// The scriptlets of all lists by website.
struct SiteScriptlets {
    private(set) var scriptlets: [String: Unique<CompiledScriptletInvocation>] = [:]
    private(set) var clicks: [String: Unique<ClickRule>] = [:]
    private(set) var unsupportedCount = 0

    /// What a `#@#+js(…)` rule switches off.
    private struct Use: Hashable {
        /// `nil` for every scriptlet (`#@#+js()`).
        var scriptlet: AuditedScriptlet?
        /// Empty for every use of the scriptlet.
        var arguments: [String] = []
    }

    private enum Outcome {
        case none, unsupported
        case scriptlet([(site: String, rule: CompiledScriptletInvocation)])
        case click([(site: String, rule: ClickRule)])
    }

    /// - Parameter exemptSites: Those without any scriptlet.
    init(_ lists: [ParsedFilterList], badFilters: BadFilters, exemptSites: SiteExceptions, trustedListIDs: Set<String>) {
        let rules = lists.flatMap { list in
            let isTrusted = trustedListIDs.contains(list.listID)
            // Some network rules ask for what only a script in the page can do.
            let others = list.networkRules.filter { !$0.modifiers.isEmpty && !badFilters.cancels($0) }.concurrentMap(chunk: 64, \.scriptletRules)
            return (list.scriptletRules + others.joined()).map { (rule: $0, isTrusted: isTrusted) }
        }
        let exceptions = Self.exceptions(in: rules.lazy.map(\.rule).filter(\.isException))
        // `#@#+js()` switches every scriptlet off, and then none counts as unsupported.
        if exceptions[Use()]?.isEverywhere == true { return }

        let outcomes = rules.filter { !$0.rule.isException }.concurrentMap(chunk: 64) { rule, isTrusted -> Outcome in
            // `trusted-…` scriptlets are only for the trusted lists.
            guard let scriptlet = AuditedScriptlet.resolve(rule, inTrustedList: isTrusted) else { return .unsupported }
            if rule.sites.widensInExtension { return .none }

            // The sites without this rule: page-wide `@@||example.com^$document`, and matching `#@#+js()`.
            let uses: Set = [Use(), Use(scriptlet: scriptlet), Use(scriptlet: scriptlet, arguments: rule.arguments)]
            let all = [exemptSites] + uses.compactMap { exceptions[$0] }
            // For safety and performance, scriptlets must be scoped to at least one site.
            let sites = rule.sites.includedKeys.compactMap { site -> (site: String, excluded: [String]?)? in
                let key = SiteKey(site)
                // An exception for a site also holds below it (e.g., `example.com#@#+js()` suppresses `sub.example.com##+js(...)`)
                if all.contains(where: { $0.cover(key) }) { return nil }
                return (site, Set(rule.sites.excludedKeys + all.flatMap { $0.narrowing(key) }).sortedOrNil)
            }
            if !scriptlet.runsInPage, let click = ClickRule(arguments: rule.arguments) {
                return .click(sites.map { site, excluded in
                    var click = click
                    click.excludedDomains = excluded
                    return (site, click)
                })
            }
            return .scriptlet(sites.map { ($0, .init(name: scriptlet.name, args: rule.arguments, excludedDomains: $1)) })
        }
        for outcome in outcomes {
            switch outcome {
            case .none: break
            case .unsupported: unsupportedCount += 1
            case .scriptlet(let rules): for (site, rule) in rules { scriptlets[site, default: .init()].append(rule) }
            case .click(let rules): for (site, rule) in rules { clicks[site, default: .init()].append(rule) }
            }
        }
    }

    private static func exceptions(in rules: some Sequence<ScriptletRule>) -> [Use: SiteExceptions] {
        var exceptions: [Use: SiteExceptions] = [:]
        for rule in rules where !rule.sites.widensInExtension {
            // `~bad.com#@#+js(…)` leaves bad.com out of the exception. Not supported, so the scriptlet stays on.
            let names = rule.sites.includedKeys
            if names.isEmpty && !rule.sites.excluded.isEmpty { continue }
            let scriptlet = AuditedScriptlet.resolve(rule.name)
            guard rule.name.isEmpty || scriptlet != nil else { continue }
            let use = rule.name.isEmpty ? Use() : Use(scriptlet: scriptlet, arguments: rule.arguments)
            if names.isEmpty { exceptions[use, default: .init()].isEverywhere = true }
            for name in names { exceptions[use, default: .init()].insert(name) }
        }
        return exceptions
    }
}

extension Set<String> {
    /// In order, or nil without any.
    var sortedOrNil: [String]? { isEmpty ? nil : sorted() }
}

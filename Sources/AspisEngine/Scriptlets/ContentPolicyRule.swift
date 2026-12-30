// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

/// A rule with `$csp`, which gives a page a Content Security Policy: what the page itself may not do. Safari lets no extension change the
/// headers of a page, so the scriptlet `forbid` takes away what a policy most often forbids. Empty for any other policy.
enum ContentPolicyRule {
    /// What a page may no longer do, as `forbid` names it.
    enum Ability: String, CaseIterable {
        /// Scripts beside the page, which some websites use to reach ads around a blocker, or to compute on the visitor's device.
        case workers
        /// New windows and tabs.
        case windows
    }

    static func scriptletRules(for rule: NetworkRule) -> [ScriptletRule] {
        guard !rule.isBadFilter, rule.isAboutWholeSites, rule.types.subtracting(.page).isEmpty,
              rule.modifiers.count == 1, let modifier = rule.modifiers.first, modifier.kind == .contentPolicy,
              let policy = modifier.value.flatMap({ $0.isEmpty ? nil : $0.lowercased() }) ?? (rule.isException ? "" : nil),
              let sites = rule.namedSites
        else { return [] }
        if rule.isException {
            return [ScriptletRule(name: "forbid", arguments: [], isException: true, sites: sites)]
        }
        return forbidden(by: policy).map {
            ScriptletRule(name: "forbid", arguments: [$0.rawValue], isException: false, sites: sites)
        }
    }

    /// Nothing if the policy forbids more than these, because half of it could break the page.
    private static func forbidden(by policy: String) -> [Ability] {
        var abilities: [Ability] = []
        for directive in policy.split(separator: ";") {
            let words = directive.split(separator: " ")
            switch words.first {
            case nil: continue
            case "worker-src" where words.dropFirst() == ["'none'"]: abilities.append(.workers)
            // The lists use it only against windows, and allow the rest one by one.
            case "sandbox" where !words.contains("allow-popups") && ["allow-scripts", "allow-same-origin", "allow-forms"].allSatisfy({ words.contains(Substring($0)) }):
                abilities.append(.windows)
            default: return []
            }
        }
        return abilities
    }
}

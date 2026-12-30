// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

public import Foundation

/// Turns what Safari's content blockers cannot do into the rules of Aspis: Extra: scriptlets, procedural hiding rules and `$removeparam`.
public struct WebExtensionCompiler: Sendable {
    /// Safari allows 30,000, but counts the old rules too while they are replaced, up to version 27.3.
    public static let maxDNRRules = 10_000

    /// How many websites all list rules may name together. Safari makes one more rule of its own for each, and its compiler needs gigabytes
    /// for some hundred thousand. All lists that Aspis offers together name about 2,000.
    static let maxDNRWebsites = 10_000

    /// The built-in tracking-parameter rules have the IDs from 1, one per parameter, and the list rules the
    /// IDs from here. The extension installs the built-in ones alone if Safari rejects the list rules.
    public static let firstListDNRRuleID = 10_000

    /// For the rules that leave websites alone, which stay when Safari rejects the list rules.
    static let firstSparingDNRRuleID = firstListDNRRuleID - 10

    /// Every `$removeparam` rule shares one priority. Safari then applies all the rules that match a URL;
    /// with different priorities it applied only the highest, so the list rules hid the built-in one.
    public static let removeParamDNRPriority = 1

    /// Lists permitted to invoke privileged `trusted-*` scriptlets, such as `trusted-replace-{fetch,xhr}-response`
    /// and `trusted-set-cookie`. A list that someone adds is not among them.
    public static let defaultTrustedListIDs: Set<String> = [
        "starter-extra",
        "ublock-filters",
        "ublock-privacy",
        "ublock-badware",
        "ublock-annoyances-cookies",
        "ublock-annoyances-others",
        "ublock-unbreak",
        "ublock-quick-fixes",
        ParsedFilterList.ownRulesID
    ]

    /// Built-in high-confidence tracking query parameters stripped when tracking cleanup is enabled.
    public static let baselineTrackingParams: [String] = [
        "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "utm_id",
        "fbclid", "gclid", "gbraid", "wbraid", "dclid", "msclkid", "yclid",
        "mc_cid", "mc_eid", "igshid", "_hsenc", "_hsmi", "mkt_tok", "ref_src"
    ]

    public init() {}

    public func compile(
        parsedLists: [ParsedFilterList],
        allowlistedDomains: [String] = [],
        enableBaselineTrackingCleanup: Bool = true,
        trustedListIDs: Set<String> = Self.defaultTrustedListIDs,
        now: Date = .now
    ) -> WebExtensionRuleBundle {
        // 1. What applies across all lists: `$badfilter`, and `@@||site^$document`.
        // Sites the lists exempt with `@@||site^$document` lose their scriptlets and procedural rules here.
        // Sites the user paused do not: the extension checks the pause list on every page, so resuming a
        // site needs no recompile. Only the DNR rules, which run outside the extension's scripts, exclude them.
        let badFilters = BadFilters(parsedLists)
        let exemptSites = Self.exemptSites(in: parsedLists, badFilters: badFilters)

        // 2. What scripts in the page do
        let scriptlets = SiteScriptlets(parsedLists, badFilters: badFilters, exemptSites: SiteExceptions(exemptSites), trustedListIDs: trustedListIDs)
        let procedural = ProceduralRules(
            parsedLists, exemptSites: exemptSites, hideExceptions: CosmeticFilteringExceptions(parsedLists, badFilters: badFilters)
        )

        // 3. `$removeparam` as MV3 declarativeNetRequest
        let normalizedAllowlist = allowlistedDomains.compactMap {
            DomainNormalizer.normalizeDomain($0, stripSchemeAndPath: true, allowIPv4: true)
        }
        let dnrRules = compileRemoveParamDNRRules(
            parsedLists: parsedLists,
            badFilters: badFilters,
            exemptSites: exemptSites.union(normalizedAllowlist),
            enableBaselineTrackingCleanup: enableBaselineTrackingCleanup
        )

        // 4. Tracking pages to skip (`$urlskip`), which only a trusted list may name: another one could send people anywhere
        let skipRules = parsedLists.lazy.filter { trustedListIDs.contains($0.listID) }.flatMap(\.networkRules)
            .filter { !$0.modifiers.isEmpty && !badFilters.cancels($0) }.compactMap(SkipRule.init)

        return WebExtensionRuleBundle(
            scriptletsByDomain: scriptlets.scriptlets.mapValues(\.elements),
            proceduralByDomain: procedural.bySite.mapValues(\.elements),
            globalProcedural: procedural.global.elements,
            clicksByDomain: scriptlets.clicks.mapValues(\.elements),
            skipRules: Set(skipRules).sorted { ($0.address, $0.steps.joined()) < ($1.address, $1.steps.joined()) },
            dnrRemoveParamRules: dnrRules,
            activeScriptletCount: scriptlets.scriptlets.values.reduce(0) { $0 + $1.elements.count } + scriptlets.clicks.values.reduce(0) { $0 + $1.elements.count },
            unsupportedScriptletCount: scriptlets.unsupportedCount,
            activeProceduralCount: procedural.bySite.values.reduce(procedural.global.elements.count) { $0 + $1.elements.count },
            dnrRuleCount: dnrRules.count { $0.sparedWebsites == nil }
        ).stamped(now)
    }

    private static func exemptSites(in lists: [ParsedFilterList], badFilters: BadFilters) -> Set<String> {
        Set(lists.lazy.filter(\.exemptsWholePages).flatMap(\.networkRules).filter { rule in
            rule.isPageException && !rule.isBadFilter && !rule.isRegex && rule.loadType == nil && rule.sites == .everywhere && rule.modifiers.isEmpty
                && !badFilters.cancels(rule)
        }.compactMap { WebKitRegexTranslator.extractPureDomain(from: $0.pattern) })
    }
}

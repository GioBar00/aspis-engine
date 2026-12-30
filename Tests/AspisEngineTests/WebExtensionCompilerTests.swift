// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

@testable import AspisEngine
import Foundation
import Testing

@Suite("AspisEngine — Layer 2 Web Extension Compiler (Scriptlets, Procedural, DNR)")
struct WebExtensionCompilerTests {

    @Test("AuditedScriptlet resolves official uBO short aliases and rejects unknown names")
    func scriptletAliasResolution() {
        #expect(AuditedScriptlet.resolve("aopr")?.name == "abort-on-property-read")
        #expect(AuditedScriptlet.resolve("aopr.js")?.name == "abort-on-property-read")
        #expect(AuditedScriptlet.resolve("acs")?.name == "abort-current-script")
        #expect(AuditedScriptlet.resolve("set")?.name == "set-constant")
        #expect(AuditedScriptlet.resolve("aeld")?.name == "addEventListener-defuser")
        #expect(AuditedScriptlet.resolve("nostif")?.name == "no-setTimeout-if")
        #expect(AuditedScriptlet.resolve("trusted-rpfr")?.name == "trusted-replace-fetch-response")
        #expect(AuditedScriptlet.resolve("rmnt")?.name == "remove-node-text")
        #expect(AuditedScriptlet.resolve("unknown-evil-eval") == nil)
    }

    @Test("The keys under which rules for an entity are found")
    func entityKeys() {
        #expect(EntityDomain.keys(ofHost: "www.google.co.uk") == ["www.google.co.*", "google.co.*", "co.*", "www.google.*", "google.*"])
        #expect(EntityDomain.keys(ofHost: "a.example.com") == ["a.example.*", "example.*"])
    }

    @Test("A list that is off by default adds only hosts to the snapshot that have nothing to do with those there")
    func optionalListsInSnapshot() {
        func bundles(_ rules: String) -> [WebExtensionRuleBundle] {
            [WebExtensionCompiler().compile(parsedLists: [FilterParser().parse(rules, listID: "s", slot: .ads)])]
        }
        let snapshot = ScriptletSnapshot.build(
            from: bundles("both.com,www.child.com,parent.com##+js(set-constant, a, 1)"),
            optional: [
                bundles("both.com,child.com,www.parent.com,own.com##+js(set-constant, b, 1)"),
                bundles("own.com,www.own.com,other.com##+js(set-constant, c, 1)"),
            ],
            lists: [], generatedAt: "test"
        )
        let rules = snapshot.keys.mapValues { $0.invocations.map { snapshot.invocations[$0].args[0] } }
        #expect(rules == ["both.com": ["a"], "www.child.com": ["a"], "parent.com": ["a"], "own.com": ["b"], "other.com": ["c"]])
    }

    @Test("$removeparam only for the hosts in $to=, or for all others")
    func removeParamHosts() {
        func conditions(_ rule: String) -> [DNRRule.Condition] {
            let list = FilterParser().parse(rule, listID: "x", slot: .privacy)
            return WebExtensionCompiler().compile(parsedLists: [list], enableBaselineTrackingCleanup: false).dnrRemoveParamRules.map(\.condition)
        }
        #expect(conditions("$removeparam=ref,to=a.example|shop.*").map(\.urlFilter) == ["||a.example^*^ref=", "||shop.*^*^ref=", "||shop.*^ref="])
        let others = conditions("$removeparam=ref,to=~a.example")
        #expect(others.map(\.urlFilter) == ["^ref="] && others.map(\.excludedRequestDomains) == [["a.example"]])
        #expect(others.allSatisfy { $0.excludedInitiatorDomains == nil && $0.resourceTypes == ["main_frame"] })
        #expect(conditions("/x/$removeparam=ref,to=a.example").isEmpty)
        #expect(conditions("$removeparam=ref,to=a.example,header=x").isEmpty)
    }

    @Test("The rules for links never name so many websites that Safari's compiler runs out of memory")
    func removeParamWebsites() {
        let others = (1...100).map { "~w\($0).example" }.joined(separator: "|")
        let rules = (1...1_000).map { "||shop\($0).example^$removeparam=ref,domain=\(others)" } + ["||zoo.example^$removeparam=ref"]
        let list = FilterParser().parse(rules.joined(separator: "\n"), listID: "x", slot: .privacy)
        let compiled = WebExtensionCompiler().compile(parsedLists: [list]).dnrRemoveParamRules
        let websites = compiled.reduce(0) { $0 + ($1.condition.excludedInitiatorDomains?.count ?? 0) }
        #expect(websites == WebExtensionCompiler.maxDNRWebsites)
        #expect(compiled.contains { $0.condition.urlFilter?.hasPrefix("||zoo.example^") == true }, "A rule that names none always has room")
    }

    @Test("DNR $removeparam honors $badfilter, @@ exceptions, excludeDomains, loadType, resourceTypes, and deterministic ordering")
    func removeParamDNRCompilation() throws {
        let raw = """
        ||tracker.example.com^$removeparam=ref_id
        ||tracker.example.com^$removeparam=click_token
        ||cancelled.example.com^$removeparam=dead_id
        ||cancelled.example.com^$removeparam=dead_id,badfilter
        ||exempted.example.com^$removeparam=keep_me
        @@||exempted.example.com^$removeparam=keep_me
        ||xhr-api.example.com^$removeparam=trace_id,xhr,3p,domain=~internal.example.com
        ||regex-only.example.com^$removeparam=/^utm_/
        ||order.example.com^$removeparam=p1,domain=a.example|bc.example
        ||order.example.com^$removeparam=p2,domain=ab.example|c.example
        """
        let parsed = FilterParser().parse(raw, listID: "privacy", slot: .privacy)
        let bundle = WebExtensionCompiler().compile(
            parsedLists: [parsed],
            allowlistedDomains: ["trusted.example.ch"],
            enableBaselineTrackingCleanup: true
        )

        // Built-in rules + 2 tracker + xhr-api + 2 domain-ordered rules (cancelled & exempted & regex dropped)
        #expect(bundle.dnrRuleCount == WebExtensionCompiler.baselineTrackingParams.count + 5)

        let baseline = try #require(bundle.dnrRemoveParamRules.first { $0.condition.urlFilter == "^utm_source=" })
        #expect(baseline.action.redirect?.transform.queryTransform.removeParams == ["utm_source"])
        // The website to leave alone is in rules of its own, before all others, and in none of them.
        let sparing = bundle.dnrRemoveParamRules.prefix(2)
        #expect(sparing.map(\.condition.requestDomains) == [["trusted.example.ch"], nil])
        #expect(sparing.map(\.condition.initiatorDomains) == [nil, ["trusted.example.ch"]])
        #expect(sparing.allSatisfy { $0.action.type == "allow" && $0.priority > baseline.priority })
        #expect(baseline.condition.excludedRequestDomains == nil && baseline.condition.excludedInitiatorDomains == nil)

        for param in ["click_token", "ref_id"] {
            let rule = try #require(bundle.dnrRemoveParamRules.first { $0.condition.urlFilter == "||tracker.example.com^*^\(param)=" })
            #expect(rule.action.redirect?.transform.queryTransform.removeParams == [param])
        }

        // `$badfilter` and `@@...$removeparam` cancelled their targets
        #expect(!bundle.dnrRemoveParamRules.contains { $0.condition.urlFilter?.hasPrefix("||cancelled.example.com^") == true })
        #expect(!bundle.dnrRemoveParamRules.contains { $0.condition.urlFilter?.hasPrefix("||exempted.example.com^") == true })

        // `$xhr,3p,domain=~internal.example.com` maps all condition fields accurately
        let xhrRule = try #require(bundle.dnrRemoveParamRules.first { $0.condition.urlFilter == "||xhr-api.example.com^*^trace_id=" })
        #expect(xhrRule.condition.resourceTypes == ["xmlhttprequest"])
        #expect(xhrRule.condition.domainType == "thirdParty")
        #expect(xhrRule.condition.excludedInitiatorDomains == ["internal.example.com"])

        // Deterministic hash across repeated compilations (verifies lexicographicallyPrecedes ordering)
        let bundle2 = WebExtensionCompiler().compile(
            parsedLists: [parsed],
            allowlistedDomains: ["trusted.example.ch"],
            enableBaselineTrackingCleanup: true
        )
        #expect(bundle.sha256 == bundle2.sha256)
    }

    @Test("A $removeparam rule without an address applies to every page, but not to frames or in Safari's blockers")
    func removeParamWithoutAddress() throws {
        let raw = """
        $removeparam=srsltid
        $doc,removeparam=s_cid
        $removeparam=gclid
        $removeparam=ref,domain=shop.example
        $removeparam=kept
        @@$removeparam=kept
        $removeparam=cancelled
        $removeparam=cancelled,badfilter
        $script
        """
        let parsed = FilterParser().parse(raw, listID: "privacy", slot: .privacy)
        #expect(parsed.skippedRules.map(\.raw) == ["$script"])
        let rules = WebExtensionCompiler().compile(parsedLists: [parsed]).dnrRemoveParamRules
        let own = rules.filter { $0.id >= WebExtensionCompiler.firstListDNRRuleID }
        // The built-in rules already have `gclid`.
        #expect(own.compactMap(\.condition.urlFilter) == ["^ref=", "^s_cid=", "^srsltid="])
        #expect(own.map(\.condition.resourceTypes) == [["main_frame", "sub_frame"], ["main_frame"], ["main_frame"]])
        #expect(rules.filter { $0.condition.urlFilter == "^gclid=" }.map(\.condition.resourceTypes) == [["main_frame"]])

        let blockers = SafariRuleCompiler().compile(parsedLists: [parsed])
        #expect(blockers.payloads.values.allSatisfy { $0.ruleCount <= 1 && !String(decoding: $0.jsonData, as: UTF8.self).contains("removeparam") })
    }

    @Test("Security boundary: untrusted remote lists CANNOT invoke trusted-* scriptlets, while trusted lists can")
    func trustedScriptletsRestrictedToTrustedLists() throws {
        let untrustedRaw = """
        bank.example.com##+js(trusted-replace-fetch-response, /balance/, "0", /api/)
        bank.example.com##+js(trusted-replace-xhr-response, /balance/, "0", /api/)
        bank.example.com##+js(trusted-set-cookie, session, hijacked)
        bank.example.com##+js(set-constant, harmlessFlag, false)
        """
        let trustedRaw = """
        video.example.com##+js(trusted-replace-fetch-response, /adBreak/, "", /player/)
        """

        let untrustedParsed = FilterParser().parse(untrustedRaw, listID: "custom-untrusted-remote", slot: .ads)
        let trustedParsed = FilterParser().parse(trustedRaw, listID: "ublock-filters", slot: .ads)

        let bundle = WebExtensionCompiler().compile(
            parsedLists: [untrustedParsed, trustedParsed],
            enableBaselineTrackingCleanup: false
        )

        // All 3 trusted-* invocations from the untrusted list MUST be rejected; only non-trusted `set-constant` remains
        let bankScriptlets = try #require(bundle.scriptletsByDomain["bank.example.com"])
        #expect(bankScriptlets.count == 1)
        #expect(bankScriptlets[0].name == "set-constant")
        #expect(bundle.unsupportedScriptletCount == 3)

        // Trusted list (`ublock-filters`) IS permitted to emit `trusted-replace-fetch-response`
        let videoScriptlets = try #require(bundle.scriptletsByDomain["video.example.com"])
        #expect(videoScriptlets.count == 1)
        #expect(videoScriptlets[0].name == "trusted-replace-fetch-response")
    }
}

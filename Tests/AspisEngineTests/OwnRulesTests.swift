// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import AspisEngine
import Testing

@Suite("Rules people write themselves")
struct OwnRulesTests {
    @Test("The form makes a rule of what is filled in, or none if it would do something else", arguments: [
        (.block, " https://Ads.Example.com/ ", "", "", "||ads.example.com^"),
        (.block, "https://example.com/ads/banner.js?id=1", "", "", "||example.com/ads/banner.js"),
        (.block, "ads.example.com", "https://www.news.example/today", "", "||ads.example.com^$domain=news.example"),
        (.allow, "cdn.example.com", "", "", "@@||cdn.example.com^"),
        (.hide, "", "example.com", ".promo > a", "example.com##.promo > a"),
        (.block, "ads", "", "", nil),
        (.block, "example.com/a$script", "", "", nil),
        (.block, "ads.example.com", "not a website", "", nil),
        // It would hide on every website.
        (.hide, "", "", ".promo", nil),
        (.hide, "", "example.com", "a{color:red}", nil)
    ] as [(RuleForm.Kind, String, String, String, String?)])
    func form(kind: RuleForm.Kind, address: String, website: String, selector: String, rule: String?) {
        var form = RuleForm()
        (form.kind, form.address, form.website, form.selector) = (kind, address, website, selector)
        #expect(form.rule == rule)
    }

    @Test("Each line without effect is found with its reason and its place in the text")
    func problems() {
        let text = "! mine\r\n||ads.example^\r\n  example.com##a:nonsense(\n||ads.example^$nonsense\nexample.com##+js(nonsense, a)\n\nexample.com##+js(set-constant, a, alert(1))"
            + "\nexample.com#%#alert(1)\nexample.com##+js(trusted-click-element, .no)"
        let problems = OwnRulesCheck.problems(in: text)
        #expect(problems.map(\.line) == [3, 4, 5, 7, 8])
        #expect(problems.map(\.reason) == [.selector, .option, .scriptlet("nonsense"), .scriptletArguments("set-constant"), .kind])
        #expect(OwnRulesCheck.range(of: problems[0], in: text).map { String(text[$0]) } == "  example.com##a:nonsense(")
        #expect(OwnRulesCheck.range(of: problems[0], in: "||ads.example^") == nil, "The text has changed since")
    }

    @Test("Names of servers may have a wildcard, but not one that means half the internet", arguments: [
        ("*.example.com", "example.com"), ("ads*.Example.com", "ads*.example.com"), ("https://a.**.example.com/x", "a.*.example.com"),
        ("*", nil), ("*.com", nil), ("ads.*", nil), ("ads.example.*", nil), ("*example.com", nil),
    ] as [(String, String?)])
    func serverNames(text: String, name: String?) {
        #expect(DomainNormalizer.serverName(from: text) == name)
    }
}

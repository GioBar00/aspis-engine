// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

#if os(macOS)
@testable import AspisEngine
import AspisWebKitTesting
import Foundation
import Testing

@Suite("Safari's rules in the real WebKit")
@MainActor
struct RealWebKitTests {
    @Test("Complex adversarial uBO torture test compiles cleanly in real WebKit WKContentRuleListStore")
    func uboTortureTestCompilesInWebKit() async throws {
        let tortureList = """
        ! Title: uBO Torture Test
        !#if env_safari
        ||doubleclick.net^
        ||münchen.example^
        ||ads.example.com/banner/*$image,3p
        ||ads.example.com/pixel.js^$script
        |https://tracker.example.org/pixel.gif|$image,match-case
        @@||ads.example.com/allowed.js$script,domain=good.example.com
        @@||checkout.example.org^$doc,frame
        ||iframe-ad.example.net^$subdocument
        ||top-ad.example.net^$document
        ||no-top.example.net^$~document
        ||forced.example.net^$important,xhr,1p
        /^https?:\\/\\/ad[0-9]+\\.example\\.org\\/slot\\d+\\.js$/$script
        /foo\\sbar/$image
        /a++/$script
        /a**/$script
        /*leading/$script
        /[z-a]/$script
        /[a-\\d]/$script
        /(?:tracker|metrics)\\.example\\.com/$ping
        0.0.0.0 telemetry.example.net telemetry2.example.net
        example.com##.ad-wrapper
        ###cookie-banner
        example.com#@#.ad-wrapper
        ~exempt.example.com##.floating-promo
        example.com##:matches-media((max-width:768px)) .ad
        example.com##:-abp-properties(width:300px)
        example.com##script:inject(bab-defuser.js)
        example.com##div..ad
        example.com##.ad,
        example.com##div >> .ad
        example.com##div[id=123]
        example.com##body {padding-top:0;}
        *$script,3p,domain=blogspot.*
        google.*##.sidebar
        youtube.com##+js(set, ytInitialPlayerResponse.playerAds, undefined)
        youtube.com##div:has-text(Sponsored):remove()
        ||bad-lookahead.example^
        /foo(?=bar)/$script
        /bounded{2,5}/$image
        ||example.com/all-types^$script,image,css,xhr,frame,font,media,popup,ping,websocket,other
        ||example.com/exclude-type^$~image,~script
        !#endif
        """

        let parsed = FilterParser(environment: .safari(isMobile: false))
            .parse(tortureList, listID: "torture", slot: .ads)
        let output = SafariRuleCompiler().compile(
            parsedLists: [parsed],
            paused: .everywhere(["allowlisted.example.com", "**bad.domain", "port.example:8080"])
        )

        let payload = try #require(output.payloads[.ads])
        #expect(payload.ruleCount >= 12)
        try await RuleListCompiler.compile(payload.jsonData)
    }

    @Test("Empty slot inert sentinel compiles cleanly in real WebKit WKContentRuleListStore")
    func sentinelCompilesInWebKit() async throws {
        let output = SafariRuleCompiler().compile(parsedLists: [])
        let payload = try #require(output.payloads[.custom])
        #expect(payload.isSentinelOnly)
        try await RuleListCompiler.compile(payload.jsonData)
    }

    @Test("Real upstream uBO / EasyList / Peter Lowe lists compile cleanly (individually & combined) in WebKit when ASPIS_REAL_LISTS_DIR is set")
    func realUpstreamListsCompileInWebKit() async throws {
        guard let dirPath = ProcessInfo.processInfo.environment["ASPIS_REAL_LISTS_DIR"],
              !dirPath.isEmpty
        else {
            return
        }
        let dirURL = URL(fileURLWithPath: dirPath, isDirectory: true)
        let files = try FileManager.default.contentsOfDirectory(at: dirURL, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "txt" }
            .sorted { $0.lastPathComponent < $1.lastPathComponent }

        let parser = FilterParser(environment: .safari(isMobile: false))
        let compiler = SafariRuleCompiler()

        var combinedParsed: [ParsedFilterList] = []
        let slotMap: [String: ContentBlockerSlot] = [
            "easylist.txt": .ads,
            "ubo-filters.txt": .ads,
            "ubo-privacy.txt": .privacy,
            "plowe.txt": .security,
            "ubo-badware.txt": .security,
            "ubo-quick-fixes.txt": .custom
        ]

        for file in files {
            let text = try String(contentsOf: file, encoding: .utf8)
            let slot = slotMap[file.lastPathComponent] ?? .ads
            let parsed = parser.parse(text, listID: file.lastPathComponent, slot: slot)
            combinedParsed.append(parsed)

            let output = compiler.compile(parsedLists: [parsed])
            let payload = try #require(output.payloads[slot])
            print("[WebKit Stress] \(file.lastPathComponent): native=\(payload.ruleCount) scriptlets=\(output.report.scriptletRulesCaptured) procedural=\(output.report.proceduralCosmeticRulesCaptured) dns=\(output.report.dnsDomainsExtracted) skipped=\(output.report.skippedRuleCounts)")
            try await RuleListCompiler.compile(payload.jsonData)
        }

        // Also compile ALL real lists simultaneously across all 5 slots with cross-slot `@@` propagation
        let combined = compiler.compile(
            parsedLists: combinedParsed,
            paused: .everywhere(["trusted.example.com"])
        )
        for slot in ContentBlockerSlot.allCases {
            let payload = try #require(combined.payloads[slot])
            try await RuleListCompiler.compile(payload.jsonData)
        }
    }
}
#endif

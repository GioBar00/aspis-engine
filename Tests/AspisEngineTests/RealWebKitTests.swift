// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

#if os(macOS)
import AspisEngine
import AspisWebKitTesting
import Foundation
import Testing
import WebKit

@Suite("Safari's rules in the real WebKit")
@MainActor
struct RealWebKitTests {
    /// Of every example, or of the lists in a folder of yours.
    private static func lists() throws -> [ParsedFilterList] {
        guard let folder = ProcessInfo.processInfo.environment["ASPIS_REAL_LISTS_DIR"], !folder.isEmpty else { return try CompiledExample.all().flatMap(\.lists) }
        return try FileManager.default.contentsOfDirectory(at: URL(filePath: folder), includingPropertiesForKeys: nil).filter { $0.pathExtension == "txt" }
            .map { FilterParser().parse(try String(contentsOf: $0, encoding: .utf8), listID: $0.lastPathComponent, slot: .ads) }
    }

    @Test("WebKit takes every blocker, also an empty one, and knows every selector: it would drop all that share a rule with an unknown one")
    func webKitTakesAll() async throws {
        let lists = try Self.lists()
        #expect(!lists.isEmpty)
        let page = WKWebView()
        for lists in [lists, []] {
            for payload in SafariRuleCompiler().compile(parsedLists: lists, paused: .everywhere(lists.isEmpty ? [] : ["paused.example"])).payloads.values {
                try await RuleListCompiler.compile(payload.jsonData)
                let selectors = try JSONDecoder().decode([SafariContentBlockerRule].self, from: payload.jsonData).compactMap(\.action.selector)
                let unknown = try await page.callAsyncJavaScript(
                    "return selectors.filter((s) => { try { document.querySelector(s); } catch { return true; } });",
                    arguments: ["selectors": selectors], contentWorld: .page
                ) as? [String]
                #expect(unknown == [])
            }
        }
    }
}
#endif

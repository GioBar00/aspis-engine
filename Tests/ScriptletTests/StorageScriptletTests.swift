// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

#if os(macOS)
@testable import AspisEngine
import JavaScriptCore
import Testing

@Suite("Scriptlets: cookies and storage")
struct StorageScriptletTests: ScriptletSuite {
    static let group: ScriptletGroup? = .storage

    @Test("Cookie values follow uBlock Origin: $now$ anywhere, encoded separators, Secure, trusted-only domain")
    func cookieValueHandling() throws {
        let ctx = try context()
        ctx.evaluateScript("location.protocol = 'https:'; Date.now = () => 1700000000000;")
        #expect(run(ctx, "trusted-set-cookie", ["CONSENTMGR", "c1:0%7Cts:$now$", "", "", "domain", "example.com"]))
        #expect(run(ctx, "trusted-set-cookie", ["semi", "a;b"]))
        #expect(run(ctx, "set-cookie", ["plain", "accept", "", "domain", "example.com"]))
        #expect(run(ctx, "set-cookie", ["__Secure-consent", "declined"]))
        let written = (ctx.evaluateScript("__cookies")?.toArray() as? [String]) ?? []
        #expect(written.count == 4)
        #expect(written[0].hasPrefix("CONSENTMGR=c1:0%7Cts:1") && !written[0].contains("$now$"))
        #expect(written[0].hasSuffix("; path=/; domain=example.com; Secure"))
        #expect(written[1] == "semi=a%3Bb; path=/; Secure")
        #expect(written[2] == "plain=accept; path=/", "set-cookie ignores domain, as uBlock Origin does")
        #expect(written[3] == "__Secure-consent=declined; path=/; Secure")

        // On an http page a Secure cookie would be dropped, so a trusted cookie goes without it
        let http = try context()
        http.evaluateScript("location.protocol = 'http:';")
        #expect(run(http, "trusted-set-cookie", ["consent", "1"]))
        #expect(((http.evaluateScript("__cookies")?.toArray() as? [String]) ?? []) == ["consent=1; path=/"])
    }

    @Test("Stored items: with `reload` the page loads again, but only once")
    func storedItemReloads() throws {
        let ctx = try context()
        ctx.evaluateScript("""
            const items = {};
            globalThis.localStorage = { getItem: (k) => items[k] ?? null, setItem(k, v) { items[k] = v; } };
            globalThis.reloads = 0; location.reload = () => { reloads += 1; }; globalThis.setTimeout = (work) => work();
        """)
        for _ in 1...2 { #expect(run(ctx, "set-local-storage-item", ["consent", "true", "", "reload", "1"])) }
        #expect(run(ctx, "set-local-storage-item", ["other", "true"]))
        #expect(ctx.evaluateScript("reloads")?.toInt32() == 1)
    }

    @Test("In a page", .timeLimit(.minutes(5)), arguments: [
        PageCase(
            "remove-cookie waits for the events that when names", ["remove-cookie", "_track", "when", "scroll keydown"],
            script: #"const until = async (f) => { for (let i = 0; i < 500 && !f(); i++) await new Promise((done) => setTimeout(done, 20)); }; document.cookie = "_track=1"; document.cookie = "keep=1"; const before = document.cookie; document.dispatchEvent(new Event("keydown")); await until(() => !document.cookie.includes("_track")); return `${before} | ${document.cookie}`;"#, expected: #"_track=1; keep=1 | keep=1"#
        ),
        PageCase(
            "Lists that are not trusted store only safe values", ["set-local-storage-item", "a", "accepted"], ["set-local-storage-item", "b", "{}"], ["set-session-storage-item", "c", "''"],
            script: #"return JSON.stringify([localStorage.a, localStorage.b, sessionStorage.c]);"#, expected: #"["accepted","{}",""]"#
        )
    ])
    func inPage(_ test: PageCase) async throws {
        #expect(try await result(of: test) == test.expected)
    }
}
#endif

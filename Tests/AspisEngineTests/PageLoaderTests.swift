// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

#if os(macOS)
import AspisWebKitTesting
import Testing
import WebKit

@Suite("Page loader")
@MainActor
struct PageLoaderTests {
    @Test("A page that never comes ends the wait, and the next one loads")
    func neverComes() async throws {
        let loader = PageLoader(WKWebView())
        // Nothing starts, so WebKit has nothing to say.
        await #expect(throws: PageLoader.NoPage.self) { try await loader.load(within: .milliseconds(50)) { _ in nil } }
        #expect(try await loader.load { $0.loadHTMLString("<p>x</p>", baseURL: nil) })
    }
}
#endif

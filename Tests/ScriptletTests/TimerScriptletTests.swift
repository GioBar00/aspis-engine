// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

#if os(macOS)
@testable import AspisEngine
import Testing

@Suite("Scriptlets: timers")
struct TimerScriptletTests: ScriptletSuite {
    static let group: ScriptletGroup? = .timers

    @Test("In a page", .timeLimit(.minutes(5)), arguments: [
        PageCase(
            "norafif holds back one callback", ["no-requestAnimationFrame-if", "paywall"],
            script: #"let ran = []; const paywall = () => ran.push("paywall"); const id = requestAnimationFrame(() => paywall()); await new Promise((done) => requestAnimationFrame(() => { ran.push("other"); done(); })); return `${ran} ${id > 0}`;"#, expected: #"other true"#
        )
    ])
    func inPage(_ test: PageCase) async throws {
        #expect(try await result(of: test) == test.expected)
    }
}
#endif

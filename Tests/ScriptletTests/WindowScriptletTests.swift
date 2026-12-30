// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

#if os(macOS)
@testable import AspisEngine
import Testing

@Suite("Scriptlets: windows")
struct WindowScriptletTests: ScriptletSuite {
    static let group: ScriptletGroup? = .windows

    @Test("In a page", .timeLimit(.minutes(5)), arguments: [
        PageCase(
            "nowoif gives a window that works for some seconds", ["no-window-open-if", "ads", "1"],
            script: #"const until = async (f) => { for (let i = 0; i < 500 && !f(); i++) await new Promise((done) => setTimeout(done, 20)); }; const popup = open("https://ads.example/"); const before = [typeof popup.document, popup.closed]; await until(() => popup.closed); return [...before, popup.closed, document.querySelector("iframe")].join();"#, expected: #"object,false,true,"#
        ),
        PageCase(
            "disable-newtab-links", ["disable-newtab-links"],
            html: #"<a target='_blank' href='#x'><b id='new'>x</b></a><a id='same' href='#y'>y</a>"#,
            script: #"const stops = (id) => !document.getElementById(id).dispatchEvent(new MouseEvent("click", { bubbles: true, cancelable: true })); return [stops("new"), stops("same")].join();"#, expected: #"true,false"#
        ),
        PageCase(
            "window-close-if looks in the path, a pattern in the whole address", ["window-close-if", "example.com"], ["window-close-if", "/^http:/"],
            script: #"return String(closed);"#, expected: #"false"#
        ),
        PageCase(
            "refresh-defuser stops the page before it leaves", ["refresh-defuser", "0.1"],
            html: #"<meta http-equiv='refresh' content='600; url=/x'><script>window.stop = () => { window.stopped = true; };</script>"#,
            script: #"const until = async (f) => { for (let i = 0; i < 500 && !f(); i++) await new Promise((done) => setTimeout(done, 20)); }; await until(() => window.stopped); return String(stopped);"#, expected: #"true"#
        )
    ])
    func inPage(_ test: PageCase) async throws {
        #expect(try await result(of: test) == test.expected)
    }
}
#endif

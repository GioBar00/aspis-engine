// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

// What the scripts of Aspis: Extra get. A changed name here has to change there, too.

public struct CompiledProceduralStep: Codable, Equatable, Sendable, Hashable {
    public let op: String
    public let arg: String
    /// For `has` and `not`: selectors with steps of their own, which begin at the element. Any of them has to match.
    public let inner: [CompiledProceduralChain]?

    init(op: String, arg: String = "", inner: [CompiledProceduralChain]? = nil) {
        self.op = op
        self.arg = arg
        self.inner = inner
    }
}

/// What to look for in the page, and the steps that follow. Inside a step, an empty selector stands for the element itself.
public struct CompiledProceduralChain: Codable, Equatable, Sendable, Hashable {
    public let baseSelector: String
    public let steps: [CompiledProceduralStep]
}

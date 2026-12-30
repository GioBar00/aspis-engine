// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// A rule about parts of a page: `##selector`, or `#@#selector` for an exception.
public struct CosmeticRule: Hashable, Sendable {
    public let selector: String
    public let isException: Bool
    public let sites: SiteList
}

/// A rule about parts of a page that only Aspis: Extra can find, such as `##.post:has-text(Ad)`.
public struct ProceduralRule: Hashable, Sendable {
    public let selector: String
    /// What the selector says, for each of its alternatives.
    let chains: [CompiledProceduralChain]
    public let isException: Bool
    public let sites: SiteList
}

/// A rule that runs a scriptlet: `domain##+js(name, arg1, arg2)`.
public struct ScriptletRule: Hashable, Sendable {
    public let name: String
    public let arguments: [String]
    public let isException: Bool
    public let sites: SiteList
}

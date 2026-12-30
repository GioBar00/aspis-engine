// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// An option that asks for more than a block or an exception. A rule with one that Aspis cannot apply is left out, because without it the
/// rule would do too much.
public struct Modifier: Hashable, Sendable {
    public enum Kind: String, Sendable {
        case removeParam, redirect, redirectRule, contentPolicy, urlSkip
        /// The hosts a request goes to, and those it does not go to.
        case to, denyAllow
        /// Which hiding rules an exception turns off.
        case genericHide, specificHide, elementHide
        /// Not for Aspis. The value is the whole option.
        case other
    }

    public let kind: Kind
    /// What is behind the `=`, nil without one.
    public let value: String?

    /// The parts of the value, without empty ones.
    func words(separator: Character) -> [String] { value?.split(separator: separator).map(String.init) ?? [] }
}

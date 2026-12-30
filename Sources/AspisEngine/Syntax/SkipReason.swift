// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// Why a rule is not in Safari's content blockers.
public enum SkipReason: String, Codable, Sendable, Hashable {
    case htmlFilter
    case unsupportedModifier
    case unsupportedRegex
    case nonASCIIDomainOrPattern
    case invalidSelector
    /// Hides whatever happens to be at one place of the page.
    case positionOnly
    case mixedDomainConstraints
    case unsupportedDomainConstraint
    case unsupportedExtendedSyntax
    case emptyPattern
    case cancelledByBadFilter
    case slotRuleLimitExceeded
}

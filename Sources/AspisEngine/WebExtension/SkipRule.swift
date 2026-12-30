// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

/// A rule with `$urlskip`: the address of a tracking page has the page it leads to in it, so that one can be opened at once.
/// `background/skips.js` in the extension follows it. A changed name here has to change there, too.
public struct SkipRule: Codable, Equatable, Sendable, Hashable {
    /// The addresses it is about, as a regular expression for JavaScript with its flags after the last slash.
    public let address: String
    /// The websites of these addresses, if the rule names them apart (`$to=`).
    public let websites: [String]?
    /// How to find the address inside, one step after the other, as uBlock Origin writes them. Empty for an exception.
    public let steps: [String]
}

extension SkipRule {
    /// Nil for any other rule, and for what the extension could not do as the rule asks.
    init?(_ rule: NetworkRule) {
        guard !rule.isBadFilter, rule.sites == .everywhere, rule.types.subtracting(.page).isEmpty, rule.excludedTypes.subtracting(.frame).isEmpty,
              let address = rule.expressionForJavaScript
        else { return nil }
        var steps: [String]?
        var websites: [String]?
        for modifier in rule.modifiers {
            switch modifier.kind {
            case .urlSkip:
                steps = modifier.words(separator: " ")
            case .to where modifier.value?.contains("~") == false:
                websites = modifier.words(separator: "|").map { $0.lowercased() }
            default:
                return nil
            }
        }
        guard let steps, rule.isException || (!steps.isEmpty && steps.allSatisfy(Self.isKnown)) else { return nil }
        self.init(address: address, websites: websites, steps: rule.isException ? [] : steps)
    }

    private static func isKnown(_ step: String) -> Bool {
        switch step.first {
        case "?": step.count > 1
        case "&": Int(step.dropFirst()).map { $0 > 0 } ?? false
        case "/": step.count > 2 && step.hasSuffix("/")
        default: ["#", "+https", "-base64", "-safebase64", "-uricomponent", "-blocked"].contains(step)
        }
    }
}

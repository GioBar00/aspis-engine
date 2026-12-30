// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

/// Rules about what is in a page: hiding, procedural and scriptlet rules.
extension RuleParser {
    /// What only blockers know. A selector with one of these is for Aspis: Extra.
    private static let proceduralOperators: Set<String> = [
        "has-text", "upward", "xpath", "matches-css", "matches-css-before", "matches-css-after", "matches-path", "matches-attr", "matches-prop",
        "matches-media", "min-text-length", "watch-attr", "others", "nth-ancestor", "remove", "remove-attr", "remove-class", "style",
        "-abp-contains", "-abp-has", "-abp-properties", "contains"
    ]

    mutating func readHidingRule(_ line: Bytes, at separator: Separator.Hiding) {
        let body = line.extracting(line.trimmed(separator.range.upperBound..<line.count))
        let isException = separator.isException
        if separator.kind == .script || body.starts(with: "script:inject(") { return list.skip(.unsupportedExtendedSyntax) }
        guard !body.isEmpty else { return list.skip(.invalidSelector) }

        // `*##.ad` and `*,~site.com##.ad` are for every site, like `##.ad`.
        let isForEverySite = line.first == .star && (separator.range.lowerBound == 1 || line[1] == .comma)
        var sites = SiteList()
        sites.append(line.extracting((isForEverySite ? 1 : 0)..<separator.range.lowerBound), separator: .comma)

        if body.starts(with: "+js("), body.last == .closeParenthesis {
            let inner = body.extracting(body.trimmed(4..<body.count - 1))
            let words = inner.scriptletArguments()
            // `#@#+js()` switches every scriptlet off.
            guard !words[0].isEmpty || (inner.isEmpty && isException) else { return list.skip(.invalidSelector) }
            list.scriptletRules.append(ScriptletRule(name: words[0], arguments: Array(words.dropFirst()), isException: isException, sites: sites))
            return
        }
        if body.first == .caret {
            guard let arguments = HTMLFilter.scriptletArguments(for: String(body.extracting(1..<body.count))) else { return list.skip(.htmlFilter) }
            list.scriptletRules.append(ScriptletRule(name: "remove-html", arguments: arguments, isException: isException, sites: sites))
            return
        }

        let converted = body.selectorWithBraces
        if separator.kind == .style, converted == nil { return list.skip(.unsupportedExtendedSyntax) }
        let selector = Self.withoutHidingStyle(converted ?? String(body))
        // Someone's own rule may do it: they see what it hides.
        if !isException, list.listID != ParsedFilterList.ownRulesID, CSSSelectorValidator.isPositionInBody(selector) { return list.skip(.positionOnly) }

        let rule = CosmeticRule(selector: selector, isException: isException, sites: sites)
        if CSSSelectorValidator.isValidWebKitSelector(selector) {
            // `#?#` says that WebKit might not understand the rule. If it does, Safari itself can hide the element.
            list.cosmeticRules.append(rule)
        } else if converted != nil || separator.kind == .procedural || Self.hasProceduralOperator(selector) || ProceduralSelectorParser.chains(of: selector) != nil {
            list.proceduralRules.append(rule)
        } else {
            list.skip(.invalidSelector)
        }
    }

    private static func hasProceduralOperator(_ selector: String) -> Bool {
        selector.withBytes { bytes in
            var colon = bytes.firstIndex(of: .colon)
            while let start = colon.map({ $0 + 1 }) {
                let end = bytes.firstIndex(from: start) { !$0.isLowercaseLetter && $0 != .hyphen } ?? bytes.count
                if bytes.has("(", at: end), proceduralOperators.contains(String(bytes.extracting(start..<end))) { return true }
                colon = bytes.firstIndex(of: .colon, from: start)
            }
            return false
        }
    }

    /// Lists for AdGuard often hide with a style. Then the selector alone is enough, and Safari itself can do it.
    private static func withoutHidingStyle(_ selector: String) -> String {
        guard selector.hasSuffix(")"), selector.containsText("!important"), let style = selector.range(of: ":style(", options: .backwards) else { return selector }
        let hides = ["display:none!important)", "display:none!important;)"].contains(selector[style.upperBound...].filter { !$0.isWhitespace })
        return hides ? String(selector[..<style.lowerBound]) : selector
    }
}

extension Span where Element == UInt8 {
    /// `.ad { remove: true; }` and `.ad { height: 0 !important; }` as uBlock Origin writes them, for Aspis: Extra. Nil without braces.
    fileprivate var selectorWithBraces: String? {
        guard last == .closeBrace else { return nil }
        var nesting = SelectorNesting()
        guard let brace = firstIndex(where: { nesting.isAtTopLevel($0) && $0 == .openBrace }) else { return nil }
        let selector = String(extracting(trimmed(0..<brace)))
        let style = String(extracting(trimmed(brace + 1..<count - 1)))
        guard !selector.isEmpty, !style.isEmpty else { return nil }
        return switch style.lowercased().replacing(" ", with: "") {
        case "remove:true", "remove:true;": selector + ":remove()"
        default: selector + ":style(\(style))"
        }
    }

    /// Splits the inside of `+js(...)` the way uBlock Origin's `ArglistParser` does, because the lists are written for it:
    /// - An argument in `'`, `"` or `` ` `` is one argument, commas included. The quotes are removed and `\<quote>` inside becomes the quote.
    /// - Elsewhere `\,` is a comma. Every other backslash is kept, so regular expressions like `/\badblock\b/` reach the scriptlet unchanged.
    func scriptletArguments() -> [String] {
        var arguments: [String] = []
        var position = 0
        while true {
            let begin = firstIndex(from: position) { !$0.isSpace } ?? count
            if begin < count, [.apostrophe, .quote, .backtick].contains(self[begin]), let close = firstUnescaped(self[begin], from: begin + 1) {
                let after = firstIndex(from: close + 1) { !$0.isSpace } ?? count
                if after == count || self[after] == .comma {
                    arguments.append(unescaped(begin + 1..<close, self[begin]))
                    if after == count { return arguments }
                    position = after + 1
                    continue
                }
            }
            let end = firstUnescaped(.comma, from: begin) ?? count
            arguments.append(unescaped(trimmed(begin..<end), .comma))
            if end == count { return arguments }
            position = end + 1
        }
    }

    /// The first place of this byte without an odd number of backslashes before it.
    private func firstUnescaped(_ byte: UInt8, from start: Int) -> Int? {
        var index = start
        var isEscaped = false
        while index < count {
            if self[index] == byte, !isEscaped { return index }
            isEscaped = self[index] == .backslash && !isEscaped
            index += 1
        }
        return nil
    }

    /// Without the backslash that escapes this byte. Every other backslash stays.
    private func unescaped(_ range: Range<Int>, _ byte: UInt8) -> String {
        var kept: [UInt8] = []
        var isEscaped = false
        for index in range {
            if self[index] == byte, isEscaped { kept.removeLast() }
            kept.append(self[index])
            isEscaped = self[index] == .backslash && !isEscaped
        }
        return String(decoding: kept, as: UTF8.self)
    }
}

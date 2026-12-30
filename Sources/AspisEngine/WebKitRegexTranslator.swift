// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

/// Turns the address patterns of the lists into the few regular expressions that WebKit's content blockers take:
/// - Printable ASCII only (`0x20...0x7E`)
/// - No lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`), no non-capturing groups `(?:`
/// - No backreferences (`\1`), no non-greedy quantifiers (`*?`, `+?`, `??`)
/// - No bounded quantifiers (`{m,n}`), no alternation (`|`): `URLRegexExpansion` writes them out
/// - `^` anchor only at start, `$` anchor only at end
/// - No unusual quantifiers or ranges (no `a++`, `a**`, `*foo`, `[z-a]`, `[a-\d]`)
/// - No `\d`, `\w`, `\s` shorthand classes (lowered here to explicit printable ASCII classes)
public enum WebKitRegexTranslator {
    public enum TranslationResult: Equatable, Sendable {
        /// Expressions that together match what the pattern matches; only regular expressions with alternatives give several.
        case regexes([String])
        case unsupported(SkipReason)

        static func regex(_ expression: String) -> TranslationResult { .regexes([expression]) }
    }

    /// Standard WebKit domain anchor prefix matching `http://`, `https://`, `ws://`, `wss://`
    /// plus optional subdomains, disallowing `?` and `#` before the host boundary.
    private static let domainAnchorPrefix = "^[^:]+://+([^:/?#]+\\.)?"

    /// Separator class replacing ABP/uBO `^` (matches `:`, `/`, `?`, `#`, `&`, `=`, etc.).
    private static let separatorClass = "[^a-zA-Z0-9_.%-]"

    /// Bytes in an expression. The lists have none that is nearly as long.
    private static let maxLength = 2_048

    public static func translate(pattern: String, isRegex: Bool) -> TranslationResult {
        if pattern.isEmpty || pattern == "*" {
            return .regex(".*")
        }

        if isRegex {
            guard isPrintableASCII(pattern) else {
                return .unsupported(.nonASCIIDomainOrPattern)
            }
            let inner = String(pattern.dropFirst().dropLast())
            return sanitizeRawRegex(inner)
        }

        return translateFilterPattern(pattern)
    }

    /// Matches every address on a website, or on all with this ending. The name comes from `DomainNormalizer`. WebKit gives each address at
    /// least a `/` after the name, so no rule for the end of the address is needed.
    static func regexForDomain(_ domain: String) -> String { startOfAddress(on: domain) + "[:/?#]" }

    /// Matches an address on `host` or below it, up to the end of the host's name.
    static func startOfAddress(on host: String) -> String { domainAnchorPrefix + escapeRegexLiterals(host) }

    /// The name in `||example.com^` or `||example.com`, or nil if the pattern says more. Only such a rule can also be one for DNS.
    public static func extractPureDomain(from pattern: String) -> String? {
        pattern.withBytes { pattern -> String? in
            guard pattern.starts(with: "||") else { return nil }
            let hasEnd = pattern.last == .caret || pattern.last == .slash
            let name = pattern.extracting(2..<max(2, pattern.count - (hasEnd ? 1 : 0)))
            return name.firstIndex(where: endsHost) == nil ? domain(name) : nil
        }
    }

    /// The host that a `||host…` pattern is about, whatever path follows it.
    static func anchoredHost(of pattern: String) -> String? {
        pattern.withBytes { pattern -> String? in
            guard pattern.starts(with: "||") else { return nil }
            let end = pattern.firstIndex(from: 2) { endsHost($0) && $0 != .hash } ?? pattern.count
            return end < pattern.count && pattern[end] == .star ? nil : domain(pattern.extracting(2..<end))
        }
    }

    private static func endsHost(_ byte: UInt8) -> Bool {
        switch byte {
        case .caret, .slash, .colon, .questionMark, .bar, .star, .hash: true
        default: false
        }
    }

    private static func domain(_ name: Bytes) -> String? {
        DomainNormalizer.isNormalized(name) ? String(name) : DomainNormalizer.normalizeDomain(String(name))
    }

    // MARK: - Pattern Translation

    private static func translateFilterPattern(_ pattern: String) -> TranslationResult {
        pattern.withBytes { pattern in
            var start = 0, end = pattern.count
            let anchor: Anchor = pattern.starts(with: "||") ? .domain : pattern.first == .bar ? .start : .none
            start = anchor.length
            let hasEndAnchor = end > start && pattern[end - 1] == .bar
            if hasEndAnchor { end -= 1 }
            // A `*` at an end without an anchor says nothing.
            if anchor == .none { while start < end, pattern[start] == .star { start += 1 } }
            if !hasEndAnchor { while start < end, pattern[end - 1] == .star { end -= 1 } }
            guard start < end else { return .regex(".*") }

            let body = pattern.extracting(start..<end)
            if body.allSatisfy(isPrintableASCII) { return expression(for: body, anchor: anchor, hasEndAnchor: hasEndAnchor) }
            // `||münchen.example^` or `||münchen.example/ads.js` as RFC 3492 Punycode
            guard anchor == .domain, let punycoded = punycodeLeadingHost(in: String(body)) else { return .unsupported(.nonASCIIDomainOrPattern) }
            return punycoded.withBytes { expression(for: $0, anchor: anchor, hasEndAnchor: hasEndAnchor) }
        }
    }

    private enum Anchor {
        case none, start, domain

        /// How many bytes it takes in the pattern.
        var length: Int {
            switch self {
            case .none: 0
            case .start: 1
            case .domain: 2
            }
        }
    }

    /// - Parameter body: The pattern without its anchors, in printable ASCII.
    private static func expression(for body: Bytes, anchor: Anchor, hasEndAnchor: Bool) -> TranslationResult {
        var result: [UInt8] = []
        result.reserveCapacity(body.count + domainAnchorPrefix.utf8.count + separatorClass.utf8.count + 8)
        switch anchor {
        case .none: break
        case .start: result.append(.caret)
        case .domain: result.append(contentsOf: domainAnchorPrefix.utf8)
        }
        // The last `^` also stands for the end of the address, so `||example.com/ads.js^` is `https://example.com/ads.js` and
        // `https://example.com/ads.js?v=1`. After a host there is always more.
        let isHost = anchor == .domain && body.firstIndex(where: endsHost) == body.count - 1 && body.count > 1
        for index in body.indices {
            let byte = body[index]
            switch byte {
            case .star:
                if index == 0 || body[index - 1] != .star { result.append(contentsOf: ".*".utf8) }
            case .caret where index < body.count - 1:
                result.append(contentsOf: separatorClass.utf8)
            case .caret where hasEndAnchor:
                result.append(contentsOf: (separatorClass + "?").utf8)
            case .caret:
                result.append(contentsOf: (isHost ? "[:/?#]" : "(" + separatorClass + ".*)?$").utf8)
            default:
                appendLiteral(byte, to: &result)
            }
        }
        if hasEndAnchor { result.append(.dollar) }
        return result.count <= maxLength ? .regex(String(decoding: result, as: UTF8.self)) : .unsupported(.unsupportedRegex)
    }

    /// Converts the hostname segment of a `||<host><rest>` pattern to RFC 3492 Punycode if non-ASCII.
    /// Returns `nil` if the non-ASCII characters appear in the path/query instead of the host.
    private static func punycodeLeadingHost(in patternBody: String) -> String? {
        let splitIndex = patternBody.firstIndex(where: {
            $0 == "/" || $0 == "^" || $0 == "?" || $0 == "#" || $0 == ":" || $0 == "*"
        }) ?? patternBody.endIndex

        let hostPart = String(patternBody[..<splitIndex])
        let restPart = String(patternBody[splitIndex...])

        guard !hostPart.isEmpty, isPrintableASCII(restPart) else { return nil }
        return DomainNormalizer.normalizeDomain(hostPart).map { $0 + restPart }
    }

    // MARK: - Regular Expressions

    private static func sanitizeRawRegex(_ raw: String) -> TranslationResult {
        guard !raw.isEmpty else { return .unsupported(.emptyPattern) }
        guard isPrintableASCII(raw) else { return .unsupported(.nonASCIIDomainOrPattern) }
        guard let expressions = URLRegexExpansion.expand(raw),
              expressions.allSatisfy({ validateFinalRegex($0) == .regex($0) })
        else { return .unsupported(.unsupportedRegex) }
        return .regexes(expressions)
    }

    /// Parses and validates `[...]` character classes, lowering `\d`/`\w`/`\s` safely and rejecting
    /// empty classes (`[]`, `[^]`), reversed ranges (`[z-a]`), and invalid shorthand ranges (`[a-\d]`).
    static func parseAndValidateCharClass(
        _ bytes: [UInt8],
        startingAt start: Int
    ) -> ([UInt8], Int)? {
        guard start < bytes.count, bytes[start] == 91 else { return nil }
        var out: [UInt8] = [91]
        var i = start + 1
        var itemCount = 0

        if i < bytes.count && bytes[i] == 94 { // '^'
            out.append(94)
            i += 1
        }

        enum PreviousToken {
            case none
            case singleChar(UInt8)
            case rangeOrShorthand
        }

        var prev: PreviousToken = .none

        while i < bytes.count {
            let b = bytes[i]
            if b == 93 { // ']'
                guard itemCount > 0 else { return nil } // rejects `[]` and `[^]`
                out.append(93)
                return (out, i + 1)
            }

            // Check for range `-` between two atoms (literal `-` if first item or right before `]`)
            if b == 45, case .singleChar(let lowByte) = prev, i + 1 < bytes.count, bytes[i + 1] != 93 {
                // Parse right endpoint of range
                let rightIdx = i + 1
                let highByte: UInt8
                let rightBytes: [UInt8]
                let nextAfterRight: Int

                if bytes[rightIdx] == 92 { // '\'
                    guard rightIdx + 1 < bytes.count else { return nil }
                    let esc = bytes[rightIdx + 1]
                    // Shorthand classes (`\d`, `\w`, `\s`) cannot end a range.
                    switch esc {
                    case 100, 119, 115, 68, 87, 83, 98, 66, 112, 80, 117, 120, 99, 107,
                         48, 49, 50, 51, 52, 53, 54, 55, 56, 57,
                         110, 114, 116, 102, 118:
                        return nil
                    default:
                        highByte = esc
                        rightBytes = [92, esc]
                        nextAfterRight = rightIdx + 2
                    }
                } else {
                    highByte = bytes[rightIdx]
                    rightBytes = [highByte]
                    nextAfterRight = rightIdx + 1
                }

                // Reject reversed ranges like `[z-a]` or `[9-0]`
                guard lowByte <= highByte else { return nil }

                out.append(45) // '-'
                out.append(contentsOf: rightBytes)
                prev = .rangeOrShorthand
                i = nextAfterRight
                continue
            }

            if b == 92 { // '\'
                guard i + 1 < bytes.count else { return nil }
                let esc = bytes[i + 1]
                switch esc {
                case 100: // \d
                    out.append(contentsOf: "0-9".utf8)
                    prev = .rangeOrShorthand
                case 119: // \w
                    out.append(contentsOf: "a-zA-Z0-9_".utf8)
                    prev = .rangeOrShorthand
                case 115: // \s -> space only (printable ASCII)
                    out.append(32)
                    prev = .rangeOrShorthand
                case 68, 87, 83, 98, 66, 112, 80, 117, 120, 99, 107,
                     48, 49, 50, 51, 52, 53, 54, 55, 56, 57,
                     110, 114, 116, 102, 118:
                    return nil
                default:
                    out.append(92)
                    out.append(esc)
                    prev = .singleChar(esc)
                }
                itemCount += 1
                i += 2
                continue
            }

            // Reject invalid chained range like `[a-z-0]` where `-` follows a range/shorthand
            if b == 45, case .rangeOrShorthand = prev, i + 1 < bytes.count, bytes[i + 1] != 93 {
                return nil
            }

            out.append(b)
            prev = .singleChar(b)
            itemCount += 1
            i += 1
        }

        // Unclosed `[`
        return nil
    }

    private static func validateFinalRegex(_ regex: String) -> TranslationResult {
        guard !regex.isEmpty, regex.utf8.count <= maxLength else { return .unsupported(.unsupportedRegex) }
        guard isPrintableASCII(regex) else { return .unsupported(.nonASCIIDomainOrPattern) }
        return ["()", "[]", "[^]"].contains(where: regex.containsText) ? .unsupported(.unsupportedRegex) : .regex(regex)
    }

    private static func escapeRegexLiterals(_ text: String) -> String {
        var result: [UInt8] = []
        result.reserveCapacity(text.utf8.count + 8)
        for byte in text.utf8 { appendLiteral(byte, to: &result) }
        return String(decoding: result, as: UTF8.self)
    }

    private static func appendLiteral(_ byte: UInt8, to result: inout [UInt8]) {
        switch byte {
        case .dot, .plus, .star, .questionMark, .caret, .dollar, .bar, .backslash, .openParenthesis, .closeParenthesis, .openBracket, .closeBracket,
             .openBrace, .closeBrace:
            result.append(.backslash)
        default: break
        }
        result.append(byte)
    }

    public static func isPrintableASCII(_ text: String) -> Bool { text.withBytes { $0.allSatisfy(isPrintableASCII) } }

    private static func isPrintableASCII(_ byte: UInt8) -> Bool { (0x20...0x7E).contains(byte) }
}

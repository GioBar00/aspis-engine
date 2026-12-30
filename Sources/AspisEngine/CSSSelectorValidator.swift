// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

import Foundation

/// Says whether WebKit understands a selector. One that it does not, such as uBlock Origin's `:matches-media()`, `div..ad` or
/// `div[id=123]`, can cost all the other rules of the same content blocker, so nothing doubtful may pass.
public enum CSSSelectorValidator {
    /// Pseudo-classes WebKit parses in the Safari releases Aspis supports (18 and later), with whether
    /// each takes an argument. Anything else, such as uBO's `:shadow()`, would make WebKit drop the
    /// whole `css-display-none` rule it is in.
    private static let supportedPseudoClasses: [String: Bool] = [
        "not": true, "is": true, "where": true, "matches": true, "-webkit-any": true, "has": true,
        "nth-child": true, "nth-last-child": true, "nth-of-type": true, "nth-last-of-type": true,
        "lang": true, "dir": true,
        "first-child": false, "last-child": false, "only-child": false, "first-of-type": false,
        "last-of-type": false, "only-of-type": false, "empty": false, "root": false, "scope": false,
        "link": false, "visited": false, "any-link": false, "hover": false, "active": false, "focus": false,
        "focus-visible": false, "focus-within": false, "target": false, "checked": false, "disabled": false,
        "enabled": false, "default": false, "defined": false, "indeterminate": false, "valid": false,
        "invalid": false, "user-valid": false, "user-invalid": false, "in-range": false, "out-of-range": false,
        "optional": false, "required": false, "read-only": false, "read-write": false,
        "placeholder-shown": false, "autofill": false, "-webkit-autofill": false, "fullscreen": false,
        "-webkit-full-screen": false, "modal": false, "playing": false, "paused": false,
        // Pseudo-elements that CSS also accepts with one colon
        "before": false, "after": false, "first-line": false, "first-letter": false
    ]

    private static let supportedPseudoElements: Set<String> = [
        "before", "after", "first-line", "first-letter", "marker", "placeholder", "selection", "backdrop",
        "file-selector-button"
    ]

    /// Pseudo-classes in WebKit for many years, which a chunk of selectors can share without risk.
    private static let chunkSafePseudoClasses: Set<String> = [
        "not", "is", "where", "nth-child", "nth-last-child", "nth-of-type", "nth-last-of-type",
        "first-child", "last-child", "only-child", "first-of-type", "last-of-type", "only-of-type",
        "empty", "root", "link", "visited", "hover", "active", "focus", "target", "checked", "disabled",
        "enabled", "lang", "before", "after", "first-line", "first-letter"
    ]

    /// Whether this selector, or each in a list of them, can be in a `css-display-none` rule.
    public static func isValidWebKitSelector(_ selector: String) -> Bool { check(selector).isValid }

    /// True when `selector` is valid and uses only long-standing pseudo-classes, so it can share a
    /// `css-display-none` rule with other selectors. WebKit drops the whole rule when one selector in it
    /// fails to parse, so newer syntax such as `:has()` gets a rule of its own.
    public static func isChunkSafe(_ selector: String) -> Bool {
        let check = check(selector)
        return check.isValid && check.isChunkSafe
    }

    private static func check(_ selector: String) -> (isValid: Bool, isChunkSafe: Bool) {
        selector.withBytes { bytes in
            let text = bytes.extracting(bytes.trimmed)
            guard text.count <= 4_096, text.allSatisfy({ $0 >= 0x20 && $0 != 0x7F }) else { return (false, false) }
            var reader = Reader()
            return (reader.readList(text), reader.isChunkSafe)
        }
    }

    /// Such as `body > div:nth-of-type(2)`. It held an advert once. After the next change of the website it is all of the content.
    static func isPositionInBody(_ selector: String) -> Bool {
        guard selector.hasPrefix("body") || selector.hasPrefix("html"), let child = selector.lastIndex(of: ">"),
              ["body", "htmlbody", "html>body"].contains(selector[..<child].filter { !$0.isWhitespace })
        else { return false }
        let parts = selector[child...].dropFirst().drop(while: \.isWhitespace).split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 2, !parts[0].isEmpty, parts[0].utf8.allSatisfy({ $0.isLowercaseLetter || $0 == .star }) else { return false }
        let place = parts[1].prefix { $0 != "(" }
        let argument = parts[1].dropFirst(place.count)
        guard ["child", "of-type"].contains(where: place.hasSuffix) else { return false }
        return switch place.replacing("-child", with: "").replacing("-of-type", with: "") {
        case "first", "last", "only": argument.isEmpty
        case "nth", "nth-last": argument.last == ")" && !argument.dropFirst().dropLast().contains { "()".contains($0) }
        default: false
        }
    }

    /// The selectors of a list, without empty ones. Commas in quotes, brackets and parentheses do not separate selectors.
    public static func splitList(_ list: String) -> [String] {
        var nesting = SelectorNesting()
        return list.utf8.split { nesting.isAtTopLevel($0) && $0 == .comma }
            .map { Substring($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    /// Reads a selector from its start to its end. Each function begins at `index`, leaves it behind what it has read, and returns false for
    /// what WebKit does not understand.
    private struct Reader {
        var isChunkSafe = true
        private var index = 0
        /// How many arguments this is in. Pseudo-elements are not allowed in any.
        private var depth = 0
        /// Inside the argument of `:has()`, where WebKit rejects another one.
        private var isInHas = false
        /// A pseudo-element ends its selector: nothing may follow it (`a::before .x`, `a::before.x`).
        private var isAfterPseudoElement = false

        /// Selectors with commas between them, up to the end of the text or of the argument.
        /// - Parameter isRelative: Whether each can begin with a combinator, as in `:has(> img)`.
        mutating func readList(_ text: Bytes, isRelative: Bool = false) -> Bool {
            repeat {
                guard readSelector(text, isRelative: isRelative) else { return false }
            } while skip(.comma, in: text)
            return depth == 0 ? index == text.count : peek(text) == .closeParenthesis
        }

        /// Compounds with combinators between them: `.a > .b .c`.
        private mutating func readSelector(_ text: Bytes, isRelative: Bool) -> Bool {
            isAfterPseudoElement = false
            skipSpace(in: text)
            if isRelative { skipCombinator(in: text) }
            while true {
                guard readCompound(text) else { return false }
                let hasSpace = skipSpace(in: text)
                switch peek(text) {
                case nil, .comma, .closeParenthesis: return true
                case _ where isAfterPseudoElement: return false
                default: guard skipCombinator(in: text) || hasSpace else { return false }
                }
            }
        }

        /// What one element has to be: `div.a#b[c]:hover`.
        private mutating func readCompound(_ text: Bytes) -> Bool {
            let start = index
            // The only namespace a content blocker can name is every one: `*|a`.
            if text.has("*|", at: index) {
                index += 2
                guard readTypeName(text) else { return false }
            } else {
                _ = readTypeName(text)
            }
            while let sign = peek(text), [.dot, .hash, .openBracket, .colon].contains(sign) {
                if isAfterPseudoElement { return false }
                index += 1
                let isRead = switch sign {
                case .openBracket: readAttribute(text)
                case .colon: readPseudo(text)
                default: readIdentifier(text)
                }
                guard isRead else { return false }
            }
            return index > start
        }

        private mutating func readTypeName(_ text: Bytes) -> Bool { skip(.star, in: text) || readIdentifier(text) }

        /// `name]`, `name="value" i]`
        private mutating func readAttribute(_ text: Bytes) -> Bool {
            skipSpace(in: text)
            if text.has("*|", at: index) { index += 2 }
            guard readIdentifier(text) else { return false }
            skipSpace(in: text)
            if skip(.closeBracket, in: text) { return true }

            if let sign = peek(text), [.tilde, .bar, .caret, .dollar, .star].contains(sign) { index += 1 }
            guard skip(.equals, in: text) else { return false }
            skipSpace(in: text)
            // A value without quotes has to be an identifier: `[id=123]` is none.
            guard readString(text) || readIdentifier(text) else { return false }
            skipSpace(in: text)
            // Whether capitals and small letters are the same
            if let flag = peek(text), "iIsS".utf8.contains(flag) {
                index += 1
                skipSpace(in: text)
            }
            return skip(.closeBracket, in: text)
        }

        private mutating func readString(_ text: Bytes) -> Bool {
            guard let quote = peek(text), quote == .quote || quote == .apostrophe else { return false }
            index += 1
            while let byte = peek(text) {
                index += byte == .backslash ? 2 : 1
                if byte == quote { return true }
            }
            return false
        }

        /// `hover`, `:before`, `not(.a)`
        private mutating func readPseudo(_ text: Bytes) -> Bool {
            let hasTwoColons = skip(.colon, in: text)
            let start = index
            guard readIdentifier(text) else { return false }
            let name = String(text.extracting(start..<index)).lowercased()
            let hasArgument = peek(text) == .openParenthesis
            isChunkSafe = isChunkSafe && chunkSafePseudoClasses.contains(name)

            if hasTwoColons || ["before", "after", "first-line", "first-letter"].contains(name) {
                isAfterPseudoElement = true
                return supportedPseudoElements.contains(name) && !hasArgument && depth == 0
            }
            guard supportedPseudoClasses[name] == hasArgument else { return false }
            return !hasArgument || readArgument(of: name, in: text)
        }

        private mutating func readArgument(of name: String, in text: Bytes) -> Bool {
            index += 1
            depth += 1
            defer { depth -= 1 }
            guard depth <= SelectorNesting.limit else { return false }
            let isRead: Bool
            switch name {
            case "has":
                guard !isInHas else { return false }
                isInHas = true
                isRead = readList(text, isRelative: true)
                isInHas = false
            case "nth-child", "nth-last-child": isRead = readPosition(text, canNameSelectors: true)
            case "nth-of-type", "nth-last-of-type": isRead = readPosition(text, canNameSelectors: false)
            case "dir":
                skipSpace(in: text)
                isRead = skipWord("ltr", in: text) || skipWord("rtl", in: text)
                skipSpace(in: text)
            case "lang": isRead = readLanguages(text)
            default: isRead = readList(text)
            }
            return isRead && skip(.closeParenthesis, in: text)
        }

        /// `en, "de-*"`
        private mutating func readLanguages(_ text: Bytes) -> Bool {
            repeat {
                skipSpace(in: text)
                guard !text.has("--", at: index), !text.has("--", at: index + 1), readString(text) || readIdentifier(text) else { return false }
                skipSpace(in: text)
            } while skip(.comma, in: text)
            return true
        }

        /// `odd`, `3`, `-n + 3`, and `2n of .a`.
        private mutating func readPosition(_ text: Bytes, canNameSelectors: Bool) -> Bool {
            skipSpace(in: text)
            if !skipWord("odd", in: text), !skipWord("even", in: text) {
                skipSign(in: text)
                let hasNumber = skipDigits(in: text)
                if skipWord("n", in: text) {
                    let end = index
                    skipSpace(in: text)
                    if skipSign(in: text) {
                        skipSpace(in: text)
                        guard skipDigits(in: text) else { return false }
                    } else {
                        index = end
                    }
                } else if !hasNumber {
                    return false
                }
            }
            if skipSpace(in: text), canNameSelectors, skipWord("of", in: text) { return skipSpace(in: text) && readList(text) }
            return true
        }

        /// A name, as CSS has it: `a-b`, `--x`, `-\31 a`.
        private mutating func readIdentifier(_ text: Bytes) -> Bool {
            guard isAtIdentifier(text) else { return false }
            if peek(text) == .hyphen { index += 1 }
            while let byte = peek(text) {
                if byte == .backslash {
                    guard readEscape(text) else { return false }
                } else if byte.isIdentifier {
                    index += 1
                } else {
                    break
                }
            }
            return true
        }

        private func isAtIdentifier(_ text: Bytes) -> Bool {
            func canBegin(_ byte: UInt8, at place: Int) -> Bool {
                byte == .backslash ? place + 1 < text.count : byte.isIdentifier && !byte.isDigit && byte != .hyphen
            }
            // `-->` ends a comment in old pages, and CSS still knows it.
            guard let first = peek(text), !text.has("-->", at: index) else { return false }
            guard first == .hyphen else { return canBegin(first, at: index) }
            return index + 1 < text.count && (text[index + 1] == .hyphen || canBegin(text[index + 1], at: index + 1))
        }

        /// A backslash and any character, or up to six hexadecimal digits and a space.
        private mutating func readEscape(_ text: Bytes) -> Bool {
            guard index + 1 < text.count else { return false }
            index += 1
            let start = index
            while index < min(start + 6, text.count), text[index].isHexDigit { index += 1 }
            if index == start { index += 1 } else { _ = skip(.space, in: text) }
            return true
        }

        private func peek(_ text: Bytes) -> UInt8? { index < text.count ? text[index] : nil }

        private mutating func skip(_ byte: UInt8, in text: Bytes) -> Bool {
            guard peek(text) == byte else { return false }
            index += 1
            return true
        }

        @discardableResult
        private mutating func skipWhile(in text: Bytes, _ matches: (UInt8) -> Bool) -> Bool {
            let start = index
            index = text.firstIndex(from: index) { !matches($0) } ?? text.count
            return index > start
        }

        @discardableResult
        private mutating func skipSpace(in text: Bytes) -> Bool { skipWhile(in: text, \.isSpace) }

        private mutating func skipDigits(in text: Bytes) -> Bool { skipWhile(in: text, \.isDigit) }

        /// - Returns: Whether there was one, and the white space behind it is skipped as well.
        @discardableResult
        private mutating func skipCombinator(in text: Bytes) -> Bool {
            guard let sign = peek(text), [UInt8(ascii: ">"), .plus, .tilde].contains(sign) else { return false }
            index += 1
            skipSpace(in: text)
            return true
        }

        @discardableResult
        private mutating func skipSign(in text: Bytes) -> Bool { skip(.plus, in: text) || skip(.hyphen, in: text) }

        /// - Parameter word: In small letters. The text can have capitals.
        private mutating func skipWord(_ word: String, in text: Bytes) -> Bool {
            let end = index + word.utf8.count
            guard end <= text.count, String(text.extracting(index..<end)).lowercased() == word else { return false }
            index = end
            return true
        }
    }
}

private extension UInt8 {
    /// Whether it can be in a name. For CSS, everything outside ASCII is a letter.
    var isIdentifier: Bool { isLowercaseLetter || (self | 0x20).isLowercaseLetter || isDigit || self == .hyphen || self == .underscore || !isASCII }
    var isHexDigit: Bool { isDigit || (UInt8(ascii: "a")...UInt8(ascii: "f")).contains(self | 0x20) }
}

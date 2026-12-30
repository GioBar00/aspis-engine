// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md

/// Follows the quotes, brackets, parentheses and escapes of a CSS selector, one byte after the other.
struct SelectorNesting {
    /// How many parentheses and brackets may be in one another. Real lists have up to six. Each level is a call within a call, and too many
    /// of them would end the app, so a line of a broken or hostile list must not decide how many there are.
    static let limit = 32

    private var quote: UInt8?
    private var brackets = 0
    private var parentheses = 0
    private var isEscaped = false

    /// Takes the next byte. Returns whether it separates parts of the whole selector: it is not escaped and stands
    /// outside quotes, brackets and parentheses. A bracket or quote itself never does.
    mutating func isAtTopLevel(_ byte: UInt8) -> Bool {
        if isEscaped {
            isEscaped = false
            return false
        }
        if byte == .backslash {
            isEscaped = true
            return false
        }
        if let open = quote {
            if byte == open { quote = nil }
            return false
        }
        switch byte {
        case .quote, .apostrophe: quote = byte
        case .openBracket: brackets += 1
        case .closeBracket: brackets = max(0, brackets - 1)
        case .openParenthesis: parentheses += 1
        case .closeParenthesis: parentheses = max(0, parentheses - 1)
        default: return brackets == 0 && parentheses == 0
        }
        return false
    }
}

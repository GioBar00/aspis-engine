// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md


extension String {
    /// Whether this text is in it, compared byte by byte. `contains("()")` compares characters, which takes far longer.
    func containsText(_ text: String) -> Bool {
        withBytes { bytes in bytes.indices.contains { bytes.has(text, at: $0) } }
    }
}

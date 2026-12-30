// SPDX-FileCopyrightText: 2026 Giovanni Barbiero
// SPDX-License-Identifier: GPL-3.0-or-later
// Part of Aspis. Additional terms (credit, name and icon, app stores): COPYRIGHT.md
import AspisRuleSlots

/// How much a blocker can still take.
struct Room {
    var rules: Int
    var bytes: Int

    /// False if the rule does not fit, and then nothing changes.
    mutating func take(_ rule: WrittenRule) -> Bool {
        guard rules > 0, bytes >= rule.byteCount else { return false }
        rules -= 1
        bytes -= rule.byteCount
        return true
    }

    /// What has its place already.
    mutating func reserve(_ others: [WrittenRule]) {
        rules -= others.count
        bytes -= others.reduce(0) { $0 + $1.byteCount }
    }
}

/// The rules of one content blocker, by what they do. In a blocker the last rule that matches decides, so their order matters.
struct SafariBlocker: Sendable {
    let slot: ContentBlockerSlot
    /// Blocks that leave out some hosts or sites, each followed by its `ignore-previous-rules` rules. They come before all other blocks, so
    /// the exceptions cannot lift those. The ones for pages and frames also come before the generic hides, or a left-out page would lose these.
    private var exceptedPageBlocks: [WrittenRule] = []
    private var exceptedBlocks: [WrittenRule] = []
    private var blocks: [WrittenRule] = []
    /// Blocks of full blockers, and after those of each one the rule that lifts them where that blocker does nothing.
    private var movedBlocks: [WrittenRule] = []
    private var networkExceptions = Unique<WrittenRule>()
    private var importantBlocks: [WrittenRule] = []
    private var pageExceptions = Unique<WrittenRule>()
    private let hides: HidingRules

    init(_ slot: ContentBlockerSlot, parts: [SafariPart], maxSelectors: Int, maxSelectorBytes: Int) {
        self.slot = slot
        var blocks = Unique<WrittenRule>(), important = Unique<WrittenRule>(), excepted = Unique<ExceptedBlock>()
        for part in parts {
            for rule in part.blocks { blocks.append(rule) }
            for rule in part.importantBlocks { important.append(rule) }
            for rule in part.networkExceptions { networkExceptions.append(rule) }
            for rule in part.pageExceptions { pageExceptions.append(rule) }
            for block in part.exceptedBlocks { excepted.append(block) }
        }
        self.blocks = blocks.elements
        importantBlocks = important.elements
        exceptedPageBlocks = excepted.elements.flatMap(\.forPages)
        exceptedBlocks = excepted.elements.flatMap(\.forOthers)
        hides = HidingRules(parts, maxSelectors: maxSelectors, maxBytes: maxSelectorBytes)
    }

    /// What every blocker has. An exception in one does not lift the blocks of another.
    struct Shared: Sendable {
        var networkExceptions = Unique<WrittenRule>()
        var pageExceptions = Unique<WrittenRule>()
        /// `ignore-previous-rules` for every load on the `$generichide` sites. It comes right after the generic hides and before any block, so
        /// it turns off those hides and nothing else.
        let sitesWithoutGenericHides: [WrittenRule]

        init(_ parts: [SafariPart], sitesWithoutGenericHides hosts: Set<String>) {
            for part in parts {
                for rule in part.networkExceptions { networkExceptions.append(rule) }
                for rule in part.pageExceptions { pageExceptions.append(rule) }
            }
            let domains = SafariContentBlockerRule.domains(hosts)
            sitesWithoutGenericHides = stride(from: 0, to: domains.count, by: 500).map { start in
                WrittenRule(.exemptingPages(of: Array(domains[start...].prefix(500))))
            }
        }
    }

    // MARK: - Spreading

    /// A full blocker hands its last blocks to those with room, so the limit is the five blockers together. A block means the same in
    /// each of them, because they all carry every list's exceptions.
    /// - Parameter limit: How much a blocker can have besides what all of them carry.
    static func spreadBlocks(in blockers: inout [SafariBlocker], limit: Room, paused: [ContentBlockerSlot: [String]]) {
        var rooms: [Room] = []
        var homeless: [(origin: Int, blocks: ArraySlice<WrittenRule>)] = []
        for index in blockers.indices {
            let blocker = blockers[index]
            var room = limit
            for rules in [blocker.importantBlocks, blocker.hides.generic, blocker.hides.specific, blocker.exceptedPageBlocks, blocker.exceptedBlocks] {
                room.reserve(rules)
            }
            let staying = blocker.blocks.prefix { room.take($0) }.count
            if staying < blocker.blocks.count {
                homeless.append((index, blocker.blocks[staying...]))
                blockers[index].blocks.removeSubrange(staying...)
            }
            rooms.append(room)
        }
        for (origin, all) in homeless {
            var blocks = all
            let slot = blockers[origin].slot
            let pause = WrittenRule(.pausingMovedBlocks(of: slot, on: paused[slot] ?? []))
            let emptyPause = WrittenRule(.pausingMovedBlocks(of: slot, on: []))
            // First the blockers with few hides for every page, because the pause lifts those too. The one with the person's own rules comes
            // later: Safari has to load all of it again for each part they hide.
            for target in [ContentBlockerSlot.privacy, .security, .custom, .annoyances, .ads] where target != slot && !blocks.isEmpty {
                guard let index = blockers.firstIndex(where: { $0.slot == target }) else { continue }
                var room = rooms[index]
                guard room.take(emptyPause) else { continue }
                let moving = blocks.prefix { room.take($0) }
                guard !moving.isEmpty else { continue }
                blockers[index].movedBlocks += moving + [pause]
                blocks.removeFirst(moving.count)
                rooms[index] = room
            }
            // What fits nowhere goes back to its own blocker, which drops and counts it below.
            blockers[origin].blocks += blocks
        }
    }

    // MARK: - Order

    /// The rules in the order WebKit needs, and how many did not fit:
    ///
    ///   1. Generic `css-display-none` rules, then the `$generichide` sites that turn them off
    ///      (before any block, so they lift none)
    ///   2. Network blocks, first those of full blockers
    ///   3. Standard network `@@` exceptions (overrides #2, but not the hides in #5)
    ///   4. `$important` blocks (overrides #3 standard network exceptions)
    ///   5. Site-specific `css-display-none` rules
    ///   6. `$document` page-wide exceptions (overrides #1–#5, both network & cosmetic)
    ///   7. The rule for the paused websites (always last, always wins)
    ///
    /// Blocks with exceptions of their own (`$denyallow`) come before the other blocks, and the ones for pages
    /// and frames before #1, so that those exceptions lift nothing else.
    /// - Parameter limit: How much fits besides the rule for the paused websites.
    func payload(with shared: Shared, limit: Room, pause: WrittenRule?) -> CompiledSlotPayload {
        // The exceptions of others only go where there are rules they can lift. A blocker always keeps its own, even if it has no blocks
        // (e.g. standalone unbreak list).
        let hasBlocks = ![blocks, movedBlocks, exceptedPageBlocks, exceptedBlocks, importantBlocks].allSatisfy(\.isEmpty)
        let hasContent = hasBlocks || !hides.generic.isEmpty || !hides.specific.isEmpty
        func merged(_ own: Unique<WrittenRule>, _ all: Unique<WrittenRule>, if isNeeded: Bool) -> [WrittenRule] {
            isNeeded ? own.elements + all.elements.filter { !own.contains($0) } : own.elements
        }

        // When a slot is full, rules are dropped from the end of the order they are taken in below.
        var remaining = limit
        var overflow = 0
        func take(_ rules: [WrittenRule]) -> ArraySlice<WrittenRule> {
            let kept = rules.prefix { remaining.take($0) }
            overflow += rules.count - kept.count
            return kept
        }
        let forPages = take(merged(pageExceptions, shared.pageExceptions, if: hasContent))
        let important = take(importantBlocks)
        let forLoads = take(merged(networkExceptions, shared.networkExceptions, if: hasBlocks))
        let generic = take(hides.generic.isEmpty ? [] : hides.generic + shared.sitesWithoutGenericHides)
        let specific = take(hides.specific)
        // A block must never lose its exceptions, so these are taken all or not at all.
        var afterwards = remaining
        afterwards.reserve(exceptedPageBlocks)
        afterwards.reserve(exceptedBlocks)
        let fits = afterwards.rules >= 0 && afterwards.bytes >= 0
        if !fits { overflow += exceptedPageBlocks.count + exceptedBlocks.count }
        let excepted = (pages: take(fits ? exceptedPageBlocks : []), others: take(fits ? exceptedBlocks : []))
        let moved = take(movedBlocks)
        let others = take(blocks)
        let ordered = [excepted.pages, generic, moved, excepted.others, others, forLoads, important, specific, forPages]
        return CompiledSlotPayload(slot: slot, rules: ordered.flatMap(\.self) + (pause.map { [$0] } ?? []), overflowCount: overflow)
    }
}

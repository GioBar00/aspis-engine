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

    /// False if they do not all fit, and then nothing changes.
    mutating func takeAll(_ others: [WrittenRule]) -> Bool {
        var room = self
        room.reserve(others)
        guard room.rules >= 0, room.bytes >= 0 else { return false }
        self = room
        return true
    }

    /// As many of the first blocks as fit.
    /// - Parameter cutsAtMark: If not all fit, the cut is after a block whose own text marks one, about every thousandth. It then stays where it
    ///   is when a list gets or loses some rules. At the end of the room it would move, and Safari would load the blockers on both sides again.
    mutating func takeFirst(of blocks: ArraySlice<WrittenRule>, cutsAtMark: Bool) -> ArraySlice<WrittenRule> {
        var room = self
        var fitting = blocks.prefix { room.take($0) }
        if cutsAtMark, fitting.count < blocks.count, let mark = fitting.lastIndex(where: \.marksCut) { fitting = blocks[...mark] }
        reserve(fitting)
        return fitting
    }

    /// What has its place already.
    mutating func reserve(_ others: some Collection<WrittenRule>) {
        rules -= others.count
        bytes -= others.reduce(0) { $0 + $1.byteCount }
    }
}

/// The rules of one content blocker, by what they do. In a blocker the last rule that matches decides, so their order matters.
struct SafariBlocker: Sendable {
    /// Safari loads this blocker again for each part someone hides, so it only carries the exceptions it needs.
    static let lightSlot = ContentBlockerSlot.custom

    /// Keeps the only copy of a block that others have too. Its lists are the ones that name whole hosts, which lists against ads and
    /// trackers name as well.
    static let keeperSlot = ContentBlockerSlot.security

    let slot: ContentBlockerSlot
    /// Blocks that leave out some hosts or sites, each followed by its `ignore-previous-rules` rules. They come before all other blocks, so
    /// the exceptions cannot lift those. The ones for pages and frames also come before the generic hides, or a left-out page would lose these.
    private var exceptedPageBlocks: [WrittenRule] = []
    private var exceptedBlocks: [WrittenRule] = []
    private var blocks: [WrittenRule] = []
    /// Blocks of full blockers, and after those of each one the rule that lifts them where that blocker does nothing.
    private var movedBlocks: [WrittenRule] = []
    /// Of `lightSlot`: blocks of the lists that name no host, so that almost every exception could lift them. Others take them.
    private var looseBlocks: [WrittenRule] = []
    /// The hosts that all of its other blocks are about. Nil if it has to keep a block without one, and then it needs every exception.
    private var hostsOfBlocks: SiteIndex?
    private var networkExceptions = Unique<NetworkException>()
    private var importantBlocks: [WrittenRule] = []
    private var pageExceptions = Unique<WrittenRule>()
    private var ownPageExceptions = Unique<WrittenRule>()
    private let hides: HidingRules

    init(_ slot: ContentBlockerSlot, parts: [SafariPart], maxSelectors: Int, maxSelectorBytes: Int) {
        self.slot = slot
        var blocks = Unique<WrittenRule>(), loose = Unique<WrittenRule>(), important = Unique<WrittenRule>(), excepted = Unique<ExceptedBlock>()
        for part in parts {
            for rule in part.blocks { blocks.append(rule) }
            for rule in part.looseBlocks { loose.append(rule) }
            for rule in part.importantBlocks { important.append(rule) }
            for rule in part.networkExceptions { networkExceptions.append(rule) }
            for rule in part.pageExceptions { if part.isOwn { ownPageExceptions.append(rule) } else { pageExceptions.append(rule) } }
            for block in part.exceptedBlocks { excepted.append(block) }
        }
        self.blocks = blocks.elements
        looseBlocks = loose.elements
        importantBlocks = important.elements
        exceptedPageBlocks = excepted.elements.flatMap(\.forPages)
        exceptedBlocks = excepted.elements.flatMap(\.forOthers)
        let hosts = parts.lazy.flatMap(\.hostsOfBlocks)
        if slot == Self.lightSlot, exceptedPageBlocks.isEmpty, !parts.contains(where: { $0.isOwn && !$0.exceptedBlocks.isEmpty }), !hosts.contains(nil) {
            hostsOfBlocks = SiteIndex(Set(hosts.compactMap(\.self)))
        }
        hides = HidingRules(parts, maxSelectors: maxSelectors, maxBytes: maxSelectorBytes)
    }

    /// What every blocker has. An exception in one does not lift the blocks of another.
    struct Shared: Sendable {
        var networkExceptions = Unique<NetworkException>()
        var pageExceptions = Unique<WrittenRule>()
        var ownPageExceptions = Unique<WrittenRule>()
        /// `ignore-previous-rules` for every load on the `$generichide` sites. It comes right after the generic hides and before any block, so
        /// it turns off those hides and nothing else.
        let sitesWithoutGenericHides: [WrittenRule]

        init(_ parts: [SafariPart], sitesWithoutGenericHides hosts: Set<String>) {
            for part in parts {
                for rule in part.networkExceptions { networkExceptions.append(rule) }
                for rule in part.pageExceptions { if part.isOwn { ownPageExceptions.append(rule) } else { pageExceptions.append(rule) } }
            }
            sitesWithoutGenericHides = SafariContentBlockerRule.domains(hosts).parts(of: 500).map { WrittenRule(.exemptingPages(of: Array($0))) }
        }
    }

    // MARK: - Spreading

    /// Takes the blocks out of the others that `keeperSlot` has too. One is enough, because all blockers carry the same exceptions. Someone's
    /// own rules stay where they are, and so does a block that would be missing on a website where only the keeper is paused.
    static func removeCopies(in blockers: inout [SafariBlocker], paused: [ContentBlockerSlot: [String]]) {
        guard let keeper = blockers.first(where: { $0.slot == keeperSlot }), !keeper.blocks.isEmpty else { return }
        let kept = Set(keeper.blocks), websites = Set(paused[keeperSlot] ?? [])
        for index in blockers.indices where ![keeperSlot, lightSlot].contains(blockers[index].slot) {
            guard websites.isSubset(of: paused[blockers[index].slot] ?? []) else { continue }
            blockers[index].blocks.removeAll(where: kept.contains)
        }
    }

    /// A full blocker hands its last blocks to those with room, so the limit is the five blockers together. A block means the same in
    /// each of them, because they carry the exceptions of every list.
    /// - Parameter limit: How much a blocker can have besides what all of them carry.
    static func spreadBlocks(in blockers: inout [SafariBlocker], limit: Room, paused: [ContentBlockerSlot: [String]]) {
        var rooms: [Room] = []
        var homeless: [(origin: Int, blocks: ArraySlice<WrittenRule>)] = []
        for index in blockers.indices {
            let blocker = blockers[index]
            var room = limit
            for rules in [
                blocker.importantBlocks, blocker.hides.generic, blocker.hides.specific, blocker.hides.own,
                blocker.exceptedPageBlocks, blocker.exceptedBlocks, blocker.looseBlocks
            ] { room.reserve(rules) }
            let staying = room.takeFirst(of: blocker.blocks[...], cutsAtMark: true)
            if staying.count < blocker.blocks.count {
                homeless.append((index, blocker.blocks[staying.endIndex...]))
                blockers[index].blocks.removeSubrange(staying.endIndex...)
                blockers[index].hostsOfBlocks = nil
            }
            rooms.append(room)
        }
        // First the blockers with few hides for every page, because the pause lifts those too. The one with the person's own rules comes
        // later: Safari has to load all of it again for each part they hide.
        let targets = [ContentBlockerSlot.privacy, .security, .custom, .annoyances, .ads].compactMap { slot in blockers.firstIndex { $0.slot == slot } }
        let pauses = blockers.map { blocker in
            (rule: WrittenRule(.pausingMovedBlocks(of: blocker.slot, on: paused[blocker.slot] ?? [])),
             placeholder: WrittenRule(.pausingMovedBlocks(of: blocker.slot, on: [])))
        }
        if let light = blockers.firstIndex(where: { $0.slot == lightSlot }) {
            let loose = blockers[light].exceptedBlocks + blockers[light].looseBlocks
            if blockers[light].hostsOfBlocks == nil || loose.isEmpty {
                blockers[light].keepLooseBlocks()
            } else if let target = targets.first(where: { $0 != light && rooms[$0].takeAll(loose + [pauses[light].placeholder]) }) {
                // Before all other blocks there, so that the exceptions among them lift none.
                blockers[target].movedBlocks = loose + [pauses[light].rule]
                blockers[light].exceptedBlocks = []
                blockers[light].looseBlocks = []
            } else {
                blockers[light].keepLooseBlocks()
            }
        }
        for (origin, blocks) in homeless {
            let others = targets.filter { $0 != origin }
            var places = Places(for: blocks, in: others, rooms: rooms, pause: pauses[origin].placeholder, cutsAtMark: true)
            if !places.rest.isEmpty { places = Places(for: blocks, in: others, rooms: rooms, pause: pauses[origin].placeholder, cutsAtMark: false) }
            for (target, moving) in places.moves { blockers[target].movedBlocks += moving + [pauses[origin].rule] }
            rooms = places.rooms
            // What fits nowhere goes back to its own blocker, which drops and counts it below.
            blockers[origin].blocks += places.rest
        }
    }

    /// Which blocker takes which blocks of a full one.
    private struct Places {
        var moves: [(target: Int, blocks: ArraySlice<WrittenRule>)] = []
        var rest: ArraySlice<WrittenRule>
        var rooms: [Room]

        init(for blocks: ArraySlice<WrittenRule>, in targets: [Int], rooms: [Room], pause: WrittenRule, cutsAtMark: Bool) {
            (rest, self.rooms) = (blocks, rooms)
            for target in targets where !rest.isEmpty {
                var room = rooms[target]
                guard room.take(pause) else { continue }
                let moving = room.takeFirst(of: rest, cutsAtMark: cutsAtMark)
                guard !moving.isEmpty else { continue }
                moves.append((target, moving))
                rest = rest[moving.endIndex...]
                self.rooms[target] = room
            }
        }
    }

    private mutating func keepLooseBlocks() {
        if !looseBlocks.isEmpty || !exceptedBlocks.isEmpty { hostsOfBlocks = nil }
        blocks += looseBlocks
        looseBlocks = []
    }

    /// What someone hides themselves on a website, and their exceptions for whole pages. Only the rule for the paused websites comes after them.
    var ownEnd: [WrittenRule] { hides.own + ownPageExceptions.elements }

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
    ///   7. What someone hides themselves on a website, and then their own page-wide exceptions
    ///   8. The rule for the paused websites (always last, always wins)
    ///
    /// Blocks with exceptions of their own (`$denyallow`) come before the other blocks, and the ones for pages
    /// and frames before #1, so that those exceptions lift nothing else.
    /// - Parameter limit: How much fits besides the rule for the paused websites.
    func payload(with shared: Shared, limit: Room, pause: WrittenRule?) -> CompiledSlotPayload {
        // The exceptions of others only go where there are rules they can lift. A blocker always keeps its own, even if it has no blocks
        // (e.g. standalone unbreak list).
        let hasBlocks = ![blocks, movedBlocks, exceptedPageBlocks, exceptedBlocks, importantBlocks].allSatisfy(\.isEmpty)
        let hasContent = hasBlocks || !hides.generic.isEmpty || !hides.specific.isEmpty || !hides.own.isEmpty
        func merged<Rule>(_ own: Unique<Rule>, _ all: Unique<Rule>, if isNeeded: Bool) -> [Rule] {
            isNeeded ? own.elements + all.elements.filter { !own.contains($0) } : own.elements
        }
        var exceptions = merged(networkExceptions, shared.networkExceptions, if: hasBlocks)
        if let hostsOfBlocks, movedBlocks.isEmpty {
            exceptions.removeAll { $0.host.map { !hostsOfBlocks.covers($0) && hostsOfBlocks.hosts(below: $0).isEmpty } ?? false }
        }

        // When a slot is full, rules are dropped from the end of the order they are taken in below.
        var remaining = limit
        var overflow = 0
        func take(_ rules: [WrittenRule]) -> ArraySlice<WrittenRule> {
            let kept = rules.prefix { remaining.take($0) }
            overflow += rules.count - kept.count
            return kept
        }
        let ownForPages = take(merged(ownPageExceptions, shared.ownPageExceptions, if: hasContent))
        let ownHides = take(hides.own)
        let forPages = take(merged(pageExceptions, shared.pageExceptions, if: hasContent))
        let important = take(importantBlocks)
        let forLoads = take(exceptions.map(\.rule))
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
        let ordered = [excepted.pages, generic, moved, excepted.others, others, forLoads, important, specific, forPages, ownHides, ownForPages]
        return CompiledSlotPayload(slot: slot, rules: ordered.flatMap(\.self) + (pause.map { [$0] } ?? []), overflowCount: overflow)
    }
}

# Generate on-demand `<zone>_OWN_*` sets when transitive sets cannot express an exact gate

A zone's dispatch gate must match its own membership or the effective membership of each descendant recursively, keeping each member zone's interface, address and `matchOverride` constraints paired, and anchoring any interface-less descendant to its nearest ancestor's own interface match wherever the hook can match interfaces. The anchor applies on both sides, except to droutes; the to side first took it only from within the gate's own subtree, until [ADR-0015](0015-order-one-sources-jumps-along-the-destination-tree.md). The transitive sets (`<zone>_iifs`, `<zone>_v4`, `<zone>_v6`) remain unchanged because rule bodies can reference them directly ([ADR-0004](0004-zone-sets-referenceable-from-rule-bodies.md)).

Wherever a zone's existing transitive sets already express an exact gate for its subtree — pure interface-only subtrees (including interface-anchored address-only descendants), pure address-only subtrees (or hooks without interface matches), and interface-plus-address parents with no interface-bearing descendants — dispatch keeps using those sets directly, and whenever a zone's own elements equal its transitive set, its own branch reuses `<zone>_{iifs,v4,v6}`. When a gate needs a zone's own elements separately from its transitive set, the compiler generates `<zone>_OWN_iifs`, `<zone>_OWN_v4`, or `<zone>_OWN_v6` on demand. Gates are resolved for every zone, so an own-only set can be emitted for a zone that no entry names, as the transitive sets are.

Uppercase `_OWN_` follows [ADR-0011](0011-uppercase-sub-chain-pair-separator.md): zone names (`[a-z][a-z0-9_-]*`) cannot contain uppercase letters, while nftypes renders uppercase identifiers unquoted, so a generated `<zone>_OWN_*` set can never collide with a declared zone named `<zone>_own`. Every generated own-only set is registered in `zoneMembership.sets` and `zoneMembership.setOwners`, so Phase 1's `setNameCollision` check rejects any user-defined set in `objects.sets` that shares its name.

## Considered options

- **Inline anonymous sets in jump rules.** Avoids adding generated set names, but drops named-set readability in the emitted ruleset and diverges from how every other zone match compiles.
- **Lowercase `<zone>_own_{iifs,v4,v6}`.** Reads more naturally, but collides with a declared zone named `<zone>_own` when both emit sets for the same axis.
- **Emit `<zone>_OWN_*` unconditionally whenever own elements differ from transitive elements.** Simpler to predict, but emits sets that no gate needs into common interface-only hierarchies whose gates already collapse to the transitive `<zone>_iifs` set.

## Consequences

- Common configurations — leaf zones, interface-only trees, address-only trees, and interface parents with address-only nodes — emit no `_OWN_` sets, and their root gates do not change. The jump to an address-only child or node gains its ancestor's interface match.
- A user set in `objects.sets` named `<zone>_OWN_{iifs,v4,v6}` fails Phase 1 with `setNameCollision` when the table generates that set.
- Generated own-only set names are an emission detail rather than a stable public surface, matching generated chain names ([ADR-0002](0002-chain-naming.md)); rule bodies that want zone membership continue to reference `<zone>_{iifs,v4,v6}`.

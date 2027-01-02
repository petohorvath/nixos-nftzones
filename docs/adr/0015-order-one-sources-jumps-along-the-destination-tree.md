# Order one source's jumps along the destination tree

For one source, the rules toward a child destination run before the rules toward its parent, and fall back to the parent's when they give no verdict. Before, `zone.parent` had no effect on the to side and root jumps ran in name order: with `vpn → lan accept`, `vpn → nas drop` and a node `nas` under `lan`, `vpn-TO-lan` came first, its gate covers `nas`, and the drop never ran. Renaming the node to `a-nas` flipped the result, and Phase 1 reported nothing.

The to side does not get child-dispatch jumps of its own. Every root sub-chain keeps its jump in the base chain, and Phase 2 orders those jumps:

- Sources keep their name order.
- Within one source, destination trees follow the name order of their root zones.
- Within one tree, children come before their parents.
- A parent destination's entries below priority 100 still run before its children's rules, as on the from side ([ADR-0008](0008-priority-cutoff-splits-slots.md)). Where a parent has such entries and the same source also has rules for one of its descendants, they move into an early sub-chain, `<sub-chain>-EARLY`, which the base chain jumps to before the tree's other sub-chains, parents first.
- Sub-chains without a source (droutes) run parents first. Droutes only set marks, and the last write wins. A `chain` override can put other sub-chains between them; droutes trade places only among themselves, so those keep their position.

Two rules complete the symmetry with the from side. `to = [ "all" ]` expands to root zones and the local zone ([ADR-0007](0007-from-wildcard-expands-to-roots.md)); with a cell for every zone, `vpn → all drop` would put a drop on `nas` that runs before `vpn → lan accept` and cut `nas` off. A zone without an interface match takes its nearest ancestor's on the to side too ([ADR-0014](0014-own-only-zone-sets-for-composite-gates.md)), wherever the hook can match the output interface. Droutes are the exception: they run at output before their mark reroutes the packet, so the interface the hook sees is not the one the packet leaves through. An address-only node under a VPN interface would lose the mark that sends its traffic into the VPN, so a droute matches such a zone by address alone.

This supersedes the flat to side of [ADR-0006](0006-hierarchical-from-side-dispatch.md).

## Considered options

- **Child-dispatch jumps on both sides.** A parent pair's sub-chain would jump to its children on either side. Rejected: a child pair is then reachable through several parents and needs transparent dispatchers for every combination of ancestors, which is the chain matrix ADR-0006 deferred.
- **Sort root jumps by destination depth.** Rejected: it reorders the jumps of unrelated sources and destinations, runs a parent's early entries too late, and lets a parent's droute overwrite its child's mark.
- **Split every pair into early and late sub-chains.** Uniform, but it doubles the jumps of every table for a case few need.
- **Copy the early entries in front of the child's.** Rejected: a packet would run one entry twice, which counts twice against counters and limits.

## Consequences

- Destination specificity wins over source specificity: with a node `laptop` under `vpn`, `vpn → nas` runs before `laptop → lan`, because one source tree's jumps are ordered by destination first. An early entry on `laptop → lan` still runs first.
- A tree holds the place of its root zone, even when entries name only a descendant. `vpn → a-nas` under `lan` runs where `lan` sorts, so against an unrelated zone such as `dmz` whose membership overlaps, their order can change. From-side trees already work this way. `crossAxisOverlap` warns about such overlaps between declared zones, but not with the local zone.
- Verdicts change for tables with rules toward both a parent and its child, in either direction.
- An early sub-chain and the rest of its pair are separate jumps, so the packet passes the zone gates again between them. If a zone's `matchOverride` matches a mark and an early entry changes that mark, the pair's other entries no longer see the packet. Without rules toward a child destination there is no split, and they do. Jumping to both halves from behind one shared gate would avoid this at the cost of another layer of generated chains, for a setup few need.
- Every cell still lives in exactly one sub-chain. `-EARLY` follows [ADR-0011](0011-uppercase-sub-chain-pair-separator.md): zone names contain no uppercase, so the name can't equal a zone pair's.

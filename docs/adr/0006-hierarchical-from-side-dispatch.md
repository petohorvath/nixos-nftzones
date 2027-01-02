# Hierarchical from-side dispatch: child first, parent fallback

> The flat to side is superseded by
> [ADR-0015](0015-order-one-sources-jumps-along-the-destination-tree.md),
> which orders one source's jumps along the destination tree. The
> from-side dispatch below still holds.

`zone.parent` is load-bearing on the from side only. Each parent's
sub-chain holds child-dispatch jumps into its children's sub-chains, and
rules attached to the parent act as fallbacks when no child returns a
verdict. A zone's gate matches its own membership or the effective
membership of each descendant, keeping each member's constraints paired
and reusing the transitive generated sets wherever they express an exact
gate ([ADR-0014](0014-own-only-zone-sets-for-composite-gates.md)). The to
side stays flat: the to-zone is a per-pair match clause with no hierarchy.

This gives natural "specific child wins" semantics without duplicating
matches, and one sub-chain per zone with content.

## Considered options

- **Match composition (thelegy/nixos-nftables-firewall).** Every
  descendant rule re-states all ancestor matches. Rejected: composite
  rules grow with nesting depth, and its four chain variants per
  `(from, to, ruleType)` tuple scale as `O(N² × M × 4)`.
- **No hierarchy, with rules duplicated on every node.** Rejected: it
  doesn't scale, and it silently breaks when a node is added without
  copying the parent-level rules.
- **Hierarchy on both sides.** Deferred: it needs a chain matrix per
  `(from, to, ruleType)`, the same blow-up as the thelegy model.
  ADR-0015 later gave the to side its hierarchy without the matrix, by
  ordering the base chain's jumps.

## Consequences

- Rule groups don't inherit through parents. A node doesn't pick up its
  parent zone's NAT entries, because each group keys by its own
  `(from, to)`.
- Before descendant membership was folded into the generated sets, a
  wildcard deny combined with `chainPolicy = "accept"` let descendants
  bypass the deny. Descendant membership closes that gap.

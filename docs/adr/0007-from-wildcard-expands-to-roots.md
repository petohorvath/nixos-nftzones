# `from = [ "all" ]` expands to root zones only

> `to = [ "all" ]` expands to root zones too since
> [ADR-0015](0015-order-one-sources-jumps-along-the-destination-tree.md);
> see "Amended by ADR-0015".

A from-side wildcard expands to root zones plus the local zone, not to
every zone. Descendant traffic still reaches the wildcard's cells,
because each root's match covers its subtree (ADR-0006). Expanding to
every zone would emit redundant cells in every descendant sub-chain.
`to = [ "all" ]` still expanded to every zone, because the to side had no
hierarchy. This was a deliberate breaking change, accepted before 1.0.

## Amended by issue 54

[#54](https://github.com/petohorvath/nixos-nftzones/issues/54) keeps
the expansion to root zones and narrows what the wildcard covers. A
wildcard in either direction stands for every declared zone and the
local zone, and nothing else: traffic on an interface or address
outside every zone falls through to the chain policy at every hook.
Before, the local zone's cell matched every packet at input,
postrouting and prerouting, so the wildcard covered that traffic there
by accident, but not at forward. A wildcard also produces no local-zone
cell where ADR-0013 rejects the local zone, such as in the `from` of
a dnat at prerouting.

## Amended by ADR-0015

[ADR-0015](0015-order-one-sources-jumps-along-the-destination-tree.md)
gives the to side a hierarchy, so `to = [ "all" ]` expands to root zones
plus the local zone as well. A cell for every zone would no longer be
merely redundant: a child destination's rules run before its parent's,
so `vpn → all drop` would beat `vpn → lan accept` for every node in
`lan`.

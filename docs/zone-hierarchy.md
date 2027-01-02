# Zone hierarchy: hierarchical from-side dispatch

## Problem

A zone-based firewall often needs to express "this host belongs to
this zone": a single web server inside a DMZ, an admin laptop inside
the LAN. Without hierarchy, the only way to say "rule X applies to
the whole DMZ including its hosts" is to either repeat the rule on
every node-zone, or rely on the parent's match-set being a superset
of every child's. Both approaches are fragile — the first scales
poorly, the second silently breaks when a node's match diverges
from the zone's.

## Solution

`zone.parent` is load-bearing on the **from**-side of zone-pair
dispatch. Each parent zone's sub-chain wraps its children's
sub-chains via dispatch jumps. Rules attached to the parent run as
fallbacks if no child handles the packet first.

The to-side stays flat — to-zone is a per-pair match clause as
today, with no hierarchy. Future work could extend hierarchy to
both sides; this initial implementation keeps the model
asymmetric.

Terms such as root zone, child zone, subtree, slot and transparent
dispatcher are defined in [`GLOSSARY.md`](../GLOSSARY.md), as is the
**dispatch tree** that Phase 2 (`lib/internal/dispatch.nix`) builds per
base chain: the sub-chains that carry cells, plus the transparent
dispatchers for intermediate parents along each one's parent path, with
the base chain's root jumps and each parent's children. The rationale
and rejected alternatives are recorded in
[ADR-0006](adr/0006-hierarchical-from-side-dispatch.md),
[ADR-0007](adr/0007-from-wildcard-expands-to-roots.md) and
[ADR-0008](adr/0008-priority-cutoff-splits-slots.md).

## Semantics

### Dispatch model

A child zone is a **refinement** of its parent: anything that matches the child also matches the parent. Each zone's gate matches its own membership or the effective membership of each descendant recursively, keeping each member's interface, address and `matchOverride` constraints ANDed together. A descendant without its own interface match keeps its nearest ancestor's own interface match wherever the hook can match interfaces, both inside enclosing parent gates and in its own child-dispatch jump, so packets from another interface cannot forge the descendant's address to enter its rules. Only the interface match carries over: an ancestor's `extra` or address clauses, such as a required mark, do not restrict its descendants.

Each zone's auto-generated `_iifs` / `_v4` / `_v6` sets still transitively include every descendant's interfaces and CIDRs so rule bodies can reference them (ADR-0004). Wherever those transitive sets already express an exact gate for a subtree, dispatch uses them directly; otherwise the compiler emits on-demand `_OWN_iifs` / `_OWN_v4` / `_OWN_v6` sets for members whose own elements differ from their transitive set ([ADR-0014](adr/0014-own-only-zone-sets-for-composite-gates.md)).

For each base chain (`<hook>-at-<priority>`):

1. The base chain emits boilerplate (stateful, loopback, rpfilter) plus jumps to root from-zones. Each root's gate matches the root's own membership or any descendant's effective membership, reusing `@<root>_iifs` / `@<root>_v4` / `@<root>_v6` whenever the transitive sets give an exact gate and emitting per-member jump variants otherwise.
2. Each parent sub-chain `__<parent>-TO-<to>` contains:
   1. Pre-child cells (priority < 100), sorted by `(priority asc, name asc)`.
   2. Child-dispatch jumps to `__<child>-TO-<to>` for each direct child whose subtree has content. The match clause uses the child's own anchored gate (inheriting the nearest ancestor's own interface match when the child declares no interfaces of its own, and recursively covering the child's own descendants). The child's sub-chain then runs its own child-dispatch to narrow further into grandchildren.
   3. Post-child cells (priority >= 100, plus policies as tail rules), sorted by `(priority asc, name asc)` then policies by name.
3. Leaf sub-chains (zones with no children) carry just `preChildCells ++ postChildCells`.
4. Intermediate parents with no own cells but with content-bearing descendants emit as transparent dispatchers — just child-jumps.

Per-family CIDR sets are coalesced at compile time via `libnet.cidr.summarize`: exact duplicates collapse, descendant CIDRs contained in an ancestor's drop out (parent `10.0.0.0/24` plus lowered-node `web-server` at `10.0.0.5/32` → just `10.0.0.0/24`), and sibling CIDRs that fuse into a supernet are merged (`10.0.0.0/24` + `10.0.1.0/24` → `10.0.0.0/23`). The rendered set therefore equals the live kernel state with no reliance on the kernel-side `auto-merge` flag for cleanup.

### Priority cutoff

The cutoff at 100 controls whether a cell lands in
`preChildCells` (before child dispatch) or `postChildCells` (after,
fallback). Default priority (500) lands in `postChildCells`
naturally — rules attached to a parent zone become fallbacks for
descendant traffic, which matches the user mental model of
"specific child wins, parent is the catch-all."

### Wildcard expansion

`from = [ "all" ]` expands to root zones (zones with `parent == null`) plus the `localZone` sentinel. Descendant traffic still reaches the wildcard-expanded cells because the root's gate covers every descendant's membership (see Dispatch model above). Expanding to every zone would emit redundant cells in every descendant sub-chain.

`to = [ "all" ]` keeps expanding to every zone (declared zones + localZone), since to-side hierarchy is not modelled.

#### Implications for `settings.chainPolicy`

Before parent gates covered their descendants, a wildcard `from = [ "all" ]` policy combined with `chainPolicy = "accept"` was a silent fail-open: descendants got no base-chain dispatch jump (their interfaces weren't in any root's set), so they bypassed the wildcard deny entirely and fell through to the chain policy. Now the root's gate matches every descendant's membership, so the wildcard policy applies to it regardless of `chainPolicy`. Traffic that is in no zone, such as an address outside a child's CIDRs on the child's interface, still goes to the chain policy.

### Validation

A node names its parent with `nodes.<node>.parent`, as a zone does
with `zones.<zone>.parent`, and the parent of either can be a zone or
a node. Phase 1 enforces these rules, reporting each violation as an
error Diagnostic at the `parent` the user wrote:

- Every `parent` resolves to a declared zone or node
  (`zoneParentUnknown`).
- No `parent` is `settings.localZone`; the localZone sentinel cannot
  be a parent (`zoneParentLocalZone`).
- No cycles in the parent chain (`zoneParentCycle`). A cycle is
  reported once, at the lexically smallest member.

## Worked example

(Assumes `inherit (nix-nftypes.lib.dsl) eq accept limit;` and
`inherit (nix-nftypes.lib.dsl.fields) tcp;` are in scope.)

```nix
zones.dmz = {
  interfaces = [ "dmz0" ];
  cidrs = [ "10.0.0.0/24" ];
};

nodes.web-server = {
  parent = "dmz";            # → lowered zone with parent = "dmz"
  address.ipv4 = "10.0.0.5";
};

filters.dmz-rate-limit = {
  from = [ "dmz" ];
  to = [ "local" ];
  rule = [ (eq tcp.dport 22) (limit { rate = 100; per = "second"; }) accept ];
};

filters.web-server-http = {
  from = [ "web-server" ];
  to = [ "local" ];
  rule = [ (eq tcp.dport 80) accept ];
};
```

Compiles to (sketched):

```
chain input-at-filter {
  type filter hook input priority filter; policy drop;
  ct state established,related accept
  ct state invalid drop
  iif lo accept
  iifname @dmz_iifs ip saddr @dmz_v4 jump input-at-filter__dmz-TO-local
}

chain input-at-filter__dmz-TO-local {
  iifname @dmz_iifs ip saddr @web-server_v4 jump input-at-filter__web-server-TO-local
  tcp dport 22 limit rate 100/second accept
}

chain input-at-filter__web-server-TO-local {
  tcp dport 80 accept
}
```

Per-packet:

| Packet                            | Path                                                                       |
| --------------------------------- | -------------------------------------------------------------------------- |
| `10.0.0.7 → fw:22` (LAN, not web) | dmz jump → SSH rate-limit → accept                                         |
| `10.0.0.5 → fw:80` (web, HTTP)    | dmz jump → web-server jump → port 80 → accept                              |
| `10.0.0.5 → fw:22` (web, SSH)     | dmz jump → web-server chain (no match) → returns → SSH rate-limit → accept |
| `10.0.0.99 → fw:80` (other DMZ)   | dmz jump → web-server jump misses → SSH rate-limit misses → policy drop    |

## Out of scope

- **`to`-side hierarchy** — to-zone stays flat. A future iteration
  could extend hierarchy to both sides at the cost of a 4-chain
  matrix per `(from, to, ruleType)` (the thelegy approach).
- **Multi-table parent references** — parents are scoped to one
  table.
- **Parent inheritance across rule groups** — each rule group
  (filter, snat, dnat, sroute, droute, policy) keys by its own
  `(from, to)`; a node's parent doesn't automatically inherit the
  parent's NAT rule into the node.

## Implementation references

- `lib/types/zone.nix` — `parent` option declaration.
- `lib/internal/normalize.nix` (Phase 1; its steps are private and
  tested through `diagnose` and `normalizeTable`):
  - parent resolution and cycle validators.
  - zone membership resolution, through `resolveMembership`.
  - wildcard expansion: the from-side wildcard expands to roots.
- `lib/internal/zone.nix`:
  - `resolveMembership` — owns hierarchy, zone sets, own matchability,
    override resolution, hook visibility and direction variants.
- `lib/internal/placement.nix`:
  - `subChainNameOf` — sub-chain name from a base chain name and
    `(from, to)`.
- `lib/internal/dispatch.nix`:
  - `subChainOf` — partitions cells into pre/post-child slots.
  - `dispatchTreeOf` — builds the dispatch tree: transparent
    dispatchers, roots and children.
- `lib/internal/emit.nix`:
  - `mkSubChain` — renders a sub-chain's slots around its
    child-dispatch jumps.
  - `mkRootJumpRules` — renders base-chain jumps to the tree's roots.
- `tests/fixtures/scenarios/parent-*.nix` — end-to-end
  scenarios covering basic, priorities, deep nesting, and empty
  intermediates.

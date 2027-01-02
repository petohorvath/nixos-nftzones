# Compile Pipeline

This document describes the nftzones compile pipeline — the function chain that takes a `nftzones.types.table` value and produces an nftables ruleset suitable for `nft -f`.

## Motivation

The user-facing types under `nftzones.types` (zone, node, filter, snat, dnat, sroute, droute, policy, table) form an _input language_ for declaratively describing a zone-based firewall. The compile pipeline is the function that _interprets_ that language: lowering it to the libnftables-json shapes the kernel consumes.

Without the pipeline, the type system catches structural errors but nothing produces a runnable firewall. The compile pipeline closes that gap.

## Terminology

Domain terms (group, entry, direction, side, cell, slot, section,
variant, base chain, sub-chain, chain placement, entry priority vs.
chain priority) are defined in [`GLOSSARY.md`](../GLOSSARY.md). This
section covers only how the pipeline names things internally.

A **dispatch tree** (see the glossary) is the Phase 2 value for one
base chain: `ctx.dispatchTrees.<baseChainName> = { hook; priority;
roots; subChains; }`, where each sub-chain carries its own
`preChildCells` / `postChildCells` slots and its `children`. `roots`
and `children` hold sub-chain names. The direction-to-side mapping lives in
`internal.zone.directionToSide`; entry priorities resolve inside
`internal.dispatch`.

### Naming convention for chain identifiers

The same string travels from Phase 2 (as an attrset key) through to Phase 3 (as the actual nftables chain name):

- **`baseChainName`** = `"<hook>-at-<priority>"` (e.g. `"forward-at-filter"`). Computed by `internal.placement.baseChainNameOf`, with family-aware canonicalization of integer and symbol priorities. Used as the key in `dispatchTrees` _and_ as the base chain's name in the emitted nftables output.
- **`subChainName`** — `"<baseChainName>__<from>-TO-<to>"`, `"<baseChainName>__<from>"` or `"<baseChainName>__<to>"` (e.g. `"forward-at-filter__lan-TO-wan"`). Computed by `internal.placement.subChainNameOf` from the base chain name and a cell's `from` / `to`; `earlySubChainNameOf` appends `-EARLY` for an early sub-chain (§2.2). Used as the key in a dispatch tree's `subChains`, `roots` and `children` _and_ as the sub-chain's name in the emitted nftables output.

### Two framings of `(hook, priority)`

The pair shows up under two names depending on context:

- **Chain placement** — user-facing term, used in type docstrings (the `chain` override on `filters` / `snats` / `dnats`, typed as `primitives.chainOverride`). Describes what the override _does_: pins the entry to a specific base chain.
- **Chain attrs** — implementation term, used in `internal.dispatch` / `internal.emit`. Describes the attrset shape `{ hook; priority; }` carried alongside cells.

Same concept, different framings.

`internal.placement` owns override precedence, local-zone hook selection, group defaults, and canonical chain names. Its two selection functions share that precedence:

- `chainAttrsForEntry group localZone entry` returns validation candidates as a list of chain attrs. The entry's directions must already be wildcard-expanded and deduplicated. It inspects the direction lists without materializing their Cartesian product.
- `chainAttrsForCell group localZone cell` returns one concrete cell's chain attrs, with scalar directions. An override wins; otherwise filters and policies prefer input when `to == localZone`, then output when `from == localZone`, then forward. Other groups use their defaults.

Entry analysis preserves conservative validation: fixed group placements and overrides are checked even for empty direction lists, and a local-zone reference contributes its hook independently of the opposite direction. A local-to-local entry therefore checks both input and output, while its cell dispatches to input. Phase 1 reports each incompatible candidate as a `chainPlacementInvalid` error on its entry; `dispatch` groups cells by their selected attrs. Priority values keep their original integer or symbol form until `baseChainNameOf` canonicalizes the name.

The Group / Entry / Direction trio shows up directly in `internal/normalize.nix`'s private helpers:

```
expandWildcardZones          # fills ctx.expandedGroups
  └─ expandGroup             # one group's collection
       └─ expandEntry        # one entry, multiple directions
            └─ expandDirection  # one direction's zone list
```

## Public API

Two functions, both pure:

- `mkTable :: String -> body -> nftypes-table-value` — produces a composable single-table value (insertable into a larger user-defined ruleset). The `String` arg is the nftables table name; `body` is a raw `nftzones.types.table` body (evaluated internally via `evalModules`).
- `mkRuleset :: String -> body -> nftypes-ruleset-value` — wraps `mkTable`'s output in the canonical `{ nftables = [ … ]; }` envelope ready for `nft -f -j`.

Both consume one table at a time. Multi-table consumers compose externally — e.g. `nftypes.dsl.ruleset [ (mkTable "fw-a" body-a) (mkTable "fw-b" body-b) ]`.

## Pipeline phases

Three phases, each a pure transformation:

```
table
  ↓ Phase 1: normalize       lower nodes, resolve wildcards, validate
normalizedTable
  ↓ Phase 2: dispatch        expand entries, resolve priorities, build dispatch trees
dispatchTrees
  ↓ Phase 3: emit            per-zone sets, base chains, sub-chains, rules
nftypesTable
  ↓ wrap                      (optional) ruleset envelope
nftypesRuleset
```

Each phase has clear input and output shapes. Testable phase-by-phase.

## Phase 1: normalize

Phase 1 lowers nodes, resolves zone membership and wildcards, and validates the table. `internal.normalize` exports two functions over an evaluated `nftzones.types.table`, and both share one private pipeline run:

- `diagnose table` returns every Diagnostic as data, as `{ errors; warnings; }`. It never throws or warns.
- `normalizeTable table` is the throwing adapter the compile orchestrator calls. With errors, it throws once with all of them. With only warnings, it emits each through `lib.warn`. Otherwise it returns `{ table; ctx; }` for Phase 2.

Every compute step and validator is private, so steps can be reordered, merged or split without touching a test. Unit tests assert the `{ tag; path; }` projection of `diagnose`'s lists ([ADR-0009](adr/0009-cross-zone-validation-in-phase-1.md)).

### Output for later phases

`normalizeTable` returns the input `table` untouched, and a `ctx` with exactly the two keys later phases read:

| Key              | Holds                                                                                | Read by        |
| ---------------- | ------------------------------------------------------------------------------------ | -------------- |
| `zoneMembership` | The zone interpretation from `internal.zone.resolveMembership`                       | Phases 2 and 3 |
| `expandedGroups` | Each entry's wildcard-expanded `from` / `to` lists, as `<group>.<entry>.<direction>` | Phase 2        |

The merged zone namespace, the in-scope zone names, the collected zone references and the raw diagnostic lists are scratch values. They stay inside the pipeline run.

### 1.1 Node lowering

`internal.node.toZone` converts each node to a zone definition:

```
{ name = "web-server"; parent = "dmz";
  address = { ipv4 = "10.0.0.5"; ipv6 = null; }; }
↓
{ parent = "dmz"; interfaces = [ ]; cidrs = [ "10.0.0.5/32" ]; }
```

Lowered nodes merge with the declared zones into one zone namespace, which the rest of Phase 1 reads. `table.zones` and `table.nodes` are left as declared.

### Zone membership

After node lowering, Phase 1 calls `internal.zone.resolveMembership { zones; localZone; family; }` once over the merged namespace. The resulting `ctx.zoneMembership` is the shared interface used by validation and emission. Callers supply zone names, sides or dispatch contexts; they never pair declarations with separately fabricated sets.

- `sets` and `setOwners` describe generated sets and their provenance: the transitive sets, plus the own-only sets some zone's gate needs (§3.1).
- `childrenOf`, `rootZoneNames`, `ancestorsOf` and `related` answer hierarchy questions.
- `activeOverrides` returns the contributing sections for reference validation.
- `hasOwnMatch` and `reachableAt` validate a zone's own declarations and overrides, excluding descendants.
- `directionVariants` produces dispatch clauses with hook visibility, descendant membership and ancestor interface anchoring handled internally.
- `crossAxisPairs` identifies unrelated, anchored zones split across their effective axes, each including the interface match or addresses an ancestor adds. It ignores overrides and excludes unanchored grouping zones; shadowing between zones with the same parent remains an accepted residual.

Own, descendant and ancestor meanings stay distinct: an empty grouping zone can carry a synthetic dispatcher and transitive sets while remaining invalid as a direct rule reference. Ancestor gates affect the from-side path, and a zone without an interface match repeats its nearest ancestor's in its own gate; ancestor content is never copied down into a child's sets.

### 1.2 Wildcard resolution

Phase 1 substitutes the wildcard zone (default `"all"`) in every entry's `from` / `to` list and deduplicates the result. In both directions it expands to the root zones and `settings.localZone` only, because a root's gate covers its descendants ([ADR-0007](adr/0007-from-wildcard-expands-to-roots.md)). Phase 2 then drops every cell whose `settings.localZone` direction has no match at the cell's hook ([ADR-0013](adr/0013-local-zone-compiles-to-a-host-match.md)), such as the local-zone cell of a dnat's `from = [ "all" ]` at prerouting; Phase 1 has already rejected such cells built from explicit names.

```
wildcard = "all"
roots = [ "dmz" "lan" "wan" "local" ]   # guest is a child of lan
to = [ "lan" "all" "guest" ]  →  [ "lan" "dmz" "wan" "local" "guest" ]
```

The result lands in `ctx.expandedGroups`; `table` keeps the lists as written.

### 1.3 Validation

Validators run after the compute steps. Each appends Diagnostics to an error or a warning list, and none short-circuits, so a user sees every problem in one pass.

A **Diagnostic** is a record `{ tag; path; message; }`:

- `tag` is a camelCase string naming the kind of problem, in `<subject><problem>` form, such as `zoneParentUnknown` or `cidrOverlap`. Give a new validator's tags the same form.
- `path` is a list of strings naming the one declaration the diagnostic concerns: attribute names, and list indices as strings, such as `[ "filters" "ssh" "from" "0" ]`.
- `message` is human prose. It never repeats the path.

A diagnostic about several declarations, such as an overlap, a collision or a cycle, carries one path and names the others in its message. The path is the lexically first declaration involved, unless one is clearly the one to edit: a zone/node name collision blames the node, and a parent cycle blames the `parent` of its lexically smallest member, at `zones.<zone>.parent` or `nodes.<node>.parent`. Overlap diagnostics about a node use a path under the zone it lowers to, `zones.<node>`, which the user never wrote ([#31](https://github.com/petohorvath/nixos-nftzones/issues/31)).

`diagnose` sorts both lists by path, then tag, and its tests rely on that order, but the order is not part of the stable surface. Path elements, list indices included, are strings and sort as text, so `extra.10` sorts before `extra.2`. `normalizeTable` renders each diagnostic as `[tag] path.joined.with.dots: message`:

```text
nftzones.normalize: validation failed:
  - [zoneRefUnknown] filters.f.from.0: references unknown zone 'nowhere' (known: lan, local)
  - [zoneParentUnknown] zones.lan.parent: references unknown zone 'ghost'
```

Warnings go through `lib.warn` as `nftzones.normalize: [tag] path: message`.

Checks enforced by the table type fail during module evaluation, before Phase 1 runs, and are not diagnostics.

#### Stability

Users see a diagnostic as the rendered `[tag] path: message` line of a failed evaluation or a warning. `lib.diagnose name body` returns the same diagnostics as data, `{ errors; warnings; }`, each a list of `{ tag; path; message; }`. It takes the arguments of `lib.mkTable` and never throws or warns over a diagnostic. A body that fails the table type still throws from module evaluation, because type errors are not diagnostics. From 0.1.0, a diagnostic's tag and path are a stable interface:

- **Stable:** each tag's name, the path each tag is reported at, and whether a tag is an error or a warning. For `lib.diagnose`, also the `{ errors; warnings; }` shape and the `tag`, `path` and `message` fields of each record. Changing any of them is a breaking change with a CHANGELOG entry.
- **Not stable:** the message prose, and the order of diagnostics in a failure or in `lib.diagnose`'s lists. Match on the tag and the path, not on the prose or the position of a line.

A node's address is the exception. `cidrOverlap` and `crossAxisOverlap` report a node at the zone it lowers to, under `zones.<node>`, a path the user never wrote. A node with no address gets `nodeAddressMissing`, and each `from` or `to` reference to it also gets a `zoneNotMatchable` that follows from it ([#31](https://github.com/petohorvath/nixos-nftzones/issues/31)). Those paths, and the follow-on `zoneNotMatchable`, change when #31 is fixed. A node's `parent` is reported at `nodes.<node>.parent`, as a zone's is at `zones.<zone>.parent`.

`lib.diagnose` evaluates the body through the table type and calls `internal.normalize.diagnose`, which like the rest of `internal` has no semver guarantee.

#### Errors

| Tag                        | Path                                                                                             | Rejects                                                                                                                                                                                                                                                                                                                                                                                                      |
| -------------------------- | ------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `zoneParentUnknown`        | `zones.<zone>.parent` or `nodes.<node>.parent`                                                   | A `parent` that names no zone or node.                                                                                                                                                                                                                                                                                                                                                                       |
| `zoneParentLocalZone`      | `zones.<zone>.parent` or `nodes.<node>.parent`                                                   | A `parent` equal to `settings.localZone`.                                                                                                                                                                                                                                                                                                                                                                    |
| `zoneParentCycle`          | `zones.<zone>.parent` or `nodes.<node>.parent`                                                   | A cycle in the parent chain.                                                                                                                                                                                                                                                                                                                                                                                 |
| `zoneNameCollision`        | `nodes.<node>`                                                                                   | A node named like a zone; lowering would overwrite the zone.                                                                                                                                                                                                                                                                                                                                                 |
| `nameKeyMismatch`          | `<group>.<key>.name`                                                                             | An explicit `name` that differs from its attribute key, in `zones`, `nodes` or a rule group.                                                                                                                                                                                                                                                                                                                 |
| `settingsConflict`         | `settings.localZone`, or the `zones.<zone>` or `nodes.<node>` that shadows a setting             | `localZone` equal to `wildcardZone`, or a zone or node named like either one.                                                                                                                                                                                                                                                                                                                                |
| `zoneRefUnknown`           | `<group>.<entry>.<direction>.<index>`                                                            | A `from` / `to` reference that names no zone, node or `settings.localZone`.                                                                                                                                                                                                                                                                                                                                  |
| `zoneNotMatchable`         | `<group>.<entry>.<direction>.<index>`                                                            | A `from` / `to` reference to a zone with no interfaces, CIDRs or active override of its own on that side. Descendant sets do not make an empty grouping zone directly referenceable.                                                                                                                                                                                                                         |
| `chainOverrideUnreachable` | `<group>.<entry>.<direction>`                                                                    | A `chain` override at a hook where a referenced zone has no usable match, because interface fields are unavailable there.                                                                                                                                                                                                                                                                                    |
| `localZoneNotMatchable`    | `<group>.<entry>.<direction>`                                                                    | A direction that names `settings.localZone` where no packet of the host can match it at the cell's hook: the source of a dnat or sroute at prerouting, `from` or `to` of a `chain` override at forward or ingress, and in a bridge table every hook that does not imply the local zone ([ADR-0013](adr/0013-local-zone-compiles-to-a-host-match.md)). A cell the wildcard produced there is dropped instead. |
| `chainPlacementInvalid`    | `<group>.<entry>`                                                                                | A `(family, chain type, hook)` triple the kernel refuses (via `nftypes.compatibility.validChainPlacement`), such as bridge nat, bridge sroute / droute (no `mangle` priority), or a `srcnat` / `dstnat` priority at a hook where `nat` can't attach. Also a `chain` override at the `ingress` hook, whose chain the kernel loads but binds to no device, because the chain model has no device binding.      |
| `nodeAddressMissing`       | `nodes.<node>`                                                                                   | A node with neither `address.ipv4` nor `address.ipv6`.                                                                                                                                                                                                                                                                                                                                                       |
| `natAddrMissing`           | `snats.<entry>.rule.action.snat.addr` or `dnats.<entry>.rule.action.dnat.addr`                   | A `snat` / `dnat` body without `addr`.                                                                                                                                                                                                                                                                                                                                                                       |
| `policyConflict`           | `policies.<entry>`                                                                               | Two policies for the same `(from, to)` cell after wildcard expansion.                                                                                                                                                                                                                                                                                                                                        |
| `setNameCollision`         | `objects.sets.<name>`                                                                            | A user set named like a generated zone set (`<zone>_iifs`, `_v4`, `_v6`, or a generated own-only `<zone>_OWN_iifs`, `_OWN_v4`, `_OWN_v6`).                                                                                                                                                                                                                                                                   |
| `interfaceMatchesAll`      | `zones.<zone>.interfaces`                                                                        | A zone interface `*`, which nft reads as a catch-all set element matching every interface.                                                                                                                                                                                                                                                                                                                   |
| `interfaceOverlap`         | `zones.<zone>.interfaces`                                                                        | An interface claimed twice by one zone, or by two zones without an ancestor/descendant relationship.                                                                                                                                                                                                                                                                                                         |
| `cidrOverlap`              | `zones.<zone>.cidrs`                                                                             | Overlapping CIDRs in one zone, or in two zones without an ancestor/descendant relationship. Family-aware via `libnet.cidr.overlaps`.                                                                                                                                                                                                                                                                         |
| `objectRefUnknown`         | `<group>.<entry>.rule`, `zones.<zone>.matchOverride.<side>.<section>` or `objects.<kind>.<name>` | A named-object reference that resolves to no `table.objects.<kind>` key, or for sets, to no zone-derived set. The walker lives in `internal/refs.nix`.                                                                                                                                                                                                                                                       |

Overlap checks skip ancestor/descendant pairs, because that sharing is intentional in a zone hierarchy.

#### Warnings

| Tag                          | Path                                              | Flags                                                                                                                                                                                                                                                                                                              |
| ---------------------------- | ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `localToLocalShadowed`       | `<group>.<entry>`                                 | A filter or policy that names `settings.localZone` in both `from` and `to`, with no `chain` override, while `settings.loopback` is on. Its `local` to `local` cell lands at input, where the loopback rule accepts the host's traffic to itself first, so that cell never fires; the entry's other cells still do. |
| `rpfilterChainSuppressed`    | `settings.rpfilter`                               | `settings.rpfilter = true` while a user chain override claims `(prerouting, raw)`; the synthesized rpfilter chain is suppressed.                                                                                                                                                                                   |
| `filterAtPostrouting`        | `filters.<entry>.chain`                           | A filter at the postrouting hook, where `iifname` may not reflect the `from` zone.                                                                                                                                                                                                                                 |
| `dnatAtOutput`               | `dnats.<entry>.chain`                             | A dnat at the output hook, which rewrites locally-originated traffic.                                                                                                                                                                                                                                              |
| `snatOffSrcnat`              | `snats.<entry>.chain`                             | A snat at a priority other than `srcnat`, where conntrack misses the translation.                                                                                                                                                                                                                                  |
| `extraSectionInterfaceMatch` | `zones.<zone>.matchOverride.<side>.extra.<index>` | An interface `meta` match in the hook-agnostic `extra` section; it belongs in `interfaces`.                                                                                                                                                                                                                        |
| `wildcardZoneMixed`          | `<group>.<entry>.<direction>`                     | A `from` / `to` list that names an explicit zone the wildcard beside it already covers: a root zone or the local zone.                                                                                                                                                                                             |
| `crossAxisOverlap`           | `zones.<zone>`                                    | Two unrelated zones whose effective axes are strictly split, one interface-only and the other CIDR-only, so jump order, which follows the names of their root zones, may shadow one. Multi-axis zones, ancestor/descendant pairs and empty grouping zones are not flagged.                                         |

## Phase 2: dispatch

`internal.dispatch.dispatchTable` combines entry expansion, local-zone filtering, priority resolution, chain placement, slot sorting, and dispatch-tree assembly in one phase, adding `ctx.dispatchTrees` while keeping `table` untouched.

### 2.1 Expansion and local-zone filtering

Private `toCells` computes the cartesian product across an entry's directions (`from` and/or `to`), auto-detecting which directions are present so the same call works for bidirectional and single-direction groups (`dnats` / `sroutes` carry only `from`; `droutes` only `to`) uniformly:

```
filters.web-out = {
  from = [ "lan" "guest" ]; to = [ "wan" "vpn" ];
  rule = …; priority = "default"; …;
};
↓ toCells
[
  { from = "lan";   to = "wan"; rule = …; … }
  { from = "lan";   to = "vpn"; rule = …; … }
  { from = "guest"; to = "wan"; rule = …; … }
  { from = "guest"; to = "vpn"; rule = …; … }
]
```

Chain placement (`internal.placement.chainAttrsForCell`) is computed once per cell. `internal.zone.localCellMatchable` then drops each cell whose `settings.localZone` direction has no match at the cell's hook ([ADR-0013](adr/0013-local-zone-compiles-to-a-host-match.md)). Phase 1 has already rejected such cells built from explicit names, so only cells a wildcard produced are dropped: the local-zone cell of a dnat's `from = [ "all" ]` at prerouting, or a bridge table's `local` to `local` cell.

### 2.2 Placement and dispatch trees

Each surviving cell goes to a base chain based on its group and directions:

| Group      | Chain dispatch                                                                                                                               |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `filters`  | Selected by `internal.placement.chainAttrsForCell` — input / forward / output based on whether `from` / `to` reference `settings.localZone`. |
| `policies` | Same as `filters` — policies become tail rules in the same per-pair sub-chains.                                                              |
| `snats`    | Always postrouting (`type nat hook postrouting priority srcnat`).                                                                            |
| `dnats`    | Always prerouting (`type nat hook prerouting priority dstnat`).                                                                              |
| `sroutes`  | Always prerouting (`type filter hook prerouting priority mangle`).                                                                           |
| `droutes`  | Always output (`type route hook output priority mangle`).                                                                                    |

The per-entry `chain` override submodule on `filters` / `snats` / `dnats` redirects a cell to a custom hook + priority chain (e.g., rpfilter at `prerouting + raw`).

Cells are grouped per base chain (`baseChainNameOf`), and each group becomes one dispatch tree (`ctx.dispatchTrees.<baseChainName>`):

- **`subChains`** — one sub-chain per `(from, to)` with cells, plus a **transparent dispatcher** with empty slots for every ancestor of a from-zone that has cells. Only root zones jump from the base chain, so a descendant is reachable only through its ancestors' sub-chains. A cell-bearing sub-chain wins over a transparent dispatcher of the same name.
- **`roots`** — the sub-chains the base chain jumps to, in jump order: those whose `from` is a root zone, plus those without a `from` (droutes).
- **`children`** (per sub-chain) — the sub-chains its child-dispatch jumps target: for each child of the sub-chain's from-zone, in lexical order, the child's sub-chain for the same to-zone, if it exists.

**Root order** ([ADR-0015](adr/0015-order-one-sources-jumps-along-the-destination-tree.md)). `orderRoots` starts from name order, in which the jumps of one source stand together. It orders each source's jumps by destination tree, in the name order of the root zones, and within a tree:

1. Early sub-chains, parents before children.
2. The other sub-chains, children before parents, so a parent's rules are fallbacks.

Droute sub-chains run parents before children instead, because they only set marks and the last write wins. They trade places only among themselves, so a sub-chain that a `chain` override puts between them keeps its position.

An **early sub-chain**, `<sub-chain>-EARLY`, exists only where a source has pre-child cells toward a parent destination and also a sub-chain toward one of its descendants. `splitSubChainTree` then moves the pre-child cells of that sub-chain and of all its from-side children into a second tree of the same shape. Cells move, so a packet never runs one entry from both trees; a tree keeps only the sub-chains that lead to cells. Pinned by the `parent-to-*` scenarios.

### 2.3 Priority resolution, sort, and cell projection

Private `resolvePriority` resolves entry priority symbols (`first` = 1, `preDispatch` = 50, `postDispatch` = 100, `default` = 500, `last` = 999) to ints and passes explicit ints through (`policies` have no `priority` field). The cutoff at `100` (between `preDispatch=50` and `postDispatch=100`) splits each sub-chain's cells into `preChildCells` (before child-dispatch jumps) and `postChildCells` (after them — see Phase 3). An early sub-chain holds only `preChildCells`.

Priority-bearing cells sort by `(priority asc, name asc, group asc)`, and policy tail cells sort at the end of `postChildCells` by `(name asc, group asc)`. Each cell is then projected to the Phase 3 seam shape — `{ group; name; comment; rule; }` for non-policy groups and `{ group; name; comment; verdict; }` for `policies` — stripping `chain`, resolved `priority`, and redundant `from` / `to`.

## Phase 3: emit

Renders the dispatch trees and the rest of the table state into one `nftypes.dsl.table` value.

### 3.1 Per-zone sets

For each zone, generate up to three sets:

- `<name>_iifs` — `type ifname` set of interface names (deduped by `lib.unique`).
- `<name>_v4` — `type ipv4_addr; flags interval` of v4 CIDRs (coalesced by `libnet.cidr.summarize`).
- `<name>_v6` — `type ipv6_addr; flags interval` of v6 CIDRs (coalesced by `libnet.cidr.summarize`).

Each set carries the union of the zone's own interfaces/CIDRs **plus every descendant's, transitively**. A child zone is a refinement of its parent, so anything that matches the child must also match the parent's base-chain dispatch jump (the child is reached from there via the parent's child-dispatch sub-rule). The union records which interfaces and CIDRs the subtree covers, but not which zone contributed which, so ANDing two of these sets is exact only for some subtrees (§3.4). CIDR sets are coalesced at compile time: exact duplicates collapse, subset overlaps drop (descendant `10.0.0.5/32` inside parent `10.0.0.0/24` → just `10.0.0.0/24`), and adjacent sibling prefixes fuse (`10.0.0.0/24` + `10.0.1.0/24` → `10.0.0.0/23`). The rendered set matches the live kernel state without relying on the kernel-side `auto-merge` flag. Empty sets are skipped. Per-direction match expressions used by jumps are constructed by `zoneMembership.directionVariants` from these set names.

Where a gate needs a zone's own elements and the transitive set holds more, the zone also gets `<name>_OWN_iifs`, `<name>_OWN_v4` or `<name>_OWN_v6` with its own elements only ([ADR-0014](adr/0014-own-only-zone-sets-for-composite-gates.md)). An own-only set is generated only if the gate of some zone needs it, whether or not an entry uses that zone. They take part in the `setNameCollision` check like the transitive sets.

### 3.2 Base chains

One base chain per dispatch tree in `ctx.dispatchTrees` (Phase 2). A hook where no cell lands has no dispatch tree, so it gets no base chain and no chain policy: a table with no cell at input leaves input unfiltered. Default placements:

- **Filter base chains** — `input`, `forward`, `output` at `priority filter`. Header: `type filter hook <name> priority filter; policy <chainPolicy>;`.
- **NAT base chains** — `prerouting` (DNAT) at `dstnat`, `postrouting` (SNAT) at `srcnat`.
- **Route base chains** — `prerouting` at `mangle` (sroute), `output` at `mangle` (droute).
- **Optional `rpfilter` chain** — emitted only when `settings.rpfilter = true`. `type filter hook prerouting priority raw;` with one rule: `fib saddr . iif oif eq 0 drop`.

**Chain type derivation.** `chainAttrs` carries `(hook, priority)` only; `emit.nix` derives the chain type with `internal.compatibility.chainTypeFor family hook priority`. A `srcnat` or `dstnat` priority gives `nat`, a `mangle` priority gives `route`, and any other priority gives `filter`. Where the kernel can't attach that type, such as `route` at `prerouting` (sroute's default), `chainTypeFor` returns `filter`.

That fallback would turn a NAT placement the kernel refuses into a filter chain holding NAT statements, which `nft -f` rejects. Phase 1's `chainPlacementInvalid` check therefore requires a `nat` chain to attach wherever the priority is `srcnat` or `dstnat`. If users ever need to pick chain type explicitly, add an optional `type` field to the chain-override schema later.

**Rule order in a base chain:**

1. (filter only) stateful boilerplate (`ct state established,related accept; ct state invalid drop`) if `settings.stateful` (default true).
2. (filter input only) loopback boilerplate (`iif lo accept`) if `settings.loopback` (default true).
3. **Root-zone dispatch jumps** — the jumps of each root sub-chain (see §3.4), in the order of the tree's `roots` (§2.2). Built by `internal.emit.mkRootJumpRules`. Descendant sub-chains are reached through their parent's child-dispatch, not the base chain.

Chain `policy <chainPolicy>` is declared on the chain header (filter chains only), not as a rule. Cells with `preDispatch` / `postDispatch` priority symbols land in their sub-chain's `preChildCells` / `postChildCells` slot — _not_ in the base chain.

### 3.3 Per-pair sub-chains

For each sub-chain in a dispatch tree, emit one chain. Inside it: sorted cells (filter / snat / dnat / sroute / droute rules) plus the tail rule from the matching policy if any.

**Naming convention:** `<baseChainName>__<from>-TO-<to>`, `<baseChainName>__<from>` or `<baseChainName>__<to>` (double-underscore separator), built by `internal.placement.subChainNameOf`. `earlySubChainNameOf` appends `-EARLY` for an early sub-chain (§2.2). Phase 2 already keys each dispatch tree's `subChains` by these names, so Phase 3 emits them verbatim. The `baseChainName` is the dispatch tree's key from Phase 2 (`"<hook>-at-<priority>"`). Zone names can't contain the uppercase `-TO-`, so no two zone pairs, and no zone pair and single zone, share a name (ADR-0011). A from-only and a to-only sub-chain for the same zone still can (#20):

| Group / scenario                                     | Sub-chain name                        |
| ---------------------------------------------------- | ------------------------------------- |
| Filter `lan → wan` (forward)                         | `forward-at-filter__lan-TO-wan`       |
| Filter `wan → local` (input)                         | `input-at-filter__wan-TO-local`       |
| Filter `local → wan` (output)                        | `output-at-filter__local-TO-wan`      |
| Snat `lan → wan`                                     | `postrouting-at-srcnat__lan-TO-wan`   |
| Early entries of filter `vpn → lan` (§2.2)           | `forward-at-filter__vpn-TO-lan-EARLY` |
| Dnat `wan` (single-direction `from`)                 | `prerouting-at-dstnat__wan`           |
| Droute `vpn` (single-direction `to`)                 | `output-at-mangle__vpn`               |
| rpfilter override `(prerouting, raw)`, `wan → local` | `prerouting-at-raw__wan-TO-local`     |

Verbose but readable: each name joins the base chain name and the zones, so the name → `(hook, priority, from, to)` mapping is mechanical and auditable in the generated JSON.

**Body:** pre-child cells, one child-dispatch jump per child × from-side variant of the child's match, then post-child cells and the policy tail rule (if any). The cells arrive sorted from Phase 2; transparent dispatchers hold only the jumps.

**Rule body emission per group.** Each cell records its `group`, and emission picks the body's shape by group, not by which keys the body has:

- **filter / sroute / droute** — `cell.rule` is `list-of-statements`; splice as one rule.
- **snat** — `cell.rule.match = [...]; cell.rule.action.{snat|masquerade} = { ... }` → match conditions ++ action statement.
- **dnat** — `cell.rule.match = [...]; cell.rule.action.{dnat|redirect} = { ... }` → match conditions ++ action statement.
- **policy** — `cell.verdict = "accept" | "drop"` → single verdict statement (always the tail rule).

### 3.4 Jumps

In each base chain, emit one or more jumps per sub-chain in its dispatch tree's `roots`. Match conditions select packets belonging to the `(from, to)` pair using per-zone sets from §3.1 — or via `zone.matchOverride.<side>` slot content where the user supplied an override — and the verdict is `jump <sub-chain-name>`.

**Per-direction variants — _not_ a single ANDed clause list.** In `inet` family, `ip <addr>` and `ip6 <addr>` clauses cannot be ANDed in the same rule: a v4 packet hitting `ip6 saddr ...` skips the rule entirely (and vice versa). So each direction emits **one variant per address family** that has a non-empty contribution, plus the optional interface prefix when the hook allows it, plus any `extra` section content the user supplied.

**Section resolution.** `zoneMembership.directionVariants` resolves four sections per direction, in this order: override wins if contributing, else fall back to the auto path.

| Section      | Auto path                      | Override path                |
| ------------ | ------------------------------ | ---------------------------- |
| `interfaces` | `inSet <ifField> @<zone>_iifs` | `override.<side>.interfaces` |
| `ipv4`       | `inSet <addrField> @<zone>_v4` | `override.<side>.ipv4`       |
| `ipv6`       | `inSet ip6.<addr> @<zone>_v6`  | `override.<side>.ipv6`       |
| `extra`      | (none — no auto path)          | `override.<side>.extra`      |

A section "contributes" when it's non-null AND non-empty. Empty list (`[ ]`) and `null` are equivalent — both mean "no constraint here" and let the auto path take over.

The `interfaces` section is **hook-gated**: dropped when the relevant `iifname` / `oifname` field isn't valid at the hook (defense; Phase 1's `chainOverrideUnreachable` check should have caught it). The other sections are hook-agnostic.

The auto paths in the table use the zone's own elements. Where those differ from the transitive set, the clause names the own-only set (`@<zone>_OWN_iifs` and so on, §3.1).

**Membership.** A zone's gate matches the zone's own membership or the effective membership of any descendant, recursively. Each member keeps its own sections ANDed together, and members are ORed as separate variants. ANDing one union per axis instead would lose which zone contributed what: with `lan = lan0` and a child `guest = guest0 AND 192.168.50.0/24`, an IPv6 packet on `guest0` is in neither zone, yet `iifname @lan_iifs` would let it into `lan`'s rules.

**Interface anchoring.** A member without an interface match of its own takes the nearest ancestor's own interface match, wherever the hook can match interfaces. Without it, an address-only node under an interface zone would match on source address alone, and a host on another interface could forge that address to reach the zone's rules. The search runs up to the root, so the child's own jump keeps the interface match too. This holds on both sides: a destination node matches only packets that leave through its ancestor's interface. Droutes are the exception (`inheritInterfaces = false`): at output, `oifname` is the interface chosen before the droute's mark reroutes the packet, so a droute toward a zone without interfaces matches by address alone.

Pinned by the `parent-*-gate`, `parent-interface-child-of-mixed`, `parent-node-interface-anchor`, `parent-to-interface-anchor`, `parent-to-droute-address` and `parent-mixed-sections*` scenario tests.

> Note — _section_ here is unrelated to the _slot_ concept defined in the glossary. Slots (`preChildCells` / `postChildCells`) are Phase 2 cell placements within a sub-chain; override sections are per-direction match-clause containers within `matchOverride`. Different concepts, same generic vocabulary; they never appear together in code.

**Variant construction.**

```
gate(zone, anchor) =
  transitive sets, if they are exact for the subtree (table below)
  else own(zone, anchor)
       ++ gate(child, zone's own interface match or anchor) for each child

own(zone, anchor) =
  iface    = zone's interfaces section, else anchor   # [ ] if the hook cannot match interfaces
  prefix   = iface ++ extraSection
  [ ]                                                  if the zone has no section of its own here
  one (prefix ++ family section) per own v4/v6 section if it has any
  [ prefix ]                                           otherwise
```

A variant that only narrows another variant of the same gate is dropped, such as a node's address inside its zone's own CIDRs. Its packets would otherwise enter the sub-chain twice and count twice against counters and limits. Variants that overlap only in part both stay, so a packet that matches both, and gets no verdict the first time, still runs the sub-chain twice.

Without an active override on that side anywhere in the subtree, these subtrees use the transitive sets directly, so they need no own-only set of their own:

| Subtree                                                                                                              | Variants emitted (per direction)                               |
| -------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------- |
| zones with interfaces have no CIDRs, and every zone with only CIDRs has an interface-bearing ancestor in the subtree | `[[ <ifField> @<zone>_iifs ]]`                                 |
| no interfaces, or the hook cannot match them                                                                         | one per family — anchor, if any, + `@<zone>_v4` / `@<zone>_v6` |
| the zone has interfaces and CIDRs, and no descendant has interfaces                                                  | one per family — `@<zone>_iifs` + `@<zone>_v4` / `@<zone>_v6`  |

Every other subtree expands per member. An empty zone yields `[ ]`; this is a defense only, because Phase 1 rejects empty zones with `zoneNotMatchable`.

Where `<ifField>` is `iifname` (from-direction) or `oifname` (to-direction), and `<addrField>` is `saddr` / `daddr` likewise. With overrides in play, every cell can be replaced by user content; `extra` adds an extra family-agnostic prefix to every variant (e.g. `meta mark @<zone>_marks` for fwmark-defined zone membership).

**Cartesian product across directions.** For each sub-chain, take the cartesian product of `from`-variants and `to`-variants. Each pair becomes one jump rule:

```nix
fromVariant ++ toVariant ++ [ (jump subChainName) ]
```

**Family-mismatch filtering.** When both directions are `(v4 + v6)` zones, the cartesian product produces `(v4-from, v6-to)` and `(v6-from, v4-to)` pairs in addition to the matched-family ones. These would be harmless at runtime (the kernel skips rules whose payload protocol doesn't match) but bloat the chain. `variantFamily` (in `internal.emit`) classifies each variant as `"ip"` / `"ip6"` / `null` (family-agnostic) by looking for an `ip` or `ip6` field in the variant's match statements; fields of other protocols, such as `ether`, `vlan` or `tcp`, go with either family and do not count. Then `mkRootJumpRules` drops cross-family `(from, to)` pairs in the cartesian filter. Pinned by `tests/unit/internal/emit.nix`'s `testMkRootJumpRulesCartesian` — a `lan → wan` pair with both zones dual-stack emits 2 jumps, not 4. The `parent-payload-child-gate` scenario pins that a zone keyed by MAC, VLAN or TCP port keeps its jump opposite an address-only zone.

**Hook-direction semantics** — interface fields are not always available; use `internal.compatibility.hooksWithOifname` (`[ "forward" "output" "postrouting" ]`) to gate the `oifname` clause. `iifname` is valid at every hook except `output`. The interface prefix is suppressed when the hook makes the field unavailable; address clauses are always allowed.

| Hook          | `iifname` valid? | `oifname` valid? |
| ------------- | ---------------- | ---------------- |
| `prerouting`  | ✓                | ✗                |
| `input`       | ✓                | ✗                |
| `forward`     | ✓                | ✓                |
| `output`      | ✗                | ✓                |
| `postrouting` | ✓                | ✓                |

When the hook makes the only available field unavailable AND the zone has no addr sets, the direction produces 0 variants. This case shouldn't reach Phase 3 because Phase 1 flags it with `chainOverrideUnreachable`; if it does (defense), the empty cartesian product drops the entire jump for that sub-chain — sub-chain becomes unreachable rather than over-permissive.

**localZone references.** The `localZone` direction is a sentinel — never a declared zone, never has zone sets — so its variant comes from the hook instead ([ADR-0013](adr/0013-local-zone-compiles-to-a-host-match.md)): no match clause where the hook implies the local zone (`to` at input, `from` at output), `meta iif "lo"` for `from` at input, `meta iif 0` for `from` at postrouting, and `fib daddr type local` for `to` at prerouting, output and postrouting. Where no packet of the host passes (`from` at prerouting, `from` or `to` at forward), and in a bridge table at every hook that does not imply the local zone, it yields no variant, so no jump is emitted; Phase 1 rejects those references with `localZoneNotMatchable`, and Phase 2 drops such cells a wildcard produced. Single-direction sub-chains (dnat / sroute have no `to`; droute has no `from`) get the same wildcard treatment for the missing direction.

Helper signatures:

```nix
zoneMembership = internal.zone.resolveMembership { zones; localZone; };
  # zones: declared zones plus lowered nodes
zoneMembership.directionVariants { hook; direction; zoneName; inheritInterfaces ? true; }
  # -> list of DSL statement lists; null -> [ [ ] ];
  #    localZone -> the hook's host match, or [ ] where none can match

mkRootJumpRules = { tree, zoneMembership }:
  <list-of-rules>;  # base-chain jumps to the tree's roots

mkSubChain = { hook, subChain, subChains, zoneMembership }:
  { rules; };       # slots around jumps to the sub-chain's children
```

### 3.5 User objects

`table.objects.<kind>.<name>` values go to the table's nftypes object containers. The object options reuse nftypes' schema bodies, so they keep nft's JSON field names, such as `elem` and `rate_unit`; `nftypes.dsl.table` takes the DSL names, so emit renames those fields (`dslObjectFieldNames` in `lib/internal/emit.nix`). The compile pipeline fills in the `family` / `name` / `table` fields stripped at the type layer (the `asUserBody` helper in `lib/types/table.nix`).

### 3.6 Assemble

`nftypes.dsl.table family name body` produces the marker-tagged table value. The body assembles:

- `chains` — base chains + per-pair sub-chains.
- `sets` — per-zone interface and CIDR sets.
- `counters`, `quotas`, `limits`, `ctHelpers`, … from `table.objects`.
- `comment` — from `table.comment`.

## File structure

```
lib/
  default.nix                — public surface: mkTable, mkRuleset,
                               version, snippets + re-exports of
                               `types` and `internal`.
  snippets.nix               — nftzones.snippets.* rule-body
                               shorthand (verdict × protocol grid);
                               helpers under snippets/.
  internal/
    # Layer 0 — leaves (only zone and placement depend on
    # compatibility)
    compatibility.nix        — nftzones' chain-placement conventions
                               over nftypes' compatibility tables:
                               family-wide priority symbols,
                               chainTypeFor, hooksWithOifname.
    zone.nix                 — resolveMembership (zone interpretation
                               shared by Phase 1 validators, Phase 2
                               local-zone filtering, and Phase 3 emit:
                               sets, hierarchy, validation and dispatch
                               variants).
    node.nix                 — toZone (node → zone lowering).
    refs.nix                 — extractRefs (recursive walker that
                               extracts named-object refs from any
                               rule body or expression; consumed by
                               Phase 1's objectRefUnknown check).
    placement.nix            — chainAttrsForEntry + chainAttrsForCell
                               (override / local-zone / default
                               selection for Phase 1 validation and
                               Phase 2 dispatch); baseChainNameOf +
                               subChainNameOf + earlySubChainNameOf
                               (shared chain naming).

    # Layer 1 — phase orchestrators (consume the leaves above)
    normalize.nix            — Phase 1: exports diagnose (every
                               Diagnostic as data) and
                               normalizeTable (throwing adapter for
                               the compile pipeline); compute steps
                               and validators are private.
    dispatch.nix             — Phase 2 orchestrator: dispatchTable
                               (expands entries into cells, resolves
                               priorities, drops unmatchable local-zone
                               wildcard cells, builds dispatch trees
                               with pre/post-child slots, transparent
                               dispatchers, early sub-chains, roots and
                               children, orders roots along the
                               destination tree, and projects cells).
    emit.nix                 — Phase 3 orchestrator: emitTable
                               (emitBaseChains → emitSubChains →
                               emitUserObjects → assembleOutput) plus
                               every helper used by those phases
                               (mkBaseChain, mkSubChain, mkRuleBody,
                               mkRootJumpRules, mkSubChains, etc.).

    # Layer 2 — top-level orchestrator (consumes all phases above)
    compile.nix              — pipes Phase 1-3 together; exposes
                               compile, mkTable, mkRuleset (the
                               internal entry points wrapped by the
                               public API in lib/default.nix).

    default.nix              — composes the three layers and threads
                               each layer into the next via the
                               `internal` arg.
  types/                     — option submodules; consumed by both the
                               public API surface and tests' evalModules.
```

Each internal module has a unit-test file under `tests/unit/internal/<module>.nix`. End-to-end coverage lives in `tests/unit/internal/compile.nix`.

## Design decisions

Recorded as ADRs in [`docs/adr/`](adr/): DSL-only rule construction
(0001), chain naming (0002), the object-reference extractor (0003),
zone-derived sets in rule bodies (0004), single-table compile (0005),
and Phase 1 validation (0009). Whether Phase 3 should report errors
is open as [#10](https://github.com/petohorvath/nixos-nftzones/issues/10).

## Status

All three phases are implemented, unit-tested, and wired through the public API (`nftzones.mkTable name body` / `nftzones.mkRuleset name body`).

The pipeline end-to-end:

`compile` pipes three phase orchestrators; `emitTable` is itself a `lib.pipe` over its four emit steps:

```nix
compile = table:
  lib.pipe table [
    normalizeTable     # Phase 1
    dispatchTable      # Phase 2
    emitTable          # Phase 3
  ];

# Phase 1 — internal/normalize.nix
normalizeTable = table:      # throws on errors, lib.warn per warning
  { inherit table;
    ctx = { zoneMembership; expandedGroups; };
  };
diagnose = table:            # same pipeline run, as data
  { errors = [ { tag; path; message; } … ]; warnings = [ … ]; };

# Phase 2 — internal/dispatch.nix
dispatchTable = { table, ctx }:
  { inherit table;
    ctx = ctx // { dispatchTrees = ...; };
  };

# Phase 3 — internal/emit.nix (reads ctx.zoneMembership.sets from Phase 1)
emitTable = lib.pipe state [
  emitBaseChains           # ctx.baseChains
  emitSubChains            # ctx.subChains
  emitUserObjects          # ctx.userObjects
  assembleOutput           # ctx.output  (nftypes.dsl.table value)
];
```

Public wrappers in `lib/default.nix` call `internal.compile.{mkTable,mkRuleset}` after running the user's body through `evalModules`:

```
nftzones.mkTable   name body  →  nftypes-table-value     (composable)
nftzones.mkRuleset name body  →  { nftables = [ ... ]; } (ready for `nft -f -j`)
```

Open design gaps are tracked as GitHub issues, for example
[#6](https://github.com/petohorvath/nixos-nftzones/issues/6)
(validating jump/goto targets).

# Zone-based firewall

Zones describe packet membership. Parenting expresses refinement, with
specific child rules evaluated before parent fallback rules.

## Language

### Zones

**Zone membership**:
The interfaces, addresses and explicit match constraints that associate
packets with a zone, interpreted in the context of its hierarchy.

**Section**:
One of the four parts of a zone's match override for one side:
interfaces, IPv4, IPv6 or extra match statements.

**Own section**:
A match section contributed by the zone's own declaration or an active
override. Descendant contributions do not make a section own.

**Variant**:
One match-clause list of a gate: the sections of the zone or of one of
its descendants, ANDed together. Each variant becomes one emitted rule.

**Gate**:
The match that decides whether a packet enters a zone's rules: the
zone's own membership or the membership of any descendant.

**Interface anchor**:
The interface match that a zone without one takes from its nearest
ancestor that has one.

**Transitive set**:
A generated set holding a zone's interfaces or addresses together with
those of all its descendants.

**Own-only set**:
A generated set holding only a zone's own interfaces or addresses, for a
gate that the transitive sets cannot express.

**Descendant membership**:
The interfaces, addresses and explicit match constraints contributed by
a zone's children and their descendants. These contributions widen the
ancestor's membership while keeping each descendant's own constraints
paired.

**Root zone**:
A zone without a parent. The local zone is always a root.

**Child zone**:
A zone with a parent. It refines the parent: anything matching the child
also matches the parent.

**Subtree**:
A zone together with all its transitive descendants.

**Ancestor gate**:
The gate of a zone's ancestor. From-side dispatch passes a packet
through these gates on its way to the zone's rules; to-side dispatch
checks only the zone's own gate.

**Grouping zone**:
A zone without its own match, grouping descendants for hierarchical
dispatch. Descendant membership does not give it an own match.

**Node**:
A named host with an IPv4 address, an IPv6 address, or both, refining a
parent zone or another node.

**Local zone**:
The sentinel zone standing for the firewall host itself: as a source,
packets the host generates; as a destination, packets addressed to the
host. It can be neither a parent nor a child.

**Wildcard zone**:
The sentinel zone standing for every declared zone and the local zone.
Traffic on an interface or address outside every zone is not part of it.
_Avoid_: Any, catch-all

### Rules

**Group**:
One of the rule-bearing collections on a table: filters, policies,
snats, dnats, sroutes or droutes.
_Avoid_: Rule set (for this meaning), collection

**Entry**:
One named item inside a group. Its body is the rule.
_Avoid_: Rule (for the wrapper)

**Action**:
The address rewrite a NAT entry applies to the packets its match selects.
_Avoid_: Rewrite spec

**Direction**:
An entry's source or destination selection, named `from` or `to`.

**Side**:
A zone's ingress or egress match perspective. The `from` direction uses
ingress; the `to` direction uses egress.

**Cell**:
One concrete `(from, to)` instance of an entry, produced by expanding
its direction lists.

**Entry priority**:
The order of an entry within its slot.
_Avoid_: Chain priority (a different concept)

**Slot**:
One of two positions a cell occupies within its sub-chain: before the
child-dispatch jumps (pre-child) or after them (post-child).

### Chains

**Base chain**:
A chain attached to a netfilter hook, named `<hook>-at-<priority>`.

**Sub-chain**:
A chain reachable only by jump, holding the cells of one zone pair, or of
one zone for entries with a single direction.

**Chain placement**:
The `(hook, chain priority)` pair that pins an entry to a base chain.
_Avoid_: Chain attrs (implementation name)

**Chain priority**:
The nftables order of chains attached to the same hook.
_Avoid_: Entry priority (a different concept)

**Child-dispatch jump**:
A jump inside a parent's sub-chain into a child's sub-chain.

**Early sub-chain**:
A sub-chain holding the pre-child cells toward a parent destination, for
a source that also has rules toward one of its descendants.

**Transparent dispatcher**:
A sub-chain for an intermediate parent with no cells of its own, holding
only child-dispatch jumps.

**Destination tree**:
A root zone and its descendants, seen as the destinations of one source.
_Avoid_: Destination hierarchy

**Dispatch tree**:
For one base chain, its jumps to root-zone sub-chains and every
sub-chain they reach, each with its slots and child-dispatch jumps.

### Validation

**Diagnostic**:
A problem found in a table's declarations: an error, which rejects the
table, or a warning, which doesn't. Each names its kind and the
declaration it concerns.
_Avoid_: Assertion (a NixOS module concept)

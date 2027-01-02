# Zone-Based Firewall

A zone-based firewall is an abstraction layer over a packet filter (here, nftables). Interfaces and addresses are first grouped into named **zones**; rules and policies are then expressed between zones rather than against raw `iifname` / `ip saddr` matches. The zone layer compiles to ordinary nftables rules at the bottom.

## Why Zones

Without zones, every rule restates topology:

```
iifname "eth1" ip saddr 10.0.0.0/24 oifname "eth0" tcp dport 443 accept
iifname "eth2" ip saddr 10.0.1.0/24 oifname "eth0" tcp dport 443 accept
iifname "eth1" ip saddr 10.0.0.0/24 oifname "wg0"  tcp dport 443 accept
...
```

Every interface and subnet appears in dozens of rules. Adding a new LAN segment means editing each rule. Zones replace those repeated matches with a name:

```
zone lan { interfaces = eth1, eth2; networks = 10.0.0.0/24, 10.0.1.0/24 }
zone wan { interfaces = eth0 }
zone vpn { interfaces = wg0 }

rule lan -> wan,vpn tcp dport 443 accept
```

Adding a third LAN interface is now a one-line change to the `lan` zone.

## What a Zone Is

A zone is a named grouping of one or more:

- **Interfaces** — by exact name, e.g. `eth0`, `wg0`. nftzones does not support wildcard patterns such as `wlan*`, and rejects `*`, which nft would read as every interface.
- **Networks** — IPv4 or IPv6 prefixes, e.g. `10.0.0.0/24`, `2001:db8::/32`.
- **Addresses** — single hosts, e.g. `10.0.0.5`.

A zone may mix kinds. Membership of a packet is determined per packet by checking its ingress (or egress) interface and/or its source (or destination) address against the zone's members.

Zones can also declare a **parent** zone, which builds a tree of zones. The rules of the most specific child run first, as a source and as a destination; rules attached to the parent run as fallbacks if no child handles the packet first. See [`zone-hierarchy.md`](zone-hierarchy.md) for hierarchy semantics, dispatch model, and the `node` shorthand for single-host children.

| Member kind        | Matched against (source side) | Matched against (destination side) |
| ------------------ | ----------------------------- | ---------------------------------- |
| interface          | `iif` / `iifname`             | `oif` / `oifname`                  |
| network or address | `ip saddr` / `ip6 saddr`      | `ip daddr` / `ip6 daddr`           |

A zone with only interfaces is purely topological. A zone with only networks is purely address-based and ignores which interface a packet came in on. Mixed zones combine both predicates (typically with logical AND, so a packet must satisfy both to belong).

Zone names are lowercase identifiers (`[a-z][a-z0-9_-]*`). A zone pair's sub-chain name joins the two zones with an uppercase `-TO-`, which no zone name can contain, so every pair gets its own sub-chain even when zone names contain `-to-`. For example, the pairs `a-to → b` and `a → to-b` get `a-to-TO-b` and `a-TO-to-b`.

## Source and Destination Zones

Every packet seen by the firewall has two zone identities:

- **Source zone** — derived from the ingress interface and source address.
- **Destination zone** — derived from the egress interface and destination address.

Rules and policies are directed: they target an ordered pair `src → dst`. Allowing traffic in one direction does not implicitly allow it in the other (return traffic is handled separately, see _Stateful Traffic_).

```
              src zone           dst zone
   packet ─▶  (where it came)    (where it is going)
                          │
                          └── rule lookup: src → dst
```

## Policies

A **policy** is the default verdict for an entire `src → dst` zone pair. It is consulted when no specific rule matches.

```
policy lan -> wan accept     # LAN out to internet: allowed by default
policy wan -> lan drop       # internet in to LAN: blocked by default
policy lan -> local accept   # LAN can reach the firewall itself
policy all -> all drop       # implicit catch-all: deny
```

Common defaults:

| Direction           | Typical policy |
| ------------------- | -------------- |
| trusted → untrusted | `accept`       |
| untrusted → trusted | `drop`         |
| trusted → local     | `accept`       |
| untrusted → local   | `drop`         |
| local → all         | `accept`       |

## Rules

A **rule** is a per-zone-pair exception that refines or contradicts the policy. Rules use the same matching syntax as nftables (ports, protocols, sets, conntrack states, etc.) but are scoped to a directed zone pair.

```
rule wan -> local tcp dport 22 accept comment "ssh from anywhere"
rule wan -> local tcp dport { 80, 443 } accept comment "public web"
rule lan -> wan udp dport 53 accept                          # DNS out
rule guest -> lan drop                                       # isolate guests
```

Rule order within a zone pair follows the same first-match semantics as nftables. A rule that issues `accept` or `drop` ends evaluation for that pair; the policy applies only when no rule matches.

In the API, this construct is exposed as `filters.<name>` rather than `rules.<name>` — the word _filter_ disambiguates the zone-pair-scoped exception (the concept this section describes) from an nftables `rule`, which is one statement-list line inside a chain. A single nftzones filter can compile to several nftables rules (one per cell in the cartesian `from × to` expansion).

For the common "open / drop / reject these ports" patterns, `nftzones.snippets.*` returns a ready-made rule body so the user does not have to construct match + verdict by hand against the underlying DSL. See the README section "Write rule bodies with snippets" for usage and `lib/snippets.nix` with the files in `lib/snippets/` for the full input/output contract.

## Intra-Zone Traffic

A zone may have rules to itself. This is the natural place for "members of this zone may (or may not) talk to each other":

```
policy lan -> lan accept     # LAN hosts can reach each other
policy guest -> guest drop   # guests are isolated from each other
```

Without an intra-zone policy, the implementation's catch-all default applies (typically `drop`).

## Special Zones

A zone-based firewall recognises two configurable special zone names — both implementations use them, even if they pick different defaults:

| Special zone  | Default name | Meaning                                                                                                  |
| ------------- | ------------ | -------------------------------------------------------------------------------------------------------- |
| local zone    | `local`      | The firewall machine itself. Configurable via `settings.localZone`.                                      |
| wildcard zone | `all`        | Stands for every zone. Used for broad policies and catch-alls. Configurable via `settings.wildcardZone`. |

The local zone is interpreted by direction:

| Position                 | Meaning                                                                |
| ------------------------ | ---------------------------------------------------------------------- |
| local as **source**      | Packet was generated by a local process. Matches in the `output` hook. |
| local as **destination** | Packet terminates on the firewall. Matches in the `input` hook.        |
| local on neither side    | Forwarded packet. Matches in the `forward` hook.                       |

In nftzones, a filter or policy cell from the local zone to itself goes to `input`, where it matches only loopback traffic. Elsewhere, wherever the hook does not already imply the local zone, it compiles to a match that selects only the host's own traffic, or Phase 1 rejects it with `localZoneNotMatchable` where no packet of the host can pass ([ADR-0013](adr/0013-local-zone-compiles-to-a-host-match.md)):

| Hook        | local as source     | local as destination   |
| ----------- | ------------------- | ---------------------- |
| prerouting  | rejected            | `fib daddr type local` |
| input       | `meta iif "lo"`     | implied by the hook    |
| forward     | rejected            | rejected               |
| output      | implied by the hook | `fib daddr type local` |
| postrouting | `meta iif 0`        | `fib daddr type local` |

A bridge table keeps only the two placements the hook implies, because nftables has no `fib` in the bridge family; every other placement is rejected.

The wildcard zone is mostly used in policies (`policy all -> all drop`) and broad allow rules (`rule local -> all accept`).

In nftzones, the wildcard expands to the root zones and the local zone, in `from` and in `to`; each root's match also covers its descendants ([ADR-0007](adr/0007-from-wildcard-expands-to-roots.md)). Where the local zone cannot match, such as in the `from` of a dnat at prerouting, the wildcard produces no local-zone cell. The wildcard never covers traffic on an interface or address outside every zone; that traffic falls to the chain policy.

Both names default as listed but are configurable per table via the `settings` field, which lets tables that already use `local` or `all` for an ordinary zone rename the special ones out of the way:

```nix
networking.nftzones.tables.fw = {
  settings = {
    localZone    = "host";   # default "local"
    wildcardZone = "any";    # default "all"
  };
  zones.lan.interfaces = [ "lan0" ];
  filters.allow-ssh = { from = [ "any" ]; to = [ "host" ]; rule = [ … ]; };
};
```

Other compile-time knobs live alongside on `settings` — `stateful` (default `true`), `loopback` (default `true`), `rpfilter` (default `false`), `chainPolicy` (default `"drop"`). See `lib/types/table.nix` for the full set.

## NAT and Policy Routing

Filters and policies cover the _filter_ hooks — what is allowed, what is dropped. Four further entry groups cover the _NAT_ and _route_ hooks, where a packet's addresses or routing fate are rewritten rather than verdict-checked. All four reuse the directed-zone-pair model: an entry names a `from` and / or `to` zone list and carries a rule body. The compile pipeline routes each group to the appropriate base chain (postrouting / prerouting / output, at the canonical NAT / mangle priority).

| Group            | Hook + priority        | Directions      | Typical use                                                                     |
| ---------------- | ---------------------- | --------------- | ------------------------------------------------------------------------------- |
| `snats.<name>`   | `postrouting + srcnat` | `from` and `to` | Source NAT — rewrite outbound source addresses (masquerade, fixed-source SNAT)  |
| `dnats.<name>`   | `prerouting + dstnat`  | `from` only     | Destination NAT — port forwarding, redirect to localhost                        |
| `sroutes.<name>` | `prerouting + mangle`  | `from` only     | Source-zone-keyed mark-set for policy routing of forwarded traffic              |
| `droutes.<name>` | `output + mangle`      | `to` only       | Destination-zone-keyed mark-set for policy routing of locally-generated traffic |

`dnats` / `sroutes` carry no `to` because prerouting fires _before_ the routing decision — the destination zone (which depends on routing) is undefined at that point. `droutes` carry no `from` because output-hook chains only see locally-generated packets, so the source zone is always `localZone`.

### Source NAT (`snats`)

Rewrite the source address of outbound traffic. An snat's body has the same shape as a dnat's, `rule = { match; action; }`. `rule.action.masquerade = { }` picks the source automatically from the outgoing interface (the common "share one WAN address" case). `rule.action.snat = { addr; port?; … }` sets a fixed source. `rule.match` defaults to `[ ]`, which translates every packet of the zone pair; set it to translate only some traffic. The match runs at postrouting, after DNAT and routing, so it sees the translated destination and can use the output interface.

```nix
snats.lan-masquerade = {
  from = [ "lan" "guest" ];
  to   = [ "wan" ];
  rule.action.masquerade = { };
  comment = "outbound NAT";
};

snats.web-snat = {
  from = [ "lan" ];
  to   = [ "wan" ];
  rule = {
    match = [ (eq meta.l4proto "tcp") (eq tcp.dport 443) ];
    action.snat = { addr = "203.0.113.5"; port = 8080; };
  };
};
```

### Destination NAT (`dnats`)

Rewrite the destination address of inbound traffic — port forwarding. `rule.match` constrains _which_ packets are rewritten (typically a destination port); `rule.action.dnat = { addr; port; }` is the action. `rule.action.redirect = { port; }` is a shorthand for "redirect to localhost on this port."

```nix
dnats.public-https = {
  from = [ "wan" ];
  rule = {
    match = [ (eq tcp.dport 443) ];
    action.dnat = { addr = "10.0.0.5"; port = 443; };
  };
  comment = "expose internal web on :443";
};

dnats.ssh-redirect = {
  from = [ "wan" ];
  rule = {
    match = [ (eq tcp.dport 2222) ];
    action.redirect = { port = 22; };
  };
};
```

### Source policy routing (`sroutes`)

Tag inbound packets from a specific source zone with a firewall mark, so a `ip rule fwmark` outside nftables can steer them onto an alternate routing table — the kernel-correct way to do per-zone policy routing of _forwarded_ traffic. The rule body carries no verdict; it sets the mark and falls through to the routing decision.

```nix
sroutes.guest-via-vpn = {
  from = [ "guest" ];
  rule = [ (mangle meta.mark 100) ];
  comment = "guest traffic policy-routed via VPN";
};
```

A matching `ip rule fwmark 100 table 100` plus a default route in routing table 100 finishes the picture. nftzones owns the mark-set; the routing rules live in `services.networkd` / `iproute2` config alongside.

### Destination policy routing (`droutes`)

Same idea as `sroutes`, but for _locally-generated_ traffic and keyed on the destination zone — useful for multi-WAN selection (e.g. all traffic destined for `lan-remote` goes via VPN).

```nix
droutes.lan-via-vpn = {
  to = [ "lan-remote" ];
  rule = [ (mangle meta.mark 200) ];
  comment = "local traffic to remote-lan via VPN";
};
```

A droute sees the interface that routing chose before its mark takes effect. Key its zone on addresses: a node or child zone without interfaces is matched by address alone, even under a zone with interfaces, while a zone with interfaces of its own matches only traffic already routed to them.

## Zones beyond interfaces and CIDRs

The standard zone model expresses membership as "this set of interfaces plus this set of CIDRs". For zones whose membership is defined differently — fwmark-tagged traffic, VLAN-id-bound flows, cgroup-classified packets — the `matchOverride` field provides per-direction, per-section overrides:

```nix
zones.vpn-users = {
  matchOverride.ingress.extra = [ (eq meta.mark 0x100) ];
  matchOverride.egress.extra  = [ (eq meta.mark 0x100) ];
};
```

Each side has four nullable sections:

| Section      | Substitutes for                                           |
| ------------ | --------------------------------------------------------- |
| `interfaces` | the auto `<ifField>` clause on the zone's own interfaces  |
| `ipv4`       | the auto `ip <addr>` clause on the zone's own IPv4 CIDRs  |
| `ipv6`       | the auto `ip6 <addr>` clause on the zone's own IPv6 CIDRs |
| `extra`      | family-agnostic prefix (mark, vlan, cgroup, …); no auto   |

Override sections compose with the auto path section-by-section. Setting `ipv4` only overrides v4; v6 still uses the auto set if the zone has v6 CIDRs. Setting `extra` adds clauses to every variant without disabling the auto path.

The `interfaces` section is hook-gated — it's only emitted at hooks where the relevant `iifname` / `oifname` field is valid (e.g. dropped at `output` for from-direction). The other sections work at any hook.

## Stateful Traffic

Zones describe direction-keyed _policy_; on their own they say nothing about how reply packets are handled. Two designs are possible:

- **Stateless.** Every packet is classified into a zone pair independently. A reply from `wan` to `lan` requires an explicit `wan -> lan` rule, which forces most useful policies to be written symmetrically in both directions and makes asymmetric defaults like `lan -> wan accept` / `wan -> lan drop` unusable for any real connection.
- **Stateful (conntrack).** Connections are tracked, and packets matching `ct state established,related` are accepted up front, before any zone-pair rule runs. A `lan -> wan accept` policy then implicitly allows return traffic, because the reply matches the established state and never reaches the `wan -> lan` policy.

Conntrack is not strictly required by the zone model — it is the practical layer that makes asymmetric zone policies useful. nftables provides it via the `ct` expression and the kernel's conntrack subsystem; this library assumes the stateful model and emits `ct state established,related accept` early in each base chain.

Consequences:

- A unidirectional `policy a -> b accept` permits return traffic from `b` to `a` automatically. No reverse rule is needed for replies.
- New connections in the reverse direction are still subject to `policy b -> a`.
- Invalid packets (`ct state invalid`) are dropped early, before zone classification, since they correspond to no legitimate state.

## Mapping to nftables

The zone layer compiles to a single inet table. Sketch:

```
table inet zonefw {
    # interface membership
    set lan_iifs   { type ifname; elements = { eth1, eth2 } }
    set wan_iifs   { type ifname; elements = { eth0 } }

    # network membership
    set lan_nets   { type ipv4_addr; flags interval; elements = { 10.0.0.0/24, 10.0.1.0/24 } }

    chain forward {
        type filter hook forward priority filter
        policy drop

        ct state established,related accept
        ct state invalid drop

        # rule: lan -> wan tcp dport 443 accept
        iifname @lan_iifs ip saddr @lan_nets oifname @wan_iifs tcp dport 443 accept
    }

    chain input {
        type filter hook input priority filter
        policy drop

        iif lo accept
        ct state established,related accept

        # rule: lan -> local accept
        iifname @lan_iifs ip saddr @lan_nets accept
    }

    chain output {
        type filter hook output priority filter
        policy accept   # rule: local -> all accept
    }
}
```

Key compilation choices:

- **Sets for membership.** Interfaces and networks become named sets; zone matches become set lookups. Adding a member to a zone is an in-place set update, not a ruleset rebuild.
- **Hook selection by direction.** The local zone as destination routes rules into `input`; as source into `output`; everything else into `forward`.
- **Conntrack short-circuit.** `ct state established,related accept` runs before any zone-pair rule, providing automatic return traffic.
- **Default drop.** Filter base chains use `policy drop`; an explicit zone-pair `accept` is required for traffic to pass. The compiler emits a base chain only at a hook where some entry lands, so traffic to the host is default-deny only when some entry lands at input: its `to` names the local zone or the wildcard zone, or its `chain` override puts it there. Without one, nothing in the table filters input.

The zone language stays declarative; the mapping to chains, hooks, and sets is a generation detail.

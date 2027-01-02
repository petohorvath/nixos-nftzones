# Changelog

All notable changes to nixos-nftzones will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `lib.diagnose name body` returns a table body's Phase 1 errors and warnings as data, `{ errors; warnings; }`, each a list of `{ tag; path; message; }`, without throwing or warning ([#56](https://github.com/petohorvath/nixos-nftzones/issues/56)). It takes the arguments of `lib.mkTable`, so a caller that builds tables from its own data can report each problem in its own terms before anything compiles. A body that fails the table type still throws.
- The Phase 1 warning `localToLocalShadowed`, at `<group>.<entry>`, for a filter or policy that names the local zone in both `from` and `to` while `settings.loopback` is on. The loopback rule accepts that traffic first, so the entry's `local` to `local` cell never fires; a separate entry with a `chain` override at output filters that traffic instead.

### Changed

- Isolate `nix-unit` and `treefmt-nix` in `dev/_inputs/flake.nix` through `partitions.dev.extraInputs` and drop those inputs on `nix-libnet` and `nix-nftypes` with `follows = ""`, so consumers no longer lock or fetch development inputs.
- **`internal` only:** Collapse entry expansion (`internal.entry`, `internal.expand`) and entry-priority resolution (`internal.priority`) into Phase 2 (`internal.dispatch.dispatchTable`). `internal.dispatch` now exports only `dispatchTable`, `internal.normalize.normalizeTable`'s `ctx` drops `resolvedPriorities` (retaining `expandedGroups` and `zoneMembership`), Phase 2 contributes only `ctx.dispatchTrees` with projected `{ group; name; comment; rule|verdict; }` cells, and the compile pipeline runs in three phases (`normalizeTable` -> `dispatchTable` -> `emitTable`).
- **Breaking:** The new Phase 1 error `localZoneNotMatchable`, at `<group>.<entry>.<direction>`, rejects a direction that names the local zone where no packet of the host can match it: the source of a dnat or sroute at prerouting, `from` or `to` of a `chain` override at forward, and in a bridge table every hook that does not already imply the local zone ([ADR-0013](docs/adr/0013-local-zone-compiles-to-a-host-match.md)). These entries compiled before, to a jump that matched every packet.
- **Breaking:** The table name argument of `lib.mkTable`, `lib.mkRuleset` and `lib.diagnose`, and the key of `networking.nftzones.tables`, must match the table name type, `[a-z][a-z0-9_-]*` ([#65](https://github.com/petohorvath/nixos-nftzones/issues/65)). A name that fails it throws a type error at evaluation. Before, the library compiled such a name into the ruleset, and the NixOS module left it for nft to reject at build time, or loaded it when nft accepted it, as with `BadTable`.
- **Breaking:** The new Phase 1 error `interfaceMatchesAll`, at `zones.<zone>.interfaces`, rejects the zone interface `*`. nft reads a bare `*` set element as a catch-all, so the zone matched every interface, including the interfaces of other zones and unzoned ones, and `interfaceOverlap` did not report it. Before, such a table compiled and loaded.
- **Breaking:** Phase 1 rejects a `chain` override at the `ingress` hook with `chainPlacementInvalid`, at `<group>.<entry>`. An ingress chain sees only the traffic of the devices it is bound to, and the chain model has no device binding, so the chain nftzones emitted bound to no device. nft could load it, and the entry's rules, such as an early drop, then never saw a packet. A direction that names the local zone at ingress also reports `localZoneNotMatchable`. Before, such a table compiled and loaded.
- **Breaking:** The NixOS module fails the build when an nftzones table does not reach nft as the only body of its table. Before, it compared only attribute keys, so a `networking.nftables.tables` entry under another key with the same `name` and `family`, or a block for the table in `networking.nftables.ruleset`, merged into the nftzones table without an error and could append an `accept` to a chain whose policy is drop. An override that replaced `networking.nftables.tables` with `lib.mkForce` dropped the compiled table without an error. The ruleset check is best-effort; the README lists what it misses.
- **Breaking:** `to = [ "all" ]` expands to the root zones and the local zone, as `from = [ "all" ]` does, and no longer to every child zone and node ([ADR-0007](docs/adr/0007-from-wildcard-expands-to-roots.md)). A root's rules also cover its descendants, so a wildcard entry still reaches them: it sorts among the source's entries toward the root, by priority and name, and runs after the rules toward a descendant unless its priority is below 100. With a filter `vpn → lan accept` and a policy `vpn → all drop`, a node in `lan` whose name sorts before `lan` was cut off and is now reachable. A policy toward `all` beside one toward a child zone, such as `vpn → all drop` and `vpn → nas accept`, now compiles; before, it failed with `policyConflict`. `wildcardZoneMixed` no longer flags a child zone listed beside `all` in `to`. An entry toward `all` whose `chain` override uses a hook that cannot match the output interface no longer fails with `chainOverrideUnreachable` for a child zone without addresses; it does not match packets to that child, as in `from`.
- **Breaking:** The wildcard zone no longer covers traffic on an interface or address outside every zone. Before, its local-zone cell matched that traffic at input, postrouting and prerouting, but not at forward. A local-zone cell that the wildcard produces where the local zone cannot match is dropped, so `from = [ "all" ]` on a dnat or sroute emits no local-zone cell.

### Fixed

- A parent zone's gate keeps the constraints of each zone in its subtree together ([ADR-0014](docs/adr/0014-own-only-zone-sets-for-composite-gates.md)). It matches the zone's own membership or the membership of any descendant, each with its own interfaces, addresses and `matchOverride` clauses ANDed. Before, the gate joined the interfaces, IPv4 and IPv6 addresses of the whole subtree into one set each and ANDed the sets, which let in traffic that was in no zone and cut off traffic that was in one. On upgrade, in both directions:
  - **No longer matched by a parent's rules, or by wildcard entries that expand to the parent:** packets that match some of a child's constraints but not all of them, and do not match the parent's own. Examples are IPv6 or an address outside the child's CIDRs on the child's interface, the parent's addresses on the child's interface, the addresses of a child with its own interface on the parent's interface, and unmarked packets on the interface of a child that requires a mark. In a filter chain these packets go to the chain policy, which drops them by default. **With `chainPolicy = "accept"` they are accepted**, even where a parent or wildcard deny dropped them before. In a NAT or mangle chain the parent's entries no longer rewrite or mark them.
  - **Newly matched by a parent's rules and the child's rules:** packets of a child that the joined sets cut off. The parent's and the child's allow rules now accept them, and their deny rules now drop them. Examples are a child with interfaces only under a parent with interfaces and CIDRs, for addresses outside the parent's CIDRs or of a family the parent has none of; a child keyed only by a mark or an address override under such a parent; and a child with an interface override that the parent's interfaces do not include.
  - **A parent's `matchOverride` no longer restricts its children and nodes.** A child or node takes only the interface match of its nearest ancestor, not its `extra` or address clauses. With `lan` requiring a mark, unmarked packets that arrive on `lan`'s interface from the address of a node under `lan` now enter `lan`'s rules; before, they did not. To require the mark of a child too, set the override on the child.
  - **No longer matched by a child's or node's rules:** packets that carry the address of a child or node without interfaces but pass an interface other than its nearest ancestor's own, such as a sibling's: as a source, the interface they arrive on; as a destination, the one they leave through, at forward, output and postrouting. Droutes still match such a child by address alone, because their mark can change the interface. The parent's rules still apply to such a packet if it is in the parent or another of its descendants.
  - `<zone>_iifs`, `<zone>_v4` and `<zone>_v6` keep their contents. A gate that needs a zone's own elements separately adds the set `<zone>_OWN_iifs`, `<zone>_OWN_v4` or `<zone>_OWN_v6`. A user set in `objects.sets` with the name of a generated own-only set now fails with `setNameCollision`.
- For one source, the rules toward a child zone or node run before the rules toward its parent, whatever the names, and fall back to the parent's ([ADR-0015](docs/adr/0015-order-one-sources-jumps-along-the-destination-tree.md)). Before, they ran in name order: with `vpn → lan accept`, `vpn → nas drop` and a node `nas` in `lan`, the drop never ran, and renaming the node to `a-nas` made it run. Nothing reported it. **Verdicts can change on upgrade for a table with rules toward both a parent and its child, in both directions:**
  - **Newly dropped:** packets to a child that a rule toward the child drops, where the parent's allow ran first because the parent's name sorts first.
  - **Newly accepted:** packets to a child that a rule toward the child accepts, where the parent's deny ran first for the same reason.
  - **A parent's entries with a priority below 100 now run before the child's rules**, as they do on the from side. Where the child's name sorts first, a `priority = "first"` deny toward the parent newly drops packets that the child's rules accepted, and such an allow newly accepts packets that they dropped. These entries compile to a sub-chain of their own, `<sub-chain>-EARLY`, where the source also has rules toward a child.
  - **An early entry that changes a mark can now take packets out of the parent's later entries.** This needs a zone whose `matchOverride` matches that mark, and rules from the same source toward both the parent and a child. The zones are matched again after the early sub-chain, so a packet whose mark no longer fits skips the later entries and can reach the chain policy. A packet that a later allow accepted is then newly dropped, and with `chainPolicy = "accept"`, one that a later deny dropped is newly accepted.
  - Traffic that matches both a parent's and a child's droute leaves with the child's mark, and a child's snat applies before its parent's. Before, either depended on the names.
  - The rules toward a child run where the child's root zone sorts among the other destinations. Against an unrelated zone that matches the same packets, such as an address zone beside an interface zone, which of the two runs first can change. `crossAxisOverlap` warns about such zones, but not about the local zone, whose addresses can also lie in a zone.
- A zone whose `matchOverride` matches a payload field other than an IP address, such as `ether saddr`, `vlan id` or `tcp sport`, keeps its jump when the other side of the entry is matched by address. Before, the compiler took the field's protocol for an address family that conflicts with `ip` and `ip6` and dropped the jump without a diagnostic, so none of the entry's rules ran for that traffic. On upgrade, those rules take effect: their allow rules newly accept traffic and their deny rules newly drop it.
- The `vlan-segmentation` and `dmz-hierarchy` examples filter traffic to the router. Before, their comments said the chain policy dropped `wan → anything`, but neither had an entry at input, so the compiler emitted no input chain; with the stock firewall disabled, every router service was reachable from every zone. Each now accepts SSH to the router from its admin zone only, which gives input its `policy drop`, and the `examples` check asserts that every example drops by default at input and forward.
- The NixOS module warns when `networking.firewall.enable` is false and no table filters input for both IPv4 and IPv6, so the host accepts every packet sent to it. The warning for running the stock firewall beside nftzones now fires only when an nftzones table shares a hook with a chain of the stock firewall that drops: input, or forward while `networking.firewall.filterForward` is on. Before, it fired for every table and described an input chain that might not exist.
- The docs and the `chainPolicy` description say that a hook gets a base chain, and with it the chain policy, only when some entry lands there. Before, `docs/zone-based-firewall.md` said base chains use `policy drop` without that condition.
- A type error in a name that `lib.mkTable`, `lib.mkRuleset` or `lib.diagnose` derives from an attribute key, such as `zones.Lan`, names the table body it came from ([#62](https://github.com/petohorvath/nixos-nftzones/issues/62)). Before, it reported `<unknown-file>`.
- The README and the build-time warning for running `networking.firewall` beside nftzones describe the stock firewall correctly ([#55](https://github.com/petohorvath/nixos-nftzones/issues/55)). Before, they said nftables accepts every port either firewall opens. A packet must be accepted by both, so a port opened only in nftzones stays closed while the stock firewall is enabled. Both now name the stock table `inet nixos-fw` instead of `inet filter`.
- `nixosModules.default` can be imported more than once, such as by a framework's firewall service and by the host's own configuration ([#57](https://github.com/petohorvath/nixos-nftzones/issues/57)). Before, the second import failed with an error that its options were already declared. The module now has a fixed `key`, so NixOS deduplicates it; two imports from different nftzones revisions keep only the first.
- A local-zone direction matches only the host's own traffic at every hook it compiles to ([#54](https://github.com/petohorvath/nixos-nftzones/issues/54)). Before, it compiled to no match at every hook, so a filter from `local` to `local` opened its port on every interface, an snat from `local` rewrote forwarded traffic too, and a dnat or sroute from `local` applied to every incoming packet. It now matches `meta iif "lo"` as a source at input, `meta iif 0` as a source at postrouting, and `fib daddr type local` as a destination at prerouting, output and postrouting.

### Migration

Replace a dnat or sroute `from = [ "local" ]`, which never matched the host's own traffic, with the zones it was meant for; a dnat for the host's own traffic belongs at output through `chain`. Drop the local zone from an entry whose `chain` override puts it at forward, which carries no traffic of the host.

Move an entry whose `chain` override uses the `ingress` hook to `prerouting`, the earliest hook the chain model supports.

In a bridge table, drop the local zone from any entry that names it outside the input destination and output source placements; the bridge family offers no match for the host's own traffic there.

Replace a zone interface `*` with the exact interface names the zone is meant to match.

Give a hand-written `networking.nftables.tables` entry or `networking.nftables.ruleset` block that shares an nftzones table's family and name a name of its own, or move its rules into the nftzones table.

Check every `to = [ "all" ]` entry that was meant to override a rule toward a parent zone for some of its children: name those children in `to` as well. To apply an entry to a whole zone before the rules of its children, give it a priority below 100, such as `preDispatch`.

If a wildcard entry relied on reaching an interface outside every zone, declare a zone for that interface and name it, or add it to an existing zone.

Rename any table whose name does not match `[a-z][a-z0-9_-]*`, such as `BadTable` to `badtable`, in the `name` argument of `lib.mkTable`, `lib.mkRuleset` and `lib.diagnose`, and in the keys of `networking.nftzones.tables`.

## [0.1.0] - 2026-10-31

First release. `lib.mkTable` and `lib.mkRuleset` compile a zone-keyed table body into one nftables table, and `nixosModules.default` does the same for each table under `networking.nftzones.tables`. The [README](README.md) shows the usage, and [docs/zone-based-firewall.md](docs/zone-based-firewall.md) explains the model.

The public interface is `lib` outside `lib.internal`, `nixosModules.default` with its `networking.nftzones` options, and the tags and paths of Phase 1 diagnostics, as [docs/compile-pipeline.md](docs/compile-pipeline.md#stability) describes. Until 1.0, a minor release can change it, and this file marks each such change as **Breaking**.

The entries below list the changes since the untagged revisions of `main`, for configurations written against them. Each **Breaking** entry has a step under [Migration](#migration).

### Added

- Root formatting and linting through treefmt-nix: `nix fmt` runs nixfmt, deadnix, actionlint, prettier, ruff-format, and ruff-check, configured in `dev/treefmt.nix`. The `treefmt` check fails when `nix fmt` would change a file or a tool reports a finding it cannot fix, and the `lint` check runs statix. Consumers lock the new `treefmt-nix` input, which follows their `nixpkgs`; drop it with `inputs.nftzones.inputs.treefmt-nix.follows = "";`.
- A shared-policy CI caller and an MIT license.
- `nftzones.types.zoneMatchOverrideSide`, the type of one side of `zones.<name>.matchOverride`, for modules that build overrides of their own.
- The `priority` option of filters, snats, dnats, sroutes and droutes documents each symbol's value, such as `first` (1) and `default` (500), and the cutoff at 100 that runs an entry before or after the jumps into child zones.
- A stability promise for Phase 1 diagnostics, in [docs/compile-pipeline.md](docs/compile-pipeline.md#stability): a diagnostic's tag, its path, and whether it is an error or a warning change only in a breaking release. Its message and its position in a failure can change in any release.

### Changed

- **Breaking:** `lib` is system-independent. Replace `inputs.nftzones.lib.${system}` with `inputs.nftzones.lib`.
- Build the root flake with flake-parts. A `dev` partition provides `checks`, `devShells`, and `formatter`, so public outputs evaluate without development wiring.
- Move the NixOS module from `modules/nftzones.nix` to `nixos/module.nix`. It builds the library from the evaluating system's `lib`, and `nixosModules.default` is unchanged.
- Track `nixos-26.05` in the root `nixpkgs` input, locked to the stable revision of the shared policy's `v0.6.3` release.
- **Breaking:** pin the `nix-nftypes` and `nix-libnet` inputs to their `v0.2.0` releases. A flake whose nftypes input follows `nftzones/nix-nftypes` gets the new DSL, so rules written with the nftypes DSL may need the changes its [changelog](https://github.com/petohorvath/nix-nftypes/blob/v0.2.0/CHANGELOG.md) lists, such as `reject { }` for `reject.plain`, `counter.auto` for `counter { }`, `inSet` for `within` (or `eq` for a single range), and `reject { type = "tcp reset"; }` for `reject.tcpReset`. A filter with `rule = [ ]` no longer compiles, because nftypes refuses a rule with no statements, and a `snat` or `dnat` body needs an `addr` or a `port`.
- **Breaking:** rename the `libnet` and `nftypes` inputs to `nix-libnet` and `nix-nftypes`, the names of their repositories, as in the other devnix-labs flakes. A flake that follows `nftzones/nftypes` follows `nftzones/nix-nftypes` instead, and an override of `nftzones/libnet` or `nftzones/nftypes` names `nftzones/nix-libnet` or `nftzones/nix-nftypes`.
- **Breaking:** `zones.<name>.cidrs` rejects a CIDR with host bits, such as `10.0.0.5/24`, because libnet's `types.cidr` does. Write the network address, `10.0.0.0/24`.
- **Breaking:** the statements of `objects.sets.<name>.stmt` and `objects.maps.<name>.stmt` are inline stateful statements, such as `counter { packets = 0; bytes = 0; }`. nftypes rejects a reference to a named object there, such as `counter.ref "hits"`, so Phase 1 no longer checks one.
- The `snippets` match a single port range with `eq` instead of `inSet`, which nftypes refuses for one range: `snippets.accept.tcp "8000-8100"` gives `tcp dport 8000-8100`.
- Run the unit and integration tests with nix-unit's flake-parts module, which adds the `nix-unit` input and the `tests` output.
- **Breaking (development interface):** move the VM tests from `checks.<system>.vm` to one check per test, `checks.<system>.vm-<name>`.
- **Breaking (development interface):** organize the tests by the devnix-labs test standard. The `nix-unit` check replaces `unit`, `integration`, and `examples`: its unit suites also compile the examples and check the warnings and assertions of the scenarios and the rejections, and `build-scenarios` runs `nft -j --check` on the scenarios. Run one unit suite with `nix-unit --flake .#tests.systems.<system>.unit.<suite>`, and one test with `--attr <test>`.
- **Breaking (CI statuses):** replace the `CI` workflow with shared policy `v0.6`. It builds the checks with the locked, stable, and unstable nixpkgs revisions, and the VM tests in separate jobs with the same revisions.
- **`internal` only:** Phase 3 builds one dispatch tree per base chain in `ctx.dispatchTrees`, replacing `ctx.chainBuckets` and `ctx.effectiveSubChainsByBucket`. `internal.emit` drops `buildEffectiveSubChains`, `computeEffectiveSubChains` and `mkChildDispatchJumpRules`, and `mkRootJumpRules`, `mkSubChain`, `mkBaseChain` and `mkBaseChains` take the tree instead of a bucket. The generated ruleset is unchanged.
- **Breaking (validation messages):** Phase 1 errors and warnings render as `[tag] path: message`, for example `[zoneParentUnknown] zones.lan.parent: references unknown zone 'ghost'`, and the failure lists its errors sorted by path, then tag ([#22](https://github.com/petohorvath/nixos-nftzones/issues/22)). Every diagnostic names one declaration by its dotted path, including overlaps, collisions and cycles, and warnings gain tags as well. Validation itself is unchanged.
- **`internal` only:** `internal.normalize` exports only `diagnose`, which returns Phase 1's errors and warnings as `{ tag; path; message; }` data, and `normalizeTable`. Its compute steps and validators are private, and `normalizeTable`'s `ctx` keeps only `zoneMembership`, `expandedGroups` and `resolvedPriorities`.
- **Breaking:** an snat's body has the dnat shape, `rule = { match; action; }`, so an snat can translate only some traffic, such as one protocol or port range ([ADR-0012](docs/adr/0012-nat-entries-share-match-action-body.md)). `match` is a list of statements and defaults to `[ ]`; `action` holds exactly one of `snat` or `masquerade`. The compiled rule is the match statements followed by the action. The `natAddrMissing` error names the missing address, `snats.<name>.rule.action.snat.addr` or `dnats.<name>.rule.action.dnat.addr`, instead of the entry.
- **`internal` only:** each Phase 2 cell in `ctx.cells` carries a `group` field, the name of the rule group it came from, such as `snats`. `internal.emit.mkRuleBody` picks a cell's statements by its `group` instead of probing the shape of its `rule`, because snat and dnat bodies now both have an `action` key.
- **Breaking:** a node names its parent zone with `nodes.<name>.parent`, as a zone does, instead of `nodes.<name>.zone`. The `zone` option is removed without an alias, so a node that still sets it fails at evaluation.
- **Breaking:** rename the ICMP snippets to the nftables protocol names, the names of the `icmp.type` and `icmpv6.type` fields: `snippets.<verdict>.icmp.v4` becomes `snippets.<verdict>.icmp`, and `snippets.<verdict>.icmp.v6` becomes `snippets.<verdict>.icmpv6`, for `accept`, `drop`, and `reject`. The old names have no alias. The generated `<zone>_v4` and `<zone>_v6` sets keep their names.
- **Breaking (validation messages):** a mistake in a node's `parent` is reported once, at `nodes.<name>.parent`, with the tag a zone's `parent` gets: `zoneParentUnknown` for a name that is neither a zone nor a node, `zoneParentLocalZone` for `settings.localZone`, and `zoneParentCycle` for a cycle whose lexically smallest member is the node. `zoneRefUnknown` now covers only `from` and `to` references. A node's parent can be another node, as a zone's can.
- **Breaking (validation messages):** rename three Phase 1 error tags to the `<subject><problem>` form of the others: `invalidZoneRef` becomes `zoneRefUnknown`, as `zoneParentUnknown` and `objectRefUnknown` name the same kind of mistake, `invalidChainPlacement` becomes `chainPlacementInvalid`, and `natBodyMissingAddr` becomes `natAddrMissing`, as `nodeAddressMissing` does. The old tags have no alias.

### Removed

- **Breaking:** the `nixpkgs-unstable` input and the `*-unstable` checks. Select another revision with `--override-input nixpkgs`.
- **Breaking:** the Darwin systems. Outputs are provided for `x86_64-linux` and `aarch64-linux`.
- **Breaking:** `objects.tunnels`. nftypes' table tree has no tunnel kind, because nft loads a tunnel's JSON ports wrongly, so a rule's `tunnel.ref` reports `objectRefUnknown`.
- The `git-hooks` input, the `pre-commit` check, and the pre-commit and pre-push hooks installed by the development shell.

### Fixed

- **Breaking (generated chain names):** separate the zones in a zone pair's sub-chain name with an uppercase `-TO-`, for example `forward-at-filter__lan-TO-wan` ([#18](https://github.com/petohorvath/nixos-nftzones/issues/18)). With the lowercase `-to-`, zones `a`, `a-to`, `b` and `to-b` made the pairs `a-to → b` and `a → to-b` share the sub-chain `forward-at-filter__a-to-to-b` behind one jump, so one pair's rules matched the other pair's traffic. Single-zone sub-chains keep their names. Base chains jump to sub-chains in name order, so root zones where one name extends the other, such as `lan` and `lan-guest`, now jump in the opposite order; this decides the verdict only when their matches overlap.
- The `wildcardZoneMixed` warning no longer calls a child zone listed beside a `from`-side wildcard redundant ([#30](https://github.com/petohorvath/nixos-nftzones/issues/30)). A `from`-side wildcard expands only to root zones and the local zone, so the child gets its own sub-chain and removing it changed the ruleset. The warning now names only the zones the wildcard already covers, and its message says what the wildcard covers there and advises removing only those zones. An unknown zone beside a `to`-side wildcard gets only its `zoneRefUnknown` error, without the warning. A list that repeats the wildcard, such as `[ "all" "all" ]`, no longer warns.
- **Breaking:** `rule` is required and must not be empty on filters, sroutes and droutes ([#43](https://github.com/petohorvath/nixos-nftzones/issues/43)). Leaving it out or setting `rule = [ ]` fails at evaluation with a type error at `<group>.<name>.rule`, instead of inside nftypes at a generated chain the configuration never names, such as `prerouting-at-mangle__guest`. Sroutes and droutes no longer default `rule` to `[ ]`. A dnat's `rule.match` still defaults to `[ ]`.
- A type error in a table body passed to `mkTable` or `mkRuleset` names the call's table, such as ``In `nftzones table body 'fw''``, instead of `<unknown-file>`.

### Migration

Replace `inputs.nftzones.lib.${pkgs.system}` with `inputs.nftzones.lib`, for example `inherit (inputs.nftzones.lib.snippets) accept;`.

Update rules written with the nftypes DSL as the nftypes [changelog](https://github.com/petohorvath/nix-nftypes/blob/v0.2.0/CHANGELOG.md) describes, and give each filter at least one statement, such as `rule = [ accept ];`. Drop the host bits from zone CIDRs, and move any `objects.tunnels` out of the nftzones table.

Give every sroute and droute a `rule`; a filter's `rule` must not be empty.

Rewrite each snat's `rule.masquerade` as `rule.action.masquerade` and `rule.snat` as `rule.action.snat`.

Rename `nodes.<name>.zone` to `nodes.<name>.parent`.

Rename ICMP snippet calls from `icmp.v4` to `icmp` and from `icmp.v6` to `icmpv6`, for example `snippets.accept.icmp.v4 8` to `snippets.accept.icmp 8`.

Remove `follows` or overrides for the `nftzones` inputs `nixpkgs-unstable` and `git-hooks`. Keep `nftzones.inputs.nixpkgs.follows`, and rename a `follows` or override of `nftzones/nftypes` or `nftzones/libnet` to `nftzones/nix-nftypes` or `nftzones/nix-libnet`.

Update anything that names a zone pair's sub-chain, such as `nft list chain` commands, counters, or monitoring, from `<base>__<from>-to-<to>` to `<base>__<from>-TO-<to>`.

Update anything that matches the text of Phase 1 validation failures or warnings, such as log filters, to the `[tag] path: message` form. Match on the tag rather than the prose.

Rename matches on the tags `invalidZoneRef`, `invalidChainPlacement` and `natBodyMissingAddr` to `zoneRefUnknown`, `chainPlacementInvalid` and `natAddrMissing`. Match a node's unknown parent on `zoneParentUnknown` at `nodes.<name>.parent`, not on `invalidZoneRef`, and match `zoneParentLocalZone` and `zoneParentCycle` for a node at `nodes.<name>.parent` instead of `zones.<name>.parent`.

Replace `nix build .#checks.<system>.vm.entries.<name>` with `nix build .#checks.<system>.vm-<name>`. Replace `.#checks.<system>.<tier>-unstable` with the matching check under a native override:

```bash
nix flake check --override-input nixpkgs "github:NixOS/nixpkgs/$NIXPKGS_REV" \
  --no-write-lock-file --print-build-logs
```

Replace the branch protection statuses of the old `CI` workflow with `Policy / Check (<system>)`, `Policy / Tests (locked|stable|unstable, <system>)`, and `Policy / VM tests (locked|stable|unstable, <system>)`. Remove the hooks installed by the old development shell with `rm .git/hooks/pre-commit .git/hooks/pre-push .pre-commit-config.yaml`.

[Unreleased]: https://github.com/petohorvath/nixos-nftzones/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/petohorvath/nixos-nftzones/releases/tag/v0.1.0

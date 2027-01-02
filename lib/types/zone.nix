/*
  types/zone — exposes zone-related types under `nftzones.types`.

  Exported types:
    - `zone`              — submodule for one zone definition
    - `zoneName`          — string identifier for a zone
    - `zoneParent`        — optional reference to a parent zone
    - `zoneInterfaces`    — list of interface names
    - `zoneCidrs`         — list of CIDR prefixes (mixed v4/v6)
    - `zoneNames`         — non-empty list of `zoneName` strings;
                            the shape `from` / `to` fields use to
                            reference zones across every rule-
                            bearing group (filters / snats /
                            dnats / sroutes / droutes / policies).
                            Empty fan-out is never meaningful, so
                            emptiness is rejected at the type
                            level rather than deferred to Phase 1.
    - `zoneMatchOverride` — per-direction, per-section match override
                            (`{ ingress; egress; }` × four sections:
                            `interfaces`, `ipv4`, `ipv6`, `extra`).
                            Each section is `nullOr primitives.matchRule`;
                            non-null replaces the corresponding
                            auto-generated clause. The match-only
                            restriction (via `nftypes.types.statementOf`)
                            rejects verdicts and side-effecting
                            statements at evalModules time — those
                            would silently change dispatch semantics.
                            Consumed by Phase 1's matchability checks
                            and Phase 3's `directionVariants`.
    - `zoneMatchOverrideSide` — one side of `zoneMatchOverride`: the
                            four nullable sections above.

  Consumers wire the zone type as `lib.mkOption { type =
  lib.types.attrsOf nftzones.types.zone; }`.

  A zone has no `comment` option. It compiles to several sets and
  dispatch rules rather than to one nftables object, so there is no
  single object a comment could attach to.

  `zoneName` only validates string shape; cross-cutting concerns —
  that a `parent` reference resolves to an existing zone, or that
  names do not collide with `settings.localZone` /
  `settings.wildcardZone` — are enforced by Phase 1, which reports
  `zoneParentUnknown` and `settingsConflict` diagnostics.

  Example:
    options.zones = lib.mkOption {
      type = lib.types.attrsOf nftzones.types.zone;
      default = { };
    };

    config.zones.lan = {
      interfaces = [ "eth1" "eth2" ];
      cidrs = [ "10.0.0.0/24" ];
    };
    config.zones.guest = {
      parent = "lan";
      interfaces = [ "eth3" ];
    };
*/
{
  inputs,
  primitives,
}:
let
  inherit (inputs) lib libnet;

  zoneName = primitives.identifier;

  zoneNames = lib.types.nonEmptyListOf zoneName;

  zoneParent = lib.types.nullOr zoneName;

  # libnet.types.interfaceName is strict (kernel dev_valid_name
  # parity). Wildcard patterns like `wlan*` are not yet supported, and
  # Phase 1 rejects `*`, which nft reads as every interface.
  zoneInterfaces = lib.types.listOf libnet.types.interfaceName;

  zoneCidrs = lib.types.listOf libnet.types.cidr;

  /*
    Per-direction override sections. Each section is `nullOr (listOf
    statement)`; non-null replaces the corresponding auto-generated
    clause; `null` (the default) leaves the auto path in charge of
    that section.

    Section semantics in `directionVariants`:
      interfaces — substitutes for the zone's auto interface clause
                   (`iifname`/`oifname` against its interface set).
                   Hook-validity-checked (treated as iif/oif content
                   by convention; user landing this section at a hook
                   without iif/oif gets flagged).
      ipv4       — substitutes for the zone's auto `ip <addr>` family
                   clause. One variant per non-empty family section;
                   ANDed with the prefix (interfaces + extra).
      ipv6       — substitutes for the zone's auto `ip6 <addr>` family
                   clause. Same.
      extra      — family-agnostic clauses ANDed into every variant
                   (alongside the interfaces section). No auto path —
                   exists only as a user-supplied prefix. Use for
                   `meta mark`, `vlan id`, `meta cgroup`, etc.

    Empty list (`[ ]`) is treated as `null` everywhere — both mean
    "no constraint contributed by this section".

    Content restriction: every section is typed as
    `primitives.matchRule` (i.e.
    `listOf (nftypes.types.statementOf [ "match" ])`), so only
    match-clause statements (the `{ match = { left; op; right; }; }`
    shape produced by `nftypes.dsl.{eq,inSet}`) are accepted. Verdicts
    (`accept`, `drop`, `jump`, `goto`) and side-effecting statements
    (`counter`, `log`, `limit`, NAT, mangle, mark-set, …) are
    rejected at evalModules time. These sections are spliced as
    prefix-match clauses into every dispatch rule for the zone, so a
    verdict would short-circuit dispatch and a side-effect would
    fire on every zone-matching packet rather than just the user's
    targeted ones.
  */
  zoneMatchOverrideSide = lib.types.submodule {
    options = {
      interfaces = lib.mkOption {
        type = lib.types.nullOr primitives.matchRule;
        default = null;
        description = ''
          Override for the iif/oif section. List of statements that
          replace the auto-generated match on the zone's own
          interfaces. Hook-validity is still enforced — putting non-
          iif/oif content here works but defeats the check.
        '';
      };
      ipv4 = lib.mkOption {
        type = lib.types.nullOr primitives.matchRule;
        default = null;
        description = ''
          Override for the v4 family section. List of statements
          that replace the auto-generated `ip <addr>` match on the
          zone's own IPv4 CIDRs. Emitted as one variant per non-empty
          family section.
        '';
      };
      ipv6 = lib.mkOption {
        type = lib.types.nullOr primitives.matchRule;
        default = null;
        description = ''
          Override for the v6 family section. List of statements
          that replace the auto-generated `ip6 <addr>` match on the
          zone's own IPv6 CIDRs.
        '';
      };
      extra = lib.mkOption {
        type = lib.types.nullOr primitives.matchRule;
        default = null;
        description = ''
          Family-agnostic clauses ANDed into every variant
          alongside the interfaces section. Use for `meta mark`,
          `vlan id`, `meta cgroup`, etc. No auto path — exists
          only as a user-supplied prefix.

          Hook validity is the author's responsibility. Some
          `meta` fields (e.g. `iif`, `oif`) are valid only at
          certain hooks (`iif` is unavailable on `output`).
          nftzones inlines `extra` into every variant where the
          zone appears regardless of hook; using a hook-
          incompatible clause here produces a silently wrong
          match, not an error.
        '';
      };
    };
  };

  zoneMatchOverride = lib.types.submodule {
    options = {
      ingress = lib.mkOption {
        type = zoneMatchOverrideSide;
        default = { };
        description = "Per-section override for the ingress side.";
      };
      egress = lib.mkOption {
        type = zoneMatchOverrideSide;
        default = { };
        description = "Per-section override for the egress side.";
      };
    };
  };

  zone = lib.types.submodule (
    { name, ... }:
    {
      options = {
        name = lib.mkOption {
          type = zoneName;
          default = name;
          example = "trusted";
          description = ''
            The zone's name. Defaults to the attribute name in the
            enclosing `zones` attrset, e.g. `zones.lan.name == "lan"`.
          '';
        };

        parent = lib.mkOption {
          type = zoneParent;
          default = null;
          example = "lan";
          description = ''
            Name of this zone's parent zone, or `null` for a
            top-level (root) zone. This zone's rules run before its
            parent's, which are fallbacks for packets that get no
            verdict.

            As a source, traffic enters via the parent's sub-chain
            and is dispatched into this zone's sub-chain on a match
            of this zone's from-side expression. As a destination,
            the rules of one source toward this zone run before
            that source's rules toward the parent. On both sides,
            the parent's entries with a priority below 100 still
            run first. Droutes only set marks, so there this zone's
            run last and win.

            The referenced zone must exist in the same `zones`
            attrset (or as a node, which lowers to a zone). The
            `localZone` sentinel may not be a parent. Cycles are
            rejected. Phase 1 reports these as
            `zoneParentUnknown`, `zoneParentLocalZone` and
            `zoneParentCycle` diagnostics.
          '';
        };

        interfaces = lib.mkOption {
          type = zoneInterfaces;
          default = [ ];
          example = [
            "eth1"
            "eth2"
          ];
          description = "Interface names that belong to this zone.";
        };

        cidrs = lib.mkOption {
          type = zoneCidrs;
          default = [ ];
          example = [
            "10.0.0.0/24"
            "2001:db8::/32"
          ];
          description = "CIDR prefixes (mixed v4/v6) that belong to this zone.";
        };

        matchOverride = lib.mkOption {
          type = zoneMatchOverride;
          default = { };
          example = lib.literalExpression ''
            {
              ingress.extra = [ (eq meta.mark 0x100) ];
              egress.extra  = [ (eq meta.mark 0x100) ];
            }
          '';
          description = ''
            Per-direction, per-section match override. Useful for zones
            whose membership cannot be expressed as a plain interface
            / CIDR list. Each side has four nullable sections —
            `interfaces` / `ipv4` / `ipv6` / `extra` — that
            substitute for the corresponding auto-generated clauses
            in the zone's dispatch matches. See
            `nftzones.types.zoneMatchOverrideSide` for section
            semantics.
          '';
        };
      };
    }
  );
in
{
  inherit
    zone
    zoneCidrs
    zoneInterfaces
    zoneMatchOverride
    zoneMatchOverrideSide
    zoneName
    zoneNames
    zoneParent
    ;
}

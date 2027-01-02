/*
  internal/zone — resolves zone membership once for validation and
  emission. `resolveMembership { zones; localZone; family; }` accepts the
  merged declarations (including lowered nodes). Callers never pair
  raw declarations with synthetic sets or preselected overrides.

  The resolved value exposes distinct answers:
    sets / setOwners     — transitive, coalesced sets (`<zone>_iifs`,
                           `_v4`, `_v6`) plus any own-only sets
                           (`<zone>_OWN_iifs`, `_OWN_v4`, `_OWN_v6`)
                           needed when a gate cannot use the transitive
                           set directly, and their owning zones;
    childrenOf / rootZoneNames / ancestorsOf / related
                         — hierarchy for wildcard expansion, overlap
                           validation and from-side dispatch topology;
    activeOverrides      — contributing sections for reference checks;
    hasOwnMatch          — whether a declared zone can be referenced
                           on a side (descendants deliberately excluded);
    reachableAt          — own matchability at a hook and direction;
    directionVariants    — DSL-built dispatch clauses: each zone's own
                           sections ANDed together, ORed recursively
                           with each descendant's effective membership,
                           with interface-less descendants anchored to
                           their nearest ancestor's own interface match;
    crossAxisPairs       — unrelated, anchored zones split across the
                           effective from-side interface/address axes.

  Own declarations, descendant membership and ancestor gates retain
  separate meanings. Empty grouping zones can dispatch to descendants
  but cannot be referenced directly without an own match. Hierarchy
  applies only to from-side dispatch; to-side dispatch remains flat.

  Hierarchy walks are cycle-safe because this value is constructed
  before Phase 1 reports invalid parent references and cycles. Missing
  zone names are filtered by validators, never invented by emission.
*/
{ inputs, internal }:
let
  inherit (inputs) lib libnet nftypes;
  inherit (nftypes.dsl) eq expr inSet;
  inherit (nftypes.dsl.fields) ip ip6 meta;

  directionToSide = {
    from = "ingress";
    to = "egress";
  };

  # Locally generated output has no input device. Device-bound
  # ingress chains are outside nftzones' zone-firewall model.
  interfaceAvailable =
    hook: direction:
    builtins.elem hook (
      if direction == "from" then
        [
          "prerouting"
          "input"
          "forward"
          "postrouting"
        ]
      else
        internal.compatibility.hooksWithOifname
    );

  /*
    The local zone's match in a table family at a hook and direction
    (ADR-0013): a list of statements that selects only the host's own
    traffic, `[ ]` where the hook already implies the local zone, or
    `null` where no packet of the host can pass the hook, or the
    family or hook has no match that selects only them, such as
    `ingress`. A bridge table has no `fib` and its hooks see bridged
    frames, so there the local zone keeps only the placements its
    hook implies.
  */
  localZoneMatch =
    family: hook: direction:
    let
      addressedToHost = eq (expr.fib {
        result = "type";
        flags = [ "daddr" ];
      }) "local";

      matches = {
        from = {
          prerouting = null;
          forward = null;
          input = [ (eq meta.iif "lo") ];
          postrouting = [ (eq meta.iif 0) ];
        };
        to = {
          forward = null;
          prerouting = [ addressedToHost ];
          output = [ addressedToHost ];
          postrouting = [ addressedToHost ];
        };
      };
      implied = (direction == "to" && hook == "input") || (direction == "from" && hook == "output");
      impliedOnly = if implied then [ ] else null;
    in
    if family == "bridge" then impliedOnly else matches.${direction}.${hook} or impliedOnly;

  # Whether any packet of the host can match the local zone there.
  localZoneMatchable =
    family: hook: direction:
    localZoneMatch family hook direction != null;

  /*
    Whether every direction of `cell` that names the local zone can
    match at `hook`. Phase 2 drops a cell that fails, which keeps a
    wildcard from compiling the local zone where it cannot match;
    Phase 1 reports a failing cell built from explicit names.
  */
  localCellMatchable =
    family: localZone: hook: cell:
    lib.all
      (direction: (cell.${direction} or null) != localZone || localZoneMatchable family hook direction)
      [
        "from"
        "to"
      ];

  cidrToPrefix =
    isV4: parsed:
    let
      addressString =
        if isV4 then
          libnet.ipv4.toString parsed.networkAddress
        else
          libnet.ipv6.toString parsed.networkAddress;
    in
    expr.prefix addressString parsed.prefix;

  /*
    Transitive descendants of `name`. DFS over `childrenOf`, not
    including `name` itself. Order is parent-before-child (each
    level appears before its children's children).

    Defensive cycle guard: Phase 1 resolves membership before its
    validators run, so a cycle here would stack-overflow before
    the cycle validator reports it. The `visited` set
    short-circuits any revisit so a cyclic input fails with a
    clean `zoneParentCycle` error rather than hitting Nix's
    max-call-depth.
  */
  descendantsOf =
    childrenOf: name:
    let
      step =
        visited: current:
        let
          direct = builtins.filter (c: !(builtins.elem c visited)) (childrenOf.${current} or [ ]);
          visited' = visited ++ direct;
        in
        direct ++ lib.concatMap (step visited') direct;
    in
    step [ name ] name;

  genSets =
    mergedZones: childrenOf: name:
    let
      contributingZones = [ name ] ++ descendantsOf childrenOf name;
      contributing = map (z: mergedZones.${z}) contributingZones;

      # Interfaces: dedup at the string level — `lib.unique`
      # preserves first-occurrence order, so parent's interfaces
      # come before descendants' (matching the contribution
      # order). nft's ifname set has no notion of overlap; exact
      # duplicates are the only thing to remove.
      allInterfaces = lib.unique (lib.concatMap (z: z.interfaces or [ ]) contributing);

      # CIDRs: `libnet.cidr.summarize` handles family separation,
      # canonicalisation (network bits masked), and the full
      # set-coalescing algebra — exact duplicates, subset overlaps
      # (a descendant CIDR contained in an ancestor), and sibling
      # fusion (two adjacent same-prefix blocks → one supernet).
      # Doing this at compile time means the rendered set equals
      # the live kernel state — no `auto-merge` post-processing
      # needed.
      summarised = libnet.cidr.summarize (
        map libnet.cidr.parse (lib.concatMap (z: z.cidrs or [ ]) contributing)
      );
      parsedV4 = builtins.filter libnet.cidr.isIpv4 summarised;
      parsedV6 = builtins.filter libnet.cidr.isIpv6 summarised;
    in
    lib.optionalAttrs (allInterfaces != [ ]) {
      "${name}_iifs" = {
        type = "ifname";
        elements = allInterfaces;
      };
    }
    // lib.optionalAttrs (parsedV4 != [ ]) {
      "${name}_v4" = {
        type = "ipv4_addr";
        flags = [ "interval" ];
        elements = map (cidrToPrefix true) parsedV4;
      };
    }
    // lib.optionalAttrs (parsedV6 != [ ]) {
      "${name}_v6" = {
        type = "ipv6_addr";
        flags = [ "interval" ];
        elements = map (cidrToPrefix false) parsedV6;
      };
    };

  /*
    Returns the active sections of `zone.matchOverride.<side>` —
    sections whose value is non-null AND non-empty. Sections set
    to `null` (default) or `[ ]` (explicitly empty) are filtered
    out. Both encode "no constraint contributed by this section".

    Result is an attrset keyed by the surviving section names
    (`interfaces` / `ipv4` / `ipv6` / `extra`). Callers test
    presence with `?` (`active ? ipv4`) or read with defaults
    (`active.ipv4 or autoV4`).
  */
  getActiveMatchOverrides =
    zone: side:
    lib.filterAttrs (_: section: section != null && section != [ ]) (zone.matchOverride.${side} or { });

  # Strict ancestors, nearest first. Stop at unknown parents and cycles;
  # Phase 1 owns diagnostics for those invalid declarations.
  walkParents =
    mergedZones: name:
    let
      step =
        visited: current:
        if current == null then
          [ ]
        else
          let
            zone = mergedZones.${current} or null;
            parent = if zone == null then null else zone.parent or null;
          in
          if parent == null || builtins.elem parent visited || !(mergedZones ? ${parent}) then
            [ ]
          else
            [ parent ] ++ step (visited ++ [ parent ]) parent;
    in
    step [ name ] name;

  # Match variants for a missing direction (`null`) or `localZone`.
  specialDirectionVariants =
    {
      direction,
      family,
      hook,
      localZone,
      zoneName,
    }:
    if zoneName == null then
      [ [ ] ]
    else if zoneName == localZone then
      let
        match = localZoneMatch family hook direction;
      in
      lib.optional (match != null) match
    else
      throw "nftzones.internal.zone: expected null or localZone, got '${zoneName}'";

  /*
    Deduplicate `{ variant; usedSets; }` entries and drop any entry
    whose statement list is a strict superset of another entry's in the
    same gate, preserving earliest index among identical statement sets.
    Keeps the boolean disjunction exact while avoiding redundant jumps
    into the same sub-chain.
  */
  dedupVariantEntries =
    entries:
    let
      unique = lib.foldl' (
        acc: entry: if lib.any (e: e.variant == entry.variant) acc then acc else acc ++ [ entry ]
      ) [ ] entries;
      isSubset = a: b: lib.all (stmt: builtins.elem stmt b) a;
      indexed = lib.imap0 (index: entry: entry // { inherit index; }) unique;
    in
    builtins.filter (
      item:
      !(lib.any (
        other:
        other.index != item.index
        && isSubset other.variant item.variant
        && (!(isSubset item.variant other.variant) || other.index < item.index)
      ) indexed)
    ) indexed;

  emptyClause = {
    clauses = [ ];
    usedSets = [ ];
  };

  fieldsFor =
    direction:
    if direction == "from" then
      {
        iface = meta.iifname;
        v4 = ip.saddr;
        v6 = ip6.saddr;
      }
    else
      {
        iface = meta.oifname;
        v4 = ip.daddr;
        v6 = ip6.daddr;
      };

  resolveMembership =
    {
      zones,
      localZone,
      family,
    }:
    let
      # foldlAttrs visits names in lexical order, keeping child dispatch
      # deterministic without a separately supplied or sorted child map.
      childrenOf = lib.foldlAttrs (
        acc: name: zone:
        let
          parent = zone.parent or null;
        in
        if parent == null then acc else acc // { ${parent} = (acc.${parent} or [ ]) ++ [ name ]; }
      ) { } zones;

      rootZoneNames =
        builtins.attrNames (lib.filterAttrs (_: zone: (zone.parent or null) == null) zones)
        ++ [ localZone ];
      ancestors = lib.mapAttrs (name: _: walkParents zones name) zones;
      ancestorsOf = name: if name == null then [ ] else ancestors.${name} or [ ];
      related = a: b: builtins.elem a (ancestorsOf b) || builtins.elem b (ancestorsOf a);

      transSetsByZone = lib.mapAttrs (name: _: genSets zones childrenOf name) zones;
      ownSetsByZone = lib.mapAttrs (name: _: genSets zones { } name) zones;

      /*
        Pick the named set carrying `zoneName`'s own elements for
        `suffix` (`iifs`, `v4`, `v6`). Reuses `<zone>_<suffix>` when
        the transitive set already equals the zone's own elements;
        otherwise names `<zone>_OWN_<suffix>`. Uppercase `_OWN_` cannot
        collide with any lowercase zone name (`[a-z][a-z0-9_-]*`).
      */
      ownSetNameFor =
        zoneName: suffix:
        let
          transName = "${zoneName}_${suffix}";
          ownSet = ownSetsByZone.${zoneName}.${transName} or null;
          transSet = transSetsByZone.${zoneName}.${transName} or null;
        in
        if ownSet == null then
          null
        else if transSet != null && ownSet.elements == transSet.elements then
          transName
        else
          "${zoneName}_OWN_${suffix}";

      candidateOwnSetsByZone = lib.mapAttrs (
        zoneName: ownZoneSets:
        lib.foldlAttrs (
          acc: transName: setDef:
          let
            suffix = lib.removePrefix "${zoneName}_" transName;
            resolvedName = ownSetNameFor zoneName suffix;
          in
          if resolvedName != transName then acc // { ${resolvedName} = setDef; } else acc
        ) { } ownZoneSets
      ) ownSetsByZone;

      overrides = lib.mapAttrs (_: zone: {
        ingress = getActiveMatchOverrides zone "ingress";
        egress = getActiveMatchOverrides zone "egress";
      }) zones;
      activeOverrides = name: side: overrides.${name}.${side};

      mkAutoClause =
        field: zoneName: suffix:
        let
          setName = ownSetNameFor zoneName suffix;
        in
        if setName == null then
          emptyClause
        else
          {
            clauses = [ (inSet field (expr.setRef setName)) ];
            usedSets = lib.optional (setName != "${zoneName}_${suffix}") setName;
          };

      ownSectionsFor =
        direction: zoneName:
        let
          fields = fieldsFor direction;
          active = activeOverrides zoneName directionToSide.${direction};
        in
        {
          iface =
            if active ? interfaces then
              {
                clauses = active.interfaces;
                usedSets = [ ];
              }
            else
              mkAutoClause fields.iface zoneName "iifs";
          v4 =
            if active ? ipv4 then
              {
                clauses = active.ipv4;
                usedSets = [ ];
              }
            else
              mkAutoClause fields.v4 zoneName "v4";
          v6 =
            if active ? ipv6 then
              {
                clauses = active.ipv6;
                usedSets = [ ];
              }
            else
              mkAutoClause fields.v6 zoneName "v6";
          extra = active.extra or [ ];
        };

      /*
        Build `{ ifaceSec; entries; }` for one zone's own sections,
        anchoring to `anchor` when the zone has no own interface match
        and the hook can match interfaces. An empty grouping zone (no
        own sections at this hook) contributes no entries, so it never
        steals its ancestor's interface match for itself.
      */
      ownVariantsOf =
        {
          anchor,
          direction,
          ifaceAvail,
          zoneName,
        }:
        let
          sec = ownSectionsFor direction zoneName;
          ifaceSec = sec.iface;
          ifaceAt =
            if ifaceAvail then (if ifaceSec.clauses != [ ] then ifaceSec else anchor) else emptyClause;
          ownAny =
            (ifaceAvail && ifaceSec.clauses != [ ])
            || sec.extra != [ ]
            || sec.v4.clauses != [ ]
            || sec.v6.clauses != [ ];
          prefix = ifaceAt.clauses ++ sec.extra;
          familyEntries =
            lib.optional (sec.v4.clauses != [ ]) {
              variant = prefix ++ sec.v4.clauses;
              usedSets = ifaceAt.usedSets ++ sec.v4.usedSets;
            }
            ++ lib.optional (sec.v6.clauses != [ ]) {
              variant = prefix ++ sec.v6.clauses;
              usedSets = ifaceAt.usedSets ++ sec.v6.usedSets;
            };
          entries =
            if !ownAny then
              [ ]
            else if familyEntries != [ ] then
              familyEntries
            else
              [
                {
                  variant = prefix;
                  inherit (ifaceAt) usedSets;
                }
              ];
        in
        {
          inherit entries ifaceSec;
        };

      /*
        When `zoneName`'s existing transitive sets (`_iifs`, `_v4`,
        `_v6`) express the exact disjunction of its subtree's anchored
        memberships, return those compact entries directly so common
        configs compile unchanged without `_OWN_` sets. Returns `null`
        whenever per-member expansion is required.
      */
      exactTransitiveGate =
        {
          anchor,
          direction,
          ifaceAvail,
          zoneName,
        }:
        let
          side = directionToSide.${direction};
          fields = fieldsFor direction;
          descendants = descendantsOf childrenOf zoneName;
          subtree = [ zoneName ] ++ descendants;
          noOverrides = lib.all (u: activeOverrides u side == { }) subtree;
          transSets = transSetsByZone.${zoneName};
          hasIfaces = u: (zones.${u}.interfaces or [ ]) != [ ];
          hasCidrs = u: (zones.${u}.cidrs or [ ]) != [ ];

          # Case 1: every interface-bearing member has no CIDRs, and
          # every CIDR-only member sits under an interface-bearing
          # ancestor inside this subtree (so that ancestor subsumes it).
          isPureInterfaceSubtree =
            ifaceAvail
            && transSets ? "${zoneName}_iifs"
            && lib.all (
              u:
              if hasIfaces u then
                !(hasCidrs u)
              else if hasCidrs u then
                lib.any (a: builtins.elem a subtree && hasIfaces a) (ancestorsOf u)
              else
                true
            ) subtree;

          # Case 2: interfaces are either unavailable at this hook or
          # absent throughout the subtree, so every active member shares
          # `anchor` and contributes only CIDRs.
          isPureAddressSubtree = !ifaceAvail || lib.all (u: !(hasIfaces u)) subtree;

          # Case 3: `zoneName` has both own interfaces and own CIDRs,
          # and no descendant declares interfaces, so every member
          # shares `@<zoneName>_iifs` and contributes only CIDRs.
          isAnchoredAddressSubtree =
            ifaceAvail && hasIfaces zoneName && hasCidrs zoneName && lib.all (d: !(hasIfaces d)) descendants;
        in
        if !noOverrides then
          null
        else if isPureInterfaceSubtree then
          [
            {
              variant = [ (inSet fields.iface (expr.setRef "${zoneName}_iifs")) ];
              usedSets = [ ];
            }
          ]
        else if isPureAddressSubtree then
          let
            effectiveAnchor = if ifaceAvail then anchor else emptyClause;
            v4Entry = lib.optional (transSets ? "${zoneName}_v4") {
              variant = effectiveAnchor.clauses ++ [ (inSet fields.v4 (expr.setRef "${zoneName}_v4")) ];
              inherit (effectiveAnchor) usedSets;
            };
            v6Entry = lib.optional (transSets ? "${zoneName}_v6") {
              variant = effectiveAnchor.clauses ++ [ (inSet fields.v6 (expr.setRef "${zoneName}_v6")) ];
              inherit (effectiveAnchor) usedSets;
            };
          in
          v4Entry ++ v6Entry
        else if isAnchoredAddressSubtree then
          let
            ifaceClause = inSet fields.iface (expr.setRef "${zoneName}_iifs");
            v4Entry = lib.optional (transSets ? "${zoneName}_v4") {
              variant = [
                ifaceClause
                (inSet fields.v4 (expr.setRef "${zoneName}_v4"))
              ];
              usedSets = [ ];
            };
            v6Entry = lib.optional (transSets ? "${zoneName}_v6") {
              variant = [
                ifaceClause
                (inSet fields.v6 (expr.setRef "${zoneName}_v6"))
              ];
              usedSets = [ ];
            };
          in
          v4Entry ++ v6Entry
        else
          null;

      /*
        Resolve one declared zone's gate for `(direction, ifaceAvail)`.
        On the from side, an interface-less zone anchors to its nearest
        strict ancestor with an own interface match; the to side stays
        unanchored above `zoneName`, anchoring only descendants within
        `zoneName`'s subtree.
      */
      resolveZoneGate =
        {
          direction,
          ifaceAvail,
          zoneName,
        }:
        let
          initialAnchor =
            if direction != "from" then
              emptyClause
            else
              lib.findFirst (sec: sec.clauses != [ ]) emptyClause (
                map (a: (ownSectionsFor direction a).iface) (ancestorsOf zoneName)
              );

          go =
            visited: current: anchor:
            let
              exact = exactTransitiveGate {
                inherit anchor direction ifaceAvail;
                zoneName = current;
              };
            in
            if exact != null then
              exact
            else
              let
                own = ownVariantsOf {
                  inherit anchor direction ifaceAvail;
                  zoneName = current;
                };
                nextAnchor = if own.ifaceSec.clauses != [ ] then own.ifaceSec else anchor;
                direct = builtins.filter (c: !(builtins.elem c visited)) (childrenOf.${current} or [ ]);
                visited' = visited ++ direct;
              in
              own.entries ++ lib.concatMap (child: go visited' child nextAnchor) direct;

          kept = dedupVariantEntries (go [ zoneName ] zoneName initialAnchor);
        in
        {
          variants = map (entry: entry.variant) kept;
          usedSets = lib.unique (lib.concatMap (entry: entry.usedSets) kept);
        };

      # Precompute every declared zone's gate across the four
      # (direction × interface-availability) contexts so `sets` emits
      # only referenced `_OWN_` sets and `directionVariants` is O(1).
      gatesByContext = lib.genAttrs [ "from" "to" ] (
        direction:
        lib.genAttrs [ "withIface" "noIface" ] (
          mode:
          let
            ifaceAvail = mode == "withIface";
          in
          lib.mapAttrs (
            zoneName: _:
            resolveZoneGate {
              inherit direction ifaceAvail zoneName;
            }
          ) zones
        )
      );

      usedOwnSetNames = lib.unique (
        lib.concatMap
          (
            direction:
            lib.concatMap
              (
                mode: lib.concatMap (gate: gate.usedSets) (builtins.attrValues gatesByContext.${direction}.${mode})
              )
              [
                "withIface"
                "noIface"
              ]
          )
          [
            "from"
            "to"
          ]
      );

      setsByZone = lib.mapAttrs (
        zoneName: transSets:
        transSets
        // lib.filterAttrs (
          setName: _: builtins.elem setName usedOwnSetNames
        ) candidateOwnSetsByZone.${zoneName}
      ) transSetsByZone;

      sets = lib.foldlAttrs (
        acc: _: value:
        acc // value
      ) { } setsByZone;
      setOwners = lib.foldlAttrs (
        acc: name: value:
        acc // lib.mapAttrs (_: _: name) value
      ) { } setsByZone;

      # Validation asks about own declarations, not the transitive
      # sets. This preserves rejection of direct grouping-zone refs.
      hasOwnMatch =
        name: side:
        let
          zone = zones.${name};
        in
        activeOverrides name side != { } || (zone.interfaces or [ ]) != [ ] || (zone.cidrs or [ ]) != [ ];

      reachableAt =
        name:
        { hook, direction }:
        let
          zone = zones.${name};
          active = activeOverrides name directionToSide.${direction};
        in
        (zone.cidrs or [ ]) != [ ]
        || active ? ipv4
        || active ? ipv6
        || active ? extra
        || (interfaceAvailable hook direction && (active ? interfaces || (zone.interfaces or [ ]) != [ ]));

      directionVariants =
        {
          zoneName,
          hook,
          direction,
        }:
        if zoneName == null || zoneName == localZone then
          specialDirectionVariants {
            inherit
              direction
              family
              hook
              localZone
              zoneName
              ;
          }
        else
          let
            mode = if interfaceAvailable hook direction then "withIface" else "noIface";
          in
          gatesByContext.${direction}.${mode}.${zoneName}.variants;

      # This warning model uses raw fields only, ignoring overrides.
      # Parenting signals an intentional refinement. Ancestor axes
      # describe the from-side path; to-side shadowing and same-parent
      # sibling shadowing remain accepted residuals of the warning.
      # Grouping zones have no own axis and stay unclassified, avoiding
      # duplicate warnings for gates already audited at an ancestor.
      axisClass = lib.mapAttrs (
        name: zone:
        let
          anchored = (zone.interfaces or [ ]) != [ ] || (zone.cidrs or [ ]) != [ ];
          path = map (n: zones.${n}) ([ name ] ++ ancestorsOf name);
          hasInterfaces = lib.any (z: (z.interfaces or [ ]) != [ ]) path;
          hasCidrs = lib.any (z: (z.cidrs or [ ]) != [ ]) path;
        in
        if !anchored || hasInterfaces == hasCidrs then
          null
        else if hasInterfaces then
          "interface"
        else
          "cidr"
      ) zones;
      zoneNames = builtins.attrNames zones;
      crossAxisPairs = lib.concatLists (
        lib.imap0 (
          i: a:
          lib.concatMap (
            b:
            lib.optional (
              axisClass.${a} != null
              && axisClass.${b} != null
              && axisClass.${a} != axisClass.${b}
              && !(related a b)
            ) { inherit a b; }
          ) (lib.drop (i + 1) zoneNames)
        ) zoneNames
      );
    in
    {
      inherit
        activeOverrides
        ancestorsOf
        childrenOf
        crossAxisPairs
        directionVariants
        hasOwnMatch
        reachableAt
        related
        rootZoneNames
        setOwners
        sets
        ;
    };
in
{
  inherit directionToSide localCellMatchable resolveMembership;
}

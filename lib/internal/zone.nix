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
                           validation and dispatch order;
    activeOverrides      — contributing sections for reference checks;
    hasOwnMatch          — whether a declared zone can be referenced
                           on a side (descendants deliberately excluded);
    reachableAt          — own matchability at a hook and direction;
    directionVariants    — DSL-built dispatch clauses: each zone's own
                           sections ANDed together, ORed recursively
                           with each descendant's effective membership,
                           with interface-less descendants anchored to
                           their nearest ancestor's own interface match
                           unless the caller opts out (droutes);
    crossAxisPairs       — unrelated, anchored zones split across the
                           effective interface/address axes.

  Own declarations, descendant membership and ancestor gates retain
  separate meanings. Empty grouping zones can dispatch to descendants
  but cannot be referenced directly without an own match.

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

  /*
    The CIDRs of several zones, parsed and split by family.
    `libnet.cidr.summarize` canonicalises them (network bits masked)
    and applies the full set-coalescing algebra — exact duplicates,
    subset overlaps (a descendant CIDR contained in an ancestor), and
    sibling fusion (two adjacent same-prefix blocks → one supernet).
    Doing this at compile time means a rendered set equals the live
    kernel state — no `auto-merge` post-processing needed.
  */
  summarizedCidrs =
    contributing:
    let
      summarized = libnet.cidr.summarize (
        map libnet.cidr.parse (lib.concatMap (zone: zone.cidrs or [ ]) contributing)
      );
    in
    {
      ipv4 = builtins.filter libnet.cidr.isIpv4 summarized;
      ipv6 = builtins.filter libnet.cidr.isIpv6 summarized;
    };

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

      cidrs = summarizedCidrs contributing;
    in
    lib.optionalAttrs (allInterfaces != [ ]) {
      "${name}_iifs" = {
        type = "ifname";
        elements = allInterfaces;
      };
    }
    // lib.optionalAttrs (cidrs.ipv4 != [ ]) {
      "${name}_v4" = {
        type = "ipv4_addr";
        flags = [ "interval" ];
        elements = map (cidrToPrefix true) cidrs.ipv4;
      };
    }
    // lib.optionalAttrs (cidrs.ipv6 != [ ]) {
      "${name}_v6" = {
        type = "ipv6_addr";
        flags = [ "interval" ];
        elements = map (cidrToPrefix false) cidrs.ipv6;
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
      zoneName,
    }:
    if zoneName == null then
      [ [ ] ]
    else
      let
        match = localZoneMatch family hook direction;
      in
      lib.optional (match != null) match;

  /*
    Drop every gate entry that only narrows another one: for each match
    of the other entry, it has the same match, or one on a generated set
    whose interfaces or CIDRs lie within the other's. Of entries that
    match the same packets, keep the first. The gate still matches the
    same packets, and fewer of them enter the sub-chain twice, which
    would count twice against its counters and limits.
  */
  dropNarrowerEntries =
    entries:
    let
      isWithin =
        section: element: other:
        if section == "interfaces" then element == other else libnet.cidr.isSubnetOf element other;
      covers =
        other: clause:
        other.elements != [ ]
        && clause.elements != [ ]
        && other.section == clause.section
        && lib.all (element: lib.any (isWithin clause.section element) other.elements) clause.elements;
      narrows =
        item: other:
        lib.all (
          clause:
          lib.all (statement: builtins.elem statement item.variant) clause.statements
          || lib.any (covers clause) item.clauses
        ) other.clauses;
      indexed = lib.imap0 (index: entry: entry // { inherit index; }) entries;
    in
    # Last entry first, each against the entries still kept, so an entry
    # only goes while one that covers it stays.
    lib.foldl' (
      kept: item:
      let
        others = builtins.filter (other: other.index != item.index) kept;
      in
      if lib.any (narrows item) others then others else kept
    ) indexed (lib.reverseList indexed);

  /*
    A clause is the match of one section: its statements and, when they
    match a generated set, that set's name and elements (interface names
    or parsed CIDRs). An override has no known elements.
  */
  emptyClause = {
    section = null;
    statements = [ ];
    usedSets = [ ];
    elements = [ ];
  };

  overrideClause = section: statements: emptyClause // { inherit section statements; };

  # The gate entry that matches all of `clauses`.
  entryFor = clauses: {
    inherit clauses;
    variant = lib.concatMap (clause: clause.statements) clauses;
    usedSets = lib.concatMap (clause: clause.usedSets) clauses;
  };

  # One gate entry per non-empty family clause, each behind `prefix`, a
  # list of clauses.
  familyEntries =
    prefix: families:
    map (family: entryFor (prefix ++ [ family ])) (
      builtins.filter (family: family.statements != [ ]) families
    );

  fieldsFor =
    direction:
    if direction == "from" then
      {
        interfaces = meta.iifname;
        ipv4 = ip.saddr;
        ipv6 = ip6.saddr;
      }
    else
      {
        interfaces = meta.oifname;
        ipv4 = ip.daddr;
        ipv6 = ip6.daddr;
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

      transitiveSetsByZone = lib.mapAttrs (name: _: genSets zones childrenOf name) zones;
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
          transitiveName = "${zoneName}_${suffix}";
          ownSet = ownSetsByZone.${zoneName}.${transitiveName} or null;
          transitiveSet = transitiveSetsByZone.${zoneName}.${transitiveName};
        in
        if ownSet == null then
          null
        else if ownSet.elements == transitiveSet.elements then
          transitiveName
        else
          "${zoneName}_OWN_${suffix}";

      candidateOwnSetsByZone = lib.mapAttrs (
        zoneName: ownZoneSets:
        lib.foldlAttrs (
          acc: transitiveName: setDef:
          let
            suffix = lib.removePrefix "${zoneName}_" transitiveName;
            resolvedName = ownSetNameFor zoneName suffix;
          in
          if resolvedName != transitiveName then acc // { ${resolvedName} = setDef; } else acc
        ) { } ownZoneSets
      ) ownSetsByZone;

      overrides = lib.mapAttrs (_: zone: {
        ingress = getActiveMatchOverrides zone "ingress";
        egress = getActiveMatchOverrides zone "egress";
      }) zones;
      activeOverrides = name: side: overrides.${name}.${side};

      # The zone's own clause for one section: the active override, else
      # a match on the zone's own elements.
      ownSectionsFor =
        direction: zoneName:
        let
          fields = fieldsFor direction;
          active = activeOverrides zoneName directionToSide.${direction};
          ownElements = summarizedCidrs [ zones.${zoneName} ] // {
            interfaces = zones.${zoneName}.interfaces or [ ];
          };
          sectionFor =
            section: suffix:
            let
              setName = ownSetNameFor zoneName suffix;
            in
            if active ? ${section} then
              overrideClause section active.${section}
            else if setName == null then
              emptyClause
            else
              {
                inherit section;
                statements = [ (inSet fields.${section} (expr.setRef setName)) ];
                usedSets = [ setName ];
                elements = ownElements.${section};
              };
        in
        {
          interfaces = sectionFor "interfaces" "iifs";
          ipv4 = sectionFor "ipv4" "v4";
          ipv6 = sectionFor "ipv6" "v6";
          extra = overrideClause "extra" (active.extra or [ ]);
        };

      /*
        Gate entries for one zone's own sections. A zone without an own
        interface match takes `anchor` where the hook can match
        interfaces. An empty grouping zone contributes no entry, so it
        never claims its ancestor's interface match for itself.
      */
      ownEntriesOf =
        {
          anchor,
          interfaceIsAvailable,
          sections,
        }:
        let
          ownInterfaces = if interfaceIsAvailable then sections.interfaces else emptyClause;
          interfaces =
            if !interfaceIsAvailable then
              emptyClause
            else if ownInterfaces.statements != [ ] then
              ownInterfaces
            else
              anchor;
          prefix = [
            interfaces
            sections.extra
          ];
          families = familyEntries prefix [
            sections.ipv4
            sections.ipv6
          ];
        in
        if families != [ ] then
          families
        else if ownInterfaces.statements != [ ] || sections.extra.statements != [ ] then
          [ (entryFor prefix) ]
        else
          [ ];

      /*
        Gate entries built from `zoneName`'s transitive sets, or `null`
        when those sets cannot express its subtree exactly and each
        member needs its own entry.
      */
      exactTransitiveGate =
        {
          anchor,
          direction,
          interfaceIsAvailable,
          zoneName,
        }:
        let
          side = directionToSide.${direction};
          fields = fieldsFor direction;
          descendants = descendantsOf childrenOf zoneName;
          subtree = [ zoneName ] ++ descendants;
          subtreeZones = map (member: zones.${member}) subtree;
          subtreeElements = summarizedCidrs subtreeZones // {
            interfaces = lib.concatMap (zone: zone.interfaces or [ ]) subtreeZones;
          };
          noOverrides = lib.all (member: activeOverrides member side == { }) subtree;
          hasInterfaces = member: (zones.${member}.interfaces or [ ]) != [ ];
          hasCidrs = member: (zones.${member}.cidrs or [ ]) != [ ];

          transitiveClause =
            section: suffix:
            let
              setName = "${zoneName}_${suffix}";
            in
            if transitiveSetsByZone.${zoneName} ? ${setName} then
              {
                inherit section;
                statements = [ (inSet fields.${section} (expr.setRef setName)) ];
                usedSets = [ setName ];
                elements = subtreeElements.${section};
              }
            else
              emptyClause;
          interfaces = transitiveClause "interfaces" "iifs";
          families = [
            (transitiveClause "ipv4" "v4")
            (transitiveClause "ipv6" "v6")
          ];

          # Every interface-bearing member has no CIDRs, and every
          # CIDR-only member sits under an interface-bearing ancestor
          # inside this subtree, so that ancestor covers it.
          isInterfaceSubtree =
            interfaceIsAvailable
            && interfaces.statements != [ ]
            && lib.all (
              member:
              if hasInterfaces member then
                !(hasCidrs member)
              else
                !(hasCidrs member)
                || lib.any (ancestor: builtins.elem ancestor subtree && hasInterfaces ancestor) (ancestorsOf member)
            ) subtree;

          # No member can match interfaces at this hook, so all of them
          # share `anchor` and differ only in CIDRs.
          isAddressSubtree = !interfaceIsAvailable || !(lib.any hasInterfaces subtree);

          # Only `zoneName` has interfaces, so all members share them
          # and differ only in CIDRs.
          isAnchoredAddressSubtree =
            hasInterfaces zoneName && hasCidrs zoneName && !(lib.any hasInterfaces descendants);
        in
        if !noOverrides then
          null
        else if isInterfaceSubtree then
          [ (entryFor [ interfaces ]) ]
        else if isAddressSubtree then
          familyEntries [ (if interfaceIsAvailable then anchor else emptyClause) ] families
        else if isAnchoredAddressSubtree then
          familyEntries [ interfaces ] families
        else
          null;

      # Resolve one declared zone's gate. With `inheritInterfaces`, a
      # zone without an interface match anchors to its nearest strict
      # ancestor that has one.
      resolveZoneGate =
        {
          direction,
          inheritInterfaces,
          interfaceIsAvailable,
          zoneName,
        }:
        let
          ancestorInterfaces = map (ancestor: (ownSectionsFor direction ancestor).interfaces) (
            lib.optionals inheritInterfaces (ancestorsOf zoneName)
          );
          initialAnchor = lib.findFirst (section: section.statements != [ ]) emptyClause ancestorInterfaces;

          entriesOf =
            visited: anchor: current:
            let
              exact = exactTransitiveGate {
                inherit anchor direction interfaceIsAvailable;
                zoneName = current;
              };
              sections = ownSectionsFor direction current;
              childAnchor = if sections.interfaces.statements != [ ] then sections.interfaces else anchor;
              children = builtins.filter (child: !(builtins.elem child visited)) (childrenOf.${current} or [ ]);
            in
            if exact != null then
              exact
            else
              ownEntriesOf { inherit anchor interfaceIsAvailable sections; }
              ++ lib.concatMap (entriesOf (visited ++ children) childAnchor) children;

          entries = dropNarrowerEntries (entriesOf [ zoneName ] initialAnchor zoneName);
        in
        {
          variants = map (entry: entry.variant) entries;
          usedSets = lib.concatMap (entry: entry.usedSets) entries;
        };

      # Every declared zone's gate per direction, for hooks that can
      # match the direction's interface field, with and without the
      # ancestors' interface match, and for hooks that cannot.
      # Resolved up front so `sets` can include the own-only sets the
      # gates use.
      gatesByDirection = lib.genAttrs [ "from" "to" ] (
        direction:
        let
          gatesFor =
            { inheritInterfaces, interfaceIsAvailable }:
            lib.mapAttrs (
              zoneName: _:
              resolveZoneGate {
                inherit
                  direction
                  inheritInterfaces
                  interfaceIsAvailable
                  zoneName
                  ;
              }
            ) zones;
        in
        {
          withInterfaces = gatesFor {
            inheritInterfaces = true;
            interfaceIsAvailable = true;
          };
          withOwnInterfaces = gatesFor {
            inheritInterfaces = false;
            interfaceIsAvailable = true;
          };
          withoutInterfaces = gatesFor {
            inheritInterfaces = false;
            interfaceIsAvailable = false;
          };
        }
      );

      usedSetNames = lib.concatMap (
        gates:
        lib.concatMap (gate: gate.usedSets) (lib.concatMap builtins.attrValues (builtins.attrValues gates))
      ) (builtins.attrValues gatesByDirection);

      setsByZone = lib.mapAttrs (
        zoneName: transitiveSets:
        transitiveSets
        // lib.filterAttrs (
          setName: _: builtins.elem setName usedSetNames
        ) candidateOwnSetsByZone.${zoneName}
      ) transitiveSetsByZone;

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

      /*
        The match clauses of one zone at a hook, one per OR branch. Pass
        `inheritInterfaces = false` where the interface the hook sees is
        not the one the packet ends up using, so that a zone without an
        interface match does not take its ancestor's.
      */
      directionVariants =
        {
          zoneName,
          hook,
          direction,
          inheritInterfaces ? true,
        }:
        if zoneName == null || zoneName == localZone then
          specialDirectionVariants {
            inherit
              direction
              family
              hook
              zoneName
              ;
          }
        else
          let
            gates = gatesByDirection.${direction};
            gatesAtHook =
              if !interfaceAvailable hook direction then
                gates.withoutInterfaces
              else if inheritInterfaces then
                gates.withInterfaces
              else
                gates.withOwnInterfaces;
          in
          gatesAtHook.${zoneName}.variants;

      # This warning model uses raw fields only, ignoring overrides.
      # Parenting signals an intentional refinement. A zone's axes
      # include its ancestors', whose interface match anchors it on
      # both sides. Same-parent sibling shadowing remains an accepted
      # residual of the warning.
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

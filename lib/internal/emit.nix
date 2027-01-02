/*
  internal/emit — Phase 3 of the compile pipeline.

  Builds nftables base chains, per-pair sub-chains and table output
  with nftypes DSL builders. Zone semantics come from the resolved
  `ctx.zoneMembership` value produced in Phase 1. Emit supplies only
  the hook, direction and zone name when requesting match variants.

  Renders the dispatch trees from Phase 2 (`ctx.dispatchTrees`). The
  tree decides which sub-chains exist, which the base chain jumps to,
  and which a parent jumps to; emit only turns those decisions into
  rules. Each sub-chain emits pre-child cells, child jumps, then
  post-child cells (including policy tails). Child jumps re-check
  only the child's from-side match. Root jumps form the cartesian
  product of direction variants and drop incompatible IPv4/IPv6 pairs
  before adding the DSL jump statement.

  Pure helpers accept `zoneMembership` wherever sets, hierarchy or
  dispatch clauses are needed; callers do not coordinate raw zone
  declarations, active overrides and generated sets.
*/
{ inputs, internal }:
let
  inherit (inputs) lib nftypes;
  inherit (nftypes.dsl)
    accept
    dnat
    drop
    eq
    expr
    inSet
    jump
    masquerade
    redirect
    snat
    ;
  inherit (nftypes.dsl.fields)
    ct
    meta
    ;
  inherit (internal.compatibility) chainTypeFor priorityNameOf resolvePriority;
  inherit (internal.placement) baseChainNameOf;

  # Boilerplate rule constants (each rule = list of statements).
  statefulRules = [
    [
      (inSet ct.state [
        "established"
        "related"
      ])
      accept
    ]
    [
      (eq ct.state "invalid")
      drop
    ]
  ];

  loopbackRules = [
    [
      (eq meta.iif "lo")
      accept
    ]
  ];

  rpfilterRules = [
    [
      (eq (expr.fib {
        result = "oif";
        flags = [
          "saddr"
          "iif"
        ];
      }) 0)
      drop
    ]
  ];

  /*
    Map a policy verdict string to its DSL verdict statement.
    Policies are limited to "accept" / "drop" by `policyVerdict`
    (see `lib/types/policy.nix`); attribute access fails fast
    for any other value.
  */
  policyVerdictStmts = { inherit accept drop; };

  # Turn a `natBody` value into `snat` / `dnat` builder arguments.
  # The schema keeps nft's JSON field name `type_flags`; the DSL
  # builders spell it `typeFlags`.
  toNatArgs =
    body: builtins.removeAttrs body [ "type_flags" ] // { typeFlags = body.type_flags or null; };

  # Each NAT action tag compiles to the nftables statement it names.
  natActionStatements = {
    inherit masquerade redirect;
    dnat = body: dnat (toNatArgs body);
    snat = body: snat (toNatArgs body);
  };

  # A NAT entry's `{ match; action; }` body (ADR-0012): the match
  # statements, then the statement for the action's one tag.
  natRuleStatements =
    cell:
    let
      tag = builtins.head (builtins.attrNames cell.rule.action);
    in
    cell.rule.match ++ [ (natActionStatements.${tag} cell.rule.action.${tag}) ];

  # The statement list of one cell, keyed by the cell's group.
  # Policies carry a verdict; NAT groups a `{ match; action; }`
  # body; the other groups a statement list.
  ruleStatementsByGroup = {
    dnats = natRuleStatements;
    droutes = cell: cell.rule;
    filters = cell: cell.rule;
    policies = cell: [ policyVerdictStmts.${cell.verdict} ];
    snats = natRuleStatements;
    sroutes = cell: cell.rule;
  };

  /*
    Emit one cell's rule entry, with the statements its group's body
    compiles to. A non-null `cell.comment` wraps the statement list as
    `{ statements; comment; }` — the alternate rule-list element
    shape per nftypes' `dsl/structure/table.nix`.
  */
  mkRuleBody =
    cell:
    let
      stmts = ruleStatementsByGroup.${cell.group} cell;
    in
    if cell.comment != null then
      {
        statements = stmts;
        inherit (cell) comment;
      }
    else
      stmts;

  /*
    Build one sub-chain body. Body shape: a regular (non-base)
    chain with just a `rules` field. Rule order:

      1. preChildCells   — sorted (priority asc, name asc).
      2. child-dispatch jumps, one rule per child × from-side
         variant of the child's match.
      3. postChildCells  — sorted (priority asc, name asc;
                            policies appended last as tail rules).

    To-side is implicit: traffic inside a `__<parent>-TO-<to>`
    sub-chain already matched the to-side at the jump into it, so a
    child-dispatch jump only re-checks the from-side.
  */
  mkSubChain =
    {
      hook,
      subChain,
      subChains,
      zoneMembership,
    }:
    let
      mkChildJumps =
        childSubChainName:
        map (variant: variant ++ [ (jump childSubChainName) ]) (
          zoneMembership.directionVariants {
            inherit hook;
            direction = "from";
            zoneName = subChains.${childSubChainName}.from;
          }
        );
    in
    {
      rules =
        (map mkRuleBody subChain.preChildCells)
        ++ lib.concatMap mkChildJumps subChain.children
        ++ (map mkRuleBody subChain.postChildCells);
    };

  # Render every sub-chain of every dispatch tree, keyed by its full
  # name (see `placement.subChainNameOf` and `earlySubChainNameOf`).
  mkSubChains =
    {
      dispatchTrees,
      zoneMembership,
    }:
    lib.foldlAttrs (
      acc: _baseChainName: tree:
      acc
      // lib.mapAttrs (
        _subChainName: subChain:
        mkSubChain {
          inherit (tree) hook subChains;
          inherit subChain zoneMembership;
        }
      ) tree.subChains
    ) { } dispatchTrees;

  /*
    Classify a variant (list of match statements) by network-layer
    family: `"ip"` / `"ip6"` if any statement matches a field of that
    protocol, `null` (family-agnostic) otherwise. Fields of other
    protocols, such as `ether`, `vlan` or `tcp`, go with either family
    and do not count. Used by `mkRootJumpRules` to drop cross-family
    cartesian-product pairs that nft rejects with "conflicting network
    layer protocols specified".
  */
  variantFamily =
    variant:
    lib.findFirst (
      protocol:
      builtins.elem protocol [
        "ip"
        "ip6"
      ]
    ) null (map (statement: statement.match.left.payload.protocol or null) variant);

  /*
    Build the base-chain jumps for one dispatch tree, one per root
    sub-chain. Each root's from/to direction variants produce one
    jump per variant pair, dropping cross-family combinations (e.g.
    v4-from × v6-to) that nft refuses to compile in `inet` tables.
  */
  mkRootJumpRules =
    {
      tree,
      zoneMembership,
    }:
    let
      tagFamily = variant: {
        inherit variant;
        family = variantFamily variant;
      };

      variantsOf =
        args: map tagFamily (zoneMembership.directionVariants ({ inherit (tree) hook; } // args));

      mkJumpsForRoot =
        subChainName:
        let
          subChain = tree.subChains.${subChainName};
        in
        lib.pipe
          {
            from = variantsOf {
              direction = "from";
              zoneName = subChain.from or null;
            };
            # A droute (no `from`) runs before its mark reroutes the
            # packet, so the output interface is not the final one yet.
            to = variantsOf {
              direction = "to";
              zoneName = subChain.to or null;
              inheritInterfaces = subChain ? from;
            };
          }
          [
            lib.cartesianProduct
            (builtins.filter (
              { from, to }: from.family == null || to.family == null || from.family == to.family
            ))
            (map ({ from, to }: from.variant ++ to.variant ++ [ (jump subChainName) ]))
          ];
    in
    lib.concatMap mkJumpsForRoot tree.roots;

  mkBaseChain =
    {
      family,
      settings,
      tree,
      zoneMembership,
    }:
    let
      chainType = chainTypeFor family tree.hook tree.priority;
      priorityName = priorityNameOf family tree.priority;

      # `isFilterBaseChain` is the narrower predicate that gates
      # stateful + loopback boilerplate: chain at the canonical
      # `filter` priority specifically, not other filter-type
      # placements (`raw` for rpfilter, `security`, …). Compares
      # canonical names so bridge filter (-200) and ip filter (0)
      # both qualify.
      isFilterBaseChain = chainType == "filter" && priorityName == "filter";
      isInput = tree.hook == "input";

      statefulPrelude = lib.optionals (isFilterBaseChain && settings.stateful) statefulRules;
      loopbackPrelude = lib.optionals (isFilterBaseChain && isInput && settings.loopback) loopbackRules;

      jumpRules = mkRootJumpRules { inherit tree zoneMembership; };

      rules = statefulPrelude ++ loopbackPrelude ++ jumpRules;
    in
    {
      type = chainType;
      inherit (tree) hook;
      # `prio` is the JSON / nftypes-schema field name; internally
      # we use `priority` everywhere else.
      prio = resolvePriority family tree.priority;
      inherit rules;
    }
    // lib.optionalAttrs isFilterBaseChain {
      policy = settings.chainPolicy;
    };

  mkBaseChains =
    {
      family,
      settings,
      dispatchTrees,
      zoneMembership,
    }:
    let
      fromTrees = lib.mapAttrs (
        _baseChainName: tree:
        mkBaseChain {
          inherit
            family
            settings
            tree
            zoneMembership
            ;
        }
      ) dispatchTrees;

      # rpfilter chain lives entirely here so user overrides at
      # `(prerouting, raw)` aren't silently mutated. Synthesized
      # only when the user hasn't already claimed the slot —
      # Phase 1's `rpfilterChainSuppressed` warning fires when both
      # are set so the user knows their override took precedence.
      # The key is built via `baseChainNameOf` (same helper Phase 2
      # uses) so int and symbol priority forms collapse to the same
      # key regardless of which form the user wrote.
      rpfilterBaseChainName = baseChainNameOf family {
        hook = "prerouting";
        priority = "raw";
      };
      needsRpfilter = settings.rpfilter && !(fromTrees ? ${rpfilterBaseChainName});
      synthesizedRpfilterChain = {
        type = "filter";
        hook = "prerouting";
        prio = resolvePriority family "raw";
        rules = rpfilterRules;
      };
      rpfilterAddition = lib.optionalAttrs needsRpfilter {
        ${rpfilterBaseChainName} = synthesizedRpfilterChain;
      };
    in
    fromTrees // rpfilterAddition;

  assembleTable =
    {
      family,
      name,
      body,
    }:
    nftypes.dsl.table family name body;

  emitBaseChains =
    { table, ctx }:
    {
      inherit table;
      ctx = ctx // {
        baseChains = mkBaseChains {
          inherit (table) family settings;
          inherit (ctx) dispatchTrees zoneMembership;
        };
      };
    };

  emitSubChains =
    { table, ctx }:
    {
      inherit table;
      ctx = ctx // {
        subChains = mkSubChains {
          inherit (ctx) dispatchTrees zoneMembership;
        };
      };
    };

  # DSL names of the object fields whose JSON names `nftypes.dsl.table`
  # rejects, by object kind. The object options reuse nftypes' schema
  # bodies, so they keep the JSON names.
  dslObjectFieldNames =
    let
      setFieldNames = {
        elem = "elements";
        stmt = "statements";
        gc-interval = "gcInterval";
        auto-merge = "autoMerge";
      };
    in
    {
      sets = setFieldNames;
      maps = setFieldNames // {
        map = "dataType";
      };
      limits = {
        rate_unit = "rateUnit";
        burst_unit = "burstUnit";
      };
    };

  /*
    `table.objects.<kind>.<name>` maps to `body.<kind>.<name>` in the
    assembled `nftypes.dsl.table` value, with each field renamed per
    `dslObjectFieldNames`. The type layer's `asUserBody` (in
    `lib/types/table.nix`) has already stripped `family` / `name` /
    `table` / `handle`; the nftypes renderer fills them back in from
    the parent table.
  */
  emitUserObjects =
    { table, ctx }:
    {
      inherit table;
      ctx = ctx // {
        userObjects = lib.mapAttrs (
          kind:
          lib.mapAttrs (
            _: lib.mapAttrs' (field: lib.nameValuePair (dslObjectFieldNames.${kind}.${field} or field))
          )
        ) table.objects;
      };
    };

  assembleOutput =
    { table, ctx }:
    let
      # Base chains and sub-chains share the body's `chains` field;
      # keys won't collide because base chains use the bare
      # `<chain-key>` and sub-chains use `<chain-key>__<sub-key>`.
      allChains = ctx.baseChains // ctx.subChains;

      # User-defined sets merge with the auto-generated zone sets
      # under one `body.sets` field. Phase 1 rejects collisions
      # upstream with a `setNameCollision` diagnostic, so this
      # merge is always safe — `//` semantics don't matter.
      allSets = ctx.zoneMembership.sets // (ctx.userObjects.sets or { });

      # Other user-object kinds pass through as their own body
      # field. Empty kinds are skipped so the output stays clean.
      otherUserObjectKinds = lib.filterAttrs (_: v: v != { }) (removeAttrs ctx.userObjects [ "sets" ]);

      body =
        lib.optionalAttrs (table.flags != [ ]) { inherit (table) flags; }
        // lib.optionalAttrs (table.comment != null) { inherit (table) comment; }
        // lib.optionalAttrs (allSets != { }) { sets = allSets; }
        // lib.optionalAttrs (allChains != { }) { chains = allChains; }
        // otherUserObjectKinds;
    in
    {
      inherit table;
      ctx = ctx // {
        output = assembleTable {
          inherit (table) family name;
          inherit body;
        };
      };
    };

  emitTable =
    state:
    lib.pipe state [
      emitBaseChains
      emitSubChains
      emitUserObjects
      assembleOutput
    ];
in
{
  inherit
    assembleOutput
    assembleTable
    emitBaseChains
    emitSubChains
    emitTable
    emitUserObjects
    mkBaseChain
    mkBaseChains
    mkRootJumpRules
    mkRuleBody
    mkSubChain
    mkSubChains
    ;
}

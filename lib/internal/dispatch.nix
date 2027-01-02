/*
  internal/dispatch — Phase 2 of the compile pipeline, exposed under
  `nftzones.internal.dispatch`.

  Expands each rule-group entry into concrete `(from, to)` cells via
  cartesian product, resolves entry priorities, drops wildcard-produced
  cells whose local-zone direction cannot match at the cell's hook
  (ADR-0013), and builds one dispatch tree per base chain for Phase 3
  to render:

      ctx.dispatchTrees.<baseChainName> = {
        hook; priority;
        roots = [ <sub-chain name> … ];
        subChains.<sub-chain name> = {
          from?; to?;
          preChildCells; postChildCells;
          children = [ <sub-chain name> … ];
        };
      }

  Every cell lives in exactly one sub-chain; within it, cells split
  into pre-child and post-child slots around the child-dispatch jumps
  (ADR-0008), projected down to the fields Phase 3 reads. Policies (no
  priority) trail as tail rules. From-side dispatch is hierarchical
  (ADR-0006): `roots` are the sub-chains the base chain jumps to,
  `children` the sub-chains a parent jumps to, and parents without cells
  of their own appear as transparent dispatchers with empty slots.

  The to side follows the hierarchy through the order of `roots`
  (ADR-0015): for one source, a child destination comes before its
  parent. Where a parent destination has pre-child cells that must still
  run first, they move into early sub-chains (`…-EARLY`).

  Pipeline pattern: takes `{ table; ctx }` from Phase 1 and returns
  `{ table; ctx }` with `dispatchTrees` added and `table` untouched.
*/
{ inputs, internal }:
let
  inherit (inputs) lib;
  inherit (internal.placement)
    baseChainNameOf
    chainAttrsForCell
    earlySubChainNameOf
    subChainNameOf
    ;
  inherit (internal.zone) localCellMatchable;

  entryPriorities = {
    first = 1;
    preDispatch = 50;
    postDispatch = 100;
    default = 500;
    last = 999;
  };

  resolvePriority =
    priority: if builtins.isInt priority then priority else entryPriorities.${priority};

  # Sub-chain pre/post-child-dispatch cutoff. Cells with resolved
  # priority below this fall in `preChildCells` (fire before
  # child-dispatch jumps); cells at or above fall in `postChildCells`
  # (fire after children return — parent fallback). Default (500)
  # lands in `postChildCells` naturally.
  preChildCutoff = entryPriorities.postDispatch;

  # Phase 2's table of the 6 rule groups: only policies lack an entry
  # priority and carry `verdict` instead of `rule`.
  groupSpecs = {
    filters = {
      hasPriority = true;
      bodyField = "rule";
    };
    policies = {
      hasPriority = false;
      bodyField = "verdict";
    };
    snats = {
      hasPriority = true;
      bodyField = "rule";
    };
    dnats = {
      hasPriority = true;
      bodyField = "rule";
    };
    sroutes = {
      hasPriority = true;
      bodyField = "rule";
    };
    droutes = {
      hasPriority = true;
      bodyField = "rule";
    };
  };

  /*
    Fan one entry out into cells via cartesian product over whichever
    directions (`from` / `to`) the entry carries. `null` defaults
    distinguish "direction absent on the entry" from "direction present
    but empty" (mapCartesianProduct produces no cells).
  */
  toCells =
    {
      from ? null,
      to ? null,
      ...
    }@entry:
    let
      productInput = lib.filterAttrs (_: v: v != null) { inherit from to; };
    in
    lib.mapCartesianProduct (lib.mergeAttrs entry) productInput;

  # Total-order comparator for priority-bearing cells.
  sortByPriorityNameGroup = lib.sort (
    a: b:
    if a.priority != b.priority then
      a.priority < b.priority
    else if a.name != b.name then
      a.name < b.name
    else
      a.group < b.group
  );

  # Total-order comparator for policy tail cells (no priority).
  sortByNameGroup = lib.sort (a: b: if a.name != b.name then a.name < b.name else a.group < b.group);

  # Strip consumed `chain`, resolved `priority`, and redundant
  # `from` / `to` so they do not leak past the Phase 2 seam.
  projectCell =
    cell:
    let
      inherit (groupSpecs.${cell.group}) bodyField;
    in
    {
      inherit (cell) comment group name;
      ${bodyField} = cell.${bodyField};
    };

  /*
    Build one sub-chain attrset from a list of cells sharing a
    sub-chain name. Partitions into pre-child / post-child slots by
    priority cutoff at 100 (policies tail `postChildCells`), sorts each
    partition deterministically, and projects each cell down to the
    Phase 3 seam shape.

    `from` / `to` are read from the head cell; a from-only and a
    to-only sub-chain for the same zone can still share a name until
    #20 is fixed in `placement.nix`.
  */
  subChainOf =
    _: cells:
    let
      firstCell = builtins.head cells;
      hasPriority = c: groupSpecs.${c.group}.hasPriority;

      preParts = lib.partition (c: hasPriority c && c.priority < preChildCutoff) cells;
      preChildCells = map projectCell (sortByPriorityNameGroup preParts.right);

      # `postChildCells`: the remainder — non-policy cells with
      # priority >= cutoff, plus policies (which have no priority).
      # Sort the priority-bearing portion, then append policies sorted
      # by `(name, group)` as tail rules.
      postRest = preParts.wrong;
      postPriorityParts = lib.partition hasPriority postRest;
      postChildCells = map projectCell (
        sortByPriorityNameGroup postPriorityParts.right ++ sortByNameGroup postPriorityParts.wrong
      );
    in
    lib.optionalAttrs (firstCell ? from) { inherit (firstCell) from; }
    // lib.optionalAttrs (firstCell ? to) { inherit (firstCell) to; }
    // {
      inherit postChildCells preChildCells;
    };

  # Whether a sub-chain or any sub-chain below it has cells in `slot`.
  leadsToCells =
    subChains: slot: name:
    subChains.${name}.${slot} != [ ]
    || lib.any (leadsToCells subChains slot) subChains.${name}.children;

  /*
    The zones of every destination tree, in name order of the root
    zones, each tree listed parents first and children first. Children
    of one zone are in name order either way.
  */
  destinationTreesOf =
    zoneMembership:
    let
      childrenOf = zone: zoneMembership.childrenOf.${zone} or [ ];
      parentsFirst = zone: [ zone ] ++ lib.concatMap parentsFirst (childrenOf zone);
      childrenFirst = zone: lib.concatMap childrenFirst (childrenOf zone) ++ [ zone ];
    in
    map (root: {
      parentsFirst = parentsFirst root;
      childrenFirst = childrenFirst root;
    }) (lib.sort lib.lessThan zoneMembership.rootZoneNames);

  /*
    The names in `names` toward each zone of `zones`, in the order of
    `zones`. At most one of `names` has a given destination.
  */
  namesToward =
    subChains: names: zones:
    let
      nameByDestination = lib.listToAttrs (map (name: lib.nameValuePair subChains.${name}.to name) names);
    in
    map (zone: nameByDestination.${zone}) (builtins.filter (zone: nameByDestination ? ${zone}) zones);

  /*
    The root sub-chains of one source whose pre-child cells need a
    sub-chain of their own: the source also has a sub-chain toward a
    descendant of the destination, which runs before the destination's
    own sub-chain but after those cells.
  */
  splitRootsOf =
    zoneMembership: subChains: names:
    let
      hasDescendantDestination =
        name:
        lib.any (
          other: builtins.elem subChains.${name}.to (zoneMembership.ancestorsOf subChains.${other}.to)
        ) names;
    in
    builtins.filter (
      name: leadsToCells subChains "preChildCells" name && hasDescendantDestination name
    ) names;

  /*
    Move the pre-child cells of `rootName` and of every sub-chain below
    it into early sub-chains, a second tree of the same shape. Each of
    the two trees keeps only the sub-chains that lead to cells, so a
    sub-chain with nothing but pre-child cells leaves just its early
    one, and every cell still lives in exactly one sub-chain.
  */
  splitSubChainTree =
    subChains: rootName:
    let
      namesBelow = name: [ name ] ++ lib.concatMap namesBelow subChains.${name}.children;
      treeNames = namesBelow rootName;

      treeWithOnly =
        {
          slot,
          otherSlot,
          nameOf,
        }:
        let
          keep = builtins.filter (leadsToCells subChains slot);
          subChainWithOnly =
            name:
            subChains.${name}
            // {
              ${otherSlot} = [ ];
              children = map nameOf (keep subChains.${name}.children);
            };
        in
        lib.pipe treeNames [
          keep
          (map (name: lib.nameValuePair (nameOf name) (subChainWithOnly name)))
          lib.listToAttrs
        ];
    in
    removeAttrs subChains treeNames
    // treeWithOnly {
      slot = "preChildCells";
      otherSlot = "postChildCells";
      nameOf = earlySubChainNameOf;
    }
    // treeWithOnly {
      slot = "postChildCells";
      otherSlot = "preChildCells";
      nameOf = lib.id;
    };

  /*
    Order a base chain's jumps by destination (ADR-0015), and split off
    the early sub-chains that order needs. `rootNames` are the root
    sub-chains in name order. Returns `{ roots; subChains; }`.

    The jumps of one source stand together by name already, and are
    ordered one destination tree after the other. Within a tree the
    early sub-chains run first, parents before children, as pre-child
    cells do on the from side. The rest follow, children before parents,
    so the rules toward a parent are fallbacks.

    Sub-chains without a `from` (droutes) only set marks, and the last
    write wins, so parents run before children. Other sub-chains can
    sort between them; droutes trade places only among themselves.
  */
  orderRoots =
    zoneMembership: subChains: rootNames:
    let
      destinationTrees = destinationTreesOf zoneMembership;

      # Prefixes keep a source zone apart from a sub-chain of that name.
      groupKeyOf =
        name:
        let
          subChain = subChains.${name};
        in
        if subChain ? from && subChain ? to then "source:${subChain.from}" else "sub-chain:${name}";
      groups = lib.pipe rootNames [
        (lib.groupBy groupKeyOf)
        (lib.mapAttrsToList (
          key: names: {
            inherit names;
            isSource = lib.hasPrefix "source:" key;
          }
        ))
        (lib.sort (a: b: builtins.head a.names < builtins.head b.names))
      ];

      splitSubChains = lib.pipe groups [
        (builtins.filter (group: group.isSource))
        (lib.concatMap (group: splitRootsOf zoneMembership subChains group.names))
        (lib.foldl' splitSubChainTree subChains)
      ];
      onlyExisting = builtins.filter (name: splitSubChains ? ${name});

      orderGroup =
        { names, isSource }:
        if isSource then
          lib.concatMap (
            tree:
            onlyExisting (map earlySubChainNameOf (namesToward subChains names tree.parentsFirst))
            ++ onlyExisting (namesToward subChains names tree.childrenFirst)
          ) destinationTrees
        else
          names;

      # Maps the droute that holds a place by name to the one that
      # takes it.
      drouteNames = builtins.filter (name: !(subChains.${name} ? from)) rootNames;
      drouteAtPlaceOf = lib.listToAttrs (
        lib.zipListsWith lib.nameValuePair drouteNames (
          lib.concatMap (tree: namesToward subChains drouteNames tree.parentsFirst) destinationTrees
        )
      );
    in
    {
      roots = map (name: drouteAtPlaceOf.${name} or name) (lib.concatMap orderGroup groups);
      subChains = splitSubChains;
    };

  /*
    Build one base chain's dispatch tree from its chain placement and
    the cells placed in it. Partitions cells per `(from, to)`
    sub-chain, keyed by the sub-chain name Phase 3 emits, then
    `subChainOf` splits slots, sorts, and projects cells.
  */
  dispatchTreeOf =
    zoneMembership: baseChainName: chainAttrs: cells:
    let
      cellSubChains = lib.mapAttrs subChainOf (lib.groupBy (subChainNameOf baseChainName) cells);

      /*
        Only root zones jump from the base chain, so every ancestor
        of a cell-bearing sub-chain needs a sub-chain to dispatch
        through, even without cells of its own. Cell-bearing
        sub-chains win over these transparent dispatchers.
      */
      mkTransparentDispatcher =
        ancestor: toZone:
        lib.optionalAttrs (toZone != null) { to = toZone; }
        // {
          from = ancestor;
          preChildCells = [ ];
          postChildCells = [ ];
        };

      transparentDispatchersAbove =
        subChain:
        let
          toZone = subChain.to or null;
        in
        lib.listToAttrs (
          map (
            ancestor:
            lib.nameValuePair (subChainNameOf baseChainName {
              from = ancestor;
              to = toZone;
            }) (mkTransparentDispatcher ancestor toZone)
          ) (zoneMembership.ancestorsOf (subChain.from or null))
        );

      transparentDispatchers = lib.foldlAttrs (
        acc: _: subChain:
        acc // transparentDispatchersAbove subChain
      ) { } cellSubChains;

      slottedSubChains = transparentDispatchers // cellSubChains;

      # A child-dispatch jump keeps the parent's to-zone, so it
      # targets a child only where that child's subtree has a
      # sub-chain for the same to-zone.
      childrenFor =
        subChain:
        lib.pipe (zoneMembership.childrenOf.${subChain.from} or [ ]) [
          (map (
            child:
            subChainNameOf baseChainName {
              from = child;
              to = subChain.to or null;
            }
          ))
          (builtins.filter (name: slottedSubChains ? ${name}))
        ];

      subChains = lib.mapAttrs (
        _: subChain: subChain // { children = lib.optionals (subChain ? from) (childrenFor subChain); }
      ) slottedSubChains;

      # Sub-chains without a `from` dispatch straight from the base
      # chain.
      isRoot = subChain: !(subChain ? from) || builtins.elem subChain.from zoneMembership.rootZoneNames;
      rootNames = builtins.filter (name: isRoot subChains.${name}) (builtins.attrNames subChains);
    in
    chainAttrs // orderRoots zoneMembership subChains rootNames;

  /*
    Run Phase 2 for the compile pipeline: expand entries into cells,
    resolve priorities, drop unmatchable wildcard local-zone cells
    (ADR-0013), place each surviving cell once, group by base chain,
    and build `ctx.dispatchTrees`. Keeps `table` untouched.
  */
  dispatchTable =
    { table, ctx }:
    let
      inherit (table) family;
      inherit (table.settings) localZone;

      placedCellsForEntry =
        groupName: spec: entryName: entry:
        let
          base =
            entry
            // ctx.expandedGroups.${groupName}.${entryName}
            // {
              group = groupName;
              name = entryName;
            }
            // lib.optionalAttrs spec.hasPriority {
              priority = resolvePriority entry.priority;
            };
          placed = map (cell: {
            attrs = chainAttrsForCell groupName localZone cell;
            inherit cell;
          }) (toCells base);
        in
        builtins.filter (item: localCellMatchable family localZone item.attrs.hook item.cell) placed;

      placedCellsForGroup =
        groupName: spec:
        lib.concatLists (lib.mapAttrsToList (placedCellsForEntry groupName spec) table.${groupName});

      groupedByChain = lib.pipe groupSpecs [
        (lib.mapAttrsToList placedCellsForGroup)
        lib.concatLists
        (lib.groupBy (item: baseChainNameOf family item.attrs))
      ];

      dispatchTrees = lib.mapAttrs (
        baseChainName: items:
        dispatchTreeOf ctx.zoneMembership baseChainName (builtins.head items).attrs (
          map (item: item.cell) items
        )
      ) groupedByChain;
    in
    {
      inherit table;
      ctx = ctx // {
        inherit dispatchTrees;
      };
    };
in
{
  inherit dispatchTable;
}

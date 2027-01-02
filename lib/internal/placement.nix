/*
  internal/placement — exposes chain-placement helpers under
  `nftzones.internal.placement`.

  Owns override precedence, per-group defaults, local-zone hook
  selection, and canonical chain naming. Phase 1 validates entry
  placements here; Phase 2 places each expanded cell here.

  Exported:
    - `chainAttrsForEntry`      — `group → localZone → entry →
                                  [{ hook; priority; }]`. Validation
                                  candidates from wildcard-expanded,
                                  deduplicated direction lists;
                                  never builds the cell cartesian.
    - `chainAttrsForCell`       — `group → localZone → cell →
                                  { hook; priority; }`. One concrete
                                  cell's placement. Both functions
                                  prefer `chain` overrides, then
                                  local-zone hooks for filters /
                                  policies, then group defaults.
    - `baseChainNameOf`         — `family → { hook; priority; } →
                                  "<hook>-at-<priority>"`. The
                                  dispatch-tree key and
                                  base-chain-name format. Priority is canonicalized
                                  via `compatibility.priorityNameOf` so
                                  int and symbol forms of the same
                                  value collapse to one key.
    - `subChainNameOf`          — `baseChainName → { from?; to?;
                                  ... } → "<base>__<from>-TO-<to>"`
                                  / `"<base>__<from>"` /
                                  `"<base>__<to>"`. The one
                                  sub-chain naming function;
                                  accepts cell-shaped attrsets
                                  (extra fields ignored).
    - `earlySubChainNameOf`     — `subChainName →
                                  "<subChainName>-EARLY"`. The
                                  sub-chain that holds the pre-child
                                  cells split off `subChainName`.

  Wired into the surface from `lib/internal/default.nix` as a
  layer-0 leaf that depends only on `compatibility`.
*/
{ inputs, internal }:
let
  inherit (inputs) lib nftypes;
  inherit (internal.compatibility) priorityInts priorityNameOf;

  hookNames = lib.genAttrs nftypes.enums.hook lib.id;
  priorityNames = lib.genAttrs (builtins.attrNames (priorityInts "inet")) lib.id;

  defaultGroupChainAttrs = {
    snats = {
      hook = hookNames.postrouting;
      priority = priorityNames.srcnat;
    };
    dnats = {
      hook = hookNames.prerouting;
      priority = priorityNames.dstnat;
    };
    sroutes = {
      hook = hookNames.prerouting;
      priority = priorityNames.mangle;
    };
    droutes = {
      hook = hookNames.output;
      priority = priorityNames.mangle;
    };
  };

  filterChainPriority = priorityNames.filter;

  filterChainHook =
    localZone: cell:
    if cell ? to && cell.to == localZone then
      hookNames.input
    else if cell ? from && cell.from == localZone then
      hookNames.output
    else
      hookNames.forward;

  # Both entry analysis and cell dispatch use this precedence.
  # Keep filter hooks lazy: overrides and fixed group defaults
  # do not need to inspect the entry's directions.
  selectChainAttrs =
    group: entry: filterHooks:
    if (entry.chain or null) != null then
      [ { inherit (entry.chain) hook priority; } ]
    else if group == "filters" || group == "policies" then
      map (hook: {
        inherit hook;
        priority = filterChainPriority;
      }) filterHooks
    else
      [ defaultGroupChainAttrs.${group} ];

  chainAttrsForCell =
    group: localZone: cell:
    builtins.head (selectChainAttrs group cell [ (filterChainHook localZone cell) ]);

  /*
    Entry-level validation candidates, without building cells.
    Directions must already be wildcard-expanded and deduplicated.
    Preserve the conservative validation contract: a local-zone
    reference contributes its hook even when the opposite list
    is empty; overrides and fixed defaults are always checked.
    A local-to-local entry therefore checks input and output,
    while its concrete cell dispatches to input.
  */
  chainAttrsForEntry =
    group: localZone: entry:
    let
      fromHasLocal = builtins.elem localZone entry.from;
      toHasLocal = builtins.elem localZone entry.to;
      nonLocalFrom = builtins.length entry.from > (if fromHasLocal then 1 else 0);
      nonLocalTo = builtins.length entry.to > (if toHasLocal then 1 else 0);

      filterHooks =
        lib.optional toHasLocal hookNames.input
        ++ lib.optional fromHasLocal hookNames.output
        ++ lib.optional (nonLocalFrom && nonLocalTo) hookNames.forward;
    in
    selectChainAttrs group entry filterHooks;

  /*
    Base chain name — `"<hook>-at-<priority>"` (e.g.
    `"input-at-filter"`). Used as the key in
    `dispatch.dispatchTrees` and as the chain name Phase 3 emits in
    the nftables output. The format is a naming convention; each
    dispatch tree carries the structured `{ hook; priority; }`
    separately so Phase 3 reads fields, not parsed strings.

    Priority is canonicalized via `compatibility.priorityNameOf` so int
    and symbol forms of the same value share one dispatch tree
    (`chain.priority = 0` and the default `"filter"` collapse into
    `"input-at-filter"`). The lookup is family-aware — bridge's
    `filter = -200` canonicalizes correctly.

    Single source of truth for the base-chain-name format; consumers
    that synthesize a chain placement (e.g. Phase 3's rpfilter
    collision check) must build the same key by calling this.
  */
  baseChainNameOf =
    family: chainAttrs: "${chainAttrs.hook}-at-${toString (priorityNameOf family chainAttrs.priority)}";

  /*
    Sub-chain name for a cell in a base chain —
    `"<baseChainName>__<from>-TO-<to>"` for bidirectional cells,
    `"<baseChainName>__<from>"` or `"<baseChainName>__<to>"` for
    single-direction ones. Accepts any attrset with optional
    `from` / `to` keys (other fields ignored, null counts as
    absent), so it works on cells, sub-chains, or hand-built
    attrsets alike.

    Single source of truth for the sub-chain name format: Phase 2
    keys sub-chains by it, and Phase 3 emits and jumps to those
    keys. Zone names can contain `-to-` but no uppercase, so the
    `-TO-` separator keeps every pair's name distinct from every
    other pair's and every single zone's (ADR-0011).

    Throws if neither key is present, since the name would have no
    zone part — a sub-chain must be reachable by at least one of
    from/to.
  */
  subChainNameOf =
    baseChainName:
    {
      from ? null,
      to ? null,
      ...
    }:
    let
      subChainKey =
        if from != null && to != null then
          "${from}-TO-${to}"
        else if from != null then
          from
        else if to != null then
          to
        else
          throw "internal.placement.subChainNameOf: at least one of `from` / `to` must be non-null";
    in
    "${baseChainName}__${subChainKey}";

  /*
    Name of the early sub-chain split off `subChainName`, which holds
    that sub-chain's pre-child cells (ADR-0015). Zone names contain no
    uppercase, so the `-EARLY` suffix keeps it distinct from every name
    `subChainNameOf` builds.
  */
  earlySubChainNameOf = subChainName: "${subChainName}-EARLY";
in
{
  inherit
    baseChainNameOf
    chainAttrsForCell
    chainAttrsForEntry
    earlySubChainNameOf
    subChainNameOf
    ;
}

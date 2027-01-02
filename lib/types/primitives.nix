/*
  types/primitives — shared low-level atoms used by the named types
  in this directory (`zone`, `filter`, …).

  Internal to `lib/types/`: this module is not merged into the public
  `nftzones.types` namespace. Consumers should reach for the named
  types (`zoneName`, `filterName`, `filterComment`, `filterRule`,
  `filterPriority`, …) that build on these primitives, not for the
  bare names below.

  Exported types:
    - `identifier`    — `[a-z][a-z0-9_-]*` string. Shared shape for
                        zone names and filter names.
    - `comment`       — optional nft-safe quoted string (`null` means
                        no comment). Shared shape for object-level
                        comments. Aliases `nftypes.types.comment`
                        (rejects `"`, `\`, control chars; ≤128 bytes).
    - `rule`          — list of nftypes statements, possibly empty.
                        Shape for a NAT body's `match`, on snats
                        and dnats.
    - `nonEmptyRule`  — non-empty `rule`: the statements forming one
                        rule body. Shared shape for `filterRule`,
                        `srouteRule` and `drouteRule`.
    - `matchRule`     — list restricted to match-clause statements
                        only (`{ match = ...; }`). Shape for
                        `zoneMatchOverrideSide`'s section types,
                        which get spliced as prefix-match clauses
                        into dispatch rules — verdicts and side-
                        effects there would short-circuit dispatch
                        or fire on every zone packet.
    - `entryPriority` — symbol-or-int sort key for ordering an
                        entry's emitted rules within its chain
                        (nftzones-internal; not the nftables chain
                        priority).
    - `entryPriorityDescription` — option description shared by
                        every group's `priority`, giving the
                        `entryPriority` symbol → int mapping.
    - `chainPriority` — symbol-or-int for the nftables chain
                        priority (the netfilter `priority` attribute
                        on a base chain).
    - `chainOverride` — optional `{ hook; priority; }` submodule.
                        Pins a filter / snat / dnat entry to a
                        specific base chain instead of the group's
                        default placement. `null` (the default at
                        each consumer) keeps the default.
    - `mkNatRule`     — constructor for the `{ match; action; }`
                        body that snats and dnats share (ADR-0012),
                        parameterised by the group's action tags.
*/
{ inputs }:
let
  inherit (inputs) lib nftypes;

  inetPrioritySymbols = builtins.attrNames (
    lib.mergeAttrsList (builtins.attrValues nftypes.compatibility.prioritiesByFamily.inet)
  );

  identifier = lib.types.strMatching "[a-z][a-z0-9_-]*";

  /*
    nft's lexer has no string-escape grammar: `\` is a literal byte
    inside quoted strings, and the next bare `"` ends the token.
    A comment containing `"` would terminate early and trailing
    content would parse as further nft constructs — at table scope
    that includes nested `chain` blocks, which is a real firewall
    bypass (verified PoC: `comment "X"; chain bypass { ... }"`
    injects a chain with `policy accept` ahead of the user's
    chain).

    Upstream `nftypes.types.comment` already enforces the
    safe-byte set (`[^"\\[:cntrl:]]*`) plus the kernel's
    NFTNL_UDATA_COMMENT_MAXLEN cap (128 bytes) at evalModules time,
    with the text renderer asserting the same predicate as defense-
    in-depth. Alias it here so the nftzones surface tracks any
    future upstream tightening (e.g. added parser-meta bytes)
    without manual sync.
  */
  comment = lib.types.nullOr nftypes.types.comment;

  /*
    A list of nftypes statements spliced conjunctively into a
    single nftables rule. Each leaf passes through nftypes'
    attrTag validation, so consumers cannot smuggle hand-rolled
    libnftables-json shapes.
  */
  rule = lib.types.listOf nftypes.types.statement;

  /*
    Non-empty counterpart to `rule`, for the bodies of filters,
    sroutes and droutes. nftypes refuses a rule with no statements,
    and would report it at a generated chain the user never wrote;
    rejecting `[ ]` here reports it at the option instead, as
    `zoneNames` does for empty fan-out. `nonEmptyListOf` also has no
    empty value, so leaving the option out fails rather than falling
    back to `[ ]`.
  */
  nonEmptyRule = lib.types.nonEmptyListOf nftypes.types.statement;

  /*
    Match-only counterpart to `rule`. Each leaf must be a
    `{ match = ...; }` statement (the `eq` / `inSet` shape from
    `nftypes.dsl`); verdicts (accept/drop/jump/goto) and
    side-effecting statements (counter/log/limit/mark-set/
    NAT/mangle) are rejected at evalModules time by
    `nftypes.types.statementOf [ "match" ]`.

    Used by `zoneMatchOverrideSide` — those sections are spliced
    as prefix-match clauses into every dispatch rule for the
    zone, so a verdict would short-circuit dispatch before the
    per-pair sub-chain jump fires (security audit C2, verified
    PoC) and a side-effect would fire on every zone-matching
    packet rather than just the user's targeted ones.
  */
  matchRule = lib.types.listOf (nftypes.types.statementOf [ "match" ]);

  /*
    Entry priority — nftzones-internal sort key for ordering an
    entry's emitted rules within its sub-chain. NOT the nftables
    chain priority (that's `chainPriority`). Symbols and their
    resolved int values:

      first        → 1    earliest
      preDispatch  → 50   before child-dispatch jumps in the
                          enclosing sub-chain
      postDispatch → 100  after child-dispatch jumps in the
                          enclosing sub-chain
      default      → 500  main user rules (also post-dispatch)
      last         → 999  latest

    Or any int directly. Compile pipeline sorts cells by
    `(resolved-priority asc, name asc)`. The cutoff at 100 splits
    a sub-chain's `preChildCells` slot (< 100, emitted before
    child-dispatch jumps) from `postChildCells` (≥ 100, emitted
    after). `preDispatch` and `postDispatch` name the side of the
    child-dispatch jumps an entry runs on (ADR-0008).

    Symbol → int resolution lives in `internal.dispatch`;
    consumers don't need to do it themselves at type-check time.
  */
  entryPriority = lib.types.either (lib.types.enum [
    "first"
    "preDispatch"
    "postDispatch"
    "default"
    "last"
  ]) lib.types.int;

  # The option description of every group's `priority`, so the option
  # docs carry the `entryPriority` symbol → int mapping.
  entryPriorityDescription = ''
    Entry priority: the order of this entry within its sub-chain.
    Either a symbol, `first` (1), `preDispatch` (50), `postDispatch`
    (100), `default` (500) or `last` (999), or any int. Entries run in
    priority order, then name order. Below 100, the entry runs before
    the rules of the child zones of its source and destination; from
    100, after them.
  '';

  /*
    Chain priority — the nftables-native `priority` attribute on a
    base chain. Symbols are netfilter conventions:

      raw      → -300
      mangle   → -150
      dstnat   → -100
      filter   →  0
      security →  50
      srcnat   →  100

    Symbol values are the inet family's symbols across all its hooks,
    from `nftypes.compatibility.prioritiesByFamily.inet` (the same
    table as ip/ip6). Bridge family has different mappings; if
    multi-family ever lands, broaden to the union of the inet and
    bridge symbols, and let `internal.compatibility.resolvePriority`
    pick the right table at compile time. Or pass any int directly.
  */
  chainPriority = lib.types.either (lib.types.enum inetPrioritySymbols) lib.types.int;

  /*
    Optional chain-placement override — `null` (the default at
    each consumer) keeps the group's default placement. A
    submodule with `hook` + `priority` pins the entry to a
    specific base chain. Shared shape for filters / snats / dnats;
    sroutes / droutes have no override path (their placement is
    fixed by group semantics).
  */
  chainOverride = lib.types.nullOr (
    lib.types.submodule {
      options = {
        hook = lib.mkOption {
          type = nftypes.types.hook;
          example = "prerouting";
          description = ''
            nftables hook the chain attaches to. Phase 1 rejects
            `ingress`: an ingress chain sees only the traffic of the
            devices it is bound to, and the chain model binds no
            device.
          '';
        };
        priority = lib.mkOption {
          type = chainPriority;
          example = "raw";
          description = ''
            Chain priority. Either an nftables symbol (`raw`,
            `mangle`, `dstnat`, `filter`, `security`, `srcnat`)
            or any int.
          '';
        };
      };
    }
  );

  /*
    The `{ match; action; }` body of a NAT entry (ADR-0012). Takes
    `actions`, one `lib.mkOption` per action tag, each named after
    the nftables statement it compiles to; `actionDescription`; and
    `matchDescription`, which says which packet the match sees at
    the group's hook. `match` defaults to `[ ]`. The `action`
    wrapper exists because `attrTag` accepts exactly one key from
    its tag set, so `match` cannot sit beside the tag.
  */
  mkNatRule =
    {
      actions,
      actionDescription,
      matchDescription,
    }:
    lib.types.submodule {
      options = {
        match = lib.mkOption {
          type = rule;
          default = [ ];
          example = lib.literalExpression ''
            [ (eq tcp.dport 443) ]
          '';
          description = matchDescription;
        };
        action = lib.mkOption {
          type = lib.types.attrTag actions;
          description = actionDescription;
        };
      };
    };
in
{
  inherit
    chainOverride
    chainPriority
    comment
    entryPriority
    entryPriorityDescription
    identifier
    matchRule
    mkNatRule
    nonEmptyRule
    rule
    ;
}

/*
  Unit tests for `lib/internal/dispatch.nix` (exposed as
  `nftzones.internal.dispatch`). Same `testFoo = { expr; expected; }`
  shape as every other unit test; aggregated by `tests/unit/default.nix`.
*/
{
  helpers,
  lib,
  nftypes,
  nftzones,
  ...
}:
let

  inherit (nftzones.internal.dispatch) dispatchTable;
  inherit (nftzones.internal.normalize) normalizeTable;

  inherit (helpers) evalTable;

  inherit (nftypes.dsl) accept mangle;
  inherit (nftypes.dsl.fields) meta;

  # Run Phase 1 + Phase 2 against an evalModules-produced table and
  # return `{ table; ctx; }`.
  runDispatchState =
    body:
    lib.pipe (evalTable body) [
      normalizeTable
      dispatchTable
    ];

  # Run Phase 1 + Phase 2 against an evalModules-produced table and
  # return the final `ctx`. Tests inspect `ctx.dispatchTrees`.
  runDispatch = body: (runDispatchState body).ctx;

  cellNames = map (cell: cell.name);
in
{
  # ===== dispatch module surface — exports only dispatchTable =====

  testDispatchExportsOnlyDispatchTable = {
    expr = builtins.attrNames nftzones.internal.dispatch;
    expected = [ "dispatchTable" ];
  };

  # ===== dispatchTable — ctx contract & input table immutability =====

  testDispatchCtxAndTableContract = {
    expr =
      let
        inputTable = evalTable {
          name = "fw";
          zones = {
            lan.interfaces = [ "lan0" ];
            wan.interfaces = [ "wan0" ];
          };
          filters.f = {
            from = [ "all" ];
            to = [ "wan" ];
            priority = "first";
            rule = [ accept ];
          };
        };
        result = dispatchTable (normalizeTable inputTable);
      in
      {
        ctxKeys = builtins.attrNames result.ctx;
        tableUntouched = result.table == inputTable;
      };
    expected = {
      ctxKeys = [
        "dispatchTrees"
        "expandedGroups"
        "zoneMembership"
      ];
      tableUntouched = true;
    };
  };

  # ===== dispatchTable — empty cells =====

  testDispatchEmpty = {
    expr = (runDispatch { name = "fw"; }).dispatchTrees;
    expected = { };
  };

  # ===== dispatchTable — filter to localZone → input chain =====

  testDispatchFilterToLocal = {
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones.wan = {
              interfaces = [ "wan0" ];
            };
            filters.allow-ssh = {
              from = [ "wan" ];
              to = [ "local" ];
              rule = [ accept ];
            };
          }).dispatchTrees."input-at-filter";
      in
      {
        inherit (tree) hook priority;
        subChainNames = lib.attrNames tree.subChains;
      };
    expected = {
      hook = "input";
      priority = "filter";
      subChainNames = [ "input-at-filter__wan-TO-local" ];
    };
  };

  # ===== dispatchTable — filter from localZone → output chain =====

  testDispatchFilterFromLocal = {
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones.wan = {
              interfaces = [ "wan0" ];
            };
            filters.outbound = {
              from = [ "local" ];
              to = [ "wan" ];
              rule = [ accept ];
            };
          }).dispatchTrees."output-at-filter";
      in
      {
        inherit (tree) hook priority;
        subChainNames = lib.attrNames tree.subChains;
      };
    expected = {
      hook = "output";
      priority = "filter";
      subChainNames = [ "output-at-filter__local-TO-wan" ];
    };
  };

  # ===== dispatchTable — filter neither side localZone → forward chain =====

  testDispatchFilterForward = {
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones = {
              lan = {
                interfaces = [ "lan0" ];
              };
              wan = {
                interfaces = [ "wan0" ];
              };
            };
            filters.web-out = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule = [ accept ];
            };
          }).dispatchTrees."forward-at-filter";
      in
      {
        inherit (tree) hook priority;
        subChainNames = lib.attrNames tree.subChains;
      };
    expected = {
      hook = "forward";
      priority = "filter";
      subChainNames = [ "forward-at-filter__lan-TO-wan" ];
    };
  };

  # ===== dispatchTable — snat → postrouting@srcnat =====

  testDispatchSnat = {
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones = {
              lan = {
                interfaces = [ "lan0" ];
              };
              wan = {
                interfaces = [ "wan0" ];
              };
            };
            snats.lan-out = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule.action.masquerade = { };
            };
          }).dispatchTrees."postrouting-at-srcnat";
      in
      {
        inherit (tree) hook priority;
        subChainNames = lib.attrNames tree.subChains;
      };
    expected = {
      hook = "postrouting";
      priority = "srcnat";
      subChainNames = [ "postrouting-at-srcnat__lan-TO-wan" ];
    };
  };

  # ===== dispatchTable — dnat (single-direction `from`) =====

  testDispatchDnat = {
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones.wan = {
              interfaces = [ "wan0" ];
            };
            dnats.web-fwd = {
              from = [ "wan" ];
              rule = {
                match = [ ];
                action.dnat = {
                  addr = "10.0.0.5";
                  port = 80;
                };
              };
            };
          }).dispatchTrees."prerouting-at-dstnat";
        subChain = tree.subChains."prerouting-at-dstnat__wan";
      in
      {
        inherit (tree) hook priority;
        subChainNames = lib.attrNames tree.subChains;
        subFields = {
          inherit (subChain) from;
          hasTo = subChain ? to;
          # Default priority (500) → postChildCells.
          preChildCount = builtins.length subChain.preChildCells;
          postChildCount = builtins.length subChain.postChildCells;
        };
      };
    expected = {
      hook = "prerouting";
      priority = "dstnat";
      subChainNames = [ "prerouting-at-dstnat__wan" ];
      subFields = {
        from = "wan";
        hasTo = false;
        preChildCount = 0;
        postChildCount = 1;
      };
    };
  };

  # ===== dispatchTable — droute (single-direction `to`) =====

  testDispatchDroute = {
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones.vpn = {
              interfaces = [ "vpn0" ];
            };
            droutes.mark-vpn = {
              to = [ "vpn" ];
              rule = [ (mangle meta.mark 1) ];
            };
          }).dispatchTrees."output-at-mangle";
        subChain = tree.subChains."output-at-mangle__vpn";
      in
      {
        inherit (tree) hook priority;
        subFields = {
          inherit (subChain) to;
          hasFrom = subChain ? from;
        };
      };
    expected = {
      hook = "output";
      priority = "mangle";
      subFields = {
        to = "vpn";
        hasFrom = false;
      };
    };
  };

  # ===== dispatchTable — chain override → synthesized chain key =====

  testDispatchChainOverride = {
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones.wan = {
              interfaces = [ "wan0" ];
            };
            filters.rpfilter = {
              from = [ "wan" ];
              to = [ "local" ];
              rule = [ accept ];
              chain = {
                hook = "prerouting";
                priority = "raw";
              };
            };
          }).dispatchTrees."prerouting-at-raw";
      in
      {
        inherit (tree) hook priority;
        subChainNames = lib.attrNames tree.subChains;
      };
    expected = {
      hook = "prerouting";
      priority = "raw";
      subChainNames = [ "prerouting-at-raw__wan-TO-local" ];
    };
  };

  # ===== dispatchTable — int priority on chain override collapses
  # into the same tree as the symbol-form default =====

  testDispatchIntPriorityCanonicalizes = {
    # `chain.priority = 0` is the int form of `"filter"`; the
    # default filter dispatch uses the symbol. Both must land in
    # `"input-at-filter"` — otherwise nftables would see two
    # base chains at the same `(hook, priority)` slot under
    # different names.
    expr =
      let
        trees =
          (runDispatch {
            name = "fw";
            zones.wan = {
              interfaces = [ "wan0" ];
            };
            filters = {
              default-form = {
                from = [ "wan" ];
                to = [ "local" ];
                rule = [ accept ];
              };
              int-override = {
                from = [ "wan" ];
                to = [ "local" ];
                rule = [ accept ];
                chain = {
                  hook = "input";
                  priority = 0;
                };
              };
            };
          }).dispatchTrees;
      in
      {
        baseChainNames = lib.attrNames trees;
        subNames = lib.attrNames trees."input-at-filter".subChains;
      };
    expected = {
      baseChainNames = [ "input-at-filter" ];
      subNames = [ "input-at-filter__wan-TO-local" ];
    };
  };

  # ===== dispatchTable — pre-child priority (< 100) → preChildCells =====

  testDispatchPreChildSlot = {
    # priority `"first"` resolves to 1 < 100 → preChildCells.
    expr =
      let
        subChain =
          (runDispatch {
            name = "fw";
            zones = {
              lan = {
                interfaces = [ "lan0" ];
              };
              wan = {
                interfaces = [ "wan0" ];
              };
            };
            filters.early = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule = [ accept ];
              priority = "first";
            };
          }).dispatchTrees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan";
      in
      {
        preChildNames = cellNames subChain.preChildCells;
        postChildNames = cellNames subChain.postChildCells;
      };
    expected = {
      preChildNames = [ "early" ];
      postChildNames = [ ];
    };
  };

  # ===== dispatchTable — post-child priority (>= 100) → postChildCells =====

  testDispatchPostChildSlot = {
    # priority `"last"` resolves to 999 >= 100 → postChildCells.
    expr =
      let
        subChain =
          (runDispatch {
            name = "fw";
            zones = {
              lan = {
                interfaces = [ "lan0" ];
              };
              wan = {
                interfaces = [ "wan0" ];
              };
            };
            filters.late = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule = [ accept ];
              priority = "last";
            };
          }).dispatchTrees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan";
      in
      {
        preChildNames = cellNames subChain.preChildCells;
        postChildNames = cellNames subChain.postChildCells;
      };
    expected = {
      preChildNames = [ ];
      postChildNames = [ "late" ];
    };
  };

  # ===== dispatchTable — default priority (500) → postChildCells =====

  testDispatchDefaultSlot = {
    # Default priority (500) lands in postChildCells — the natural
    # parent-fallback slot.
    expr =
      let
        subChain =
          (runDispatch {
            name = "fw";
            zones = {
              lan = {
                interfaces = [ "lan0" ];
              };
              wan = {
                interfaces = [ "wan0" ];
              };
            };
            filters.regular = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule = [ accept ];
            };
          }).dispatchTrees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan";
      in
      {
        preChildNames = cellNames subChain.preChildCells;
        postChildNames = cellNames subChain.postChildCells;
      };
    expected = {
      preChildNames = [ ];
      postChildNames = [ "regular" ];
    };
  };

  # ===== dispatchTable — sort by (priority, name) within postChildCells =====

  testDispatchSortOrder = {
    expr =
      cellNames
        (runDispatch {
          name = "fw";
          zones = {
            lan = {
              interfaces = [ "lan0" ];
            };
            wan = {
              interfaces = [ "wan0" ];
            };
          };
          filters = {
            # All same (from, to) → same sub-chain. Different
            # priorities and names test the sort order.
            zebra = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule = [ accept ];
              priority = 500;
            };
            alpha = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule = [ accept ];
              priority = 500;
            };
            high = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule = [ accept ];
              priority = 200;
            };
          };
        }).dispatchTrees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan".postChildCells;
    # Sorted by priority asc, name asc within priority.
    expected = [
      "high"
      "alpha"
      "zebra"
    ];
  };

  # ===== dispatchTable — filter + policy: the policy sorts last =====

  testDispatchPolicyAtEnd = {
    expr =
      cellNames
        (runDispatch {
          name = "fw";
          zones = {
            lan = {
              interfaces = [ "lan0" ];
            };
            wan = {
              interfaces = [ "wan0" ];
            };
          };
          filters.allow-https = {
            from = [ "lan" ];
            to = [ "wan" ];
            rule = [ accept ];
          };
          policies.lan-to-wan = {
            from = [ "lan" ];
            to = [ "wan" ];
            verdict = "drop";
          };
        }).dispatchTrees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan".postChildCells;
    # Filter first (has priority); policy last (tail rule).
    expected = [
      "allow-https"
      "lan-to-wan"
    ];
  };

  # ===== dispatchTable — same (from, to) in two groups → two chains =====

  testDispatchGroupSeparation = {
    # snat lan→wan and filter lan→wan share their zones but belong
    # to different chains; they must not merge.
    expr =
      let
        ctx = runDispatch {
          name = "fw";
          zones = {
            lan = {
              interfaces = [ "lan0" ];
            };
            wan = {
              interfaces = [ "wan0" ];
            };
          };
          filters.web = {
            from = [ "lan" ];
            to = [ "wan" ];
            rule = [ accept ];
          };
          snats.lan-out = {
            from = [ "lan" ];
            to = [ "wan" ];
            rule.action.masquerade = { };
          };
        };
      in
      {
        filterChainSubs = lib.attrNames ctx.dispatchTrees."forward-at-filter".subChains;
        snatChainSubs = lib.attrNames ctx.dispatchTrees."postrouting-at-srcnat".subChains;
        filterCellName =
          (builtins.head
            ctx.dispatchTrees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan".postChildCells
          ).name;
        snatCellName =
          (builtins.head
            ctx.dispatchTrees."postrouting-at-srcnat".subChains."postrouting-at-srcnat__lan-TO-wan".postChildCells
          ).name;
      };
    expected = {
      filterChainSubs = [ "forward-at-filter__lan-TO-wan" ];
      snatChainSubs = [ "postrouting-at-srcnat__lan-TO-wan" ];
      filterCellName = "web";
      snatCellName = "lan-out";
    };
  };

  # ===== dispatchTable — chain override + default land in same tree =====
  # An explicit chain override like `{ hook = "forward"; priority =
  # "filter"; }` must merge into the existing default-chain tree
  # rather than creating a duplicate. Documented in dispatch.nix.

  testDispatchOverrideMergesWithDefault = {
    expr =
      let
        subChain =
          (runDispatch {
            name = "fw";
            zones = {
              lan.interfaces = [ "lan0" ];
              wan.interfaces = [ "wan0" ];
            };
            filters = {
              # Default for lan→wan: forward@filter.
              regular = {
                from = [ "lan" ];
                to = [ "wan" ];
                rule = [ accept ];
              };
              # Explicit override for the same chain coordinates.
              override = {
                from = [ "lan" ];
                to = [ "wan" ];
                rule = [ accept ];
                chain = {
                  hook = "forward";
                  priority = "filter";
                };
              };
            };
          }).dispatchTrees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan";
      in
      lib.sort (a: b: a < b) (cellNames subChain.postChildCells);
    expected = [
      "override"
      "regular"
    ];
  };

  # ===== dispatchTable — pre + post sub-slots populate independently =====
  # One sub-chain receives one cell per sub-slot. Verifies the cells
  # split correctly inside `subChainOf`.

  testDispatchPreAndPostChildSplit = {
    expr =
      let
        subChain =
          (runDispatch {
            name = "fw";
            zones = {
              lan.interfaces = [ "lan0" ];
              wan.interfaces = [ "wan0" ];
            };
            filters = {
              early = {
                from = [ "lan" ];
                to = [ "wan" ];
                rule = [ accept ];
                priority = "preDispatch";
              };
              regular = {
                from = [ "lan" ];
                to = [ "wan" ];
                rule = [ accept ];
              };
              late = {
                from = [ "lan" ];
                to = [ "wan" ];
                rule = [ accept ];
                priority = "last";
              };
            };
          }).dispatchTrees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan";
      in
      {
        preChildNames = cellNames subChain.preChildCells;
        postChildNames = cellNames subChain.postChildCells;
      };
    expected = {
      # priority preDispatch (50) < 100 → preChildCells.
      preChildNames = [ "early" ];
      # priority default (500) and last (999) >= 100 → postChildCells,
      # sorted ascending: regular (500), late (999).
      postChildNames = [
        "regular"
        "late"
      ];
    };
  };

  # ===== dispatchTable — policy fan-out spans multiple sub-chains =====
  # One policy with `from = [ "lan" "guest" ]; to = [ "wan" ]` must
  # land in two distinct sub-chains, both as tail rules.

  testDispatchPolicyFanOut = {
    expr =
      let
        subChains =
          (runDispatch {
            name = "fw";
            zones = {
              lan.interfaces = [ "lan0" ];
              guest.interfaces = [ "guest0" ];
              wan.interfaces = [ "wan0" ];
            };
            policies.deny-out = {
              from = [
                "lan"
                "guest"
              ];
              to = [ "wan" ];
              verdict = "drop";
            };
          }).dispatchTrees."forward-at-filter".subChains;
      in
      {
        keys = lib.sort (a: b: a < b) (lib.attrNames subChains);
        guestCellName = (builtins.head subChains."forward-at-filter__guest-TO-wan".postChildCells).name;
        lanCellName = (builtins.head subChains."forward-at-filter__lan-TO-wan".postChildCells).name;
      };
    expected = {
      keys = [
        "forward-at-filter__guest-TO-wan"
        "forward-at-filter__lan-TO-wan"
      ];
      guestCellName = "deny-out";
      lanCellName = "deny-out";
    };
  };

  # ===== dispatchTable — tree carries hook + priority as fields =====

  testDispatchTreeFields = {
    # Verify Phase 3 doesn't have to parse the chain key — the
    # tree exposes hook and priority directly.
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones = {
              lan = {
                interfaces = [ "lan0" ];
              };
              wan = {
                interfaces = [ "wan0" ];
              };
            };
            filters.f = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule = [ accept ];
            };
          }).dispatchTrees."forward-at-filter";
      in
      {
        inherit (tree) hook priority;
        hasSubChains = tree ? subChains;
        # Base chain no longer carries pre/post slots — every cell
        # lives in a sub-chain now.
        hasPreDispatch = tree ? preDispatch;
        hasPostDispatch = tree ? postDispatch;
      };
    expected = {
      hook = "forward";
      priority = "filter";
      hasSubChains = true;
      hasPreDispatch = false;
      hasPostDispatch = false;
    };
  };

  # ===== dispatchTable — transparent dispatcher for a cell-less parent =====

  testDispatchTransparentDispatcher = {
    # web-server (node under dmz) has a cell; dmz has none. The
    # tree still holds a dmz sub-chain with empty slots, because
    # the base chain only jumps to root zones.
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones.dmz.interfaces = [ "dmz0" ];
            nodes.web-server = {
              parent = "dmz";
              address.ipv4 = "10.0.0.5";
            };
            filters.allow-http = {
              from = [ "web-server" ];
              to = [ "local" ];
              rule = [ accept ];
            };
          }).dispatchTrees."input-at-filter";
        dispatcher = tree.subChains."input-at-filter__dmz-TO-local";
      in
      {
        subChainNames = lib.attrNames tree.subChains;
        inherit (dispatcher) from to;
        preChildCells = cellNames dispatcher.preChildCells;
        postChildCells = cellNames dispatcher.postChildCells;
      };
    expected = {
      subChainNames = [
        "input-at-filter__dmz-TO-local"
        "input-at-filter__web-server-TO-local"
      ];
      from = "dmz";
      to = "local";
      preChildCells = [ ];
      postChildCells = [ ];
    };
  };

  # ===== dispatchTable — roots: root from-zones, from-less sub-chains =====

  testDispatchRoots = {
    # dmz is a root; web-server (node under dmz) is reached only
    # through dmz's child-dispatch jump. A droute has no `from`,
    # so its sub-chain dispatches straight from the base chain.
    expr =
      let
        trees =
          (runDispatch {
            name = "fw";
            zones.dmz.interfaces = [ "dmz0" ];
            zones.wan.interfaces = [ "wan0" ];
            zones.vpn.cidrs = [ "10.8.0.0/24" ];
            nodes.web-server = {
              parent = "dmz";
              address.ipv4 = "10.0.0.5";
            };
            filters.dmz-out = {
              from = [ "dmz" ];
              to = [ "wan" ];
              rule = [ accept ];
            };
            filters.web-out = {
              from = [ "web-server" ];
              to = [ "wan" ];
              rule = [ accept ];
            };
            droutes.to-vpn = {
              to = [ "vpn" ];
              rule = [ (mangle meta.mark 1) ];
            };
          }).dispatchTrees;
      in
      {
        forward = trees."forward-at-filter".roots;
        droute = trees."output-at-mangle".roots;
      };
    expected = {
      forward = [ "forward-at-filter__dmz-TO-wan" ];
      droute = [ "output-at-mangle__vpn" ];
    };
  };

  # ===== dispatchTable — root order along the destination tree =====

  testDispatchRootsNestedDestinations = {
    # `nas` is a grandchild of `lan` through `servers`, which no entry
    # names as a destination. `nas` still runs before `lan`, and `lan`'s
    # tree keeps the place of its root, before `wan`.
    expr =
      (runDispatch {
        name = "fw";
        zones = {
          vpn.interfaces = [ "wg0" ];
          wan.interfaces = [ "wan0" ];
          lan.interfaces = [ "lan0" ];
          servers = {
            parent = "lan";
            cidrs = [ "10.0.1.0/24" ];
          };
        };
        nodes.z-nas = {
          parent = "servers";
          address.ipv4 = "10.0.1.5";
        };
        filters.f = {
          from = [ "vpn" ];
          to = [
            "lan"
            "wan"
            "z-nas"
          ];
          rule = [ accept ];
        };
      }).dispatchTrees."forward-at-filter".roots;
    expected = [
      "forward-at-filter__vpn-TO-z-nas"
      "forward-at-filter__vpn-TO-lan"
      "forward-at-filter__vpn-TO-wan"
    ];
  };

  testDispatchDroutesKeepFilterPositions = {
    /*
      A filter override shares the droutes' base chain, and its
      sub-chain sorts between two droutes. Ordering droutes parents
      first only swaps droutes among the places they hold by name, so
      the unrelated `dmz` droute doesn't pull `zlan` ahead of the
      filter, and `a-gw` and its parent `zlan` swap around it.
    */
    expr =
      let
        rootsToward =
          destinations:
          (runDispatch {
            name = "fw";
            zones = {
              dmz.interfaces = [ "dmz0" ];
              zlan.interfaces = [ "zlan0" ];
            };
            nodes.a-gw = {
              parent = "zlan";
              address.ipv4 = "10.0.0.1";
            };
            droutes.mark = {
              to = destinations;
              rule = [ (mangle meta.mark 1) ];
            };
            filters.skip = {
              from = [ "local" ];
              to = [ "zlan" ];
              rule = [ accept ];
              chain = {
                hook = "output";
                priority = "mangle";
              };
            };
          }).dispatchTrees."output-at-mangle".roots;
      in
      {
        unrelated = rootsToward [
          "dmz"
          "zlan"
        ];
        related = rootsToward [
          "a-gw"
          "zlan"
        ];
      };
    expected = {
      unrelated = [
        "output-at-mangle__dmz"
        "output-at-mangle__local-TO-zlan"
        "output-at-mangle__zlan"
      ];
      related = [
        "output-at-mangle__zlan"
        "output-at-mangle__local-TO-zlan"
        "output-at-mangle__a-gw"
      ];
    };
  };

  testDispatchRootsZoneNamedLikeSubChain = {
    # Zone names may contain `-at-` and `__`, so a zone can have the
    # name of another zone's from-only sub-chain.
    expr =
      (runDispatch {
        name = "fw";
        zones = {
          lan.cidrs = [ "10.0.0.0/24" ];
          zz.cidrs = [ "10.1.0.0/24" ];
          "prerouting-at-mangle__zz".cidrs = [ "10.2.0.0/24" ];
        };
        sroutes.mark = {
          from = [ "zz" ];
          rule = [ (mangle meta.mark 1) ];
        };
        filters.f = {
          from = [ "prerouting-at-mangle__zz" ];
          to = [ "lan" ];
          rule = [ accept ];
          chain = {
            hook = "prerouting";
            priority = "mangle";
          };
        };
      }).dispatchTrees."prerouting-at-mangle".roots;
    expected = [
      "prerouting-at-mangle__prerouting-at-mangle__zz-TO-lan"
      "prerouting-at-mangle__zz"
    ];
  };

  testDispatchSplitLeavesNoEmptySubChain = {
    # `vpn → lan` has nothing but an early entry, so splitting it off
    # leaves no cells under the original name, and that sub-chain goes.
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones = {
              vpn.interfaces = [ "wg0" ];
              lan.interfaces = [ "lan0" ];
            };
            nodes.nas = {
              parent = "lan";
              address.ipv4 = "10.0.0.5";
            };
            filters = {
              early = {
                from = [ "vpn" ];
                to = [ "lan" ];
                priority = 99;
                rule = [ accept ];
              };
              nas = {
                from = [ "vpn" ];
                to = [ "nas" ];
                rule = [ accept ];
              };
            };
          }).dispatchTrees."forward-at-filter";
      in
      {
        inherit (tree) roots;
        subChainNames = builtins.attrNames tree.subChains;
      };
    expected = {
      roots = [
        "forward-at-filter__vpn-TO-lan-EARLY"
        "forward-at-filter__vpn-TO-nas"
      ];
      subChainNames = [
        "forward-at-filter__vpn-TO-lan-EARLY"
        "forward-at-filter__vpn-TO-nas"
      ];
    };
  };

  testDispatchSplitThroughTransparentDispatcher = {
    /*
      Only the child source `laptop` has an early entry toward `lan`.
      Its parent `vpn` has none, so the early tree reaches `laptop`
      through a transparent dispatcher, and `laptop`, which has nothing
      else toward `lan`, leaves the other tree.
    */
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones = {
              vpn.interfaces = [ "wg0" ];
              lan.interfaces = [ "lan0" ];
            };
            nodes = {
              nas = {
                parent = "lan";
                address.ipv4 = "10.0.0.5";
              };
              laptop = {
                parent = "vpn";
                address.ipv4 = "10.8.0.2";
              };
            };
            filters = {
              laptop-early = {
                from = [ "laptop" ];
                to = [ "lan" ];
                priority = "first";
                rule = [ accept ];
              };
              vpn-out = {
                from = [ "vpn" ];
                to = [
                  "lan"
                  "nas"
                ];
                rule = [ accept ];
              };
            };
          }).dispatchTrees."forward-at-filter";
      in
      {
        inherit (tree) roots;
        subChains = lib.mapAttrs (_: subChain: {
          inherit (subChain) children;
          preChildCells = cellNames subChain.preChildCells;
          postChildCells = cellNames subChain.postChildCells;
        }) tree.subChains;
      };
    expected = {
      roots = [
        "forward-at-filter__vpn-TO-lan-EARLY"
        "forward-at-filter__vpn-TO-nas"
        "forward-at-filter__vpn-TO-lan"
      ];
      subChains = {
        "forward-at-filter__vpn-TO-lan-EARLY" = {
          children = [ "forward-at-filter__laptop-TO-lan-EARLY" ];
          preChildCells = [ ];
          postChildCells = [ ];
        };
        "forward-at-filter__laptop-TO-lan-EARLY" = {
          children = [ ];
          preChildCells = [ "laptop-early" ];
          postChildCells = [ ];
        };
        "forward-at-filter__vpn-TO-nas" = {
          children = [ ];
          preChildCells = [ ];
          postChildCells = [ "vpn-out" ];
        };
        "forward-at-filter__vpn-TO-lan" = {
          children = [ ];
          preChildCells = [ ];
          postChildCells = [ "vpn-out" ];
        };
      };
    };
  };

  # ===== dispatchTable — children are child sub-chains with content =====

  testDispatchChildren = {
    # dmz keeps its own cell and lists the children whose sub-chain
    # exists for the same to-zone, in lexical order. mail has no
    # cells, so dmz doesn't dispatch to it.
    expr =
      let
        tree =
          (runDispatch {
            name = "fw";
            zones.dmz.interfaces = [ "dmz0" ];
            nodes.db = {
              parent = "dmz";
              address.ipv4 = "10.0.0.6";
            };
            nodes.mail = {
              parent = "dmz";
              address.ipv4 = "10.0.0.7";
            };
            nodes.web-server = {
              parent = "dmz";
              address.ipv4 = "10.0.0.5";
            };
            filters.dmz-ssh = {
              from = [ "dmz" ];
              to = [ "local" ];
              rule = [ accept ];
            };
            filters.db-backup = {
              from = [ "db" ];
              to = [ "local" ];
              rule = [ accept ];
            };
            filters.web-http = {
              from = [ "web-server" ];
              to = [ "local" ];
              rule = [ accept ];
            };
          }).dispatchTrees."input-at-filter";
        dmz = tree.subChains."input-at-filter__dmz-TO-local";
      in
      {
        dmzChildren = dmz.children;
        dmzCells = cellNames dmz.postChildCells;
        webServerChildren = tree.subChains."input-at-filter__web-server-TO-local".children;
      };
    expected = {
      dmzChildren = [
        "input-at-filter__db-TO-local"
        "input-at-filter__web-server-TO-local"
      ];
      dmzCells = [ "dmz-ssh" ];
      webServerChildren = [ ];
    };
  };

  # ===== dispatchTable — priority symbols & boundaries across all 5 groups =====

  testDispatchPrioritySymbolsAndBoundariesAcrossAllGroups = {
    # Interleave every entry-priority symbol (`m-*`) with +/-1
    # boundary ints across all 5 priority-bearing groups. Entry names
    # are chosen adversarially against the `(priority, name)` tiebreaker:
    # the lower neighbour starts with `z-` (sorts AFTER `m-*` on a tie)
    # and the upper neighbour starts with `a-` (sorts BEFORE `m-*` on
    # a tie), so any +/-1 shift in any symbol's numeric value reverses
    # the order and fails the test.
    expr =
      let
        priorities = {
          z-neg300 = -300;
          z-0 = 0;
          m-first = "first";
          a-2 = 2;
          z-49 = 49;
          m-pre-dispatch = "preDispatch";
          a-51 = 51;
          z-99 = 99;
          m-post-dispatch = "postDispatch";
          a-101 = 101;
          z-499 = 499;
          m-default = "default";
          a-501 = 501;
          z-998 = 998;
          m-last = "last";
          a-1000 = 1000;
        };

        mkEntries = mkEntry: builtins.mapAttrs (_: mkEntry) priorities;

        trees =
          (runDispatch {
            name = "fw";
            zones = {
              lan.interfaces = [ "lan0" ];
              wan.interfaces = [ "wan0" ];
            };
            filters = mkEntries (priority: {
              from = [ "lan" ];
              to = [ "wan" ];
              rule = [ accept ];
              inherit priority;
            });
            snats = mkEntries (priority: {
              from = [ "lan" ];
              to = [ "wan" ];
              rule.action.masquerade = { };
              inherit priority;
            });
            dnats = mkEntries (priority: {
              from = [ "wan" ];
              rule = {
                match = [ ];
                action.redirect.port = 22;
              };
              inherit priority;
            });
            sroutes = mkEntries (priority: {
              from = [ "lan" ];
              rule = [ (mangle meta.mark 1) ];
              inherit priority;
            });
            droutes = mkEntries (priority: {
              to = [ "wan" ];
              rule = [ (mangle meta.mark 2) ];
              inherit priority;
            });
          }).dispatchTrees;

        slotsOf = sub: {
          pre = cellNames sub.preChildCells;
          post = cellNames sub.postChildCells;
        };
      in
      {
        filters = slotsOf trees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan";
        snats = slotsOf trees."postrouting-at-srcnat".subChains."postrouting-at-srcnat__lan-TO-wan";
        dnats = slotsOf trees."prerouting-at-dstnat".subChains."prerouting-at-dstnat__wan";
        sroutes = slotsOf trees."prerouting-at-mangle".subChains."prerouting-at-mangle__lan";
        droutes = slotsOf trees."output-at-mangle".subChains."output-at-mangle__wan";
      };
    expected =
      let
        expectedSlots = {
          pre = [
            "z-neg300"
            "z-0"
            "m-first"
            "a-2"
            "z-49"
            "m-pre-dispatch"
            "a-51"
            "z-99"
          ];
          post = [
            "m-post-dispatch"
            "a-101"
            "z-499"
            "m-default"
            "a-501"
            "z-998"
            "m-last"
            "a-1000"
          ];
        };
      in
      {
        filters = expectedSlots;
        snats = expectedSlots;
        dnats = expectedSlots;
        sroutes = expectedSlots;
        droutes = expectedSlots;
      };
  };

  # ===== dispatchTable — cartesian & single-direction fan-out =====

  testDispatchCartesianAndSingleDirectionFanOut = {
    expr =
      let
        trees =
          (runDispatch {
            name = "fw";
            zones = {
              lan.interfaces = [ "lan0" ];
              guest.interfaces = [ "guest0" ];
              wan.interfaces = [ "wan0" ];
              vpn.interfaces = [ "vpn0" ];
            };
            filters.web-out = {
              from = [
                "lan"
                "guest"
              ];
              to = [
                "wan"
                "vpn"
              ];
              rule = [ accept ];
            };
            dnats.fwd = {
              from = [
                "wan"
                "vpn"
              ];
              rule = {
                match = [ ];
                action.redirect.port = 80;
              };
            };
            sroutes.mark-in = {
              from = [
                "lan"
                "guest"
              ];
              rule = [ (mangle meta.mark 1) ];
            };
            droutes.mark-out = {
              to = [
                "wan"
                "vpn"
              ];
              rule = [ (mangle meta.mark 2) ];
            };
          }).dispatchTrees;
      in
      {
        filterSubs = builtins.attrNames trees."forward-at-filter".subChains;
        dnatSubs = builtins.attrNames trees."prerouting-at-dstnat".subChains;
        dnatNoTo = builtins.all (s: (s ? from) && !(s ? to)) (
          builtins.attrValues trees."prerouting-at-dstnat".subChains
        );
        srouteSubs = builtins.attrNames trees."prerouting-at-mangle".subChains;
        srouteNoTo = builtins.all (s: (s ? from) && !(s ? to)) (
          builtins.attrValues trees."prerouting-at-mangle".subChains
        );
        drouteSubs = builtins.attrNames trees."output-at-mangle".subChains;
        drouteNoFrom = builtins.all (s: !(s ? from) && (s ? to)) (
          builtins.attrValues trees."output-at-mangle".subChains
        );
      };
    expected = {
      filterSubs = [
        "forward-at-filter__guest-TO-vpn"
        "forward-at-filter__guest-TO-wan"
        "forward-at-filter__lan-TO-vpn"
        "forward-at-filter__lan-TO-wan"
      ];
      dnatSubs = [
        "prerouting-at-dstnat__vpn"
        "prerouting-at-dstnat__wan"
      ];
      dnatNoTo = true;
      srouteSubs = [
        "prerouting-at-mangle__guest"
        "prerouting-at-mangle__lan"
      ];
      srouteNoTo = true;
      drouteSubs = [
        "output-at-mangle__vpn"
        "output-at-mangle__wan"
      ];
      drouteNoFrom = true;
    };
  };

  # ===== dispatchTable — wildcard expansion, dedup & ADR-0013 local drop =====

  testDispatchWildcardExpansionDedupAndLocalDrop = {
    expr =
      let
        /*
          The wildcard expands to root zones + local on both sides
          (deduped with explicit "lan" on the from side), so the child
          node "web" gets no cell. On dnats/sroutes at prerouting,
          wildcard-produced local-zone cells are dropped (ADR-0013).
        */
        inetTrees =
          (runDispatch {
            name = "fw";
            zones = {
              lan.interfaces = [ "lan0" ];
              wan.interfaces = [ "wan0" ];
            };
            nodes.web = {
              parent = "lan";
              address.ipv4 = "10.0.0.5";
            };
            filters.f = {
              from = [
                "all"
                "lan"
              ];
              to = [ "wan" ];
              rule = [ accept ];
            };
            dnats.d = {
              from = [ "all" ];
              rule = {
                match = [ ];
                action.redirect.port = 80;
              };
            };
            sroutes.sr = {
              from = [ "all" ];
              rule = [ (mangle meta.mark 1) ];
            };
            droutes.dr = {
              to = [ "all" ];
              rule = [ (mangle meta.mark 2) ];
            };
          }).dispatchTrees;

        # Bridge table drops wildcard-produced local-to-local cell at input.
        bridgeTrees =
          (runDispatch {
            name = "fw";
            family = "bridge";
            zones = {
              lan.interfaces = [ "lan0" ];
              wan.interfaces = [ "wan0" ];
            };
            filters.in-local = {
              from = [ "all" ];
              to = [ "local" ];
              rule = [ accept ];
            };
          }).dispatchTrees;
      in
      {
        forwardSubs = builtins.attrNames inetTrees."forward-at-filter".subChains;
        outputFilterSubs = builtins.attrNames inetTrees."output-at-filter".subChains;
        dnatSubs = builtins.attrNames inetTrees."prerouting-at-dstnat".subChains;
        srouteSubs = builtins.attrNames inetTrees."prerouting-at-mangle".subChains;
        drouteSubs = builtins.attrNames inetTrees."output-at-mangle".subChains;
        bridgeInputSubs = builtins.attrNames bridgeTrees."input-at-filter".subChains;
      };
    expected = {
      forwardSubs = [
        "forward-at-filter__lan-TO-wan"
        "forward-at-filter__wan-TO-wan"
      ];
      outputFilterSubs = [ "output-at-filter__local-TO-wan" ];
      dnatSubs = [
        "prerouting-at-dstnat__lan"
        "prerouting-at-dstnat__wan"
      ];
      srouteSubs = [
        "prerouting-at-mangle__lan"
        "prerouting-at-mangle__wan"
      ];
      drouteSubs = [
        "output-at-mangle__lan"
        "output-at-mangle__local"
        "output-at-mangle__wan"
      ];
      bridgeInputSubs = [
        "input-at-filter__lan-TO-local"
        "input-at-filter__wan-TO-local"
      ];
    };
  };

  # ===== dispatchTable — projected cell shape & body preservation =====

  testDispatchProjectedCellShapeAndBodyPreserved = {
    expr =
      let
        trees =
          (runDispatch {
            name = "fw";
            zones = {
              lan.interfaces = [ "lan0" ];
              wan.interfaces = [ "wan0" ];
            };
            filters.allow = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule = [ accept ];
              comment = "filter comment";
              priority = "first";
              chain = {
                hook = "forward";
                priority = "filter";
              };
            };
            policies.deny = {
              from = [ "lan" ];
              to = [ "wan" ];
              verdict = "drop";
              comment = "policy comment";
            };
            snats.masq = {
              from = [ "lan" ];
              to = [ "wan" ];
              rule.action.masquerade = { };
              comment = "snat comment";
              priority = 200;
            };
            dnats.fwd = {
              from = [ "wan" ];
              rule = {
                match = [ ];
                action.redirect.port = 80;
              };
              comment = "dnat comment";
              priority = 50;
            };
            sroutes.sr = {
              from = [ "lan" ];
              rule = [ (mangle meta.mark 1) ];
              comment = "sroute comment";
              priority = 250;
            };
            droutes.dr = {
              to = [ "wan" ];
              rule = [ (mangle meta.mark 2) ];
              comment = "droute comment";
              priority = 250;
            };
          }).dispatchTrees;

        forwardSub = trees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan";
        filterCell = builtins.head forwardSub.preChildCells;
        policyCell = builtins.head forwardSub.postChildCells;
        snatCell =
          builtins.head
            trees."postrouting-at-srcnat".subChains."postrouting-at-srcnat__lan-TO-wan".postChildCells;
        dnatCell =
          builtins.head
            trees."prerouting-at-dstnat".subChains."prerouting-at-dstnat__wan".preChildCells;
        srouteCell =
          builtins.head
            trees."prerouting-at-mangle".subChains."prerouting-at-mangle__lan".postChildCells;
        drouteCell =
          builtins.head
            trees."output-at-mangle".subChains."output-at-mangle__wan".postChildCells;
      in
      {
        keys = {
          filter = builtins.attrNames filterCell;
          policy = builtins.attrNames policyCell;
          snat = builtins.attrNames snatCell;
          dnat = builtins.attrNames dnatCell;
          sroute = builtins.attrNames srouteCell;
          droute = builtins.attrNames drouteCell;
        };
        bodies = {
          filter = {
            inherit (filterCell) comment group name;
            ruleIsList = builtins.isList filterCell.rule;
          };
          policy = {
            inherit (policyCell)
              comment
              group
              name
              verdict
              ;
          };
          snat = {
            inherit (snatCell) comment group name;
            hasAction = snatCell.rule ? action;
          };
          dnat = {
            inherit (dnatCell) comment group name;
            hasAction = dnatCell.rule ? action;
          };
          sroute = {
            inherit (srouteCell) comment group name;
            ruleIsList = builtins.isList srouteCell.rule;
          };
          droute = {
            inherit (drouteCell) comment group name;
            ruleIsList = builtins.isList drouteCell.rule;
          };
        };
      };
    expected = {
      keys = {
        filter = [
          "comment"
          "group"
          "name"
          "rule"
        ];
        policy = [
          "comment"
          "group"
          "name"
          "verdict"
        ];
        snat = [
          "comment"
          "group"
          "name"
          "rule"
        ];
        dnat = [
          "comment"
          "group"
          "name"
          "rule"
        ];
        sroute = [
          "comment"
          "group"
          "name"
          "rule"
        ];
        droute = [
          "comment"
          "group"
          "name"
          "rule"
        ];
      };
      bodies = {
        filter = {
          comment = "filter comment";
          group = "filters";
          name = "allow";
          ruleIsList = true;
        };
        policy = {
          comment = "policy comment";
          group = "policies";
          name = "deny";
          verdict = "drop";
        };
        snat = {
          comment = "snat comment";
          group = "snats";
          name = "masq";
          hasAction = true;
        };
        dnat = {
          comment = "dnat comment";
          group = "dnats";
          name = "fwd";
          hasAction = true;
        };
        sroute = {
          comment = "sroute comment";
          group = "sroutes";
          name = "sr";
          ruleIsList = true;
        };
        droute = {
          comment = "droute comment";
          group = "droutes";
          name = "dr";
          ruleIsList = true;
        };
      };
    };
  };

  # ===== dispatchTable — deterministic (priority, name, group) tiebreaker =====

  testDispatchGroupTiebreaker = {
    # When two groups share a sub-chain via chain override with the same
    # priority and entry name, `group` breaks ties deterministically
    # (`filters` < `snats`).
    expr =
      let
        subChain =
          (runDispatch {
            name = "fw";
            zones = {
              lan.interfaces = [ "lan0" ];
              wan.interfaces = [ "wan0" ];
            };
            filters = {
              early = {
                from = [ "lan" ];
                to = [ "wan" ];
                rule = [ accept ];
                priority = 50;
              };
              shared = {
                from = [ "lan" ];
                to = [ "wan" ];
                rule = [ accept ];
                priority = 200;
              };
            };
            snats = {
              early = {
                from = [ "lan" ];
                to = [ "wan" ];
                rule.action.masquerade = { };
                priority = 50;
                chain = {
                  hook = "forward";
                  priority = "filter";
                };
              };
              shared = {
                from = [ "lan" ];
                to = [ "wan" ];
                rule.action.masquerade = { };
                priority = 200;
                chain = {
                  hook = "forward";
                  priority = "filter";
                };
              };
            };
          }).dispatchTrees."forward-at-filter".subChains."forward-at-filter__lan-TO-wan";
        tag = map (c: "${c.group}.${c.name}");
      in
      {
        pre = tag subChain.preChildCells;
        post = tag subChain.postChildCells;
      };
    expected = {
      pre = [
        "filters.early"
        "snats.early"
      ];
      post = [
        "filters.shared"
        "snats.shared"
      ];
    };
  };
}

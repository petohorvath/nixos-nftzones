{ inputs }:
let
  /*
    Three-layer module hierarchy:

      base       — leaf helpers (compatibility, zone, node, refs,
                   placement); only zone and placement depend on
                   another leaf, compatibility.
      withPhases — leaves + per-phase orchestrators (normalize,
                   dispatch, emit); `normalize` and `emit` consume
                   `base` as their `internal` arg, and `dispatch`
                   takes `{ placement; zone; }`.
      compile    — top-level orchestrator that pipes Phase 1-3
                   together; consumes `withPhases`.

    Each higher layer's import passes the appropriate lower layer
    as the `internal` arg, mirroring `lib/types/default.nix`'s
    submodule-key namespacing (`nftzones.internal.<module>.<fn>`).
  */
  compatibility = import ./compatibility.nix { inherit inputs; };
  zone = import ./zone.nix {
    inherit inputs;
    internal = { inherit compatibility; };
  };
  node = import ./node.nix { inherit inputs; };
  refs = import ./refs.nix { inherit inputs; };
  placement = import ./placement.nix {
    inherit inputs;
    internal = { inherit compatibility; };
  };

  base = {
    inherit
      compatibility
      node
      placement
      refs
      zone
      ;
  };

  normalize = import ./normalize.nix {
    inherit inputs;
    internal = base;
  };

  dispatch = import ./dispatch.nix {
    inherit inputs;
    internal = {
      inherit placement zone;
    };
  };

  emit = import ./emit.nix {
    inherit inputs;
    internal = base;
  };

  withPhases = base // {
    inherit
      dispatch
      emit
      normalize
      ;
  };

  compile = import ./compile.nix {
    inherit inputs;
    internal = withPhases;
  };
in
withPhases // { inherit compile; }

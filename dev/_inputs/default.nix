/*
  Load the locked inputs of `./flake.lock` directly, avoiding
  `partitions.dev.extraInputsFlake = ./dev/_inputs`. Flake-parts' vendored
  flake-compat coerces a path argument to a store path string and imports
  `flake.nix` through it, which fails under `nix flake check --no-build`
  (read-only store mode) on a clean store (hercules-ci/flake-parts#367).
*/
let
  inherit (builtins)
    fetchTree
    fromJSON
    head
    isList
    mapAttrs
    readFile
    tail
    ;

  lock = fromJSON (readFile ./flake.lock);

  resolve =
    nodeName: path:
    if path == [ ] then
      nodeName
    else
      let
        spec = lock.nodes.${nodeName}.inputs.${head path};
        next = if isList spec then resolve lock.root spec else spec;
      in
      resolve next (tail path);

  nodes = mapAttrs (
    key: node:
    if key == lock.root then
      { }
    else
      let
        sourceInfo = fetchTree (node.info or { } // removeAttrs node.locked [ "dir" ]);
        subdir = node.locked.dir or "";
        outPath = sourceInfo.outPath + (if subdir == "" then "" else "/${subdir}");
        inputs = mapAttrs (
          _: spec: if spec == [ ] then { } else nodes.${if isList spec then resolve lock.root spec else spec}
        ) (node.inputs or { });
        flake = import (outPath + "/flake.nix");
        outputs = flake.outputs (inputs // { self = result; });
        result =
          outputs
          // sourceInfo
          // {
            inherit
              inputs
              outPath
              outputs
              sourceInfo
              ;
            _type = "flake";
          };
      in
      if node.flake or true then result else sourceInfo // { inherit outPath sourceInfo; }
  ) lock.nodes;
in
assert lock.version >= 5 && lock.version <= 7;
mapAttrs (
  _: spec: nodes.${if isList spec then resolve lock.root spec else spec}
) lock.nodes.${lock.root}.inputs

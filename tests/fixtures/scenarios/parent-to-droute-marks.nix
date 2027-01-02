/*
  Destination routes for a parent and its child — pins that the most
  specific destination runs last, whatever the names. A droute only sets
  a mark and the last write wins, so traffic to a node has to leave with
  the node's mark, not its parent's.

  `a-gateway` and `z-gateway` are both nodes in `office`; by name, one
  sorts before it and one after. The parent's early priority does not
  matter: its mark is written first anyway.
*/
{ nftypes, ... }:
let
  inherit (nftypes.dsl)
    expr
    inSet
    jump
    mangle
    ;
  inherit (nftypes.dsl.fields) ip meta;

  jumpTo = zone: [
    (inSet ip.daddr (expr.setRef "${zone}_v4"))
    (jump "output-at-mangle__${zone}")
  ];
in
{
  body = {
    zones.office.cidrs = [ "10.20.0.0/16" ];

    nodes = {
      a-gateway = {
        parent = "office";
        address.ipv4 = "10.20.0.1";
      };
      z-gateway = {
        parent = "office";
        address.ipv4 = "10.20.0.2";
      };
    };

    droutes = {
      office = {
        to = [ "office" ];
        priority = "first";
        rule = [ (mangle meta.mark 1) ];
      };
      a-gateway = {
        to = [ "a-gateway" ];
        rule = [ (mangle meta.mark 2) ];
      };
      z-gateway = {
        to = [ "z-gateway" ];
        rule = [ (mangle meta.mark 3) ];
      };
    };
  };

  assertions = compiled: [
    {
      description = "office's mark is written before the marks of its nodes";
      expr = compiled.table.chains."output-at-mangle".rules;
      expected = [
        (jumpTo "office")
        (jumpTo "a-gateway")
        (jumpTo "z-gateway")
      ];
    }
  ];
}

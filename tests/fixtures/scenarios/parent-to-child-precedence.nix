/*
  Child destination before parent destination — pins that for one
  source, the rules toward a node run before the rules toward its
  parent zone, whatever the names, and fall back to the parent's.

  Both tables declare the same firewall and differ only in the node's
  name: `nas` sorts after its parent `lan`, `a-nas` before it. `vpn` may
  reach `lan` but not the node, so the node's drop has to run first in
  both.
*/
{ nftypes, ... }:
let
  inherit (nftypes.dsl)
    accept
    drop
    expr
    inSet
    jump
    ;
  inherit (nftypes.dsl.fields) ip meta;

  bodyWith = nodeName: {
    settings = {
      stateful = false;
      loopback = false;
    };

    zones = {
      vpn.interfaces = [ "wg0" ];
      lan = {
        interfaces = [ "lan0" ];
        cidrs = [ "10.0.0.0/24" ];
      };
    };

    nodes.${nodeName} = {
      parent = "lan";
      address.ipv4 = "10.0.0.5";
    };

    policies = {
      vpn-lan = {
        from = [ "vpn" ];
        to = [ "lan" ];
        verdict = "accept";
      };
      vpn-nas = {
        from = [ "vpn" ];
        to = [ nodeName ];
        verdict = "drop";
      };
    };
  };

  chainsWith = nodeName: {
    "forward-at-filter" = [
      [
        (inSet meta.iifname (expr.setRef "vpn_iifs"))
        (inSet meta.oifname (expr.setRef "lan_iifs"))
        (inSet ip.daddr (expr.setRef "${nodeName}_v4"))
        (jump "forward-at-filter__vpn-TO-${nodeName}")
      ]
      [
        (inSet meta.iifname (expr.setRef "vpn_iifs"))
        (inSet meta.oifname (expr.setRef "lan_iifs"))
        (inSet ip.daddr (expr.setRef "lan_v4"))
        (jump "forward-at-filter__vpn-TO-lan")
      ]
    ];
    "forward-at-filter__vpn-TO-${nodeName}" = [ [ drop ] ];
    "forward-at-filter__vpn-TO-lan" = [ [ accept ] ];
  };
in
{
  body = [
    {
      name = "sorts-after-parent";
      body = bodyWith "nas";
    }
    {
      name = "sorts-before-parent";
      body = bodyWith "a-nas";
    }
  ];

  assertions =
    compiled:
    let
      rulesOf = table: builtins.mapAttrs (_: chain: chain.rules) compiled.tables.${table}.chains;
    in
    [
      {
        description = "node 'nas' is dispatched before its parent 'lan'";
        expr = rulesOf "sorts-after-parent";
        expected = chainsWith "nas";
      }
      {
        description = "node 'a-nas' is dispatched before its parent 'lan'";
        expr = rulesOf "sorts-before-parent";
        expected = chainsWith "a-nas";
      }
    ];
}

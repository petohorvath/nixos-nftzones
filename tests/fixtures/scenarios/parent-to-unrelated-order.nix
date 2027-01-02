/*
  Jump order outside one destination tree — pins that ordering a
  source's jumps along the destination hierarchy moves nothing else:
  sources keep their name order, and so do unrelated destinations of one
  source.

  `dmz` and `vpn` both reach `iot`, `lan` and its node `cam`, and `wan`.
  By name alone `cam` would come first; it moves next to `lan`, and the
  rest stays.
*/
{ nftypes, ... }:
let
  inherit (nftypes.dsl) accept;

  jumpTargetOf = rule: (builtins.elemAt rule (builtins.length rule - 1)).jump.target;
in
{
  body = {
    settings = {
      stateful = false;
      loopback = false;
    };

    zones = {
      dmz.interfaces = [ "dmz0" ];
      iot.interfaces = [ "iot0" ];
      lan.interfaces = [ "lan0" ];
      vpn.interfaces = [ "wg0" ];
      wan.interfaces = [ "wan0" ];
    };

    nodes.cam = {
      parent = "lan";
      address.ipv4 = "10.0.0.5";
    };

    filters.out = {
      from = [
        "vpn"
        "dmz"
      ];
      to = [
        "wan"
        "lan"
        "iot"
        "cam"
      ];
      rule = [ accept ];
    };
  };

  assertions = compiled: [
    {
      description = "only the node moves, to just before its parent";
      expr = map jumpTargetOf compiled.table.chains."forward-at-filter".rules;
      expected = [
        "forward-at-filter__dmz-TO-iot"
        "forward-at-filter__dmz-TO-cam"
        "forward-at-filter__dmz-TO-lan"
        "forward-at-filter__dmz-TO-wan"
        "forward-at-filter__vpn-TO-iot"
        "forward-at-filter__vpn-TO-cam"
        "forward-at-filter__vpn-TO-lan"
        "forward-at-filter__vpn-TO-wan"
      ];
    }
  ];
}

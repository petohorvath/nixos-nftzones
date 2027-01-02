/*
  Droute toward a node under an interface zone — pins that a droute
  matches the node by address alone, without its parent's interface.

  The output hook sees the interface that routing chose before the mark
  reroutes the packet. Traffic to `office` may still point at `wan0`
  there, and the droute's mark is what moves it to `wg0`. Matching `wg0`
  first would leave that traffic on the WAN. The filter toward the same
  node keeps the interface match.
*/
{ nftypes, ... }:
let
  inherit (nftypes.dsl)
    accept
    expr
    inSet
    jump
    mangle
    ;
  inherit (nftypes.dsl.fields) ip meta;

  toOfficeAddress = inSet ip.daddr (expr.setRef "office_v4");
in
{
  body = {
    settings = {
      stateful = false;
      loopback = false;
    };

    zones = {
      lan.interfaces = [ "lan0" ];
      vpn.interfaces = [ "wg0" ];
    };

    nodes.office = {
      parent = "vpn";
      address.ipv4 = "10.50.0.5";
    };

    droutes.office-via-vpn = {
      to = [ "office" ];
      rule = [ (mangle meta.mark 200) ];
    };

    filters.lan-office = {
      from = [ "lan" ];
      to = [ "office" ];
      rule = [ accept ];
    };
  };

  assertions = compiled: [
    {
      description = "the droute's jump matches office's address on any interface";
      expr = compiled.table.chains."output-at-mangle".rules;
      expected = [
        [
          toOfficeAddress
          (jump "output-at-mangle__office")
        ]
      ];
    }
    {
      description = "the filter's jump also matches vpn's interface";
      expr = compiled.table.chains."forward-at-filter".rules;
      expected = [
        [
          (inSet meta.iifname (expr.setRef "lan_iifs"))
          (inSet meta.oifname (expr.setRef "vpn_iifs"))
          toOfficeAddress
          (jump "forward-at-filter__lan-TO-office")
        ]
      ];
    }
  ];
}

/*
  Destination wildcard under a hierarchy — pins that `to = [ "all" ]`
  expands to root zones and the local zone, as `from = [ "all" ]` does.

  With a cell for every zone, `vpn → all drop` would put a drop on
  `nas` that runs before `vpn → lan accept` and cut the node off from
  a zone it belongs to. The node still gets the wildcard's drop through
  its root where no rule toward `lan` lets a packet in.
*/
{ nftypes, ... }:
let
  inherit (nftypes.dsl) accept drop;
in
{
  body = {
    settings = {
      stateful = false;
      loopback = false;
    };

    zones = {
      vpn.interfaces = [ "wg0" ];
      lan.interfaces = [ "lan0" ];
    };

    nodes.nas = {
      parent = "lan";
      address.ipv4 = "10.0.0.5";
    };

    filters.vpn-lan = {
      from = [ "vpn" ];
      to = [ "lan" ];
      rule = [ accept ];
    };

    policies.vpn-deny = {
      from = [ "vpn" ];
      to = [ "all" ];
      verdict = "drop";
    };
  };

  assertions = compiled: [
    {
      description = "the wildcard adds no sub-chain toward nas";
      expr = builtins.mapAttrs (_: chain: chain.rules) (
        removeAttrs compiled.table.chains [
          "forward-at-filter"
          "input-at-filter"
        ]
      );
      expected = {
        "forward-at-filter__vpn-TO-lan" = [
          [ accept ]
          [ drop ]
        ];
        "forward-at-filter__vpn-TO-vpn" = [ [ drop ] ];
        "input-at-filter__vpn-TO-local" = [ [ drop ] ];
      };
    }
  ];
}

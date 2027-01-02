/*
  Interface anchoring of a destination node — pins that an address-only
  node keeps its nearest ancestor's interface match as a destination,
  where the hook can match the output interface.

  `srv` is a node under `lan` (`lan0`). A packet to its address that
  leaves through `wan0` is not in `lan`, so it is not toward `srv`
  either: the forward jump and the srcnat jump both match `lan0`. At
  prerouting the output interface is not known yet, so there the node
  matches by address alone.
*/
{ nftypes, ... }:
let
  inherit (nftypes.dsl)
    accept
    drop
    eq
    expr
    inSet
    jump
    ;
  inherit (nftypes.dsl.fields) ip meta tcp;

  fromWan = inSet meta.iifname (expr.setRef "wan_iifs");
  throughLan = inSet meta.oifname (expr.setRef "lan_iifs");
  toSrvAddress = inSet ip.daddr (expr.setRef "srv_v4");
in
{
  body = {
    settings = {
      stateful = false;
      loopback = false;
    };

    zones = {
      lan.interfaces = [ "lan0" ];
      wan.interfaces = [ "wan0" ];
    };

    nodes.srv = {
      parent = "lan";
      address.ipv4 = "10.0.0.5";
    };

    filters = {
      srv-http = {
        from = [ "wan" ];
        to = [ "srv" ];
        rule = [
          (eq tcp.dport 80)
          accept
        ];
      };
      srv-telnet = {
        from = [ "wan" ];
        to = [ "srv" ];
        chain = {
          hook = "prerouting";
          priority = "raw";
        };
        rule = [
          (eq tcp.dport 23)
          drop
        ];
      };
    };

    snats.srv-hairpin = {
      from = [ "wan" ];
      to = [ "srv" ];
      rule.action.masquerade = { };
    };
  };

  assertions = compiled: [
    {
      description = "forward jump toward srv matches lan's interface";
      expr = compiled.table.chains."forward-at-filter".rules;
      expected = [
        [
          fromWan
          throughLan
          toSrvAddress
          (jump "forward-at-filter__wan-TO-srv")
        ]
      ];
    }
    {
      description = "srcnat jump toward srv matches lan's interface";
      expr = compiled.table.chains."postrouting-at-srcnat".rules;
      expected = [
        [
          fromWan
          throughLan
          toSrvAddress
          (jump "postrouting-at-srcnat__wan-TO-srv")
        ]
      ];
    }
    {
      description = "prerouting jump toward srv matches by address alone";
      expr = compiled.table.chains."prerouting-at-raw".rules;
      expected = [
        [
          fromWan
          toSrvAddress
          (jump "prerouting-at-raw__wan-TO-srv")
        ]
      ];
    }
  ];
}

/*
  Early entries toward a parent destination — pins that a parent
  destination's entries below priority 100 run before the rules toward
  its children, as they do on the from side.

  `vpn → lan` drops telnet with `priority = "first"`, which has to beat
  `vpn → nas accept`. Its other entry stays a fallback after the node's
  rules, so the two halves of `vpn → lan` sit in separate sub-chains
  around the jump toward `nas`. The split covers the child source
  `laptop` too, whose early entry toward `lan` keeps its place below
  `vpn`'s. `vpn → dmz` has an early entry but no rules for a child of
  `dmz`, so it stays in one sub-chain.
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

  fromVpn = inSet meta.iifname (expr.setRef "vpn_iifs");
  toLan = [
    (inSet meta.oifname (expr.setRef "lan_iifs"))
    (inSet ip.daddr (expr.setRef "lan_v4"))
  ];
  toNas = [
    (inSet meta.oifname (expr.setRef "lan_iifs"))
    (inSet ip.daddr (expr.setRef "nas_v4"))
  ];
  fromLaptop = [
    fromVpn
    (inSet ip.saddr (expr.setRef "laptop_v4"))
  ];
in
{
  body = {
    settings = {
      stateful = false;
      loopback = false;
    };

    zones = {
      vpn.interfaces = [ "wg0" ];
      dmz.interfaces = [ "dmz0" ];
      lan = {
        interfaces = [ "lan0" ];
        cidrs = [ "10.0.0.0/24" ];
      };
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
      no-telnet = {
        from = [ "vpn" ];
        to = [
          "lan"
          "dmz"
        ];
        priority = "first";
        rule = [
          (eq tcp.dport 23)
          drop
        ];
      };
      no-smtp-from-laptop = {
        from = [ "laptop" ];
        to = [ "lan" ];
        priority = "preDispatch";
        rule = [
          (eq tcp.dport 25)
          drop
        ];
      };
      lan-http = {
        from = [ "vpn" ];
        to = [ "lan" ];
        rule = [
          (eq tcp.dport 80)
          accept
        ];
      };
    };

    policies.vpn-nas = {
      from = [ "vpn" ];
      to = [ "nas" ];
      verdict = "accept";
    };
  };

  assertions = compiled: [
    {
      description = "early entries toward lan run before the jump toward nas, the rest after it, each in one sub-chain";
      expr = builtins.mapAttrs (_: chain: chain.rules) compiled.table.chains;
      expected = {
        "forward-at-filter" = [
          [
            fromVpn
            (inSet meta.oifname (expr.setRef "dmz_iifs"))
            (jump "forward-at-filter__vpn-TO-dmz")
          ]
          ([ fromVpn ] ++ toLan ++ [ (jump "forward-at-filter__vpn-TO-lan-EARLY") ])
          ([ fromVpn ] ++ toNas ++ [ (jump "forward-at-filter__vpn-TO-nas") ])
          ([ fromVpn ] ++ toLan ++ [ (jump "forward-at-filter__vpn-TO-lan") ])
        ];
        "forward-at-filter__vpn-TO-dmz" = [
          [
            (eq tcp.dport 23)
            drop
          ]
        ];
        "forward-at-filter__vpn-TO-lan-EARLY" = [
          [
            (eq tcp.dport 23)
            drop
          ]
          (fromLaptop ++ [ (jump "forward-at-filter__laptop-TO-lan-EARLY") ])
        ];
        "forward-at-filter__laptop-TO-lan-EARLY" = [
          [
            (eq tcp.dport 25)
            drop
          ]
        ];
        "forward-at-filter__vpn-TO-nas" = [ [ accept ] ];
        "forward-at-filter__vpn-TO-lan" = [
          [
            (eq tcp.dport 80)
            accept
          ]
        ];
      };
    }
  ];
}

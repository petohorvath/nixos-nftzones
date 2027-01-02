/*
  Payload-keyed zones opposite an address-only zone — pins that only
  the `ip` / `ip6` protocols decide whether two variants conflict. A
  match on another payload protocol must not cost a zone its jump, or
  the traffic passes by the rules meant for it. `chainPolicy =
  "accept"` makes that fail open.

    - `cam`, `tagged` and `probe` under `lan`, keyed by source MAC,
      VLAN and TCP source port: `lan`'s deny toward `srv` covers them.
    - `kiosk`, keyed by source MAC without a parent.
    - `printer` under `office`, keyed by destination MAC: the deny
      from `srv` toward `office` covers it on the to side.
*/
{ nftypes, ... }:
let
  inherit (nftypes.dsl)
    eq
    expr
    inSet
    jump
    ;
  inherit (nftypes.dsl.fields)
    ether
    ip
    meta
    tcp
    vlan
    ;

  camMac = eq ether.saddr "02:00:00:00:00:01";
  kioskMac = eq ether.saddr "02:00:00:00:00:02";
  printerMac = eq ether.daddr "02:00:00:00:00:03";
in
{
  body = {
    settings = {
      chainPolicy = "accept";
      stateful = false;
      loopback = false;
    };

    zones = {
      lan.interfaces = [ "lan0" ];
      cam = {
        parent = "lan";
        interfaces = [ "cam0" ];
        matchOverride.ingress.extra = [ camMac ];
      };
      probe = {
        parent = "lan";
        interfaces = [ "probe0" ];
        matchOverride.ingress.extra = [ (eq tcp.sport 999) ];
      };
      tagged = {
        parent = "lan";
        interfaces = [ "trunk0" ];
        matchOverride.ingress.extra = [ (eq vlan.id 10) ];
      };

      kiosk.matchOverride.ingress.extra = [ kioskMac ];

      office.interfaces = [ "office0" ];
      printer = {
        parent = "office";
        interfaces = [ "printer0" ];
        matchOverride.egress.extra = [ printerMac ];
      };

      srv.cidrs = [ "10.9.0.0/24" ];
    };

    policies = {
      kiosk-to-srv = {
        from = [ "kiosk" ];
        to = [ "srv" ];
        verdict = "drop";
      };
      lan-to-srv = {
        from = [ "lan" ];
        to = [ "srv" ];
        verdict = "drop";
      };
      srv-to-office = {
        from = [ "srv" ];
        to = [ "office" ];
        verdict = "drop";
      };
    };
  };

  # The address-only zone shares packets with the interface zones.
  warnings = [
    {
      tag = "crossAxisOverlap";
      path = [
        "zones"
        "cam"
      ];
    }
    {
      tag = "crossAxisOverlap";
      path = [
        "zones"
        "lan"
      ];
    }
    {
      tag = "crossAxisOverlap";
      path = [
        "zones"
        "office"
      ];
    }
    {
      tag = "crossAxisOverlap";
      path = [
        "zones"
        "printer"
      ];
    }
    {
      tag = "crossAxisOverlap";
      path = [
        "zones"
        "probe"
      ];
    }
    {
      tag = "crossAxisOverlap";
      path = [
        "zones"
        "srv"
      ];
    }
  ];

  assertions =
    compiled:
    let
      toSrv = inSet ip.daddr (expr.setRef "srv_v4");
      fromSrv = inSet ip.saddr (expr.setRef "srv_v4");
      lanJump = jump "forward-at-filter__lan-TO-srv";
      officeJump = jump "forward-at-filter__srv-TO-office";
    in
    [
      {
        description = "every payload-keyed zone keeps its jump opposite an address-only zone";
        expr = compiled.table.chains."forward-at-filter".rules;
        expected = [
          [
            kioskMac
            toSrv
            (jump "forward-at-filter__kiosk-TO-srv")
          ]
          [
            (inSet meta.iifname (expr.setRef "lan_OWN_iifs"))
            toSrv
            lanJump
          ]
          [
            (inSet meta.iifname (expr.setRef "cam_iifs"))
            camMac
            toSrv
            lanJump
          ]
          [
            (inSet meta.iifname (expr.setRef "probe_iifs"))
            (eq tcp.sport 999)
            toSrv
            lanJump
          ]
          [
            (inSet meta.iifname (expr.setRef "tagged_iifs"))
            (eq vlan.id 10)
            toSrv
            lanJump
          ]
          [
            fromSrv
            (inSet meta.oifname (expr.setRef "office_OWN_iifs"))
            officeJump
          ]
          [
            fromSrv
            (inSet meta.oifname (expr.setRef "printer_iifs"))
            printerMac
            officeJump
          ]
        ];
      }
    ];
}

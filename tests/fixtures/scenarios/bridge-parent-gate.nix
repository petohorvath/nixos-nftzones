/*
  Bridge-family parent gate with MAC- and VLAN-narrowed children —
  covers bridge tables and L2 overrides:
    - `bridged` (`br0`) with a VLAN-narrowed child (`tagged` on
      `br1` AND `vlan id 10`): `bridged`'s gate splits into
      `@bridged_OWN_iifs` and `@tagged_iifs` + `vlan id 10`, so
      untagged frames on `br1` never enter `bridged`'s sub-chain.
    - `mac-host` (MAC-only child under `bridged`): keeps `bridged`'s
      own interface (`@bridged_OWN_iifs`, `br0` only) alongside its
      `ether saddr` match in its child-dispatch jump.
    - `servers` (addresses only): the VLAN-narrowed part of
      `bridged`'s gate keeps its jump opposite an `ip` match.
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
  inherit (nftypes.dsl.fields)
    ether
    ip
    meta
    vlan
    ;
in
{
  body = {
    family = "bridge";
    settings = {
      stateful = false;
      loopback = false;
    };

    zones = {
      bridged.interfaces = [ "br0" ];
      tagged = {
        parent = "bridged";
        interfaces = [ "br1" ];
        matchOverride.ingress.extra = [ (eq vlan.id 10) ];
      };
      mac-host = {
        parent = "bridged";
        matchOverride.ingress.extra = [ (eq ether.saddr "02:00:00:00:00:01") ];
      };
      servers.cidrs = [ "10.9.0.0/24" ];
      uplink.interfaces = [ "eth0" ];
    };

    filters = {
      bridged-out = {
        from = [ "bridged" ];
        to = [ "uplink" ];
        rule = [ accept ];
      };
      bridged-to-servers = {
        from = [ "bridged" ];
        to = [ "servers" ];
        rule = [ drop ];
      };
      tagged-drop = {
        from = [ "tagged" ];
        to = [ "uplink" ];
        rule = [ drop ];
      };
      mac-host-drop = {
        from = [ "mac-host" ];
        to = [ "uplink" ];
        rule = [ drop ];
      };
    };
  };

  # The address-only zone shares packets with the interface zones.
  warnings = [
    {
      tag = "crossAxisOverlap";
      path = [
        "zones"
        "bridged"
      ];
    }
    {
      tag = "crossAxisOverlap";
      path = [
        "zones"
        "servers"
      ];
    }
    {
      tag = "crossAxisOverlap";
      path = [
        "zones"
        "servers"
      ];
    }
  ];

  assertions = compiled: [
    {
      description = "bridge forward chain keeps bridged_OWN_iifs separate from tagged_iifs + vlan id 10";
      expr = compiled.table.chains."forward-at-filter".rules;
      expected = [
        [
          (inSet meta.iifname (expr.setRef "bridged_OWN_iifs"))
          (inSet ip.daddr (expr.setRef "servers_v4"))
          (jump "forward-at-filter__bridged-TO-servers")
        ]
        [
          (inSet meta.iifname (expr.setRef "tagged_iifs"))
          (eq vlan.id 10)
          (inSet ip.daddr (expr.setRef "servers_v4"))
          (jump "forward-at-filter__bridged-TO-servers")
        ]
        [
          (inSet meta.iifname (expr.setRef "bridged_OWN_iifs"))
          (inSet meta.oifname (expr.setRef "uplink_iifs"))
          (jump "forward-at-filter__bridged-TO-uplink")
        ]
        [
          (inSet meta.iifname (expr.setRef "tagged_iifs"))
          (eq vlan.id 10)
          (inSet meta.oifname (expr.setRef "uplink_iifs"))
          (jump "forward-at-filter__bridged-TO-uplink")
        ]
      ];
    }
    {
      description = "mac-host child jump inside bridged keeps @bridged_OWN_iifs alongside ether saddr";
      expr = builtins.elem [
        (inSet meta.iifname (expr.setRef "bridged_OWN_iifs"))
        (eq ether.saddr "02:00:00:00:00:01")
        (jump "forward-at-filter__mac-host-TO-uplink")
      ] compiled.table.chains."forward-at-filter__bridged-TO-uplink".rules;
      expected = true;
    }
  ];
}

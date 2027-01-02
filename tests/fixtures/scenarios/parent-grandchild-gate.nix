/*
  Grandchild hierarchy gate — tests three-level nesting for both:
    - mixed root (`corp`) -> mixed child (`dmz`) -> mixed grandchild
      (`app`), keeping each level's interface and CIDR paired in
      every enclosing gate;
    - mixed root (`corp`) -> empty grouping intermediate (`group`)
      -> address-only grandchild node (`host`), anchoring `host` to
      `corp`'s own interface (`@corp_OWN_iifs`) right through the
      empty intermediate.
*/
{ nftypes, ... }:
let
  inherit (nftypes.dsl)
    accept
    eq
    expr
    inSet
    jump
    ;
  inherit (nftypes.dsl.fields) ip meta tcp;
in
{
  body = {
    settings = {
      stateful = false;
      loopback = false;
    };

    zones = {
      corp = {
        interfaces = [ "corp0" ];
        cidrs = [ "10.0.0.0/24" ];
      };
      dmz = {
        parent = "corp";
        interfaces = [ "dmz0" ];
        cidrs = [ "10.1.0.0/24" ];
      };
      app = {
        parent = "dmz";
        interfaces = [ "app0" ];
        cidrs = [ "10.2.0.0/24" ];
      };
      group.parent = "corp";
    };

    nodes.host = {
      parent = "group";
      address.ipv4 = "10.3.0.5";
    };

    filters = {
      app-https = {
        from = [ "app" ];
        to = [ "local" ];
        rule = [
          (eq tcp.dport 443)
          accept
        ];
      };
      host-ssh = {
        from = [ "host" ];
        to = [ "local" ];
        rule = [
          (eq tcp.dport 22)
          accept
        ];
      };
    };
  };

  assertions = compiled: [
    {
      description = "root corp gate pairs each member's interface and CIDR and anchors grandchild host to corp_OWN_iifs";
      expr = compiled.table.chains."input-at-filter".rules;
      expected = [
        [
          (inSet meta.iifname (expr.setRef "corp_OWN_iifs"))
          (inSet ip.saddr (expr.setRef "corp_OWN_v4"))
          (jump "input-at-filter__corp-TO-local")
        ]
        [
          (inSet meta.iifname (expr.setRef "dmz_OWN_iifs"))
          (inSet ip.saddr (expr.setRef "dmz_OWN_v4"))
          (jump "input-at-filter__corp-TO-local")
        ]
        [
          (inSet meta.iifname (expr.setRef "app_iifs"))
          (inSet ip.saddr (expr.setRef "app_v4"))
          (jump "input-at-filter__corp-TO-local")
        ]
        [
          (inSet meta.iifname (expr.setRef "corp_OWN_iifs"))
          (inSet ip.saddr (expr.setRef "group_v4"))
          (jump "input-at-filter__corp-TO-local")
        ]
      ];
    }
    {
      description = "dmz child-dispatch jump inside corp keeps dmz and app constraints paired";
      expr = compiled.table.chains."input-at-filter__corp-TO-local".rules;
      expected = [
        [
          (inSet meta.iifname (expr.setRef "dmz_OWN_iifs"))
          (inSet ip.saddr (expr.setRef "dmz_OWN_v4"))
          (jump "input-at-filter__dmz-TO-local")
        ]
        [
          (inSet meta.iifname (expr.setRef "app_iifs"))
          (inSet ip.saddr (expr.setRef "app_v4"))
          (jump "input-at-filter__dmz-TO-local")
        ]
        [
          (inSet meta.iifname (expr.setRef "corp_OWN_iifs"))
          (inSet ip.saddr (expr.setRef "group_v4"))
          (jump "input-at-filter__group-TO-local")
        ]
      ];
    }
    {
      description = "host child-dispatch jump inside group keeps corp_OWN_iifs";
      expr = compiled.table.chains."input-at-filter__group-TO-local".rules;
      expected = [
        [
          (inSet meta.iifname (expr.setRef "corp_OWN_iifs"))
          (inSet ip.saddr (expr.setRef "host_v4"))
          (jump "input-at-filter__host-TO-local")
        ]
      ];
    }
  ];
}

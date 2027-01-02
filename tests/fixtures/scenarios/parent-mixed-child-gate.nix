/*
  Parent gate with mixed-axis children — pins that a parent zone's
  dispatch gate keeps each member zone's own interface and address
  constraints ANDed together instead of taking a union per axis and
  ANDing the unions.

  Two shapes:
    - Interface-only parent (`office` on `office0`) with a mixed
      child (`iot` on `iot0` AND `192.168.60.0/24`). IPv6 or
      out-of-CIDR traffic on `iot0` belongs to neither zone and
      must not enter `office`'s sub-chain.
    - Mixed parent (`lan` on `lan0` AND `10.0.0.0/24`) with a mixed
      child (`guest` on `guest0` AND `192.168.50.0/24`). Parent-CIDR
      (`10.0.0.x`), out-of-CIDR, or IPv6 traffic on `guest0` belongs
      to neither zone and must not enter `lan`'s sub-chain.

  Both transitive sets (`office_iifs`, `lan_iifs`, `lan_v4`) stay
  emitted with their full subtree contents for rule-body references
  (ADR-0004), while the gates use own-only sets (`_OWN_`) where a
  parent's own elements differ from its transitive set.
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
in
{
  body = {
    settings = {
      stateful = false;
      loopback = false;
    };

    zones = {
      office.interfaces = [ "office0" ];
      iot = {
        parent = "office";
        interfaces = [ "iot0" ];
        cidrs = [ "192.168.60.0/24" ];
      };

      lan = {
        interfaces = [ "lan0" ];
        cidrs = [ "10.0.0.0/24" ];
      };
      guest = {
        parent = "lan";
        interfaces = [ "guest0" ];
        cidrs = [ "192.168.50.0/24" ];
      };
    };

    filters = {
      office-ssh = {
        from = [ "office" ];
        to = [ "local" ];
        rule = [
          (eq tcp.dport 22)
          accept
        ];
      };
      iot-drop = {
        from = [ "iot" ];
        to = [ "local" ];
        rule = [ drop ];
      };
      lan-ssh = {
        from = [ "lan" ];
        to = [ "local" ];
        rule = [
          (eq tcp.dport 22)
          accept
        ];
      };
      guest-drop = {
        from = [ "guest" ];
        to = [ "local" ];
        rule = [ drop ];
      };
    };
  };

  assertions = compiled: [
    {
      description = "input base chain keeps each zone's interface and CIDR constraints paired instead of ANDing transitive axis unions";
      expr = compiled.table.chains."input-at-filter".rules;
      expected = [
        [
          (inSet meta.iifname (expr.setRef "lan_OWN_iifs"))
          (inSet ip.saddr (expr.setRef "lan_OWN_v4"))
          (jump "input-at-filter__lan-TO-local")
        ]
        [
          (inSet meta.iifname (expr.setRef "guest_iifs"))
          (inSet ip.saddr (expr.setRef "guest_v4"))
          (jump "input-at-filter__lan-TO-local")
        ]
        [
          (inSet meta.iifname (expr.setRef "office_OWN_iifs"))
          (jump "input-at-filter__office-TO-local")
        ]
        [
          (inSet meta.iifname (expr.setRef "iot_iifs"))
          (inSet ip.saddr (expr.setRef "iot_v4"))
          (jump "input-at-filter__office-TO-local")
        ]
      ];
    }
    {
      description = "transitive sets keep full subtree membership while own-only sets carry only the parent's own elements";
      expr = {
        officeTrans = compiled.table.sets.office_iifs.elements;
        officeOwn = (compiled.table.sets.office_OWN_iifs or { }).elements or null;
        lanTransIfs = compiled.table.sets.lan_iifs.elements;
        lanOwnIfs = (compiled.table.sets.lan_OWN_iifs or { }).elements or null;
        lanTransV4 = compiled.table.sets.lan_v4.elements;
        lanOwnV4 = (compiled.table.sets.lan_OWN_v4 or { }).elements or null;
      };
      expected = {
        officeTrans = [
          "office0"
          "iot0"
        ];
        officeOwn = [ "office0" ];
        lanTransIfs = [
          "lan0"
          "guest0"
        ];
        lanOwnIfs = [ "lan0" ];
        lanTransV4 = [
          (expr.prefix "10.0.0.0" 24)
          (expr.prefix "192.168.50.0" 24)
        ];
        lanOwnV4 = [ (expr.prefix "10.0.0.0" 24) ];
      };
    }
  ];
}

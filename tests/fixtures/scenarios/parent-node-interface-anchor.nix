/*
  Address-only node interface anchoring — pins that an address-only
  node under an interface zone keeps its nearest ancestor's own
  interface match in its child-dispatch jump so traffic from another
  interface forging the node's IP cannot enter the node's sub-chain.

  Covers two parent shapes:
    - `dmz` (`dmz0`) with only node `db`: `dmz`'s own interface equals
      `@dmz_iifs`, so no `_OWN_` set is emitted and `db` anchors to
      `@dmz_iifs`.
    - `lan` (`lan0`) with sibling interface zone `guest` (`guest0`)
      and node `web`: `lan`'s base-chain gate stays a single exact
      `@lan_iifs` jump, while `web`'s child-dispatch jump anchors to
      `@lan_OWN_iifs` (`lan0` only), keeping forged traffic on
      `guest0` out of `web`'s sub-chain.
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
      dmz.interfaces = [ "dmz0" ];
      lan.interfaces = [ "lan0" ];
      guest = {
        parent = "lan";
        interfaces = [ "guest0" ];
      };
    };

    nodes = {
      db = {
        parent = "dmz";
        address.ipv4 = "10.0.1.5";
      };
      web = {
        parent = "lan";
        address.ipv4 = "10.0.0.5";
      };
    };

    filters = {
      db-pg = {
        from = [ "db" ];
        to = [ "local" ];
        rule = [
          (eq tcp.dport 5432)
          accept
        ];
      };
      web-http = {
        from = [ "web" ];
        to = [ "local" ];
        rule = [
          (eq tcp.dport 80)
          accept
        ];
      };
      guest-dns = {
        from = [ "guest" ];
        to = [ "local" ];
        rule = [
          (eq tcp.dport 53)
          accept
        ];
      };
    };
  };

  assertions = compiled: [
    {
      description = "both roots still collapse to single exact transitive interface jumps in input";
      expr = compiled.table.chains."input-at-filter".rules;
      expected = [
        [
          (inSet meta.iifname (expr.setRef "dmz_iifs"))
          (jump "input-at-filter__dmz-TO-local")
        ]
        [
          (inSet meta.iifname (expr.setRef "lan_iifs"))
          (jump "input-at-filter__lan-TO-local")
        ]
      ];
    }
    {
      description = "db jump inside dmz keeps @dmz_iifs without creating a redundant dmz_OWN_iifs set";
      expr = {
        rules = compiled.table.chains."input-at-filter__dmz-TO-local".rules;
        hasDmzOwn = compiled.table.sets ? dmz_OWN_iifs;
      };
      expected = {
        rules = [
          [
            (inSet meta.iifname (expr.setRef "dmz_iifs"))
            (inSet ip.saddr (expr.setRef "db_v4"))
            (jump "input-at-filter__db-TO-local")
          ]
        ];
        hasDmzOwn = false;
      };
    }
    {
      description = "web jump inside lan keeps @lan_OWN_iifs (lan0 only), excluding guest0";
      expr = {
        rules = compiled.table.chains."input-at-filter__lan-TO-local".rules;
        lanOwn = compiled.table.sets.lan_OWN_iifs.elements;
      };
      expected = {
        rules = [
          [
            (inSet meta.iifname (expr.setRef "guest_iifs"))
            (jump "input-at-filter__guest-TO-local")
          ]
          [
            (inSet meta.iifname (expr.setRef "lan_OWN_iifs"))
            (inSet ip.saddr (expr.setRef "web_v4"))
            (jump "input-at-filter__web-TO-local")
          ]
        ];
        lanOwn = [ "lan0" ];
      };
    }
  ];
}

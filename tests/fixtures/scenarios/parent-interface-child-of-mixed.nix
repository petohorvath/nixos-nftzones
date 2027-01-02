/*
  Interface-only child of a mixed parent — pins that `guest`
  (interfaces only) under `lan` (interfaces + IPv4 CIDRs) is not
  cut off by ANDing `lan`'s CIDRs against `guest0`. Under
  `chainPolicy = "accept"`, a wildcard `from = [ "all" ]` deny
  must still catch IPv6 and out-of-`lan`-CIDR traffic arriving on
  `guest0`.
*/
{ nftypes, ... }:
let
  inherit (nftypes.dsl)
    expr
    inSet
    jump
    ;
  inherit (nftypes.dsl.fields) ip meta;
in
{
  body = {
    settings = {
      chainPolicy = "accept";
      stateful = false;
      loopback = false;
    };

    zones = {
      lan = {
        interfaces = [ "lan0" ];
        cidrs = [ "10.0.0.0/24" ];
      };
      guest = {
        parent = "lan";
        interfaces = [ "guest0" ];
      };
      wan.interfaces = [ "wan0" ];
    };

    policies.deny-all = {
      from = [ "all" ];
      to = [ "wan" ];
      verdict = "drop";
    };
  };

  assertions = compiled: [
    {
      description = "lan gate pairs lan_OWN_iifs with lan_v4 and emits a family-agnostic guest_iifs branch so all guest0 traffic reaches the deny";
      expr = {
        lanOwn = builtins.elem [
          (inSet meta.iifname (expr.setRef "lan_OWN_iifs"))
          (inSet ip.saddr (expr.setRef "lan_v4"))
          (inSet meta.oifname (expr.setRef "wan_iifs"))
          (jump "forward-at-filter__lan-TO-wan")
        ] compiled.table.chains."forward-at-filter".rules;
        guestBranch = builtins.elem [
          (inSet meta.iifname (expr.setRef "guest_iifs"))
          (inSet meta.oifname (expr.setRef "wan_iifs"))
          (jump "forward-at-filter__lan-TO-wan")
        ] compiled.table.chains."forward-at-filter".rules;
      };
      expected = {
        lanOwn = true;
        guestBranch = true;
      };
    }
    {
      description = "lan reuses lan_v4 directly because guest adds no CIDRs, and emits lan_OWN_iifs for its own interface";
      expr = {
        hasOwnIifs = compiled.table.sets ? lan_OWN_iifs;
        hasOwnV4 = compiled.table.sets ? lan_OWN_v4;
        ownIifs = compiled.table.sets.lan_OWN_iifs.elements;
        transIifs = compiled.table.sets.lan_iifs.elements;
      };
      expected = {
        hasOwnIifs = true;
        hasOwnV4 = false;
        ownIifs = [ "lan0" ];
        transIifs = [
          "lan0"
          "guest0"
        ];
      };
    }
  ];
}

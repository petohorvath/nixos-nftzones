/*
  Override-narrowed child under a parent zone — pins that a child
  narrowed by `matchOverride.ingress.extra` keeps its own interface
  and extra match ANDed together inside the parent's gate, instead
  of letting unmarked traffic on the child's interface enter the
  parent's sub-chain via a bare transitive `@lan_iifs` jump.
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
  inherit (nftypes.dsl.fields) meta tcp;
in
{
  body = {
    settings = {
      stateful = false;
      loopback = false;
    };

    zones = {
      lan.interfaces = [ "lan0" ];
      marked = {
        parent = "lan";
        interfaces = [ "mark0" ];
        matchOverride.ingress.extra = [ (eq meta.mark 1) ];
      };
    };

    filters = {
      lan-ssh = {
        from = [ "lan" ];
        to = [ "local" ];
        rule = [
          (eq tcp.dport 22)
          accept
        ];
      };
      marked-drop = {
        from = [ "marked" ];
        to = [ "local" ];
        rule = [ drop ];
      };
    };
  };

  assertions = compiled: [
    {
      description = "parent gate splits into own interface and child interface+mark so unmarked traffic on mark0 never enters lan";
      expr = compiled.table.chains."input-at-filter".rules;
      expected = [
        [
          (inSet meta.iifname (expr.setRef "lan_OWN_iifs"))
          (jump "input-at-filter__lan-TO-local")
        ]
        [
          (inSet meta.iifname (expr.setRef "marked_iifs"))
          (eq meta.mark 1)
          (jump "input-at-filter__lan-TO-local")
        ]
      ];
    }
    {
      description = "lan_OWN_iifs carries only lan0 while transitive lan_iifs still carries both";
      expr = {
        own = compiled.table.sets.lan_OWN_iifs.elements;
        trans = compiled.table.sets.lan_iifs.elements;
      };
      expected = {
        own = [ "lan0" ];
        trans = [
          "lan0"
          "mark0"
        ];
      };
    }
  ];
}

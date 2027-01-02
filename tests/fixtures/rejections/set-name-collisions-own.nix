/*
  Rejection scenario for `setNameCollision` on an own-only generated
  set — user declares `objects.sets.lan_OWN_iifs`, which collides
  with the own-only interface set generated when `lan` cannot use its
  transitive `@lan_iifs` as an exact gate.
*/
_: {
  description = "setNameCollision: user set name matches generated own-only zone set name";

  errors = [
    {
      tag = "setNameCollision";
      path = [
        "objects"
        "sets"
        "lan_OWN_iifs"
      ];
    }
  ];

  body = {
    zones = {
      lan.interfaces = [ "lan0" ];
      guest = {
        parent = "lan";
        interfaces = [ "guest0" ];
        cidrs = [ "192.168.50.0/24" ];
      };
    };

    objects.sets.lan_OWN_iifs = {
      type = "ifname";
    };
  };
}

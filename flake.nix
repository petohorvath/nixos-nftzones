{
  description = "nixos-nftzones — library for zone-based nftables firewall configuration";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };
    nix-libnet = {
      url = "github:petohorvath/nix-libnet/v0.2.0";
      inputs = {
        flake-parts.follows = "flake-parts";
        nixpkgs.follows = "nixpkgs";
        nix-unit.follows = "";
        treefmt-nix.follows = "";
      };
    };
    # Downstream flakes follow `nftzones/nix-nftypes`, so keep this input
    # name.
    nix-nftypes = {
      url = "github:petohorvath/nix-nftypes/v0.2.0";
      inputs = {
        flake-parts.follows = "flake-parts";
        nixpkgs.follows = "nixpkgs";
        nix-unit.follows = "";
        treefmt-nix.follows = "";
      };
    };
  };

  outputs =
    inputs@{
      flake-parts,
      nix-libnet,
      nix-nftypes,
      nixpkgs,
      ...
    }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];

      imports = [ flake-parts.flakeModules.partitions ];

      partitions.dev = {
        extraInputs = import ./dev/_inputs;
        module = ./dev;
      };

      partitionedAttrs = {
        checks = "dev";
        devShells = "dev";
        formatter = "dev";
        tests = "dev";
      };

      flake = {
        lib = import ./lib {
          inputs = {
            inherit (nixpkgs) lib;
            libnet = nix-libnet.lib.withLib nixpkgs.lib;
            nftypes = nix-nftypes.lib;
          };
        };
        # The key lets NixOS deduplicate the module when more than one
        # module imports it; `importApply` alone gives it none.
        nixosModules.default = {
          key = "nixos-nftzones#nixosModules.default";
          imports = [
            (flake-parts.lib.importApply ./nixos/module.nix {
              libnet = nix-libnet.lib;
              nftypes = nix-nftypes.lib;
            })
          ];
        };
      };
    };
}

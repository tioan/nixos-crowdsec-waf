{
  description = "A web application firewall for NixOS: CrowdSec's AppSec in front of nginx (OpenResty) and Traefik, with per-name block/detect modes";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";

  outputs =
    { nixpkgs, ... }:
    let
      inherit (nixpkgs) lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      module = ./modules/crowdsec-waf.nix;
    in
    {
      nixosModules = {
        default = module;
        crowdsec-waf = module;
      };

      # Neither is in nixpkgs. The module's package options default to
      # these, built with the host's pkgs.
      packages = forSystems (pkgs: {
        crowdsec-lua-bouncer = pkgs.callPackage ./pkgs/crowdsec-lua-bouncer.nix { };
        crowdsec-traefik-plugin = pkgs.callPackage ./pkgs/crowdsec-traefik-plugin.nix { };
      });

      checks =
        forSystems (pkgs: {
          # Module evaluation, no VM.
          eval = import ./tests/eval.nix { inherit pkgs module; };
        })
        // {
          x86_64-linux = {
            eval = import ./tests/eval.nix {
              pkgs = nixpkgs.legacyPackages.x86_64-linux;
              inherit module;
            };
            # NixOS VM test: CrowdSec, nginx and Traefik on one host, a client
            # sending good and bad requests.
            vm = import ./tests/vm.nix {
              pkgs = nixpkgs.legacyPackages.x86_64-linux;
              inherit module;
            };
          };
        };

      formatter = forSystems (pkgs: pkgs.nixfmt-tree);
    };
}

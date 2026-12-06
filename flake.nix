{
  description = "A web application firewall for NixOS: CrowdSec's AppSec in front of nginx (OpenResty) and Traefik, with per-name block/detect modes";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
  # Only for the checks against the next release (eval-next, vm-next): the
  # module supports both while 26.05 is current. Consumers can point it at
  # their own (`inputs.nixpkgs-next.follows`).
  inputs.nixpkgs-next.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { nixpkgs, nixpkgs-next, ... }:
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

      # Each test against both releases: nixpkgs (26.05) and nixpkgs-next
      # (26.11), the latter as eval-next and vm-next.
      checks = lib.genAttrs systems (
        system:
        let
          tests =
            suffix: pkgs:
            {
              # Module evaluation, no VM.
              "eval${suffix}" = import ./tests/eval.nix { inherit pkgs module; };
            }
            // lib.optionalAttrs (system == "x86_64-linux") {
              # NixOS VM test: CrowdSec, nginx and Traefik on one host, a client
              # sending good and bad requests.
              "vm${suffix}" = import ./tests/vm.nix { inherit pkgs module; };
            };
        in
        tests "" nixpkgs.legacyPackages.${system} // tests "-next" nixpkgs-next.legacyPackages.${system}
      );

      formatter = forSystems (pkgs: pkgs.nixfmt-tree);
    };
}

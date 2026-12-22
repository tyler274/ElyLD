{
  inputs = {
    nixpkgs.url = "https://nixos.org/channels/nixos-unstable/nixexprs.tar.xz";
    crane.url = "github:ipetkov/crane";
    elyos-formal.url = "github:tyler274/elysian-realm?dir=nix/formal-toolchain";
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
      elyos-formal,
    }:
    let
      # Generate an output for each flake-exposed system. Flakes suck.
      forAllSystems = nixpkgs.lib.genAttrs nixpkgs.lib.systems.flakeExposed;

      # Make an attribute-set that instances Nixpkgs with our overlay for each
      # system
      common = forAllSystems (system: {
        pkgs = import nixpkgs {
          inherit system;
          overlays = [
            (import self)
          ];
        };
      });
    in
    {
      formatter = forAllSystems (system: common.${system}.pkgs.nixfmt-tree);

      # Route all uses through here so we are
      # testing it the way most users will use the derivation
      # Which is `import elyld`
      overlays.default = import self;

      nixosModules.default = import ./nix/nixos-module.nix;
      nixosModules.elyld = self.nixosModules.default;

      # Output ElyLD as a stand-alone package.
      packages = forAllSystems (system: rec {
        default = elyld;
        inherit (common.${system}.pkgs) elyld elyld-unwrapped elyld-ld;
      });

      # Tests to ensure ElyLD continues working on NixOS
      # We run unit tests, and some smoke tests that are in Nixpkgs.
      checks = forAllSystems (
        system:
        let
          inherit (common.${system}) pkgs;
        in
        {
          # Tests in Nixpkgs to run
          inherit (pkgs.callPackage ./nix/adapter-test.nix { })
            adapterGcc
            adapter-llvm
            ;

          # Use the crane-cached build artifacts to speed up building the unit tests.
          elyld = pkgs.elyld-unwrapped.overrideAttrs (old: {
            stdenv = p: p.stdenvNoCC;
            CARGO_PROFILE = "ci";
            cargoArtifacts = old.cargoArtifacts.overrideAttrs {
              CARGO_PROFILE = "ci";
            };

            doCheck = true;
            doInstallCheck = false;
            # Skip the build phase and don't install anything
            # because it ends up building libelyld twice. Once for the buildPhase,
            # once for the checkPhase.
            dontBuild = true;
            installPhase = "touch $out";
          });
        }
      );

      # devShell for developing ElyLD
      devShells = forAllSystems (system: {
        default = common.${system}.pkgs.callPackage ./nix/shell.nix {
          lean4 = elyos-formal.packages.${system}.lean4;
        };
        # Kernel + initramfs + qemu boot loop (scripts/boot-loop.sh).
        boot-loop = (common.${system}.pkgs.callPackage ./nix/boot-loop.nix { }).shell;
      });
    };
}

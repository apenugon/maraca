{
  description = "maraca — Cargo + rustup package and toolchain manager for the Rattle language";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (pkgs:
        let
          maraca = pkgs.rustPlatform.buildRustPackage {
            pname = "maraca";
            version = "0.1.34";
            src = self;
            cargoLock.lockFile = ./Cargo.lock;
            doCheck = false;
            meta = with pkgs.lib; {
              description = "Cargo + rustup package and toolchain manager for the Rattle language";
              homepage = "https://maraca.dev";
              license = licenses.asl20;
              mainProgram = "maraca";
            };
          };
        in
        {
          default = maraca;
          maraca = maraca;
        }
      );

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.system}.default}/bin/maraca";
        };
      });
    };
}

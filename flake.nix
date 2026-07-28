{
  description = "Stateless Kanidm authentication gateway for Caddy";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    crane.url = "github:ipetkov/crane";
  };

  outputs =
    {
      self,
      nixpkgs,
      crane,
    }:
    let
      supportedSystems = [
        "aarch64-linux"
        "x86_64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs supportedSystems;
      pkgsFor = system: import nixpkgs { inherit system; };
      packageFor =
        system:
        let
          craneLib = crane.mkLib (pkgsFor system);
          commonArgs = {
            src = craneLib.cleanCargoSource ./.;
            strictDeps = true;
          };
          cargoArtifacts = craneLib.buildDepsOnly commonArgs;
        in
        craneLib.buildPackage (
          commonArgs
          // {
            inherit cargoArtifacts;
            meta.mainProgram = "kanibr";
          }
        );
    in
    {
      packages = forAllSystems (
        system:
        let
          kanibr = packageFor system;
        in
        {
          inherit kanibr;
          default = kanibr;
        }
      );

      devShells = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          craneLib = crane.mkLib pkgs;
        in
        {
          default = craneLib.devShell {
            packages = with pkgs; [
              cargo
              clippy
              rust-analyzer
              rustc
              rustfmt
            ];
          };
        }
      );

      nixosModules = {
        kanibr = import ./nix/module.nix { inherit self; };
        default = self.nixosModules.kanibr;
      };

      checks = forAllSystems (
        system:
        let
          pkgs = pkgsFor system;
          moduleConfig = nixpkgs.lib.nixosSystem {
            inherit system;
            modules = [
              self.nixosModules.default
              {
                system.stateVersion = "26.05";
                services.kanibr = {
                  enable = true;
                  cookieSecretFile = "/run/secrets/kanibr-cookie";
                  services.APP = {
                    serviceName = "example";
                    issuerUrl = "https://idm.example.com/oauth2/openid/example/";
                    clientId = "example";
                    clientSecretFile = "/run/secrets/kanibr-example";
                    externalUrl = "https://app.example.com";
                  };
                };
              }
            ];
          };
          evaluatedService = moduleConfig.config.systemd.services.kanibr;
          moduleEvaluation =
            assert evaluatedService.environment.KANIBR_APP_CLIENT_ID == "example";
            assert evaluatedService.environment.KANIBR_COOKIE_SECRET_FILE == "%d/cookie-secret";
            assert evaluatedService.environment.KANIBR_APP_CLIENT_SECRET_FILE == "%d/client-secret-app";
            assert evaluatedService.serviceConfig.ExecStart == "${self.packages.${system}.kanibr}/bin/kanibr";
            assert builtins.elem "cookie-secret:/run/secrets/kanibr-cookie" evaluatedService.serviceConfig.LoadCredential;
            pkgs.runCommand "kanibr-module-evaluation" { } "touch $out";
        in
        {
          package = self.packages.${system}.kanibr;
          module = moduleEvaluation;
        }
      );
    };
}

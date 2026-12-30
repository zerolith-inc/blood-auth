{
  description = "blood-auth — authentication and authorization framework for Blood";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      blood = pkgs.callPackage ./nix/blood.nix { };
      bloodCC = pkgs.clang.override { bintools = pkgs.llvmPackages.bintools; };
      opensslEnv = {
        BLOOD_CC = "${bloodCC}/bin/clang";
        C_INCLUDE_PATH = "${pkgs.openssl.dev}/include";
        LIBRARY_PATH = "${pkgs.openssl.out}/lib";
        LD_LIBRARY_PATH = "${pkgs.openssl.out}/lib";
        PKG_CONFIG_PATH = "${pkgs.openssl.dev}/lib/pkgconfig";
      };
    in {
      packages.${system} = { inherit blood; };
      devShells.${system} = {
        blood = pkgs.mkShell (opensslEnv // {
          packages = with pkgs; [
            blood
            bloodCC
            openssl
            pkg-config
            sqlite
            postgresql_18
            git
            curl
            cacert
          ];
        });
        ts = pkgs.mkShell {
          packages = with pkgs; [
            nodejs
            pnpm
            bun
            git
          ];
        };
        default = pkgs.mkShell (opensslEnv // {
          packages = with pkgs; [
            blood
            bloodCC
            openssl
            pkg-config
            sqlite
            postgresql_18
            nodejs
            pnpm
            bun
            python3
            jq
            git
            curl
            cacert
            shellcheck
            actionlint
          ];
        });
      };
    };
}

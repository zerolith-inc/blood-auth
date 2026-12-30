{
  description = "blood-auth — authentication and authorization framework for Blood";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { nixpkgs, ... }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
      blood = pkgs.callPackage ./nix/blood.nix { };
      bloodCC = pkgs.clang.override { bintools = pkgs.llvmPackages.bintools; };
      ael = pkgs.stdenv.mkDerivation rec {
        pname = "ael";
        version = "0.3.0";
        src = pkgs.fetchurl {
          url = "https://github.com/0xff-ai/ael/releases/download/v${version}/ael-x86_64-unknown-linux-gnu.tar.gz";
          hash = "sha256-d/tQN5+JHzrjkjzRbb2dZLXajfy8Oxn8WFg6ySQMS0w=";
        };
        sourceRoot = ".";
        nativeBuildInputs = [ pkgs.autoPatchelfHook ];
        buildInputs = [ pkgs.stdenv.cc.cc.lib ];
        installPhase = "install -Dm755 ael $out/bin/ael";
      };
      verifyPython = pkgs.python3.withPackages (p: [
        p.cbor2
        p.cryptography
        p.hypothesis
        p.lxml
        p.psycopg
        p.signxml
      ]);
      commonEnv = {
        BLOOD_CC = "${bloodCC}/bin/clang";
        C_INCLUDE_PATH = "${pkgs.openssl.dev}/include";
        LIBRARY_PATH = "${pkgs.openssl.out}/lib";
        LD_LIBRARY_PATH = "${pkgs.openssl.out}/lib";
        PKG_CONFIG_PATH = "${pkgs.openssl.dev}/lib/pkgconfig";
        AEL_NO_DAEMON = "1";
        PYTHONDONTWRITEBYTECODE = "1";
      };
    in {
      packages.${system} = { inherit ael blood; };
      devShells.${system} = {
        blood = pkgs.mkShell (commonEnv // {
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
            typescript
            git
          ];
        };
        default = pkgs.mkShell (commonEnv // {
          packages = with pkgs; [
            ael
            blood
            bloodCC
            openssl
            pkg-config
            sqlite
            postgresql_18
            lean4
            tlaplus
            alloy6
            z3
            jdk21_headless
            verifyPython
            nodejs
            pnpm
            bun
            typescript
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

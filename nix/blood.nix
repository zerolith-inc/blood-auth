{ stdenv, fetchurl, patchelf }:

stdenv.mkDerivation rec {
  pname = "blood";
  version = "0.0.29";
  src = fetchurl {
    url = "https://github.com/anomalyco/blood/releases/download/v${version}/blood-${version}-linux-x86_64.tar.gz";
    hash = "sha256-m3lTfWCWdHl56h1j2SoUqs1KBBq44bTG6OdDKatCEIM=";
  };
  sourceRoot = ".";
  nativeBuildInputs = [ patchelf ];
  # Preserve the content-addressed standard library and prebuilt runtime.
  dontFixup = true;
  installPhase = ''
    mkdir -p "$out/bin"
    cp -r blood blood-dev std-store share "$out/bin/"
    for bin in blood blood-dev; do
      chmod u+w "$out/bin/$bin"
      patchelf --set-interpreter "$(cat "$NIX_CC/nix-support/dynamic-linker")" "$out/bin/$bin"
    done
    install -Dm644 LICENSE "$out/share/licenses/blood/LICENSE"
  '';
  meta.platforms = [ "x86_64-linux" ];
}

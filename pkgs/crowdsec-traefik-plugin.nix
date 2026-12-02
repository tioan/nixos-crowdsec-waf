# CrowdSec's bouncer as a Traefik middleware plugin, by maxlerebourg
# (https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin,
# Apache-2.0), for the module in modules/crowdsec-waf.nix. Not in nixpkgs.
#
# Traefik runs plugins from source in its Yaegi interpreter; the repository
# vendors its dependencies, so the source tree is all there is to install.
# Loaded as a local plugin (experimental.localPlugins) rather than from
# plugins.traefik.io: no download at start, and the version is pinned here.
#
# v1.8.1 (commit f9c85b1472d618e9188a025c9b2308d0b27e5321), not the newer
# v1.8.2 that was two days old when this went in (2026-11-16).
#
# UPDATING: bump `version`, set the hash to lib.fakeHash, build and paste
# what the error reports. Then diff pkg/configuration/configuration.go
# against the previous tag: the fail-open settings in modules/crowdsec-waf.nix rely
# on the option names and on the defaults of New().
{
  lib,
  stdenvNoCC,
  fetchFromGitHub,
}:

stdenvNoCC.mkDerivation rec {
  pname = "crowdsec-traefik-plugin";
  version = "1.8.1";

  src = fetchFromGitHub {
    owner = "maxlerebourg";
    repo = "crowdsec-bouncer-traefik-plugin";
    rev = "v${version}";
    hash = "sha256-cQNbrEiePPsip6acQwayQGISee2LqLbHVHzXfTfdAA4=";
  };

  dontBuild = true;
  # Source for an interpreter, kept as published (no shebang patching of
  # the repository's test scripts).
  dontFixup = true;

  installPhase = ''
    runHook preInstall
    cp -r . $out
    runHook postInstall
  '';

  passthru.moduleName = "github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin";

  meta = {
    description = "CrowdSec bouncer middleware plugin for Traefik";
    homepage = "https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin";
    license = lib.licenses.asl20;
    platforms = lib.platforms.all;
  };
}

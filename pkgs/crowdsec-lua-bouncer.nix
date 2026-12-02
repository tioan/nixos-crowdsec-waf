# CrowdSec's Lua remediation component for nginx/OpenResty
# (https://github.com/crowdsecurity/lua-cs-bouncer) - the part of
# cs-nginx-bouncer that does the work, for the module in modules/crowdsec-waf.nix.
# Not in nixpkgs.
#
# Only the Lua library and its HTML templates. Upstream's cs-nginx-bouncer
# release is this plus a vendored lua-resty-http and an install script for
# Debian paths; lua-resty-http comes from nixpkgs here (modules/crowdsec-waf.nix puts
# both on lua_package_path), and cjson, ngx.ssl, ffi and bit ship with
# OpenResty.
#
# The version is the one cs-nginx-bouncer v1.2.3 pins (LUA_BOUNCER_BRANCH in
# its Makefile), by CrowdSec:
# https://github.com/crowdsecurity/lua-cs-bouncer/tree/ec94d512927cf70be865686e4eb928d128189633
#
# UPDATING: nothing updates this automatically. Look up LUA_BOUNCER_BRANCH in
# the latest cs-nginx-bouncer release's Makefile, bump `version`, set the
# hash to lib.fakeHash, build (`nix build .#crowdsec-lua-bouncer`) and paste
# what the error reports. Then diff config_example.conf against the previous
# tag - new keys the bouncer rejects or expects show up there.
{
  lib,
  stdenvNoCC,
  fetchFromGitHub,
}:

stdenvNoCC.mkDerivation rec {
  pname = "crowdsec-lua-bouncer";
  version = "1.0.19";

  src = fetchFromGitHub {
    owner = "crowdsecurity";
    repo = "lua-cs-bouncer";
    rev = "v${version}";
    hash = "sha256-SUIIt6cSGuGqAoMfM1DwBCeysrNgquBYecs1xtrH2og=";
  };

  dontBuild = true;

  installPhase = ''
    runHook preInstall
    mkdir -p $out/lib/lua $out/share/crowdsec-lua-bouncer
    cp -r lib/. $out/lib/lua/
    cp -r templates $out/share/crowdsec-lua-bouncer/
    cp config_example.conf $out/share/crowdsec-lua-bouncer/
    runHook postInstall
  '';

  meta = {
    description = "Lua library for CrowdSec remediation in nginx/OpenResty, including AppSec";
    homepage = "https://github.com/crowdsecurity/lua-cs-bouncer";
    license = lib.licenses.mit;
    platforms = lib.platforms.all;
  };
}

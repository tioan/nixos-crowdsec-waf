# The module without a VM (runs on Linux and macOS): only option values are
# read, nothing is built.
#
# - An own rule switched off leaves no rule file, no restart trigger and no
#   in-band glob behind; both off, the config has no in-band rules at all.
# - `ruleNamespace` names the rule and config files and the loopback
#   whitelist; the hub's namespace is refused.
# - `neverBanLoopback` adds the whitelist parser, and false leaves it out.
# - The package defaults are this flake's packages.
{ pkgs, module }:
let
  inherit (pkgs) lib;
  ns = "evaltest";

  eval =
    extra:
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      system = "x86_64-linux";
      modules = [
        module
        {
          system.stateVersion = lib.trivial.release;
          services.crowdsec.enable = true;
          services.crowdsecWaf = {
            enable = true;
            ruleNamespace = ns;
          };
        }
        extra
      ];
    }).config;

  appsecFiles =
    c:
    lib.filter (n: lib.hasPrefix "/etc/crowdsec/appsec-" n && lib.hasSuffix ".yaml" n) (
      lib.attrNames c.systemd.tmpfiles.settings."11-crowdsec-appsec"
    );
  enrichNames = c: map (p: p.name) c.services.crowdsec.localConfig.parsers.s02Enrich;
  # The module's own; the rest of a system (boot loader, file systems)
  # stays undefined.
  failedAssertions =
    c:
    lib.filter (lib.hasPrefix "services.crowdsecWaf") (
      map (a: a.message) (lib.filter (a: !a.assertion) c.assertions)
    );

  all = eval { };
  oneOff = eval { services.crowdsecWaf.ownRules.foreignStackProbing.enable = false; };
  bothOff = eval {
    services.crowdsecWaf.ownRules = {
      noServerSideScripts.enable = false;
      foreignStackProbing.enable = false;
    };
  };
  noLoopback = eval { services.crowdsecWaf.neverBanLoopback = false; };
  hubNamespace = eval { services.crowdsecWaf.ruleNamespace = lib.mkForce "crowdsecurity"; };

  checks = [
    {
      ok =
        appsecFiles all == [
          "/etc/crowdsec/appsec-configs/${ns}-appsec.yaml"
          "/etc/crowdsec/appsec-rules/${ns}-foreign-stack-probing.yaml"
          "/etc/crowdsec/appsec-rules/${ns}-no-server-side-scripts.yaml"
        ];
      msg = "all own rules: ${toString (appsecFiles all)}";
    }
    {
      ok =
        appsecFiles oneOff == [
          "/etc/crowdsec/appsec-configs/${ns}-appsec.yaml"
          "/etc/crowdsec/appsec-rules/${ns}-no-server-side-scripts.yaml"
        ];
      msg = "foreignStackProbing off still installs its rule: ${toString (appsecFiles oneOff)}";
    }
    {
      ok = builtins.length oneOff.systemd.services.crowdsec.restartTriggers == 2;
      msg = "restart triggers with one own rule off";
    }
    {
      ok = appsecFiles bothOff == [ "/etc/crowdsec/appsec-configs/${ns}-appsec.yaml" ];
      msg = "both own rules off still install rules: ${toString (appsecFiles bothOff)}";
    }
    {
      ok = enrichNames all == [ "${ns}/loopback" ];
      msg = "loopback whitelist missing: ${toString (enrichNames all)}";
    }
    {
      ok =
        (lib.head all.services.crowdsec.localConfig.parsers.s02Enrich).whitelist.cidr == [
          "127.0.0.0/8"
          "::1/128"
        ];
      msg = "loopback whitelist ranges";
    }
    {
      ok = enrichNames noLoopback == [ ];
      msg = "neverBanLoopback = false still installs a whitelist: ${toString (enrichNames noLoopback)}";
    }
    {
      ok = failedAssertions all == [ ];
      msg = "assertions fail with the defaults: ${toString (failedAssertions all)}";
    }
    {
      ok = lib.any (lib.hasInfix "hub's namespace") (failedAssertions hubNamespace);
      msg = "ruleNamespace = crowdsecurity is not refused";
    }
    {
      ok =
        lib.getName all.services.crowdsecWaf.luaBouncerPackage == "crowdsec-lua-bouncer"
        && lib.getName all.services.crowdsecWaf.traefikPluginPackage == "crowdsec-traefik-plugin";
      msg = "package defaults";
    }
  ];
  failed = map (c: c.msg) (lib.filter (c: !c.ok) checks);
in
assert lib.assertMsg (failed == [ ]) "crowdsec-waf eval: ${lib.concatStringsSep "; " failed}";
pkgs.runCommand "crowdsec-waf-eval" { } ''
  echo "${toString (builtins.length checks)} checks passed" > $out
''

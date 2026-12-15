# The module without a VM (runs on Linux and macOS): only option values are
# read, nothing is built.
#
# - An own rule switched off leaves no rule file, no restart trigger and no
#   in-band glob behind; both off, the config has no in-band rules at all.
# - `ruleNamespace` names the rule and config files and the loopback
#   whitelist; the hub's namespace is refused.
# - `neverBanLoopback` adds the whitelist parser, and false leaves it out.
# - `hosts.<name>.crsInBand` defaults to off, takes the three stages and
#   refuses anything else; `crsRule` defaults to the hub's CRS rule.
# - The package defaults are this flake's packages.
# - On 26.05 and 26.11 alike (the crowdsec module's rewrite): the release
#   is told apart, the AppSec acquisition and the whitelist land where
#   that release reads them, appsec-configs is created only where the
#   crowdsec module does not, and the Traefik plugin finds the LAPI.
{ pkgs, module }:
let
  inherit (pkgs) lib;
  ns = "evaltest";

  evalFull =
    extra:
    import (pkgs.path + "/nixos/lib/eval-config.nix") {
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
    };
  eval = extra: (evalFull extra).config;

  # The 26.11 crowdsec module moved localConfig.* to settings.* (see "NixOS
  # releases" in the module).
  newCrowdsec = ((evalFull { }).options.services.crowdsec.settings.type.getSubOptions [ ]) ? config;
  local = c: if newCrowdsec then c.services.crowdsec.settings else c.services.crowdsec.localConfig;

  appsecFiles =
    c:
    lib.filter (n: lib.hasPrefix "/etc/crowdsec/appsec-" n && lib.hasSuffix ".yaml" n) (
      lib.attrNames c.systemd.tmpfiles.settings."11-crowdsec-appsec"
    );
  enrichNames = c: map (p: p.name) (local c).parsers.s02Enrich;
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
  onTraefik = eval {
    services.traefik.enable = true;
    services.crowdsecWaf.traefik = {
      enable = true;
      apiKeyFile = "/run/key";
    };
  };
  crsStages = eval {
    services.crowdsecWaf.hosts = {
      "a.test".crsInBand = "detect";
      "b.test".crsInBand = "block";
      "c.test" = { };
    };
  };
  crsBad = builtins.tryEval (
    (eval { services.crowdsecWaf.hosts."a.test".crsInBand = "maybe"; })
    .services.crowdsecWaf.hosts."a.test".crsInBand
  );
  tmpfileDirs =
    c: lib.attrNames (lib.filterAttrs (_: v: v ? d) c.systemd.tmpfiles.settings."11-crowdsec-appsec");

  checks = [
    {
      # The stable releases this flake tests; detection itself goes by the
      # options, so an unstable between the two works as well.
      ok = newCrowdsec == lib.versionAtLeast lib.trivial.release "26.11";
      msg = "crowdsec module release detected wrongly (release ${lib.trivial.release})";
    }
    {
      ok = map (a: a.source) (local all).acquisitions == [ "appsec" ];
      msg = "AppSec acquisition missing";
    }
    {
      # The 26.11 module creates appsec-configs itself.
      ok =
        tmpfileDirs all
        == (lib.optional (!newCrowdsec) "/etc/crowdsec/appsec-configs" ++ [ "/etc/crowdsec/appsec-rules" ]);
      msg = "appsec directories: ${toString (tmpfileDirs all)}";
    }
    {
      # The LAPI address comes from the engine config, which moved in 26.11.
      ok =
        onTraefik.services.traefik.dynamicConfigOptions.http.middlewares.${onTraefik.services.crowdsecWaf.traefik.middleware}.plugin.crowdsec.crowdsecLapiHost
        == "127.0.0.1:8080";
      msg = "Traefik plugin LAPI host";
    }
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
        (lib.head (local all).parsers.s02Enrich).whitelist.cidr == [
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
        map (n: crsStages.services.crowdsecWaf.hosts.${n}.crsInBand) [
          "a.test"
          "b.test"
          "c.test"
        ] == [
          "detect"
          "block"
          "off"
        ]
        && failedAssertions crsStages == [ ];
      msg = "crsInBand stages and default";
    }
    {
      ok = !crsBad.success;
      msg = "crsInBand = maybe is not refused";
    }
    {
      ok = all.services.crowdsecWaf.crsRule == "crowdsecurity/crs";
      msg = "crsRule default";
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

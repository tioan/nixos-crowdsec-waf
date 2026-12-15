# The module in throwaway VMs: CrowdSec's AppSec with the module's own
# rules, behind nginx (OpenResty + Lua bouncer) and behind Traefik (the
# CrowdSec plugin). Checks, through both proxies:
#  - a known-bad request (a .php path) gets a 403 on a name in block,
#  - an excluded path and a path whose body is not inspected get through,
#  - a name in detect lets the same request through and still raises the
#    alert,
#  - nginx: mode and exclusions follow the server block that took the
#    request, not the Host header as the client spelled it (case, trailing
#    dot, port), over HTTP/1.1 and HTTP/2,
#  - with CrowdSec stopped, requests pass unchecked (fail open) and nginx
#    counts them as result="unchecked"; Traefik logs appsecQuery:unreachable,
#  - an AppSec that accepts but never answers: nginx waits `appsecTimeout`,
#    lets the request through and counts it unchecked, with the wait in the
#    latency histogram; Traefik waits httpTimeoutSeconds, lets it
#    through and logs appsecQuery:unreachable,
#  - the per-vhost counters count what the bouncer refused,
#  - the probe: with the key it gets a 200 and its requests carry its own
#    address as `source`; with a wrong key it reports the failure; without
#    a key, or with an empty or unreadable one, it opens a connection only,
#    so CrowdSec logs no "missing API key",
#  - large requests, through both proxies: the out-of-band rules do not
#    read a body over crsMaxBodySize, and a request matching more fields
#    than alertMaxMatchedZones raises no alert - while one below the limits
#    does,
#  - a body over AppSec's 10 MiB is not refused, and the in-band rules see
#    its first 10 MiB - not what comes after,
#  - loopback is never banned (neverBanLoopback): an in-band match from
#    127.0.0.1 is refused but leads to no decision, the same match from
#    the client does.
#
# No hub: the VMs have no network, so the hub collections and configs are
# switched off and the crowdsec unit gets a start without `cscli hub
# update`. The module's own rules (`ruleNamespace`/*, here "waftest") cover
# the in-band side; one local out-of-band rule below stands in for the CRS,
# a local context for the hub's, which puts the matched fields into each
# alert, and local parsers and a scenario for the hub's AppSec ban path. The
# module's defaults otherwise: no metric prefix, this flake's packages.
{ pkgs, module }:
let
  inherit (pkgs) lib;
  ns = "waftest";

  key = "waf-test-bouncer-key-0123456789";
  backendPort = 8090;
  traefikPort = 8000;
  backend = "http://127.0.0.1:${toString backendPort}";
  # Stands in for an AppSec that is stuck: takes every connection on its
  # port and never answers.
  appsecHang = pkgs.writers.writePython3 "appsec-hang" { } ''
    import socket

    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 7422))
    s.listen(64)
    held = []
    while True:
        held.append(s.accept())
  '';
  yaml = pkgs.formats.yaml { };
  # Out of band like the CRS: any argument or cookie containing "marker"
  # interrupts, and the hub's crs config asks for an alert the same way.
  outOfBandRule = yaml.generate "test-rule.yaml" {
    name = "test/marker";
    seclang_rules = [
      "SecRuleEngine On"
      "SecRequestBodyAccess On"
      ''SecRule REQUEST_HEADERS:Content-Type "@rx ^application/x-www-form-urlencoded" "id:900000,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED"''
      ''SecRule ARGS|REQUEST_COOKIES "@contains marker" "id:900001,phase:2,deny,log,msg:'test marker',tag:'OWASP_CRS'"''
    ];
  };
  outOfBandConfig = yaml.generate "test-config.yaml" {
    name = "test/outofband";
    default_remediation = "ban";
    inband_rules = [ "test/inband" ];
    outofband_rules = [ "test/marker" ];
    on_match = [
      {
        filter = "IsOutBand == true";
        apply = [ "SendAlert()" ];
      }
    ];
  };
  # In band, looks at form arguments: for bodies over AppSec's maximum.
  inBandRule = yaml.generate "test-inband-rule.yaml" {
    name = "test/inband";
    seclang_rules = [
      "SecRuleEngine On"
      "SecRequestBodyAccess On"
      ''SecRule REQUEST_HEADERS:Content-Type "@rx ^application/x-www-form-urlencoded" "id:900010,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED"''
      ''SecRule ARGS "@contains inbandprobe" "id:900011,phase:2,deny,log,msg:'test in-band'"''
    ];
  };
  # The hub's AppSec parser (crowdsecurity/appsec-logs), cut down to the
  # fields the scenario below and the whitelist read; from
  # https://github.com/crowdsecurity/hub/blob/075c70f3ba722a4079de918cf8668c06aaa41ac7/parsers/s01-parse/crowdsecurity/appsec-logs.yaml
  # (CrowdSec, MIT).
  appsecParser = {
    name = "test/appsec-logs";
    description = "AppSec events, like the hub's crowdsecurity/appsec-logs";
    filter = "evt.Parsed.program == 'appsec'";
    onsuccess = "next_stage";
    statics = [
      {
        meta = "service";
        value = "appsec";
      }
      {
        meta = "source_ip";
        expression = "evt.Parsed.source_ip";
      }
      {
        meta = "target_uri";
        expression = "evt.Parsed.target_uri";
      }
      {
        meta = "log_type";
        expression = "evt.Appsec.HasInBandMatches ? 'appsec-block' : 'appsec-info'";
      }
    ];
  };
  # AppSec hands its events to the s00-raw stage; without a node there
  # CrowdSec drops them. Cut down from the hub's crowdsecurity/non-syslog
  # node in
  # https://github.com/crowdsecurity/hub/blob/075c70f3ba722a4079de918cf8668c06aaa41ac7/parsers/s00-raw/crowdsecurity/syslog-logs.yaml
  # (CrowdSec, MIT): sets evt.Parsed.program, which the parser above reads.
  rawParser = {
    name = "test/non-syslog";
    description = "Raw stage for AppSec events, like the hub's crowdsecurity/non-syslog";
    filter = "evt.Line.Labels.type == 'appsec'";
    onsuccess = "next_stage";
    statics = [
      {
        parsed = "program";
        expression = "evt.Line.Labels.type";
      }
    ];
  };
  # Bans on the first in-band match under /ban-me only, so the other
  # subtests' matches ban nobody (the hub's crowdsecurity/appsec-vpatch
  # needs two different rules).
  banScenario = {
    type = "trigger";
    name = "test/appsec-ban";
    description = "Ban on one in-band AppSec match under /ban-me";
    filter = "evt.Meta.log_type == 'appsec-block' && evt.Meta.target_uri startsWith '/ban-me'";
    groupby = "evt.Meta.source_ip";
    blackhole = "1m";
    labels.remediation = true;
  };
  bodyLimit = 8192;
  zoneLimit = 50;
  # The CrowdSec side of the server, for either release of the crowdsec
  # module (see "NixOS releases" in the module): 26.11 moved
  # localConfig.* to settings.* and settings.general to settings.config,
  # and runs the setup in its own unit, crowdsec-setup.
  crowdsecRelease =
    { config, options, ... }:
    let
      newCrowdsec = (options.services.crowdsec.settings.type.getSubOptions [ ]) ? config;
      engine = {
        api.server.enable = true;
        api.server.listen_uri = "127.0.0.1:8081";
        prometheus = {
          enabled = true;
          listen_addr = "127.0.0.1";
          listen_port = 6060;
        };
      };
      local = {
        parsers.s00Raw = [ rawParser ];
        parsers.s01Parse = [ appsecParser ];
        scenarios = [ banScenario ];
        # Without a profile CrowdSec turns no alert into a decision.
        profiles = [
          {
            name = "ip_ban";
            # Only the test scenario: AppSec's own alerts ban nobody here.
            filters = [ "Alert.GetScenario() == 'test/appsec-ban' && Alert.GetScope() == 'Ip'" ];
            decisions = [
              {
                type = "ban";
                duration = "1h";
              }
            ];
            on_success = "break";
          }
        ];
        # Like the hub's contexts/crowdsecurity/appsec_base.
        contexts = [
          {
            context.matched_zones = [
              "(match.matched_zones != nil && match.internal != true) ? match.matched_zones : ''"
            ];
          }
        ];
      };
      csEngine = config.services.crowdsec.settings.${if newCrowdsec then "config" else "general"};
      # The module's setup runs `cscli hub update`, which needs the
      # network; an empty index is enough for local items. On 26.05 the
      # cscli on the path is the module's wrapper, which carries the config
      # path; on 26.11 the package's finds /etc/crowdsec/config.yaml itself.
      cscli =
        if newCrowdsec then
          lib.getExe' config.services.crowdsec.package "cscli"
        else
          lib.getExe (lib.findFirst (p: (p.name or "") == "cscli") null config.environment.systemPackages);
      credentials =
        if newCrowdsec then
          csEngine.api.client.credentials_path
        else
          "/var/lib/crowdsec/state/local_api_credentials.yaml";
      setup = pkgs.writeShellScript "crowdsec-test-setup" ''
        set -eu
        export PATH=${lib.makeBinPath [ pkgs.coreutils ]}
        mkdir -p ${csEngine.config_paths.hub_dir}
        [ -s ${csEngine.config_paths.index_path} ] || echo '{}' > ${csEngine.config_paths.index_path}
        if [ ! -s ${credentials} ]; then
          ${cscli} machine add test --auto --file ${credentials}
        fi
      '';
    in
    {
      services.crowdsec = {
        enable = true;
        settings =
          if newCrowdsec then
            { config = engine; } // local
          else
            {
              general = engine;
              lapi.credentialsFile = credentials;
            };
        localConfig = lib.mkIf (!newCrowdsec) local;
      };

      systemd.services =
        if newCrowdsec then
          { crowdsec-setup.serviceConfig.ExecStart = lib.mkForce "${setup}"; }
        else
          {
            # " " clears the ExecStartPre of upstream's packaged unit.
            crowdsec.serviceConfig.ExecStartPre = lib.mkForce [
              " "
              "${setup}"
            ];
          };
    };
in
pkgs.testers.runNixOSTest {
  name = "waf";

  nodes = {
    server =
      { config, ... }:
      {
        imports = [
          module
          crowdsecRelease
        ];
        virtualisation.memorySize = 2048;
        networking.firewall.allowedTCPPorts = [
          80
          traefikPort
        ];
        environment.systemPackages = [
          pkgs.curl
          pkgs.jq
        ];

        # Readable by nginx's root ExecStartPre and by traefik alike.
        environment.etc."waf-test/key".text = key;

        environment.etc."waf-test/wrong-key".text = "not-the-bouncer-key";

        # The directories come from the module.
        systemd.tmpfiles.settings."12-waf-test" = {
          "/etc/crowdsec/appsec-rules/test-marker.yaml"."L+".argument = "${outOfBandRule}";
          "/etc/crowdsec/appsec-rules/test-inband.yaml"."L+".argument = "${inBandRule}";
          "/etc/crowdsec/appsec-configs/test-outofband.yaml"."L+".argument = "${outOfBandConfig}";
        };

        services.crowdsecWaf = {
          enable = true;
          mode = "block";
          ruleNamespace = ns;
          hubCollections = [ ];
          hubAppsecConfigs = [ "test/outofband" ];
          crsMaxBodySize = bodyLimit;
          alertMaxMatchedZones = zoneLimit;
          hosts."block.test" = {
            exclusions = [
              {
                rules = [ "${ns}/no-server-side-scripts" ];
                pathPrefixes = [ "/remote.php" ];
              }
            ];
            skipInspection = [
              {
                methods = [ "PUT" ];
                pathPrefixes = [ "/upload/" ];
              }
            ];
          };
          # The marker rule stands in for the CRS here, in band for these two
          # names only.
          crsRule = "test/marker";
          hosts."crs-block.test".crsInBand = "block";
          hosts."crs-detect.test".crsInBand = "detect";
          hosts."detect.test".mode = "detect";
          hosts."t-detect.test".mode = "detect";
          nginx = {
            vhosts = [
              "block.test"
              "detect.test"
              "crs-block.test"
              "crs-detect.test"
            ];
            apiKeyFile = "/etc/waf-test/key";
          };
          traefik = {
            enable = true;
            apiKeyFile = "/etc/waf-test/key";
          };
        };

        services.nginx = {
          enable = true;
          virtualHosts = {
            "block.test".locations."/".proxyPass = backend;
            "detect.test".locations."/".proxyPass = backend;
            "crs-block.test".locations."/".proxyPass = backend;
            "crs-detect.test".locations."/".proxyPass = backend;
            # Room for the bodies over AppSec's maximum.
            # http2: cleartext HTTP/2 next to HTTP/1.1 on the same port
            # (nginx tells them apart by the preface), for the Host subtest.
            "block.test".extraConfig = ''
              client_max_body_size 20m;
              http2 on;
            '';
            # $http_host after the WAF step: the server's name when AppSec
            # was given that instead of the client's spelling (nginx caches
            # the variable when the bouncer reads it; see the module).
            "detect.test".extraConfig = ''
              client_max_body_size 20m;
              http2 on;
              add_header X-Seen-Host $http_host always;
            '';
            backend = {
              listen = [
                {
                  addr = "127.0.0.1";
                  port = backendPort;
                }
              ];
              locations."/".return = "200 ok";
              extraConfig = "client_max_body_size 20m;";
            };
          };
        };

        services.traefik = {
          enable = true;
          staticConfigOptions.entryPoints.web.address = ":${toString traefikPort}";
          dynamicConfigOptions.http = {
            routers = lib.genAttrs [ "t-block" "t-detect" ] (n: {
              entryPoints = [ "web" ];
              rule = "Host(`${n}.test`)";
              middlewares = [ config.services.crowdsecWaf.traefik.middleware ];
              service = "backend";
            });
            services.backend.loadBalancer.servers = [ { url = backend; } ];
          };
        };
      };

    client = {
      environment.systemPackages = [ pkgs.curl ];
    };
  };

  testScript = { nodes, ... }: ''
    p = "${nodes.server.services.crowdsecWaf.metricPrefix}"
    assert p == "", f"metricPrefix defaults to {p!r}, not empty"

    def code(host, path, method="GET", port=80):
        return client.succeed(
            f"curl -s -o /dev/null -w '%{{http_code}}' -X {method} -H 'Host: {host}' "
            f"--max-time 10 http://server:{port}{path}"
        ).strip()

    def waf_metrics():
        return server.succeed("curl -s http://127.0.0.1:${toString nodes.server.services.crowdsecWaf.nginx.metricsPort}/metrics")

    def sample(metrics, series):
        for l in metrics.splitlines():
            if l.startswith(series + " "):
                return float(l.split()[-1])
        return 0.0

    def expect(host, path, want, method="GET", port=80):
        got = code(host, path, method, port)
        assert got == want, f"{method} {host}{path} via :{port}: wanted {want}, got {got}"

    start_all()
    server.wait_for_unit("crowdsec.service")
    server.wait_until_succeeds("curl -s -o /dev/null http://127.0.0.1:7422/", timeout=120)
    server.succeed("cscli bouncers add test-bouncer -k ${key}")
    server.wait_for_unit("nginx.service")
    server.wait_for_unit("traefik.service")
    server.wait_for_open_port(${toString traefikPort})
    client.wait_for_unit("multi-user.target")

    with subtest("nginx: known-bad request blocked on a name in block"):
        server.wait_until_succeeds(
            "curl -s -o /dev/null -w '%{http_code}' -H 'Host: block.test' http://127.0.0.1/x.php | grep -qx 403",
            timeout=60,
        )
        expect("block.test", "/", "200")
        expect("block.test", "/shell.php", "403")

    with subtest("nginx: excluded path and uninspected body pass"):
        expect("block.test", "/remote.php", "200")
        expect("block.test", "/upload/a.php", "200", method="PUT")
        expect("block.test", "/upload/a.php", "403", method="GET")

    with subtest("nginx: the CRS in band for chosen names only"):
        # The marker rule stands in for the CRS: out of band for every name,
        # in band where crsInBand is set.
        server.wait_until_succeeds(
            "curl -s -o /dev/null -w '%{http_code}' -H 'Host: crs-block.test' 'http://127.0.0.1/?q=marker' | grep -qx 403",
            timeout=60,
        )
        expect("crs-block.test", "/?q=fine", "200")
        expect("crs-detect.test", "/?q=marker", "200")
        # Out of band only (no crsInBand): the match cannot refuse.
        expect("block.test", "/?q=marker", "200")
        # A CRS match in band is a 403 and nothing more: it feeds no ban.
        for _ in range(8):
            expect("crs-block.test", "/?q=marker", "403")
        server.sleep(5)
        out = server.succeed("cscli decisions list -o json")
        assert "${nodes.client.networking.primaryIPv6Address}" not in out, out
        expect("crs-block.test", "/?q=fine", "200")

    with subtest("nginx: detect lets the request through, the alert stays"):
        expect("detect.test", "/probe.php", "200")
        server.wait_until_succeeds(
            "cscli alerts list -o json | jq -e '[.[] | select(.scenario == \"${ns}/no-server-side-scripts\")"
            " | .events[].meta[] | select(.key == \"target_fqdn\" and (.value | startswith(\"detect.test\")))] | length > 0'",
            timeout=60,
        )

    with subtest("nginx: a name keeps its mode and exclusions whatever its Host header looks like"):
        # nginx picks the server without regard to case, a trailing dot or
        # the port, and falls back to the TLS server name for a Host it does
        # not know. Mode and exclusions must follow that server, as the
        # counters do - not the Host header as the client spelled it.
        for host in ["DETECT.test", "detect.test.", "detect.test:80"]:
            expect(host, "/probe.php", "200")
        seen = client.succeed(
            "curl -s -D - -o /dev/null -H 'Host: DETECT.test' --max-time 10 http://server/probe.php"
        )
        values = [
            l.split(":", 1)[1].strip()
            for l in seen.splitlines()
            if l.lower().startswith("x-seen-host:")
        ]
        assert values == ["detect.test"], seen
        expect("Block.Test", "/remote.php", "200")
        expect("BLOCK.test", "/x.php", "403")
        # HTTP/2 carries the name as :authority, not as a Host header line.
        def h2(host, path):
            out = client.succeed(
                f"curl -s -o /dev/null -w '%{{http_version}} %{{http_code}}' --http2-prior-knowledge "
                f"-H 'Host: {host}' --max-time 10 http://server{path}"
            ).split()
            assert out[0] == "2", f"{host}{path}: not HTTP/2: {out}"
            return out[1]

        for host, path, want in [
            ("detect.test", "/probe.php", "200"),
            ("DETECT.test", "/probe.php", "200"),
            ("detect.test:80", "/probe.php", "200"),
            ("block.test", "/", "200"),
            ("block.test", "/x.php", "403"),
            ("Block.Test", "/remote.php", "200"),
        ]:
            got = h2(host, path)
            assert got == want, f"HTTP/2 GET {host}{path}: wanted {want}, got {got}"
        refused = f'{p}waf_requests_total{{vhost="detect.test",result="refused"}}'
        assert sample(waf_metrics(), refused) == 0, waf_metrics()

    with subtest("nginx: per-vhost counters"):
        metrics = waf_metrics()
        print(metrics)
        assert f'{p}waf_requests_total{{vhost="block.test",result="refused"}}' in metrics, metrics
        assert f'{p}waf_requests_total{{vhost="detect.test",result="passed"}}' in metrics, metrics
        assert 'result="unchecked"' not in metrics, metrics
        assert sample(metrics, f"{p}waf_appsec_duration_seconds_count") > 0, metrics

    with subtest("traefik: known-bad request blocked, detect passes"):
        server.wait_until_succeeds(
            "curl -s -o /dev/null -w '%{http_code}' -H 'Host: t-block.test' http://127.0.0.1:${toString traefikPort}/x.php | grep -qx 403",
            timeout=120,
        )
        expect("t-block.test", "/", "200", port=${toString traefikPort})
        expect("t-detect.test", "/x.php", "200", port=${toString traefikPort})

    # AppSec judges these requests in the order they are sent, so once the
    # alert of a later request is there, every earlier one has been judged.
    def alerts_for(path):
        return int(server.succeed(
            "cscli alerts list --limit 0 -o json | jq '[.[]? | select(any(.events[]?.meta[]?; "
            f".key == \"uri\" and .value == \"{path}\"))] | length'"
        ).strip())

    def send(host, path, port, body="", cookie=""):
        server.succeed(f"printf %s '{body}' > /tmp/body")
        data = "--data-binary @/tmp/body" if body else ""
        got = server.succeed(
            f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: {host}' -H 'Cookie: {cookie}' "
            f"{data} --max-time 20 http://127.0.0.1:{port}{path}"
        ).strip()
        assert got == "200", f"{host}{path}: out-of-band rules never refuse, got {got}"

    with subtest("large requests: no body past the limit, no alert past the zone limit"):
        pad = "p=" + "x" * ${toString bodyLimit}
        many = "&".join(f"a{i}=marker" for i in range(${toString zoneLimit} * 2))
        cookies = "; ".join(f"c{i}=marker" for i in range(${toString zoneLimit} * 2))
        for tag, host, port in [("n", "block.test", 80), ("t", "t-block.test", ${toString traefikPort})]:
            send(host, f"/{tag}-small", port, body="q=marker")
            send(host, f"/{tag}-large", port, body="q=marker&" + pad)
            send(host, f"/{tag}-many-args", port, body=many)
            send(host, f"/{tag}-many-cookies", port, cookie=cookies)
            send(host, f"/{tag}-last", port, body="q=marker")
            server.wait_until_succeeds(
                "cscli alerts list --limit 0 -o json | jq -e 'any(.[]?.events[]?.meta[]?; "
                f".key == \"uri\" and .value == \"/{tag}-last\")'",
                timeout=60,
            )
            assert alerts_for(f"/{tag}-small") == 1, "control: a small body raises an alert"
            for path in ["large", "many-args", "many-cookies"]:
                assert alerts_for(f"/{tag}-{path}") == 0, f"{tag}-{path} raised an alert"
        server.fail("journalctl -u crowdsec.service --no-pager | grep -E 'unable to process OnMatch|unable to process PreEval'")

    with subtest("bodies over 10 MiB: not refused, the first 10 MiB judged"):
        # 11 MiB of one form argument, the probe before or behind it.
        pad = "head -c 11M /dev/zero | tr '\\0' x"
        server.succeed(f"(printf 'a=inbandprobe&p='; {pad}) > /tmp/probe-first")
        server.succeed(f"(printf 'p='; {pad}; printf '&a=inbandprobe') > /tmp/probe-last")

        def big(host, port, name):
            return server.succeed(
                f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Host: {host}' --data-binary @/tmp/{name} "
                f"--max-time 60 http://127.0.0.1:{port}/big"
            ).strip()

        for host, port in [("block.test", 80), ("t-block.test", ${toString traefikPort})]:
            assert big(host, port, "probe-last") == "200", f"{host}: a large body was refused"
            assert big(host, port, "probe-first") == "403", f"{host}: the start of a large body was not judged"
        assert big("detect.test", 80, "probe-first") == "200", "detect refuses nothing"
        server.succeed("rm /tmp/probe-first /tmp/probe-last")

    with subtest("probe: key, wrong key, no key"):
        probe = "${lib.getExe nodes.server.services.crowdsecWaf.probe.package}"
        prefix = "${nodes.server.services.crowdsecWaf.metricPrefix}"
        out = server.succeed(f"{probe} /etc/waf-test/key")
        print(out)
        assert f"{prefix}waf_appsec_up 1" in out, out
        assert f"{prefix}waf_appsec_probe_ok 1" in out, out
        metrics = server.succeed("curl -s http://127.0.0.1:6060/metrics")
        reqs = [l for l in metrics.splitlines() if l.startswith("cs_appsec_reqs_total{")]
        print("\n".join(reqs))
        assert any('source="${nodes.server.services.crowdsecWaf.probe.address}"' in l for l in reqs), reqs
        assert any('source="127.0.0.1"' in l for l in reqs), reqs
        out = server.succeed(f"{probe} /etc/waf-test/wrong-key")
        print(out)
        assert f"{prefix}waf_appsec_up 1" in out, out
        assert f"{prefix}waf_appsec_probe_ok 0" in out, out
        missing = "journalctl -u crowdsec.service --no-pager | grep -c 'missing API key' || true"
        before = server.succeed(missing).strip()
        out = server.succeed(probe)
        print(out)
        assert f"{prefix}waf_appsec_up 1" in out, out
        assert "probe_ok" not in out, out
        server.succeed("touch /tmp/empty-key")
        for bad in ["/tmp/empty-key", "/nonexistent-key"]:
            out = server.succeed(f"{probe} {bad}")
            print(out)
            assert f"{prefix}waf_appsec_up 1" in out, out
            assert f"{prefix}waf_appsec_probe_ok 0" in out, out
        server.sleep(2)
        after = server.succeed(missing).strip()
        assert before == after, f"keyless probe logged 'missing API key': {before} -> {after}"

    with subtest("fail open: CrowdSec down, requests pass unchecked"):
        server.succeed("systemctl stop crowdsec.service")
        server.wait_until_fails("curl -s -o /dev/null --max-time 2 http://127.0.0.1:7422/")
        out = server.succeed(f"{probe} /etc/waf-test/key")
        assert f"{prefix}waf_appsec_up 0" in out, out
        assert f"{prefix}waf_appsec_probe_ok 0" in out, out
        unchecked = f'{p}waf_requests_total{{vhost="block.test",result="unchecked"}}'
        before = sample(waf_metrics(), unchecked)
        expect("block.test", "/x.php", "200")
        expect("t-block.test", "/x.php", "200", port=${toString traefikPort})
        metrics = waf_metrics()
        print(metrics)
        assert sample(metrics, unchecked) == before + 1, metrics
        server.succeed("journalctl -u traefik.service --no-pager | grep -q 'appsecQuery:unreachable'")

    with subtest("slow AppSec: the request waits for the timeout, passes and is counted"):
        server.succeed("systemd-run --unit=appsec-hang ${appsecHang}")
        server.wait_for_open_port(7422)
        before = waf_metrics()
        took = float(client.succeed(
            "curl -s -o /dev/null -w '%{time_total}' -H 'Host: block.test' --max-time 10 http://server/x.php"
        ))
        after = waf_metrics()
        print(after)
        timeout = ${toString nodes.server.services.crowdsecWaf.appsecTimeout} / 1000
        assert timeout <= took < timeout + 2, f"took {took}s, appsecTimeout {timeout}s"
        assert sample(after, unchecked) == sample(before, unchecked) + 1, after
        waits = f"{p}waf_appsec_duration_seconds_sum"
        assert sample(after, waits) - sample(before, waits) >= timeout - 0.01, after
        lines = "journalctl -u traefik.service --no-pager | grep -c 'appsecQuery:unreachable' || true"
        before = int(server.succeed(lines).strip())
        took = float(client.succeed(
            "curl -s -o /dev/null -w '%{time_total}' -H 'Host: t-block.test' --max-time 20 http://server:${toString traefikPort}/x.php"
        ))
        wait = ${toString nodes.server.services.traefik.dynamicConfigOptions.http.middlewares.waf.plugin.crowdsec.httpTimeoutSeconds}
        assert wait <= took < wait + 2, f"traefik took {took}s, httpTimeoutSeconds {wait}"
        server.wait_until_succeeds(f"[ $({lines}) -gt {before} ]", timeout=10)
        server.succeed("systemctl stop appsec-hang")

    with subtest("loopback is never banned, the client is"):
        server.succeed("systemctl start crowdsec.service")
        server.wait_until_succeeds("curl -s -o /dev/null http://127.0.0.1:7422/", timeout=120)
        server.succeed("cscli parsers list -o json | jq -e '.parsers[] | select(.name == \"${ns}/loopback\")'")
        # Back to judging: the bouncers pick AppSec up again.
        server.wait_until_succeeds(
            "curl -s -o /dev/null -w '%{http_code}' -H 'Host: block.test' http://127.0.0.1/ban-me.php | grep -qx 403",
            timeout=60,
        )
        expect("block.test", "/ban-me.php", "403")
        # The client's match is judged after the loopback's (sent later), so
        # once the client is banned, the loopback's event has been through.
        # The client reaches the server over IPv6.
        server.wait_until_succeeds(
            "cscli decisions list -o json | jq -e '[.[]?.decisions[]? | select(.value == \"${nodes.client.networking.primaryIPv6Address}\")] | length > 0'",
            timeout=60,
        )
        out = server.succeed("cscli decisions list -o json")
        print(out)
        assert "127.0.0.1" not in out, out
        server.fail("cscli alerts list -o json | jq -e '.[]? | select(.scenario == \"test/appsec-ban\" and .source.ip == \"127.0.0.1\")'")
  '';
}

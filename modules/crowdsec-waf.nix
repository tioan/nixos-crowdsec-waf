# Web application firewall: CrowdSec's AppSec component in front of public
# web vhosts, through nginx (OpenResty + CrowdSec's Lua bouncer) or Traefik
# (CrowdSec's Traefik plugin). CrowdSec on its own reads the access logs
# after the fact, so it bans a scanner once it has shown itself, but the
# one request carrying an exploit still reaches the service. AppSec judges
# each request before the proxy passes it on.
#
# Self-contained: no site values in here. The host says which names go
# through AppSec, in which mode, with which exceptions, and where the
# bouncer's API key is at runtime (a file path, e.g. from sops-nix).
#
# Why AppSec and not ModSecurity: one engine for nginx and Traefik, and its
# matches become CrowdSec alerts and bans like everything else - no second
# log to wire up. The OWASP Core Rule Set still comes along, run by AppSec's
# Coraza engine, just out of band.
#
# The pieces:
#  - Rules, in band (decide before the request is let through):
#    crowdsecurity/appsec-virtual-patching (~200 rules for known CVEs),
#    crowdsecurity/appsec-generic-rules (.env, .git, SSTI, ...), and the
#    own ones below (`<ruleNamespace>/*`, each switchable under
#    `ownRules`: script types and stacks the protected services do not run).
#  - Rules, out of band (only evaluated, never block a request by
#    themselves): crowdsecurity/appsec-crs, the OWASP CRS. Its hits are
#    events; crowdsecurity/crowdsec-appsec-outofband bans an IP when its
#    bucket overflows: capacity 5, one token leaking every 30 s.
#  - Large requests: two guards bound the work per request, see
#    `crsMaxBodySize` (bounds what the out-of-band rules read) and
#    `alertMaxMatchedZones` (keeps alerts small).
#  - Bans: every in-band match gets a 403; the IP is banned once two
#    *different* in-band rules hit within 60 s (crowdsecurity/appsec-vpatch:
#    capacity 1 with distinct rule_name). Enforced by whatever bouncers the
#    host runs - the firewall bouncer on every port, the Lua bouncer and the
#    Traefik plugin for requests that arrive through a proxy.
#
# Mode, per name (option `hosts`, default `mode`):
#  - block: in-band matches get a 403, matches feed the ban scenarios.
#  - detect: in-band matches are answered with "allow" and their events are
#    cancelled, so nothing is blocked and no ban scenario sees them; the
#    alerts stay (`cscli alerts list`, the console). Every new name starts
#    here for a week or two.
#  The host's log-based HTTP scenarios (crowdsecurity/http-* and the like)
#  do not depend on the mode.
#
# Loopback: `neverBanLoopback` (default) whitelists 127.0.0.0/8 and ::1.
# A proxy on the same host reaches the services over loopback, and a ban on
# 127.0.0.1 would cut them off from each other.
#
# Failure: `failOpen` (default). If CrowdSec is down or slow, requests go
# through unchecked rather than the services going down with it. Neither the
# Lua bouncer nor the Traefik plugin can decide this per name, so it is one
# switch for the host; the metric `<prefix>waf_appsec_up` is what gets
# noticed. It comes from `probe.package`, which the host runs on a timer
# (as a textfile collector, say): with the bouncer key it sends one harmless
# request from `probe.address` and checks for a 200; the scraper drops the
# AppSec counters that request adds (`probe.metricRelabelConfigs`). Asked
# without a key, CrowdSec would log "missing API key" at error level on
# every probe. Single requests AppSec did not judge in time (`appsecTimeout`,
# mostly while CrowdSec loads its rules after a restart) count as
# `result="unchecked"` in `<prefix>waf_requests_total` on nginx, next to the
# latency histogram `<prefix>waf_appsec_duration_seconds`.
#
# NixOS releases: 26.05 and 26.11. 26.11 rewrote the crowdsec module:
# `services.crowdsec.localConfig.*` became `services.crowdsec.settings.*`
# and `settings.general` became `settings.config`. The module tells them
# apart by the options the crowdsec module declares, not by the release
# number, so an unstable between the two works as well. 26.11 still
# declares `localConfig`, as a removed option, so its presence says
# nothing. Expiry: once 26.05 is out of support, only the 26.11 branches.
#
# Credits:
#  - The nginx glue (lua_shared_dict, init_by_lua, init_worker_by_lua) is
#    adapted from CrowdSec's cs-nginx-bouncer, nginx/crowdsec_nginx.conf, by
#    CrowdSec (MIT):
#    https://github.com/crowdsecurity/cs-nginx-bouncer/blob/067541cdfff4b650182d819e92c04a207aa2fbb5/nginx/crowdsec_nginx.conf
#  - The Lua bouncer is CrowdSec's lua-cs-bouncer (MIT), used unmodified;
#    the AppSecCheck wrapper below calls into it:
#    https://github.com/crowdsecurity/lua-cs-bouncer/tree/ec94d512927cf70be865686e4eb928d128189633
#  - The Traefik middleware is crowdsec-bouncer-traefik-plugin by Max
#    Lerebourg (Apache-2.0), loaded unmodified as a local plugin; the
#    settings below follow its pkg/configuration/configuration.go:
#    https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/f9c85b1472d618e9188a025c9b2308d0b27e5321/pkg/configuration/configuration.go
{
  config,
  options,
  lib,
  pkgs,
  ...
}:
let
  inherit (lib) mkOption types;
  cfg = config.services.crowdsecWaf;

  # The 26.11 crowdsec module (see "NixOS releases" above): its settings
  # carry `config` where 26.05's carry `general`.
  newCrowdsec = (options.services.crowdsec.settings.type.getSubOptions [ ]) ? config;
  # Where the engine config and the local items (acquisitions, parsers)
  # live on this release.
  csEngine = config.services.crowdsec.settings.${if newCrowdsec then "config" else "general"};
  csLocal = if newCrowdsec then "settings" else "localConfig";

  yaml = pkgs.formats.yaml { };
  json = builtins.toJSON;

  lapiUrl = "http://${csEngine.api.server.listen_uri}";

  bouncer = cfg.luaBouncerPackage;
  luaHttp = pkgs.luajitPackages.lua-resty-http;
  traefikPlugin = cfg.traefikPluginPackage;

  # Written at nginx start from the key file (ExecStartPre below), so the
  # key never enters the store.
  nginxBouncerConf = "/run/crowdsec-waf/nginx-bouncer.conf";

  # --- Names and their effective settings ----------------------------------
  modeOf = h: if h.mode == null then cfg.mode else h.mode;
  namesIn = mode: lib.attrNames (lib.filterAttrs (_: h: modeOf h == mode) cfg.hosts);
  # A client may send the port along ("auth.example.org:443"). nginx sends
  # AppSec the server block's name (appsecWrapLua); the Traefik plugin sends
  # the Host header as it came, but a router only matches its own names.
  hostVariants =
    names:
    lib.concatMap (n: [
      n
      "${n}:443"
    ]) names;
  hostIn = names: "req.Host in ${json (hostVariants names)}";

  # Everything not explicitly in the other mode follows the default, so a
  # name nobody listed (a scanner's made-up Host) is judged like the rest.
  detectFilter =
    if cfg.mode == "block" then hostIn (namesIn "detect") else "!(${hostIn (namesIn "block")})";
  anyDetect = cfg.mode == "detect" || namesIn "detect" != [ ];

  # Names that run the CRS in band (option `hosts.<name>.crsInBand`), by
  # stage. Out of band, the CRS runs for every other name.
  crsNamesIn = stage: lib.attrNames (lib.filterAttrs (_: h: h.crsInBand == stage) cfg.hosts);
  crsInBandNames = crsNamesIn "detect" ++ crsNamesIn "block";
  anyCrsInBand = crsInBandNames != [ ];
  # Rules that are only a CRS (or other native seclang) match, as opposed
  # to the hub's and the module's own rules.
  onlyNativeRules = ''all(evt.Appsec.MatchedRules, {#.name startsWith "native_rule:"})'';

  # Conditions of one exclusion entry, as an expr fragment.
  exclusionFilter =
    name: e:
    lib.concatStringsSep " && " (
      [ (hostIn [ name ]) ]
      ++ lib.optional (e.paths != [ ]) "req.URL.Path in ${json e.paths}"
      ++
        lib.optional (e.pathPrefixes != [ ])
          "(${lib.concatMapStringsSep " || " (p: "req.URL.Path startsWith ${json p}") e.pathPrefixes})"
      ++ lib.optional (e.methods != [ ]) "req.Method in ${json e.methods}"
    );

  # --- The own in-band rules -----------------------------------------------
  # Each is switched by `ownRules.<key>.enable`; the list keeps the rule
  # order (rule files, restart triggers).
  ns = cfg.ruleNamespace;
  ownRuleSet = [
    # Nothing behind these vhosts runs PHP, ASP, JSP or CGI, so a request
    # for one is a scan or an exploit by definition; every such request gets
    # a 403, a second, different rule the ban. This is the broad net under
    # the hub's per-CVE rules: a PHP webshell or the next PHP-CGI injection
    # does not need its own rule to be stopped. A service that keeps such
    # paths (a WebDAV server's /remote.php, say) gets an exclusion for them.
    {
      key = "noServerSideScripts";
      name = "${ns}/no-server-side-scripts";
      description = "Request for a script type no service here runs (PHP, ASP, JSP, CGI)";
      rules = [
        {
          or = [
            {
              zones = [ "URI" ];
              transform = [
                "urldecode"
                "lowercase"
              ];
              match = {
                type = "regex";
                value = "\\.(php[0-9]?|phtml|phar|aspx?|ashx|asmx|jspx?|cgi|cfm)$";
              };
            }
            {
              zones = [ "URI" ];
              transform = [
                "urldecode"
                "lowercase"
              ];
              match = {
                type = "contains";
                value = "/cgi-bin/";
              };
            }
          ];
        }
      ];
      labels = {
        type = "scan";
        service = "http";
        confidence = 3;
        spoofable = 0;
        behavior = "http:scan";
        label = "Server-side script probing";
        classification = [
          "attack.T1595"
          "attack.T1190"
        ];
      };
    }
    # Admin panels and frameworks of stacks that are not here: WordPress,
    # phpMyAdmin, Spring Boot actuator, Solr, Exchange/OWA, router firmware.
    # Plus dot-directories with credentials (.env and .git have their own
    # hub rules). .well-known is untouched - ACME and OIDC discovery live
    # there.
    {
      key = "foreignStackProbing";
      name = "${ns}/foreign-stack-probing";
      description = "Probe for an admin panel, framework or credential file of a stack not run here";
      rules = [
        {
          or = [
            {
              zones = [ "URI" ];
              transform = [
                "urldecode"
                "lowercase"
                "normalize_path"
              ];
              match = {
                type = "regex";
                value = "^/(wp-(admin|content|includes|json|login)|wordpress|phpmyadmin|pma|myadmin|actuator|solr|owa|ecp|autodiscover|boaform|hnap1|vendor/phpunit)(/|$)";
              };
            }
            {
              zones = [ "URI" ];
              transform = [
                "urldecode"
                "lowercase"
                "normalize_path"
              ];
              match = {
                type = "regex";
                value = "/\\.(aws|ssh|svn|hg|docker|kube|htpasswd|htaccess|npmrc|ds_store)(/|$)";
              };
            }
          ];
        }
      ];
      labels = {
        type = "scan";
        service = "http";
        confidence = 3;
        spoofable = 0;
        behavior = "http:scan";
        label = "Foreign stack probing";
        classification = [ "attack.T1595" ];
      };
    }
  ];
  ownRules = map (r: removeAttrs r [ "key" ]) (
    lib.filter (r: cfg.ownRules.${r.key}.enable) ownRuleSet
  );

  ownConfig = {
    name = "${ns}/appsec";
    default_remediation = "ban";
    inband_rules = lib.optional (ownRules != [ ]) "${ns}/*" ++ lib.optional anyCrsInBand cfg.crsRule;
    # CRS 980099 and 980170 only report the anomaly scores. Under AppSec
    # the score variables are not expanded: 980099 logs a strconv.Atoi
    # error, 980170 raises an alert "Anomaly Scores: ... blocking=tx...."
    # next to every real match. They detect nothing, so dropping them loses
    # nothing.
    # A body over AppSec's maximum (10 MiB) is judged by its first 10 MiB.
    # The default is to refuse it, which in block mode answered every larger
    # upload with a 403 on nginx; Traefik's plugin already cuts what it sends
    # at that size. What an attacker puts behind 10 MiB of
    # padding is not seen.
    on_load = [
      {
        apply = [
          "RemoveOutBandRuleByID(980099)"
          "RemoveOutBandRuleByID(980170)"
        ]
        ++ lib.optionals anyCrsInBand [
          "RemoveInBandRuleByID(980099)"
          "RemoveInBandRuleByID(980170)"
        ]
        ++ [
          "SetBodySizeExceededAction(${json "partial"})"
        ];
      }
    ];
    # pre_eval runs before any rule is evaluated; top-level hooks run in
    # both passes, hence IsInBand/IsOutBand.
    #  - exclusions: drop in-band rules (by name) or CRS rules (by ID) for
    #    the matching requests only.
    #  - allowedMethods: anything else is dropped in band, which counts like
    #    a rule match - alert, and in block mode a 403.
    pre_eval = [
      # See the option crsMaxBodySize. ContentLength is that of the
      # bouncer's own request to AppSec, which carries the client's body;
      # -1 would be a body of unknown size.
      {
        filter = "IsOutBand && (req.ContentLength > ${toString cfg.crsMaxBodySize} || req.ContentLength < 0)";
        apply = [ "DisableBodyInspection()" ];
      }
    ]
    # The CRS is one hub rule (`crsRule`) loaded in both passes once a name
    # runs it in band: every other name loses the in-band copy, the in-band
    # names the out-of-band one, so a request is judged by the CRS once.
    # The rules inside are seclang ones (named native_rule:<id>), which
    # only a tag (`crsTag`) or an ID can remove, not the hub rule's name.
    ++ lib.optionals anyCrsInBand [
      {
        filter = "IsInBand && !(${hostIn crsInBandNames})";
        apply = [ "RemoveInBandRuleByTag(${json cfg.crsTag})" ];
      }
      {
        filter = "IsOutBand && ${hostIn crsInBandNames}";
        apply = [ "RemoveOutBandRuleByTag(${json cfg.crsTag})" ];
      }
    ]
    ++ lib.concatLists (
      lib.mapAttrsToList (
        name: h:
        lib.concatMap (
          e:
          lib.optional (e.rules != [ ]) {
            filter = "IsInBand && ${exclusionFilter name e}";
            apply = map (r: "RemoveInBandRuleByName(${json r})") e.rules;
          }
          ++ lib.optional (e.crsIds != [ ]) {
            filter = "IsOutBand && ${exclusionFilter name e}";
            apply = map (i: "RemoveOutBandRuleByID(${toString i})") e.crsIds;
          }
          ++ lib.optional (e.crsIds != [ ] && h.crsInBand != "off") {
            filter = "IsInBand && ${exclusionFilter name e}";
            apply = map (i: "RemoveInBandRuleByID(${toString i})") e.crsIds;
          }
        ) h.exclusions
        ++ lib.optional (h.allowedMethods != null) {
          filter = "IsInBand && ${hostIn [ name ]} && req.Method not in ${json h.allowedMethods}";
          apply = [ "DropRequest(${json "method not allowed on ${name}"})" ];
        }
      ) cfg.hosts
    );
    # Detect: "allow" is the one remediation the bouncers let through; the
    # alert stays (SendAlert is untouched), the event that would feed the
    # ban scenarios goes. Out of band only events exist, so a detect name's
    # CRS matches show up in the rule metrics only.
    on_match = [
      # See the option alertMaxMatchedZones. These hooks run after the hub
      # configs', so this wins over the CRS config's SendAlert(). Only the
      # alert goes: the remediation and the event for the ban scenarios stay.
      {
        filter = "sum(map(evt.Appsec.MatchedRules, len(#.matched_zones ?? []))) > ${toString cfg.alertMaxMatchedZones}";
        apply = [ "CancelAlert()" ];
      }
    ]
    # CRS matches in band: the 403 (block) or nothing at all (detect) for
    # the request, but no event for the ban scenarios - one odd request of
    # a user must not ban the user's address. Only requests that no other
    # rule matched; a request the hub's or the own rules refuse is a
    # block-mode match like any other. In detect the alert stays.
    ++ lib.optionals (crsNamesIn "detect" != [ ]) [
      {
        filter = "IsInBand && ${hostIn (crsNamesIn "detect")} && ${onlyNativeRules}";
        apply = [
          "SetRemediation(\"allow\")"
          "CancelEvent()"
        ];
      }
    ]
    ++ lib.optionals (crsNamesIn "block" != [ ]) [
      {
        filter = "IsInBand && ${hostIn (crsNamesIn "block")} && ${onlyNativeRules}";
        apply = [ "CancelEvent()" ];
      }
    ]
    ++ lib.optionals anyDetect [
      {
        filter = "IsInBand && ${detectFilter}";
        apply = [
          "SetRemediation(\"allow\")"
          "CancelEvent()"
        ];
      }
      {
        filter = "IsOutBand && ${detectFilter}";
        apply = [ "CancelEvent()" ];
      }
    ];
  };

  ruleFiles = map (r: {
    name = "appsec-rules/${lib.replaceStrings [ "/" ] [ "-" ] r.name}.yaml";
    file = yaml.generate "appsec-rule.yaml" r;
  }) ownRules;
  configFiles = [
    {
      name = "appsec-configs/${lib.replaceStrings [ "/" ] [ "-" ] ownConfig.name}.yaml";
      file = yaml.generate "appsec-config.yaml" ownConfig;
    }
  ];

  # --- nginx ---------------------------------------------------------------
  # Requests AppSec does not inspect (bodies it cannot judge and should not
  # buffer); bans still apply. One map over "<host> <method> <uri>".
  skipEntries = lib.concatLists (
    lib.mapAttrsToList (
      name: h:
      map (
        s:
        let
          # nginx's $host carries no port.
          host = lib.escapeRegex name;
          methods = if s.methods == [ ] then "[A-Z]+" else "(${lib.concatStringsSep "|" s.methods})";
          prefixes = "(${lib.concatMapStringsSep "|" lib.escapeRegex s.pathPrefixes})";
        in
        "\"~^${host} ${methods} ${prefixes}\" 1;"
      ) h.skipInspection
    ) cfg.hosts
  );

  bouncerConfScript = pkgs.writeShellScript "crowdsec-waf-nginx-conf" ''
    set -euo pipefail
    export PATH=${lib.makeBinPath [ pkgs.coreutils ]}
    umask 077
    install -d -m 0750 -o root -g ${config.services.nginx.group} /run/crowdsec-waf
    key=$(tr -d '\n' < ${lib.escapeShellArg (toString cfg.nginx.apiKeyFile)})
    tmp=$(mktemp /run/crowdsec-waf/.nginx-bouncer.XXXXXX)
    # The bouncer's own KEY=VALUE format (lua-cs-bouncer config_example.conf).
    cat > "$tmp" <<EOF
    ENABLED=true
    API_URL=${lapiUrl}
    API_KEY=$key
    MODE=stream
    UPDATE_FREQUENCY=10
    BOUNCING_ON_TYPE=all
    FALLBACK_REMEDIATION=ban
    BAN_TEMPLATE_PATH=${bouncer}/share/crowdsec-lua-bouncer/templates/ban.html
    CAPTCHA_TEMPLATE_PATH=${bouncer}/share/crowdsec-lua-bouncer/templates/captcha.html
    APPSEC_URL=http://${cfg.listen}
    APPSEC_FAILURE_ACTION=${if cfg.failOpen then "passthrough" else "deny"}
    APPSEC_CONNECT_TIMEOUT=100
    APPSEC_SEND_TIMEOUT=100
    APPSEC_PROCESS_TIMEOUT=${toString cfg.appsecTimeout}
    ALWAYS_SEND_TO_APPSEC=false
    EOF
    chgrp ${config.services.nginx.group} "$tmp"
    chmod 0640 "$tmp"
    mv "$tmp" ${nginxBouncerConf}
  '';

  # Upper bounds (seconds) of the AppSec latency histogram. Spans the
  # bouncer's timeout: a request that hits it lands in the bucket above.
  durationBuckets = "0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5";

  # Wraps the bouncer's AppSec call (lua-cs-bouncer 1.0.19, crowdsec.lua
  # AppSecCheck). On a transport error - timeout, connection
  # refused, AppSec closing the connection on an oversized body - it returns
  # the failure action (passthrough: allow; deny: FALLBACK_REMEDIATION) plus
  # the error, and Allow() only logs "AppSec check: <err>". The fifth return
  # value is the one reliable sign that AppSec did not judge the request, so
  # the wrapper keeps it in ngx.ctx for the log phase. Not covered: a 401 or
  # 5xx answer returns no error and, failing open, looks exactly like a 200;
  # the probe's waf_appsec_probe_ok catches those.
  #
  # Allow() calls csmod.AppSecCheck through the module table, so replacing
  # the field takes effect. If an update renames it, nginx logs the error
  # below and tests/vm.nix fails.
  #
  # The wrapper also hands AppSec the name of the server block instead of
  # the Host header as the client spelled it. The bouncer sends
  # $http_host, and `hosts` (mode, exclusions, allowed methods) compares
  # that exactly; nginx picks the server ignoring case, a trailing dot and
  # the port, and keeps the TLS server name's block for a Host it does not
  # know (an IP, a made-up name). So "DETECT.example.org" or a bare IP sent
  # with a detect name's SNI was judged in the default mode - block on a
  # mixed host - and its 403 counted under the detect name. The original
  # header is put back before the request goes on, so `$host` and the
  # headers passed upstream are the client's. Only `$http_host` keeps the
  # server's name for such a request: nginx caches the variable when the
  # bouncer reads it.
  appsecWrapLua = ''
    local check = cs.AppSecCheck
    if type(check) ~= "function" then
      ngx.log(ngx.ERR, "[waf] crowdsec.AppSecCheck not found: unchecked requests and AppSec latency are not counted")
    else
      local buckets = { ${durationBuckets} }
      local function check_as_server(ip)
        -- Not ngx.var.http_host: nginx caches that variable on first read,
        -- and the bouncer would then see the old value. 0: all headers,
        -- not the first 100 - a Host behind them would be lost on restore.
        local sent = ngx.req.get_headers(0)["host"]
        if type(sent) == "table" then
          sent = sent[1]
        end
        local name = ngx.var.server_name
        -- A wildcard or regex server_name ("*.example.org", "~^...", "_")
        -- names no host; AppSec gets the client's header then, as before.
        if sent == name or name == nil or name == "" or name == "_" or name:find("[*~]") then
          return check(ip)
        end
        ngx.req.set_header("Host", name)
        local res = { pcall(check, ip) }
        local put_back, perr = pcall(function()
          if sent then
            ngx.req.set_header("Host", sent)
          else
            ngx.req.clear_header("Host")
          end
        end)
        if not put_back then
          ngx.log(ngx.ERR, "[waf] could not restore the Host header: ", perr)
        end
        if not res[1] then
          error(res[2], 0)
        end
        return unpack(res, 2, 6)
      end
      cs.AppSecCheck = function(ip)
        ngx.update_time()
        local t0 = ngx.now()
        local ok, remediation, status, resp, err = check_as_server(ip)
        ngx.update_time()
        local took = ngx.now() - t0
        local m = ngx.shared.crowdsec_waf_metrics
        for i, le in ipairs(buckets) do
          if took <= le then
            m:incr("#bucket|" .. i, 1, 0)
            break
          end
        end
        m:incr("#count", 1, 0)
        m:incr("#sum", took, 0)
        if err ~= nil then
          ngx.ctx.crowdsec_waf_unchecked = true
        end
        return ok, remediation, status, resp, err
      end
    end
  '';

  metricsLua = ''
    local d = ngx.shared.crowdsec_waf_metrics
    local out = {
      "# HELP ${cfg.metricPrefix}waf_requests_total Requests of a WAF vhost by outcome at the bouncer step: refused (WAF match or ban), unchecked (AppSec gave no verdict: timeout or unreachable; the status says whether it passed) or passed.",
      "# TYPE ${cfg.metricPrefix}waf_requests_total counter",
    }
    for _, k in ipairs(d:get_keys(0)) do
      local vhost, result = k:match("^([^#].*)|(%a+)$")
      if vhost then
        out[#out + 1] = string.format('${cfg.metricPrefix}waf_requests_total{vhost="%s",result="%s"} %d', vhost, result, d:get(k) or 0)
      end
    end
    local h = "${cfg.metricPrefix}waf_appsec_duration_seconds"
    out[#out + 1] = "# HELP " .. h .. " Time the bouncer waited for AppSec's verdict, request body included; a timeout counts with its full wait."
    out[#out + 1] = "# TYPE " .. h .. " histogram"
    local cum = 0
    for i, le in ipairs({ ${durationBuckets} }) do
      cum = cum + (d:get("#bucket|" .. i) or 0)
      out[#out + 1] = string.format('%s_bucket{le="%g"} %d', h, le, cum)
    end
    local count = d:get("#count") or 0
    out[#out + 1] = string.format('%s_bucket{le="+Inf"} %d', h, count)
    out[#out + 1] = string.format("%s_sum %.6f", h, d:get("#sum") or 0)
    out[#out + 1] = string.format("%s_count %d", h, count)
    ngx.header["Content-Type"] = "text/plain; version=0.0.4"
    ngx.say(table.concat(out, "\n"))
  '';

  # --- Traefik ---------------------------------------------------------------
  traefikOn = cfg.traefik.enable;

  # See the option probe.package. The headers are those a bouncer sends
  # (CrowdSec's AppSec protocol); the key goes in through a header file, so
  # it never shows up in a process's arguments. --disable and --noproxy:
  # neither a curlrc nor a proxy variable may send the key anywhere else.
  # A key that cannot be read or is empty sends no HTTP request: CrowdSec
  # would log "missing API key" again.
  probe = pkgs.writeShellApplication {
    name = "waf-appsec-probe";
    runtimeInputs = [
      pkgs.bash
      pkgs.curl
      pkgs.coreutils
    ];
    text = ''
      key_file=''${1:-}
      listen=${lib.escapeShellArg cfg.listen}
      from=${lib.escapeShellArg cfg.probe.address}
      prefix=${lib.escapeShellArg cfg.metricPrefix}

      tcp_up() {
        local host port
        host=''${listen%:*}
        host=''${host#[}
        host=''${host%]}
        port=''${listen##*:}
        # shellcheck disable=SC2016 # expanded by the inner bash
        timeout 2 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$host" "$port" 2>/dev/null
      }

      up=0
      ok=
      key=
      if [ -n "$key_file" ]; then
        ok=0
        key=$(tr -d '\n' 2>/dev/null < "$key_file") || key=
      fi
      if [ -n "$key" ]; then
        code=$(curl --disable --noproxy '*' -s -o /dev/null -w '%{http_code}' --max-time 2 --interface "$from" \
          -H @<(printf 'X-Crowdsec-Appsec-Api-Key: %s\n' "$key") \
          -H "X-Crowdsec-Appsec-Ip: $from" \
          -H 'X-Crowdsec-Appsec-Uri: /' \
          -H 'X-Crowdsec-Appsec-Host: waf-probe.invalid' \
          -H 'X-Crowdsec-Appsec-Verb: GET' \
          -H 'X-Crowdsec-Appsec-User-Agent: waf-appsec-probe' \
          "http://$listen/" || true)
        case "$code" in [1-5][0-9][0-9]) up=1 ;; esac
        if [ "$code" = 200 ]; then ok=1; fi
      elif tcp_up; then
        up=1
      fi

      echo "# HELP ''${prefix}waf_appsec_up 1 if CrowdSec's AppSec component answered on its port (HTTP with a key, else a TCP connect)."
      echo "# TYPE ''${prefix}waf_appsec_up gauge"
      echo "''${prefix}waf_appsec_up $up"
      if [ -n "$ok" ]; then
        echo "# HELP ''${prefix}waf_appsec_probe_ok 1 if AppSec accepted the bouncer key and allowed a harmless request (HTTP 200)."
        echo "# TYPE ''${prefix}waf_appsec_probe_ok gauge"
        echo "''${prefix}waf_appsec_probe_ok $ok"
      fi
    '';
  };
in
{
  options.services.crowdsecWaf = {
    enable = lib.mkEnableOption "the CrowdSec AppSec WAF for this host's public web vhosts";

    # Neither is in nixpkgs; the defaults are this repository's packages,
    # built with the host's pkgs.
    luaBouncerPackage = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/crowdsec-lua-bouncer.nix { };
      defaultText = lib.literalMD "this flake's `crowdsec-lua-bouncer`, built with the host's `pkgs`";
      description = "CrowdSec's Lua bouncer for OpenResty (lua-cs-bouncer).";
    };

    traefikPluginPackage = mkOption {
      type = types.package;
      default = pkgs.callPackage ../pkgs/crowdsec-traefik-plugin.nix { };
      defaultText = lib.literalMD "this flake's `crowdsec-traefik-plugin`, built with the host's `pkgs`";
      description = ''
        CrowdSec's bouncer plugin for Traefik, as a local plugin source tree;
        needs `passthru.moduleName` (the Go module path).
      '';
    };

    neverBanLoopback = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Install the parser whitelist `<ruleNamespace>/loopback`: no event
        from 127.0.0.0/8 or ::1 feeds a scenario, so CrowdSec never bans
        the host's own loopback. A firewall bouncer drops by source address
        on `lo` too, and a proxy on the same host reaches the services from
        there; a ban on 127.0.0.1 would cut them off from each other.
        Requests from loopback are still judged and refused as usual.
      '';
    };

    ruleNamespace = mkOption {
      type = types.strMatching "[a-z0-9][a-z0-9_-]*";
      default = "local";
      example = "example";
      description = ''
        Namespace of the module's own AppSec rules and config: they are
        named `<ruleNamespace>/no-server-side-scripts`,
        `<ruleNamespace>/foreign-stack-probing` and `<ruleNamespace>/appsec`,
        and alerts, scenarios in `cscli` and the `rules` of an exclusion use
        those names. Must not be a namespace the hub or another local rule
        uses: every rule in it runs in band.
      '';
    };

    ownRules = {
      noServerSideScripts.enable = mkOption {
        type = types.bool;
        default = true;
        description = ''
          In-band rule `<ruleNamespace>/no-server-side-scripts`: a request
          for a PHP, ASP, JSP, CGI or ColdFusion path (or `/cgi-bin/`) is a
          match. For hosts whose services run none of these; a service that
          does gets an exclusion for its paths.
        '';
      };
      foreignStackProbing.enable = mkOption {
        type = types.bool;
        default = true;
        description = ''
          In-band rule `<ruleNamespace>/foreign-stack-probing`: admin panels
          and frameworks (WordPress, phpMyAdmin, Spring Boot actuator, Solr,
          Exchange/OWA, router firmware) and credential dot-directories
          (`.aws`, `.ssh`, `.svn`, `.htpasswd`, ...). For hosts that run
          none of them.
        '';
      };
    };

    mode = mkOption {
      type = types.enum [
        "detect"
        "block"
      ];
      default = "detect";
      description = ''
        Default for every name not given its own mode in `hosts`.
        `detect`: matches are alerted, nothing is blocked or banned by the
        WAF. `block`: in-band matches get a 403 and feed the ban scenarios.
      '';
    };

    listen = mkOption {
      type = types.str;
      default = "127.0.0.1:7422";
      description = "Address the AppSec component listens on, for the bouncers.";
    };

    probe = {
      address = mkOption {
        type = types.str;
        default = "127.0.0.2";
        description = ''
          Loopback address the probe sends from. CrowdSec labels its AppSec
          counters with the connecting address (`source`), which is
          127.0.0.1 for every request a bouncer forwards; a separate
          address is what lets `metricRelabelConfigs` drop the probe's
          series.
        '';
      };

      package = mkOption {
        type = types.package;
        readOnly = true;
        description = ''
          `waf-appsec-probe [key file]`: asks AppSec once and prints
          `<prefix>waf_appsec_up` (1 if it answered at all) in Prometheus
          text format. Given the bouncer's key file it sends a complete,
          harmless request with that key and also prints
          `<prefix>waf_appsec_probe_ok` (1 on HTTP 200: key accepted,
          rules evaluated). Without one it only opens a TCP connection:
          an HTTP request without key makes CrowdSec log an error.
        '';
      };

      metricRelabelConfigs = mkOption {
        type = types.listOf types.attrs;
        readOnly = true;
        description = ''
          `metric_relabel_configs` for whatever scrapes CrowdSec's
          Prometheus endpoint: drops the AppSec series the probe causes,
          so request and block counters only show bouncer traffic.
        '';
      };
    };

    failOpen = mkOption {
      type = types.bool;
      default = true;
      description = ''
        Let requests through unchecked when AppSec cannot be reached or does
        not answer in time. false refuses them instead - for every name on
        the host; neither bouncer can decide this per name.
      '';
    };

    appsecTimeout = mkOption {
      type = types.ints.positive;
      default = 500;
      description = ''
        Milliseconds the nginx bouncer waits for AppSec's verdict on a
        request (APPSEC_PROCESS_TIMEOUT). Past it the request goes on
        unchecked or is refused, per `failOpen`, and counts as
        `result="unchecked"`. Longer means fewer unchecked requests while
        CrowdSec is slow (rule loading after a restart), and a longer wait
        for real users when it is. nginx only: the Traefik plugin's
        timeout is shared with its decision pull and stays at 10 s.
      '';
    };

    crsMaxBodySize = mkOption {
      type = types.ints.positive;
      default = 32768;
      description = ''
        Largest request body, in bytes, the out-of-band rules (CRS) look
        at; above it they judge only the request line and headers. In-band
        rules still see the body. Bounds what the out-of-band rules read
        per request.
      '';
    };

    alertMaxMatchedZones = mkOption {
      type = types.ints.positive;
      default = 500;
      description = ''
        A request whose rule matches name more fields than this (all matches
        added up) raises no alert; it is still refused or counted towards a
        ban. Keeps alerts small; normal matches name a handful.
      '';
    };

    crsRule = mkOption {
      type = types.str;
      default = "crowdsecurity/crs";
      description = ''
        The hub's AppSec rule that holds the OWASP CRS. Out of band for
        every name; in band for the names with `crsInBand`.
      '';
    };

    crsTag = mkOption {
      type = types.str;
      default = "OWASP_CRS";
      description = ''
        Tag every rule of `crsRule` carries (the CRS sets `OWASP_CRS`);
        how the module takes the CRS out of the pass a name does not use.
      '';
    };

    hubCollections = mkOption {
      type = types.listOf types.str;
      default = [
        "crowdsecurity/appsec-virtual-patching"
        "crowdsecurity/appsec-generic-rules"
        "crowdsecurity/appsec-crs"
      ];
      description = "Hub collections with the AppSec rules and configs.";
    };

    hubAppsecConfigs = mkOption {
      type = types.listOf types.str;
      default = [
        "crowdsecurity/appsec-default"
        "crowdsecurity/crs"
      ];
      description = ''
        Hub AppSec configs, merged in this order before the module's own:
        appsec-default brings base-config, vpatch-* and generic-*, crs the
        out-of-band CRS.
      '';
    };

    metricPrefix = mkOption {
      type = types.str;
      default = "";
      example = "site_";
      description = ''
        Prefix of the module's own metric names
        (`<prefix>waf_requests_total`, `<prefix>waf_appsec_up`, ...).
      '';
    };

    hosts = mkOption {
      default = { };
      description = ''
        Per name (the Host header a client sends, without port): mode and
        exceptions. Names that only need the default mode need no entry.
      '';
      example = lib.literalExpression ''
        {
          "cloud.example.org" = {
            mode = "detect";
            exclusions = [
              { rules = [ "local/no-server-side-scripts" ]; pathPrefixes = [ "/remote.php" ]; }
              { crsIds = [ 911100 ]; methods = [ "PROPFIND" "MOVE" ]; }
            ];
            skipInspection = [ { methods = [ "PUT" ]; pathPrefixes = [ "/remote.php/dav/" ]; } ];
          };
        }
      '';
      type = types.attrsOf (
        types.submodule {
          options = {
            mode = mkOption {
              type = types.nullOr (
                types.enum [
                  "detect"
                  "block"
                ]
              );
              default = null;
              description = "Mode for this name; null follows `services.crowdsecWaf.mode`.";
            };

            crsInBand = mkOption {
              type = types.enum [
                "off"
                "detect"
                "block"
              ];
              default = "off";
              description = ''
                Run the OWASP CRS in band for this name. Off: out of band
                only, the CRS cannot block, but an address is banned after
                five matches. Block: a match is answered with a 403 right
                away; it feeds no ban scenario (an odd request of a real
                user must not ban the address), unless another rule
                matched too. Detect: the same, but the request goes
                through; the alert stays. Start with detect and watch the
                alerts and the rule metrics. The way back is `off`.
                `exclusions.*.crsIds` then apply in band as well.
              '';
            };

            exclusions = mkOption {
              default = [ ];
              description = ''
                Rules not applied to some requests for this name. Every
                condition given must hold; none given means all requests.
              '';
              type = types.listOf (
                types.submodule {
                  options = {
                    rules = mkOption {
                      type = types.listOf types.str;
                      default = [ ];
                      description = "In-band rules, by name.";
                    };
                    crsIds = mkOption {
                      type = types.listOf types.ints.positive;
                      default = [ ];
                      description = "CRS rules, by ID. Out of band they cannot block, but enough matches ban; with `crsInBand` they are dropped in band as well.";
                    };
                    paths = mkOption {
                      type = types.listOf types.str;
                      default = [ ];
                      description = "Exact request paths.";
                    };
                    pathPrefixes = mkOption {
                      type = types.listOf types.str;
                      default = [ ];
                      description = "Request path prefixes.";
                    };
                    methods = mkOption {
                      type = types.listOf types.str;
                      default = [ ];
                      description = "HTTP methods.";
                    };
                  };
                }
              );
            };

            allowedMethods = mkOption {
              type = types.nullOr (types.listOf types.str);
              default = null;
              example = [
                "GET"
                "HEAD"
                "POST"
                "PUT"
                "PATCH"
                "DELETE"
                "OPTIONS"
              ];
              description = ''
                HTTP methods this name accepts; any other one (TRACE,
                PROPFIND, CONNECT, made-up verbs) is treated like a rule
                match. null: no restriction (WebDAV services).
              '';
            };

            skipInspection = mkOption {
              default = [ ];
              description = ''
                nginx only: requests not sent to AppSec at all - large
                upload bodies the bouncer would otherwise buffer whole
                (its read_body undoes proxy_request_buffering off). Bans
                still apply.
              '';
              type = types.listOf (
                types.submodule {
                  options = {
                    pathPrefixes = mkOption {
                      type = types.nonEmptyListOf types.str;
                      description = "Request path prefixes.";
                    };
                    methods = mkOption {
                      type = types.listOf types.str;
                      default = [ ];
                      description = "HTTP methods; empty means all.";
                    };
                  };
                }
              );
            };
          };
        }
      );
    };

    nginx = {
      vhosts = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [ "auth.example.org" ];
        description = ''
          nginx virtualHosts (attribute names) whose requests go through
          the bouncer and AppSec. Machine traffic with binary or signed
          bodies (S3, gRPC) does not belong here - there is nothing for the
          rules to find and plenty for them to misread.
        '';
      };

      apiKeyFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        example = "/run/secrets/crowdsec_nginx_bouncer_api_key";
        description = ''
          File holding the bouncer's LAPI key (`cscli bouncers add`), read
          as root at nginx start. null leaves nginx alone - the host can run
          the AppSec engine first and add the bouncer afterwards. Setting it
          switches the whole host to OpenResty.
        '';
      };

      metricsPort = mkOption {
        type = types.port;
        # Not in 9100-9300: the usual Prometheus exporters crowd that range.
        default = 9932;
        description = "Loopback port of the per-vhost counters (/metrics).";
      };
    };

    traefik = {
      enable = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Load CrowdSec's Traefik plugin as a local plugin and define the
          middleware `middleware`; routers opt in by listing it.
        '';
      };

      middleware = mkOption {
        type = types.str;
        default = "waf";
        description = "Name of the middleware (reference it as \"<name>@file\").";
      };

      apiKeyFile = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "File with the bouncer's LAPI key, readable by the traefik user.";
      };

      trustedProxies = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = ''
          Addresses whose X-Forwarded-For is believed (a reverse proxy in
          front of Traefik); everyone else is judged by the peer address.
        '';
      };
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        services.crowdsecWaf.probe = {
          package = probe;
          metricRelabelConfigs = [
            {
              source_labels = [
                "__name__"
                "source"
              ];
              regex = "cs_appsec_.*;${lib.escapeRegex cfg.probe.address}";
              action = "drop";
            }
          ];
        };

        assertions =
          map (n: {
            assertion = config.services.nginx.virtualHosts ? ${n};
            message = "services.crowdsecWaf.nginx.vhosts: virtualHost ${n} does not exist";
          }) cfg.nginx.vhosts
          ++ [
            {
              # The bouncers connect from the loopback default; a probe from
              # there would make probe.metricRelabelConfigs drop their series.
              assertion =
                !(builtins.elem cfg.probe.address [
                  "127.0.0.1"
                  "::1"
                ]);
              message = "services.crowdsecWaf.probe.address must differ from the bouncers' source (127.0.0.1, ::1), e.g. 127.0.0.2";
            }
            {
              # The in-band glob <ruleNamespace>/* would pull every hub rule
              # in band, the CRS included.
              assertion = cfg.ruleNamespace != "crowdsecurity";
              message = "services.crowdsecWaf.ruleNamespace must not be the hub's namespace (crowdsecurity)";
            }
            {
              assertion = !traefikOn || cfg.traefik.apiKeyFile != null;
              message = "services.crowdsecWaf.traefik.enable needs services.crowdsecWaf.traefik.apiKeyFile";
            }
          ];

        warnings = lib.optional (
          cfg.nginx.apiKeyFile == null && cfg.nginx.vhosts != [ ]
        ) "waf: services.crowdsecWaf.nginx.apiKeyFile is not set - nginx does not consult AppSec yet.";

        services.crowdsec = {
          hub.collections = cfg.hubCollections;

          # One dynamic key: older Nix refuses two that share it.
          ${csLocal} = {
            parsers.s02Enrich = lib.optional cfg.neverBanLoopback {
              name = "${ns}/loopback";
              description = "Never ban the host's own loopback";
              whitelist = {
                reason = "loopback";
                cidr = [
                  "127.0.0.0/8"
                  "::1/128"
                ];
              };
            };

            acquisitions = [
              {
                source = "appsec";
                name = "appsec";
                listen_addr = cfg.listen;
                path = "/";
                appsec_configs = cfg.hubAppsecConfigs ++ map (c: c.name) [ ownConfig ];
                labels.type = "appsec";
              }
            ];
          };
        };

        # Local hub items, linked the way the crowdsec module links its own
        # local files: crowdsec treats a symlink that does not point into
        # the hub as a local item. The 26.05 module creates neither
        # directory, the 26.11 one appsec-configs (a second line for it
        # would make tmpfiles warn about a duplicate).
        systemd.tmpfiles.settings."11-crowdsec-appsec" = {
          "/etc/crowdsec/appsec-rules".d = {
            user = config.services.crowdsec.user;
            group = config.services.crowdsec.group;
            mode = "0750";
          };
        }
        // lib.optionalAttrs (!newCrowdsec) {
          "/etc/crowdsec/appsec-configs".d = {
            user = config.services.crowdsec.user;
            group = config.services.crowdsec.group;
            mode = "0750";
          };
        }
        // lib.listToAttrs (
          map (f: {
            name = "/etc/crowdsec/${f.name}";
            value."L+".argument = "${f.file}";
          }) (ruleFiles ++ configFiles)
        );

        # A changed rule or config only takes effect on restart.
        systemd.services.crowdsec.restartTriggers = map (f: f.file) (ruleFiles ++ configFiles);
      }

      # With the key, the whole host moves to OpenResty and the bouncer loads.
      (lib.mkIf (cfg.nginx.apiKeyFile != null) {
        # Unmodified pkgs.openresty on purpose: the nginx module only lifts
        # MemoryDenyWriteExecute (which LuaJIT's JIT needs) when the package
        # *is* pkgs.openresty, an override would fail that comparison.
        services.nginx.package = pkgs.openresty;

        # Adapted from CrowdSec's cs-nginx-bouncer, nginx/crowdsec_nginx.conf
        # (https://github.com/crowdsecurity/cs-nginx-bouncer/blob/067541cdfff4b650182d819e92c04a207aa2fbb5/nginx/crowdsec_nginx.conf,
        # MIT), with Nix paths and without the unix-socket map. The cache
        # holds stream-mode decisions, tens of thousands with CrowdSec's
        # community blocklists. 10m was too small: it evicted entries with
        # "cache is full" tens of thousands of times a day. 32m instead of
        # upstream's 50m for small VMs - shared memory that only grows with
        # the ban list.
        #
        # Every start logs "error loading captcha plugin: no recaptcha site key
        # provided" at error level. Harmless: no captcha is configured.
        services.nginx.appendHttpConfig = ''
          lua_package_path '${bouncer}/lib/lua/?.lua;${luaHttp}/share/lua/5.1/?.lua;;';
          lua_shared_dict crowdsec_cache 32m;
          lua_shared_dict crowdsec_waf_metrics 1m;

          init_by_lua_block {
            cs = require "crowdsec"
            local ok, err = cs.init("${nginxBouncerConf}", "crowdsec-nginx-bouncer/v1.2.3")
            if ok == nil then
              ngx.log(ngx.ERR, "[Crowdsec] " .. err)
              error()
            end
            ${appsecWrapLua}
          }

          init_worker_by_lua_block {
            cs = require "crowdsec"
            if string.lower(cs.get_mode()) == "stream" then
              cs.SetupStream()
            end
            if ngx.worker.id() == 0 then
              cs.SetupMetrics()
            end
          }

          # The bouncer reads this per request (crowdsec.lua is_appsec_enabled).
          map "$host $request_method $uri" $crowdsec_disable_appsec {
            default 0;
            ${lib.concatStringsSep "\n  " skipEntries}
          }

          server {
            listen 127.0.0.1:${toString cfg.nginx.metricsPort};
            access_log off;
            location = /metrics {
              content_by_lua_block {
                ${metricsLua}
              }
            }
            location / {
              return 404;
            }
          }
        '';

        # The access phase asks the bouncer; the log phase counts what it did.
        # A request the bouncer refused ends in the access phase with a 403
        # and never reaches an upstream. One AppSec gave no verdict for is
        # "unchecked" whatever happened to it (appsecWrapLua): passed when
        # failing open, refused otherwise. Redirects that return earlier (in
        # rewrite) are not counted at all.
        services.nginx.virtualHosts = lib.genAttrs cfg.nginx.vhosts (_: {
          extraConfig = ''
            access_by_lua_block {
              ngx.ctx.crowdsec_waf = true
              require("crowdsec").Allow(ngx.var.remote_addr)
            }
            log_by_lua_block {
              if ngx.ctx.crowdsec_waf then
                local result = "passed"
                if ngx.ctx.crowdsec_waf_unchecked then
                  result = "unchecked"
                elseif ngx.status == 403 and (ngx.var.upstream_addr or "") == "" then
                  result = "refused"
                end
                ngx.shared.crowdsec_waf_metrics:incr(ngx.var.server_name .. "|" .. result, 1, 0)
              end
            }
          '';
        });

        # nginx must not start before the bouncer config exists, and should
        # find AppSec listening; failOpen covers the rest.
        systemd.services.nginx = {
          after = [ "crowdsec.service" ];
          wants = [ "crowdsec.service" ];
          serviceConfig.ExecStartPre = lib.mkBefore [ "+${bouncerConfScript}" ];
        };
      })

      (lib.mkIf traefikOn {
        services.traefik.staticConfigOptions.experimental.localPlugins.crowdsec.moduleName =
          traefikPlugin.moduleName;

        # Traefik looks for local plugins under ./plugins-local/src/<module>,
        # relative to its working directory, and its Go interpreter resolves
        # imports inside that tree - a symlink into the store leads out of it,
        # so the source is copied there on every start.

        services.traefik.dynamicConfigOptions.http.middlewares.${cfg.traefik.middleware}.plugin.crowdsec = {
          enabled = true;
          logLevel = "WARN";
          crowdsecMode = "stream";
          crowdsecLapiScheme = "http";
          crowdsecLapiHost = csEngine.api.server.listen_uri;
          crowdsecLapiKeyFile = cfg.traefik.apiKeyFile;
          crowdsecAppsecEnabled = true;
          crowdsecAppsecHost = cfg.listen;
          # The plugin's defaults refuse everything when AppSec or the LAPI
          # cannot be reached, and until the first decision pull.
          crowdsecAppsecFailureBlock = !cfg.failOpen;
          crowdsecAppsecUnreachableBlock = !cfg.failOpen;
          crowdsecAppsecUnreadableBodyBlock = !cfg.failOpen;
          streamStartupBlock = !cfg.failOpen;
          updateMaxFailure = if cfg.failOpen then -1 else 0;
          # One timeout for the AppSec and the LAPI client (plugin 1.8.1,
          # bouncer.go), the plugin's default, stated so the test can read
          # it. A real user waits this long while AppSec hangs; it is not
          # lower because the same client does the full decision pull: with
          # 2 s that pull failed every minute against the tens of thousands
          # of decisions of CrowdSec's community blocklists, and the plugin
          # had no bans. A crowdsec restart answers "connection refused" at once,
          # so the wait only matters for a hanging AppSec.
          httpTimeoutSeconds = 10;
          forwardedHeadersTrustedIps = cfg.traefik.trustedProxies;
        };

        systemd.services.traefik = {
          after = [ "crowdsec.service" ];
          wants = [ "crowdsec.service" ];
          serviceConfig.ExecStartPre = lib.mkBefore [
            "+${pkgs.writeShellScript "crowdsec-traefik-plugin" ''
              set -eu
              export PATH=${lib.makeBinPath [ pkgs.coreutils ]}
              dir=${config.services.traefik.dataDir}/plugins-local/src/${traefikPlugin.moduleName}
              rm -rf "$dir"
              mkdir -p "$(dirname "$dir")"
              cp -r --no-preserve=mode,ownership ${traefikPlugin} "$dir"
              chown -R ${
                config.services.traefik.user or "traefik"
              }: ${config.services.traefik.dataDir}/plugins-local
            ''}"
          ];
        };
      })
    ]
  );
}

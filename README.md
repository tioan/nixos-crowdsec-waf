# nixos-crowdsec-waf

A web application firewall for NixOS: CrowdSec's AppSec component in front of nginx and Traefik.

CrowdSec on its own reads the access logs after the fact. It bans a scanner once it has shown itself, but the one request carrying an exploit still reaches the service. This module puts AppSec in the request path: nginx (as OpenResty, with CrowdSec's Lua bouncer) or Traefik (with CrowdSec's bouncer plugin) asks AppSec about each request before passing it on. Matches become ordinary CrowdSec alerts and bans, so there is no second log to wire up.

- **Per-name modes.** Each name is in `block` (in-band matches get a 403 and feed the ban scenarios) or `detect` (matches are alerted, nothing is blocked or banned). New names start in `detect`.
- **Judged by the server that takes the request.** On nginx, mode and exceptions follow the server block that serves a request, not the Host header as the client spelled it: `DETECT.example.org`, `detect.example.org.`, `detect.example.org:443` and an unknown Host sent with that name's TLS server name are all judged as `detect.example.org`, over HTTP/1.1 and HTTP/2. On Traefik a router only matches its own names.
- **Exceptions per name.** Drop in-band rules by name or CRS rules by ID for some paths or methods, restrict the allowed methods, or keep large uploads away from AppSec entirely (nginx).
- **Two own in-band rules**, each switchable: requests for server-side script types (`.php`, `.asp`, `.jsp`, `.cgi`, `/cgi-bin/`) and probes for stacks such as WordPress, phpMyAdmin, Spring Boot actuator or credential dot-directories. For hosts whose services run none of them.
- **The OWASP Core Rule Set out of band.** Its matches never block a request by themselves; enough of them ban the address.
- **Bounded cost for large requests.** The CRS reads request bodies only up to `crsMaxBodySize` (32 KiB); a request matching more fields than `alertMaxMatchedZones` (500) is still refused or counted towards a ban, but raises no alert. A body over AppSec's 10 MiB maximum is judged by its first 10 MiB instead of being refused.
- **Loopback is never banned** (`neverBanLoopback`). A firewall bouncer drops by source address on `lo` too, and a proxy on the same host reaches the services from there.
- **Fail open** by default: when AppSec cannot be reached or does not answer in time, requests pass unchecked rather than the sites going down with CrowdSec. nginx counts such requests per name, and a probe reports whether AppSec answers and accepts the bouncer key.

## Usage

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    crowdsec-waf.url = "github:tioan/nixos-crowdsec-waf/v0.2.0";
    crowdsec-waf.inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    { nixpkgs, crowdsec-waf, ... }:
    {
      nixosConfigurations.web = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          crowdsec-waf.nixosModules.default
          ./configuration.nix
        ];
      };
    };
}
```

NixOS 26.05 and 26.11 both work. 26.11 rewrote the crowdsec module (`localConfig.*` became `settings.*`, `settings.general` became `settings.config`); the module tells the two apart by the options the crowdsec module declares and writes its acquisition and whitelist where that release reads them.

The host runs CrowdSec with its local API (`services.crowdsec`, from nixpkgs). Register a bouncer and put its key into a file only root can read (sops-nix, agenix, ...):

```sh
cscli bouncers add nginx-appsec > /dev/null   # prints the key: send it to your secret store instead
```

nginx, with one name in `block` and one in `detect`:

```nix
{
  services.nginx.virtualHosts = {
    "auth.example.org".locations."/".proxyPass = "http://127.0.0.1:1411";
    "cloud.example.org".locations."/".proxyPass = "http://127.0.0.1:9200";
  };

  services.crowdsecWaf = {
    enable = true;
    mode = "block";
    nginx = {
      vhosts = [
        "auth.example.org"
        "cloud.example.org"
      ];
      apiKeyFile = "/run/secrets/crowdsec_nginx_bouncer_api_key";
    };
    hosts."cloud.example.org" = {
      mode = "detect";
      exclusions = [
        # A WebDAV server keeps .php paths.
        {
          rules = [ "local/no-server-side-scripts" ];
          pathPrefixes = [ "/remote.php" ];
        }
        { crsIds = [ 911100 ]; methods = [ "PROPFIND" "MOVE" "COPY" ]; }
      ];
      # Large uploads: not sent to AppSec, bans still apply.
      skipInspection = [
        {
          methods = [ "PUT" ];
          pathPrefixes = [ "/remote.php/dav/" ];
        }
      ];
    };
    hosts."auth.example.org".allowedMethods = [ "GET" "HEAD" "POST" "OPTIONS" ];
  };
}
```

Setting `nginx.apiKeyFile` switches the whole host to `pkgs.openresty` (the same NixOS module, with Lua built in). Until it is set, the AppSec engine runs but nginx does not ask it.

Traefik: enable the middleware and list it on the routers that should go through AppSec:

```nix
{ config, ... }:
{
  services.crowdsecWaf = {
    enable = true;
    traefik = {
      enable = true;
      apiKeyFile = "/run/secrets/crowdsec_traefik_bouncer_api_key"; # readable by the traefik user
    };
  };

  services.traefik.dynamicConfigOptions.http.routers.cloud = {
    rule = "Host(`cloud.example.org`)";
    middlewares = [ "${config.services.crowdsecWaf.traefik.middleware}@file" ];
    service = "cloud";
  };
}
```

## Rules

| Rules | Phase | Effect in `block` |
| --- | --- | --- |
| `crowdsecurity/appsec-virtual-patching`: about 200 rules for known CVEs | in band | 403 |
| `crowdsecurity/appsec-generic-rules`: `.env`, `.git`, SSTI, ... | in band | 403 |
| `<ruleNamespace>/no-server-side-scripts` (`ownRules.noServerSideScripts`) | in band | 403 |
| `<ruleNamespace>/foreign-stack-probing` (`ownRules.foreignStackProbing`) | in band | 403 |
| Method allowlist per name (`allowedMethods`) | in band | 403 |
| `crowdsecurity/appsec-crs`: the OWASP Core Rule Set | out of band | never a 403; a ban when its bucket overflows |

With the hub's scenarios, an address is banned once two different in-band rules match within 60 s (`crowdsecurity/appsec-vpatch`) or the out-of-band bucket overflows (`crowdsecurity/crowdsec-appsec-outofband`). The hub items come from `hubCollections` and `hubAppsecConfigs`.

`ruleNamespace` (default `local`) names the module's own rules and config, and the loopback whitelist. Exclusions and alerts use these names. It must not be a namespace the hub or another local rule uses: every rule in it runs in band.

## Options

All under `services.crowdsecWaf`:

| Option | Default | |
| --- | --- | --- |
| `enable` | `false` | |
| `mode` | `"detect"` | default for every name without its own mode |
| `hosts.<name>.mode` | `null` | `"block"`, `"detect"`, or `null` for `mode` |
| `hosts.<name>.exclusions` | `[ ]` | `{ rules; crsIds; paths; pathPrefixes; methods; }`; every condition given must hold |
| `hosts.<name>.allowedMethods` | `null` | any other method counts as a rule match |
| `hosts.<name>.skipInspection` | `[ ]` | nginx only: `{ pathPrefixes; methods; }` not sent to AppSec |
| `ruleNamespace` | `"local"` | see above |
| `ownRules.noServerSideScripts.enable`, `ownRules.foreignStackProbing.enable` | `true` | |
| `neverBanLoopback` | `true` | parser whitelist `<ruleNamespace>/loopback` for 127.0.0.0/8 and ::1 |
| `failOpen` | `true` | false refuses requests AppSec gave no verdict for, for every name |
| `appsecTimeout` | `500` | ms the nginx bouncer waits for a verdict |
| `crsMaxBodySize` | `32768` | largest body (bytes) the out-of-band rules read |
| `alertMaxMatchedZones` | `500` | more matched fields than this: no alert, remediation and ban event stay |
| `listen` | `"127.0.0.1:7422"` | AppSec's address, for the bouncers |
| `hubCollections`, `hubAppsecConfigs` | the AppSec collections, `appsec-default` + `crs` | |
| `metricPrefix` | `""` | prefix of the module's own metric names |
| `luaBouncerPackage`, `traefikPluginPackage` | this flake's packages | |
| `nginx.vhosts` | `[ ]` | virtualHosts that go through AppSec |
| `nginx.apiKeyFile` | `null` | the bouncer key, read as root at nginx start |
| `nginx.metricsPort` | `9932` | loopback port of the per-name counters |
| `traefik.enable`, `traefik.apiKeyFile` | `false`, `null` | |
| `traefik.middleware` | `"waf"` | reference it as `<name>@file` |
| `traefik.trustedProxies` | `[ ]` | peers whose `X-Forwarded-For` is believed |
| `probe.address` | `"127.0.0.2"` | loopback address the probe sends from |
| `probe.package`, `probe.metricRelabelConfigs` | read-only | see Metrics |

Every option has a description in the module.

## Metrics

| Metric | Source |
| --- | --- |
| `<prefix>waf_requests_total{vhost, result="refused"\|"unchecked"\|"passed"}` | nginx, per server name, at `127.0.0.1:<nginx.metricsPort>/metrics` |
| `<prefix>waf_appsec_duration_seconds` (histogram) | nginx: how long the bouncer waited for AppSec |
| `<prefix>waf_appsec_up` | `probe.package`: AppSec answers on its port |
| `<prefix>waf_appsec_probe_ok` | `probe.package` with the key file: a harmless request with the bouncer key got a 200 |
| `cs_appsec_*` | CrowdSec itself |

`result="unchecked"` counts requests AppSec gave no verdict for (timeout, not listening); with `failOpen` they passed. The Traefik plugin has no such counter; it logs `appsecQuery:unreachable`.

The probe is a command, `waf-appsec-probe [key file]`, that prints Prometheus text; run it on a timer, for example as a textfile collector, and hand it the key as a systemd credential. It sends from `probe.address`, so CrowdSec labels the AppSec counters it causes with that `source`; add `probe.metricRelabelConfigs` to the scrape job of CrowdSec's metrics to drop them. Without a key it only opens a TCP connection, because an HTTP request without key makes CrowdSec log an error.

## Tests

```sh
nix flake check                                   # module evaluation, on Linux and macOS
nix build .#checks.x86_64-linux.vm -L             # NixOS VM test, needs x86_64-linux with KVM
nix build .#checks.x86_64-linux.vm-next -L        # the same against NixOS 26.11
```

Each check exists twice: against `nixpkgs` (NixOS 26.05) and, with the suffix `-next`, against `nixpkgs-next` (NixOS 26.11). The module itself never reads `nixpkgs-next`; a consumer with its own 26.11 input can point it there (`crowdsec-waf.inputs.nixpkgs-next.follows = "<that input>"`) to keep a second nixpkgs out of its lock file.

The VM test runs CrowdSec, nginx and Traefik on one host without network access (no hub: local rules stand in for the hub's) and covers block and detect per name, exclusions and skipped inspection, the server-block naming over HTTP/1.1 and HTTP/2, the counters, large requests and bodies over 10 MiB, the probe, fail open with CrowdSec stopped and with an AppSec that never answers, and the loopback whitelist.

## Credits

- The nginx glue (`lua_shared_dict`, `init_by_lua`, `init_worker_by_lua`) is adapted from CrowdSec's [cs-nginx-bouncer, `nginx/crowdsec_nginx.conf`](https://github.com/crowdsecurity/cs-nginx-bouncer/blob/067541cdfff4b650182d819e92c04a207aa2fbb5/nginx/crowdsec_nginx.conf) (MIT).
- The Lua bouncer is CrowdSec's [lua-cs-bouncer](https://github.com/crowdsecurity/lua-cs-bouncer/tree/ec94d512927cf70be865686e4eb928d128189633) (MIT), used unmodified; the module wraps its AppSec call.
- The Traefik middleware is Max Lerebourg's [crowdsec-bouncer-traefik-plugin](https://github.com/maxlerebourg/crowdsec-bouncer-traefik-plugin/blob/f9c85b1472d618e9188a025c9b2308d0b27e5321/pkg/configuration/configuration.go) (Apache-2.0), loaded unmodified as a local plugin.
- The VM test's AppSec parsers are cut down from the hub's [`crowdsecurity/appsec-logs`](https://github.com/crowdsecurity/hub/blob/075c70f3ba722a4079de918cf8668c06aaa41ac7/parsers/s01-parse/crowdsecurity/appsec-logs.yaml) and [`crowdsecurity/non-syslog`](https://github.com/crowdsecurity/hub/blob/075c70f3ba722a4079de918cf8668c06aaa41ac7/parsers/s00-raw/crowdsecurity/syslog-logs.yaml) (MIT).

The packages fetch these projects from GitHub; their licences apply to them.

## Licence

MIT, see [LICENSE](LICENSE).

# Changelog

## v0.3.0 – 2026-12-15

- `hosts.<name>.crsInBand` (`off`, `detect`, `block`; default `off`): runs the OWASP CRS in band for chosen names, so a match is answered with a 403 right away instead of counting towards a ban out of band. The CRS rule is loaded in both passes and removed where it is not wanted, so every request is judged by it once. A CRS-only match in band feeds no ban scenario. `exclusions.*.crsIds` apply in band too. New options `crsRule` and `crsTag`. Way back: set the name to `off`.

## v0.2.0 – 2026-12-06

- NixOS 26.11: the module works with the rewritten crowdsec module (`services.crowdsec.settings.*` instead of `localConfig.*`, `settings.config` instead of `settings.general`) and keeps working on 26.05. The release is told apart by the crowdsec module's options.
- On 26.11 the module no longer declares `/etc/crowdsec/appsec-configs`, which the crowdsec module creates there itself.
- New input `nixpkgs-next` (nixos-26.11), only for the checks `eval-next` and `vm-next`; consumers can point it at their own nixpkgs with `follows`.

## v0.1.0 – 2026-12-04

First release.

- `services.crowdsecWaf`: CrowdSec's AppSec in front of nginx (OpenResty + lua-cs-bouncer 1.0.19) and Traefik (crowdsec-bouncer-traefik-plugin 1.8.1), with per-name `block`/`detect` modes, exclusions, method allowlists and skipped inspection.
- On nginx, mode and exceptions follow the server block that serves a request, over HTTP/1.1 and HTTP/2.
- Two own in-band rules under `ruleNamespace`, each switchable.
- `crsMaxBodySize`, `alertMaxMatchedZones` and partial judging of bodies over AppSec's 10 MiB maximum.
- `neverBanLoopback`: parser whitelist for 127.0.0.0/8 and ::1.
- Fail open by default; per-name counters, AppSec latency histogram and a probe with `metricPrefix`.
- Packages `crowdsec-lua-bouncer` and `crowdsec-traefik-plugin`, the module's defaults.

# Changelog

## v0.1.0 (unreleased)

First release.

- `services.crowdsecWaf`: CrowdSec's AppSec in front of nginx (OpenResty + lua-cs-bouncer 1.0.19) and Traefik (crowdsec-bouncer-traefik-plugin 1.8.1), with per-name `block`/`detect` modes, exclusions, method allowlists and skipped inspection.
- On nginx, mode and exceptions follow the server block that serves a request, over HTTP/1.1 and HTTP/2.
- Two own in-band rules under `ruleNamespace`, each switchable.
- `crsMaxBodySize`, `alertMaxMatchedZones` and partial judging of bodies over AppSec's 10 MiB maximum.
- `neverBanLoopback`: parser whitelist for 127.0.0.0/8 and ::1.
- Fail open by default; per-name counters, AppSec latency histogram and a probe with `metricPrefix`.
- Packages `crowdsec-lua-bouncer` and `crowdsec-traefik-plugin`, the module's defaults.

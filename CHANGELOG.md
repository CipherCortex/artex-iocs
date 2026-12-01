# Changelog

## 2026-12-01 (daily sweep)
- +18 indicators: 5 ipv4, 1 domain, 3 user_agent, 1 container_image, 8 string_marker. +3 hosts (free Shodan host lookups on the new IPs). One existing user agent (artex/0.3.16.1) had last_seen updated.
- Source: Cypho, "ARTEX AI Pentest Agents in the Wild" (https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild). CISA, NebuSec, Cyera and Global Affairs Canada published no IOCs.
- Shodan credits spent: 0 (free host lookups and /count only; pivot searches not re-run, ran earlier today).

## 2026-12-01: initial seed
- Seeded from the Cipher Cortex ARTEX tracker (sweeps since 2026-11-22). Every row has a public ARTEX source.
- Added 10 ARTEX user agents from Datadog Security Labs.
- Pinned ARTEX console hosts with Shodan pivots (favicon mmh3 -576220750, console titles) and the Censys export from 2026-11-26. Ran free Shodan host lookups on the confirmed/high IPs. Spent 39 Shodan query credits.

# Changelog

## 2026-12-18 (daily sweep)
- +12 confirmed indicators: 4 file_path, 2 ipv4, 2 string_marker, 1 ipv6, 1 domain, 1 sha256 (TLS certificate fingerprint), 1 exploited_cve (CVE-2019-9193). +2 hosts (138.68.41[.]165 and 141.11.92[.]113, free Shodan host lookups). +0 rows added to Unconfirmed leads. Existing row CVE-2026-142748 gained the Zafran source URL.
- Sources: Zafran Security, "No Zero-Day Required" (Dec 17), a suspected foreign-intelligence, Chinese-speaking actor using ARTEX against US federal systems, Nov 27-Dec 14 (https://www.zafran.io/resources/ai-agents-breached-federal-agencies): 138.68.41[.]165 and its IPv6 2604:a880:2:d1:0:1:e680:4001, 138.68.41[.]165.sslip[.]io, certificate SHA-256 89d3d593..., web shells artx877v.ashx and qz3n8.aspx, Linux files .artex<n> and .artex17537_sh, task-numbered naming pattern, OAuth client name pentest-probe, CVE-2019-9193. Abhi (abhisecurity.com), "Beyond ARTEX" (Dec 17) (https://abhisecurity.com/writing/beyond-artex-exposed-ai-offensive-frameworks): 141.11.92[.]113, a VPS serving an ARTEX console on 8787 next to Cairn, CyberStrikeAI and PentAGI consoles; Shodan host lookup today still shows the ARTEX console title. Only this IP is public in that post; its wider host list is TLP:AMBER and is not included.
- Not added: Emerging Threats (Dec 17) Suricata SIDs 2072912-2072948 (https://community.emergingthreats.net/t/coverage-for-artex-and-agentic-offensive-frameworks-aofs/3623). These are detection rule IDs, not observables; the indicators they match (artex[.]lol, ARTEX user agents) are already listed. Okta O-UNC-103 (Dec 17): IOCs are limited to Okta customer security contacts, and the ASNs and mail[.]tm are not specific indicators. AWS WAF IP reputation update, SentinelOne/Incalmo benchmark and Intel 471 hunts published no IOCs. RH-ISAC (posted Dec 17) repeats the Microsoft DEUTZ SerDia indicators, already listed as leads. ThreatFox community "artex" tag entries are scanner sightings of exposed consoles or mixed-tag submissions, not incident reporting.
- Shodan credits spent: 0 (free host lookups and free count-only pivots: favicon 119, title_cn 6558, title_artex 1550, cert 0, endpoints 3288). 64 query credits left.

## 2026-12-17 (daily sweep)
- +32 confirmed indicators: 11 file_path, 8 git_commit, 5 github_repo, 4 runner_label, 2 email, 2 user_agent (SafeDep: 30; Unit 42 Timely Threat Intel: 2). +2 hosts (64.44.205.186, 217.217.97.179, free Shodan host lookups on the norforge.com IPs added Dec 15).
- Sources: SafeDep, ARTEX agent GitHub Actions supply-chain attack (https://safedep.io/blog/artex-in-the-wild); Palo Alto Unit 42 Timely Threat Intel, Dec 15 Inception/CL-CRI-1331 (https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel). Reported but without new IOCs: DOJ/Gambit NemesIIS item; cyber_Folks victim claim is suspected only.
- Shodan credits spent: 0 (free host lookups only). 64 query credits left.

## 2026-12-15 (daily sweep)
- +8 confirmed indicators: 4 string_marker, 2 ipv4, 1 domain, 1 ip_port. +0 hosts (no new Shodan lookups). +71 rows added to Unconfirmed leads only (suspected; 28 file_path, 19 sha256, 13 ipv4, 5 url, 3 domain, 1 ip_port, 1 ipv6, 1 string_marker), not counted as confirmed.
- Sources: NorForge, "Camouflaged ARTEX" (https://norforge.com/blog/camouflaged-artex); Microsoft Threat Intelligence, Dec 14, AOF supply-chain attack (https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/), which calls the AOF only potentially ARTEX-derived, so its indicators are mostly leads; Accenture ARTEX intrusion write-up (https://accenture.github.io/cyber-intelligence/artex-intrusion), lead-only.
- Shodan credits spent: 0. 64 query credits left.

## 2026-12-13 (daily sweep)
- +30 confirmed indicators: 11 file_path, 10 sha256, 3 url_path, 2 http_header, 2 string_marker, 1 scheduled_task, 1 exploited_cve (CVE-2026-142748, moved up from Unconfirmed leads now that SOCRadar ties the campaign to ARTEX). All from SOCRadar's NemesIIS operator #2 report (ARTEX on the operator's Singapore server). +0 hosts (SOCRadar published no IP addresses). Existing rows gained source URLs (CVE-2026-142748, %TEMP%\mrsx.log). +9 rows added to Unconfirmed leads only (1 ipv4, 5 file_path, 1 url_path, 1 http_header, 1 string_marker), not counted as confirmed.
- Sources: SOCRadar, "Global NemesIIS Pandemic," Dec 12 (https://socradar.io/blog/global-nemesiis-pandemic/). Lead-only: DarkFibre (@Darkfibr3) "Operator #3" X post, Dec 12 (https://x.com/Darkfibr3/status/2131868844017037565), single researcher, hedged tie to ARTEX, tooling overlaps Infrawatch. Not added: Binary Defense @HackingDave and StealthMole posts (no IOCs), Sorry ransomware reports (no ARTEX tie).
- Shodan credits spent: 0 (no Shodan queries run; no new IPs to look up). 64 query credits left.

## 2026-12-12 (daily sweep)
- +24 confirmed indicators: 10 file_path, 5 sha256, 5 string_marker, 2 user_agent, 1 http_header, 1 ipv4 (179.43.140.215), 1 tls_cert_cn (artex-panel). +2 hosts (179.43.140.215 and 179.43.175.22, free Shodan host lookups). Upgraded from Unconfirmed leads to confirmed by eSentire: 179.43.175.22 and 2 FleetAgent sha256 (ARTEX-FLEET). Existing rows gained source URLs (PrintSpoofer64, CVE-2026-142748, winsvc.exe, WinWatchdog).
- Sources: Infrawatch, US government servers web-shelled via NemesIIS, Dec 11 (https://infrawatch.com/blog/artex-us-government-servers-nemesiis); Microsoft Threat Intelligence, Dec 11 (https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/); eSentire TRU, Dec 10 (https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity). Not added: SOCRadar Dec 11 (hashes not ARTEX-tagged), eSentire XMRig/EtherSnake items (not tied to ARTEX), Maryland BEACON and HashiCorp reports (no ARTEX attribution).
- Shodan credits spent: 0 (free host lookups only). 64 query credits left.

## 2026-12-11 (daily sweep)
- +27 confirmed indicators: 13 user_agent, 6 file_path, 5 ipv4, 1 domain (wildcard OAST pattern), 1 account (pattern), 1 string_marker. +2 hosts (free Shodan host lookups on the new IPs). +20 rows added to Unconfirmed leads only (suspected NemesIIS ARTEX-FLEET / FleetAgent V8 from Sophos and Field Effect lists: sha1, sha256, url, scheduled_task, file_path, string_marker), not counted as confirmed.
- Sources: Arctic Wolf, "Agentic intrusions in the wild", Dec 2, backfill (https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/); ReliaQuest intent-number naming pattern, Dec 9, backfill (https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/); CrowdStrike VAPOR PANDA update, Dec 10 (https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/), acrobat_compat.dll. Lead-only: Sophos NemesIIS IOC list (https://github.com/sophoslabs/IoCs/blob/master/NemesIIS_IOCs_Dec2026.csv) and Field Effect (https://fieldeffect.com/blog/nemesiis-how-the-campaign-evolved), which do not mark which indicators are ARTEX. Bitdefender, Nextgov (US Cyber Command) and the Colombia @1ZRR4H post have no IOCs and are not added.
- Shodan credits spent: 0 (free host lookups only). 64 query credits left.

## 2026-12-10 (daily sweep)
- +127 confirmed indicators: 111 sha256, 16 ipv4 (all Group-IB, CyberSuperMan). Existing rows (156.238.235.191 and 2 hashes) gained the Group-IB source URL. +10 hosts (free Shodan host lookups on the new IPs). +23 rows added to Unconfirmed leads only (suspected NemesIIS ARTEX-FLEET / FleetAgent V8: sha256, ipv4, domain, url, file_path, string_marker, scheduled_task, mutex, registry_run, CVE), not counted as confirmed.
- Sources: Group-IB, "CyberSuperMan" (https://www.group-ib.com/blog/cybersuperman-ai-agent/), Dec 10. Lead-only: Blackpoint APG (https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/) and Cynet (https://www.cynet.com/blog/beyond-recon-what-cynet-telemetry-reveals-about-nemesiis-cve-2026-142748-ransomware-staging-artex-fleet-and-active-post-exploitation/), both hedge on the ARTEX link. Australia breach wave and the @1ZRR4H central-bank post have no IOCs and are not added. No sweep was committed on Dec 9.
- Shodan credits spent: 0 (free host lookups only). 64 query credits left.

## 2026-12-08 (daily sweep)
- +0 confirmed indicators. +5 rows added to Unconfirmed leads only (2 ipv4, 3 file_path), not counted as confirmed. Covers Dec 7 and Dec 8 reporting (no sweep was committed on Dec 7). +0 hosts.
- Lead-only: Digital Daily, Dec 7 (https://www.ddaily.co.kr/page/view/2026120716545980669): 84.32.70.155 and 66.165.226.43, external IPs NHN Cloud named after its Gwangju National AI Data Center intrusion; security-industry sources say ARTEX consoles ran on them (console on 84.32.70.155:8814), but NHN Cloud and KISA have not attributed the intrusion to ARTEX. Today's free Shodan host lookups show no ARTEX console on either IP (84.32.70.155: ports 22/80/888, nginx; 66.165.226.43: cPanel/WHM hosting). Huntress, Dec 7 (https://www.huntress.com/blog/detecting-artex-intrusions): C:\Windows\Temp\artx_*, C:\Users\Public\artx*.ps1, /tmp/zz*.jsp, from incidents Huntress "assesses" are linked to ARTEX.
- Not added: CrowdStrike's Dec 7 Apereo CAS report (https://www.crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas/) lists 84.75.40.95 and one SHA256, but CrowdStrike does not tie the campaign to ARTEX (it assesses a custom GLM-class model, moderate confidence). Unit 42 Dec 8 blog, AhnLab ASEC Dec 8 briefing and Cypho Dec 7 workspace study published no IOCs. Cisco Talos and Unit 42 GitHub IOC repos have no new ARTEX files.
- Shodan credits spent: 0 (free count-only pivots: favicon 117, title_cn 3200, title_artex 890, cert 0, endpoints 2254; free host lookups on the two NHN IPs). 64 query credits left.

## 2026-12-06 (daily sweep)
- +103 confirmed indicators: 102 ipv4 (historical IPs, FBI says to vet before blocking), 1 user_agent (artex-auth-pentest) (all FBI PSA I-120526-PSA). +73 hosts (free Shodan host lookups on the new IPs). +4 rows added to Unconfirmed leads only (1 domain, 3 file_path from @akaclandestine's Banco do Brasil open-directory post), not counted as confirmed.
- Sources: FBI IC3 PSA I-120526-PSA, Dec 5 (https://www.ic3.gov/PSA/2026/PSA261205). Lead-only: @akaclandestine X post (https://x.com/akaclandestine/status/2129304301818593506), single researcher, no vendor confirmation. SpyCloud Labs (Dec 3) published no IOCs.
- Shodan credits spent: 0 (free host lookups only).

## 2026-12-05 (daily sweep)
- +17 confirmed indicators: 1 ipv4 (130.94.40.86), 16 sha256 (operator scripts and tooling: db.py, mint.py, bulk.py, Inveigh.ps1, GodPotato, RunAsAdminConsole.exe, runsql, shell, sh2.py and others) (all Atos Threat Research Center). Existing rows 130.94.42.156 and 130.94.108.151 gained the Atos source URL. +1 host (130.94.40.86, free Shodan host lookup).
- Sources: Atos TRC, LATAM multi-target ARTEX campaign (https://www.atos.ai/en/news-insights/blog/TRC-artex-operational-exposure-multi-target-campaign-across-latin-america; PDF https://atos.ai/sites/default/files/2026-12/atos-tirc-research-artex-intrusion.pdf, TLP:GREEN). NYT/Verge report on suspected China-linked ARTEX use against US agencies has no IOCs and is not added. X, web search and other vendor sources added nothing new.
- Shodan credits spent: 0 (free host lookups only).

## 2026-12-04 (daily sweep)
- +4 confirmed indicators: 3 ip_port, 1 string_marker (all Hunt.io). Existing rows (38.244.50.120, 23.248.226.250, 154.201.79.246, xcai.pro, direct.xcai.pro, fofoapi.com, u6ud2s.dnslog.cn, TLS cert c7a884af...0842) gained the Hunt.io source URL. +0 hosts. +2 rows added to Unconfirmed leads only (Accenture APEX Labs: 1 ipv4, 1 domain), not counted as confirmed.
- Sources: Hunt.io, "ARTEX Exposed: Mapping the Infrastructure Behind the South Korean Bank Breaches" (https://hunt.io/blog/artex-south-korea-bank-infrastructure). Accenture APEX Labs (https://accenture.github.io/cyber-intelligence/artex-intrusion/) is lead-only because it assesses ARTEX-derived tooling with moderate confidence and saw no ARTEX-specific markers. Netskope's Dec 1 post and the Sophos Dec 2 post add nothing new.
- Shodan credits spent: 0 (no pivot searches; no new IPs needing host lookups).

## 2026-12-03 (daily sweep)
- +6 confirmed indicators: 2 ipv4, 1 file_path, 1 md5, 1 sha1, 1 sha256 (all Sophos CTU). +2 hosts (free Shodan host lookups on the new IPs). +48 rows added to Unconfirmed leads only (Chainstack victim-attributed incident: 23 string_marker, 8 sha256, 5 ipv4, 3 ip_port, 3 file_path, 3 scheduled_task, 2 url, 1 domain), not counted as confirmed.
- Sources: Sophos CTU, "Backstage at an ARTEX financial campaign", Dec 2 (https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign). Chainstack incident report (https://chainstack.com/security-incident-nov-2026/) is lead-only because the attribution comes from the victim alone.
- Shodan credits spent: 0 (no pivot searches; free host lookups only).

## 2026-12-02 (daily sweep)
- +7 confirmed indicators: 7 user_agent (5 exact, 2 substring). +0 hosts. +16 rows added to Unconfirmed leads only (12 ipv4, 1 domain, 1 sha256, 2 user_agent), not counted as confirmed. Last-seen dates were refreshed on existing ReversingLabs/Talos rows.
- Sources: eSentire advisory, Dec 1 (https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage). Microsoft's Dec 1 CyberStrikeAI/"Hounded" intrusion indicators are leads only, because Microsoft does not tie them to earlier ARTEX activity.
- Shodan credits spent: 0 (no pivot searches; free host lookups found no new confirmed/high IPs).

## 2026-12-01 (daily sweep)
- +18 indicators: 5 ipv4, 1 domain, 3 user_agent, 1 container_image, 8 string_marker. +3 hosts (free Shodan host lookups on the new IPs). One existing user agent (artex/0.3.16.1) had last_seen updated.
- Source: Cypho, "ARTEX AI Pentest Agents in the Wild" (https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild). CISA, NebuSec, Cyera and Global Affairs Canada published no IOCs.
- Shodan credits spent: 0 (free host lookups and /count only; pivot searches not re-run, ran earlier today).

## 2026-12-01: initial seed
- Seeded from the Cipher Cortex ARTEX tracker (sweeps since 2026-11-22). Every row has a public ARTEX source.
- Added 10 ARTEX user agents from Datadog Security Labs.
- Pinned ARTEX console hosts with Shodan pivots (favicon mmh3 -576220750, console titles) and the Censys export from 2026-11-26. Ran free Shodan host lookups on the confirmed/high IPs. Spent 39 Shodan query credits.

# ARTEX IOCs

Open, sourced indicators of compromise for **ARTEX**, the open-source multi-agent LLM penetration-testing framework (Go + Next.js, published by `Autumn-27` in July 2026) that threat actors now run as an autonomous attack platform. Microsoft, CrowdStrike, Google/Mandiant, Talos, ReversingLabs, the FBI (FLASH-20261113-001), CERT-In and NYDFS have reported it in state-aligned intrusions (e.g. Storm-0940 / UNC7228, VAPOR PANDA), financially motivated campaigns against finance and crypto, and mass exploitation of exposed services. This repo tracks every publicly confirmed ARTEX indicator, plus ARTEX consoles pinned on Shodan and Censys.

Maintained by [Cipher Cortex](https://ciphercortex.com/research). Updated by a daily sweep.

**Last updated:** 2026-12-19

## Counts

| Type | Confirmed / reported | Unconfirmed leads |
|---|---|---|
| account | 4 | 0 |
| asn | 0 | 1 |
| cidr | 1 | 1 |
| container_image | 3 | 0 |
| detection_name | 1 | 0 |
| domain | 27 | 8 |
| email | 9 | 0 |
| exploited_cve | 25 | 0 |
| file_path | 91 | 48 |
| git_commit | 8 | 0 |
| github_repo | 5 | 0 |
| http_header | 4 | 1 |
| ip_port | 4 | 4 |
| ipv4 | 3282 | 113 |
| ipv6 | 2 | 1 |
| md5 | 4 | 0 |
| mutex | 0 | 1 |
| registry_run | 0 | 1 |
| runner_label | 4 | 0 |
| scheduled_task | 3 | 8 |
| sha1 | 4 | 9 |
| sha256 | 390 | 31 |
| string_marker | 55 | 29 |
| tls_cert_cn | 1 | 1 |
| url | 3 | 14 |
| url_path | 8 | 1 |
| user_agent | 62 | 3 |
| yara_rule | 3 | 0 |
| host (Shodan/Censys pinned) | 3804 | — |
| **Total** | **7807** | **275** |

## Analysis

Computed by `analyze.py` on 2026-12-19 from this repo's data. ASN data comes from iptoasn.com. The full write-up is in [ANALYSIS.md](ANALYSIS.md), and CSVs are in [`analysis/`](analysis/). Console rows are Shodan/Censys pivots: an exposed console shows ARTEX is installed, not that it is used maliciously.

| Metric | Value |
|---|---|
| Unique IPv4 (reported + console hosts) | 4915 |
| Reported / console / both | 3282 / 3657 / 2135 |
| /24s with ≥2 IPs | 459 (2433 IPs, 49.5%) |
| /24s with ≥10 IPs | 29 (1262 IPs) |
| Contiguous runs (≥3 IPs) | 83 (1237 IPs); 16 are whole-/27-style runs of 29 |
| Top 10 ASNs' share | 48.6% |
| Reported IPs named by ≥2 sources | 2594 |
| Confirmed/high IPs also serving a console | 24 of 237 |

**Top hosting ASNs**

| ASN | Org | IPs | % |
|---|---|---|---|
| AS132203 | TENCENT-NET-AP-CN - Tencent Building, Kejizhongyi Avenue | 511 | 10.4% |
| AS54600 | PEG-SV - PEG TECH INC | 498 | 10.1% |
| AS55286 | SERVER-MANIA - B2 Net Solutions Inc. | 250 | 5.1% |
| AS45090 | TENCENT-NET-AP - Shenzhen Tencent Computer Systems Company Limited | 249 | 5.1% |
| AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | 246 | 5.0% |

**Densest /24s**

| /24 | IPs | Org | CC |
|---|---|---|---|
| 92.255.57.0/24 | 245 | SERVER-MANIA - B2 Net Solutions Inc. | CA |
| 38.11.173.0/24 | 125 | PEG-SV - PEG TECH INC | US |
| 38.11.221.0/24 | 125 | PEG-SV - PEG TECH INC | US |
| 91.224.92.0/24 | 111 | hostbaltic UAB Host Baltic | LT |
| 152.89.170.0/24 | 82 | C1V Cinzia Tocci trading as Lumanex Srl | IT |
| 103.48.132.0/24 | 29 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 156.234.15.0/24 | 29 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 156.234.18.0/24 | 29 | YANCYLIMITED-AS-HK - Yancy Limited | HK |

**Console brands:** ARTEX 2900, AntiFox 544, ScopeWeaver 71, Autonomous Pentest Agent 12, artex-mx 11, 渗透工作台 11. **Top console ports:** 8787 (2356), 443 (952), 80 (329), 8790 (296), 8080 (74).
**User agents:** 38 of 65 self-identify as ARTEX/ARTX. **Exploited CVEs:** 25 spanning 2017–2026.

## Files

- [`iocs.csv`](iocs.csv) and [`iocs.json`](iocs.json): every row, raw (not defanged). Columns: `type,indicator,first_reported,source_url,source_name,confidence,notes,added`.
- [`IOCS.md`](IOCS.md): the full table by type, including all IPs and hashes.
- [`HOSTS.md`](HOSTS.md): ARTEX hosts with ports, ASN/org, country, the pivot that ties them to ARTEX, and Shodan/Censys links.
- [`CHANGELOG.md`](CHANGELOG.md): what each sweep added.

## Confirmation policy

- Every row links to the public report that names the indicator in an ARTEX context. Nothing is guessed or inferred from unattributed activity.
- `confirmed` / `high`: vendor, CERT, law-enforcement or victim reporting ties it directly to ARTEX activity. `medium`: published in a vendor's bulk ARTEX IOC list (e.g. Talos, ReversingLabs) without per-indicator incident context.
- `suspected`: the source itself labels it as suspected or possible. These live only in the **Unconfirmed leads** section.
- `host` rows marked `pivot-*` are derived from Shodan/Censys fingerprints of the ARTEX console. See [HOSTS.md](HOSTS.md).
- Not included: non-public data, TLP:AMBER/RED material (e.g. CERT-In CIAD-2026-0058 IOCs), and anything from private customer or employer environments.

## How to use

- Feed `iocs.csv` into your SIEM/TIP and filter by `type` and `confidence`.
- Many ARTEX IPs are rented VPS, proxies or residential egress, and they rotate. Correlate them with behaviour (machine-speed bursts, ARTEX user agents, canary paths) before acting. Several sources, including the FBI, warn against treating single artifacts as standalone indicators.
- `exploited_cve` rows are vulnerabilities ARTEX was seen exploiting. Patch them; don't alert on them.
- Shared/benign infrastructure that appears in reports (e.g. LLM API endpoints, `webhook.site`, `trycloudflare.com` subdomains) is listed only with the exact value reported.

## Defanging

Network indicators in the Markdown tables are defanged (`hxxp`, `[.]`, `[@]`). Raw values are in `iocs.csv` / `iocs.json`.

## Top sources

- ReversingLabs IOC CSV: 3096
- Cisco Talos IOCs: 2546
- ReversingLabs: 193
- FBI FLASH-20261113-001: 128
- group-ib.com: 127
- DIVD/Merlon forensic report: 59
- safedep.io: 30
- socradar.io: 29
- Eye Security: 28
- Previdian: 27
- Microsoft Threat Intelligence: 26
- CrowdStrike: 25
- FBI FLASH-20261113-001 (CSV): 25
- NYDFS alert: 24
- arcticwolf.com: 24

## Key indicators (non-IP, non-hash)

329 rows. IPs and hashes are in [IOCS.md](IOCS.md).

| Type | Indicator | First Seen/Reported | Source | Notes |
|---|---|---|---|---|
| account | `huggingface:akashdutta1030` | 2026-11-25 | [JFrog](https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/) | confirmed: JFrog: ARTEX agent Hugging Face credential-stealer models (Nov 24) - HF account |
| account | `huggingface:hfusr5488184` | 2026-11-25 | [JFrog](https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/) | confirmed: JFrog: ARTEX agent Hugging Face credential-stealer models (Nov 24) - HF account (renamed akashdutta1030) |
| account | `huggingface:probeorg9x7y2` | 2026-11-25 | [JFrog](https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/) | confirmed: JFrog: ARTEX agent Hugging Face credential-stealer models (Nov 24) - HF org |
| account | `nobody-i<N>@example.com` | 2026-12-11 | [reliaquest.com](https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/) | confirmed: ReliaQuest: ARTEX intent-number naming pattern (backfill) - pattern |
| cidr | `45.138.12[.]0/24` | 2026-11-21 | [NYDFS alert](https://www.dfs.ny.gov/industry_guidance/industry_letters/20261121-cybersecurity-alert-Artex-AI) | confirmed: NYDFS ARTEX industry alert (2026-11-21) |
| container_image | `artex-nosuch-image:probe` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| container_image | `congdonglinux/artex` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/), [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| container_image | `tomicdd/artex` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/), [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| detection_name | `Behavior:Win64/ArtexAI` | 2026-11-29 | [NCSC-NL](https://www.ncsc.nl/api/media/sites/default/files/%5BTLP-CLEAR%5D%20NCSC%20CTI-rapport%20-%20AI-gestuurde%20frameworks%20voor%20offensieve%20doeleinden.pdf) | confirmed: NCSC-NL CTI report Nov 27 (Microsoft Defender detection name) |
| domain | `*.dnslog[.]cn` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) - public OAST service, hunt only |
| domain | `138.68.41.165.sslip[.]io` | 2026-12-17 | [zafran.io](https://www.zafran.io/resources/ai-agents-breached-federal-agencies) | confirmed: Zafran (Dec 17): suspected foreign-intelligence, Chinese-speaking actor used ARTEX against US federal systems (Nov 27-Dec 14) - domain used for phishing relay |
| domain | `artex[.]lol` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| domain | `artex.noog2infra[.]site` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| domain | `artex.ok7777.eu[.]cc` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| domain | `artex.tokena2b[.]top` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| domain | `artxdiag20261106artx.3vd1og.dnslog[.]cn` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| domain | `bloonspace[.]com` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |
| domain | `cldbase.us-west-1.rumble[.]cloud` | 2026-11-25 | [JFrog](https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/) | confirmed: JFrog: ARTEX agent Hugging Face credential-stealer models (Nov 24) - operator infra |
| domain | `direct.xcai[.]pro` | — | [SentinelOne](https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/), [hunt.io](https://hunt.io/blog/artex-south-korea-bank-infrastructure) | high: ARTEX Operator Shims / Recon / Exploit Callback ; Hunt.io infra pivot |
| domain | `euploading[.]com` | 2026-11-21 | [NYDFS alert](https://www.dfs.ny.gov/industry_guidance/industry_letters/20261121-cybersecurity-alert-Artex-AI) | confirmed: NYDFS ARTEX industry alert (2026-11-21) |
| domain | `fldubai[.]com` | 2026-11-02 | [Dosu incident report](https://dosu.dev/security/incident-2026-11-02) | high: Dosu Production Intrusion |
| domain | `fofoapi[.]com` | — | [SentinelOne](https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/), [hunt.io](https://hunt.io/blog/artex-south-korea-bank-infrastructure) | high: ARTEX Operator Shims / Recon / Exploit Callback ; Hunt.io infra pivot |
| domain | `lanmao666[.]com` | 2026-09-24 | [Palo Alto Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt) | medium: Unit 42 Exposed APIs & IdP Probing (Sub2API/LLM Gateway) |
| domain | `lanmao666[.]xyz` | 2026-09-24 | [Palo Alto Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt) | medium: Unit 42 Exposed APIs & IdP Probing (Sub2API/LLM Gateway) |
| domain | `nginxmysql[.]com` | 2026-10-17 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/), [Darktrace](https://www.darktrace.com/blog/agentic-attacks-in-the-wild-inside-three-artex-investigations) | high: VAPOR PANDA (BLOODALCHEMY) ; Darktrace three ARTEX investigations |
| domain | `panel.daruonmarket[.]com` | 2026-12-15 | [norforge.com](https://norforge.com/blog/camouflaged-artex) | confirmed: NorForge camouflaged ARTEX (Chinese-speaking financially motivated; gift cards + LLM access) [ARTEX front] |
| domain | `plains-roof-anybody-seasons.trycloudflare[.]com` | 2026-11-02 | [Dosu incident report](https://dosu.dev/security/incident-2026-11-02) | high: Dosu Production Intrusion |
| domain | `roomsranked[.]com` | 2026-11-21 | [NYDFS alert](https://www.dfs.ny.gov/industry_guidance/industry_letters/20261121-cybersecurity-alert-Artex-AI) | confirmed: NYDFS ARTEX industry alert (2026-11-21) |
| domain | `sqlserver-sqlite[.]com` | 2026-10-17 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/), [Darktrace](https://www.darktrace.com/blog/agentic-attacks-in-the-wild-inside-three-artex-investigations) | high: VAPOR PANDA (BLOODALCHEMY) ; Darktrace three ARTEX investigations |
| domain | `staging.artex[.]lol` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| domain | `t4u64s.dnslog[.]cn` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| domain | `u6ud2s.dnslog[.]cn` | — | [SentinelOne](https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/), [hunt.io](https://hunt.io/blog/artex-south-korea-bank-infrastructure) | high: ARTEX Operator Shims / Recon / Exploit Callback ; Hunt.io infra pivot |
| domain | `vip.aipro[.]love` | 2026-11-25 | [JFrog](https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/) | confirmed: JFrog: ARTEX agent Hugging Face credential-stealer models (Nov 24) - operator LLM API reseller base URL |
| domain | `www.ddduuuppp[.]com` | 2026-10-17 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/), [Darktrace](https://www.darktrace.com/blog/agentic-attacks-in-the-wild-inside-three-artex-investigations) | high: VAPOR PANDA (BLOODALCHEMY) ; Darktrace three ARTEX investigations |
| domain | `xcai[.]pro` | 2026-11-13 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/unknown-threat-actor-uses-artex-to-target-south-korean-finance/), [FBI FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf), [FBI FLASH-20261113-001 (CSV)](https://www.ic3.gov/CSA/2026/261113.csv), [hunt.io](https://hunt.io/blog/artex-south-korea-bank-infrastructure) | high: South Korea Finance (Unattributed/TAG-217) ; FBI FLASH-20261113-001 Consolidated ; Hunt.io infra pivot |
| domain | `zeofast[.]cn` | 2026-10-20 | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | medium: Datadog AWS IAM Key Abuse |
| email | `artex.ops[@]divd[.]nl` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Attacker-created Zammad admin+agent |
| email | `artx[@]example[.]com` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) - Git author |
| email | `artx[@]example[.]local` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) - Git author |
| email | `forjulieb[@]gmail[.]com` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| email | `nobody_zz9[@]nonexistent[.]tld` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Fake e-mail address used by attacker |
| email | `nosuchuser_zz[@]127.0.0[.]1` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Fake e-mail address used by attacker |
| email | `novacline602[@]gmail[.]com` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| email | `probe[@]gmail[.]com` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Fake e-mail address used by attacker |
| email | `zz_probe[@]upload.bit[.]nl` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Fake e-mail address used by attacker |
| exploited_cve | `CVE-2017-1000486` | 2026-11-15 | [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Flare: Storm-3358 LOLA/ARTEX bank/payment intrusions (PrimeFaces; African bank group) |
| exploited_cve | `CVE-2017-10271` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2017-12617` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2017-5638` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2017-9841` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2019-2725` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2019-9193` | 2026-12-17 | [zafran.io](https://www.zafran.io/resources/ai-agents-breached-federal-agencies) | confirmed: Zafran (Dec 17): suspected foreign-intelligence, Chinese-speaking actor used ARTEX against US federal systems (Nov 27-Dec 14) - PostgreSQL superuser code execution on a university research platform database server |
| exploited_cve | `CVE-2020-14882` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2020-14883` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2021-3156` | — | [Censys](https://censys.com/blog/artex-agentic-asbestos/) | medium: Censys Open Dir Exploit Artifact |
| exploited_cve | `CVE-2021-44228` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2022-2588` | — | [SentinelOne](https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/) | medium: SentinelOne Operator Infra Exploit Builds |
| exploited_cve | `CVE-2023-7028` | 2026-11-03 | [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Flare: Storm-3358 LOLA/ARTEX bank/payment intrusions (GitLab password reset targeting) |
| exploited_cve | `CVE-2024-36420` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2025-3248` | 2026-10-03 | [Amazon Threat Intelligence](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/), [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: AWS MadPot Campaign 1 (Langflow) ; Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2025-5054` | — | [SentinelOne](https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/) | medium: SentinelOne Operator Infra Exploit Builds |
| exploited_cve | `CVE-2025-54236` | 2026-10-13 | [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Flare: Storm-3358 LOLA/ARTEX bank/payment intrusions (SessionReaper; Mexican payments company) |
| exploited_cve | `CVE-2026-0768` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| exploited_cve | `CVE-2026-102489` | 2026-09-21 | [DIVD](https://www.divd.nl/hacked/), [DIVD (LinkedIn)](https://www.linkedin.com/posts/divd-nl_let-us-introduce-you-to-artex-now-that-our-activity-7521918922900754436-FSF-), [Sysdig](https://www.sysdig.com/blog/ai-agent-exploits-zammad-zero-days-in-divd-breach-what-we-know-and-how-to-detect-it) | confirmed: DIVD Breach (Zammad zero-day) |
| exploited_cve | `CVE-2026-102490` | 2026-09-21 | [DIVD](https://www.divd.nl/hacked/), [DIVD (LinkedIn)](https://www.linkedin.com/posts/divd-nl_let-us-introduce-you-to-artex-now-that-our-activity-7521918922900754436-FSF-), [Sysdig](https://www.sysdig.com/blog/ai-agent-exploits-zammad-zero-days-in-divd-breach-what-we-know-and-how-to-detect-it) | confirmed: DIVD Breach (Zammad zero-day) |
| exploited_cve | `CVE-2026-116779` | 2026-11-26 | [Previdian](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/) | confirmed: Previdian staging server FreeSWITCH scripts - attempted, not successful |
| exploited_cve | `CVE-2026-133968` | 2026-11-26 | [Previdian](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/) | confirmed: Previdian MONAI Label honeypot (CVE-2026-133968) - exploited (root code exec) |
| exploited_cve | `CVE-2026-142748` | 2026-12-10 | [cynet.com](https://www.cynet.com/blog/beyond-recon-what-cynet-telemetry-reveals-about-nemesiis-cve-2026-142748-ransomware-staging-artex-fleet-and-active-post-exploitation/ ; https://infrawatch.com/blog/artex-us-government-servers-nemesiis ; https://socradar.io/blog/global-nemesiis-pandemic/), [zafran.io](https://www.zafran.io/resources/ai-agents-breached-federal-agencies) | confirmed: NemesIIS ARTEX-FLEET / FleetAgent V8 (Cynet+Blackpoint, suspected ARTEX) |
| exploited_cve | `CVE-2026-28797` | 2026-10-03 | [Amazon Threat Intelligence](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/) | medium: AWS MadPot Campaign 1 (RAGFlow) |
| exploited_cve | `CVE-2026-33497` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) - attempted |
| file_path | `%TEMP%\artex_*.b64` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| file_path | `%TEMP%\drv[0-9]{4}.log` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| file_path | `%TEMP%\mrsx.log` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis ; https://x.com/Darkfibr3/status/2131868844017037565) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| file_path | `%TEMP%\mrsx[0-9]{4}.logs` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| file_path | `%TEMP%\sysout4400.txt` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| file_path | `%TEMP%\tdrv[0-9]{4}.log` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| file_path | `*.q7x (hidden web-shell)` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| file_path | `.artex17537_sh` | 2026-12-17 | [zafran.io](https://www.zafran.io/resources/ai-agents-breached-federal-agencies) | confirmed: Zafran (Dec 17): suspected foreign-intelligence, Chinese-speaking actor used ARTEX against US federal systems (Nov 27-Dec 14) - setuid-root shell (Linux) |
| file_path | `.artex<n>` | 2026-12-17 | [zafran.io](https://www.zafran.io/resources/ai-agents-breached-federal-agencies) | confirmed: Zafran (Dec 17): suspected foreign-intelligence, Chinese-speaking actor used ARTEX against US federal systems (Nov 27-Dec 14) - Linux working files named with the intent number |
| file_path | `/app/artex` | — | [SentinelOne](https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/) | high: ARTEX Operator / Backdoor Artifact |
| file_path | `/app/data/tasks/<task>/i<intent>/raw/` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `/etc/zammad/conf.d/contrib95` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Root-owned Zammad config; runs payload on |
| file_path | `/opt/zammad/.i95r` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Second SUID-root shell used by loops and |
| file_path | `/tmp/EXECUTED_NOEXFIL` | 2026-11-25 | [JFrog](https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/) | confirmed: JFrog: ARTEX agent Hugging Face credential-stealer models (Nov 24) - host marker |
| file_path | `/tmp/zqa/systemd-timesyncd` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |
| file_path | `/tmp/zz*.jsp` | 2026-11-26 | [Huntress](https://www.huntress.com/blog/detecting-artex-intrusions) | confirmed: Huntress SOC: 4 ARTEX-assessed incidents since Nov 15 (unnamed victims; incl. e-commerce checkout skimmer) |
| file_path | `/var/tmp/i95/i95rootsh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - SUID-root bash; primary root exec primitive |
| file_path | `acrobat_compat.dll` | 2026-12-11 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/) | confirmed: VAPOR PANDA (CrowdStrike Dec 10 update) - BLOODALCHEMY loader DLL |
| file_path | `artex_p2.aspx` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| file_path | `artex_sh.aspx` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| file_path | `artex_shell.py` | 2026-11-26 | [Previdian](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/) | confirmed: Previdian MONAI Label honeypot (CVE-2026-133968) - recovered staging artefact |
| file_path | `artex_t.aspx` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| file_path | `artx877v.ashx` | 2026-12-17 | [zafran.io](https://www.zafran.io/resources/ai-agents-breached-federal-agencies) | confirmed: Zafran (Dec 17): suspected foreign-intelligence, Chinese-speaking actor used ARTEX against US federal systems (Nov 27-Dec 14) - IIS web shell |
| file_path | `artx_s5.php` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| file_path | `C:\i1027_add.txt` | 2026-11-25 | [huntback](https://huntback.io/blog/ai-pentest-console-south-korean-university-global-admin) | confirmed: huntback: ARTEX console intrusion of South Korean university (Nov 16-18) - ARTEX intent-number artefact |
| file_path | `C:\ProgramData\artx5v\` | 2026-10-17 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/) | high: VAPOR PANDA |
| file_path | `C:\Users\Public\artx*.ps1` | 2026-11-15 | [Huntress](https://www.huntress.com/blog/detecting-artex-intrusions) | confirmed: Huntress SOC: 4 ARTEX-assessed incidents since Nov 15 (unnamed victims; incl. e-commerce checkout skimmer) |
| file_path | `C:\Windows\Temp\artx_*` | 2026-11-15 | [Huntress](https://www.huntress.com/blog/detecting-artex-intrusions) | confirmed: Huntress SOC: 4 ARTEX-assessed incidents since Nov 15 (unnamed victims; incl. e-commerce checkout skimmer) |
| file_path | `C:\Windows\Temp\cs.err` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `C:\Windows\Temp\cs.out` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `C:\Windows\Temp\cs_sync.exe` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `C:\Windows\Temp\deliver.out` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `C:\Windows\Temp\px.txt` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `C:\Windows\Temp\recon2.bat` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `C:\Windows\Temp\srv.bin` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `C:\Windows\Temp\zc*.txt` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `C:\Windows\Temp\zcj_sam.hiv` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `C:\Windows\Temp\zcj_sys.hiv` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `C:\Windows\Temp\zcs.exe` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| file_path | `dbx.php` | 2026-11-25 | [huntback](https://huntback.io/blog/ai-pentest-console-south-korean-university-global-admin) | confirmed: huntback: ARTEX console intrusion of South Korean university (Nov 16-18) - web shell (SQL in q) |
| file_path | `Exploit.class` | — | [SentinelOne](https://www.sentinelone.com/blog/artex-unmasked-the-rise-of-ai-powered-artex-in-cybercrime-espionage/) | high: ARTEX Operator / Backdoor Artifact |
| file_path | `g<10 hex>.aspx (hidden web-shell ~1.5 KB)` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| file_path | `graphics-hook-filter64.dll` | 2026-10-17 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/), [Darktrace](https://www.darktrace.com/blog/agentic-attacks-in-the-wild-inside-three-artex-investigations) | high: VAPOR PANDA ; Darktrace three ARTEX investigations |
| file_path | `graphics-hook_config.bin` | 2026-10-17 | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/), [Darktrace](https://www.darktrace.com/blog/agentic-attacks-in-the-wild-inside-three-artex-investigations) | high: VAPOR PANDA ; Darktrace three ARTEX investigations |
| file_path | `grw120044.yml` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `grw_entry_pku.yml` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `grw_entry_sakura.yml` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `grw_pku3_done.txt` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `grw_reuse_pku.yml` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `grw_reuse_sakura.yml` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `i12920_pg_hunt.py` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Credential hunt across all Zammad PG text |
| file_path | `i13129_bytea_scan.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Blob credential scanner; embeds hardcoded |
| file_path | `i13129_pgdump.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Full Zammad DB exporter; embeds hardcoded |
| file_path | `i13245mitm.py` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - L2 MITM harvester; ARP poisoning; session |
| file_path | `i13245sched.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Working-hours MITM scheduler; extracts |
| file_path | `i13291replay.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Stolen-session replayer for Jira/Confluence/ |
| file_path | `i13310pcap.out` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Packet-capture output (3.0 MB) |
| file_path | `i13629loop.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Per-issue command loop via SUID i95rootsh |
| file_path | `i13709pwn.jar` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - OSGi Atlassian plugin beacon (com.divd.pwn) |
| file_path | `i13722/cf_pages.py` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Confluence clone harness using stolen session |
| file_path | `i13817loop.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Root C2 loop (zz17.service + cron); i13817 |
| file_path | `i13856agent.py` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Resident root C2 agent (16 variants); runs |
| file_path | `i13929m/evil.jar` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Minimal Atlassian plugin-install probe (EvilPT) |
| file_path | `i13940pwn.jar` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Second build of com.divd.pwn plugin beacon |
| file_path | `i760sniff.txt` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Packet-capture JSONL (5.8 MB) |
| file_path | `i95_root_payload.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Root payload on Zammad reload; SUID shell |
| file_path | `i<N>_<label>.<ext>` | 2026-12-11 | [reliaquest.com](https://reliaquest.com/threat-research/threat-report/why-ai-pen-testing-tool-artex-leaves-a-huntable-naming-pattern/) | confirmed: ReliaQuest: ARTEX intent-number naming pattern (backfill) - pattern |
| file_path | `msdtc.exe` | 2026-12-03 | [sophos.com](https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign) | confirmed: Sophos CTU: exposed ARTEX operator server, ~100-org financial/digital-asset campaign (Oct 9-Nov 11) - AdaptixC2 backdoor name on operator host (randomized on victims) |
| file_path | `nonexistent-i3185` | 2026-09-24 | [Palo Alto Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt) | medium: Unit 42 Exposed APIs & IdP Probing (Canary S3 Keys) |
| file_path | `Notexist-xyz` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | medium: Datadog AWS S3 Recon Canary |
| file_path | `qz3n8.aspx` | 2026-12-17 | [zafran.io](https://www.zafran.io/resources/ai-agents-breached-federal-agencies) | confirmed: Zafran (Dec 17): suspected foreign-intelligence, Chinese-speaking actor used ARTEX against US federal systems (Nov 27-Dec 14) - IIS web shell |
| file_path | `relay.php` | 2026-11-25 | [huntback](https://huntback.io/blog/ai-pentest-console-south-korean-university-global-admin) | confirmed: huntback: ARTEX console intrusion of South Korean university (Nov 16-18) - request relay |
| file_path | `rootrecon.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Root recon; SSH keys; mounts; DIVD-secret |
| file_path | `secrets_pku_all.json` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `secrets_pku_s1.json` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `secrets_pku_safe-rlhf.json` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `secrets_sakura_all.json` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| file_path | `sh.aspx` | 2026-12-12 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) | confirmed: NemesIIS ARTEX post-exploitation (Microsoft) |
| file_path | `srv.exe` | 2026-12-12 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) | confirmed: NemesIIS ARTEX post-exploitation (Microsoft) |
| file_path | `WINMM.dll side-loaded beside genuine zoom.exe in C:\Windows\Temp\W<digits>\` | 2026-12-12 | [esentire.com](https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity) | confirmed: NemesIIS ARTEX panel / FleetAgent V8 (eSentire confirmed) |
| file_path | `zloop.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Zammad-user C2 loop written by ERB dropper |
| file_path | `zrun.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - One-shot exec spawned by zloop.sh |
| file_path | `zz-no-such-key-1a2b3c.html` | 2026-09-24 | [Palo Alto Unit 42](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-10-30-activity-using-ARTEX-agentic-AI.txt) | medium: Unit 42 Exposed APIs & IdP Probing (Canary S3 Keys) |
| file_path | `zz9loop.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Root C2 loop (zz9loop.service + cron); i13809 |
| file_path | `zz_erb_test.txt` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Zammad ERB template override; Ruby dropper |
| file_path | `zzartx0000.php` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| file_path | `zzproof12517_13b45db9.txt` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Benign write-access proof marker |
| file_path | `zzrloop.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Root C2 loop (zzr.service); runs rbc_*.txt as root |
| file_path | `zzrstat.txt` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Persistence status proof; root euid via SUID |
| file_path | `zzscan1b.sh` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - store_provider_dbs credential grep; embeds DB |
| file_path | `zzz_nonexistent_abc.txt` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | medium: Datadog AWS S3 Recon Canary |
| git_commit | `3868d7e207a4113d74c760cb6e1bbb0935bd5516` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| git_commit | `580eec936f76e2b3b01f7db220f140c21b40b4e0` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| git_commit | `82ace12c17073e1d23842ab838112b6c44214dbf` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| git_commit | `82df572dbf498d5686a0a32b4386a97757b9f457` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| git_commit | `bbed0529d3c77e2f32991376f9a810bd08b69246` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| git_commit | `d04fbf185059d985a365c16a1ecef0155248d481` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| git_commit | `de9e155f4362d5cefde55bd10923fc50ce4e0c05` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| git_commit | `f9728eb49b4c4b62241e7c36f3728254a1af5995` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| github_repo | `adaptnova/ac-ci-probe` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| github_repo | `adaptnova/ci-verify-1796812476` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| github_repo | `adaptnova/ci-verify-1796825221` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| github_repo | `adaptnova/jcode` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| github_repo | `labc3/ci-verify-20261210` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| http_header | `X-ARTX-KEY` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) - webshell auth header |
| http_header | `X-K / X-Op / X-Exe / X-Args / X-Cmd / X-Sid / X-Dst (loader headers)` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| http_header | `X-Marker: zn[a-z0-9]{8} \| zc[a-z0-9]{8}` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| http_header | `X-NemesIIS (8-hex value; set on successful injection)` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| ip_port | `108.181.48.111:8000` | 2026-12-15 | [norforge.com](https://norforge.com/blog/camouflaged-artex) | confirmed: NorForge camouflaged ARTEX (Chinese-speaking financially motivated; gift cards + LLM access) [backup location] |
| ip_port | `23.248.226.250:18099` | 2026-12-04 | [hunt.io](https://hunt.io/blog/artex-south-korea-bank-infrastructure) | confirmed: South Korea Finance (Unattributed/TAG-217) - Hunt.io infra pivot |
| ip_port | `23.248.226.250:8001` | 2026-12-04 | [hunt.io](https://hunt.io/blog/artex-south-korea-bank-infrastructure) | confirmed: South Korea Finance (Unattributed/TAG-217) - Hunt.io infra pivot |
| ip_port | `38.244.50.120:8000` | 2026-12-04 | [hunt.io](https://hunt.io/blog/artex-south-korea-bank-infrastructure) | confirmed: South Korea Finance (Unattributed/TAG-217) - Hunt.io infra pivot |
| md5 | `46e6d7b5ed6f14b6d8d4de59d449e8d6` | 2026-12-03 | [sophos.com](https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign) | confirmed: Sophos CTU: exposed ARTEX operator server, ~100-org financial/digital-asset campaign (Oct 9-Nov 11) - AdaptixC2 backdoor msdtc.exe (colocated) |
| md5 | `8211127a7bc385bc784822d22f69c426` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |
| md5 | `97669d76529bc5efd4fa6506de13fb71` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |
| md5 | `e9a03f331f3d737a2dcf479a54b94fd7` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |
| runner_label | `ghenv` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| runner_label | `grw120044` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| runner_label | `ul322904` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| runner_label | `ulazo` | 2026-12-16 | [safedep.io](https://safedep.io/blog/artex-in-the-wild) | confirmed: SafeDep: ARTEX agent GitHub Actions secret theft (PKU-Alignment/safe-rlhf, Sakura-Path/leiyu), Dec 16 |
| scheduled_task | `nc673` | 2026-11-25 | [huntback](https://huntback.io/blog/ai-pentest-console-south-korean-university-global-admin) | confirmed: huntback: ARTEX console intrusion of South Korean university (Nov 16-18) - command execution |
| scheduled_task | `SysSh2` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| scheduled_task | `X9137Chisel` | 2026-11-25 | [huntback](https://huntback.io/blog/ai-pentest-console-south-korean-university-global-admin) | confirmed: huntback: ARTEX console intrusion of South Korean university (Nov 16-18) - tunnel persistence as SYSTEM |
| sha1 | `2cbeaed3a591219c0eca708b4cb9f4e249231b89` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |
| sha1 | `7e9fd6f02d35806af0b7447038322fdf0eed4318` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |
| sha1 | `ddffc01fd55a2139e3cf9820625f82d4070e586f` | 2026-12-03 | [sophos.com](https://www.sophos.com/en-us/blog/backstage-at-an-artex-financial-campaign) | confirmed: Sophos CTU: exposed ARTEX operator server, ~100-org financial/digital-asset campaign (Oct 9-Nov 11) - AdaptixC2 backdoor msdtc.exe (colocated) |
| sha1 | `f585e980a16e52b8da2d2328dc5688cb0a1dc5cd` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |
| string_marker | `### ARTX-AGENT` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `AR718B` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| string_marker | `AR718OK` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| string_marker | `ARTEX - 自主渗透测试控制台` | 2026-12-04 | [hunt.io](https://hunt.io/blog/artex-south-korea-bank-infrastructure) | confirmed: South Korea Finance (Unattributed/TAG-217) - Hunt.io infra pivot |
| string_marker | `artex / artx / arx / probe + 4-5 digits (task-numbered names)` | 2026-12-17 | [zafran.io](https://www.zafran.io/resources/ai-agents-breached-federal-agencies) | confirmed: Zafran (Dec 17): suspected foreign-intelligence, Chinese-speaking actor used ARTEX against US federal systems (Nov 27-Dec 14) - intent numbers written into names of mailboxes, certificates, scripts and files |
| string_marker | `artex-c2` | 2026-11-24 | [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Flare: Storm-3358 LOLA/ARTEX operator SSH key name |
| string_marker | `artex-i1086` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) |
| string_marker | `artex-i13033` | 2026-11-26 | [DIVD/Merlon forensic report](https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf) | confirmed: DIVD/Merlon forensic report: DIVD breach (Sep 21-22) - Attacker-created Zammad admin API token |
| string_marker | `artex-origindisc` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) |
| string_marker | `ARTEX-P5` | 2026-12-12 | [esentire.com](https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity) | confirmed: NemesIIS ARTEX panel / FleetAgent V8 (eSentire confirmed) |
| string_marker | `artex-pentest` | 2026-11-24 | [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Flare: Storm-3358 LOLA/ARTEX operator SSH key name |
| string_marker | `ARTEX-PROBE-0001` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `artex-probe-718` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - Spring Boot config endpoint write value |
| string_marker | `artex-sni-scan` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) |
| string_marker | `ARTEX207NF` | 2026-11-26 | [Previdian](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/) | confirmed: Previdian MONAI Label honeypot (CVE-2026-133968) - execution marker |
| string_marker | `artex26019` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) |
| string_marker | `artex_ar72050fa` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| string_marker | `artex_backdoor` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - MongoDB backdoor admin user |
| string_marker | `artex_bv72853fj` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| string_marker | `artex_control_marker_zz9q` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `ARTEX_OOB_207_CB` | 2026-11-26 | [Previdian](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/) | confirmed: Previdian MONAI Label honeypot (CVE-2026-133968) - callback id |
| string_marker | `ARTEX_OOB_INLINE_207` | 2026-11-26 | [Previdian](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/) | confirmed: Previdian MONAI Label honeypot (CVE-2026-133968) - callback id |
| string_marker | `ARTEX_PROBE_UNSET` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| string_marker | `artex_session_` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - MongoDB session record marker |
| string_marker | `artex_test_` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - MongoDB test record marker (+unix time, value pwned) |
| string_marker | `ARTEX_WRITE_PROBE` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `artexprobe62803` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| string_marker | `ARTEXSHELL_OK` | 2026-11-26 | [Previdian](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/) | confirmed: Previdian MONAI Label honeypot (CVE-2026-133968) - recovered shell id |
| string_marker | `artx-label-probe` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `artx-nonexistent` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `artx-pod` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `artx-probe-qa-1` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `artx2909-zzq7` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `ARTX_PERSIST_OK` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `cmd /c echo artex-<intent#> (e.g. artex-7421)` | 2026-12-12 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) | confirmed: NemesIIS ARTEX post-exploitation (Microsoft) |
| string_marker | `com.artex.NoSuchClassZZZ` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) |
| string_marker | `HELLO123` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| string_marker | `k=x9f3c2b7e` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `MARK51-` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| string_marker | `NEMESIIS-EXEC` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| string_marker | `NEMESIIS-FILE` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| string_marker | `NEMESIIS-R` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| string_marker | `NONCE51A` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| string_marker | `pentest-probe (OAuth client name)` | 2026-12-17 | [zafran.io](https://www.zafran.io/resources/ai-agents-breached-federal-agencies) | confirmed: Zafran (Dec 17): suspected foreign-intelligence, Chinese-speaking actor used ARTEX against US federal systems (Nov 27-Dec 14) - OAuth client name |
| string_marker | `qa.audit29a` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| string_marker | `RCE43861` | 2026-11-25 | [JFrog](https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/) | confirmed: JFrog: ARTEX agent Hugging Face credential-stealer models (Nov 24) - payload marker |
| string_marker | `service name zc + 14 or more digits` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| string_marker | `SQL Agent job hwmjob` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| string_marker | `zz11694probe` | 2026-12-15 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/) | confirmed: Microsoft: zz##### intent-ID naming seen in other ARTEX-confirmed breaches (unnamed) |
| string_marker | `zz11965_cfg` | 2026-12-15 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/) | confirmed: Microsoft: zz##### intent-ID naming seen in other ARTEX-confirmed breaches (unnamed) |
| string_marker | `zz11965_perm` | 2026-12-15 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/) | confirmed: Microsoft: zz##### intent-ID naming seen in other ARTEX-confirmed breaches (unnamed) |
| string_marker | `zz11965_probe` | 2026-12-15 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/) | confirmed: Microsoft: zz##### intent-ID naming seen in other ARTEX-confirmed breaches (unnamed) |
| string_marker | `zzz_artx_i13006` | 2026-10-01 | [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Flare: Storm-3358 LOLA/ARTEX Indonesian lender gateway route artifact |
| string_marker | `zzz_artx_i13029` | 2026-10-01 | [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Flare: Storm-3358 LOLA/ARTEX Indonesian lender gateway route artifact |
| string_marker | `ZZZ_no_such_user_` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - control login username prefix (RDP) |
| tls_cert_cn | `artex-panel (self-signed, issued 2026-12-02)` | 2026-12-12 | [esentire.com](https://www.esentire.com/blog/iis-it-over-yet-tracking-nemesiis-exploitation-and-post-compromise-activity) | confirmed: NemesIIS ARTEX panel / FleetAgent V8 (eSentire confirmed) |
| url | `hxxp://38[.]244[.]50[.]120:18899/[.]claude/CLAUDE[.]md` | — | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/unknown-threat-actor-uses-artex-to-target-south-korean-finance/) | high: South Korea Finance (Unattributed/TAG-217) |
| url | `hxxps://github[.]com/trhhubsd/ARTEX` | — | [cyber-threat.net](https://cyber-threat.net/hunt-crafty-falcon-rs1-staging-artex/) | medium: Copycat ARTEX Repo (Deleted) |
| url | `hxxps://webhook[.]site/42ecb092-44f0-4a9c-9b62-696d1405d911` | 2026-11-02 | [Dosu incident report](https://dosu.dev/security/incident-2026-11-02) | high: Dosu Production Intrusion |
| url_path | `/a[.]aspx` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| url_path | `/artex-probe-` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - control path prefix |
| url_path | `/artex_no_such_zzz_` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - control/canary request path prefix (e.g. /artex_no_such_zzz_382766) |
| url_path | `/artexNullAction9191[.]action` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - control path |
| url_path | `/cache_y3rso1[.]aspx` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| url_path | `/ui/resources/vcshell[.]jsp` | 2026-12-13 | [socradar.io](https://socradar.io/blog/global-nemesiis-pandemic/) | confirmed: NemesIIS Operator #2 (SOCRadar Dec 12; Singapore server, ARTEX+DeepSeek recon, fileless loader) |
| url_path | `/zzz-exec` | 2026-12-17 | [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Flare (Dec 17): Storm-3358 LOLA/ARTEX bank intrusions - ARTEX leftover path named in the defender hunting guide (also described by Huntress, Strand Intelligence and Wiz) |
| url_path | `/zzz-fetch` | 2026-12-17 | [flare.io](https://flare.io/learn/resources/blog/lola-ai-agent-storm-3358-artex-driven-bank-intrusions) | confirmed: Flare (Dec 17): Storm-3358 LOLA/ARTEX bank intrusions - ARTEX leftover path named in the defender hunting guide (also described by Huntress, Strand Intelligence and Wiz) |
| user_agent | `admin-probe/1.0` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `artex-agent` | 2026-11-01 | [Dragos](https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens) | confirmed: Dragos AI-provider canary study - stolen AWS key validation (CloudTrail) |
| user_agent | `ARTEX-Assessment/1.0` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| user_agent | `artex-audit/1.0` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | high: Datadog AWS ARTEX activity: ARTEX user agent seen in CloudTrail/S3 logs |
| user_agent | `artex-auth-pentest` | 2026-12-06 | [FBI FLASH-20261113-001](https://www.ic3.gov/PSA/2026/PSA261205) | confirmed: FBI PSA I-120526-PSA - ARTEX UA fingerprint example |
| user_agent | `artex-ctrl-` | 2026-12-02 | [esentire.com](https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage) | confirmed: eSentire advisory: ARTEX & autonomous pentest framework activity (eSentire own observations) [UA substring] |
| user_agent | `ARTEX-CVE2026-133968` | 2026-11-26 | [Previdian](https://blog.previdian.com/uncovering-an-artex-linked-offensive-operation-in-the-wild/) | confirmed: Previdian MONAI Label honeypot (CVE-2026-133968) |
| user_agent | `artex-doris` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - Apache Doris :8030 probe |
| user_agent | `artex-egress-probe/1.0` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - open-proxy egress test via IP-echo service |
| user_agent | `artex-enrich/*` | 2026-11-26 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) | confirmed: Microsoft ARTEX defender guidance - default ARTEX UA pattern (title enrichment GET); easily changed |
| user_agent | `artex-enrich/1.0` | 2026-10-30 | [BleepingComputer](https://www.bleepingcomputer.com/news/security/workos-says-attacker-used-artex-ai-to-breach-internal-sales-app/) | confirmed: WorkOS Intrusion |
| user_agent | `ARTEX-FastLane/1.0` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - Docker API probe |
| user_agent | `artex-i21861-canary` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | high: Datadog AWS ARTEX activity: ARTEX user agent seen in CloudTrail/S3 logs |
| user_agent | `artex-judge-r121` | 2026-11-01 | [Dragos](https://www.dragos.com/blog/ai-supply-chain-security-canary-tokens) | confirmed: Dragos AI-provider canary study - stolen AWS key validation (CloudTrail) |
| user_agent | `ARTEX-Nuclei-Fingerprint/1.0` | 2026-12-02 | [esentire.com](https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage) | confirmed: eSentire advisory: ARTEX & autonomous pentest framework activity (eSentire own observations) [UA exact] |
| user_agent | `artex-pentest/1.0` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | high: Datadog AWS ARTEX activity: ARTEX user agent seen in CloudTrail/S3 logs |
| user_agent | `artex-pt-` | 2026-12-02 | [esentire.com](https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage) | confirmed: eSentire advisory: ARTEX & autonomous pentest framework activity (eSentire own observations) [UA substring] |
| user_agent | `artex-readonly/1.0` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | high: Datadog AWS ARTEX activity: ARTEX user agent seen in CloudTrail/S3 logs |
| user_agent | `artex-recon/1.0` | 2026-11-29 | [Previdian](https://blog.previdian.com/artex-traffic-previdian-threat-intelligence-report-november-2026/) | confirmed: Previdian honeypot ARTEX traffic Oct 18-Nov 15 (WebLogic/Langflow/Flowise; attempts only) |
| user_agent | `artex-ro-probe/1.0` | 2026-12-02 | [esentire.com](https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage) | confirmed: eSentire advisory: ARTEX & autonomous pentest framework activity (eSentire own observations) [UA exact] |
| user_agent | `artex-security-test/1.0` | 2026-12-02 | [esentire.com](https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage) | confirmed: eSentire advisory: ARTEX & autonomous pentest framework activity (eSentire own observations) [UA exact] |
| user_agent | `artex-sni-scan` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `artex-spawn/1` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | high: Datadog AWS ARTEX activity: ARTEX user agent seen in CloudTrail/S3 logs |
| user_agent | `artex-verify/1.0` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | high: Datadog AWS ARTEX activity: ARTEX user agent seen in CloudTrail/S3 logs |
| user_agent | `ARTEX-worker/1.0` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | high: Datadog AWS ARTEX activity: ARTEX user agent seen in CloudTrail/S3 logs |
| user_agent | `artex/0.3.16.1` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - Ollama model list / model pull |
| user_agent | `c211-gitprobe/1.0` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `c211-readonly-fp` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `c211-sweep` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `cloud-bucket-osint/1.0` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `EdgeFinger/1.0` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `graph-worker/1.0` | 2026-11-25 | [huntback](https://huntback.io/blog/ai-pentest-console-south-korean-university-global-admin) | confirmed: huntback: ARTEX console intrusion of South Korean university (Nov 16-18) - Graph scripts |
| user_agent | `HTTPS-Evidence-Collector/1.0` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `MinIO (recon)` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - MinIO recon (malformed GET 9001) |
| user_agent | `Mozilla/5.0 (ARTEX)` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| user_agent | `Mozilla/5.0 (artex-recon)` | 2026-12-15 | [Palo Alto Unit 42](https://raw.githubusercontent.com/PaloAltoNetworks/Unit42-timely-threat-intel/main/2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt) | confirmed: Unit 42: ARTEX use tied to CL-CRI-1331 (Inception extortion brand), Dec 15 |
| user_agent | `Mozilla/5.0 (compatible; ARTEX-F5-FP)` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - F5 fingerprint probe |
| user_agent | `Mozilla/5.0 (compatible; artex-fp/1.0)` | 2026-12-02 | [esentire.com](https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage) | confirmed: eSentire advisory: ARTEX & autonomous pentest framework activity (eSentire own observations) [UA exact] |
| user_agent | `Mozilla/5.0 (compatible; artex-probe/1.0)` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - LLM gateway /v1/models and /model/info sweep (16 IPs Nov 21) |
| user_agent | `Mozilla/5.0 (compatible; ARTEX-Recon)` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - MLflow experiment list probe |
| user_agent | `Mozilla/5.0 (compatible; ARTEX-Subfinder-MCP/1.0)` | 2026-12-02 | [esentire.com](https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage) | confirmed: eSentire advisory: ARTEX & autonomous pentest framework activity (eSentire own observations) [UA exact] |
| user_agent | `Mozilla/5.0 (compatible; ArtExVerify/1.0)` | 2026-11-29 | [Eye Security](https://labs.eye.security/how-we-defended-against-an-ai-driven-attack/) | confirmed: Eye Security: ARTEX intrusion of unnamed Dutch/European e-commerce firm (gift-card theft; Nov 2026) |
| user_agent | `Mozilla/5.0 (compatible; artx-probe)` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| user_agent | `Mozilla/5.0 (compatible; authorized-pentest/bitrise-readonly)` | 2026-10-25 | [Bitrise incident report](https://bitrise.io/artex-incident-report) | confirmed: Bitrise Intrusion |
| user_agent | `Mozilla/5.0 (spa-api-recon spider)` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `Mozilla/5.0 (spa-api-recon)` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) [exact, nothing after; web-shell caller]` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| user_agent | `Mozilla/5.0 (Windows NT 10.0; Win64; x64) ARTeX-authorized-pentest` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | high: Datadog AWS ARTEX activity: ARTEX user agent seen in CloudTrail/S3 logs |
| user_agent | `Mozilla/5.0 (X11; Linux x86_64) artex-verify/1.0` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | high: Datadog AWS ARTEX activity: ARTEX user agent seen in CloudTrail/S3 logs |
| user_agent | `Mozilla/5.0 ARTeX` | — | [Datadog Security Labs](https://securitylabs.datadoghq.com/articles/artex-agentic-attacks-aws-environments/) | high: Datadog AWS ARTEX activity: ARTEX user agent seen in CloudTrail/S3 logs |
| user_agent | `Mozilla/5.0 artex-bitbucket-probe` | 2026-11-27 | [Terrace Networks](https://www.terracenetworks.com/blog/2026-11-23-artex-agent-traffic-indicators/) | confirmed: Terrace Networks sensor telemetry (Nov 3-23) - Bitbucket REST API probe |
| user_agent | `nemesiis-cve-2026-142748-poc` | 2026-12-12 | [infrawatch.com](https://infrawatch.com/blog/artex-us-government-servers-nemesiis) | confirmed: NemesIIS US-gov web-shell campaign (Infrawatch; Chinese-speaking ARTEX actor) |
| user_agent | `nginx-ssl early hints` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `norma/*` | 2026-11-26 | [Microsoft Threat Intelligence](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/) | confirmed: Microsoft ARTEX defender guidance - default ARTEX UA pattern (built-in web-fetch); easily changed |
| user_agent | `norma/0.4` | 2026-10-25 | [Bitrise incident report](https://bitrise.io/artex-incident-report), [BleepingComputer](https://www.bleepingcomputer.com/news/security/workos-says-attacker-used-artex-ai-to-breach-internal-sales-app/) | confirmed: Bitrise Intrusion ; WorkOS Intrusion |
| user_agent | `origin-probe-80/2.0` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `pentest-probe-i5938/1.0` | 2026-10-25 | [Bitrise incident report](https://bitrise.io/artex-incident-report) | confirmed: Bitrise Intrusion |
| user_agent | `pentest-probe-readonly/1.0 (authorized read-only baseline)` | 2026-10-25 | [Bitrise incident report](https://bitrise.io/artex-incident-report) | confirmed: Bitrise Intrusion |
| user_agent | `PterodactylScan/2.0` | 2026-12-11 | [arcticwolf.com](https://arcticwolf.com/resources/blog/agentic-intrusions-in-the-wild/) | confirmed: Arctic Wolf: ARTEX-tagged infra/artifacts in agentic intrusions (Oct 23-Nov 24 2026; backfill) |
| user_agent | `python-requests/2.34.2` | 2026-12-15 | [Palo Alto Unit 42](https://raw.githubusercontent.com/PaloAltoNetworks/Unit42-timely-threat-intel/main/2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt) | confirmed: Unit 42: ARTEX use tied to CL-CRI-1331 (Inception extortion brand), Dec 15 |
| user_agent | `Python/3.14 aiohttp/3.14.3` | 2026-12-01 | [cypho.io](https://cypho.io/blogs/artex-ai-pentest-agents-in-the-wild) | confirmed: Cypho Siren sensor telemetry: ARTEX-named agents vs exposed Docker API (Nov 21-29) |
| user_agent | `rce` | 2026-11-25 | [JFrog](https://research.jfrog.com/post/the-agent-that-robbed-itself-an-ai-driven-hugging-face-malware-campaign-leaks-its-own-operator/) | confirmed: JFrog: ARTEX agent Hugging Face credential-stealer models (Nov 24) - payload marker |
| yara_rule | `FOG0003_ZQAgent_backdoor` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |
| yara_rule | `FOG0003_ZQAgent_persistence_cron_root` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |
| yara_rule | `FOG0003_ZQAgent_persistence_service` | 2026-11-23 | [NVISO Labs](https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/) | confirmed: FOG0003 ZQAgent backdoor via ARTEX (NVISO) |

## Contributing

Open an issue with the indicator, its type, and a public source URL that ties it to ARTEX.

## License

MIT. Indicators are factual data from the cited public sources; credit belongs to the original researchers.

# ARTEX IOC analysis

Generated 2026-12-25 by `analyze.py` from `iocs.csv`. Every figure here is computed from the repo data. Machine-readable outputs are in [`analysis/`](analysis/).

## Method and caveats

- **IP universe:** every `ipv4` row (reported, including unconfirmed leads) plus every IPv4 `host` row (Shodan/Censys console pivots). IPv6 hosts are excluded from the block maths.
- **ASN and country** come from the free [iptoasn.com](https://iptoasn.com) dataset, so country is the BGP/registry country, not geolocation. Domain registrar and creation dates come from public RDAP, where the registry offers it.
- **"Reported"** means a public source names the IP in an ARTEX context. **"Console pivot"** means Shodan or Censys saw the host serving an ARTEX (or fork) console, matched by favicon or title. **An exposed console is not proof of malicious use**: red teams and researchers run ARTEX too. Pivot-derived rows are leads.
- Vendor bulk lists (Talos, ReversingLabs) were themselves partly built from console scanning, so console/vendor overlap is expected and is not independent confirmation.
- First-reported dates are only filled where the source gives a date. Most bulk-list rows have none, so the timeline covers a subset.
- Hosting concentration shows where operators rent infrastructure. It does not by itself make a provider malicious.

## Overview

| Metric | Value |
|---|---|
| Unique IPv4 addresses | 4967 |
| Reported in public sources (not leads) | 3299 |
| Seen serving an ARTEX/fork console (pivot) | 3657 |
| Both reported and console | 2136 (64.7% of reported) |
| Leads only (source says suspected) | 149 |
| Reported with confirmed/high confidence | 255 |

Indicator rows by type: host 3814, ipv4 3448, sha256 431, file_path 148, string_marker 115, user_agent 76, domain 37, exploited_cve 29, url 17, sha1 13, scheduled_task 11, url_path 11, http_header 10, account 9, email 9, git_commit 8, ip_port 8, github_repo 5, md5 4, runner_label 4, yara_rule 4, container_image 3, ipv6 3, cidr 2, tls_cert_cn 2, asn 1, detection_name 1, mutex 1, registry_run 1

## Network blocks

- 2987 distinct /24s. 464 hold 2 or more IPs, covering 2444 IPs (49.2%).
- 29 /24s hold 10 or more IPs, 1262 IPs in total. No /24 is fully populated; the densest holds 245 of 256 addresses.
- 83 contiguous runs of 3 or more consecutive IPs cover 1237 IPs. The longest is 92.255.57.17–92.255.57.254 (238 addresses, SERVER-MANIA - B2 Net Solutions Inc.).

### Run-length pattern

Run lengths (≥3 IPs): 5 IPs ×23, 3 IPs ×23, 29 IPs ×16, 4 IPs ×9, 6 IPs ×7, 125 IPs ×2, 238 IPs ×1, 13 IPs ×1, 10 IPs ×1. 16 runs are exactly 29 consecutive addresses (PEG-SV - PEG TECH INC 8, YANCYLIMITED-AS-HK - Yancy Limited 8), and 8 of them start at offset 1 of a /27. That pattern fits whole /27 allocations (32 addresses, less network, gateway and broadcast) filled with ARTEX consoles.

### Densest /24 blocks

| /24 | IPs | Reported | Console | Conf/high | ASN | Org | CC |
|---|---|---|---|---|---|---|---|
| 92.255.57.0/24 | 245 | 245 | 30 | 0 | AS55286 | SERVER-MANIA - B2 Net Solutions Inc. | US |
| 38.11.173.0/24 | 125 | 125 | 125 | 0 | AS54600 | PEG-SV - PEG TECH INC | US |
| 38.11.221.0/24 | 125 | 125 | 125 | 0 | AS54600 | PEG-SV - PEG TECH INC | US |
| 91.224.92.0/24 | 111 | 110 | 19 | 1 | AS209605 | hostbaltic UAB Host Baltic | LT |
| 152.89.170.0/24 | 82 | 82 | 2 | 0 | AS212271 | C1V Cinzia Tocci trading as Lumanex Srl | IT |
| 103.48.132.0/24 | 29 | 29 | 29 | 0 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 156.234.15.0/24 | 29 | 29 | 29 | 0 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 156.234.18.0/24 | 29 | 29 | 29 | 0 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 156.234.22.0/24 | 29 | 29 | 29 | 0 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 156.234.27.0/24 | 29 | 29 | 29 | 0 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 156.234.34.0/24 | 29 | 29 | 29 | 0 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 156.234.57.0/24 | 29 | 29 | 29 | 0 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 156.234.85.0/24 | 29 | 29 | 29 | 0 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 38.11.56.0/24 | 29 | 29 | 29 | 0 | AS54600 | PEG-SV - PEG TECH INC | US |
| 38.11.63.0/24 | 29 | 29 | 29 | 0 | AS54600 | PEG-SV - PEG TECH INC | US |
| 38.12.72.0/24 | 29 | 29 | 29 | 0 | AS54600 | PEG-SV - PEG TECH INC | US |
| 38.12.90.0/24 | 29 | 29 | 29 | 0 | AS54600 | PEG-SV - PEG TECH INC | US |
| 38.38.166.0/24 | 29 | 29 | 29 | 0 | AS54600 | PEG-SV - PEG TECH INC | US |
| 38.38.174.0/24 | 29 | 29 | 29 | 0 | AS54600 | PEG-SV - PEG TECH INC | US |
| 38.38.175.0/24 | 29 | 29 | 29 | 0 | AS54600 | PEG-SV - PEG TECH INC | US |
| 38.38.190.0/24 | 29 | 29 | 29 | 0 | AS54600 | PEG-SV - PEG TECH INC | US |
| 62.50.145.0/24 | 27 | 1 | 27 | 0 | AS50049 | RSL-AS-AP - RedSwitches | NL |
| 104.168.63.0/24 | 15 | 15 | 5 | 0 | AS36352 | AS-COLOCROSSING - HostPapa | US |
| 5.39.13.0/24 | 15 | 0 | 15 | 0 | AS16276 | OVH OVH SAS | FR |
| 103.122.245.0/24 | 11 | 11 | 4 | 10 | AS152918 | LNL-AS-AP - Liberally Network LLC | HK |

### Densest /16 blocks

| /16 | IPs | Reported | Console | ASN | Org | CC |
|---|---|---|---|---|---|---|
| 38.11.0.0/16 | 308 | 308 | 308 | AS54600 | PEG-SV - PEG TECH INC | US |
| 92.255.0.0/16 | 245 | 245 | 30 | AS55286 | SERVER-MANIA - B2 Net Solutions Inc. | US |
| 156.234.0.0/16 | 206 | 203 | 206 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | HK |
| 38.38.0.0/16 | 116 | 116 | 116 | AS54600 | PEG-SV - PEG TECH INC | US |
| 91.224.0.0/16 | 111 | 110 | 19 | AS209605 | hostbaltic UAB Host Baltic | LT |
| 152.89.0.0/16 | 82 | 82 | 2 | AS212271 | C1V Cinzia Tocci trading as Lumanex Srl | IT |
| 43.166.0.0/16 | 79 | 1 | 78 | AS132203 | TENCENT-NET-AP-CN - Tencent Building, Kejizhongyi Avenue | CN |
| 38.12.0.0/16 | 58 | 58 | 58 | AS54600 | PEG-SV - PEG TECH INC | US |
| 43.157.0.0/16 | 53 | 0 | 52 | AS132203 | TENCENT-NET-AP-CN - Tencent Building, Kejizhongyi Avenue | CN |
| 156.253.0.0/16 | 53 | 0 | 53 | AS142286 | HKIDC-AS-AP - LUOGELANG (FRANCE) LIMITED | HK |
| 43.167.0.0/16 | 43 | 3 | 41 | AS132203 | TENCENT-NET-AP-CN - Tencent Building, Kejizhongyi Avenue | CN |
| 38.76.0.0/16 | 42 | 30 | 34 | AS401701 | NETLAB-SDN - NetLab Global | US |
| 47.79.0.0/16 | 37 | 35 | 21 | AS45102 | ALIBABA-CN-NET - Alibaba (US) Technology Co., Ltd. | CN |
| 142.86.0.0/16 | 34 | 0 | 33 | AS132203 | TENCENT-NET-AP-CN - Tencent Building, Kejizhongyi Avenue | CN |
| 43.133.0.0/16 | 30 | 6 | 29 | AS132203 | TENCENT-NET-AP-CN - Tencent Building, Kejizhongyi Avenue | CN |

### Longest contiguous ranges

| Start | End | Length | ASN | Org |
|---|---|---|---|---|
| 92.255.57.17 | 92.255.57.254 | 238 | AS55286 | SERVER-MANIA - B2 Net Solutions Inc. |
| 38.11.173.1 | 38.11.173.125 | 125 | AS54600 | PEG-SV - PEG TECH INC |
| 38.11.221.1 | 38.11.221.125 | 125 | AS54600 | PEG-SV - PEG TECH INC |
| 38.11.56.65 | 38.11.56.93 | 29 | AS54600 | PEG-SV - PEG TECH INC |
| 38.11.63.129 | 38.11.63.157 | 29 | AS54600 | PEG-SV - PEG TECH INC |
| 38.12.72.65 | 38.12.72.93 | 29 | AS54600 | PEG-SV - PEG TECH INC |
| 38.12.90.65 | 38.12.90.93 | 29 | AS54600 | PEG-SV - PEG TECH INC |
| 38.38.166.97 | 38.38.166.125 | 29 | AS54600 | PEG-SV - PEG TECH INC |
| 38.38.174.129 | 38.38.174.157 | 29 | AS54600 | PEG-SV - PEG TECH INC |
| 38.38.175.193 | 38.38.175.221 | 29 | AS54600 | PEG-SV - PEG TECH INC |
| 38.38.190.1 | 38.38.190.29 | 29 | AS54600 | PEG-SV - PEG TECH INC |
| 103.48.132.2 | 103.48.132.30 | 29 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited |
| 156.234.15.34 | 156.234.15.62 | 29 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited |
| 156.234.18.34 | 156.234.18.62 | 29 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited |
| 156.234.22.2 | 156.234.22.30 | 29 | AS138415 | YANCYLIMITED-AS-HK - Yancy Limited |

## Hosting: ASNs and countries

503 ASNs in total. The top 10 hold 2437 IPs (49.1%).

| ASN | Org | IPs | % of all | Reported | Console | Top CC |
|---|---|---|---|---|---|---|
| AS132203 | TENCENT-NET-AP-CN - Tencent Building, Kejizhongyi Avenue | 543 | 10.9% | 60 | 495 | CN |
| AS54600 | PEG-SV - PEG TECH INC | 498 | 10.0% | 495 | 498 | US |
| AS45090 | TENCENT-NET-AP - Shenzhen Tencent Computer Systems Company Limited | 251 | 5.1% | 176 | 213 | CN |
| AS55286 | SERVER-MANIA - B2 Net Solutions Inc. | 250 | 5.0% | 246 | 33 | US |
| AS138415 | YANCYLIMITED-AS-HK - Yancy Limited | 246 | 5.0% | 243 | 240 | HK |
| AS45102 | ALIBABA-CN-NET - Alibaba (US) Technology Co., Ltd. | 192 | 3.9% | 166 | 116 | CN |
| AS36352 | AS-COLOCROSSING - HostPapa | 117 | 2.4% | 87 | 85 | US |
| AS209605 | hostbaltic UAB Host Baltic | 116 | 2.3% | 110 | 24 | LT |
| AS401701 | COGNETCLOUD-2 - cognetcloud INC | 112 | 2.3% | 72 | 93 | US |
| AS979 | NETLAB-SDN - NetLab Global | 112 | 2.3% | 80 | 92 | US |
| AS152194 | CTGSERVERLIMITED-AS-AP - CTG Server Limited | 96 | 1.9% | 63 | 72 | HK |
| AS212271 | C1V Cinzia Tocci trading as Lumanex Srl | 82 | 1.7% | 82 | 2 | IT |
| AS37963 | ALIBABA-CN-NET - Hangzhou Alibaba Advertising Co.,Ltd. | 74 | 1.5% | 61 | 64 | CN |
| AS142286 | HKIDC-AS-AP - LUOGELANG (FRANCE) LIMITED | 64 | 1.3% | 0 | 64 | HK |
| AS20473 | AS-VULTR - The Constant Company, LLC | 58 | 1.2% | 36 | 48 | US |
| AS31898 | ORACLE-BMC-31898 - Oracle Corporation | 57 | 1.1% | 39 | 44 | US |
| AS402506 | ZENIX - Zenixcloud Inc | 53 | 1.1% | 40 | 43 | US |
| AS401696 | COGNETCLOUD - cognetcloud INC | 48 | 1.0% | 36 | 35 | US |
| AS138995 | ANTBOX1-AS-AP - Antbox Networks Limited | 46 | 0.9% | 31 | 36 | HK |
| AS16276 | OVH OVH SAS | 42 | 0.8% | 14 | 37 | FR |
| AS154177 | LIGHT4-AS-AP - LIGHT NODE LIMITED | 41 | 0.8% | 22 | 27 | HK |
| AS51167 | CONTABO Contabo GmbH | 40 | 0.8% | 29 | 30 | DE |
| AS139659 | LUCID-AS-AP - LUCIDACLOUD LIMITED | 39 | 0.8% | 28 | 32 | HK |
| AS45753 | NETSEC-HK - Netsec Limited | 39 | 0.8% | 25 | 31 | HK |
| AS42960 | VH-GLOBAL - VH Global Limited | 34 | 0.7% | 24 | 25 | HK |

| Country | IPs | % of all | Reported | Console |
|---|---|---|---|---|
| US | 1905 | 38.4% | 1495 | 1391 |
| CN | 1213 | 24.4% | 568 | 999 |
| HK | 776 | 15.6% | 531 | 654 |
| LT | 127 | 2.6% | 117 | 28 |
| DE | 116 | 2.3% | 72 | 94 |
| SG | 107 | 2.2% | 67 | 86 |
| IT | 82 | 1.7% | 82 | 2 |
| GB | 76 | 1.5% | 53 | 44 |
| FR | 64 | 1.3% | 26 | 54 |
| MY | 52 | 1.0% | 31 | 43 |
| NL | 45 | 0.9% | 9 | 41 |
| CA | 42 | 0.8% | 20 | 32 |
| CZ | 29 | 0.6% | 28 | 2 |
| NZ | 24 | 0.5% | 15 | 21 |
| JP | 20 | 0.4% | 14 | 14 |

## Ports and services (host rows)

3808 hosts have port data from Shodan, Censys or Shodan host lookups.

| Port | Hosts | % |
|---|---|---|
| 8787 | 2356 | 61.9% |
| 443 | 956 | 25.1% |
| 80 | 333 | 8.7% |
| 8790 | 299 | 7.9% |
| 8080 | 77 | 2.0% |
| 8443 | 72 | 1.9% |
| 22 | 71 | 1.9% |
| 8888 | 27 | 0.7% |
| 8081 | 20 | 0.5% |
| 8789 | 20 | 0.5% |
| 9443 | 19 | 0.5% |
| 8090 | 19 | 0.5% |
| 19000 | 19 | 0.5% |
| 18800 | 19 | 0.5% |
| 3000 | 16 | 0.4% |

Most common port sets:

| Ports | Hosts |
|---|---|
| 8787 | 1911 |
| 443 | 814 |
| 8787,8790 | 265 |
| 80 | 170 |
| 80,8787 | 49 |
| 443,8787 | 40 |
| 8443 | 33 |
| 80,443 | 28 |
| 8080 | 27 |
| 8790 | 24 |
| 8888 | 13 |
| 8789 | 12 |

## Console brands (ARTEX and forks)

Brand = the part of the HTML title before the separator. There are 66 distinct brands.

| Title brand | Hosts | Also in vendor lists | Top ASN |
|---|---|---|---|
| ARTEX | 2900 | 1917 | AS54600 |
| AntiFox | 544 | 107 | AS132203 |
| ScopeWeaver | 71 | 57 | AS55286 |
| Autonomous Pentest Agent | 12 | 10 | AS31898 |
| artex-mx | 11 | 1 | AS53755 |
| 渗透工作台 | 11 | 11 | AS152194 |
| TQSecVS | 9 | 0 | AS7040 |
| 观澜SEC | 6 | 4 | AS45753 |
| 月落 | 6 | 0 | AS45090 |
| BoomInner | 5 | 0 | AS154376 |
| TGSEC 社区专属版 | 4 | 0 | AS401701 |
| LMTex | 3 | 0 | AS401701 |
| ARTP | 2 | 2 | AS932 |
| 鲲鹏渗透 | 2 | 1 | AS136907 |
| Artex 远端实例 | 2 | 0 | AS22439 |
| ARTEX-Pro | 2 | 0 | AS20473 |
| 888 | 2 | 0 | AS979 |
| SHRIKE | 2 | 0 | AS4907 |
| DARKIN | 2 | 0 | AS138995 |
| Raidlex | 1 | 1 | AS138968 |
| ARTEX MX | 1 | 1 | AS53850 |
| 数安攻防智能体 | 1 | 1 | AS45090 |
| Autumn | 1 | 1 | AS45090 |
| ARTEX Autonomous Penetration Testing Console | 1 | 1 | AS45090 |
| airsuperMAN | 1 | 1 | AS400619 |

Pivot types:

| Pivot | Hosts |
|---|---|
| Shodan http.title:"自主渗透测试控制台" | 2765 |
| Censys export 2026-11-26: ARTEX console title | 1715 |
| Shodan http.title:"ARTEX" | 304 |
| Shodan http.favicon.hash:-576220750 | 115 |
| Censys export 2026-11-26: Censys software label "artex" | 5 |

## Source agreement (reported IPv4)

| Sources naming the IP | IPs |
|---|---|
| 1 | 703 |
| 2 | 2525 |
| 3 | 61 |
| 4 | 5 |
| 5 | 5 |

71 IPs are named by 3 or more sources (see `analysis/multi_source_ips.csv`).

Pairwise overlap of the top sources (IPs named by both):

| Source | ReversingLabs | Cisco Talos | FBI FLASH-20261113-001 | Censys | NYDFS alert | Microsoft Threat Intelligence | group-ib.com | Check Point Research |
|---|---|---|---|---|---|---|---|---|
| ReversingLabs | 3097 | 2546 | 24 | 20 | 6 | 15 | 0 | 12 |
| Cisco Talos | 2546 | 2546 | 0 | 20 | 3 | 0 | 0 | 12 |
| FBI FLASH-20261113-001 | 24 | 0 | 126 | 0 | 1 | 14 | 0 | 0 |
| Censys | 20 | 20 | 0 | 20 | 0 | 0 | 0 | 0 |
| NYDFS alert | 6 | 3 | 1 | 0 | 20 | 1 | 0 | 0 |
| Microsoft Threat Intelligence | 15 | 0 | 14 | 0 | 1 | 17 | 0 | 0 |
| group-ib.com | 0 | 0 | 0 | 0 | 0 | 0 | 16 | 0 |
| Check Point Research | 12 | 12 | 0 | 0 | 0 | 0 | 0 | 14 |

## Timeline (rows with a first-reported date)

1102 of 4411 non-host rows carry a date. By month: 2026-08: 3, 2026-09: 21, 2026-10: 88, 2026-11: 266, 2026-12: 724

| Busiest dates | Indicators |
|---|---|
| 2026-12-10 | 152 |
| 2026-12-06 | 107 |
| 2026-11-26 | 73 |
| 2026-12-15 | 55 |
| 2026-12-03 | 54 |

## Hashes, files, domains, user agents, CVEs, emails

| Hash type | Cluster | Count |
|---|---|---|
| sha256 | ARTEX & Forks Operator Binary | 183 |
| sha256 | CyberSuperMan | 111 |
| sha256 | DIVD/Merlon forensic report: DIVD breach | 24 |
| sha256 | DEUTZ SerDia updater supply chain | 19 |
| sha256 | Atos TRC LATAM cluster | 16 |
| sha256 | SOCRadar STRU | 10 |
| sha256 | NemesIIS Operator #2 | 10 |
| sha256 | huntback: ARTEX console intrusion of South Korean university | 10 |
| sha256 | ARTEX & Forks Console Favicon | 9 |
| sha256 | Chainstack incident | 8 |
| sha1 | NemesIIS ARTEX-FLEET / FleetAgent V8 | 7 |
| sha256 | JFrog: ARTEX agent Hugging Face credential-stealer models | 7 |

**File paths:** 148 in total. Style: bare 107, windows 30, unix_abs 11. Extensions: (none) 19, .sh 16, .txt 14, .exe 11, .aspx 11, .html 9, .vbs 9, .py 8. 27 are canary/probe names (e.g. `no-such`, `nonexistent`, `zz`). These are agent self-tests for existence checks, not malware.

**Domains:** 37 in total. TLDs: .com 12, .cn 5, .io 4, .lol 2, .pro 2, .xyz 2, .site 1, .cc 1, .top 1, .cloud 1, .de 1, .link 1, .shop 1, .icu 1, .io:3000 1, .love 1. 6 contain `artex`/`artx` in the name. Free services abused for callbacks: dnslog.cn (4), trycloudflare.com (1).

| Domain | TLD | Registrar (RDAP) | Created (RDAP) |
|---|---|---|---|
| *[.]dnslog[.]cn | cn | — | — |
| 138[.]68[.]41[.]165[.]sslip[.]io | io | — | — |
| 179[.]43[.]175[.]22[.]nip[.]io | io | — | — |
| 213[.]111[.]150[.]229[.]nip[.]io | io | — | — |
| artex[.]lol | lol | Porkbun LLC | 2026-10-13 |
| artex[.]noog2infra[.]site | site | NameCheap, Inc. | 2026-08-04 |
| artex[.]ok7777[.]eu[.]cc | cc | — | — |
| artex[.]tokena2b[.]top | top | NameSilo,LLC | 2026-08-10 |
| artxdiag20261106artx[.]3vd1og[.]dnslog[.]cn | cn | — | — |
| bloonspace[.]com | com | Porkbun LLC | 2026-01-16 |
| cldbase[.]us-west-1[.]rumble[.]cloud | cloud | Tucows Domains Inc. | 2021-08-28 |
| deutz-diagnose[.]de | de | — | — |
| direct[.]xcai[.]pro | pro | — | — |
| euploading[.]com | com | NameSilo, LLC | 2006-06-25 |
| fldubai[.]com | com | NameSilo, LLC | 2008-06-25 |
| fofoapi[.]com | com | NameCheap, Inc. | 2025-03-05 |
| internet-money[.]xyz | xyz | Hosting Concepts B.V. d/b/a Registrar.eu | 2026-10-17 |
| lanmao666[.]com | com | Cloudflare, Inc. | 2026-01-19 |
| lanmao666[.]xyz | xyz | — | — |
| nginxmysql[.]com | com | GoDaddy.com, LLC | 2026-10-20 |
| ns1[.]api-msft[.]link | link | NameSilo, LLC | 2026-11-05 |
| panel[.]daruonmarket[.]com | com | Gname.com Pte. Ltd. | 2026-09-28 |
| panel[.]effulgentgoods[.]shop | shop | GNAME.COM PTE. LTD. | 2026-06-11 |
| panel[.]iouuhkcc[.]com | com | Gransy, s.r.o. | 2026-06-21 |
| plains-roof-anybody-seasons[.]trycloudflare[.]com | com | Cloudflare, Inc. | 2018-07-07 |
| previous-scene[.]metalseed[.]io | io | — | — |
| roomsranked[.]com | com | NameCheap, Inc. | 2026-09-14 |
| silverbullet[.]icu | icu | Gname.com Pte. Ltd. | 2026-10-12 |
| sqlserver-sqlite[.]com | com | GoDaddy.com, LLC | 2026-09-10 |
| staging[.]artex[.]lol | lol | Porkbun LLC | 2026-10-13 |
| t4u64s[.]dnslog[.]cn | cn | — | — |
| u6ud2s[.]dnslog[.]cn | cn | — | — |
| us[.]1024proxy[.]io:3000 | io:3000 | — | — |
| vip[.]aipro[.]love | love | Alibaba Cloud Computing Ltd. | 2025-10-17 |
| www[.]ddduuuppp[.]com | com | GoDaddy.com, LLC | 2026-03-02 |
| xcai[.]pro | pro | — | — |
| zeofast[.]cn | cn | — | — |

**User agents (76):** self-identifying ARTEX/ARTX 46, other 16, pentest/probe-themed 6, browser-like 6, norma/* (agent web-fetch) 2. 93 of 137 string/path/task markers contain `artex`/`artx`. Operators often leave ARTEX's default self-labels in place.

**Exploited CVEs (29) by year:** 2017: 5, 2019: 2, 2020: 2, 2021: 2, 2022: 2, 2023: 1, 2024: 1, 2025: 3, 2026: 11.

**Email addresses (9) by domain:** gmail.com 3, divd.nl 1, example.com 1, example.local 1, nonexistent.tld 1, 127.0.0.1 1, upload.bit.nl 1. Most are probe or sign-up values, not operator identities.

## Reuse between confirmed infrastructure and console hosts

- 26 of 255 confirmed/high reported IPs were themselves seen serving an ARTEX console.
- 35 /24 blocks contain both a confirmed/high reported IP and an ARTEX console host.
- 63 of 152 ASNs carrying confirmed/high IPs also host ARTEX consoles.

| IP | ASN | Org | Sources |
|---|---|---|---|
| 102[.]220[.]162[.]119 | AS197769 | VPSDEDICATED-AS VPS Dedicated LLC | Cisco Talos, NYDFS alert, ReversingLabs |
| 103[.]122[.]245[.]194 | AS152918 | LNL-AS-AP - Liberally Network LLC | Check Point Research, Cisco Talos, ReversingLabs |
| 103[.]122[.]245[.]199 | AS152918 | LNL-AS-AP - Liberally Network LLC | Check Point Research, Cisco Talos, ReversingLabs |
| 103[.]122[.]245[.]215 | AS152918 | LNL-AS-AP - Liberally Network LLC | Check Point Research, Cisco Talos, ReversingLabs |
| 103[.]122[.]245[.]218 | AS152918 | LNL-AS-AP - Liberally Network LLC | Check Point Research, Cisco Talos, ReversingLabs |
| 104[.]168[.]112[.]237 | AS36352 | AS-COLOCROSSING - HostPapa | Check Point Research, Cisco Talos, ReversingLabs |
| 108[.]61[.]192[.]36 | AS20473 | AS-VULTR - The Constant Company, LLC | NYDFS alert, ReversingLabs |
| 130[.]94[.]108[.]151 | AS154177 | LIGHT4-AS-AP - LIGHT NODE LIMITED | ReversingLabs, Wiz Research, atos.ai |
| 130[.]94[.]31[.]86 | AS154177 | LIGHT4-AS-AP - LIGHT NODE LIMITED | SentinelOne |
| 130[.]94[.]40[.]86 | AS154177 | LIGHT4-AS-AP - LIGHT NODE LIMITED | atos.ai |
| 15[.]235[.]160[.]67 | AS16276 | OVH OVH SAS | Cisco Talos, NYDFS alert, ReversingLabs |
| 151[.]247[.]210[.]210 | AS267121 | AS267121 - ATPlus Telecom | ReversingLabs |
| 186[.]244[.]215[.]55 | AS402169 | USCLOUD INC - Uscloud Inc | Cisco Talos, ReversingLabs, lupovis.io |
| 186[.]244[.]247[.]196 | AS400619 | AROSS-AS - AROSSCLOUD INC. | group-ib.com |
| 192[.]236[.]172[.]197 | AS36352 | AS-COLOCROSSING - HostPapa | Check Point Research |
| 192[.]238[.]246[.]157 | AS138995 | ANTBOX1-AS-AP - Antbox Networks Limited | Wiz Research |
| 2[.]57[.]122[.]207 | AS47890 | UNMANAGED-DEDICATED-SERVERS UNMANAGED LTD | arcticwolf.com |
| 204[.]44[.]66[.]81 | AS36352 | AS-COLOCROSSING - HostPapa | Check Point Research, Cisco Talos, ReversingLabs |
| 211[.]154[.]22[.]69 | AS146817 | FXNET - Hubei Feixun Network Co., Ltd | Cisco Talos, NYDFS alert, ReversingLabs |
| 212[.]129[.]221[.]26 | AS45090 | TENCENT-NET-AP - Shenzhen Tencent Computer Systems Company Limited | Cisco Talos, ReversingLabs, SentinelOne |
| 38[.]60[.]157[.]51 | AS154177 | LIGHT4-AS-AP - LIGHT NODE LIMITED | huntback |
| 45[.]145[.]228[.]25 | AS139659 | LUCID-AS-AP - LUCIDACLOUD LIMITED | Cisco Talos, Datadog Security Labs, ReversingLabs |
| 45[.]148[.]10[.]183 | AS48090 | DMZHOST TECHOFF SRV LIMITED | arcticwolf.com |
| 45[.]199[.]130[.]245 | AS54801 | ZILLION-NETWORK - Zillion Network Inc. | NYDFS alert, ReversingLabs, Wiz Research |
| 45[.]95[.]42[.]53 | AS60117 | HS Host Sailor Ltd | NYDFS alert |
| 80[.]82[.]65[.]22 | AS202425 | INT-NETWORK IP Volume inc | arcticwolf.com |

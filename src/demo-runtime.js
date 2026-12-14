/* Demo runtime for Infra Threat Radar.
   Stands in for claude.ai's window.claude so the page runs on any static host (GitHub Pages).
   The company and inventory (Example Co, sites, device names and versions) are FICTIONAL;
   the CVEs, security advisories, vendor status pages and security news are REAL public intelligence.
   Changes are kept in this browser only (localStorage) and can be reset. */
(function(){
"use strict";
const KEY = "itr-demo-v2";
const H = 3600000, D = 24 * H;
const iso = ms => new Date(ms).toISOString();

function seed(){
  const now = Date.now(), ago = ms => iso(now - ms);
  const dep = (site, version, note) => ({site, version, note: note || ""});
  const row = (vendor, name, deployments, notes) => ({vendor, name, notes: notes || "", deployments,
    sites: [...new Set(deployments.map(d => d.site))], version: deployments.length === 1 ? deployments[0].version : ""});
  const stack = {groups: [
    {name: "Network edge", area: "edge", items: [
      row("Fortinet", "HQ-FW-1", [dep("HQ", "7.4.8")], "FortiGate 200F, HA primary (fictional asset)."),
      row("Fortinet", "HQ-FW-2", [dep("HQ", "7.4.8")], "FortiGate 200F, HA secondary (fictional asset)."),
      row("Fortinet", "MAN-FW-1", [dep("MAN", "7.2.11")], "FortiGate 100F."),
      row("Fortinet", "DUB-FW-1", [dep("DUB", "7.4.7")], "FortiGate 60F."),
      row("Fortinet", "LIS-FW-1", [dep("LIS", "")], "FortiGate 60F. Version not recorded yet."),
      row("Fortinet", "FortiGate Cloud", [dep("Cloud", "SaaS")], "Central logging and config backups."),
      row("Cisco", "ASA Virtual", [dep("Cloud", "9.20.2")], "Remote-access VPN head-end."),
      row("Teltonika", "RutOS", [dep("MAN", "7.24.1"), dep("DUB", "7.24.1"), dep("LIS", "7.24.4")], "4G/5G failover routers.")
    ]},
    {name: "Wi-Fi & OOB", area: "lan", items: [
      row("Juniper", "Mist Cloud", [dep("Cloud", "SaaS")], "Wi-Fi at HQ and MAN."),
      row("Ubiquiti", "UniFi OS (gateway)", [dep("LIS", "5.1.30")], "UniFi gateway at Lisbon office."),
      row("Ubiquiti", "UniFi switches", [dep("DUB", "7.1.26"), dep("LIS", "7.1.26")]),
      row("Ubiquiti", "UniFi access points", [dep("DUB", "6.6.77"), dep("LIS", "6.6.55")]),
      row("Ubiquiti", "UniFi Official Hosting", [dep("Cloud", "SaaS")], "Hosted UniFi OS for cloud Wi-Fi management."),
      row("Cisco", "Catalyst 9200 switches", [dep("HQ", "17.9.4"), dep("MAN", "17.9.4")], "IOS XE."),
      row("Opengear", "OM1200", [dep("HQ", "24.07"), dep("MAN", "")], "Out-of-band console servers.")
    ]},
    {name: "Endpoint", area: "endpoint", items: [
      row("SentinelOne", "Agent (macOS)", [dep("Endpoints", "24.2.2")]),
      row("SentinelOne", "Agent (Windows)", [dep("Endpoints", "24.1.5")]),
      row("SentinelOne", "Agent (Linux)", [dep("Endpoints", "24.1.2")]),
      row("Cisco", "Secure Client (macOS)", [dep("Endpoints", "5.1.4")]),
      row("Cisco", "Secure Client (Windows)", [dep("Endpoints", "5.1.4")]),
      row("Jamf", "Jamf Pro", [dep("Cloud", "SaaS")], "macOS management."),
      row("Google", "Chrome", [dep("Endpoints", "")], "Managed with Chrome Enterprise; version varies by device.")
    ]},
    {name: "Identity & SaaS", area: "identity", items: [
      row("Google", "Workspace", [dep("Cloud", "SaaS")], "Primary identity provider."),
      row("Microsoft", "Microsoft 365 & Entra ID", [dep("Cloud", "SaaS")], "Secondary federation and Exchange Online (no on-prem Exchange)."),
      row("Atlassian", "Jira and Confluence Cloud", [dep("Cloud", "SaaS")]),
      row("Slack", "Slack", [dep("Cloud", "SaaS")]),
      row("1Password", "1Password Business", [dep("Cloud", "SaaS")])
    ]},
    {name: "Cloud", area: "cloud", items: [
      row("HashiCorp", "Vault", [dep("Cloud", "1.21.12")], "Self-hosted internal secrets store."),
      row("HashiCorp", "HCP Terraform", [dep("Cloud", "SaaS")], "Infrastructure-as-code pipeline."),
      row("Microsoft", "Windows Server / IIS", [dep("HQ", "2025"), dep("Cloud", "")], "Internal web apps running .NET / ASP.NET on IIS."),
      row("Snipe-IT", "Snipe-IT", [dep("Cloud", "8.7.2")], "Asset register, self-hosted."),
      row("Example Co IT", "Asset sync job", [dep("Cloud", "1.4.0")], "Nightly asset sync, owned by IT.")
    ]}
  ]};

  const src = (title, url, primary) => ({title, url, primary: !!primary});
  const items = {
    "fortios-cve-2025-25249": {title: "FortiOS CAPWAP cw_acd heap overflow allows unauthenticated RCE", kind: "vulnerability", area: "edge", severity: "critical", verdict: "affected",
      exploited: true, kev: true, verified: true, cve: "CVE-2025-25249", tech: "Fortinet FortiOS",
      running: "HQ-FW-1 7.4.8, HQ-FW-2 7.4.8, MAN-FW-1 7.2.11, DUB-FW-1 7.4.7, LIS-FW-1 unknown", fixed: "7.4.9 / 7.2.12", sites: ["HQ", "MAN", "DUB", "LIS"],
      published: ago(3 * D), foundAt: ago(3 * D - 2 * H), updatedAt: ago(4 * H),
      summary: "A CVSS 9.8 heap-based buffer overflow in the FortiOS CAPWAP wireless aggregate controller daemon (cw_acd, FG-IR-25-084) lets an unauthenticated remote attacker execute arbitrary code via crafted packets. Listed on CISA KEV.",
      forUs: "All four recorded FortiGates are below the fixed builds (7.4.9 and 7.2.12). LIS-FW-1 has no version in the inventory, so confirm it first. Remove fabric access on interfaces as an interim mitigation.",
      actions: ["Confirm whether fabric access is enabled on each FortiGate interface", "Upgrade HQ-FW-2 then HQ-FW-1 to 7.4.10+ (also clears CVE-2025-61624)", "Upgrade DUB-FW-1 to 7.4.10+ and MAN-FW-1 to 7.2.12 (or migrate to 7.4)", "Record LIS-FW-1's version and upgrade if below fix"],
      evidence: ["Inventory: four FortiGates below 7.4.9 / 7.2.12; LIS-FW-1 unknown", "FortiGuard FG-IR-25-084 lists 7.4.0–7.4.8 and 7.2.0–7.2.11 as affected"],
      sources: [src("FortiGuard PSIRT FG-IR-25-084", "https://www.fortiguard.com/psirt/FG-IR-25-084", true), src("NVD CVE-2025-25249", "https://nvd.nist.gov/vuln/detail/CVE-2025-25249", true), src("CISA KEV Catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", true)]},
    "msft-cve-2026-142748-nemesiis": {title: "Microsoft ASP.NET / IIS (\"NemesIIS\") RCE actively exploited in the wild", kind: "vulnerability", area: "cloud", severity: "critical", verdict: "check",
      exploited: true, kev: true, verified: true, cve: "CVE-2026-142748", tech: "Microsoft Windows Server / IIS",
      running: "HQ 2025, Cloud unknown", fixed: "Dec 2026 CU", sites: ["HQ", "Cloud"],
      published: ago(2 * D), foundAt: ago(2 * D - 4 * H), updatedAt: ago(5 * H),
      summary: "A CVSS 9.8 code-injection vulnerability in ASP.NET / IIS (\"NemesIIS\") allows unauthenticated remote code execution. Active exploitation began within hours of Patch Tuesday disclosure and CISA added it to KEV.",
      forUs: "We run Windows Server / IIS at HQ and in Cloud, and the inventory doesn't record KB patch levels. Check whether the December 2026 cumulative update is installed and rotate any exposed app secrets.",
      actions: ["Verify December 2026 .NET/ASP.NET security updates on all IIS hosts", "Confirm no unpatched IIS endpoints are internet-exposed", "Audit IIS logs for suspicious requests and rotate exposed secrets"],
      evidence: ["Inventory: Microsoft Windows Server / IIS at HQ and Cloud (KB level not tracked)", "CISA KEV and MSRC confirm active exploitation"],
      sources: [src("MSRC CVE-2026-142748", "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748", true), src("CISA KEV Catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", true), src("NVD CVE-2026-142748", "https://nvd.nist.gov/vuln/detail/CVE-2026-142748", true)]},
    "hashicorp-hcsec-2026-64": {title: "HashiCorp CI & GitHub breach disrupts HCP Terraform (HCSEC-2026-64)", kind: "breach", area: "cloud", severity: "high", verdict: "check",
      exploited: true, kev: false, verified: true, cve: "", tech: "HashiCorp HCP Terraform",
      running: "SaaS", fixed: "", sites: ["Cloud"],
      published: ago(2 * D), foundAt: ago(40 * H), updatedAt: ago(3 * H),
      summary: "Compromised GitHub automation accounts pushed malicious branches into core HashiCorp repositories (HCSEC-2026-64), leading HashiCorp to disrupt HCP Terraform operations and rotate signing credentials. Official self-hosted binaries were reported unimpacted.",
      forUs: "We use HCP Terraform for IaC pipelines. Check whether any workspaces pulled unpinned provider builds during the incident window and rotate CI/workspace tokens.",
      actions: ["Review HCP Terraform run history during the incident window", "Verify Terraform providers are version- and lockfile-pinned", "Rotate HCP Terraform API tokens and cloud provider credentials used in runs"],
      evidence: ["Inventory: HashiCorp HCP Terraform (SaaS) in Cloud", "HashiCorp advisory HCSEC-2026-64 confirms CI/GitHub incident; self-hosted Vault binaries unimpacted"],
      sources: [src("HashiCorp Security Advisories (HCSEC)", "https://discuss.hashicorp.com/c/security/52", true), src("HashiCorp Status Page", "https://status.hashicorp.com/", true)]},
    "hashicorp-vault-cve-2026-92735": {title: "HashiCorp Vault integrated storage join leaks environment credentials", kind: "vulnerability", area: "cloud", severity: "high", verdict: "affected",
      exploited: false, kev: false, verified: true, cve: "CVE-2026-92735", tech: "HashiCorp Vault",
      running: "1.21.12", fixed: "2.2.2 / 1.21.14 / 1.19.25", sites: ["Cloud"],
      published: ago(5 * D), foundAt: ago(5 * D), updatedAt: ago(1 * D),
      summary: "An unauthenticated attacker with network access to a new, uninitialized Vault node can cause it to leak environment credentials to an external server during the integrated storage join flow.",
      forUs: "Our self-hosted Vault runs 1.21.12, two patch releases below the 1.21.14 fix. Existing initialized nodes are less exposed, but any new node bootstrap is at risk until upgraded.",
      actions: ["Upgrade Vault from 1.21.12 to 1.21.14 (or 2.2.2)", "Restrict Vault cluster/API ports to private management subnets during node bootstrap"],
      evidence: ["Inventory: HashiCorp Vault 1.21.12 in Cloud", "Advisory lists 2.2.2, 1.21.14 and 1.19.25 as fixed"],
      sources: [src("NVD CVE-2026-92735", "https://nvd.nist.gov/vuln/detail/CVE-2026-92735", true), src("HashiCorp Security Advisories", "https://discuss.hashicorp.com/c/security/52", true)]},
    "rutos-cve-2026-82104": {title: "Teltonika RutOS unauthenticated HTTPS LUA remote code execution", kind: "vulnerability", area: "edge", severity: "critical", verdict: "affected",
      exploited: false, kev: false, verified: true, cve: "CVE-2026-82104", tech: "Teltonika RutOS",
      running: "MAN 7.24.1, DUB 7.24.1, LIS 7.24.4", fixed: "7.24.3", sites: ["MAN", "DUB"],
      published: ago(4 * D), foundAt: ago(4 * D), updatedAt: ago(1 * D),
      summary: "A critical vulnerability in Teltonika RutOS 7.22 through 7.24.2 lets an unauthenticated attacker bypass HTTPS access controls and execute arbitrary commands via direct LUA calls.",
      forUs: "MAN and DUB failover routers run 7.24.1, below the 7.24.3 fix. LIS is already on 7.24.4 and not affected.",
      actions: ["Upgrade MAN and DUB RutOS routers to 7.24.3 or later (ideally 7.26.0+)", "Confirm WAN HTTPS management is disabled on all failover routers"],
      evidence: ["Inventory: RutOS 7.24.1 at MAN and DUB; 7.24.4 at LIS", "Fixed in RutOS 7.24.3"],
      sources: [src("NVD CVE-2026-82104", "https://nvd.nist.gov/vuln/detail/CVE-2026-82104", true), src("Teltonika Security Advisories", "https://teltonika-networks.com/", true)]},
    "unifi-cve-2026-77550": {title: "Ubiquiti UniFi OS authentication bypass via CRLF injection", kind: "vulnerability", area: "lan", severity: "critical", verdict: "affected",
      exploited: false, kev: false, verified: true, cve: "CVE-2026-77550", tech: "Ubiquiti UniFi OS (gateway)",
      running: "LIS 5.1.30", fixed: "5.1.37", sites: ["LIS"],
      published: ago(6 * D), foundAt: ago(6 * D), updatedAt: ago(2 * D),
      summary: "A critical (CVSS 10.0) CRLF injection flaw in Ubiquiti UniFi OS allows authentication bypass on affected gateways and consoles.",
      forUs: "The Lisbon UniFi OS gateway runs 5.1.30, below the 5.1.37 fixed release.",
      actions: ["Upgrade Lisbon UniFi OS gateway to 5.1.37 or later", "Confirm UniFi management interface is restricted to internal admin VLANs"],
      evidence: ["Inventory: UniFi OS (gateway) 5.1.30 at LIS", "Ubiquiti advisory lists 5.1.37 as fixed"],
      sources: [src("Ubiquiti Security Releases", "https://community.ui.com/releases", true), src("NVD CVE-2026-77550", "https://nvd.nist.gov/vuln/detail/CVE-2026-77550", true)]},
    "snipeit-cve-2026-147648": {title: "Snipe-IT authorization bypass in asset management endpoints", kind: "vulnerability", area: "cloud", severity: "high", verdict: "affected",
      exploited: false, kev: false, verified: true, cve: "CVE-2026-147648", tech: "Snipe-IT",
      running: "8.7.2", fixed: "8.8.0", sites: ["Cloud"],
      published: ago(5 * D), foundAt: ago(5 * D), updatedAt: ago(5 * D),
      summary: "Snipe-IT versions prior to 8.8.0 contain authorization bypass vulnerabilities (CVE-2026-147648, CVE-2026-145645) and stored XSS in file notes.",
      forUs: "Our self-hosted Snipe-IT instance runs 8.7.2, below the 8.8.0 security release.",
      actions: ["Upgrade self-hosted Snipe-IT to v8.8.0 or later", "Review Snipe-IT user roles and API token permissions"],
      evidence: ["Inventory: Snipe-IT 8.7.2 in Cloud", "GitHub advisory fixes CVE-2026-147648 in v8.8.0"],
      sources: [src("Snipe-IT GitHub Releases", "https://github.com/snipe/snipe-it/releases", true), src("NVD CVE-2026-147648", "https://nvd.nist.gov/vuln/detail/CVE-2026-147648", true)]},
    "msft-cve-2026-105519-iis": {title: "Microsoft ASP.NET Forms Authentication URL restriction bypass", kind: "vulnerability", area: "cloud", severity: "high", verdict: "check",
      exploited: true, kev: true, verified: true, cve: "CVE-2026-105519", tech: "Microsoft Windows Server / IIS",
      running: "HQ 2025, Cloud unknown", fixed: "KB5143580", sites: ["HQ", "Cloud"],
      published: ago(7 * D), foundAt: ago(7 * D), updatedAt: ago(2 * D),
      summary: "An out-of-band ASP.NET / IIS flaw (CVSS 8.1) lets unauthenticated attackers bypass URL access restrictions. Added to CISA KEV; requires a system reboot after applying KB5143580.",
      forUs: "Inventory lists Windows Server / IIS without patch level or Forms Auth config. Confirm KB5143580 is applied and servers have rebooted.",
      actions: ["Apply KB5143580 (or latest cumulative update) and reboot IIS servers", "Rotate ASP.NET machine keys if Forms Authentication is in use"],
      evidence: ["Inventory: Microsoft Windows Server / IIS at HQ and Cloud", "CISA KEV lists CVE-2026-105519 as exploited"],
      sources: [src("MSRC CVE-2026-105519", "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519", true), src("CISA KEV Catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", true)]},
    "chrome-cve-2026-87491": {title: "Google Chrome V8 out-of-bounds write exploited in the wild", kind: "vulnerability", area: "endpoint", severity: "high", verdict: "check",
      exploited: true, kev: true, verified: true, cve: "CVE-2026-87491", tech: "Google Chrome",
      running: "", fixed: "153.0.8010.36", sites: ["Endpoints"],
      published: ago(6 * D), foundAt: ago(6 * D), updatedAt: ago(1 * D),
      summary: "An out-of-bounds write in the Chrome V8 JavaScript engine allows remote exploitation via crafted web pages. Added to CISA KEV alongside CVE-2026-85046.",
      forUs: "Chrome is deployed across endpoints with no single version recorded in the inventory. Verify fleet compliance in Chrome Enterprise / Jamf.",
      actions: ["Check Chrome version compliance in Chrome Enterprise / MDM", "Enforce relaunch for any device below 153.0.8010.36"],
      evidence: ["Inventory: Google Chrome on Endpoints (version blank)", "CISA KEV confirms active exploitation"],
      sources: [src("Chrome Releases Blog", "https://chromereleases.googleblog.com/", true), src("CISA KEV Catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", true), src("NVD CVE-2026-87491", "https://nvd.nist.gov/vuln/detail/CVE-2026-87491", true)]},
    "fortios-cve-2025-61624": {title: "FortiOS CLI path traversal allows arbitrary file write (FG-IR-26-122)", kind: "vulnerability", area: "edge", severity: "medium", verdict: "affected",
      exploited: true, kev: true, verified: true, cve: "CVE-2025-61624", tech: "Fortinet FortiOS",
      running: "HQ-FW-1 7.4.8, HQ-FW-2 7.4.8, MAN-FW-1 7.2.11, DUB-FW-1 7.4.7, LIS-FW-1 unknown", fixed: "7.4.10", sites: ["HQ", "MAN", "DUB", "LIS"],
      published: ago(9 * D), foundAt: ago(9 * D), updatedAt: ago(2 * D),
      summary: "Path traversal in the FortiOS CLI lets a privileged read-write admin write or delete arbitrary files, observed in post-exploitation chains and listed on CISA KEV. Fixed in 7.4.10; 7.2 requires migrating to 7.4+.",
      forUs: "All recorded FortiGates are below 7.4.10. Upgrading HQ and DUB to 7.4.10 clears both this item and CVE-2025-25249; MAN-FW-1 on 7.2.11 needs a 7.4 migration plan.",
      actions: ["Target 7.4.10+ for HQ-FW-1, HQ-FW-2 and DUB-FW-1", "Plan migration of MAN-FW-1 from 7.2.11 to 7.4.10+", "Audit FortiGate read-write admin accounts and CLI access"],
      evidence: ["Inventory: FortiGates on 7.4.7, 7.4.8 and 7.2.11", "FortiGuard FG-IR-26-122 and CISA KEV"],
      sources: [src("FortiGuard PSIRT FG-IR-26-122", "https://www.fortiguard.com/psirt/FG-IR-26-122", true), src("CISA KEV Catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", true)]},
    "cisco-asa-ikev2-dos": {title: "Cisco ASA, FTD & IOS XE IKEv2 denial-of-service advisory", kind: "vulnerability", area: "edge", severity: "medium", verdict: "watch",
      exploited: false, kev: false, verified: true, cve: "", tech: "Cisco ASA Virtual",
      running: "9.20.2", fixed: "", sites: ["Cloud"],
      published: ago(10 * D), foundAt: ago(10 * D), updatedAt: ago(10 * D),
      summary: "Cisco PSIRT advisory (cisco-sa-asa-ftd-ios-dos-kPEpQGGK) covers crafted IKEv2 packet handling issues affecting Cisco ASA, FTD and IOS XE devices.",
      forUs: "We run Cisco ASA Virtual 9.20.2 and Catalyst 9200 IOS XE 17.9.4. Check Cisco Software Checker at the next maintenance window.",
      actions: ["Cross-check ASA 9.20.2 in Cisco Software Checker for the latest recommended maintenance release"],
      evidence: ["Inventory: Cisco ASA Virtual 9.20.2"],
      sources: [src("Cisco Security Advisories", "https://sec.cloudapps.cisco.com/security/center/publicationListing.x", true)]},
    "msft-cve-2026-145693-exchange": {title: "Microsoft Exchange Server OWA XSS zero-day exploited in the wild", kind: "vulnerability", area: "identity", severity: "high", verdict: "clear",
      exploited: true, kev: true, verified: true, cve: "CVE-2026-145693", tech: "Microsoft 365 & Entra ID",
      running: "SaaS", fixed: "EEMS / Exchange SE CU", sites: ["Cloud"],
      published: ago(2 * D), foundAt: ago(2 * D), updatedAt: ago(1 * D),
      summary: "An actively exploited XSS/spoofing zero-day in on-premises Microsoft Exchange Server Outlook on the Web (OWA), added to CISA KEV with emergency EEMS mitigation.",
      forUs: "No match: Example Co runs Exchange Online (Microsoft 365 SaaS) with no on-premises Exchange servers.",
      actions: [],
      evidence: ["Inventory: Microsoft 365 & Entra ID (SaaS only; no on-prem Exchange)"],
      sources: [src("MSRC CVE-2026-145693", "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145693", true), src("CISA KEV Catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", true)]},
    "opengear-cve-2026-102212": {title: "Opengear pre-auth heap overflow RCE in index.cgi (IM72XX/CM71XX/ACM70XX)", kind: "vulnerability", area: "lan", severity: "critical", verdict: "clear",
      exploited: false, kev: false, verified: true, cve: "CVE-2026-102212", tech: "Opengear OM1200",
      running: "HQ 24.07, MAN unknown", fixed: "5.5.3", sites: ["HQ", "MAN"],
      published: ago(8 * D), foundAt: ago(8 * D), updatedAt: ago(8 * D),
      summary: "A pre-authentication heap overflow in Opengear's index.cgi web management parser allows RCE on IM72XX, CM71XX and ACM70XX firmware 4.8.0–5.5.2 (fixed in 5.5.3). OM1200/OM2200/CM8000 series are unaffected.",
      forUs: "No match: our console servers are OM1200 models, which Opengear confirms are not affected by CVE-2026-102212.",
      actions: [],
      evidence: ["Inventory: Opengear OM1200 at HQ and MAN", "Opengear advisory excludes OM1200 series"],
      sources: [src("NVD CVE-2026-102212", "https://nvd.nist.gov/vuln/detail/CVE-2026-102212", true), src("Opengear Security Advisories", "https://opengear.com/", true)]},
    "snipeit-cve-2025-63601": {title: "Snipe-IT remote code execution via uploaded backup files", kind: "vulnerability", area: "cloud", severity: "high", verdict: "affected",
      exploited: false, kev: false, verified: true, cve: "CVE-2025-63601", tech: "Snipe-IT",
      running: "8.7.2", fixed: "8.3.3", sites: ["Cloud"],
      published: ago(20 * D), foundAt: ago(20 * D), updatedAt: ago(10 * D),
      summary: "Snipe-IT versions below 8.3.3 allowed remote code execution via crafted backup archive uploads.",
      forUs: "Resolved: Snipe-IT was upgraded past 8.3.3 to 8.7.2.",
      actions: ["Upgrade Snipe-IT to 8.3.3 or later"],
      evidence: ["Inventory: Snipe-IT 8.7.2"],
      sources: [src("NVD CVE-2025-63601", "https://nvd.nist.gov/vuln/detail/CVE-2025-63601", true), src("Snipe-IT GitHub Releases", "https://github.com/snipe/snipe-it/releases", true)]}
  };

  const vendors = {
    "fortinet-cloud": {name: "FortiCloud", url: "https://status.forticloud.com/", source: "official", status: "ok", note: "All services operational.", checkedAt: ago(35 * 60000)},
    "hashicorp": {name: "HashiCorp Cloud (HCP)", url: "https://status.hashicorp.com/", source: "official", status: "degraded", note: "HCP Terraform recovery & credential-rotation monitoring following HCSEC-2026-64.", components: ["HCP Terraform", "HCP Vault"], checkedAt: ago(35 * 60000)},
    "microsoft": {name: "Microsoft Azure & 365", url: "https://azure.status.microsoft/", source: "official", status: "ok", note: "Entra ID and Exchange Online operational.", components: ["Entra ID", "Exchange Online"], checkedAt: ago(35 * 60000)},
    "unifi": {name: "UniFi Cloud", url: "https://status.ui.com/", source: "official", status: "ok", note: "No open incidents.", checkedAt: ago(35 * 60000)},
    "mist": {name: "Juniper Mist", url: "https://status.mist.com/", source: "official", status: "ok", note: "EU region operational.", region: "EU", checkedAt: ago(35 * 60000)},
    "workspace": {name: "Google Workspace", url: "https://www.google.com/appsstatus/dashboard/", source: "official", status: "ok", note: "No issues for Gmail, Drive or Meet.", components: ["Gmail", "Drive", "Meet"], checkedAt: ago(35 * 60000)},
    "atlassian": {name: "Atlassian", url: "https://status.atlassian.com/", source: "official", status: "ok", note: "Jira and Confluence operational.", components: ["Jira", "Confluence"], checkedAt: ago(35 * 60000)},
    "slack": {name: "Slack", url: "https://slack-status.com/", source: "official", status: "ok", note: "No incidents.", checkedAt: ago(35 * 60000)},
    "opengear": {name: "Opengear Lighthouse", url: "", source: "none", status: "unchecked", note: "No public page; check manually."}
  };

  const resolutions = {
    "snipeit-cve-2025-63601": {status: "resolved", outcome: "patched", ticket: "IT-418", note: "Upgraded Snipe-IT to 8.7.2 (past 8.3.3 fix).", at: ago(10 * D), by: "demo-user", title: items["snipeit-cve-2025-63601"].title}
  };

  let n = 0; const log = {};
  const L = (msAgo, e) => { log["l-demo-" + (++n)] = Object.assign({at: ago(msAgo), by: null, agent: "Sweep"}, e); };
  L(3 * H, {type: "status", title: "HashiCorp Cloud (HCP)", from: "ok", to: "degraded", note: "HCP Terraform recovery & monitoring (HCSEC-2026-64)"});
  L(4 * H, {type: "verdict", item: "fortios-cve-2025-25249", title: items["fortios-cve-2025-25249"].title, from: "check", to: "affected", note: "Confirmed on CISA KEV and matched against FortiGate 7.4.8 / 7.2.11"});
  L(5 * H, {type: "added", item: "msft-cve-2026-142748-nemesiis", title: items["msft-cve-2026-142748-nemesiis"].title});
  L(40 * H, {type: "added", item: "hashicorp-hcsec-2026-64", title: items["hashicorp-hcsec-2026-64"].title});
  L(3 * D, {type: "inventory", title: "Teltonika RutOS", from: "7.24.1", to: "7.24.4", note: "LIS router upgraded to 7.24.4", by: "demo-user", agent: null});
  L(10 * D, {type: "resolved", item: "snipeit-cve-2025-63601", title: items["snipeit-cve-2025-63601"].title, outcome: "patched", ticket: "IT-418", note: "Upgraded Snipe-IT to 8.7.2.", by: "demo-user", agent: null});

  const runs = [];
  for (let i = 9; i >= 0; i--) runs.push({at: ago(i * 12 * H + 2 * H), result: i === 0 || i === 3 ? "found" : "quiet", note: i === 0 ? "2 new KEV items, 1 status change" : i === 3 ? "1 new advisory (HCSEC-2026-64)" : "No changes"});

  const nws = (id, hAgo, title, url, source, tags, stack, why, item, summary) => ({id, title, url, source, published: ago(hAgo * H), summary, tags, stack, why: why || "", item: item || ""});
  const news = {updatedAt: ago(45 * 60000), lastCheckedAt: ago(45 * 60000), newsTaskId: "demo-news", items: [
    nws("hcsec-2026-64", 8, "HashiCorp investigates CI & GitHub breach disrupting HCP Terraform (HCSEC-2026-64)", "https://discuss.hashicorp.com/c/security/52", "HashiCorp Security", ["Breach", "Supply chain", "Cloud"], true, "We run HCP Terraform and self-hosted Vault 1.21.12; audit workspaces and rotate CI tokens.", "hashicorp-hcsec-2026-64", "Compromised GitHub bot accounts pushed malicious branches across core repositories; self-hosted binaries were reported unaffected while HCP Terraform credentials rotate."),
    nws("msft-nemesiis-kev", 14, "Microsoft 'NemesIIS' (CVE-2026-142748) & Exchange OWA zero-day hit CISA KEV", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "CISA KEV / MSRC", ["Exploited", "KEV", "Windows"], true, "We run Windows Server / IIS at HQ and Cloud; confirm December 2026 cumulative updates are installed.", "msft-cve-2026-142748-nemesiis", "Active exploitation of the CVSS 9.8 ASP.NET/IIS flaw began within hours of Patch Tuesday, alongside an actively exploited Exchange OWA XSS zero-day (CVE-2026-145693)."),
    nws("fortios-kev-2025-25249", 26, "FortiOS CAPWAP RCE (CVE-2025-25249) and CLI traversal (CVE-2025-61624) on CISA KEV", "https://www.fortiguard.com/psirt/FG-IR-25-084", "FortiGuard PSIRT", ["Exploited", "KEV", "Vulnerability"], true, "Four Example Co FortiGates run 7.4.7–7.4.8 or 7.2.11, below the 7.4.10 / 7.2.12 fixes.", "fortios-cve-2025-25249", "Fortinet and CISA urge upgrading FortiOS 7.4 deployments to 7.4.10+ and migrating legacy 7.2 appliances to supported branches."),
    nws("cisa-kev-cisco-bpf-f5", 38, "CISA KEV adds Cisco SEG (CVE-2026-131530), Linux BPF (CVE-2026-52910) & F5 BIG-IP", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "CISA KEV", ["Exploited", "KEV", "Linux"], false, "", "", "CISA expanded KEV with actively exploited perimeter and kernel flaws including Cisco Secure Email Gateway AsyncOS RCE and F5 BIG-IP APM (CVE-2026-145717)."),
    nws("uk-ransomware-ban", 64, "UK advances ransomware payment ban for critical infrastructure and public sector", "https://www.gov.uk/", "UK Gov / Policy", ["Ransomware", "Policy"], false, "", "", "New UK legislation restricts public-sector and critical national infrastructure ransomware payments and introduces mandatory incident reporting.")
  ]};

  const meta = {
    config: {org: "Example Co", team: "IT",
      estate: "Fictional demo estate: HQ (London, two FortiGates in HA + Windows Server/IIS), MAN (Manchester), DUB (Dublin) and LIS (Lisbon) each with a FortiGate; Cisco ASA Virtual; Mist and UniFi Wi-Fi; SentinelOne and Jamf on endpoints; Google Workspace & Microsoft 365; HashiCorp Vault & HCP Terraform; self-hosted Snipe-IT",
      sites: ["HQ", "MAN", "DUB", "LIS"],
      outOfScope: ["Production cloud accounts, which the platform team owns", "Customer-facing applications, which product security covers"]},
    stack, news,
    state: {lastRunAt: ago(2 * H), lastResult: "found", runs, sweepTaskId: "demo-sweep", everyHours: 12}
  };
  return {items, resolutions, vendors, log, meta};
}

/* ---------- Store ---------- */
let data;
const isPlain = v => !!v && typeof v === "object" && !Array.isArray(v);
function load(){
  try {
    const s = localStorage.getItem(KEY);
    if (s){
      const p = JSON.parse(s);
      if (isPlain(p) && isPlain(p.items) && isPlain(p.resolutions) && isPlain(p.vendors) && isPlain(p.log) && isPlain(p.meta) && isPlain(p.meta.stack) && isPlain(p.meta.state) && isPlain(p.meta.news)) return p;
    }
  } catch(e){}
  return seed();
}
function persist(){ try { localStorage.setItem(KEY, JSON.stringify(data)); } catch(e){} }
data = load();
const clone = v => v === undefined ? undefined : JSON.parse(JSON.stringify(v));
const subs = new Set();
const colPart = k => { const i = k.indexOf("/"); return i < 0 ? k : k.slice(0, i); };
function matchesKey(subKey, changedKey){
  if (!changedKey || subKey === changedKey) return true;
  return subKey === colPart(changedKey) || changedKey === colPart(subKey);
}
function notify(keys){
  persist();
  const list = Array.isArray(keys) ? keys : (keys ? [keys] : null);
  subs.forEach(s => { if (!list || list.some(k => matchesKey(s.key, k))){ try { s.run(); } catch(e){ console.error(e); } } });
}
const split = p => { const i = p.indexOf("/"); return [p.slice(0, i), p.slice(i + 1)]; };
const colOf = c => (data[c] = data[c] || {});
const docSnap = (id, v) => ({id, exists: v !== undefined, data: () => clone(v)});
function applyUpdate(cur, upd){
  const out = Object.assign({}, cur || {});
  for (const k of Object.keys(upd)){ if (k === "__proto__" || k === "constructor" || k === "prototype") continue; const v = upd[k]; if (v && typeof v === "object" && v.__delete__ === true) delete out[k]; else out[k] = clone(v); }
  return out;
}
const tick = fn => setTimeout(fn, 0);
function docRef(path){
  const [c, id] = split(path);
  return {
    id,
    get: async () => docSnap(id, colOf(c)[id]),
    set: async (v) => { colOf(c)[id] = clone(v); tick(() => notify(path)); },
    update: async (v) => { if (colOf(c)[id] === undefined){ const e = new Error("not found"); e.code = "not_found"; throw e; } colOf(c)[id] = applyUpdate(colOf(c)[id], v); tick(() => notify(path)); },
    delete: async () => { delete colOf(c)[id]; tick(() => notify(path)); },
    onSnapshot: (fn) => { const sub = {key: path, run: () => fn(docSnap(id, colOf(c)[id]))}; subs.add(sub); tick(sub.run); return () => subs.delete(sub); }
  };
}
function query(c, order, lim){
  const q = {
    doc: (id) => docRef(c + "/" + id),
    orderBy: (f, dir) => query(c, {f, desc: dir === "desc"}, lim),
    limit: (n) => query(c, order, n),
    where: () => q,
    add: async (v) => { const id = "d-" + Date.now() + "-" + Math.random().toString(36).slice(2, 7); colOf(c)[id] = clone(v); tick(() => notify(c + "/" + id)); return docRef(c + "/" + id); },
    get: async () => snapOf(),
    onSnapshot: (fn) => { const sub = {key: c, run: () => fn(snapOf())}; subs.add(sub); tick(sub.run); return () => subs.delete(sub); }
  };
  function snapOf(){
    const entries = Object.entries(colOf(c));
    let sliced;
    if (order){
      const keyed = entries.map(([id, v]) => ({id, v, k: String(v && v[order.f] != null ? v[order.f] : "")}));
      keyed.sort((a, b) => order.desc ? b.k.localeCompare(a.k) : a.k.localeCompare(b.k));
      sliced = (lim ? keyed.slice(0, lim) : keyed).map(e => [e.id, e.v]);
    } else sliced = lim ? entries.slice(0, lim) : entries;
    const docs = sliced.map(([id, v]) => docSnap(id, v));
    return {docs, size: docs.length, empty: !docs.length, forEach: f => docs.forEach(f)};
  }
  return q;
}
const db = {doc: docRef, collection: (c) => query(c)};

/* ---------- Canned Claude ---------- */
const pick = (prompt, tag) => {
  const t = tag.toLowerCase();
  const m = prompt.match(new RegExp("<" + t + ">\\s*(\\{[\\s\\S]*?\\})\\s*</" + t + ">")) || prompt.match(new RegExp(tag + ": (\\{[\\s\\S]*?\\})\\n\\n"));
  try { return m ? JSON.parse(m[1]) : null; } catch(e){ return null; }
};
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function stream(text, opts){
  const words = text.split(/(\s+)/); let out = "";
  for (let i = 0; i < words.length; i += 6){
    if (opts && opts.signal && opts.signal.aborted){ const e = new Error("aborted"); e.name = "AbortError"; throw e; }
    out += words.slice(i, i + 6).join(""); if (opts && opts.onText) opts.onText({text: out}); await sleep(35);
  }
  return {text: out};
}
function cannedExplain(it){
  const acts = (it.actions || []).map((a, i) => (i + 1) + ". " + a).join(" ");
  return "[Demo answer, written in advance rather than by Claude] " +
    (it.summary || it.title) + "\n\n" +
    (it.forUs || "The inventory doesn't say enough to tell whether this touches us.") + "\n\n" +
    (acts ? "Next steps: " + acts : "There is nothing to do right now; the sweep keeps watching.") + "\n\n" +
    "Done looks like every affected row in the inventory showing a fixed version, then marking this item resolved with the ticket.";
}
function cannedAsk(q){
  const ALIAS = {fortigate: "fortinet", fortigates: "fortinet", firewall: "fortinet", firewalls: "fortinet", fortios: "fortinet", asa: "asa", vpn: "asa",
    unifi: "ubiquiti", wifi: "mist", "wi-fi": "mist", edr: "sentinelone", s1: "sentinelone", router: "teltonika", routers: "teltonika", switch: "switches",
    macos: "macos", vault: "hashicorp", terraform: "hashicorp", hcp: "hashicorp", iis: "microsoft", nemesiis: "microsoft", exchange: "microsoft", entra: "microsoft", windows: "microsoft", snipeit: "snipe-it"};
  const STOP = new Set(["are", "our", "the", "any", "affected", "does", "what", "which", "how", "and", "for", "with", "have", "running", "version", "versions", "is", "we"]);
  const words = String(q).toLowerCase().split(/[^a-z0-9.\-]+/).filter(w => w.length > 2 && !STOP.has(w)).map(w => ALIAS[w] || w.replace(/s$/, ""));
  const rows = ((data.meta && data.meta.stack && data.meta.stack.groups) || []).flatMap(g => (g.items || []).map(x => x));
  const hits = rows.filter(x => words.some(w => (x.vendor + " " + x.name + " " + (x.notes || "")).toLowerCase().includes(w)));
  if (!hits.length) return "[Demo answer] Nothing in the demo inventory matches that. On the real page, Claude answers from your inventory and open radar items, and says the next sweep will pick up anything brand new.";
  const list = hits.slice(0, 6).map(x => x.vendor + " " + x.name + " (" + (Array.isArray(x.deployments) ? x.deployments : []).map(d => d.site + " " + (d.version || "version unknown")).join(", ") + ")").join("; ");
  const open = Object.entries(data.items || {}).filter(([id, it]) => it.verdict !== "clear" && !(data.resolutions && data.resolutions[id] && data.resolutions[id].status === "resolved") && hits.some(x => x.vendor && (it.tech || "").toLowerCase().includes(x.vendor.toLowerCase()))).map(([, it]) => it.title);
  return "[Demo answer] In the inventory: " + list + "." + (open.length ? " Open radar items: " + open.slice(0, 4).join("; ") + "." : " No open radar items cover it.");
}
function cannedRecs(it){
  const fix = (it.actions || []).slice(0, 5).map(a => ({step: a, detail: "Demo recommendation based on the item's listed actions."}));
  if (!fix.length) fix.push({step: "Confirm the affected rows in the inventory", detail: "Fill in any missing versions so the next sweep can give a firm verdict."});
  return {fix,
    prevent: [{step: "Set a monthly patch window for " + (it.tech || "this platform"), detail: "Track firmware releases and apply security builds within 30 days."},
              {step: "Reduce exposure of management and VPN interfaces", detail: "Limit them to trusted networks or the VPN, and alert on new admin logins."}],
    verify: [{step: "Update the inventory with the new versions", detail: "The radar re-checks the verdict on the next sweep."}]};
}
const sample = async function(prompt, opts){
  await sleep(300);
  const qm = prompt.match(/<question>\s*([\s\S]*?)\s*<\/question>/);
  if (qm) return stream(cannedAsk(qm[1]), opts);
  if (/QUESTION: /.test(prompt)) return stream(cannedAsk(prompt.split("QUESTION: ").pop()), opts);
  return stream(cannedExplain(pick(prompt, "ITEM") || {}), opts);
};
sample.json = async function(prompt){ await sleep(900); return cannedRecs(pick(prompt, "ITEM") || {}); };

/* ---------- Simulated sweep and news refresh ---------- */
const mcp = {callTool: async (server, tool, args) => {
  const id = args && args.trigger_id;
  if (id === "demo-sweep"){
    setTimeout(() => {
      const now = new Date().toISOString(), st = data.meta.state;
      st.lastRunAt = now; st.lastResult = "quiet"; delete st.sweepRequestedAt;
      st.runs = (st.runs || []).concat({at: now, result: "quiet", note: "Demo sweep: no changes"}).slice(-24);
      Object.values(data.vendors).forEach(v => { if (v.source !== "none") v.checkedAt = now; });
      data.log["l-demo-" + Date.now()] = {type: "note", title: "Demo sweep finished", note: "Simulated run; no real sources were checked.", at: now, by: null, agent: "Sweep"};
      notify(["meta/state", "vendors", "log"]);
    }, 4000);
  } else if (id === "demo-news"){
    setTimeout(() => { const n = data.meta.news, now = new Date().toISOString(); n.lastCheckedAt = now; delete n.newsRequestedAt; notify("meta/news"); }, 3000);
  }
  return {ok: true};
}};

const user = {id: async () => "demo-user", isOwner: async () => true, profiles: async (ids) => Object.fromEntries(ids.map(i => [i, {name: i === "demo-user" ? "Demo admin" : "Someone"}]))};

window.DEMO_CLAUDE = {use: async (name) => ({db, sample, user, mcp})[name] || null};

/* ---------- Demo banner ---------- */
function banner(){
  const b = document.createElement("div");
  b.className = "demo-pill"; b.setAttribute("role", "note");
  b.innerHTML = '<b>Demo</b><span>Fictional inventory · Real CVEs &amp; advisories. Edits stay in this browser.</span><button type="button">Reset</button>';
  b.querySelector("button").addEventListener("click", () => { try { localStorage.removeItem(KEY); } catch(e){} location.reload(); });
  document.body.appendChild(b);
}
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", banner); else banner();
})();

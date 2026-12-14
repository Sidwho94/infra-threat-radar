/* Demo runtime for Infra Threat Radar.
   Stands in for claude.ai's window.claude so the page runs on any static host (GitHub Pages).
   Everything here is FICTIONAL: the organisation, sites, versions, advisories (DEMO- ids), incidents and news.
   Changes are kept in this browser only (localStorage) and can be reset. */
(function(){
"use strict";
const KEY = "itr-demo-v1";
const H = 3600000, D = 24 * H;
const iso = ms => new Date(ms).toISOString();

function seed(){
  const now = Date.now(), ago = ms => iso(now - ms);
  const dep = (site, version, note) => ({site, version, note: note || ""});
  const row = (vendor, name, deployments, notes) => ({vendor, name, notes: notes || "", deployments,
    sites: [...new Set(deployments.map(d => d.site))], version: deployments.length === 1 ? deployments[0].version : ""});
  const stack = {groups: [
    {name: "Network edge", area: "edge", items: [
      row("Fortinet", "HQ-FW-1", [dep("HQ", "7.4.4")], "FortiGate 200F, HA primary."),
      row("Fortinet", "HQ-FW-2", [dep("HQ", "7.4.4")], "FortiGate 200F, HA secondary."),
      row("Fortinet", "MAN-FW-1", [dep("MAN", "7.2.8")], "FortiGate 100F."),
      row("Fortinet", "DUB-FW-1", [dep("DUB", "7.4.3")], "FortiGate 60F."),
      row("Fortinet", "LIS-FW-1", [dep("LIS", "")], "FortiGate 60F. Version not recorded yet."),
      row("Fortinet", "FortiGate Cloud", [dep("Cloud", "SaaS")], "Central logging and config backups."),
      row("Cisco", "ASA Virtual", [dep("Cloud", "9.20.2")], "Remote-access VPN head-end."),
      row("Teltonika", "RutOS", [dep("MAN", "7.08"), dep("DUB", "7.08"), dep("LIS", "7.10")], "4G/5G failover routers.")
    ]},
    {name: "Wi-Fi & OOB", area: "lan", items: [
      row("Juniper", "Mist Cloud", [dep("Cloud", "SaaS")], "Wi-Fi at HQ and MAN."),
      row("Ubiquiti", "UniFi OS (gateway)", [dep("LIS", "4.0.6")]),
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
      row("Atlassian", "Jira and Confluence Cloud", [dep("Cloud", "SaaS")]),
      row("Slack", "Slack", [dep("Cloud", "SaaS")]),
      row("Miro", "Miro", [dep("Cloud", "SaaS")]),
      row("1Password", "1Password Business", [dep("Cloud", "SaaS")]),
      row("Northwind", "Northwind Helpdesk", [dep("Cloud", "SaaS")], "Fictional helpdesk SaaS used in this demo.")
    ]},
    {name: "Cloud", area: "cloud", items: [
      row("Snipe-IT", "Snipe-IT", [dep("Cloud", "7.1.15")], "Asset register, self-hosted."),
      row("Example Co IT", "Asset sync job", [dep("Cloud", "1.4.0")], "Nightly asset sync, owned by IT.")
    ]}
  ]};

  const src = (title, primary) => ({title, url: "https://example.com/demo-advisory", primary: !!primary});
  const items = {
    "demo-fortios-sslvpn": {title: "FortiOS SSL-VPN heap overflow allows remote code execution", kind: "vulnerability", area: "edge", severity: "critical", verdict: "affected",
      exploited: true, kev: true, verified: true, cve: "DEMO-2026-0001", tech: "Fortinet FortiOS",
      running: "HQ-FW-1 7.4.4, HQ-FW-2 7.4.4, MAN-FW-1 7.2.8, DUB-FW-1 7.4.3, LIS-FW-1 unknown", fixed: "7.4.6 / 7.2.11", sites: ["HQ", "MAN", "DUB", "LIS"],
      published: ago(2 * D), foundAt: ago(2 * D - 3 * H), updatedAt: ago(5 * H),
      summary: "Fictional example. A heap overflow in the SSL-VPN daemon lets an unauthenticated attacker run code on the firewall. The vendor reports limited exploitation.",
      forUs: "All four recorded FortiGates are below the fixed builds. LIS-FW-1 has no version in the inventory, so confirm it first. Exposure depends on SSL-VPN being enabled.",
      actions: ["Confirm whether SSL-VPN is enabled on each FortiGate", "Upgrade HQ-FW-2 then HQ-FW-1 to 7.4.6", "Upgrade MAN-FW-1 to 7.2.11 and DUB-FW-1 to 7.4.6", "Record LIS-FW-1's version and upgrade if needed"],
      evidence: ["Inventory: four FortiGates below the fixed builds", "Vendor advisory lists 7.4.0–7.4.5 and 7.2.0–7.2.10 as affected"],
      sources: [src("Vendor advisory (demo)", true), src("KEV entry (demo)", true)]},
    "demo-rutos-injection": {title: "RutOS web UI command injection for authenticated users", kind: "vulnerability", area: "edge", severity: "medium", verdict: "affected",
      exploited: false, kev: false, verified: true, cve: "DEMO-2026-0002", tech: "Teltonika RutOS", running: "MAN 7.08, DUB 7.08, LIS 7.10", fixed: "7.09", sites: ["MAN", "DUB"],
      published: ago(4 * D), foundAt: ago(4 * D), updatedAt: ago(4 * D),
      summary: "Fictional example. An authenticated user of the router's web interface can inject OS commands.",
      forUs: "MAN and DUB run 7.08, below the fix. LIS is on 7.10 and not affected.",
      actions: ["Upgrade MAN and DUB routers to 7.09 or later", "Confirm the web UI is not reachable from WAN"],
      evidence: ["Inventory: RutOS 7.08 at MAN and DUB"], sources: [src("Vendor advisory (demo)", true)]},
    "demo-s1-windows-lpe": {title: "SentinelOne Windows agent local privilege escalation", kind: "vulnerability", area: "endpoint", severity: "high", verdict: "affected",
      exploited: false, kev: false, verified: true, cve: "DEMO-2026-0003", tech: "SentinelOne Agent (Windows)", running: "24.1.5", fixed: "24.1.6", sites: ["Endpoints"],
      published: ago(6 * D), foundAt: ago(6 * D), updatedAt: ago(1 * D),
      summary: "Fictional example. A local user can abuse an installer component to gain SYSTEM rights.",
      forUs: "The Windows agent is on 24.1.5; the fix is in 24.1.6. macOS and Linux agents are not affected.",
      actions: ["Move the Windows upgrade policy to 24.1.6", "Check the rollout reached all Windows devices"],
      evidence: ["Inventory: Windows agent 24.1.5"], sources: [src("Vendor advisory (demo)", true)]},
    "demo-asa-webvpn-dos": {title: "Cisco ASA WebVPN crafted request can reload the device", kind: "vulnerability", area: "edge", severity: "high", verdict: "check",
      exploited: false, kev: false, verified: true, cve: "DEMO-2026-0004", tech: "Cisco ASA Virtual", running: "9.20.2", fixed: "9.20.3", sites: ["Cloud"],
      published: ago(3 * D), foundAt: ago(3 * D), updatedAt: ago(3 * D),
      summary: "Fictional example. A crafted HTTPS request to WebVPN can cause a reload. Only devices with WebVPN enabled are affected.",
      forUs: "ASA Virtual is on 9.20.2, below the fix. Whether it is exposed depends on WebVPN being enabled, which the radar can't see.",
      actions: ["Check whether WebVPN is enabled", "If it is, schedule the 9.20.3 upgrade"], evidence: [], sources: [src("Vendor advisory (demo)", true)]},
    "demo-chrome-v8": {title: "Chrome V8 type confusion exploited in the wild", kind: "vulnerability", area: "endpoint", severity: "high", verdict: "check",
      exploited: true, kev: true, verified: true, cve: "DEMO-2026-0005", tech: "Google Chrome", running: "", fixed: "131.0.6778.204", sites: ["Endpoints"],
      published: ago(1 * D), foundAt: ago(20 * H), updatedAt: ago(20 * H),
      summary: "Fictional example. A type confusion bug in V8 is being exploited through malicious web pages.",
      forUs: "Chrome is in the inventory but its version varies by device. Check the fleet has updated.",
      actions: ["Check the Chrome version report in your device management console", "Force a relaunch for devices below the fix"], evidence: [], sources: [src("Browser release notes (demo)", true)]},
    "demo-opengear-ssh": {title: "Opengear console server SSH key exchange weakness", kind: "vulnerability", area: "lan", severity: "medium", verdict: "check",
      exploited: false, kev: false, verified: false, cve: "DEMO-2026-0006", tech: "Opengear OM1200", running: "HQ 24.07, MAN unknown", fixed: "24.11", sites: ["HQ", "MAN"],
      published: ago(9 * D), foundAt: ago(9 * D), updatedAt: ago(9 * D),
      summary: "Fictional example. Older firmware still offers a weak SSH key exchange that allows downgrade on a hostile network.",
      forUs: "HQ runs 24.07, below the fix. MAN's version is not recorded.",
      actions: ["Record MAN's firmware version", "Plan the 24.11 upgrade for both"], evidence: [], sources: [src("Community report (demo)", false)]},
    "demo-unifi-ap": {title: "UniFi access point firmware fixes a Wi-Fi stack crash", kind: "vulnerability", area: "lan", severity: "low", verdict: "watch",
      exploited: false, kev: false, verified: true, cve: "DEMO-2026-0007", tech: "Ubiquiti UniFi access points", running: "DUB 6.6.77, LIS 6.6.55", fixed: "6.6.77", sites: ["LIS"],
      published: ago(12 * D), foundAt: ago(12 * D), updatedAt: ago(2 * D),
      summary: "Fictional example. Malformed management frames can crash the AP's radio stack until reboot.",
      forUs: "DUB is already on the fixed build. LIS is one release behind; low risk, update at the next window.",
      actions: ["Update LIS access points at the next maintenance window"], evidence: [], sources: [src("Release notes (demo)", true)]},
    "demo-catalyst-clear": {title: "IOS XE web UI privilege escalation", kind: "vulnerability", area: "lan", severity: "critical", verdict: "clear",
      exploited: false, kev: false, verified: true, cve: "DEMO-2026-0008", tech: "Cisco Catalyst 9200 switches", running: "HQ 17.9.4, MAN 17.9.4", fixed: "17.9.4", sites: ["HQ", "MAN"],
      published: ago(10 * D), foundAt: ago(10 * D), updatedAt: ago(10 * D),
      summary: "Fictional example. An unauthenticated user of the HTTP server can create an admin account.",
      forUs: "Both switch stacks are already on 17.9.4, the fixed build.", actions: [], evidence: [], sources: [src("Vendor advisory (demo)", true)]},
    "demo-northwind-breach": {title: "Northwind Helpdesk reports unauthorised access to support tickets", kind: "breach", area: "identity", severity: "high", verdict: "check",
      exploited: true, kev: false, verified: true, cve: "", tech: "Northwind Helpdesk", running: "SaaS", fixed: "", sites: ["Cloud"],
      published: ago(1 * D), foundAt: ago(22 * H), updatedAt: ago(6 * H),
      summary: "Fictional vendor and incident. An attacker used a stolen support-engineer session to read customer tickets for two days.",
      forUs: "We use Northwind Helpdesk. Check whether tickets contained credentials or API keys and rotate any that did.",
      actions: ["Search tickets from the affected window for secrets", "Rotate any secrets found", "Review Northwind admin sign-ins"], evidence: [], sources: [src("Vendor notice (demo)", true)]},
    "demo-workspace-phish": {title: "Consent-phishing campaign targets Google Workspace admins", kind: "attack", area: "identity", severity: "medium", verdict: "watch",
      exploited: true, kev: false, verified: false, cve: "", tech: "Google Workspace", running: "SaaS", fixed: "", sites: ["Cloud"],
      published: ago(2 * D), foundAt: ago(2 * D), updatedAt: ago(2 * D),
      summary: "Fictional example. Lures impersonating a shared-document notice ask admins to approve an OAuth app with broad scopes.",
      forUs: "We use Workspace for identity. Nothing to patch, but check third-party app access controls.",
      actions: ["Restrict unconfigured third-party apps", "Review recently authorised OAuth apps"], evidence: [], sources: [src("Threat report (demo)", false)]},
    "demo-slack-token": {title: "Leaked Slack tokens found in public code repositories", kind: "signal", area: "identity", severity: "low", verdict: "watch",
      exploited: false, kev: false, verified: false, cve: "", tech: "Slack", running: "SaaS", fixed: "", sites: ["Cloud"],
      published: ago(5 * D), foundAt: ago(5 * D), updatedAt: ago(5 * D),
      summary: "Fictional example. Researchers found bot tokens committed to public repositories across many organisations.",
      forUs: "No sign of ours, but worth a secret-scan of internal repos.", actions: ["Run a secret scan for Slack tokens"], evidence: [], sources: [src("Research blog (demo)", false)]},
    "demo-snipeit-xss": {title: "Snipe-IT stored XSS in asset notes", kind: "vulnerability", area: "cloud", severity: "medium", verdict: "affected",
      exploited: false, kev: false, verified: true, cve: "DEMO-2026-0009", tech: "Snipe-IT", running: "7.1.15", fixed: "7.1.16", sites: ["Cloud"],
      published: ago(8 * D), foundAt: ago(8 * D), updatedAt: ago(8 * D),
      summary: "Fictional example. A user who can edit assets can store script in the notes field that runs for other viewers.",
      forUs: "Snipe-IT is on 7.1.15, one release below the fix.", actions: ["Upgrade Snipe-IT to 7.1.16"], evidence: [], sources: [src("Release notes (demo)", true)]},
    "demo-mist-outage": {title: "Mist Cloud EU region had delayed telemetry", kind: "vendor", area: "lan", severity: "low", verdict: "watch",
      exploited: false, kev: false, verified: true, cve: "", tech: "Juniper Mist Cloud", running: "SaaS", fixed: "", sites: ["Cloud"],
      published: ago(3 * D), foundAt: ago(3 * D), updatedAt: ago(3 * D),
      summary: "Fictional example. Dashboards lagged for about an hour; network traffic was not affected.",
      forUs: "Wi-Fi at HQ and MAN kept working; only reporting was delayed.", actions: [], evidence: [], sources: [src("Status page (demo)", true)]},
    "demo-1password-cli": {title: "1Password CLI could log secrets in debug mode", kind: "vulnerability", area: "identity", severity: "low", verdict: "affected",
      exploited: false, kev: false, verified: true, cve: "DEMO-2026-0010", tech: "1Password Business", running: "SaaS", fixed: "CLI 2.30.1", sites: ["Cloud"],
      published: ago(15 * D), foundAt: ago(15 * D), updatedAt: ago(7 * D),
      summary: "Fictional example. Running the CLI with debug logging could write item values to the terminal log.",
      forUs: "Resolved in the demo: the team updated the CLI on admin machines.", actions: ["Update the CLI to 2.30.1"], evidence: [], sources: [src("Release notes (demo)", true)]}
  };

  const vendors = {
    "fortinet-cloud": {name: "FortiCloud", url: "https://status.forticloud.com/", source: "official", status: "ok", note: "All services operational.", checkedAt: ago(40 * 60000)},
    "unifi": {name: "UniFi cloud", url: "https://status.ui.com/", source: "official", status: "ok", note: "No open incidents.", checkedAt: ago(40 * 60000)},
    "mist": {name: "Juniper Mist", url: "https://status.mist.com/", source: "official", status: "ok", note: "EU region recovered after delayed telemetry.", region: "EU", checkedAt: ago(40 * 60000)},
    "workspace": {name: "Google Workspace", url: "https://www.google.com/appsstatus/dashboard/", source: "official", status: "ok", note: "No issues for Gmail, Drive or Meet.", components: ["Gmail", "Drive", "Meet"], checkedAt: ago(40 * 60000)},
    "atlassian": {name: "Atlassian", url: "https://status.atlassian.com/", source: "official", status: "ok", note: "Jira and Confluence operational.", components: ["Jira", "Confluence"], checkedAt: ago(40 * 60000)},
    "slack": {name: "Slack", url: "https://slack-status.com/", source: "official", status: "ok", note: "No incidents.", checkedAt: ago(40 * 60000)},
    "northwind": {name: "Northwind Helpdesk (fictional)", url: "https://example.com/status", source: "official", status: "degraded", note: "Fictional: ticket search slow while the vendor investigates.", checkedAt: ago(40 * 60000)},
    "opengear": {name: "Opengear Lighthouse", url: "", source: "none", status: "unchecked", note: "No public page; check manually."}
  };

  const resolutions = {
    "demo-1password-cli": {status: "resolved", outcome: "patched", ticket: "DEMO-142", note: "CLI updated on all admin Macs.", at: ago(7 * D), by: "demo-user", title: items["demo-1password-cli"].title}
  };

  let n = 0; const log = {};
  const L = (msAgo, e) => { log["l-demo-" + (++n)] = Object.assign({at: ago(msAgo), by: null, agent: "Sweep"}, e); };
  L(5 * H, {type: "verdict", item: "demo-fortios-sslvpn", title: items["demo-fortios-sslvpn"].title, from: "check", to: "affected", note: "Exploitation confirmed by the vendor"});
  L(6 * H, {type: "added", item: "demo-northwind-breach", title: items["demo-northwind-breach"].title});
  L(20 * H, {type: "added", item: "demo-chrome-v8", title: items["demo-chrome-v8"].title});
  L(1 * D + 2 * H, {type: "status", title: "Northwind Helpdesk (fictional)", from: "ok", to: "degraded", note: "Ticket search slow"});
  L(2 * D - 3 * H, {type: "added", item: "demo-fortios-sslvpn", title: items["demo-fortios-sslvpn"].title});
  L(3 * D, {type: "inventory", title: "Teltonika RutOS", from: "7.08", to: "7.10", note: "LIS router upgraded to 7.10", by: "demo-user", agent: null});
  L(7 * D, {type: "resolved", item: "demo-1password-cli", title: items["demo-1password-cli"].title, outcome: "patched", ticket: "DEMO-142", note: "CLI updated on all admin Macs.", by: "demo-user", agent: null});

  const runs = [];
  for (let i = 9; i >= 0; i--) runs.push({at: ago(i * 12 * H + 2 * H), result: i === 0 || i === 4 ? "found" : "quiet", note: i === 0 ? "1 new, 1 verdict change" : i === 4 ? "1 new" : "No changes"});

  const nws = (id, hAgo, title, tags, stack, why, item, summary) => ({id, title, url: "https://example.com/demo-news/" + id, source: "Demo Wire", published: ago(hAgo * H), summary, tags, stack, why: why || "", item: item || ""});
  const news = {updatedAt: ago(50 * 60000), lastCheckedAt: ago(50 * 60000), newsTaskId: "demo-news", items: [
    nws("fortios-sslvpn-exploited", 6, "Attackers exploiting FortiOS SSL-VPN flaw (demo)", ["Exploited", "KEV"], true, "Our FortiGates run SSL-VPN-capable builds below the fix.", "demo-fortios-sslvpn", "Fictional story. Exploitation of the SSL-VPN overflow has been seen against exposed firewalls."),
    nws("northwind-tickets", 22, "Helpdesk vendor Northwind discloses ticket access (demo)", ["Breach"], true, "We use Northwind Helpdesk for IT tickets.", "demo-northwind-breach", "Fictional story. A stolen support session exposed customer tickets."),
    nws("ransomware-esxi", 30, "Ransomware group shifts to hypervisor targets (demo)", ["Ransomware"], false, "", "", "Fictional story. A ransomware crew is targeting virtualisation hosts directly."),
    nws("ai-agent-prompt-injection", 48, "Prompt injection in AI agents reads private repos (demo)", ["AI"], false, "", "", "Fictional story. Researchers show agents following instructions hidden in issues."),
    nws("dns-hijack-campaign", 70, "DNS hijacking campaign hits registrar accounts (demo)", ["DNS", "Identity"], false, "", "", "Fictional story. Weak registrar MFA let attackers repoint domains.")
  ]};

  const meta = {
    config: {org: "Example Co", team: "IT",
      estate: "Fictional demo estate: HQ (London, two FortiGates in HA), MAN (Manchester), DUB (Dublin) and LIS (Lisbon) each with a FortiGate; Cisco ASA Virtual for remote access; Mist and UniFi Wi-Fi; SentinelOne and Jamf on endpoints; Google Workspace for identity",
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
    unifi: "ubiquiti", wifi: "mist", "wi-fi": "mist", edr: "sentinelone", s1: "sentinelone", router: "teltonika", routers: "teltonika", switch: "switches"};
  const STOP = new Set(["are", "our", "the", "any", "affected", "does", "what", "which", "how", "and", "for", "with", "have", "running", "version", "versions", "is", "we"]);
  const words = String(q).toLowerCase().split(/[^a-z0-9.\-]+/).filter(w => w.length > 2 && !STOP.has(w)).map(w => ALIAS[w] || w.replace(/s$/, ""));
  const rows = ((data.meta && data.meta.stack && data.meta.stack.groups) || []).flatMap(g => (g.items || []).map(x => x));
  const hits = rows.filter(x => words.some(w => (x.vendor + " " + x.name + " " + (x.notes || "")).toLowerCase().includes(w)));
  if (!hits.length) return "[Demo answer] Nothing in the demo inventory matches that. On the real page, Claude answers from your inventory and open radar items, and says the next sweep will pick up anything brand new.";
  const list = hits.slice(0, 6).map(x => x.vendor + " " + x.name + " (" + (Array.isArray(x.deployments) ? x.deployments : []).map(d => d.site + " " + (d.version || "version unknown")).join(", ") + ")").join("; ");
  const open = Object.entries(data.items || {}).filter(([id, it]) => !(data.resolutions && data.resolutions[id] && data.resolutions[id].status === "resolved") && hits.some(x => x.vendor && (it.tech || "").toLowerCase().includes(x.vendor.toLowerCase()))).map(([, it]) => it.title);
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
  b.innerHTML = '<b>Demo</b><span>Fictional data. Changes stay in this browser.</span><button type="button">Reset</button>';
  b.querySelector("button").addEventListener("click", () => { try { localStorage.removeItem(KEY); } catch(e){} location.reload(); });
  document.body.appendChild(b);
}
if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", banner); else banner();
})();

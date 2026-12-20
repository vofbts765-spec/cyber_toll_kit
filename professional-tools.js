/* CyberALFA Professional Security Tools
 * Local-first analysis. The only external lookups are explicit user-triggered
 * OSV package/version queries and passive public DNS/RDAP records.
 */
const $ = (id) => document.getElementById(id);
const out = (id, value) => { const node = $(id); if (node) node.textContent = String(value ?? ""); };
const safeJson = (value, label) => { try { return JSON.parse(value); } catch (error) { throw new Error(`${label} is not valid JSON: ${error.message}`); } };
const unique = (items) => [...new Set(items)];

// ---------------------------------------------------------------------------
// 1) Dependency vulnerability review (OSV.dev, only after explicit consent)
// ---------------------------------------------------------------------------
function semverExact(value) {
  const text = String(value || "").trim();
  return /^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(text) ? text.replace(/^v/, "") : "";
}
function componentFromPurl(purl) {
  const m = String(purl || "").match(/^pkg:(npm|pypi)\/([^@?#]+)(?:@([^?#]+))?/i);
  if (!m) return null;
  const ecosystem = m[1].toLowerCase() === "npm" ? "npm" : "PyPI";
  return { name: decodeURIComponent(m[2]).replace(/%2f/ig, "/"), version: m[3] ? decodeURIComponent(m[3]) : "", ecosystem };
}
function collectDependencies(root) {
  const found = new Map();
  const add = (name, version, ecosystem = "npm", source = "manifest") => {
    const exact = semverExact(version);
    const key = `${ecosystem}:${name}@${exact || String(version || "unresolved")}`;
    if (!found.has(key)) found.set(key, { name: String(name).slice(0, 180), version: exact, rawVersion: String(version || ""), ecosystem, source });
  };
  if (root?.lockfileVersion && root?.packages && typeof root.packages === "object") {
    for (const [path, item] of Object.entries(root.packages)) {
      if (!path || !path.includes("node_modules/") || !item?.name && !path) continue;
      const name = item.name || path.split("node_modules/").pop();
      if (name && item.version) add(name, item.version, "npm", "package-lock");
    }
  }
  if (root?.dependencies && typeof root.dependencies === "object" && !Array.isArray(root.dependencies)) {
    for (const [name, value] of Object.entries(root.dependencies)) {
      if (value && typeof value === "object" && value.version) add(name, value.version, "npm", "lock dependency");
      else if (typeof value === "string") add(name, value, "npm", "package.json");
    }
  }
  if (root?.components && Array.isArray(root.components)) {
    for (const item of root.components) {
      const parsed = componentFromPurl(item.purl);
      if (parsed?.version || item.version) add(parsed?.name || item.name, parsed?.version || item.version, parsed?.ecosystem || "npm", "CycloneDX");
    }
  }
  if (Array.isArray(root?.packages)) {
    for (const item of root.packages) {
      const purl = (item.externalRefs || []).find(x => /purl/i.test(x.referenceType || x.type || ""))?.referenceLocator;
      const parsed = componentFromPurl(purl);
      if (parsed) add(parsed.name || item.name, parsed.version || item.versionInfo, parsed.ecosystem, "SPDX");
    }
  }
  return [...found.values()];
}
async function getOsvDetails(id) {
  const response = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, { headers: { Accept: "application/json" } });
  if (!response.ok) throw new Error(`OSV detail request failed (${response.status})`);
  return response.json();
}
async function queryOsvBatch(items) {
  const response = await fetch("https://api.osv.dev/v1/querybatch", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ queries: items.map(item => ({ package: { name: item.name, ecosystem: item.ecosystem }, version: item.version })) })
  });
  if (!response.ok) throw new Error(`OSV query failed (${response.status}).`);
  return response.json();
}
function advisorySeverity(vuln) {
  const db = vuln.database_specific || {};
  if (typeof db.severity === "string" && db.severity) return db.severity.toUpperCase();
  const cvss = (vuln.severity || []).find(item => item.score)?.score;
  return cvss ? `CVSS ${cvss}` : "Not supplied";
}
function advisoryFixes(vuln, pkgName) {
  const fixes = [];
  for (const affected of vuln.affected || []) {
    const names = [affected.package?.name, affected.package?.purl].filter(Boolean).join(" ");
    if (pkgName && names && !names.toLowerCase().includes(pkgName.toLowerCase())) continue;
    for (const range of affected.ranges || []) for (const event of range.events || []) if (event.fixed) fixes.push(event.fixed);
  }
  return unique(fixes).slice(0, 6);
}
$("runOsvReview")?.addEventListener("click", async () => {
  const status = $("osvStatus");
  try {
    const parsed = safeJson($("osvManifest").value, "Dependency input");
    const dependencies = collectDependencies(parsed);
    const exact = dependencies.filter(item => item.version);
    const skipped = dependencies.filter(item => !item.version);
    if (!exact.length) throw new Error("No exact resolved package versions were found. Use package-lock.json or a resolved CycloneDX/SPDX SBOM, not version ranges from package.json.");
    if (exact.length > 200) throw new Error("For this browser request, the inventory is limited to 200 exact package versions. Reduce the SBOM or lockfile sample.");
    if (!confirm(`Send ${exact.length} package names and exact versions to the public OSV.dev vulnerability service? No source code, credentials or complete file will be uploaded.`)) return;
    const button = $("runOsvReview"); button.disabled = true; if (status) status.textContent = "Querying OSV.dev…";
    const batch = await queryOsvBatch(exact);
    const ids = unique((batch.results || []).flatMap(result => (result.vulns || []).map(v => v.id))).slice(0, 60);
    const details = [];
    for (let i = 0; i < ids.length; i += 5) {
      const group = await Promise.all(ids.slice(i, i + 5).map(id => getOsvDetails(id).catch(error => ({ id, _error: error.message }))));
      details.push(...group);
    }
    const byId = new Map(details.map(item => [item.id, item]));
    const lines = [`OSV.DEV DEPENDENCY REVIEW`, `Exact package versions checked: ${exact.length}`, `Packages with known OSV matches: ${(batch.results || []).filter(x => (x.vulns || []).length).length}`, `Advisory details fetched: ${details.filter(x => !x._error).length}`, `Version ranges skipped (not resolved): ${skipped.length}`, ""];
    (batch.results || []).forEach((result, index) => {
      const pkg = exact[index]; const vulns = result.vulns || [];
      if (!vulns.length) return;
      lines.push(`${pkg.name}@${pkg.version} (${pkg.ecosystem})`);
      vulns.forEach(ref => {
        const vuln = byId.get(ref.id);
        if (!vuln || vuln._error) { lines.push(`  ${ref.id} · details unavailable`); return; }
        lines.push(`  ${ref.id} · ${advisorySeverity(vuln)}`);
        if (vuln.summary) lines.push(`  ${String(vuln.summary).slice(0, 260)}`);
        const fixes = advisoryFixes(vuln, pkg.name);
        if (fixes.length) lines.push(`  Fixed version(s) listed: ${fixes.join(", ")}`);
        if (vuln.references?.[0]?.url) lines.push(`  Reference: ${vuln.references[0].url}`);
      });
      lines.push("");
    });
    if (!lines.some(line => /^[A-Za-z0-9@][^\n]*@\d/.test(line))) lines.push("No OSV advisories were returned for the queried exact package versions.");
    if (skipped.length) lines.push("\nUNRESOLVED VERSIONS (not queried):", ...skipped.slice(0, 30).map(p => `  ${p.name}: ${p.rawVersion || "version missing"}`));
    lines.push("\nScope: OSV data is advisory matching, not proof that the application is exploitable. Check affected ranges, reachability, deployment context and the upstream advisory before prioritizing remediation.");
    out("osvOutput", lines.join("\n")); if (status) status.textContent = "OSV review completed. Check each advisory and its affected range.";
  } catch (error) { out("osvOutput", `Review could not be completed: ${error.message}`); if (status) status.textContent = "Review incomplete."; }
  finally { const button = $("runOsvReview"); if (button) button.disabled = false; }
});

// ---------------------------------------------------------------------------
// 2) HTTP response and OpenAPI configuration review (offline / pasted input)
// ---------------------------------------------------------------------------
function parseHeaderBlock(source) {
  const lines = String(source || "").split(/\r?\n/); const headers = new Map();
  for (const line of lines) {
    const match = line.match(/^\s*([^:#]+):\s*(.*)$/);
    if (match) { const key = match[1].trim().toLowerCase(); headers.set(key, [...(headers.get(key) || []), match[2].trim()]); }
  }
  return headers;
}
function analyzeHttpHeaders(source) {
  const h = parseHeaderBlock(source); const findings = [];
  const has = key => h.has(key); const get = key => (h.get(key) || []).join("; ");
  const add = (level, name, evidence, impact, action) => findings.push({ level, name, evidence, impact, action });
  if (!has("strict-transport-security")) add("Review", "HSTS not visible", "No Strict-Transport-Security header was pasted.", "HTTPS downgrade protection may not be advertised for this response context.", "For public HTTPS sites, consider an appropriate max-age after confirming all subdomains support HTTPS.");
  else if (!/max-age\s*=\s*(\d+)/i.test(get("strict-transport-security")) || Number(get("strict-transport-security").match(/max-age\s*=\s*(\d+)/i)?.[1] || 0) < 15552000) add("Review", "HSTS max-age is short or missing", get("strict-transport-security"), "The policy may provide only limited persistence.", "Review HSTS rollout requirements and increase max-age only after staged validation.");
  if (!has("content-security-policy")) add("Review", "CSP not visible", "No Content-Security-Policy header was pasted.", "Browser-side content restrictions may be missing from this response.", "Design a nonce/hash-based policy appropriate to the application; test in report-only mode first.");
  else if (/unsafe-inline|unsafe-eval|default-src\s+\*/i.test(get("content-security-policy"))) add("Context", "Broad CSP source expression", get("content-security-policy").slice(0, 350), "Broad script sources can weaken CSP depending on directive, browser and application behaviour.", "Review whether the expression is necessary; prefer nonces/hashes and narrow origins.");
  if (!has("x-content-type-options") || !/nosniff/i.test(get("x-content-type-options"))) add("Review", "MIME sniffing control not confirmed", get("x-content-type-options") || "Header absent", "Browsers may apply MIME sniffing behaviour in some contexts.", "Set X-Content-Type-Options: nosniff where appropriate and serve accurate Content-Type values.");
  if (!has("referrer-policy")) add("Review", "Referrer policy not visible", "Referrer-Policy header absent.", "URLs may disclose more referrer information than intended, depending on browser defaults.", "Choose a policy such as strict-origin-when-cross-origin based on application needs.");
  if (!has("permissions-policy")) add("Context", "Permissions Policy not visible", "Permissions-Policy header absent.", "Browser features are not explicitly limited by this response.", "Consider restricting features the application does not use.");
  const origin = get("access-control-allow-origin"); const credentials = get("access-control-allow-credentials");
  if (origin === "*" && /true/i.test(credentials)) add("Review", "CORS wildcard with credentials flag", `Access-Control-Allow-Origin: ${origin}; Access-Control-Allow-Credentials: ${credentials}`, "Browsers reject wildcard origin with credentialed CORS, but related endpoint trust assumptions still need review.", "Use an explicit allowlist and verify that server-side origin reflection is constrained.");
  else if (origin === "*") add("Context", "Wildcard CORS origin", "Access-Control-Allow-Origin: *", "Any origin can read responses that are intentionally public; this is not automatically a vulnerability.", "Confirm the endpoint contains no private, user-specific or otherwise sensitive data.");
  if (h.has("set-cookie")) {
    for (const cookie of h.get("set-cookie")) {
      const flags = cookie.toLowerCase(); const missing = [!flags.includes("; secure") ? "Secure" : "", !flags.includes("; httponly") ? "HttpOnly" : "", !/;\s*samesite=/i.test(cookie) ? "SameSite" : ""].filter(Boolean);
      if (missing.length) add("Review", "Cookie attributes need review", `Set-Cookie: ${cookie.slice(0, 220)}`, `Missing attributes in this pasted cookie: ${missing.join(", ")}. Cookie purpose matters; HttpOnly is not applicable to every cookie.`, "Set Secure for HTTPS cookies; use HttpOnly for server-managed secrets; choose SameSite based on cross-site flows.");
    }
  }
  if (/no-store/i.test(get("cache-control"))) add("Good", "No-store cache directive present", get("cache-control"), "The response asks caches not to store the content.", "Confirm this is appropriate for sensitive responses and that intermediaries comply.");
  else add("Context", "Cache policy needs context review", get("cache-control") || "Cache-Control absent", "Sensitive responses may require explicit cache controls.", "Use private/no-store where data sensitivity and caching requirements call for it.");
  return findings;
}
function analyzeOpenApi(spec) {
  const findings = []; const add = (level, title, evidence, recommendation) => findings.push({ level, title, evidence, recommendation });
  if (!spec || typeof spec !== "object" || !spec.paths) throw new Error("OpenAPI JSON must include a paths object.");
  const servers = Array.isArray(spec.servers) ? spec.servers : [];
  if (!servers.length) add("Review", "No root server definition", "The document does not declare root-level servers.", "Confirm the deployment base URL and HTTPS requirements outside this document.");
  for (const server of servers) if (server.url && !/^https:\/\//i.test(server.url) && !/^\{/.test(server.url)) add("Review", "Non-HTTPS or templated server URL", server.url, "Verify TLS termination and environment-specific server variables.");
  const schemes = Object.keys(spec.components?.securitySchemes || {});
  if (!schemes.length) add("Review", "No security schemes declared", "components.securitySchemes is empty or absent.", "Document the actual authentication scheme if the API requires authentication.");
  if (!Array.isArray(spec.security) || !spec.security.length) add("Context", "No global security requirement", "The root security array is absent or empty.", "Public APIs may be intentional; inspect endpoint-by-endpoint access requirements.");
  const methods = new Set(["get", "post", "put", "patch", "delete", "options", "head", "trace"]); let operations = 0; let unsecured = 0; let missingIds = 0;
  for (const [path, item] of Object.entries(spec.paths)) for (const [method, operation] of Object.entries(item || {})) if (methods.has(method.toLowerCase())) {
    operations++; if (!Array.isArray(operation.security) ? !(Array.isArray(spec.security) && spec.security.length) : operation.security.length === 0) unsecured++;
    if (!operation.operationId) missingIds++;
  }
  if (unsecured) add("Context", "Operations without declared security", `${unsecured} of ${operations} operations have no effective security requirement in the document.`, "Confirm public access is intentional; an OpenAPI omission does not establish an authorization flaw.");
  if (missingIds) add("Info", "Operations lack operationId", `${missingIds} operations have no operationId.`, "Add stable operation IDs to improve traceability and generated-client behaviour.");
  if (!operations) add("Review", "No HTTP operations discovered", "No standard path operations were found.", "Check the OpenAPI version and document structure.");
  return { findings, operations, schemes: schemes.length };
}
$("runHttpApiReview")?.addEventListener("click", () => {
  try {
    const mode = $("httpApiMode").value; const source = $("httpApiInput").value;
    if (!source.trim()) throw new Error("Paste a response header block or OpenAPI JSON first.");
    let result;
    if (mode === "openapi") {
      const spec = safeJson(source, "OpenAPI document"); const analysis = analyzeOpenApi(spec);
      result = [`OPENAPI REVIEW`, `Operations found: ${analysis.operations}`, `Security schemes declared: ${analysis.schemes}`, "", ...analysis.findings.map(f => `${f.level}: ${f.title}\nEvidence: ${f.evidence}\nReview: ${f.recommendation}`)];
    } else {
      const findings = analyzeHttpHeaders(source); result = ["HTTP RESPONSE HEADER REVIEW", "", ...findings.map(f => `${f.level}: ${f.name}\nEvidence: ${f.evidence}\nPotential impact: ${f.impact}\nSuggested review: ${f.action}`)];
    }
    out("httpApiOutput", result.join("\n\n") + "\n\nThis is a static review of pasted material only. It does not request, scan or test a live host. Severity depends on context and demonstrable impact.");
  } catch (error) { out("httpApiOutput", `Review error: ${error.message}`); }
});

// ---------------------------------------------------------------------------
// 3) Passive public DNS + RDAP intelligence (no port scans or active probes)
// ---------------------------------------------------------------------------
function parseIPv4(value) {
  const parts = String(value).trim().split("."); if (parts.length !== 4 || parts.some(x => !/^\d{1,3}$/.test(x) || Number(x) > 255)) return null;
  const bytes = parts.map(Number); const [a,b] = bytes;
  const third = bytes[2];
  const privateOrReserved = a === 0 || a === 10 || a === 127 || a >= 224 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 0 || b === 2 || b === 168 || (b === 88 && third === 99))) || (a === 198 && (b === 18 || b === 19 || b === 51)) || (a === 203 && b === 0 && third === 113) || (a === 100 && b >= 64 && b <= 127);
  return privateOrReserved ? { value: bytes.join("."), public: false } : { value: bytes.join("."), public: true };
}
function cleanDomain(value) {
  const raw = String(value || "").trim(); if (!raw || raw.length > 253 || /[\s/@?#:]/.test(raw)) return "";
  try { const url = new URL(`https://${raw}`); const host = url.hostname.toLowerCase().replace(/\.$/, "");
    if (url.pathname !== "/" || !host.includes(".") || host.split(".").some(part => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part))) return "";
    return host;
  } catch { return ""; }
}
async function dnsLookup(name, type) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const response = await fetch(url, { headers: { Accept: "application/dns-json" } });
  if (!response.ok) throw new Error(`${type} DNS lookup failed (${response.status})`);
  const data = await response.json(); return (data.Answer || []).map(x => `${x.name} ${type} ${x.data} · TTL ${x.TTL}s`);
}
$("runPassiveIntel")?.addEventListener("click", async () => {
  const button = $("runPassiveIntel"); button.disabled = true;
  try {
    const input = $("passiveIntelInput").value.trim(); if (!input) throw new Error("Enter a domain name or public IPv4 address.");
    const ip = parseIPv4(input);
    if (ip) {
      if (!ip.public) throw new Error("This tool accepts public IPv4 addresses only. Private, loopback, link-local and reserved ranges are not queried.");
      const [response, routingResponse] = await Promise.all([
        fetch(`https://rdap.org/ip/${encodeURIComponent(ip.value)}`, { headers: { Accept: "application/rdap+json, application/json" } }),
        fetch(`https://stat.ripe.net/data/network-info/data.json?resource=${encodeURIComponent(ip.value)}`, { headers: { Accept: "application/json" } }).catch(() => null)
      ]);
      if (!response.ok) throw new Error(`RDAP lookup failed (${response.status}).`);
      const data = await response.json();
      let routing = null;
      if (routingResponse?.ok) { try { routing = (await routingResponse.json()).data || null; } catch { routing = null; } }
      const entities = (data.entities || []).map(e => `${(e.roles || []).join(", ")}: ${e.handle || "Entity"}`);
      const cidrs = (data.cidr0_cidrs || []).map(x => `${x.v4prefix || ""}/${x.length}`);
      const asns = Array.isArray(routing?.asns) ? routing.asns.map(value => `AS${Number(value)}`).join(", ") : "Not supplied";
      out("passiveIntelOutput", [`PASSIVE IP / RDAP / ROUTING SUMMARY`, `Queried address: ${ip.value}`, `Network name: ${data.name || "Not supplied"}`, `Handle: ${data.handle || "Not supplied"}`, `Registry range: ${data.startAddress || "?"} – ${data.endAddress || "?"}`, `Registry country: ${data.country || "Not supplied"}`, `RDAP CIDR: ${cidrs.join(", ") || "Not supplied"}`, `Announcing ASN(s): ${asns}`, `Routed prefix: ${routing?.prefix || "Not supplied"}`, `Entities: ${entities.join("; ") || "Not supplied"}`, `Port-43 registry: ${data.port43 || "Not supplied"}`, "", "RDAP allocation metadata is not a geolocation result or proof of current host operation. RIPEstat routing data can be delayed or incomplete.", "No port scan, service probe or connection to the target IP was performed."].join("\n"));
      return;
    }
    const domain = cleanDomain(input); if (!domain) throw new Error("Enter a plain domain such as example.com. URLs, paths, private IPs and local hostnames are not accepted.");
    const types = ["A", "AAAA", "MX", "NS", "TXT", "CAA"];
    const [rdapResponse, ...dnsResults] = await Promise.all([
      fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, { headers: { Accept: "application/rdap+json, application/json" } }),
      ...types.map(type => dnsLookup(domain, type).catch(error => [`${type}: ${error.message}`]))
    ]);
    let rdap = null; if (rdapResponse.ok) rdap = await rdapResponse.json();
    const lines = [`PASSIVE DOMAIN INTELLIGENCE`, `Domain: ${domain}`, `RDAP registrar / handle: ${rdap?.handle || "Not supplied"}`, `Status: ${(rdap?.status || []).join(", ") || "Not supplied"}`, `Nameservers: ${(rdap?.nameservers || []).map(x => x.ldhName || x.unicodeName).join(", ") || "See DNS results"}`, ""];
    types.forEach((type, i) => lines.push(`${type} RECORDS:\n${dnsResults[i].join("\n") || "No records returned"}`));
    lines.push("\nSources: Cloudflare DNS-over-HTTPS and the public RDAP bootstrap service.", "This is passive public-record lookup only. DNS/RDAP data can be stale or incomplete; no active host scan, port scan or exploitation is performed.");
    out("passiveIntelOutput", lines.join("\n\n"));
  } catch (error) { out("passiveIntelOutput", `Lookup error: ${error.message}`); }
  finally { button.disabled = false; }
});

// ---------------------------------------------------------------------------
// 4) Advanced SOC log triage and simple event correlation (local-only)
// ---------------------------------------------------------------------------
function parseAdvancedLog(line, index) {
  const text = String(line); const lower = text.toLowerCase(); let category = "General event"; let priority = "Info"; let source = "Unclassified";
  const ip = text.match(/\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/);
  const eventId = text.match(/(?:EventID|Event ID|event_id)["'=:\s]+(\d+)/i)?.[1];
  const id = String(eventId || "");
  if (/failed password|authentication failure|login failed|invalid user|4625/.test(lower) || id === "4625") { category = "Authentication failure"; priority = "High"; source = /ssh|sshd|pam/.test(lower) ? "Linux authentication" : "Windows / application auth"; }
  else if (/4672|special privileges assigned|sudo:.*command|privilege escalation|administrator privilege/.test(lower) || id === "4672") { category = "Privileged logon / action"; priority = "High"; source = "Identity / privilege"; }
  else if (/4720|user account was created|new local user/.test(lower) || id === "4720") { category = "Account creation"; priority = "High"; source = "Windows Security"; }
  else if (/4728|member was added to a security-enabled global group/.test(lower) || id === "4728") { category = "Group membership change"; priority = "High"; source = "Windows Security"; }
  else if (/ 401 | 403 | 429 | 5\d\d |unauthorized|forbidden|too many requests/.test(lower)) { category = "Web / API response"; priority = / 5\d\d /.test(lower) ? "Medium" : "Review"; source = /nginx|apache|http/.test(lower) ? "Web server" : "API"; }
  else if (/sysmon|process create|process creation|eventid.*1\b/.test(lower) || id === "1" || id === "4688") { category = "Process creation"; priority = "Review"; source = "Windows / Sysmon"; }
  else if (/network connection|eventid.*3\b/.test(lower) || id === "3") { category = "Network connection event"; priority = "Review"; source = "Sysmon"; }
  else if (/powershell.*encodedcommand| -enc(?:odedcommand)?\s|frombase64string|downloadstring/.test(lower)) { category = "Script command needs review"; priority = "Review"; source = "Endpoint telemetry"; }
  else if (/access denied|permission denied|blocked|denied/.test(lower)) { category = "Access denied"; priority = "Medium"; source = "Application / host"; }
  const timestamp = text.match(/\b20\d{2}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?/i)?.[0] || "";
  return { index: index + 1, text: text.slice(0, 1000), category, priority, source, ip: ip?.[0] || "", timestamp };
}
$("runAdvancedSoc")?.addEventListener("click", () => {
  const lines = $("advancedSocInput").value.split(/\r?\n/).filter(line => line.trim()).slice(0, 10000);
  if (!lines.length) { out("advancedSocOutput", "Paste a redacted log sample first."); return; }
  const events = lines.map(parseAdvancedLog); const byPriority = Object.fromEntries(["High", "Medium", "Review", "Info"].map(level => [level, events.filter(e => e.priority === level).length]));
  const ipCounts = new Map(); events.filter(e => e.ip).forEach(e => ipCounts.set(e.ip, (ipCounts.get(e.ip) || 0) + 1));
  const repeated = [...ipCounts.entries()].filter(([,count]) => count >= 5).sort((a,b) => b[1] - a[1]);
  const sortedTimes = events.filter(e => e.timestamp).map(e => e.timestamp).sort();
  const timeline = events.filter(e => e.priority !== "Info").slice(0, 180);
  const summary = [`ADVANCED SOC TRIAGE (LOCAL)`, `Lines processed: ${events.length}`, `High priority patterns: ${byPriority.High}`, `Medium priority patterns: ${byPriority.Medium}`, `Review patterns: ${byPriority.Review}`, `Unclassified / informational: ${byPriority.Info}`, `Distinct source IPs observed: ${ipCounts.size}`, `Time range (raw timestamps): ${sortedTimes[0] || "not parsed"} → ${sortedTimes.at(-1) || "not parsed"}`, "", "REPEATED SOURCE IP CANDIDATES (5+ lines)", ...(repeated.map(([ip,count]) => `${ip}: ${count} lines`) || ["None"]), "", "PRIORITY EVENTS", ...timeline.map(e => `${e.priority} · ${e.category} · ${e.source} · ${e.timestamp || "time not parsed"} · line ${e.index}${e.ip ? ` · ${e.ip}` : ""}\n${e.text}`), "", "Interpretation: these are heuristic pattern matches, not an incident verdict. Validate host identity, event semantics, time zones, log completeness and surrounding activity before escalation."];
  out("advancedSocOutput", summary.join("\n"));
});

// ---------------------------------------------------------------------------
// 5) APK static inspector: ZIP inventory + Android binary XML metadata only
// ---------------------------------------------------------------------------
function findEndOfCentralDirectory(view) {
  const start = Math.max(0, view.byteLength - 65557);
  for (let i = view.byteLength - 22; i >= start; i--) if (view.getUint32(i, true) === 0x06054b50) return i;
  throw new Error("APK ZIP directory not found. The file may not be a valid ZIP/APK.");
}
async function readZipEntries(buffer) {
  const view = new DataView(buffer); const eocd = findEndOfCentralDirectory(view);
  const count = view.getUint16(eocd + 10, true); const centralOffset = view.getUint32(eocd + 16, true); let cursor = centralOffset; const entries = [];
  for (let i = 0; i < count; i++) {
    if (cursor + 46 > view.byteLength || view.getUint32(cursor, true) !== 0x02014b50) throw new Error("APK central-directory entry is malformed.");
    const method = view.getUint16(cursor + 10, true); const compressedSize = view.getUint32(cursor + 20, true); const size = view.getUint32(cursor + 24, true);
    const nameLen = view.getUint16(cursor + 28, true); const extraLen = view.getUint16(cursor + 30, true); const commentLen = view.getUint16(cursor + 32, true); const localOffset = view.getUint32(cursor + 42, true);
    const name = new TextDecoder().decode(new Uint8Array(buffer, cursor + 46, nameLen));
    entries.push({ name, method, compressedSize, size, localOffset }); cursor += 46 + nameLen + extraLen + commentLen;
  }
  return { entries, view };
}
async function extractZipEntry(buffer, entry) {
  const view = new DataView(buffer); const off = entry.localOffset;
  if (view.getUint32(off, true) !== 0x04034b50) throw new Error(`Invalid local file record for ${entry.name}`);
  const nameLen = view.getUint16(off + 26, true); const extraLen = view.getUint16(off + 28, true); const start = off + 30 + nameLen + extraLen;
  const compressed = new Uint8Array(buffer, start, entry.compressedSize);
  if (entry.method === 0) return compressed;
  if (entry.method !== 8 || typeof DecompressionStream === "undefined") throw new Error("Browser does not support the compression method required to read AndroidManifest.xml.");
  const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}
function parseAndroidStringPool(view, bytes) {
  const strings = []; let offset = 8;
  while (offset + 8 <= view.byteLength) {
    const type = view.getUint16(offset, true); const headerSize = view.getUint16(offset + 2, true); const chunkSize = view.getUint32(offset + 4, true);
    if (type === 0x0001) {
      const count = view.getUint32(offset + 8, true); const flags = view.getUint32(offset + 16, true); const start = offset + view.getUint32(offset + 20, true); const offsetsAt = offset + headerSize; const utf8 = Boolean(flags & 0x100);
      for (let i = 0; i < count; i++) {
        let p = offsetsAt + i * 4; p = start + view.getUint32(p, true);
        if (utf8) {
          let first = bytes[p++]; if (first & 0x80) { first = ((first & 0x7f) << 8) | bytes[p++]; }
          let length = bytes[p++]; if (length & 0x80) length = ((length & 0x7f) << 8) | bytes[p++];
          strings.push(new TextDecoder("utf-8").decode(bytes.slice(p, p + length)));
        } else {
          let length = view.getUint16(p, true); p += 2; if (length & 0x8000) { length = ((length & 0x7fff) << 16) | view.getUint16(p, true); p += 2; }
          strings.push(new TextDecoder("utf-16le").decode(bytes.slice(p, p + length * 2)));
        }
      }
      break;
    }
    if (!chunkSize) break; offset += chunkSize;
  }
  return strings;
}
function parseBinaryManifest(bytes) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength); const strings = parseAndroidStringPool(view, bytes); const tags = []; let offset = 8;
  while (offset + 16 <= view.byteLength) {
    const type = view.getUint16(offset, true); const headerSize = view.getUint16(offset + 2, true); const chunkSize = view.getUint32(offset + 4, true);
    if (!chunkSize || offset + chunkSize > view.byteLength) break;
    if (type === 0x0102) {
      const nameIndex = view.getUint32(offset + 20, true); const name = strings[nameIndex] || `tag_${nameIndex}`;
      const attrStart = view.getUint16(offset + 24, true); const attrSize = view.getUint16(offset + 26, true); const attrCount = view.getUint16(offset + 28, true); const attrs = {};
      const base = offset + headerSize + attrStart;
      for (let i = 0; i < attrCount; i++) {
        const at = base + i * attrSize; if (at + 20 > offset + chunkSize) break;
        const attrName = strings[view.getUint32(at + 4, true)] || `attr_${i}`; const rawIndex = view.getUint32(at + 8, true); const dataType = view.getUint8(at + 15); const data = view.getUint32(at + 16, true);
        let value = rawIndex !== 0xffffffff ? strings[rawIndex] : "";
        if (!value) value = dataType === 0x03 ? (strings[data] || "") : dataType === 0x12 ? String(data !== 0) : `0x${data.toString(16)}`;
        attrs[attrName] = value;
      }
      tags.push({ name, attrs });
    }
    offset += chunkSize;
  }
  return tags;
}
$("runApkReview")?.addEventListener("click", async () => {
  const button = $("runApkReview"); button.disabled = true;
  try {
    const file = $("apkFileInput").files?.[0]; if (!file) throw new Error("Select an APK file first.");
    if (file.size > 100 * 1024 * 1024) throw new Error("The local APK analysis limit is 100 MB.");
    const buffer = await file.arrayBuffer(); const { entries } = await readZipEntries(buffer);
    const manifestEntry = entries.find(x => x.name === "AndroidManifest.xml"); if (!manifestEntry) throw new Error("AndroidManifest.xml was not found. This may not be an APK.");
    const manifestBytes = await extractZipEntry(buffer, manifestEntry); let tags = [];
    const xml = new TextDecoder().decode(manifestBytes.slice(0, 5));
    if (xml.startsWith("<?xml") || xml.trimStart().startsWith("<")) {
      const doc = new DOMParser().parseFromString(new TextDecoder().decode(manifestBytes), "application/xml");
      if (doc.querySelector("parsererror")) throw new Error("Manifest XML could not be parsed.");
      tags = [...doc.querySelectorAll("manifest, uses-sdk, uses-permission, uses-permission-sdk-23, application, activity, activity-alias, service, receiver, provider")].map(node => ({ name: node.tagName, attrs: Object.fromEntries([...node.attributes].map(a => [a.name.replace(/^android:/, ""), a.value])) }));
    } else tags = parseBinaryManifest(manifestBytes);
    const manifest = tags.find(x => x.name === "manifest")?.attrs || {}; const sdk = tags.find(x => x.name === "uses-sdk")?.attrs || {}; const app = tags.find(x => x.name === "application")?.attrs || {};
    const permissions = tags.filter(x => /uses-permission/.test(x.name)).map(x => x.attrs.name).filter(Boolean);
    const components = tags.filter(x => ["activity","activity-alias","service","receiver","provider"].includes(x.name));
    const sensitive = permissions.filter(p => /SMS|CONTACTS|CALL_LOG|RECORD_AUDIO|CAMERA|LOCATION|RECORD_AUDIO|READ_PHONE|REQUEST_INSTALL_PACKAGES|SYSTEM_ALERT_WINDOW|ACCESSIBILITY/i.test(p));
    const exported = components.filter(x => String(x.attrs.exported).toLowerCase() === "true");
    const unprotectedExported = exported.filter(x => !x.attrs.permission);
    const names = entries.map(x => x.name); const dex = names.filter(x => /^classes\d*\.dex$/.test(x)); const nativeLibs = names.filter(x => /^lib\/[^/]+\/[^/]+\.so$/.test(x)); const certs = names.filter(x => /^META-INF\/[^/]+\.(RSA|DSA|EC)$/i.test(x));
    const warnings = [];
    if (String(app.debuggable).toLowerCase() === "true") warnings.push("Application debuggable=true in the manifest.");
    if (String(app.allowBackup).toLowerCase() === "true") warnings.push("Application allowBackup=true; assess data sensitivity and backup policy.");
    if (String(app.usesCleartextTraffic).toLowerCase() === "true") warnings.push("Application permits cleartext traffic; review network security configuration and actual endpoints.");
    if (!sdk.targetSdkVersion) warnings.push("Target SDK was not parsed from this manifest.");
    if (unprotectedExported.length) warnings.push(`${unprotectedExported.length} exported component(s) have no manifest permission attribute; verify intent-filter, runtime authorization and component purpose.`);
    const lines = ["ANDROID APK STATIC REVIEW", `File: ${file.name}`, `Size: ${(file.size / 1048576).toFixed(2)} MB`, `Package: ${manifest.package || "Not parsed"}`, `Version: ${manifest.versionName || "?"} (${manifest.versionCode || "?"})`, `SDK: min ${sdk.minSdkVersion || "?"} · target ${sdk.targetSdkVersion || "?"}`, `Application debuggable: ${app.debuggable || "not declared"}`, `Allow backup: ${app.allowBackup || "not declared"}`, `Cleartext traffic: ${app.usesCleartextTraffic || "not declared"}`, `DEX files: ${dex.length} (${dex.join(", ") || "none found"})`, `Native libraries: ${nativeLibs.length}`, `Signature file entries: ${certs.length} (presence only; certificate validity not checked)`, "", `Permissions (${permissions.length}):`, ...(permissions.slice(0, 80).map(p => `  ${p}`) || ["  None parsed"]), "", `Sensitive permissions requiring use-case review (${sensitive.length}):`, ...(sensitive.map(p => `  ${p}`) || ["  None matched"]), "", `Exported components (${exported.length}):`, ...(exported.slice(0, 80).map(x => `  ${x.name} · ${x.attrs.name || "unnamed"} · permission=${x.attrs.permission || "none"}`) || ["  None parsed"]), "", "REVIEW FLAGS:", ...(warnings.length ? warnings.map(x => `  - ${x}`) : ["  No basic manifest flags detected."]), "", "Static metadata only. The APK was not installed, launched, decompiled or uploaded. This is not a malware verdict, certificate verification or full Android security assessment."];
    out("apkOutput", lines.join("\n"));
  } catch (error) { out("apkOutput", `APK analysis incomplete: ${error.message}`); }
  finally { button.disabled = false; }
});

// ---------------------------------------------------------------------------
// 6) CVSS 4.0 vector builder; authoritative scoring remains FIRST's calculator
// ---------------------------------------------------------------------------
const CVSS_METRICS = {
  AV: ["N","A","L","P"], AC: ["L","H"], AT: ["N","P"], PR: ["N","L","H"], UI: ["N","P","A"],
  VC: ["H","L","N"], VI: ["H","L","N"], VA: ["H","L","N"], SC: ["H","L","N"], SI: ["S","H","L","N"], SA: ["S","H","L","N"]
};
function buildCvssForm() {
  const root = $("cvssMetricFields"); if (!root || root.dataset.ready) return;
  const labels = { AV:"Attack Vector", AC:"Attack Complexity", AT:"Attack Requirements", PR:"Privileges Required", UI:"User Interaction", VC:"Vulnerable System · Confidentiality", VI:"Vulnerable System · Integrity", VA:"Vulnerable System · Availability", SC:"Subsequent System · Confidentiality", SI:"Subsequent System · Integrity", SA:"Subsequent System · Availability" };
  const descriptions = { AV:{N:"Network",A:"Adjacent",L:"Local",P:"Physical"}, AC:{L:"Low",H:"High"}, AT:{N:"None",P:"Present"}, PR:{N:"None",L:"Low",H:"High"}, UI:{N:"None",P:"Passive",A:"Active"}, VC:{H:"High",L:"Low",N:"None"}, VI:{H:"High",L:"Low",N:"None"}, VA:{H:"High",L:"Low",N:"None"}, SC:{H:"High",L:"Low",N:"None"}, SI:{S:"Safety",H:"High",L:"Low",N:"None"}, SA:{S:"Safety",H:"High",L:"Low",N:"None"} };
  Object.entries(CVSS_METRICS).forEach(([metric, options]) => {
    const label = document.createElement("label"); label.className = "field"; const span = document.createElement("span"); span.textContent = `${labels[metric]} (${metric})`;
    const select = document.createElement("select"); select.dataset.cvssMetric = metric;
    options.forEach(value => { const option = document.createElement("option"); option.value = value; option.textContent = `${descriptions[metric][value]} (${value})`; select.append(option); });
    const preferred = {AV:"N",AC:"L",AT:"N",PR:"N",UI:"N",VC:"H",VI:"H",VA:"H",SC:"N",SI:"N",SA:"N"}[metric]; select.value = preferred;
    label.append(span, select); root.append(label);
  }); root.dataset.ready = "true";
}
buildCvssForm();
$("buildCvssVector")?.addEventListener("click", () => {
  try {
    const parts = ["CVSS:4.0"];
    for (const [metric] of Object.entries(CVSS_METRICS)) {
      const value = document.querySelector(`[data-cvss-metric="${metric}"]`)?.value;
      if (!CVSS_METRICS[metric].includes(value)) throw new Error(`Select a valid ${metric} metric.`);
      parts.push(`${metric}:${value}`);
    }
    const vector = parts.join("/"); out("cvssVectorOutput", vector);
    const copy = $("copyCvssVector"); if (copy) copy.disabled = false;
    const official = $("openFirstCvss"); if (official) official.dataset.vector = vector;
  } catch (error) { out("cvssVectorOutput", error.message); }
});
$("copyCvssVector")?.addEventListener("click", async () => { const value = $("cvssVectorOutput")?.textContent || ""; if (!value.startsWith("CVSS:4.0/")) return; try { await navigator.clipboard.writeText(value); out("cvssVectorStatus", "Vector copied."); } catch { out("cvssVectorStatus", "Clipboard access is unavailable. Select and copy the vector manually."); } });
$("openFirstCvss")?.addEventListener("click", () => { window.open("https://www.first.org/cvss/calculator/v4-0", "_blank", "noopener,noreferrer"); out("cvssVectorStatus", "Open the FIRST calculator and paste the generated vector. The authoritative score is calculated there, not approximated in this tool."); });

import { initializeApp } from "https://www.gstatic.com/firebasejs/13.5.1/firebase-app.js";
import {
  getAuth, createUserWithEmailAndPassword, signInWithEmailAndPassword,
  sendEmailVerification, sendPasswordResetEmail, signOut, onAuthStateChanged,
  updateProfile, reload
} from "https://www.gstatic.com/firebasejs/13.5.1/firebase-auth.js";
import {
  getFirestore, doc, getDoc, setDoc, serverTimestamp, onSnapshot,
  collection, addDoc, getDocs, query, orderBy, limit
} from "https://www.gstatic.com/firebasejs/13.5.1/firebase-firestore.js";

const firebaseConfig = {
  apiKey: "AIzaSyC3PQcBKkHOPFuNcHN4o1HLATtlx33ahzc",
  authDomain: "cybertool-154c1.firebaseapp.com",
  projectId: "cybertool-154c1",
  storageBucket: "cybertool-154c1.firebasestorage.app",
  messagingSenderId: "913542980832",
  appId: "1:913542980832:web:f56deb33331ae9c39fdc85",
  measurementId: "G-RNBSB5DRDL"
};

const app = initializeApp(firebaseConfig, "cyberalfa-security-platform");
const auth = getAuth(app);
const db = getFirestore(app);
const $ = (selector) => document.querySelector(selector);
const TOOL_IDS = ["passwordAnalyzer", "passwordGenerator", "hashLab", "sha256Text", "rsaLab", "webEditor", "pythonLab", "jsonUtility", "urlUtility", "timestampUtility", "base64Codec", "jwtInspector", "httpHeaderReview", "ipv4Calculator", "fileHash", "webSecurityChecklist", "cookieAnalyzer", "scopePlanner", "vulnerabilityReport", "cspBuilder", "dependencyReview", "sbomViewer", "binaryInspector", "socLogAnalyzer", "eventTimeline", "iocNormalizer", "sigmaExplorer", "mitreMapper", "incidentManager", "dependencyVulnScanner", "httpApiAnalyzer", "passiveIntel", "advancedSocAnalyzer", "apkAnalyzer", "cvssV4Builder"];
let currentUser = null;
let currentProfile = null;
let accountBlocked = false;
let configUnsubscribe = null;
let accessUnsubscribe = null;
let platformConfig = null;
let verificationBusy = false;
const childVisibility = new WeakMap();

const gate = $("#platformGate");
const feedback = $("#platformAuthFeedback");
function gateView(view, message = "") {
  if (gate) gate.hidden = false;
  document.querySelectorAll("[data-gate-view]").forEach((node) => { node.hidden = node.dataset.gateView !== view; });
  if (feedback) feedback.textContent = message;
  document.body.classList.add("platform-auth-locked");
  const appRoot = $(".app");
  if (appRoot) appRoot.setAttribute("aria-hidden", "true");
}
function unlockApp() {
  document.body.classList.remove("platform-auth-locked");
  const appRoot = $(".app");
  if (appRoot) appRoot.removeAttribute("aria-hidden");
  if (gate) gate.hidden = true;
}
function setAuthFeedback(message, isError = true) {
  if (!feedback) return;
  feedback.textContent = message;
  feedback.style.color = isError ? "#ffb2ba" : "#75edc5";
}
function friendlyAuthError(error) {
  const code = String(error?.code || "");
  const map = {
    "auth/invalid-email": "Enter a valid email address.",
    "auth/invalid-credential": "The email or password is incorrect.",
    "auth/user-not-found": "The email or password is incorrect.",
    "auth/wrong-password": "The email or password is incorrect.",
    "auth/email-already-in-use": "An account already exists for this email.",
    "auth/weak-password": "Choose a stronger password with at least 12 characters.",
    "auth/too-many-requests": "Too many attempts. Please try again later.",
    "auth/network-request-failed": "Network unavailable. Check your connection and retry.",
    "auth/operation-not-allowed": "CyberALFA email and password sign-in is not enabled. Contact the administrator."
  };
  return map[code] || "The request could not be completed. Check the account settings and try again.";
}
function validPassword(value) {
  return value.length >= 12 && /[a-z]/.test(value) && /[A-Z]/.test(value) && /\d/.test(value) && /[^A-Za-z0-9]/.test(value);
}
function showUserBar(user, profile) {
  const bar = $("#platformUserBar");
  const label = $("#platformCurrentUserLabel");
  if (label) label.textContent = profile?.displayName || user?.email || "Member";
  if (bar) bar.hidden = !user;
}
function showGateMessage(view, heading, description, message = "") {
  const title = $("#platformGateTitle");
  const desc = $("#platformGateDescription");
  if (title && heading) title.textContent = heading;
  if (desc && description) desc.textContent = description;
  gateView(view, message);
}
function resetRealtimeListeners() {
  if (configUnsubscribe) configUnsubscribe();
  if (accessUnsubscribe) accessUnsubscribe();
  configUnsubscribe = null;
  accessUnsubscribe = null;
}
function showMaintenance(message) {
  const p = $("#platformMaintenanceMessage");
  if (p) p.textContent = message || "The platform is temporarily unavailable while maintenance is in progress.";
  gateView("maintenance");
}

// A per-tool maintenance state changes the official interface immediately.
// Cloud-saved reports/cases are separately protected by Firestore Rules.
function applyToolAvailability(statusMap = {}, message = "This tool is currently in maintenance mode.") {
  document.querySelectorAll("[data-platform-tool]").forEach((node) => {
    const id = node.dataset.platformTool;
    const enabled = statusMap[id] !== false;
    let placeholder = node.querySelector(":scope > .tool-maintenance-state");
    if (!enabled) {
      if (!childVisibility.has(node)) childVisibility.set(node, Array.from(node.children).map((child) => [child, child.hidden]));
      (childVisibility.get(node) || []).forEach(([child]) => { if (child.isConnected) child.hidden = true; });
      if (!placeholder) {
        placeholder = document.createElement("div");
        placeholder.className = "tool-maintenance-state";
        const inner = document.createElement("div");
        const strong = document.createElement("strong");
        strong.textContent = "This tool is currently in maintenance mode.";
        const span = document.createElement("span");
        span.textContent = message;
        inner.append(strong, span);
        placeholder.append(inner);
        node.append(placeholder);
      }
      node.classList.add("platform-tool-disabled");
    } else {
      placeholder?.remove();
      (childVisibility.get(node) || []).forEach(([child, wasHidden]) => { if (child.isConnected) child.hidden = wasHidden; });
      childVisibility.delete(node);
      node.classList.remove("platform-tool-disabled");
    }
  });
}

function stopAppForAccessState(state) {
  accountBlocked = true;
  showUserBar(null, null);
  if (state === "blocked") {
    const msg = $("#platformBlockedMessage");
    if (msg) msg.textContent = "This account has been restricted by the CyberALFA administrator. Platform data and saved workspaces are unavailable while the restriction is active.";
    gateView("blocked");
    return;
  }
}

async function checkCurrentUser(user) {
  currentUser = user;
  accountBlocked = false;
  platformConfig = null;
  resetRealtimeListeners();
  if (!user) {
    currentProfile = null;
    platformConfig = null;
    showUserBar(null, null);
    gateView("login", "");
    return;
  }
  try {
    await reload(user);
    if (!user.emailVerified) {
      const email = $("#platformVerifyEmail");
      if (email) email.textContent = user.email || "your email address";
      gateView("verify", "A verified email address is required before platform access is granted.");
      return;
    }
    await user.getIdToken(true);
    const accessRef = doc(db, "accountStatus", user.uid);
    const accessSnap = await getDoc(accessRef);
    if (accessSnap.exists() && accessSnap.data()?.state === "blocked") {
      stopAppForAccessState("blocked");
      accessUnsubscribe = onSnapshot(accessRef, (snap) => {
        if (!snap.exists() || snap.data()?.state !== "blocked") checkCurrentUser(user);
      });
      return;
    }

    const profileRef = doc(db, "profiles", user.uid);
    let profileSnap = await getDoc(profileRef);
    if (!profileSnap.exists()) {
      const fallbackName = (user.displayName || user.email?.split("@")[0] || "Member").trim().slice(0, 40) || "Member";
      await setDoc(profileRef, {
        uid: user.uid,
        email: user.email || "",
        displayName: fallbackName,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp()
      });
      profileSnap = await getDoc(profileRef);
    }
    currentProfile = profileSnap.data() || {};
    showUserBar(user, currentProfile);

    // Listen instead of doing a one-time config read so the Owner can initialize
    // the platform from the CMS while this page is already open.
    const configRef = doc(db, "platform", "config");
    configUnsubscribe = onSnapshot(configRef, (snap) => {
      if (accountBlocked) { gateView("blocked"); return; }
      if (!snap.exists()) {
        platformConfig = null;
        showGateMessage("setup", "Platform setup in progress", "The administrator has not initialized the platform settings yet.");
        return;
      }
      platformConfig = snap.data();
      if (platformConfig.maintenanceMode === true) showMaintenance(platformConfig.maintenanceMessage);
      else {
        unlockApp();
        applyToolAvailability(platformConfig.tools || {}, platformConfig.maintenanceMessage);
        gate.hidden = true;
      }
      window.dispatchEvent(new CustomEvent("cyberalfa-platform-config", { detail: platformConfig }));
    }, () => {
      if (accountBlocked) gateView("blocked");
      else showGateMessage("setup", "Platform connection unavailable", "The security platform settings could not be read. Please retry later.");
    });

    accessUnsubscribe = onSnapshot(accessRef, (snap) => {
      const blocked = snap.exists() && snap.data()?.state === "blocked";
      if (blocked && !accountBlocked) stopAppForAccessState("blocked");
      else if (!blocked && accountBlocked) checkCurrentUser(user);
    });
  } catch (error) {
    console.error("CyberALFA platform access check failed", error);
    const message = String(error?.code || "");
    if (message.includes("permission-denied")) {
      showGateMessage("setup", "Account setup is not complete", "This account does not yet have an active verified member profile. Ask the administrator to check registration status.");
    } else {
      showGateMessage("setup", "Secure connection unavailable", "The platform could not complete its account and access checks. Check your connection and try again.");
    }
  }
}

$("#platformLoginForm")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.currentTarget.querySelector("button[type=submit]");
  button.disabled = true;
  setAuthFeedback("Signing in…", false);
  try {
    const email = $("#platformLoginEmail").value.trim();
    const password = $("#platformLoginPassword").value;
    const result = await signInWithEmailAndPassword(auth, email, password);
    await reload(result.user);
    if (!result.user.emailVerified) {
      const emailNode = $("#platformVerifyEmail"); if (emailNode) emailNode.textContent = result.user.email || email;
      gateView("verify", "Check your inbox and verify this email address before continuing.");
    }
    await checkCurrentUser(result.user);
  } catch (error) { setAuthFeedback(friendlyAuthError(error)); }
  finally { button.disabled = false; }
});

$("#platformRegisterForm")?.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = event.currentTarget.querySelector("button[type=submit]");
  const email = $("#platformRegisterEmail").value.trim();
  const password = $("#platformRegisterPassword").value;
  const displayName = $("#platformRegisterName").value.trim();
  if (displayName.length < 2) return setAuthFeedback("Enter a display name with at least two characters.");
  if (!validPassword(password)) return setAuthFeedback("Use at least 12 characters with uppercase, lowercase, a number and a symbol.");
  button.disabled = true;
  setAuthFeedback("Creating your account…", false);
  try {
    const cfg = await getDoc(doc(db, "platform", "gate"));
    if (!cfg.exists()) throw new Error("CyberALFA member registration is not open yet. The verified Owner must initialize Platform Access & Operations in the Admin CMS first.");
    if (cfg.data()?.registrationEnabled !== true || cfg.data()?.maintenanceMode === true) throw new Error("New member registration is currently closed.");
    const result = await createUserWithEmailAndPassword(auth, email, password);
    await updateProfile(result.user, { displayName });
    await sendEmailVerification(result.user);
    const emailNode = $("#platformVerifyEmail"); if (emailNode) emailNode.textContent = result.user.email || email;
    gateView("verify", "Your account was created. Verify the email address before using the platform.");
  } catch (error) { setAuthFeedback(error.message?.startsWith("CyberALFA member") || error.message?.startsWith("New member") ? error.message : friendlyAuthError(error)); }
  finally { button.disabled = false; }
});

$("#platformShowRegister")?.addEventListener("click", () => gateView("register", "Create a member account. Email verification is required."));
$("#platformShowLogin")?.addEventListener("click", () => gateView("login", ""));
$("#platformForgotPassword")?.addEventListener("click", async () => {
  const email = $("#platformLoginEmail").value.trim();
  if (!email) return setAuthFeedback("Enter your email address first.");
  try { await sendPasswordResetEmail(auth, email); setAuthFeedback("If an account exists for that address, a password reset email has been sent.", false); }
  catch (error) { setAuthFeedback(friendlyAuthError(error)); }
});
$("#platformResendVerify")?.addEventListener("click", async () => {
  if (!auth.currentUser || verificationBusy) return;
  verificationBusy = true;
  try { await sendEmailVerification(auth.currentUser); setAuthFeedback("A new verification email has been sent.", false); }
  catch (error) { setAuthFeedback(friendlyAuthError(error)); }
  finally { verificationBusy = false; }
});
$("#platformCheckVerified")?.addEventListener("click", async () => {
  if (!auth.currentUser) return gateView("login", "Sign in again after verifying your email.");
  try { await reload(auth.currentUser); await auth.currentUser.getIdToken(true); if (!auth.currentUser.emailVerified) return setAuthFeedback("The email is not verified yet. Open the email link, then retry."); await checkCurrentUser(auth.currentUser); }
  catch (error) { setAuthFeedback(friendlyAuthError(error)); }
});
["#platformVerifySignOut", "#platformBlockedSignOut", "#platformMaintenanceSignOut", "#platformSetupSignOut", "#platformSignOut"].forEach((selector) => $(selector)?.addEventListener("click", () => signOut(auth)));
$("#platformSetupRetry")?.addEventListener("click", () => auth.currentUser ? checkCurrentUser(auth.currentUser) : gateView("login"));

onAuthStateChanged(auth, (user) => { checkCurrentUser(user); });

// Member-owned report and incident records. Firestore Rules check ownership,
// account state, verified email and the relevant tool's enabled flag.
window.CyberALFA_SaveReport = async function (payload) {
  if (!currentUser?.emailVerified || !currentProfile) throw new Error("Sign in with a verified member account before saving.");
  const clean = {
    toolId: String(payload.toolId || "vulnerabilityReport"),
    title: String(payload.title || "Untitled finding").slice(0, 120),
    severity: String(payload.severity || "Informational"),
    summary: String(payload.summary || "").slice(0, 1800),
    createdAt: serverTimestamp(), updatedAt: serverTimestamp()
  };
  return addDoc(collection(db, "memberData", currentUser.uid, "reports"), clean);
};
window.CyberALFA_SaveIncident = async function (payload) {
  if (!currentUser?.emailVerified || !currentProfile) throw new Error("Sign in with a verified member account before saving.");
  const clean = {
    toolId: "incidentManager",
    title: String(payload.title || "Untitled case").slice(0, 120),
    severity: String(payload.severity || "Informational"),
    status: String(payload.status || "Open"),
    summary: String(payload.summary || "").slice(0, 1400),
    createdAt: serverTimestamp(), updatedAt: serverTimestamp()
  };
  return addDoc(collection(db, "memberData", currentUser.uid, "cases"), clean);
};
window.CyberALFA_LoadIncidents = async function () {
  if (!currentUser?.emailVerified) throw new Error("Sign in with a verified account first.");
  const ref = collection(db, "memberData", currentUser.uid, "cases");
  const snap = await getDocs(query(ref, orderBy("createdAt", "desc"), limit(30)));
  return snap.docs.map((item) => ({ id: item.id, ...item.data() }));
};
window.CyberALFA_PlatformUser = () => currentUser ? ({ uid: currentUser.uid, email: currentUser.email, displayName: currentProfile?.displayName || "Member" }) : null;

// ------------------------------------------------------------------
// Additional local-first tools. All untrusted input is rendered as text.
// No scanner requests, exploit execution, file upload or remote IOC lookup.
// ------------------------------------------------------------------
const byId = (id) => document.getElementById(id);
const textOut = (id, value) => { const el = byId(id); if (el) el.textContent = value; };
function prettyBytes(bytes) { if (!Number.isFinite(bytes)) return "Unknown"; const units=["B","KB","MB","GB"]; let n=bytes,i=0; while(n>=1024&&i<units.length-1){n/=1024;i++;} return `${n.toFixed(i?2:0)} ${units[i]}`; }
function formatDateInput(value) { return value ? new Date(`${value}T00:00:00`).toLocaleDateString() : "Not specified"; }

byId("scopeBuild")?.addEventListener("click", () => {
  const asset = byId("scopeAsset").value.trim();
  const owner = byId("scopeOwner").value.trim();
  const permission = byId("scopePermission").value.trim();
  const start = byId("scopeStart").value;
  const end = byId("scopeEnd").value;
  let host = "";
  try { const u = new URL(asset); if (!/^https?:$/.test(u.protocol)) throw new Error(); host = u.origin; }
  catch { return textOut("scopeOutput", "Enter a valid HTTP(S) asset URL or approved lab host."); }
  if (!owner || !permission || !start || !end || end < start) return textOut("scopeOutput", "Complete the approver, authorization reference and a valid date range.");
  textOut("scopeOutput", `AUTHORIZED SCOPE RECORD\nAsset: ${host}\nApprover: ${owner}\nPermission reference: ${permission}\nWindow: ${formatDateInput(start)} to ${formatDateInput(end)}\n\nThis record documents scope only. It does not test or contact the target. Keep the written authorization with your project records.`);
});

byId("webReviewBuild")?.addEventListener("click", () => {
  const checks = Array.from(document.querySelectorAll('#webReviewChecks input[type="checkbox"]'));
  const done = checks.filter((x) => x.checked).map((x) => x.value);
  const pending = checks.filter((x) => !x.checked).map((x) => x.value);
  textOut("webReviewOutput", `MANUAL REVIEW SUMMARY\nCompleted: ${done.length}/${checks.length}\n\nReviewed items:\n${done.length ? done.map((x)=>`[x] ${x}`).join("\n") : "None"}\n\nNot yet reviewed:\n${pending.length ? pending.map((x)=>`[ ] ${x}`).join("\n") : "None"}\n\nA checked item means it was reviewed, not that the control passed. Record evidence and limitations separately.`);
});

byId("cookieAnalyze")?.addEventListener("click", () => {
  const raw = byId("cookieInput").value.trim();
  if (!raw) return textOut("cookieOutput", "Paste one or more redacted Set-Cookie headers first.");
  const lines = raw.split(/\r?\n/).filter(Boolean);
  const reports = lines.map((line, index) => {
    const parts = line.replace(/^set-cookie:\s*/i, "").split(";").map((p)=>p.trim());
    const name = (parts[0] || "cookie").split("=")[0].slice(0,80);
    const attrs = parts.slice(1).map((p)=>p.split("=")[0].toLowerCase());
    const flags = ["Secure","HttpOnly","SameSite"];
    const missing = flags.filter((f)=>!attrs.includes(f.toLowerCase()));
    const sameSite = parts.find((p)=>/^samesite=/i.test(p)) || "SameSite not specified";
    return `${index+1}. ${name}\n   Missing: ${missing.length ? missing.join(", ") : "None of the checked attributes"}\n   ${sameSite}\n   Review context: cookies used for authentication generally need Secure, HttpOnly and an intentional SameSite policy.`;
  });
  textOut("cookieOutput", reports.join("\n\n"));
});

function getVulnerabilityReport() {
  const title = byId("vulnTitle").value.trim();
  const component = byId("vulnComponent").value.trim();
  const severity = byId("vulnSeverity").value;
  const evidence = byId("vulnEvidence").value.trim();
  const impact = byId("vulnImpact").value.trim();
  const remediation = byId("vulnFix").value.trim();
  if (!title || !component || !evidence || !impact || !remediation) throw new Error("Complete the title, affected component, evidence, impact and remediation fields.");
  return { title, component, severity, evidence, impact, remediation };
}
function vulnerabilityMarkdown(r) { return `# ${r.title}\n\n- **Severity:** ${r.severity}\n- **Affected component:** ${r.component}\n\n## Observation and evidence\n${r.evidence}\n\n## Potential impact\n${r.impact}\n\n## Recommended remediation\n${r.remediation}\n\n> Review the scope, redact sensitive data and independently verify this finding before sharing.`; }
byId("vulnPreview")?.addEventListener("click", () => { try { textOut("vulnOutput", vulnerabilityMarkdown(getVulnerabilityReport())); } catch(e) { textOut("vulnOutput", e.message); } });
byId("vulnSave")?.addEventListener("click", async () => {
  const status = byId("vulnSaveStatus");
  try { const r = getVulnerabilityReport(); if (!window.CyberALFA_SaveReport) throw new Error("Member workspace is not connected yet."); const docRef = await window.CyberALFA_SaveReport({ toolId:"vulnerabilityReport", title:r.title, severity:r.severity, summary:`Affected: ${r.component}\n\n${r.evidence}\n\nImpact: ${r.impact}\n\nRemediation: ${r.remediation}` }); if(status) status.textContent = `Saved privately · ${docRef.id}`; }
  catch(e) { if(status) status.textContent = e.message || "Could not save report."; }
});

byId("cspBuild")?.addEventListener("click", () => {
  const values = {"default-src":"'self'","base-uri":"'self'","object-src":"'none'","frame-ancestors":"'none'","form-action":"'self'","script-src":byId("cspScripts").value.trim()||"'self'","style-src":byId("cspStyles").value.trim()||"'self'","img-src":byId("cspImages").value.trim()||"'self' data:","connect-src":byId("cspConnect").value.trim()||"'self'"};
  const policy = Object.entries(values).map(([k,v])=>`${k} ${v}`).join("; ");
  textOut("cspOutput", `${policy}\n\nReview all required sources and test in report-only mode before enforcing. Avoid adding unsafe-inline or unsafe-eval without a documented need.`);
});

byId("dependencyReview")?.addEventListener("click", () => {
  try {
    const data = JSON.parse(byId("dependencyInput").value);
    const entries = [...Object.entries(data.dependencies||{}).map(([n,v])=>["production",n,v]), ...Object.entries(data.devDependencies||{}).map(([n,v])=>["development",n,v])];
    const loose = entries.filter(([,n,v]) => v === "*" || v === "latest" || String(v).startsWith("git+") || String(v).startsWith("http"));
    textOut("dependencyOutput", `Manifest name: ${data.name || "Not set"}\nVersion: ${data.version || "Not set"}\nDirect dependencies: ${entries.length}\n\n${entries.length?entries.map(([kind,n,v])=>`${kind.padEnd(12)} ${n}  ${v}`).join("\n"):"No direct dependencies found."}\n\nReview flags: ${loose.length}\n${loose.map(([,n,v])=>`${n}: ${v}`).join("\n") || "No wildcard/latest/git/URL declarations detected."}\n\nThis is an inventory check, not a vulnerability or freshness scan.`);
  } catch { textOut("dependencyOutput", "Invalid JSON. Paste a valid package.json manifest."); }
});

byId("sbomReview")?.addEventListener("click", () => {
  try {
    const data = JSON.parse(byId("sbomInput").value);
    let entries = [];
    let format = "Unknown JSON inventory";
    if (Array.isArray(data.components)) { format = `CycloneDX ${data.specVersion || ""}`; entries = data.components.map((x)=>({name:x.name||"Unnamed",version:x.version||"Not specified",type:x.type||"component",purl:x.purl||""})); }
    else if (Array.isArray(data.packages)) { format = "SPDX package inventory"; entries = data.packages.map((x)=>({name:x.name||x.SPDXID||"Unnamed",version:x.versionInfo||"Not specified",type:"package",purl:""})); }
    else throw new Error();
    textOut("sbomOutput", `${format}\nDocument: ${data.name || data.metadata?.component?.name || "Not named"}\nComponents: ${entries.length}\n\n${entries.slice(0,250).map((x,i)=>`${i+1}. ${x.name} · ${x.version} · ${x.type}${x.purl?`\n   ${x.purl}`:""}`).join("\n")}\n${entries.length>250?`\nShowing 250 of ${entries.length} components.`:""}`);
  } catch { textOut("sbomOutput", "Could not identify a supported CycloneDX or SPDX JSON package list."); }
});

byId("binaryClear")?.addEventListener("click", () => { if(byId("binaryFileInput")) byId("binaryFileInput").value=""; textOut("binaryOutput","No file selected."); });
byId("binaryInspect")?.addEventListener("click", async () => {
  const file = byId("binaryFileInput")?.files?.[0];
  if (!file) return textOut("binaryOutput", "Choose a local file first.");
  if (file.size > 10*1024*1024) return textOut("binaryOutput", "File is larger than the 10 MB analysis limit.");
  try {
    const buffer = await file.arrayBuffer(); const bytes = new Uint8Array(buffer); const view = new DataView(buffer);
    const hex = Array.from(bytes.slice(0,16)).map((b)=>b.toString(16).padStart(2,"0")).join(" ");
    let type="Unknown / unrecognized signature", details=[];
    if (bytes.length>=4 && bytes[0]===0x7f && bytes[1]===0x45 && bytes[2]===0x4c && bytes[3]===0x46) { type="ELF executable / object"; details.push(`Class: ${bytes[4]===2?"64-bit":bytes[4]===1?"32-bit":"Unknown"}`,`Byte order: ${bytes[5]===1?"Little-endian":bytes[5]===2?"Big-endian":"Unknown"}`,`Object type: ${view.getUint16(16,bytes[5]===1)}`,`Machine: ${view.getUint16(18,bytes[5]===1)}`); }
    else if (bytes.length>=64 && bytes[0]===0x4d && bytes[1]===0x5a) { type="Windows PE / MZ candidate"; const off=view.getUint32(0x3c,true); if(off+24<=bytes.length && bytes[off]===0x50 && bytes[off+1]===0x45 && bytes[off+2]===0 && bytes[off+3]===0) details.push(`PE header offset: ${off}`,`Machine: 0x${view.getUint16(off+4,true).toString(16)}`,`Sections: ${view.getUint16(off+6,true)}`,`Optional header: 0x${view.getUint16(off+20,true).toString(16)}`); else details.push("MZ header found; PE signature not confirmed in this file buffer."); }
    else if (["cffaedfe","feedfacf","cefaedfe","feedface"].includes(Array.from(bytes.slice(0,4)).map(x=>x.toString(16).padStart(2,"0")).join(""))) type="Mach-O binary signature";
    else if (bytes[0]===0x50&&bytes[1]===0x4b) type="ZIP archive / possible APK or package";
    else if (bytes[0]===0x25&&bytes[1]===0x50&&bytes[2]===0x44&&bytes[3]===0x46) type="PDF document";
    else if (bytes[0]===0x89&&bytes[1]===0x50&&bytes[2]===0x4e&&bytes[3]===0x47) type="PNG image";
    const strings=[]; let run=""; for(const b of bytes){ if(b>=32&&b<=126){run+=String.fromCharCode(b);} else {if(run.length>=6) strings.push(run); run="";} } if(run.length>=6) strings.push(run);
    const digest=await crypto.subtle.digest("SHA-256",buffer); const hash=Array.from(new Uint8Array(digest)).map(x=>x.toString(16).padStart(2,"0")).join("");
    textOut("binaryOutput", `FILE: ${file.name}\nSize: ${prettyBytes(file.size)}\nType: ${file.type||"Not supplied"}\nSignature assessment: ${type}\nFirst bytes: ${hex}\nSHA-256: ${hash}\n${details.join("\n")}\n\nPrintable ASCII strings (first 60):\n${strings.slice(0,60).join("\n")||"No printable strings of 6+ characters found."}\n\nStatic metadata only. The file was not executed, unpacked, modified or uploaded. Signature detection is indicative, not a malware verdict.`);
  } catch { textOut("binaryOutput", "Could not inspect this file. The browser may not support the required file APIs."); }
});

let lastSocEvents = [];
function classifyLogLine(line, index) {
  let severity="Low", category="General event";
  if(/failed password|authentication failure|login failed|invalid user|4625/i.test(line)){severity="High";category="Authentication failure";}
  else if(/privilege escalation|sudo:.*COMMAND|role changed|administrator privilege/i.test(line)){severity="High";category="Privilege-related event";}
  else if(/access denied|forbidden|blocked|denied| 403 /i.test(line)){severity="Medium";category="Access denied";}
  else if(/ 401 |unauthorized|invalid token/i.test(line)){severity="Medium";category="Authentication response";}
  else if(/ 5\d\d |server error|exception|fatal/i.test(line)){severity="Medium";category="Server error";}
  const iso=line.match(/\b20\d{2}-\d\d-\d\d[T ][0-9:.+-Z]+/);
  return {index:index+1,severity,category,timestamp:iso?iso[0]:"Timestamp not parsed",line:line.slice(0,700)};
}
byId("socLogFile")?.addEventListener("change", async (e) => { const file=e.target.files?.[0]; if(!file)return; if(file.size>2*1024*1024){textOut("socLogOutput","Log file exceeds the 2 MB local analysis limit.");return;} byId("socLogInput").value=await file.text(); });
byId("socAnalyze")?.addEventListener("click", () => {
  const lines=byId("socLogInput").value.split(/\r?\n/).filter((x)=>x.trim()).slice(0,10000);
  if(!lines.length){textOut("socLogOutput","Paste or select a log sample first.");return;}
  lastSocEvents=lines.map(classifyLogLine);
  const high=lastSocEvents.filter(x=>x.severity==="High").length, med=lastSocEvents.filter(x=>x.severity==="Medium").length;
  textOut("socLogOutput",`LOCAL LOG SUMMARY\nLines processed: ${lastSocEvents.length}\nHigh-priority pattern matches: ${high}\nMedium-priority pattern matches: ${med}\nOther lines: ${lastSocEvents.length-high-med}\n\nPattern-based triage only. Validate source, time zone, surrounding events and false positives before drawing conclusions.`);
  const timeline=byId("socTimeline"); timeline.replaceChildren();
  lastSocEvents.slice(0,150).forEach((event)=>{ const item=document.createElement("article"); item.className=`timeline-item severity-${event.severity.toLowerCase()}`; const strong=document.createElement("strong"); strong.textContent=`${event.severity} · ${event.category}`; const small=document.createElement("small"); small.textContent=`${event.timestamp} · line ${event.index}`; const body=document.createElement("p"); body.textContent=event.line; body.style.cssText="margin-top:7px;color:var(--muted);font:10px/1.5 ui-monospace,monospace;overflow-wrap:anywhere"; item.append(strong,small,body); timeline.append(item); });
  if(lastSocEvents.length>150){const note=document.createElement("div");note.className="small";note.textContent=`Showing the first 150 events of ${lastSocEvents.length}.`;timeline.append(note);}
});

byId("iocExtract")?.addEventListener("click", () => {
  const source=byId("iocInput").value;
  const ips=[...new Set(source.match(/\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b/g)||[])];
  const hashes=[...new Set(source.match(/\b[a-fA-F0-9]{64}\b/g)||[])];
  const domains=[...new Set(source.match(/\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b/g)||[])];
  textOut("iocOutput",`CANDIDATE INDICATORS\nIPv4 addresses (${ips.length}):\n${ips.join("\n")||"None"}\n\nDomains (${domains.length}):\n${domains.join("\n")||"None"}\n\nSHA-256 values (${hashes.length}):\n${hashes.join("\n")||"None"}\n\nCandidates are extracted from the supplied text only. Validate context and ownership; no reputation lookup or network request was made.`);
});

byId("sigmaReview")?.addEventListener("click", () => {
  const value=byId("sigmaInput").value;
  const required=["title:","logsource:","detection:","condition:"];
  const missing=required.filter((key)=>!new RegExp(`^\\s*${key.replace(":","\\:")}`,"mi").test(value));
  const status=missing.length?`Missing expected top-level fields: ${missing.join(", ")}`:"Expected top-level fields are present.";
  textOut("sigmaOutput",`${status}\nLines: ${value.split(/\r?\n/).length}\n\nThis lightweight check does not validate YAML syntax, Sigma schema compatibility or rule behaviour. Use the official Sigma tooling in a controlled detection-engineering workflow for full validation.`);
});

const mitreNotes={
 initial:"Initial Access — Review exposed entry points, identity controls, ingress logs and whether access was expected. Avoid assuming a technique from one indicator.",
 execution:"Execution — Correlate process, script and application events. Confirm parent/child process context and expected software behaviour.",
 persistence:"Persistence — Review account, service, scheduled-task and startup changes. Validate owner approval and change records.",
 privilege:"Privilege Escalation — Review authorization changes, privilege assignments and administrative actions.",
 defense:"Defense Evasion — Check tampering alerts, logging gaps and configuration changes. Preserve evidence before making changes.",
 credential:"Credential Access — Review authentication patterns and credential-handling controls. Never paste live credentials into this workspace.",
 discovery:"Discovery — Baseline unusual inventory or enumeration events against approved admin activity.",
 lateral:"Lateral Movement — Correlate source and destination identity, asset and authentication events.",
 collection:"Collection — Review access to sensitive data stores and unusual aggregation events.",
 command:"Command and Control — Review outbound connection metadata and egress policy. This reference does not contact destinations.",
 exfiltration:"Exfiltration — Review data transfer patterns, approved destinations and egress monitoring.",
 impact:"Impact — Review integrity, availability and recovery signals; prioritize containment and service restoration."
};
byId("mitreTactic")?.addEventListener("change",()=>textOut("mitreOutput",mitreNotes[byId("mitreTactic").value]||"Select a tactic."));
if(byId("mitreTactic")) textOut("mitreOutput",mitreNotes[byId("mitreTactic").value]);

async function refreshIncidents(){
  const list=byId("incidentList"); if(!list||!window.CyberALFA_LoadIncidents)return;
  try{
    const cases=await window.CyberALFA_LoadIncidents(); list.replaceChildren();
    if(!cases.length){const empty=document.createElement("div");empty.className="empty-state";empty.textContent="No private cases saved yet.";list.append(empty);return;}
    cases.forEach((c)=>{const card=document.createElement("article");card.className="case-item";const title=document.createElement("strong");title.textContent=c.title||"Untitled case";const meta=document.createElement("small");meta.textContent=`${c.severity||"Unrated"} · ${c.status||"Open"}`;const summary=document.createElement("p");summary.textContent=c.summary||"";summary.style.cssText="margin-top:7px;color:var(--muted);font-size:10px;line-height:1.5;white-space:pre-wrap";card.append(title,meta,summary);list.append(card);});
  }catch(error){list.textContent="Private cases could not be loaded. Check your sign-in and account access.";}
}
byId("incidentSave")?.addEventListener("click",async()=>{
  const status=byId("incidentStatus"); const title=byId("incidentTitle").value.trim(), summary=byId("incidentSummary").value.trim();
  if(!title||summary.length<10){if(status)status.textContent="Enter a title and a summary of at least 10 characters.";return;}
  try{await window.CyberALFA_SaveIncident({title,summary,severity:byId("incidentSeverity").value,status:byId("incidentState").value}); if(status)status.textContent="Case saved privately to your account.";byId("incidentTitle").value="";byId("incidentSummary").value="";await refreshIncidents();}
  catch(error){if(status)status.textContent=error.message||"Could not save case.";}
});
window.addEventListener("cyberalfa-platform-config",()=>{
  const active=document.querySelector(".tool-section.active"); if(active?.id==="soc") refreshIncidents();
});
window.addEventListener("click",(event)=>{const target=event.target.closest('[data-tool="soc"]');if(target)refreshIncidents();});


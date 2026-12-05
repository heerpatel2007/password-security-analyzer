const $ = s => document.querySelector(s), $$ = s => [...document.querySelectorAll(s)];
const post = (u, d) => fetch(u, {method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(d)}).then(r => r.json());
const color = s => s < 40 ? "#ff5d73" : s < 70 ? "#ffb454" : "#5ee0b0";
const esc = t => String(t).replace(/[&<>"]/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}[c]));
const debounce = (f, ms = 180) => { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => f(...a), ms); }; };
function toast(m) { const t = $("#toast"); t.textContent = m; t.classList.add("on"); setTimeout(() => t.classList.remove("on"), 1400); }
const copy = async t => { await navigator.clipboard.writeText(t); toast("Copied to clipboard"); };
const download = (name, text, type) => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], {type})); a.download = name; a.click(); };
const bindCopy = () => $$("[data-c]").forEach(b => b.onclick = () => copy(b.dataset.c));

$$(".tab").forEach(b => b.onclick = () => {
  $$(".tab").forEach(x => x.classList.toggle("on", x === b));
  $$(".panel").forEach(p => p.classList.toggle("on", p.id === b.dataset.t));
});
$("#theme").onclick = () => {
  const h = document.documentElement, light = h.dataset.theme === "dark";
  h.dataset.theme = light ? "light" : "dark"; $("#theme").textContent = light ? "🌙 Dark mode" : "☀ Light mode";
};

// ---- Analyze ----
const history = [];
function paint(r) {
  document.documentElement.style.setProperty("--score", color(r.score));
  $("#arc").style.strokeDashoffset = 326.7 * (1 - r.score / 100);
  $("#score").textContent = r.score; $("#label").textContent = r.label;
  $("#ent").textContent = r.entropy + " bits"; $("#len").textContent = r.length || 0;
  const names = ["12+ characters", "Lowercase", "Uppercase", "Numbers", "Symbols", "No common patterns"];
  $("#checks").innerHTML = names.map(n => `<li class="${(r.checks || {})[n] ? "y" : ""}">${n}</li>`).join("");
  const c = r.composition || {lower: 0, upper: 0, digits: 0, symbols: 0};
  $("#comp").innerHTML = [["lower", "abc"], ["upper", "ABC"], ["digits", "123"], ["symbols", "#$%"]].map(([k, l]) => `<div><b>${c[k]}</b><span>${l}</span></div>`).join("");
  $("#issues").innerHTML = [...r.issues, ...r.suggestions].map(i => `<li>${esc(i)}</li>`).join("");
  $("#attacks").innerHTML = (r.attacks || []).map(a => `<li><span>${a.name}</span><b>${a.time}</b></li>`).join("") || "<li>Type a password to see estimates.</li>";
}
function spark() {
  const pts = history.map((v, i) => `${history.length < 2 ? 0 : i / (history.length - 1) * 300},${76 - v * .72}`).join(" ");
  $("#spark").innerHTML = history.length > 1 ? `<polyline points="${pts}"/>` : "";
}
const logScore = debounce(s => { if (s.score || s.length) { history.push(s.score); if (history.length > 12) history.shift(); spark(); } }, 900);
const analyze = debounce(async () => { $("#breachOut").textContent = ""; const r = await post("/api/analyze", {password: $("#pw").value}); paint(r); logScore(r); });
$("#pw").oninput = analyze;
$("#eye").onclick = () => { const p = $("#pw"), s = p.type === "password"; p.type = s ? "text" : "password"; $("#eye").textContent = s ? "Hide" : "Show"; };
$("#breach").onclick = async () => {
  if (!$("#pw").value) return;
  $("#breachOut").textContent = "Checking...";
  const {count} = await post("/api/breach", {password: $("#pw").value});
  $("#breachOut").textContent = count === null ? "Could not reach the breach database. Check your connection."
    : count ? `Found in ${count.toLocaleString()} known breaches. Do not use this password.` : "Not found in known breaches.";
};
analyze();

// ---- Batch ----
$("#bsample").onclick = () => $("#btext").value = "password123\nSummer2024!\nqwertyuiop\nTr0ub4dor&3\ncorrect-horse-battery-staple\nk9#Tz!vQ2p@Lm8xR";
$("#brun").onclick = async () => {
  const r = await post("/api/batch", {text: $("#btext").value});
  $("#bout").hidden = false;
  $("#bkpi").innerHTML = [["Tested", r.items.length], ["Average score", r.avg], ["Weak (<40)", r.weak]].map(([k, v]) => `<div class="kpi"><b>${v}</b><span>${k}</span></div>`).join("");
  $("#btable").innerHTML = "<tr><th>Password</th><th>Score</th><th>Entropy</th><th>Main issue</th></tr>" + r.items.map(i =>
    `<tr><td><code>${esc(i.masked)}</code></td><td><span class="meter"><i style="width:${i.score}%;background:${color(i.score)}"></i></span>${i.score} ${i.label}</td><td>${i.entropy}</td><td>${esc(i.issue)}</td></tr>`).join("");
};

// ---- Reuse audit ----
$("#sample").onclick = async () => { $("#csv").value = await (await fetch("/static/sample_dataset.csv")).text(); };
$("#file").onchange = async e => { $("#csv").value = await e.target.files[0].text(); };
let last = null;
$("#run").onclick = async () => {
  const r = last = await post("/api/dataset", {csv: $("#csv").value});
  $("#report").hidden = false;
  $("#kpis").innerHTML = [["Accounts", r.total], ["Avg strength", r.avg_score], ["Reused groups", r.reused.length], ["Risk index", r.risk_index + "/100"]].map(([k, v]) => `<div class="kpi"><b>${v}</b><span>${k}</span></div>`).join("");
  const mx = Math.max(...r.distribution, 1), cols = ["#ff5d73", "#ff8a5c", "#ffb454", "#9be08a", "#5ee0b0"], names = ["Very weak", "Weak", "Fair", "Strong", "Excellent"];
  $("#dist").innerHTML = r.distribution.map((n, i) => `<div class="bar">${n}<i style="height:${n / mx * 100}%;background:${cols[i]}"></i>${names[i]}</div>`).join("");
  const fill = (id, arr, f, empty) => $(id).innerHTML = arr.length ? arr.map(f).join("") : `<li>${empty}</li>`;
  fill("#risky", r.risky_users, u => `<li>${esc(u.user)} <span class="tag">${u.reused} repeats</span></li>`, "No user reuses a password.");
  fill("#reused", r.reused, g => `<li><code>${esc(g.masked)}</code> <span class="tag">${g.count} accounts</span><br>${g.accounts.map(esc).join(", ")}</li>`, "No reuse found.");
  fill("#weak", r.weak, w => `<li>${esc(w.user)}@${esc(w.site)} <code>${esc(w.masked)}</code> <span class="tag">${w.score}/100</span><br>${w.issues.map(esc).join("; ")}</li>`, "No weak passwords.");
  fill("#similar", r.similar, s => `<li><code>${esc(s.base)}</code> variants on ${s.accounts.map(esc).join(", ")}</li>`, "No near-duplicates.");
};
$("#export").onclick = () => last && download("password-audit.json", JSON.stringify(last, null, 2), "application/json");
$("#exportCsv").onclick = () => last && download("weak-passwords.csv", "user,site,masked,score\n" + last.weak.map(w => [w.user, w.site, w.masked, w.score].join(",")).join("\n"), "text/csv");

// ---- Generator ----
let mode = "random";
$$(".seg button").forEach(b => b.onclick = () => {
  mode = b.dataset.m; $$(".seg button").forEach(x => x.classList.toggle("on", x === b));
  $("#lenWrap").hidden = mode === "passphrase"; $("#wWrap").hidden = mode !== "passphrase"; $("#rOpts").hidden = mode !== "random";
  const g = $("#glen"); g.min = mode === "pin" ? 4 : 8; g.max = mode === "pin" ? 12 : mode === "pronounce" ? 32 : 48;
  g.value = mode === "pin" ? 6 : mode === "pronounce" ? 14 : 16; $("#lenOut").textContent = g.value; gen();
});
[["#glen", "#lenOut"], ["#gw", "#wOut"], ["#gc", "#cOut"]].forEach(([i, o]) => $(i).oninput = e => { $(o).textContent = e.target.value; gen(); });
["#gu", "#gd", "#gs"].forEach(s => $(s).onchange = gen);
async function gen() {
  const {items} = await post("/api/generate", {mode, count: +$("#gc").value, length: +$("#glen").value, words: +$("#gw").value, upper: $("#gu").checked, digits: $("#gd").checked, symbols: $("#gs").checked});
  $("#gout").innerHTML = items.map(i => `<li><code>${esc(i.password)}</code><small>${i.entropy} bits · cracks in ${i.crack_time}</small><b>${i.score}</b><button class="ghost" data-c="${esc(i.password)}">Copy</button></li>`).join("");
  bindCopy();
}
$("#gbtn").onclick = gen; gen();

// ---- Strengthen ----
$("#ibtn").onclick = async () => {
  const list = await post("/api/improve", {password: $("#base").value});
  $("#sugs").innerHTML = list.map(s => `<li><code>${esc(s.password)}</code><b>${s.score}/100</b><button class="ghost" data-c="${esc(s.password)}">Copy</button></li>`).join("");
  bindCopy();
};

// ---- Policy ----
const runPolicy = debounce(async () => {
  const policy = {min_len: +$("#pl").value}; $$("[data-p]").forEach(c => policy[c.dataset.p] = c.checked);
  const r = await post("/api/policy", {password: $("#ppw").value, policy});
  $("#pout").innerHTML = r.map(x => `<li class="${$("#ppw").value ? (x.ok ? "y" : "n") : ""}">${x.rule}</li>`).join("");
  const ok = $("#ppw").value && r.every(x => x.ok);
  $("#pverdict").textContent = !$("#ppw").value ? "" : ok ? "✓ Meets policy" : `✕ ${r.filter(x => !x.ok).length} rule(s) failed`;
  $("#pverdict").style.color = ok ? "var(--ok)" : "var(--bad)";
});
$("#pl").oninput = e => { $("#plOut").textContent = e.target.value; runPolicy(); };
$("#ppw").oninput = runPolicy; $$("[data-p]").forEach(c => c.onchange = runPolicy); runPolicy();

// ---- Hash lab ----
const runHash = debounce(async () => {
  const t = $("#htext").value; if (!t) { $("#hout").innerHTML = ""; return; }
  const h = await post("/api/hash", {text: t});
  const rows = [["MD5", h.md5], ["SHA-1", h.sha1], ["SHA-256", h.sha256], ["SHA-512", h.sha512], ["Salt", h.salt], ["Salted SHA-256", h.salted_sha256]];
  $("#hout").innerHTML = rows.map(([n, v]) => `<li><b>${n}</b><code>${v}</code><button class="ghost" data-c="${v}">Copy</button></li>`).join("");
  bindCopy();
});
$("#htext").oninput = runHash;

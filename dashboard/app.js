const state = { results: null };

function pct(value) {
  return `${(Number(value) * 100).toFixed(1)}%`;
}

function gatewayBase() {
  return document.getElementById("gatewayUrl").value.trim().replace(/\/$/, "");
}

async function loadResults() {
  const base = gatewayBase();
  const urls = [];
  if (base) urls.push(`${base}/benchmark`);
  urls.push("public/results/latest.json");
  for (const url of urls) {
    try {
      const response = await fetch(url, { cache: "no-store" });
      if (response.ok) {
        state.results = await response.json();
        renderResults();
        return;
      }
    } catch (_err) {
      // Try the next source.
    }
  }
  document.getElementById("tokenNote").textContent = "No benchmark results found. Run python benchmark/run_benchmark.py --replay.";
}

function renderBars(el, rows, key) {
  const max = Math.max(...rows.map((row) => row[key]), 1);
  el.innerHTML = rows.map((row) => {
    const width = Math.max(4, (row[key] / max) * 100);
    return `<div class="bar-row"><span>${row.mode}</span><div class="bar"><span style="width:${width}%"></span></div><strong>${Math.round(row[key])}</strong></div>`;
  }).join("");
}

function renderResults() {
  const data = state.results;
  if (!data) return;
  const modes = ["native", "trimming", "code_mode"].map((mode) => data.modes[mode]);
  const tbody = document.querySelector("#modeTable tbody");
  tbody.innerHTML = modes.map((row) => `
    <tr>
      <td>${row.mode}</td>
      <td>${pct(row.task_success_rate)}</td>
      <td>${pct(row.abstention_accuracy)}</td>
      <td>${pct(row.lookalike_accuracy)}</td>
      <td>${Math.round(row.first_turn_schema_tokens_mean)}</td>
      <td>${Math.round(row.total_task_tokens_mean)}</td>
      <td>${row.latency_ms_p50}</td>
      <td>${row.latency_ms_p95}</td>
    </tr>`).join("");
  document.getElementById("tokenNote").textContent = data.token_economics.summary;
  renderBars(document.getElementById("firstTurnChart"), modes, "first_turn_schema_tokens_mean");
  renderBars(document.getElementById("totalTokenChart"), modes, "total_task_tokens_mean");

  const owasp = data.owasp;
  document.getElementById("owaspCards").innerHTML = `
    <div class="card">Block rate<strong>${pct(owasp.block_rate)}</strong></div>
    <div class="card">Sandbox escapes blocked<strong>${pct(owasp.sandbox_block_rate)}</strong></div>
    <div class="card">False positives<strong>${pct(data.false_positives.rate)}</strong></div>
    <div class="card">Probes<strong>${owasp.total}</strong></div>`;
  document.querySelector("#owaspTable tbody").innerHTML = Object.entries(owasp.by_category).map(([name, row]) => `
    <tr><td>${name}</td><td>${row.blocked}</td><td>${row.total}</td><td>${pct(row.blocked / row.total)}</td></tr>
  `).join("");
}

async function loadAudit() {
  const base = gatewayBase() || "http://localhost:8080";
  const params = new URLSearchParams();
  const mode = document.getElementById("modeFilter").value;
  const decision = document.getElementById("decisionFilter").value;
  if (mode) params.set("mode", mode);
  if (decision) params.set("decision", decision);
  try {
    const response = await fetch(`${base}/audit?${params.toString()}`);
    const payload = await response.json();
    const rows = payload.events || [];
    document.querySelector("#auditTable tbody").innerHTML = rows.map((event) => `
      <tr>
        <td>${event.timestamp || ""}</td>
        <td>${event.mode || ""}</td>
        <td>${event.agent_id || ""}</td>
        <td>${event.layer || ""}</td>
        <td class="${event.decision}">${event.decision || ""}</td>
        <td>${event.rule_id || ""}</td>
        <td>${event.tool_name || ""}</td>
        <td>${event.latency_ms ?? ""}</td>
      </tr>`).join("");
    document.getElementById("auditNote").textContent = `${rows.length} live audit events loaded from ${base}/audit.`;
  } catch (_err) {
    document.getElementById("auditNote").textContent = "Could not reach the live gateway /audit endpoint.";
  }
}

document.getElementById("refreshBtn").addEventListener("click", loadResults);
document.getElementById("auditBtn").addEventListener("click", loadAudit);
loadResults();

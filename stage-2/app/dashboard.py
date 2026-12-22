"""Self-contained, offline operations dashboard HTML for Exposure Stage 2."""
from __future__ import annotations

DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="icon" href="data:,">
  <title>Exposure — Operations Dashboard</title>
  <style>
    :root {
      --bg: #f4f6f9;
      --surface: #ffffff;
      --surface-alt: #f8fafc;
      --border: #dce3ec;
      --border-strong: #c2cddb;
      --text: #0f172a;
      --muted: #526075;
      --accent: #1d4ed8;
      --accent-hover: #1e40af;
      --danger-bg: #fef2f2;
      --danger-border: #fecaca;
      --danger-text: #b91c1c;
      --warn-bg: #fffbeb;
      --warn-border: #fde68a;
      --warn-text: #b45309;
      --ok-bg: #eff6ff;
      --ok-border: #bfdbfe;
      --ok-text: #1d4ed8;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      font-family: var(--sans);
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }

    .page {
      max-width: 1180px;
      margin: 0 auto;
      padding: 28px 20px 56px;
    }

    header.topbar {
      display: flex;
      flex-wrap: wrap;
      align-items: flex-end;
      justify-content: space-between;
      gap: 16px;
      margin-bottom: 24px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
    }

    .brand h1 {
      margin: 0;
      font-size: 1.5rem;
      font-weight: 700;
      letter-spacing: -0.02em;
    }

    .brand p {
      margin: 4px 0 0;
      font-size: 0.9rem;
      color: var(--muted);
    }

    .auth-form {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
    }

    .auth-form label {
      font-size: 0.82rem;
      font-weight: 600;
      color: var(--muted);
    }

    .input-token {
      width: 280px;
      max-width: 100%;
      padding: 9px 12px;
      border: 1px solid var(--border-strong);
      border-radius: 8px;
      background: var(--surface);
      color: var(--text);
      font-family: var(--mono);
      font-size: 0.88rem;
    }

    .input-token:focus,
    .eco-select:focus {
      outline: 2px solid var(--accent);
      outline-offset: 1px;
      border-color: var(--accent);
    }

    .btn {
      padding: 9px 16px;
      border-radius: 8px;
      border: 1px solid transparent;
      font-size: 0.88rem;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.12s ease, border-color 0.12s ease;
    }

    .btn-primary {
      background: var(--accent);
      color: #ffffff;
    }

    .btn-primary:hover {
      background: var(--accent-hover);
    }

    .btn-secondary {
      background: var(--surface);
      color: var(--text);
      border-color: var(--border-strong);
    }

    .btn-secondary:hover {
      background: var(--surface-alt);
    }

    .btn:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }

    .alert-error {
      margin-bottom: 20px;
      padding: 14px 16px;
      border-radius: 10px;
      background: var(--danger-bg);
      border: 1px solid var(--danger-border);
      color: var(--danger-text);
      font-weight: 500;
    }

    .status-note {
      margin-bottom: 18px;
      padding: 14px 16px;
      border-radius: 10px;
      background: var(--surface);
      border: 1px solid var(--border);
      color: var(--muted);
      font-size: 0.92rem;
    }

    .summary-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }

    .kpi-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px 18px;
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    }

    .kpi-label {
      font-size: 0.78rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      margin-bottom: 6px;
    }

    .kpi-value {
      font-family: var(--mono);
      font-size: 1.55rem;
      font-weight: 700;
      color: var(--text);
      word-break: break-all;
    }

    .kpi-card.kpi-danger .kpi-value {
      color: var(--danger-text);
    }

    .kpi-card.kpi-warn .kpi-value {
      color: var(--warn-text);
    }

    .panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      overflow: hidden;
      box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    }

    .panel-header {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 14px 18px;
      background: var(--surface-alt);
      border-bottom: 1px solid var(--border);
    }

    .panel-title-wrap {
      display: flex;
      align-items: baseline;
      gap: 10px;
    }

    .panel-title {
      margin: 0;
      font-size: 1rem;
      font-weight: 700;
    }

    .panel-subtitle {
      font-size: 0.82rem;
      color: var(--muted);
    }

    .panel-controls {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px;
    }

    .panel-controls label {
      font-size: 0.82rem;
      font-weight: 600;
      color: var(--muted);
    }

    .eco-select {
      padding: 8px 12px;
      border-radius: 8px;
      border: 1px solid var(--border-strong);
      background: var(--surface);
      color: var(--text);
      font-size: 0.88rem;
    }

    .table-wrap {
      width: 100%;
      overflow-x: auto;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }

    thead th {
      text-align: left;
      padding: 11px 16px;
      font-size: 0.76rem;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      background: var(--surface-alt);
      border-bottom: 1px solid var(--border);
      white-space: nowrap;
    }

    tbody td {
      padding: 11px 16px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }

    tbody tr:last-child td {
      border-bottom: none;
    }

    tbody tr:hover {
      background: #f8fafc;
    }

    .mono {
      font-family: var(--mono);
      font-size: 0.84rem;
    }

    .state-badge {
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 700;
      letter-spacing: 0.01em;
      border: 1px solid transparent;
    }

    .state-exploited {
      background: var(--danger-bg);
      color: var(--danger-text);
      border-color: var(--danger-border);
    }

    .state-overdue {
      background: var(--warn-bg);
      color: var(--warn-text);
      border-color: var(--warn-border);
    }

    .state-open {
      background: var(--ok-bg);
      color: var(--ok-text);
      border-color: var(--ok-border);
    }

    .empty-banner {
      padding: 28px 18px;
      text-align: center;
      color: var(--muted);
      font-size: 0.92rem;
    }

    [hidden] {
      display: none !important;
    }
  </style>
</head>
<body>
  <div class="page">
    <header class="topbar">
      <div class="brand">
        <h1>Exposure Operations Dashboard</h1>
        <p>Fleet vulnerability risk and active exposures across ecosystems</p>
      </div>
      <form id="auth-form" class="auth-form" autocomplete="off">
        <label for="token-input">Ops Token</label>
        <input
          id="token-input"
          class="input-token"
          type="text"
          data-testid="dashboard-token"
          placeholder="Enter ops bearer token"
          spellcheck="false"
        >
        <button id="open-btn" class="btn btn-primary" type="submit" data-testid="dashboard-open">
          Open
        </button>
      </form>
    </header>

    <div id="error-box" class="alert-error" role="alert" data-testid="dashboard-error" hidden></div>

    <div id="welcome-box" class="status-note">
      Enter the operations token and choose <strong>Open</strong> to view fleet summary and active exposures.
    </div>

    <main id="fleet-section" hidden>
      <section class="summary-grid" aria-label="Fleet summary">
        <div class="kpi-card">
          <div class="kpi-label">Day</div>
          <div class="kpi-value" data-testid="summary-day"></div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Open Exposures</div>
          <div class="kpi-value" data-testid="summary-open-exposures"></div>
        </div>
        <div class="kpi-card kpi-warn">
          <div class="kpi-label">Overdue</div>
          <div class="kpi-value" data-testid="summary-overdue"></div>
        </div>
        <div class="kpi-card kpi-danger">
          <div class="kpi-label">Exploited Open</div>
          <div class="kpi-value" data-testid="summary-exploited-open"></div>
        </div>
        <div class="kpi-card">
          <div class="kpi-label">Fleet Risk</div>
          <div class="kpi-value" data-testid="summary-risk"></div>
        </div>
      </section>

      <section class="panel" aria-label="Open exposures">
        <div class="panel-header">
          <div class="panel-title-wrap">
            <h2 class="panel-title">Open Exposures</h2>
            <span id="exposures-count-note" class="panel-subtitle"></span>
          </div>
          <div class="panel-controls">
            <label for="eco-select">Ecosystem</label>
            <select id="eco-select" class="eco-select" data-testid="exposures-ecosystem">
              <option value="">All ecosystems</option>
              <option value="plain">plain</option>
              <option value="wren">wren</option>
              <option value="heron">heron</option>
              <option value="crane">crane</option>
            </select>
            <button id="refresh-btn" class="btn btn-secondary" type="button" data-testid="dashboard-refresh">
              Refresh
            </button>
          </div>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Deployment</th>
                <th>Advisory</th>
                <th>Package</th>
                <th>Version</th>
                <th>Fix By</th>
                <th>State</th>
              </tr>
            </thead>
            <tbody id="exposures-body" data-testid="exposures"></tbody>
          </table>
        </div>
        <div id="exposures-empty" class="empty-banner" hidden>
          No open exposures in the selected ecosystem.
        </div>
      </section>
    </main>
  </div>

  <script>
    (function () {
      "use strict";

      const authForm = document.getElementById("auth-form");
      const tokenInput = document.getElementById("token-input");
      const openBtn = document.getElementById("open-btn");
      const refreshBtn = document.getElementById("refresh-btn");
      const ecoSelect = document.getElementById("eco-select");
      const errorBox = document.getElementById("error-box");
      const welcomeBox = document.getElementById("welcome-box");
      const fleetSection = document.getElementById("fleet-section");
      const exposuresBody = document.getElementById("exposures-body");
      const exposuresEmpty = document.getElementById("exposures-empty");
      const exposuresCountNote = document.getElementById("exposures-count-note");

      const summaryEls = {
        day: document.querySelector('[data-testid="summary-day"]'),
        open_exposures: document.querySelector('[data-testid="summary-open-exposures"]'),
        overdue: document.querySelector('[data-testid="summary-overdue"]'),
        exploited_open: document.querySelector('[data-testid="summary-exploited-open"]'),
        risk: document.querySelector('[data-testid="summary-risk"]'),
      };

      let activeToken = "";
      let requestSeq = 0;

      // Preserve exact decimal text for >53-bit integers on numeric API fields.
      function parseJsonPreserveBigInts(rawText) {
        const patched = rawText.replace(
          /"(day|fix_by|opened_day|open_exposures|overdue|exploited_open|risk)":\s*(\d{16,})/g,
          '"$1":"$2"'
        );
        return JSON.parse(patched);
      }

      function clearFleetDom() {
        for (const key of Object.keys(summaryEls)) {
          summaryEls[key].textContent = "";
        }
        exposuresBody.replaceChildren();
        exposuresEmpty.hidden = true;
        exposuresCountNote.textContent = "";
      }

      function showError(message) {
        fleetSection.hidden = true;
        welcomeBox.hidden = true;
        clearFleetDom();
        errorBox.textContent = message;
        errorBox.hidden = false;
      }

      function hideError() {
        errorBox.textContent = "";
        errorBox.hidden = true;
      }

      function setBusy(busy) {
        openBtn.disabled = busy;
        refreshBtn.disabled = busy;
      }

      function renderSummary(summary) {
        summaryEls.day.textContent = String(summary.day);
        summaryEls.open_exposures.textContent = String(summary.open_exposures);
        summaryEls.overdue.textContent = String(summary.overdue);
        summaryEls.exploited_open.textContent = String(summary.exploited_open);
        summaryEls.risk.textContent = String(summary.risk);
      }

      function renderExposures(exposures, hasMore) {
        const fragment = document.createDocumentFragment();
        for (const exp of exposures) {
          const rowKey = `${exp.deployment_id}/${exp.advisory_id}`;
          const tr = document.createElement("tr");
          tr.setAttribute("data-testid", `exposure-${rowKey}`);

          const tdDep = document.createElement("td");
          tdDep.className = "mono";
          tdDep.textContent = String(exp.deployment_id);

          const tdAdv = document.createElement("td");
          tdAdv.className = "mono";
          tdAdv.textContent = String(exp.advisory_id);

          const tdPkg = document.createElement("td");
          tdPkg.className = "mono";
          tdPkg.setAttribute("data-testid", `exposure-${rowKey}-package`);
          tdPkg.textContent = `${exp.ecosystem} ${exp.package}`;

          const tdVer = document.createElement("td");
          tdVer.className = "mono";
          tdVer.setAttribute("data-testid", `exposure-${rowKey}-version`);
          tdVer.textContent = String(exp.version);

          const tdDue = document.createElement("td");
          tdDue.className = "mono";
          tdDue.setAttribute("data-testid", `exposure-${rowKey}-due`);
          tdDue.textContent = String(exp.fix_by);

          const stateLabel = exp.exploited ? "exploited" : (exp.overdue ? "overdue" : "open");
          const tdState = document.createElement("td");
          const badge = document.createElement("span");
          badge.className = `state-badge state-${stateLabel}`;
          badge.setAttribute("data-testid", `exposure-${rowKey}-state`);
          badge.textContent = stateLabel;
          tdState.appendChild(badge);

          tr.appendChild(tdDep);
          tr.appendChild(tdAdv);
          tr.appendChild(tdPkg);
          tr.appendChild(tdVer);
          tr.appendChild(tdDue);
          tr.appendChild(tdState);
          fragment.appendChild(tr);
        }

        exposuresBody.replaceChildren(fragment);
        exposuresEmpty.hidden = exposures.length > 0;
        exposuresCountNote.textContent = hasMore
          ? `Showing first ${exposures.length} exposures (more available)`
          : `Showing ${exposures.length} exposure${exposures.length === 1 ? "" : "s"}`;
      }

      async function fetchJson(url, token) {
        const resp = await fetch(url, {
          method: "GET",
          headers: {
            "Authorization": `Bearer ${token}`,
            "Accept": "application/json",
          },
          cache: "no-store",
        });
        const rawText = await resp.text();
        let data = null;
        if (rawText) {
          try {
            data = parseJsonPreserveBigInts(rawText);
          } catch (_err) {
            data = null;
          }
        }
        return { ok: resp.ok, status: resp.status, data };
      }

      async function loadFleet(token) {
        const seq = ++requestSeq;
        if (!token) {
          showError("Authentication failed: an ops token is required.");
          return;
        }
        setBusy(true);
        try {
          const eco = ecoSelect.value;
          const expUrl = eco
            ? `/exposures?limit=50&ecosystem=${encodeURIComponent(eco)}`
            : "/exposures?limit=50";

          const [summaryRes, exposuresRes] = await Promise.all([
            fetchJson("/summary", token),
            fetchJson(expUrl, token),
          ]);

          if (seq !== requestSeq) {
            return;
          }

          if (!summaryRes.ok) {
            const msg = summaryRes.data && summaryRes.data.error && summaryRes.data.error.message
              ? summaryRes.data.error.message
              : `Access denied (HTTP ${summaryRes.status})`;
            if (summaryRes.status === 401 || summaryRes.status === 403) {
              showError(`Operations token required: ${msg}`);
            } else {
              showError(`Unable to load fleet summary: ${msg}`);
            }
            return;
          }

          if (!exposuresRes.ok) {
            const msg = exposuresRes.data && exposuresRes.data.error && exposuresRes.data.error.message
              ? exposuresRes.data.error.message
              : `Unable to load exposures (HTTP ${exposuresRes.status})`;
            showError(msg);
            return;
          }

          activeToken = token;
          hideError();
          welcomeBox.hidden = true;
          renderSummary(summaryRes.data);
          renderExposures(exposuresRes.data.exposures || [], Boolean(exposuresRes.data.has_more));
          fleetSection.hidden = false;
        } catch (_err) {
          if (seq !== requestSeq) {
            return;
          }
          showError("Unable to reach the Exposure service.");
        } finally {
          if (seq === requestSeq) {
            setBusy(false);
          }
        }
      }

      authForm.addEventListener("submit", function (event) {
        event.preventDefault();
        loadFleet(tokenInput.value);
      });

      refreshBtn.addEventListener("click", function () {
        loadFleet(activeToken || tokenInput.value);
      });

      ecoSelect.addEventListener("change", function () {
        if (!fleetSection.hidden && activeToken) {
          loadFleet(activeToken);
        }
      });
    })();
  </script>
</body>
</html>
"""

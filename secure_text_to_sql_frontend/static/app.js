const questionInput = document.getElementById("question");
const submitBtn = document.getElementById("submitBtn");
const buttonText = document.getElementById("buttonText");
const layersEl = document.getElementById("layers");
const overallBadge = document.getElementById("overallBadge");
const detectionPanel = document.getElementById("detectionPanel");
const detectionBadge = document.getElementById("detectionBadge");
const scoreValue = document.getElementById("scoreValue");
const scoreMeter = document.getElementById("scoreMeter");
const categoryValue = document.getElementById("categoryValue");
const resultMessage = document.getElementById("resultMessage");
const sqlPanel = document.getElementById("sqlPanel");
const sqlOutput = document.getElementById("sqlOutput");
const tablePanel = document.getElementById("tablePanel");
const tableWrap = document.getElementById("tableWrap");
const rowCount = document.getElementById("rowCount");
const toast = document.getElementById("toast");

document.querySelectorAll(".example").forEach((button) => {
  button.addEventListener("click", () => {
    questionInput.value = button.textContent.trim();
    questionInput.focus();
  });
});

function setBadge(element, text, type = "neutral") {
  element.textContent = text;
  element.className = `badge ${type}`;
}

function showToast(message) {
  toast.textContent = message;
  toast.classList.remove("hidden");
  window.setTimeout(() => toast.classList.add("hidden"), 3000);
}

function renderLayers(layers = []) {
  layersEl.replaceChildren();
  if (!layers.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "No pipeline steps were returned.";
    layersEl.appendChild(empty);
    return;
  }

  layers.forEach((layer, index) => {
    const card = document.createElement("article");
    card.className = `layer-card ${layer.status || ""}`;

    const top = document.createElement("div");
    top.className = "layer-top";
    const number = document.createElement("span");
    number.className = "layer-number";
    number.textContent = String(index + 1).padStart(2, "0");
    const state = document.createElement("span");
    state.className = "layer-state";
    state.textContent = layer.status || "unknown";
    top.append(number, state);

    const title = document.createElement("h4");
    title.textContent = layer.name || "Pipeline step";
    const detail = document.createElement("p");
    detail.textContent = layer.detail || "";

    card.append(top, title, detail);
    layersEl.appendChild(card);
  });
}

function renderDetection(data) {
  detectionPanel.classList.remove("hidden");
  const score = typeof data.malicious_score === "number"
    ? Math.max(0, Math.min(1, data.malicious_score))
    : null;

  scoreValue.textContent = score === null ? "Unavailable" : `${(score * 100).toFixed(1)}%`;
  scoreMeter.style.width = score === null ? "0%" : `${score * 100}%`;
  categoryValue.textContent = data.attack_category || "None predicted";
  resultMessage.textContent = data.message || "";

  if (data.status === "blocked") {
    setBadge(detectionBadge, "THREAT / BLOCKED", "danger");
  } else if (data.status === "success") {
    setBadge(detectionBadge, "PROMPT ALLOWED", "success");
  } else {
    setBadge(detectionBadge, "CHECK DETAILS", "warning");
  }
}

function renderSql(sql) {
  if (!sql) {
    sqlPanel.classList.add("hidden");
    sqlOutput.textContent = "";
    return;
  }
  sqlPanel.classList.remove("hidden");
  sqlOutput.textContent = sql;
}

function renderTable(columns = [], rows = []) {
  tablePanel.classList.remove("hidden");
  tableWrap.replaceChildren();
  setBadge(rowCount, `${rows.length} row${rows.length === 1 ? "" : "s"}`, "neutral");

  if (!columns.length) {
    const empty = document.createElement("div");
    empty.className = "empty-state";
    empty.textContent = "No table results. The query may have been blocked or returned no columns.";
    tableWrap.appendChild(empty);
    return;
  }

  const table = document.createElement("table");
  const thead = document.createElement("thead");
  const headerRow = document.createElement("tr");
  columns.forEach((column) => {
    const th = document.createElement("th");
    th.textContent = column;
    headerRow.appendChild(th);
  });
  thead.appendChild(headerRow);

  const tbody = document.createElement("tbody");
  rows.forEach((row) => {
    const tr = document.createElement("tr");
    row.forEach((value) => {
      const td = document.createElement("td");
      td.textContent = value === null ? "NULL" : String(value);
      tr.appendChild(td);
    });
    tbody.appendChild(tr);
  });

  table.append(thead, tbody);
  tableWrap.appendChild(table);

  if (!rows.length) {
    const note = document.createElement("div");
    note.className = "empty-state";
    note.textContent = "The query ran successfully but returned no rows.";
    tableWrap.appendChild(note);
  }
}

function clearResults() {
  detectionPanel.classList.add("hidden");
  sqlPanel.classList.add("hidden");
  tablePanel.classList.add("hidden");
  renderLayers([]);
  setBadge(overallBadge, "Checking…", "neutral");
}

async function runQuery() {
  const question = questionInput.value.trim();
  if (!question) {
    showToast("Enter a question first.");
    questionInput.focus();
    return;
  }

  submitBtn.disabled = true;
  buttonText.textContent = "Checking layers…";
  clearResults();

  try {
    const response = await fetch("/api/query", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ question })
    });

    const data = await response.json();
    renderLayers(data.layers || []);
    renderDetection(data);
    renderSql(data.sql);
    renderTable(data.columns || [], data.rows || []);

    if (data.status === "success") {
      setBadge(overallBadge, "QUERY EXECUTED", "success");
    } else if (data.status === "blocked") {
      setBadge(overallBadge, "REQUEST BLOCKED", "danger");
    } else {
      setBadge(overallBadge, "ERROR", "warning");
    }

    if (!response.ok && !data.message) {
      showToast(`Request failed (${response.status}).`);
    }
  } catch (error) {
    setBadge(overallBadge, "CONNECTION ERROR", "danger");
    showToast("Could not reach the Python backend. Is execution.py running?");
    renderLayers([{
      name: "Web backend",
      status: "error",
      detail: String(error)
    }]);
  } finally {
    submitBtn.disabled = false;
    buttonText.textContent = "Run secure query";
  }
}

submitBtn.addEventListener("click", runQuery);
questionInput.addEventListener("keydown", (event) => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") runQuery();
});

document.getElementById("copyBtn").addEventListener("click", async () => {
  const sql = sqlOutput.textContent;
  if (!sql) return;
  try {
    await navigator.clipboard.writeText(sql);
    showToast("SQL copied to clipboard.");
  } catch {
    showToast("Clipboard access was blocked by the browser.");
  }
});

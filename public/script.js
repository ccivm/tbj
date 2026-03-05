const humanSection = document.getElementById("human-section");
const agentSection = document.getElementById("agent-section");
const modeButtons = Array.from(document.querySelectorAll(".mode-btn"));

const skillInput = document.getElementById("skill-input");
const skillTextInput = document.getElementById("skill-text-input");
const scanBtn = document.getElementById("scan-btn");
const results = document.getElementById("results");

const githubInput = document.getElementById("github-input");
const githubBtn = document.getElementById("github-btn");
const zipInput = document.getElementById("zip-input");
const zipBtn = document.getElementById("zip-btn");

const sampleSkills = Array.from(document.querySelectorAll(".sample-skill"));

function escapeHtml(value) {
  return String(value || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

function setMode(mode) {
  const human = mode === "human";
  humanSection.classList.toggle("hidden", !human);
  agentSection.classList.toggle("hidden", human);

  modeButtons.forEach((btn) => {
    const active = btn.dataset.mode === mode;
    btn.classList.toggle("active", active);
  });
}

function setButtonLoading(button, loading, label) {
  if (loading) {
    button.disabled = true;
    button.textContent = "Scanning...";
    return;
  }
  button.disabled = false;
  button.textContent = label;
}

function actionToBadgeClass(action) {
  if (action === "allow_install") return "badge-benign";
  if (action === "manual_review") return "badge-manual";
  if (action === "block_install") return "badge-malicious";
  return "badge-unknown";
}

function verdictToBadgeClass(verdict) {
  if (verdict === "benign") return "badge-benign";
  if (verdict === "malicious") return "badge-malicious";
  return "badge-unknown";
}

function renderArtifact(item) {
  const skillName = item.extractedSkillName || "unknown-skill";
  const verdict = item?.clawdex?.verdict || "unknown";
  const action = item?.recommendation?.action || "require_user_approval";
  const findings = item?.local?.findings || [];
  const llm = item?.llm || {};
  const dino = item?.dino || {};

  const findingsHtml = findings.length
    ? `<ul class="result-list">
      ${findings
        .map(
          (f) =>
            `<li>[${escapeHtml(f.severity)}] ${escapeHtml(f.title)} | <code>${escapeHtml(
              f.matched
            )}</code></li>`
        )
        .join("")}
    </ul>`
    : `<p class="result-line">No local risky pattern found.</p>`;

  return `
    <div class="result-card" style="margin-top: 10px;">
      <div class="result-head">
        <span class="result-name">${escapeHtml(skillName)}</span>
        <span class="badge ${verdictToBadgeClass(verdict)}">${escapeHtml(verdict)}</span>
        <span class="badge ${actionToBadgeClass(action)}">${escapeHtml(action)}</span>
      </div>
      <p class="result-line">source: ${escapeHtml(item.sourcePath)} | local: ${escapeHtml(
    item.local?.riskLevel
  )} (${escapeHtml(item.local?.score)}) | llm: ${escapeHtml(llm.riskLevel)} (${escapeHtml(
    llm.confidence
  )}) | dino: ${escapeHtml(dino.riskLevel)} (${escapeHtml(dino.score)})</p>
      ${
        item.clawdex?.error
          ? `<p class="result-line">Clawdex note: ${escapeHtml(item.clawdex.error)}</p>`
          : ""
      }
      <p class="result-line">LLM: ${escapeHtml(llm.summary || "")}</p>
      <p class="result-line">Dino: ${escapeHtml(dino.summary || "")}</p>
      ${
        Array.isArray(llm.reasons) && llm.reasons.length
          ? `<ul class="result-list">${llm.reasons
              .map((reason) => `<li>LLM reason: ${escapeHtml(reason)}</li>`)
              .join("")}</ul>`
          : ""
      }
      ${
        Array.isArray(dino.findings) && dino.findings.length
          ? `<ul class="result-list">${dino.findings
              .slice(0, 6)
              .map(
                (finding) =>
                  `<li>Dino finding [${escapeHtml(finding.severity)}] ${escapeHtml(
                    finding.type
                  )} at line ${escapeHtml(finding.line)}</li>`
              )
              .join("")}</ul>`
          : ""
      }
      ${findingsHtml}
    </div>
  `;
}

function renderAggregateResult(payload, title) {
  results.classList.remove("hidden");
  const overall = payload?.overall || {};
  const verdictSummary = overall?.verdictSummary || {};
  const llmSummary = overall?.llmSummary || {};
  const dinoSummary = overall?.dinoSummary || {};
  const artifacts = Array.isArray(payload?.artifacts) ? payload.artifacts : [];

  results.innerHTML = `
    <div class="result-card">
      <div class="result-head">
        <span class="result-name">${escapeHtml(title)}</span>
        <span class="badge ${actionToBadgeClass(overall.action)}">${escapeHtml(overall.action)}</span>
      </div>
      <p class="result-line">${escapeHtml(overall.message || "")}</p>
      <p class="result-line">
        artifacts=${escapeHtml(overall.totalArtifacts)} |
        findings=${escapeHtml(overall.totalFindings)} |
        highestRisk=${escapeHtml(overall.highestLocalRisk)} (${escapeHtml(overall.highestLocalScore)})
      </p>
      <p class="result-line">
        verdict summary: benign=${escapeHtml(verdictSummary.benign)} /
        malicious=${escapeHtml(verdictSummary.malicious)} /
        unknown=${escapeHtml(verdictSummary.unknown)}
      </p>
      <p class="result-line">
        llm summary: high=${escapeHtml(llmSummary.high)} /
        medium=${escapeHtml(llmSummary.medium)} /
        low=${escapeHtml(llmSummary.low)} /
        unknown=${escapeHtml(llmSummary.unknown)}
      </p>
      <p class="result-line">
        dino summary: high=${escapeHtml(dinoSummary.high)} /
        medium=${escapeHtml(dinoSummary.medium)} /
        low=${escapeHtml(dinoSummary.low)} /
        unknown=${escapeHtml(dinoSummary.unknown)}
      </p>
    </div>
    ${artifacts.map((item) => renderArtifact(item)).join("")}
  `;
}

async function checkManual() {
  const skillName = skillInput.value.trim();
  const skillText = skillTextInput.value;

  if (!skillName && !skillText.trim()) {
    alert("Provide a skill name/URL or paste skill text.");
    return;
  }

  setButtonLoading(scanBtn, true, "Scan");
  try {
    const response = await fetch("/api/check", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ skillName, skillText })
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.error || "Request failed");
    renderAggregateResult(payload, "Manual/Quick Check");
  } catch (error) {
    alert(`Check failed: ${error.message}`);
  } finally {
    setButtonLoading(scanBtn, false, "Scan");
  }
}

async function checkGithub() {
  const githubUrl = githubInput.value.trim();
  if (!githubUrl) {
    alert("Provide a GitHub URL.");
    return;
  }

  setButtonLoading(githubBtn, true, "Analyze GitHub");
  try {
    const response = await fetch("/api/check/github", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ githubUrl })
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.error || "Request failed");
    renderAggregateResult(payload, "GitHub Analysis");
  } catch (error) {
    alert(`Check failed: ${error.message}`);
  } finally {
    setButtonLoading(githubBtn, false, "Analyze GitHub");
  }
}

async function checkZip() {
  const file = zipInput.files?.[0];
  if (!file) {
    alert("Select a zip file.");
    return;
  }

  setButtonLoading(zipBtn, true, "Analyze Zip");
  try {
    const formData = new FormData();
    formData.append("archive", file);

    const response = await fetch("/api/check/archive", {
      method: "POST",
      body: formData
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(payload.error || "Request failed");
    renderAggregateResult(payload, "Archive Analysis");
  } catch (error) {
    alert(`Check failed: ${error.message}`);
  } finally {
    setButtonLoading(zipBtn, false, "Analyze Zip");
  }
}

modeButtons.forEach((btn) => {
  btn.addEventListener("click", () => setMode(btn.dataset.mode));
});

sampleSkills.forEach((item) => {
  item.addEventListener("click", () => {
    const skill = item.dataset.skill || "";
    skillInput.value = skill;
    checkManual();
  });
});

scanBtn.addEventListener("click", checkManual);
githubBtn.addEventListener("click", checkGithub);
zipBtn.addEventListener("click", checkZip);
skillInput.addEventListener("keydown", (event) => {
  if (event.key === "Enter") checkManual();
});

setMode("human");

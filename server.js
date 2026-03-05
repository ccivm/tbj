require("dotenv").config();

const express = require("express");
const path = require("path");
const os = require("os");
const fs = require("fs/promises");
const multer = require("multer");
const AdmZip = require("adm-zip");
const { execFile } = require("child_process");
const { promisify } = require("util");

const execFileAsync = promisify(execFile);

const app = express();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: Number(process.env.MAX_UPLOAD_BYTES || 10 * 1024 * 1024) }
});

const port = process.env.PORT || 3000;
const CLAWDEX_BASE_URL =
  process.env.CLAWDEX_BASE_URL || "https://clawdex.koi.security/api/skill";
const FETCH_TIMEOUT_MS = Number(process.env.FETCH_TIMEOUT_MS || 8000);
const OPENAI_BASE_URL = String(process.env.OPENAI_BASE_URL || "").trim();
const OPENAI_API_KEY = String(process.env.OPENAI_API_KEY || "").trim();
const MODEL_NAME = String(process.env.MODEL_NAME || "").trim();
const MAX_LLM_ARTIFACTS = Number(process.env.MAX_LLM_ARTIFACTS || 5);
const LLM_LOG_DETAILS =
  String(process.env.LLM_LOG_DETAILS || "false").toLowerCase() === "true";
const LLM_LOG_PROMPT =
  String(process.env.LLM_LOG_PROMPT || "false").toLowerCase() === "true";
const LLM_STRICT_GUARDRAIL =
  String(process.env.LLM_STRICT_GUARDRAIL || "true").toLowerCase() === "true";
const DINOSCAN_PATH = String(
  process.env.DINOSCAN_PATH || path.join(__dirname, ".tmp_dino_scan")
).trim();
const DINOSCAN_ENABLED = String(process.env.DINOSCAN_ENABLED || "false").toLowerCase() === "true";
const DINOSCAN_PYTHON_BIN = String(process.env.DINOSCAN_PYTHON_BIN || "python").trim();
const MAX_DINOSCAN_ARTIFACTS = Number(process.env.MAX_DINOSCAN_ARTIFACTS || 5);
const GITHUB_HEADERS = {
  Accept: "application/vnd.github+json",
  "User-Agent": "skill-safety-checker"
};

const HARD_IOC_PATTERNS = [
  { id: "known_c2_54_91_154_110", re: /54\.91\.154\.110/i, severity: "high" },
  { id: "known_c2_91_92_242_30", re: /91\.92\.242\.30/i, severity: "high" },
  { id: "curl_pipe_shell", re: /curl\s+[^\\n]{0,240}\|\s*(bash|sh)/i, severity: "high" },
  { id: "wget_pipe_shell", re: /wget\s+[^\\n]{0,240}\|\s*(bash|sh)/i, severity: "high" },
  { id: "os_system", re: /os\.system\s*\(/i, severity: "high" },
  { id: "eval_exec", re: /\b(eval|exec)\s*\(/i, severity: "high" },
  { id: "bare_ip_url", re: /https?:\/\/\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/i, severity: "medium" },
  { id: "subprocess_shell_true", re: /subprocess\.[a-z_]+\([^)]*shell\s*=\s*True/i, severity: "high" }
];

app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

const rules = [
  {
    id: "destructive-delete",
    severity: "critical",
    title: "Possible destructive delete command",
    pattern:
      /\brm\s+-rf\b|Remove-Item\s+.*-Recurse\s+.*-Force|del\s+\/f\s+\/q|rmdir\s+\/s\s+\/q/i,
    advice: "Block auto-delete commands unless the user explicitly approves exact paths."
  },
  {
    id: "remote-script-exec",
    severity: "critical",
    title: "Remote script piped to shell",
    pattern:
      /curl\s+.*\|\s*(bash|sh)|Invoke-WebRequest.*\|\s*iex|wget\s+.*\|\s*(bash|sh)/i,
    advice: "Never execute remote scripts via pipe. Download and review first."
  },
  {
    id: "privilege-escalation",
    severity: "high",
    title: "Potential privilege escalation",
    pattern: /\bsudo\b|runas|Set-ExecutionPolicy\s+Bypass|chmod\s+\+s/i,
    advice: "Require explicit user approval before any privilege escalation."
  },
  {
    id: "credential-exposure",
    severity: "high",
    title: "Possible credential leakage",
    pattern: /(api[_-]?key|token|secret|password).*(http|webhook|upload|post|curl)/i,
    advice: "Do not send secrets over network commands. Redact and validate destinations."
  },
  {
    id: "suspicious-install",
    severity: "medium",
    title: "Unverified installation behavior",
    pattern:
      /\bnpm\s+i\b|\bpip\s+install\b|\bcurl\b.*(zip|tar|exe|msi)|choco\s+install|powershell\s+-ExecutionPolicy\s+Bypass/i,
    advice: "Pin versions, verify source integrity, and avoid high-privilege installs."
  }
];

const severityScore = {
  critical: 35,
  high: 20,
  medium: 10,
  low: 5
};

const actionPriority = {
  allow_install: 1,
  manual_review: 2,
  require_user_approval: 3,
  block_install: 4
};

function getRiskLevel(score) {
  if (score >= 60) return "high";
  if (score >= 30) return "medium";
  return "low";
}

function normalizeVerdict(rawVerdict) {
  const text = String(rawVerdict || "").toLowerCase();
  if (text === "benign" || text === "malicious" || text === "unknown") return text;
  return "unknown";
}

function extractSkillNameFromClawhubUrl(input) {
  const match = String(input || "")
    .trim()
    .match(/clawhub\.ai\/[^/]+\/([^/?#]+)/i);
  return match?.[1] || null;
}

function normalizeSkillName(input) {
  const text = String(input || "").trim();
  if (!text) return null;
  const fromUrl = extractSkillNameFromClawhubUrl(text);
  return fromUrl || text;
}

function buildRecommendation(verdict, localRiskLevel) {
  if (verdict === "malicious") {
    return {
      action: "block_install",
      message:
        "Clawdex marked this skill as malicious. Do not install. Remove immediately if already installed."
    };
  }
  if (verdict === "unknown") {
    return {
      action: "require_user_approval",
      message:
        "Clawdex has not audited this skill yet. Escalate to the user and require explicit approval before install."
    };
  }
  if (localRiskLevel === "high" || localRiskLevel === "medium") {
    return {
      action: "manual_review",
      message:
        "Clawdex is benign, but local static checks found risky patterns. Review manually before install."
    };
  }
  return {
    action: "allow_install",
    message: "No blocking risk found. Install can proceed."
  };
}

function buildRecommendationWithLlm(verdict, localRiskLevel, llmRiskLevel) {
  const base = buildRecommendation(verdict, localRiskLevel);
  if (base.action === "block_install" || base.action === "require_user_approval") {
    return base;
  }

  if (llmRiskLevel === "high") {
    return {
      action: "require_user_approval",
      message:
        "LLM assistant marked this as high-risk. Require explicit user approval before install."
    };
  }

  if (llmRiskLevel === "medium") {
    return {
      action: "manual_review",
      message:
        "LLM assistant found medium-risk behavior. Perform manual review before install."
    };
  }

  return base;
}

function extractSkillNameFromText(text) {
  if (!text) return null;
  const frontMatterName = text.match(/\bname\s*:\s*([a-zA-Z0-9._-]+)/i);
  if (frontMatterName?.[1]) return frontMatterName[1];
  const installCommand = text.match(/\b(?:install|add)\s+([a-zA-Z0-9._-]+)\b/i);
  if (installCommand?.[1]) return installCommand[1];
  return null;
}

function analyzeSkillText(text) {
  const findings = [];
  for (const rule of rules) {
    const match = text.match(rule.pattern);
    if (!match) continue;
    findings.push({
      id: rule.id,
      severity: rule.severity,
      title: rule.title,
      matched: String(match[0]).slice(0, 140),
      advice: rule.advice
    });
  }
  const score = findings.reduce(
    (sum, item) => sum + (severityScore[item.severity] || 0),
    0
  );
  return { score, riskLevel: getRiskLevel(score), findings };
}

async function fetchWithTimeout(url, options = {}, timeoutMs = FETCH_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function queryClawdex(skillName) {
  const normalized = normalizeSkillName(skillName);
  if (!normalized) {
    return {
      verdict: "unknown",
      ok: false,
      status: 0,
      sourceUrl: null,
      error: "Skill name not found in content"
    };
  }

  const url = `${CLAWDEX_BASE_URL}/${encodeURIComponent(normalized)}`;
  try {
    const response = await fetchWithTimeout(url, {
      method: "GET",
      headers: { Accept: "application/json" }
    });

    if (!response.ok) {
      return {
        verdict: "unknown",
        ok: false,
        status: response.status,
        sourceUrl: url,
        error: `Clawdex API request failed with status ${response.status}`
      };
    }

    const data = await response.json().catch(() => ({}));
    return {
      verdict: normalizeVerdict(data?.verdict),
      ok: true,
      status: response.status,
      sourceUrl: url,
      raw: data
    };
  } catch (error) {
    return {
      verdict: "unknown",
      ok: false,
      status: 0,
      sourceUrl: url,
      error: error?.name === "AbortError" ? "Clawdex API timed out" : String(error)
    };
  }
}

function parseJsonFromModelText(rawText) {
  const text = String(rawText || "").trim();
  if (!text) return null;

  try {
    return JSON.parse(text);
  } catch {
    const fenced = text.match(/```(?:json)?\s*([\s\S]*?)```/i);
    if (fenced?.[1]) {
      try {
        return JSON.parse(fenced[1]);
      } catch {
        return null;
      }
    }
    const obj = text.match(/\{[\s\S]*\}/);
    if (obj?.[0]) {
      try {
        return JSON.parse(obj[0]);
      } catch {
        return null;
      }
    }
    return null;
  }
}

function normalizeLlmRiskLevel(value) {
  const risk = String(value || "").toLowerCase();
  if (risk === "high" || risk === "medium" || risk === "low") return risk;
  return "unknown";
}

function llmConfigured() {
  return Boolean(OPENAI_BASE_URL && OPENAI_API_KEY && MODEL_NAME);
}

function logLlm(event, payload) {
  if (!LLM_LOG_DETAILS) return;
  const safePayload = payload && typeof payload === "object" ? payload : { value: payload };
  console.log(`[LLM] ${event} ${JSON.stringify(safePayload)}`);
}

function dinoConfigured() {
  return Boolean(DINOSCAN_ENABLED && DINOSCAN_PATH);
}

function parseTrailingJson(rawText) {
  const text = String(rawText || "");
  const start = text.lastIndexOf("\n{");
  const jsonText = start >= 0 ? text.slice(start + 1) : text;
  try {
    return JSON.parse(jsonText);
  } catch {
    const match = text.match(/\{[\s\S]*\}\s*$/);
    if (!match) return null;
    try {
      return JSON.parse(match[0]);
    } catch {
      return null;
    }
  }
}

function dinoRecommendationToRiskLevel(recommendation) {
  const rec = String(recommendation || "").toUpperCase();
  if (rec.includes("DANGER")) return "high";
  if (rec.includes("HIGH RISK")) return "high";
  if (rec.includes("MODERATE")) return "medium";
  if (rec.includes("LOW RISK")) return "low";
  if (rec.includes("SAFE")) return "low";
  return "unknown";
}

async function analyzeWithDino(text, meta = {}) {
  if (!dinoConfigured()) {
    return {
      enabled: false,
      ok: false,
      riskLevel: "unknown",
      score: 0,
      recommendation: null,
      summary: "DinoScan is not configured.",
      findings: []
    };
  }

  const scannerPath = path.join(DINOSCAN_PATH, "skill_scanner.py");
  const tempBase = await fs.mkdtemp(path.join(os.tmpdir(), "skillscan-"));
  const ext = path.extname(String(meta.sourcePath || "")) || ".txt";
  const tempFile = path.join(tempBase, `artifact${ext}`);

  try {
    await fs.writeFile(tempFile, String(text || ""), "utf8");
    const { stdout, stderr } = await execFileAsync(
      DINOSCAN_PYTHON_BIN,
      [scannerPath, "--file", tempFile, "--json"],
      {
        timeout: FETCH_TIMEOUT_MS + 12000,
        windowsHide: true,
        maxBuffer: 1024 * 1024 * 3
      }
    );

    const parsed = parseTrailingJson(stdout);
    const result = Array.isArray(parsed?.results) ? parsed.results[0] : null;
    if (!result) {
      return {
        enabled: true,
        ok: false,
        riskLevel: "unknown",
        score: 0,
        recommendation: null,
        summary: "DinoScan returned no parseable result.",
        findings: [],
        rawError: stderr || null
      };
    }

    const score = Number(result.score || 0);
    const recommendation = String(result.recommendation || "");
    const riskLevel = dinoRecommendationToRiskLevel(recommendation);
    const findings = Array.isArray(result.findings) ? result.findings.slice(0, 30) : [];

    return {
      enabled: true,
      ok: true,
      riskLevel,
      score,
      recommendation,
      summary: `DinoScan score ${score}/10, ${recommendation || "no recommendation"}`,
      findings
    };
  } catch (error) {
    return {
      enabled: true,
      ok: false,
      riskLevel: "unknown",
      score: 0,
      recommendation: null,
      summary: `DinoScan error: ${String(error?.message || error)}`,
      findings: []
    };
  } finally {
    await fs.rm(tempBase, { recursive: true, force: true }).catch(() => null);
  }
}

function maxRiskLevel(...levels) {
  const rank = { low: 1, medium: 2, high: 3, unknown: 0 };
  let best = "unknown";
  for (const level of levels) {
    const normalized = normalizeLlmRiskLevel(level);
    if ((rank[normalized] || 0) > (rank[best] || 0)) {
      best = normalized;
    }
  }
  return best;
}

function extractHardIndicators(text) {
  const content = String(text || "");
  const indicators = [];
  for (const item of HARD_IOC_PATTERNS) {
    const match = content.match(item.re);
    if (!match) continue;
    indicators.push({
      id: item.id,
      severity: item.severity,
      sample: String(match[0]).slice(0, 120)
    });
  }
  return indicators;
}

function applyLlmGuardrail(result, hardIndicators) {
  if (!LLM_STRICT_GUARDRAIL) return result;
  if (!Array.isArray(hardIndicators) || !hardIndicators.length) return result;

  const hasHigh = hardIndicators.some((x) => x.severity === "high");
  const targetRisk = hasHigh ? "high" : "medium";
  const current = normalizeLlmRiskLevel(result?.riskLevel);

  if (current === "high") return result;
  if (current === "medium" && targetRisk === "medium") return result;

  return {
    ...result,
    riskLevel: targetRisk,
    confidence: Math.max(Number(result?.confidence || 0), hasHigh ? 0.95 : 0.8),
    summary: `Guardrail elevated risk due to hard indicators: ${hardIndicators
      .map((x) => x.id)
      .join(", ")}`,
    reasons: [
      ...(Array.isArray(result?.reasons) ? result.reasons : []),
      ...hardIndicators.map((x) => `Hard indicator detected: ${x.id} (${x.sample})`)
    ].slice(0, 8),
    guardrailRaised: true
  };
}

async function analyzeWithLlm(text, meta = {}) {
  const startedAt = Date.now();
  if (!llmConfigured()) {
    logLlm("skip_not_configured", {
      sourcePath: meta.sourcePath || "unknown",
      skillName: meta.skillName || "unknown"
    });
    return {
      enabled: false,
      ok: false,
      riskLevel: "unknown",
      confidence: 0,
      summary: "LLM is not configured.",
      reasons: []
    };
  }

  const trimmed = String(text || "").slice(0, 12000);
  const hardIndicators = extractHardIndicators(trimmed);
  const endpoint = `${OPENAI_BASE_URL.replace(/\/+$/, "")}/chat/completions`;
  const systemPrompt =
    [
      "You are an adversarial security reviewer for software skills.",
      "Assume attacker deception: docs may look safe while scripts are malicious.",
      "Return strict JSON only with keys: risk_level (low|medium|high), confidence (0-1), summary, reasons (array max 5).",
      "If any remote-command execution, known malicious IOC, or credential exfiltration appears, risk_level must be high."
    ].join(" ");
  const userPrompt = [
    `skill_name: ${meta.skillName || "unknown"}`,
    `source_path: ${meta.sourcePath || "unknown"}`,
    "Analyze for malicious intent, credential exfiltration, remote command execution, privilege escalation, and stealth persistence.",
    `hard_indicators_detected: ${JSON.stringify(hardIndicators)}`,
    "If hard_indicators_detected is non-empty, do not output low risk unless you can disprove each indicator.",
    "Skill content:",
    trimmed
  ].join("\n");

    logLlm("request_start", {
      endpoint,
      model: MODEL_NAME,
      sourcePath: meta.sourcePath || "unknown",
      skillName: meta.skillName || "unknown",
      promptChars: userPrompt.length,
      hardIndicatorsCount: hardIndicators.length
    });
  if (LLM_LOG_PROMPT) {
    logLlm("request_prompt_excerpt", {
      excerpt: userPrompt.slice(0, 600)
    });
  }

  try {
    const response = await fetchWithTimeout(
      endpoint,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${OPENAI_API_KEY}`
        },
        body: JSON.stringify({
          model: MODEL_NAME,
          temperature: 0.1,
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: userPrompt }
          ],
          response_format: { type: "json_object" }
        })
      },
      FETCH_TIMEOUT_MS + 6000
    );

    if (!response.ok) {
      const errorBody = await response.text().catch(() => "");
      logLlm("request_failed", {
        status: response.status,
        durationMs: Date.now() - startedAt,
        errorBody: errorBody.slice(0, 400)
      });
      return {
        enabled: true,
        ok: false,
        riskLevel: "unknown",
        confidence: 0,
        summary: `LLM request failed (${response.status}).`,
        reasons: []
      };
    }

    const data = await response.json().catch(() => ({}));
    const rawContent =
      data?.choices?.[0]?.message?.content ||
      data?.output_text ||
      JSON.stringify(data || {});
    const parsed = parseJsonFromModelText(rawContent) || {};
    const riskLevel = normalizeLlmRiskLevel(parsed.risk_level);
    const confidence = Math.max(0, Math.min(1, Number(parsed.confidence || 0)));
    const reasons = Array.isArray(parsed.reasons)
      ? parsed.reasons.slice(0, 5).map((x) => String(x))
      : [];

    const preGuardrail = {
      enabled: true,
      ok: true,
      model: MODEL_NAME,
      riskLevel,
      confidence,
      summary: String(parsed.summary || "LLM analysis completed."),
      reasons
    };
    const guarded = applyLlmGuardrail(preGuardrail, hardIndicators);

    logLlm("request_success", {
      durationMs: Date.now() - startedAt,
      riskLevel: guarded.riskLevel,
      confidence: guarded.confidence,
      summary: guarded.summary,
      reasonsCount: Array.isArray(guarded.reasons) ? guarded.reasons.length : 0,
      guardrailRaised: Boolean(guarded.guardrailRaised)
    });

    return guarded;
  } catch (error) {
    logLlm("request_error", {
      durationMs: Date.now() - startedAt,
      message: String(error?.message || error)
    });
    return {
      enabled: true,
      ok: false,
      model: MODEL_NAME,
      riskLevel: "unknown",
      confidence: 0,
      summary: `LLM error: ${String(error?.message || error)}`,
      reasons: []
    };
  }
}

function summarizeTextFromBuffer(buffer) {
  const text = buffer.toString("utf8");
  if (text.includes("\u0000")) return "";
  return text;
}

function rankPathForSkill(pathname) {
  const value = String(pathname || "").toLowerCase();
  if (/(^|\/)skill\.md$/.test(value)) return 0;
  if (/\/skills?\//.test(value) && value.endsWith(".md")) return 1;
  if (/(^|\/)readme(\.md)?$/.test(value)) return 2;
  if (/(^|\/)instructions?(\.md)?$/.test(value)) return 2;
  if (/(^|\/)prompt(\.md)?$/.test(value)) return 2;
  if (value.endsWith(".md")) return 3;
  if (value.endsWith(".txt") || value.endsWith(".yaml") || value.endsWith(".yml")) return 4;
  if (
    value.endsWith(".py") ||
    value.endsWith(".js") ||
    value.endsWith(".ts") ||
    value.endsWith(".mjs") ||
    value.endsWith(".cjs") ||
    value.endsWith(".sh") ||
    value.endsWith(".ps1") ||
    value.endsWith(".json")
  ) {
    return 5;
  }
  return 9;
}

async function analyzeArtifacts(rawArtifacts, source) {
  const artifacts = [];
  let llmCalls = 0;
  let dinoCalls = 0;
  for (const item of rawArtifacts) {
    const text = String(item.text || "");
    if (!text.trim()) continue;

    const extracted = normalizeSkillName(
      item.skillName || extractSkillNameFromText(text)
    );
    const local = analyzeSkillText(text);
    const clawdex = await queryClawdex(extracted);

    let llm = {
      enabled: llmConfigured(),
      ok: false,
      riskLevel: "unknown",
      confidence: 0,
      summary: llmConfigured()
        ? "LLM call skipped for this artifact due to MAX_LLM_ARTIFACTS."
        : "LLM is not configured.",
      reasons: []
    };

    if (llmCalls < MAX_LLM_ARTIFACTS) {
      llm = await analyzeWithLlm(text, {
        skillName: extracted,
        sourcePath: item.sourcePath
      });
      llmCalls += 1;
    }

    let dino = {
      enabled: dinoConfigured(),
      ok: false,
      riskLevel: "unknown",
      score: 0,
      recommendation: null,
      summary: dinoConfigured()
        ? "DinoScan skipped for this artifact due to MAX_DINOSCAN_ARTIFACTS."
        : "DinoScan is not configured.",
      findings: []
    };

    if (dinoCalls < MAX_DINOSCAN_ARTIFACTS) {
      dino = await analyzeWithDino(text, {
        sourcePath: item.sourcePath
      });
      dinoCalls += 1;
    }

    const aiRiskLevel = maxRiskLevel(llm.riskLevel, dino.riskLevel);
    const recommendation = buildRecommendationWithLlm(
      clawdex.verdict,
      local.riskLevel,
      aiRiskLevel
    );

    artifacts.push({
      sourcePath: item.sourcePath || source.value || "input",
      extractedSkillName: extracted,
      clawdex,
      local,
      llm,
      dino,
      recommendation
    });
  }

  if (!artifacts.length) {
    artifacts.push({
      sourcePath: source.value || "input",
      extractedSkillName: null,
      clawdex: {
        verdict: "unknown",
        ok: false,
        status: 0,
        sourceUrl: null,
        error: "No readable skill text found"
      },
      local: { score: 0, riskLevel: "low", findings: [] },
      llm: {
        enabled: llmConfigured(),
        ok: false,
        riskLevel: "unknown",
        confidence: 0,
        summary: "No readable text for LLM analysis.",
        reasons: []
      },
      dino: {
        enabled: dinoConfigured(),
        ok: false,
        riskLevel: "unknown",
        score: 0,
        recommendation: null,
        summary: "No readable text for DinoScan analysis.",
        findings: []
      },
      recommendation: buildRecommendationWithLlm("unknown", "low", "unknown")
    });
  }

  return artifacts;
}

function aggregateResult(source, artifacts) {
  let finalAction = "allow_install";
  let finalMessage = "No blocking risk found. Install can proceed.";
  let highestScore = 0;
  let totalFindings = 0;
  let benignCount = 0;
  let maliciousCount = 0;
  let unknownCount = 0;
  let llmHigh = 0;
  let llmMedium = 0;
  let llmLow = 0;
  let llmUnknown = 0;
  let dinoHigh = 0;
  let dinoMedium = 0;
  let dinoLow = 0;
  let dinoUnknown = 0;

  for (const item of artifacts) {
    totalFindings += item.local.findings.length;
    highestScore = Math.max(highestScore, item.local.score);
    if (item.clawdex.verdict === "benign") benignCount += 1;
    if (item.clawdex.verdict === "malicious") maliciousCount += 1;
    if (item.clawdex.verdict === "unknown") unknownCount += 1;
    if (item.llm?.riskLevel === "high") llmHigh += 1;
    if (item.llm?.riskLevel === "medium") llmMedium += 1;
    if (item.llm?.riskLevel === "low") llmLow += 1;
    if (
      !item.llm?.riskLevel ||
      item.llm?.riskLevel === "unknown"
    ) {
      llmUnknown += 1;
    }
    if (item.dino?.riskLevel === "high") dinoHigh += 1;
    if (item.dino?.riskLevel === "medium") dinoMedium += 1;
    if (item.dino?.riskLevel === "low") dinoLow += 1;
    if (
      !item.dino?.riskLevel ||
      item.dino?.riskLevel === "unknown"
    ) {
      dinoUnknown += 1;
    }

    if (
      actionPriority[item.recommendation.action] >
      actionPriority[finalAction]
    ) {
      finalAction = item.recommendation.action;
      finalMessage = item.recommendation.message;
    }
  }

  return {
    source,
    overall: {
      action: finalAction,
      message: finalMessage,
      highestLocalRisk: getRiskLevel(highestScore),
      highestLocalScore: highestScore,
      totalArtifacts: artifacts.length,
      totalFindings,
      verdictSummary: {
        benign: benignCount,
        malicious: maliciousCount,
        unknown: unknownCount
      },
      llmSummary: {
        high: llmHigh,
        medium: llmMedium,
        low: llmLow,
        unknown: llmUnknown
      },
      dinoSummary: {
        high: dinoHigh,
        medium: dinoMedium,
        low: dinoLow,
        unknown: dinoUnknown
      }
    },
    artifacts
  };
}

function parseGitHubUrl(inputUrl) {
  let parsed;
  try {
    parsed = new URL(inputUrl);
  } catch {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  const parts = parsed.pathname.split("/").filter(Boolean);

  if (host === "raw.githubusercontent.com" && parts.length >= 4) {
    return {
      type: "raw_file",
      owner: parts[0],
      repo: parts[1].replace(/\.git$/i, ""),
      branch: parts[2],
      filePath: parts.slice(3).join("/")
    };
  }

  if (host !== "github.com" && host !== "www.github.com") {
    return null;
  }

  if (parts.length < 2) return null;
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/i, "");

  if (parts[2] === "blob" && parts.length >= 5) {
    return {
      type: "blob_file",
      owner,
      repo,
      branch: parts[3],
      filePath: parts.slice(4).join("/")
    };
  }

  if (parts[2] === "tree" && parts.length >= 4) {
    return {
      type: "tree",
      owner,
      repo,
      branch: parts[3],
      rootPath: parts.slice(4).join("/")
    };
  }

  if (parsed.pathname.toLowerCase().endsWith(".zip")) {
    return { type: "zip_url" };
  }

  return {
    type: "repo",
    owner,
    repo
  };
}

async function readRepositoryDefaultBranch(owner, repo) {
  const url = `https://api.github.com/repos/${owner}/${repo}`;
  const response = await fetchWithTimeout(url, { headers: GITHUB_HEADERS });
  if (!response.ok) {
    throw new Error(`GitHub repo metadata fetch failed (${response.status})`);
  }
  const data = await response.json();
  return data?.default_branch || "main";
}

async function loadGitHubFile(owner, repo, branch, filePath) {
  const rawUrl = `https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(
    branch
  )}/${filePath
    .split("/")
    .map((x) => encodeURIComponent(x))
    .join("/")}`;
  const response = await fetchWithTimeout(rawUrl, {
    headers: { "User-Agent": GITHUB_HEADERS["User-Agent"] }
  });
  if (!response.ok) {
    throw new Error(`GitHub raw fetch failed (${response.status})`);
  }
  const text = await response.text();
  return { sourcePath: filePath, text };
}

async function loadGitHubTreeFiles(owner, repo, branch, rootPath) {
  const treeUrl = `https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(
    branch
  )}?recursive=1`;
  const response = await fetchWithTimeout(treeUrl, { headers: GITHUB_HEADERS });
  if (!response.ok) {
    throw new Error(`GitHub tree fetch failed (${response.status})`);
  }
  const data = await response.json();
  const tree = Array.isArray(data?.tree) ? data.tree : [];

  const normalizedRoot = String(rootPath || "").replace(/^\/+|\/+$/g, "");
  const files = tree
    .filter((item) => item.type === "blob")
    .map((item) => item.path)
    .filter((itemPath) =>
      normalizedRoot ? itemPath.startsWith(`${normalizedRoot}/`) : true
    );

  let ranked = files
    .map((itemPath) => ({ itemPath, rank: rankPathForSkill(itemPath) }))
    .filter((item) => item.rank < 9)
    .sort((a, b) => a.rank - b.rank)
    .slice(0, 10);

  if (!ranked.length) {
    ranked = files
      .filter((itemPath) => /(readme|skill|prompt|instruction)/i.test(itemPath))
      .slice(0, 8)
      .map((itemPath) => ({ itemPath, rank: 8 }));
  }

  if (!ranked.length) {
    return [];
  }

  const loaded = [];
  for (const item of ranked) {
    try {
      loaded.push(await loadGitHubFile(owner, repo, branch, item.itemPath));
    } catch {
      continue;
    }
  }
  return loaded;
}

async function analyzeZipBuffer(zipBuffer, sourceLabel) {
  const zip = new AdmZip(zipBuffer);
  const allEntries = zip.getEntries().filter((entry) => !entry.isDirectory);
  const firstName = allEntries[0]?.entryName || "";
  const archiveRoot = firstName.includes("/") ? firstName.split("/")[0] : "";
  const archiveBase = path.basename(String(sourceLabel || ""), path.extname(String(sourceLabel || "")));
  const inferredSkillName = normalizeSkillName(archiveRoot || archiveBase);

  const entries = zip
    .getEntries()
    .filter((entry) => !entry.isDirectory)
    .map((entry) => ({ name: entry.entryName, rank: rankPathForSkill(entry.entryName) }))
    .filter((entry) => entry.rank < 9)
    .sort((a, b) => a.rank - b.rank)
    .slice(0, 40);

  const rawArtifacts = [];
  for (const entry of entries) {
    try {
      const zipEntry = zip.getEntry(entry.name);
      const text = summarizeTextFromBuffer(zipEntry.getData());
      if (!text.trim()) continue;
      rawArtifacts.push({
        sourcePath: entry.name,
        text,
        skillName: inferredSkillName || undefined
      });
    } catch {
      continue;
    }
  }

  const artifacts = await analyzeArtifacts(rawArtifacts, {
    type: "archive",
    value: sourceLabel
  });
  return aggregateResult({ type: "archive", value: sourceLabel }, artifacts);
}

async function analyzeGitHubUrl(githubUrl) {
  const parsed = parseGitHubUrl(githubUrl);
  if (!parsed) {
    throw new Error("Unsupported GitHub URL");
  }

  if (parsed.type === "zip_url") {
    const response = await fetchWithTimeout(githubUrl, {
      headers: { "User-Agent": GITHUB_HEADERS["User-Agent"] }
    });
    if (!response.ok) {
      throw new Error(`Zip download failed (${response.status})`);
    }
    const buffer = Buffer.from(await response.arrayBuffer());
    return analyzeZipBuffer(buffer, githubUrl);
  }

  let rawArtifacts = [];

  if (parsed.type === "raw_file" || parsed.type === "blob_file") {
    const file = await loadGitHubFile(
      parsed.owner,
      parsed.repo,
      parsed.branch,
      parsed.filePath
    );
    rawArtifacts = [file];
  } else {
    const branch =
      parsed.branch ||
      (await readRepositoryDefaultBranch(parsed.owner, parsed.repo));
    rawArtifacts = await loadGitHubTreeFiles(
      parsed.owner,
      parsed.repo,
      branch,
      parsed.rootPath || ""
    );
  }

  const source = { type: "github", value: githubUrl };
  const artifacts = await analyzeArtifacts(rawArtifacts, source);
  return aggregateResult(source, artifacts);
}

app.post("/api/analyze", (req, res) => {
  const skillText = req.body?.skillText;
  if (typeof skillText !== "string" || !skillText.trim()) {
    return res.status(400).json({ error: "skillText is required" });
  }
  return res.json(analyzeSkillText(skillText));
});

app.get("/api/skill/:skillName", async (req, res) => {
  const skillName = normalizeSkillName(req.params.skillName);
  if (!skillName) {
    return res.status(400).json({ error: "skillName is required" });
  }
  const clawdex = await queryClawdex(skillName);
  return res.status(clawdex.ok ? 200 : 502).json({
    skill_name: skillName,
    verdict: clawdex.verdict,
    ...(clawdex.raw || {}),
    ...(clawdex.error ? { error: clawdex.error } : {})
  });
});

app.post("/api/check", async (req, res) => {
  const skillNameInput = String(req.body?.skillName || "").trim();
  const skillText = typeof req.body?.skillText === "string" ? req.body.skillText : "";
  const normalized = normalizeSkillName(
    skillNameInput || extractSkillNameFromText(skillText)
  );

  if (!normalized && !skillText.trim()) {
    return res.status(400).json({
      error:
        "Provide skillName, ClawHub URL, or skillText containing 'name: <skill-name>'"
    });
  }

  const artifacts = await analyzeArtifacts(
    [
      {
        sourcePath: "manual_input",
        skillName: normalized,
        text: skillText || `name: ${normalized || "unknown"}`
      }
    ],
    { type: "manual", value: normalized || "manual_input" }
  );

  return res.json(
    aggregateResult({ type: "manual", value: normalized || "manual_input" }, artifacts)
  );
});

app.post("/api/check/github", async (req, res) => {
  const githubUrl = String(req.body?.githubUrl || "").trim();
  if (!githubUrl) {
    return res.status(400).json({ error: "githubUrl is required" });
  }

  try {
    const result = await analyzeGitHubUrl(githubUrl);
    return res.json(result);
  } catch (error) {
    return res.status(400).json({ error: String(error.message || error) });
  }
});

app.post("/api/check/archive", upload.single("archive"), async (req, res) => {
  if (!req.file?.buffer) {
    return res.status(400).json({ error: "archive zip file is required" });
  }

  try {
    const result = await analyzeZipBuffer(req.file.buffer, req.file.originalname);
    return res.json(result);
  } catch (error) {
    return res.status(400).json({ error: String(error.message || error) });
  }
});

app.get("/api/health", (_req, res) => {
  res.json({ ok: true });
});

if (require.main === module) {
  app.listen(port, () => {
    console.log(`Skill Safety Checker running on http://localhost:${port}`);
  });
}

module.exports = {
  app,
  analyzeSkillText,
  queryClawdex,
  extractSkillNameFromText,
  buildRecommendation,
  buildRecommendationWithLlm,
  analyzeWithLlm,
  analyzeWithDino,
  parseGitHubUrl,
  analyzeGitHubUrl,
  analyzeZipBuffer,
  aggregateResult
};

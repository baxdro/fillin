#!/usr/bin/env node

/**
 * Renders REPORT.md from the run's own data: run-metadata.json,
 * coverage-ledger.json, findings.json and, when present, summary.md.
 *
 * Usage: node render-report.cjs <run-dir> [--stdout]
 *
 * The report is generated, not hand-written, so its tables can never disagree
 * with findings.json. Every string that comes from a record (and therefore
 * possibly from the audited repository) is rendered as data: inline text is
 * escaped, and payloads, quotes and output go into fenced blocks. A title or a
 * program's output cannot add a heading, a table row, a link or an image.
 *
 * summary.md is the parent's own prose: the posture summary and hardening
 * notes. It is included as written.
 *
 * Run check-run.cjs first; this script assumes valid input. Exit status: 0
 * written, 1 failure, 2 usage error. Zero dependencies.
 */

const fs = require("node:fs");
const path = require("node:path");

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "informational"];
const MAX_BYTES = 5 * 1024 * 1024;

function readJson(file, fallback) {
  const stat = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!stat) {
    if (fallback !== undefined) return fallback;
    throw new Error(`${path.basename(file)} is missing`);
  }
  if (!stat.isFile() || stat.size > MAX_BYTES) throw new Error(`${path.basename(file)} must be a regular file under ${MAX_BYTES} bytes`);
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function clean(value) {
  // Drop control characters (keeping tab and newline) and bidirectional or invisible format characters.
  return String(value === undefined || value === null ? "" : value)
    .replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "")
    .replace(/[​-‏‪-‮⁠-⁤﻿]/g, "");
}

// Inline text: one line, with every character that could start Markdown or HTML structure escaped.
function inline(value) {
  return clean(value)
    .replace(/\s+/g, " ")
    .trim()
    .replace(/[\\`*_{}\[\]()<>#|!~]/g, (character) => `\\${character}`);
}

function code(value) {
  const text = clean(value).replace(/\s+/g, " ").trim();
  const longest = Math.max(0, ...(text.match(/`+/g) || []).map((run) => run.length));
  const fence = "`".repeat(longest + 1);
  return text.includes("`") ? `${fence} ${text} ${fence}` : `\`${text}\``;
}

function block(value) {
  const text = clean(value).replace(/\s+$/, "");
  const longest = Math.max(2, ...(text.match(/`+/g) || []).map((run) => run.length));
  const fence = "`".repeat(longest + 1);
  return `${fence}text\n${text}\n${fence}`;
}

function location(step) {
  return `${code(`${step.file}:${step.line}`)}`;
}

function severityRank(finding) {
  const index = SEVERITY_ORDER.indexOf(finding.severity && finding.severity.overall_severity);
  return index === -1 ? SEVERITY_ORDER.length : index;
}

function renderTrace(finding) {
  const lines = [];
  for (const step of finding.trace || []) {
    lines.push(`- **${inline(step.kind)}** ${location(step)} in ${code(step.scope)}: ${inline(step.description)}`, "", indent(block(step.quote)), "");
  }
  for (const item of finding.evidence || []) {
    lines.push(`- **evidence** ${location(item)}: ${inline(item.description)}`, "", indent(block(item.quote)), "");
  }
  return lines;
}

function indent(text) {
  return text.split("\n").map((line) => `  ${line}`).join("\n");
}

// Evidence files of the local checks on the units linked to a fingerprint.
function evidenceFiles(ledger, fingerprint) {
  const files = new Set();
  for (const unit of ledger) {
    if (!(unit.result_fingerprints || []).includes(fingerprint)) continue;
    for (const check of unit.local_checks || []) {
      if (check && check.method === "local" && typeof check.artifact === "string") files.add(check.artifact);
    }
  }
  return [...files].sort();
}

function renderConfirmed(finding, number, ledger) {
  const execution = finding.execution || {};
  const severity = finding.severity || {};
  const local = execution.basis === "local";
  const lines = [
    `### ${number}. ${inline(finding.title)}`,
    "",
    `- Severity: **${inline(severity.overall_severity)}** (likelihood ${inline(severity.likelihood && severity.likelihood.score)}, impact ${inline(severity.impact && severity.impact.score)})`,
    `- Evidence: ${local ? "reproduced locally in the sandbox" : "confirmed from source; no target code was run"}`,
    `- Confidence: ${inline(finding.confidence && finding.confidence.score)}. ${inline(finding.confidence && finding.confidence.reason)}`,
    `- CWE: ${(finding.cwe || []).map(inline).join(", ") || "none recorded"}`,
  ];
  if (finding.cvss) lines.push(`- CVSS ${inline(finding.cvss.version)} vector: ${code(finding.cvss.vector)}`);
  lines.push(`- Fingerprint: ${code(finding.fingerprint)}`, "", inline(finding.description), "");
  lines.push(`**Root cause.** ${inline(finding.root_cause)}`, "", `**Intended behavior.** ${inline(finding.intended_behavior)}`, "");
  lines.push(`**Why this priority.** Likelihood: ${inline(severity.likelihood && severity.likelihood.reason)} Impact: ${inline(severity.impact && severity.impact.reason)}`, "");
  if ((finding.conditions || []).length > 0) {
    lines.push("**Conditions.**", "");
    for (const condition of finding.conditions) lines.push(`- ${inline(condition.kind)}: ${inline(condition.description)}`);
    lines.push("");
  }
  lines.push("**Source path.**", "", ...renderTrace(finding));
  lines.push(`**${local ? "Reproduction (run locally with dummy data)" : "Reproduction (not executed)"}.** As: ${inline(execution.attacker_perspective)}`, "");
  (execution.instructions || []).forEach((step, index) => lines.push(`${index + 1}. ${inline(step)}`));
  lines.push("", "Input:", "");
  for (const payload of execution.payloads || []) lines.push(block(payload), "");
  if (local) {
    lines.push("Observed result:", "", block(execution.observed_result), "");
    const files = evidenceFiles(ledger, finding.fingerprint);
    if (files.length > 0) lines.push(`Sandbox evidence recorded on the coverage units linked to this finding: ${files.map(code).join(", ")}`, "");
  } else {
    lines.push("Expected result, from the cited source:", "", block(execution.expected_result), "", `Not executed because: ${inline(execution.not_executed_reason)}`, "");
  }
  const remediation = finding.remediation || {};
  lines.push(`**Fix.** ${inline(remediation.strategy)}`, "");
  for (const use of remediation.preserved_uses || []) {
    lines.push(`- Keeps working: ${inline(use.who)} via ${inline(use.path)}. ${inline(use.how_it_keeps_working)}`);
  }
  if ((remediation.preserved_uses || []).length > 0) lines.push("");
  for (const change of remediation.code_changes || []) lines.push(`Suggested change in ${code(change.file_name)}:`, "", block(change.fixed_code), "");
  for (const reference of finding.references || []) lines.push(`- Reference: ${code(reference.url)}`);
  if ((finding.references || []).length > 0) lines.push("");
  return lines;
}

function renderLead(finding, number) {
  const lines = [
    `### ${number}. ${inline(finding.title)}`,
    "",
    "Not a confirmed vulnerability and it has no severity: one named fact is still missing.",
    "",
    `- Fingerprint: ${code(finding.fingerprint)}`,
    "",
    inline(finding.description),
    "",
    `**Claimed root cause.** ${inline(finding.claimed_root_cause)}`,
    "",
    "**What blocks a verdict.**",
    "",
  ];
  for (const blocker of finding.blockers || []) lines.push(`- ${inline(blocker)}`);
  lines.push("", "**Source path.**", "", ...renderTrace(finding));
  const plan = finding.validation_plan || {};
  if (plan.local) lines.push(`**Local check that would settle it.** ${inline(plan.local)}`, "");
  if (plan.deployment) lines.push(`**What the owner can observe (no audit traffic to a deployment).** ${inline(plan.deployment)}`, "");
  return lines;
}

function render(metadata, ledger, findings, summary) {
  const confirmed = findings.filter((finding) => finding.verdict === "confirmed")
    .sort((left, right) => severityRank(left) - severityRank(right) || String(left.fingerprint).localeCompare(String(right.fingerprint)));
  const leads = findings.filter((finding) => finding.verdict === "needs_validation");
  const rejected = findings.filter((finding) => finding.verdict === "rejected");
  const counts = {};
  for (const unit of ledger) counts[unit.status] = (counts[unit.status] || 0) + 1;
  const recorded = new Set(findings.map((finding) => finding.fingerprint));
  const unvalidated = [];
  for (const unit of ledger) {
    if (unit.status !== "candidate") continue;
    for (const fingerprint of unit.result_fingerprints || []) if (!recorded.has(fingerprint)) unvalidated.push(fingerprint);
  }
  const partial = metadata.run_status !== "complete" || ["scan", "quick"].includes(metadata.profile) || (metadata.scope_paths || []).length > 0
    || (counts.deferred || 0) + (counts.blocked || 0) + (counts.planned || 0) + (counts.in_progress || 0) > 0;
  const sourceRef = metadata.source_ref || {};

  const lines = [`# Security audit: ${inline(metadata.repo_label || metadata.repo_id)}`, ""];
  if (metadata.run_status !== "complete") {
    lines.push(`> **This run is ${inline(metadata.run_status)}${metadata.incomplete_reason ? ` (${inline(metadata.incomplete_reason)})` : ""}.** Treat everything below as partial.`, "");
  } else if (partial) {
    lines.push("> **Partial pass.** The profile, scope, or deferred and blocked units below limit what this run covered. No single run exhausts a target.", "");
  }
  lines.push(
    "| | |", "|---|---|",
    `| Target | ${code(metadata.target)} |`,
    `| Commit | ${code(sourceRef.commit || "unresolved")} |`,
    `| Profile | ${inline(metadata.profile)}${(metadata.scope_paths || []).length > 0 ? `, scoped to ${metadata.scope_paths.map(code).join(", ")}` : ", whole target"} |`,
    `| Evidence | ${metadata.evidence_mode === "local" ? `source review plus bounded local checks in a sandbox (${inline(metadata.sandbox && metadata.sandbox.backend)})` : "source review only; no target code was run"} |`,
    `| Verification | ${metadata.verification === "independent" ? "every record checked by a fresh agent that did not write it" : metadata.verification === "self" ? "re-checked by the same agent in a separate pass (no sub-agents available)" : "not recorded"} |`,
    `| Budget | ${metadata.budget === null || metadata.budget === undefined ? "not set" : `${inline(metadata.budget)} agent invocations`}${metadata.agents_spent !== undefined ? `, ${inline(metadata.agents_spent)} spent` : ""} |`,
    `| Prior runs used | ${(metadata.prior_runs || []).length === 0 ? "none" : metadata.prior_runs.map((run) => code(run.path)).join(", ")} |`,
    `| Result | ${confirmed.length} confirmed, ${leads.length} needing validation, ${rejected.length} checked and rejected |`,
    "",
  );

  // The summary sits under its own heading, so any heading inside it is demoted below that level.
  if (summary.trim() !== "") lines.push("## Summary", "", summary.trim().replace(/^#{1,6}(?=\s)/gm, "###"), "");

  lines.push("## Confirmed findings", "");
  if (confirmed.length === 0) {
    lines.push("None. That is a statement about the coverage listed below, not a guarantee about the whole target.", "");
  } else {
    lines.push("| # | Severity | CWE | Finding | Evidence |", "|---|---|---|---|---|");
    confirmed.forEach((finding, index) => {
      lines.push(`| ${index + 1} | ${inline(finding.severity && finding.severity.overall_severity)} | ${(finding.cwe || []).map(inline).join(", ")} | ${inline(finding.title)} | ${finding.execution && finding.execution.basis === "local" ? "reproduced locally" : "from source"} |`);
    });
    lines.push("");
    confirmed.forEach((finding, index) => lines.push(...renderConfirmed(finding, index + 1, ledger)));
  }

  lines.push("## Needs validation", "");
  if (leads.length === 0) {
    lines.push("None.", "");
  } else {
    // The same missing fact often blocks several leads. List each fact once, most blocking first.
    const byBlocker = new Map();
    for (const lead of leads) {
      for (const blocker of lead.blockers || []) {
        const key = clean(blocker).replace(/\s+/g, " ").trim();
        if (!byBlocker.has(key)) byBlocker.set(key, []);
        byBlocker.get(key).push(lead.title);
      }
    }
    const shared = [...byBlocker].filter(([, titles]) => titles.length > 1).sort((left, right) => right[1].length - left[1].length);
    if (shared.length > 0) {
      lines.push("Facts that would settle several leads at once:", "");
      for (const [blocker, titles] of shared) lines.push(`- ${inline(blocker)} (${titles.length} leads)`);
      lines.push("");
    }
    leads.forEach((finding, index) => lines.push(...renderLead(finding, index + 1)));
  }

  lines.push("## Coverage", "");
  lines.push(`Coverage units: ${["covered", "candidate", "blocked", "deferred", "out_of_scope", "not_applicable", "planned", "in_progress"].map((status) => `${counts[status] || 0} ${status.replace(/_/g, " ")}`).join(", ")}.`, "");
  const open = ledger.filter((unit) => ["blocked", "deferred", "out_of_scope", "not_applicable", "planned", "in_progress"].includes(unit.status));
  if (open.length > 0) {
    lines.push("Not covered by this run:", "", "| Status | Surface | Boundary | Class | Reason |", "|---|---|---|---|---|");
    for (const unit of open) {
      lines.push(`| ${inline(unit.status)} | ${inline(unit.surface)} | ${inline(unit.boundary)} | ${inline(unit.attack_class)} | ${(unit.unresolved || []).map(inline).join("; ")} |`);
    }
    lines.push("");
  }
  const reviewed = ledger.filter((unit) => unit.status === "covered" || unit.status === "candidate");
  if (reviewed.length > 0) {
    lines.push("Reviewed:", "", "| Status | Surface | Boundary | Class |", "|---|---|---|---|");
    for (const unit of reviewed) lines.push(`| ${inline(unit.status)} | ${inline(unit.surface)} | ${inline(unit.boundary)} | ${inline(unit.attack_class)} |`);
    lines.push("");
  }
  if (unvalidated.length > 0) {
    lines.push("Candidates that were found but never independently validated (not findings):", "");
    for (const fingerprint of unvalidated) lines.push(`- ${code(fingerprint)}`);
    lines.push("");
  }
  const hardening = [];
  for (const unit of ledger) for (const note of Array.isArray(unit.hardening) ? unit.hardening : []) hardening.push(note);
  if (hardening.length > 0) {
    lines.push("## Hardening notes", "", "Not vulnerabilities: no boundary is crossed, but the code would be sturdier with these.", "");
    for (const note of [...new Set(hardening)]) lines.push(`- ${inline(note)}`);
    lines.push("");
  }
  if (rejected.length > 0) {
    lines.push("## Checked and rejected", "", "Candidates that an independent check disproved. Listed so a later run does not repeat them without new evidence.", "");
    for (const finding of rejected) lines.push(`- ${inline(finding.title)} (${code(finding.fingerprint)}): ${inline(finding.reason)}`);
    lines.push("");
  }
  return `${lines.join("\n").replace(/\n{3,}/g, "\n\n")}\n`;
}

function main(argv) {
  const toStdout = argv.includes("--stdout");
  const positional = argv.filter((argument) => argument !== "--stdout");
  if (positional.length !== 1 || positional[0].startsWith("-")) {
    console.error("Usage: node render-report.cjs <run-dir> [--stdout]");
    return 2;
  }
  const runDir = positional[0];
  let report;
  try {
    const metadata = readJson(path.join(runDir, "run-metadata.json"));
    const ledger = readJson(path.join(runDir, "coverage-ledger.json"), []);
    const findings = readJson(path.join(runDir, "findings.json"), []);
    if (!Array.isArray(ledger) || !Array.isArray(findings)) throw new Error("coverage-ledger.json and findings.json must be arrays");
    const summaryPath = path.join(runDir, "summary.md");
    const summary = fs.existsSync(summaryPath) && fs.lstatSync(summaryPath).isFile() ? fs.readFileSync(summaryPath, "utf8") : "";
    report = render(metadata, ledger, findings, summary);
  } catch (error) {
    console.error(`Could not render the report: ${error.message}`);
    return 1;
  }
  if (toStdout) {
    process.stdout.write(report);
    return 0;
  }
  fs.writeFileSync(path.join(runDir, "REPORT.md"), report);
  console.log(`Wrote ${path.join(runDir, "REPORT.md")}`);
  return 0;
}

module.exports = { render, inline, code, block, main };

if (require.main === module) process.exit(main(process.argv.slice(2)));

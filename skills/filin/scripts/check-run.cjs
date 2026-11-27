#!/usr/bin/env node

/**
 * One command that checks a whole run directory: run-metadata.json,
 * coverage-ledger.json, findings.json, the evidence files, and the links
 * between them.
 *
 * Usage: node check-run.cjs <run-dir> [--final]
 *
 * It runs both file validators (findings are checked against the target path
 * recorded in run-metadata.json, so every quote is compared with the source),
 * then checks what neither validator can see alone:
 *   - run-metadata.json has the documented fields and a legal run state;
 *   - every finding is linked from a candidate coverage unit;
 *   - every local check points at a real evidence file written by sandbox-run.cjs
 *     for that same agent;
 *   - a finding confirmed on a "local" basis has such a local check behind it,
 *     and a source-only run contains no locally confirmed finding.
 *   - every path a unit names exists in the target, and every attack-class block
 *     it names exists in the skill's reference files;
 * With --final it also requires a finished run: no open assignment, no candidate
 * without a record, a terminal run_status, and a REPORT.md that is exactly what
 * render-report.cjs produces from the current records.
 *
 * Exit status: 0 pass, 1 errors found, 2 usage error. Zero dependencies.
 */

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { RUN_SCHEMA, PROFILES } = require("./preflight.cjs");
const { EVIDENCE_SCHEMA } = require("./sandbox-run.cjs");
const { render } = require("./render-report.cjs");

const REFERENCES_DIR = path.join(__dirname, "..", "references");
const BLOCK_REFERENCE = /^([A-Z][A-Z0-9-]*\.md)#(.+)$/;

const MAX_JSON_BYTES = 5 * 1024 * 1024;
const MAX_ERRORS = 100;
const INCOMPLETE_REASONS = new Set([
  "budget_cannot_fund_reconnaissance_and_reserves",
  "critic_budget_exhausted",
  "validation_budget_exhausted",
  "invalid_coverage_critic_return",
  "platform_safety_refusal",
  "independent_verification_unavailable",
  "stopped_by_user",
]);

function readJson(file, label, errors) {
  let stat;
  try {
    stat = fs.lstatSync(file);
  } catch {
    errors.push(`${label}: file is missing`);
    return null;
  }
  if (!stat.isFile()) {
    errors.push(`${label}: must be a regular file, not a link or directory`);
    return null;
  }
  if (stat.size > MAX_JSON_BYTES) {
    errors.push(`${label}: exceeds ${MAX_JSON_BYTES} bytes`);
    return null;
  }
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    errors.push(`${label}: is not valid JSON`);
    return null;
  }
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function checkMetadata(metadata, final, errors) {
  if (!isObject(metadata)) {
    errors.push("run-metadata.json: expected an object");
    return;
  }
  if (metadata.schema !== RUN_SCHEMA) errors.push(`run-metadata.json: schema must be "${RUN_SCHEMA}"`);
  for (const field of ["run_id", "repo_id", "target"]) {
    if (typeof metadata[field] !== "string" || metadata[field].trim() === "") errors.push(`run-metadata.json: ${field} must be a nonempty string`);
  }
  if (!PROFILES.includes(metadata.profile)) errors.push(`run-metadata.json: profile must be one of ${PROFILES.join(", ")}`);
  if (!Array.isArray(metadata.scope_paths)) errors.push("run-metadata.json: scope_paths must be an array (empty for the whole target)");
  if (metadata.budget !== null && !(Number.isInteger(metadata.budget) && metadata.budget > 0)) errors.push("run-metadata.json: budget must be null or a positive integer");
  if (!["local", "source"].includes(metadata.evidence_mode)) errors.push('run-metadata.json: evidence_mode must be "local" or "source"');
  if (!isObject(metadata.source_ref)) errors.push("run-metadata.json: source_ref must be an object");
  if (!["neutral", "owner_confirmed", "unconfirmed"].includes(metadata.workspace_trust)) {
    errors.push('run-metadata.json: workspace_trust must be "neutral", "owner_confirmed" or "unconfirmed"');
  }
  if (!["in_progress", "complete", "incomplete"].includes(metadata.run_status)) {
    errors.push('run-metadata.json: run_status must be "in_progress", "complete" or "incomplete"');
  }
  const hasReason = Object.prototype.hasOwnProperty.call(metadata, "incomplete_reason");
  if (metadata.run_status === "incomplete") {
    if (!INCOMPLETE_REASONS.has(metadata.incomplete_reason)) {
      errors.push(`run-metadata.json: incomplete_reason must be one of ${[...INCOMPLETE_REASONS].join(", ")}`);
    }
  } else if (hasReason) {
    errors.push("run-metadata.json: incomplete_reason is allowed only when run_status is incomplete");
  }
  if (final) {
    if (metadata.run_status === "in_progress") errors.push("run-metadata.json: a finished run must set run_status to complete or incomplete");
    if (metadata.workspace_trust === "unconfirmed") errors.push("run-metadata.json: workspace_trust is still unconfirmed; the preflight warning was never resolved");
    if (!["independent", "self"].includes(metadata.verification)) errors.push('run-metadata.json: a finished run records verification as "independent" or "self"');
  }
}

function runValidator(script, args, label, errors) {
  const result = spawnSync(process.execPath, [path.join(__dirname, script), ...args], { encoding: "utf8", timeout: 120000, maxBuffer: 4 * 1024 * 1024 });
  if (result.status === 0) return true;
  const lines = `${result.stderr || ""}`.split("\n").filter((line) => line.trim() !== "");
  if (lines.length === 0) lines.push("validator did not run");
  for (const line of lines.slice(0, 40)) errors.push(`${label}: ${line.replace(/^ERROR:\s*/, "")}`);
  return false;
}

function checkEvidence(runDir, check, location, errors) {
  const artifact = check.artifact;
  const expectedPrefix = `agents/${check.agent_id}/artifacts/`;
  if (typeof artifact !== "string" || !artifact.startsWith(expectedPrefix) || !artifact.endsWith(".json")) {
    errors.push(`${location}.artifact: a local check points at agents/<agent-id>/artifacts/<name>.json written by sandbox-run.cjs`);
    return;
  }
  let current = runDir;
  for (const component of artifact.split("/")) {
    current = path.join(current, component);
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch {
      errors.push(`${location}.artifact: evidence file does not exist`);
      return;
    }
    if (stat.isSymbolicLink()) {
      errors.push(`${location}.artifact: evidence path must not pass through a symlink`);
      return;
    }
  }
  const problems = [];
  const evidence = readJson(current, "evidence", problems);
  if (problems.length > 0 || !isObject(evidence) || evidence.schema !== EVIDENCE_SCHEMA) {
    errors.push(`${location}.artifact: not an evidence file written by sandbox-run.cjs`);
    return;
  }
  if (evidence.agent_id !== check.agent_id) errors.push(`${location}.artifact: evidence belongs to agent "${evidence.agent_id}", not "${check.agent_id}"`);
  if (`${evidence.name}.json` !== path.basename(artifact)) errors.push(`${location}.artifact: evidence name does not match its file name`);
}

const blockCache = new Map();

// "FILE.md#Name" names a class written in bold, or a heading, in a reference file.
function blockExists(reference) {
  const match = BLOCK_REFERENCE.exec(reference);
  if (!match) return true;
  if (!blockCache.has(match[1])) {
    let names = null;
    try {
      const text = fs.readFileSync(path.join(REFERENCES_DIR, match[1]), "utf8");
      names = new Set();
      for (const line of text.split("\n")) {
        const bold = /^\*\*(.+?)\*\*/.exec(line);
        const heading = /^#{1,6}\s+(.+?)\s*$/.exec(line);
        const name = bold ? bold[1] : heading ? heading[1] : null;
        if (name === null) continue;
        names.add(name.trim());
        names.add(name.replace(/\s*\(.*$/, "").trim());
      }
    } catch {
      // No such reference file.
    }
    blockCache.set(match[1], names);
  }
  const names = blockCache.get(match[1]);
  return names !== null && names.has(match[2]);
}

function checkUnitReferences(unit, index, target, errors) {
  const base = `coverage-ledger.json $[${index}]`;
  const blocks = [["ordinary_attack_class_block", unit.ordinary_attack_class_block]];
  (Array.isArray(unit.selected_companion_blocks) ? unit.selected_companion_blocks : []).forEach((block, blockIndex) => blocks.push([`selected_companion_blocks[${blockIndex}]`, block]));
  (Array.isArray(unit.excluded_blocks) ? unit.excluded_blocks : []).forEach((entry, blockIndex) => blocks.push([`excluded_blocks[${blockIndex}].block`, isObject(entry) ? entry.block : null]));
  for (const [field, block] of blocks) {
    if (typeof block === "string" && !blockExists(block)) {
      errors.push(`${base}.${field}: "${block}" is not a class or section in the skill's references; copy the name exactly as written there`);
    }
  }
  if (target === null) return;
  for (const field of ["starting_paths", "reviewed_paths"]) {
    (Array.isArray(unit[field]) ? unit[field] : []).forEach((entry, pathIndex) => {
      if (typeof entry === "string" && !fs.existsSync(path.join(target, ...entry.split("/")))) {
        errors.push(`${base}.${field}[${pathIndex}]: "${entry}" does not exist in the target`);
      }
    });
  }
}

function crossCheck(runDir, metadata, ledger, findings, final, errors) {
  const target = typeof metadata.target === "string" && fs.existsSync(metadata.target) ? metadata.target : null;
  const linked = new Map();
  const locallyBacked = new Set();
  const counts = {};
  ledger.forEach((unit, index) => {
    if (!isObject(unit)) return;
    counts[unit.status] = (counts[unit.status] || 0) + 1;
    checkUnitReferences(unit, index, target, errors);
    const checkLists = [[`$[${index}].local_checks`, unit.local_checks]];
    (Array.isArray(unit.attempts) ? unit.attempts : []).forEach((attempt, attemptIndex) => {
      if (isObject(attempt)) checkLists.push([`$[${index}].attempts[${attemptIndex}].local_checks`, attempt.local_checks]);
    });
    let unitHasLocal = false;
    for (const [location, checks] of checkLists) {
      (Array.isArray(checks) ? checks : []).forEach((check, checkIndex) => {
        if (!isObject(check) || check.method !== "local") return;
        if (location.endsWith("].local_checks") && !location.includes("attempts")) unitHasLocal = true;
        checkEvidence(runDir, check, `coverage-ledger.json ${location}[${checkIndex}]`, errors);
      });
    }
    if (unit.status === "candidate" && Array.isArray(unit.result_fingerprints)) {
      for (const fingerprint of unit.result_fingerprints) {
        if (!linked.has(fingerprint)) linked.set(fingerprint, []);
        linked.get(fingerprint).push(index);
        if (unitHasLocal) locallyBacked.add(fingerprint);
      }
    }
    if (final && metadata.run_status === "complete" && (unit.status === "planned" || unit.status === "in_progress")) {
      errors.push(`coverage-ledger.json $[${index}].status: a complete run cannot leave a unit ${unit.status}; finish it, or mark it deferred with a reason and the run incomplete`);
    }
  });

  const recorded = new Set();
  findings.forEach((finding, index) => {
    if (!isObject(finding) || typeof finding.fingerprint !== "string") return;
    recorded.add(finding.fingerprint);
    if (!linked.has(finding.fingerprint)) {
      errors.push(`findings.json $[${index}].fingerprint: no candidate coverage unit lists "${finding.fingerprint}" in result_fingerprints`);
    }
    const basis = finding.verdict === "confirmed" && isObject(finding.execution) ? finding.execution.basis : null;
    if (basis === "local") {
      if (metadata.evidence_mode === "source") {
        errors.push(`findings.json $[${index}].execution.basis: this run has no sandbox (evidence_mode "source"), so nothing can be confirmed on a "local" basis`);
      } else if (!locallyBacked.has(finding.fingerprint)) {
        errors.push(`findings.json $[${index}].execution.basis: "local" needs a local check with sandbox evidence on a coverage unit linked to "${finding.fingerprint}"`);
      }
    }
  });
  if (final) {
    for (const [fingerprint, units] of linked) {
      if (!recorded.has(fingerprint) && metadata.run_status === "complete") {
        errors.push(`coverage-ledger.json $[${units[0]}].result_fingerprints: candidate "${fingerprint}" has no record in findings.json; validate it, or set the run incomplete`);
      }
    }
  }
  return counts;
}

function main(argv) {
  const final = argv.includes("--final");
  const positional = argv.filter((argument) => argument !== "--final");
  if (positional.length !== 1 || positional[0].startsWith("-")) {
    console.error("Usage: node check-run.cjs <run-dir> [--final]");
    return 2;
  }
  let runDir;
  try {
    runDir = fs.realpathSync(positional[0]);
  } catch {
    console.error(`Run directory does not exist: ${positional[0]}`);
    return 2;
  }

  const errors = [];
  const metadata = readJson(path.join(runDir, "run-metadata.json"), "run-metadata.json", errors);
  if (metadata !== null) checkMetadata(metadata, final, errors);

  const ledgerPath = path.join(runDir, "coverage-ledger.json");
  const findingsPath = path.join(runDir, "findings.json");
  const hasFindings = fs.existsSync(findingsPath);
  const ledgerValid = runValidator("validate-coverage-ledger.cjs", [ledgerPath], "coverage-ledger.json", errors);
  let findingsValid = false;
  if (hasFindings) {
    const args = [findingsPath];
    if (isObject(metadata) && typeof metadata.target === "string" && fs.existsSync(metadata.target)) args.push("--target", metadata.target);
    else errors.push("findings.json: quotes were not checked because the target path in run-metadata.json does not exist");
    findingsValid = runValidator("validate-findings.cjs", args, "findings.json", errors);
  } else if (final) {
    errors.push("findings.json: file is missing (write an empty array when nothing was found)");
  }

  let counts = {};
  let findings = [];
  let ledgerData = null;
  if (isObject(metadata) && ledgerValid && (findingsValid || !hasFindings)) {
    const ledger = readJson(ledgerPath, "coverage-ledger.json", errors);
    if (hasFindings) findings = readJson(findingsPath, "findings.json", errors) || [];
    if (Array.isArray(ledger) && Array.isArray(findings)) {
      ledgerData = ledger;
      counts = crossCheck(runDir, metadata, ledger, findings, final, errors);
    }
  }
  if (final) {
    const reportPath = path.join(runDir, "REPORT.md");
    const summaryFile = path.join(runDir, "summary.md");
    if (!fs.existsSync(summaryFile) || fs.readFileSync(summaryFile, "utf8").trim() === "") {
      errors.push("summary.md: missing or empty; write the posture summary, weakly covered classes, and the dependency-advisory note before rendering");
    }
    if (!fs.existsSync(reportPath)) {
      errors.push("REPORT.md: missing; run render-report.cjs");
    } else if (errors.length === 0 && Array.isArray(ledgerData)) {
      const summaryPath = path.join(runDir, "summary.md");
      const summary = fs.existsSync(summaryPath) ? fs.readFileSync(summaryPath, "utf8") : "";
      if (fs.readFileSync(reportPath, "utf8") !== render(metadata, ledgerData, findings, summary)) {
        errors.push("REPORT.md: does not match the current records; run render-report.cjs again as the last step, and never edit the report by hand");
      }
    }
  }

  if (errors.length > 0) {
    for (const message of errors.slice(0, MAX_ERRORS)) console.error(`ERROR: ${message.replace(/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/g, "?")}`);
    console.error(`FAIL: ${errors.length} problem(s)${errors.length > MAX_ERRORS ? ` (first ${MAX_ERRORS} shown)` : ""}`);
    return 1;
  }
  const verdicts = {};
  for (const finding of findings) verdicts[finding.verdict] = (verdicts[finding.verdict] || 0) + 1;
  const describe = (object) => Object.keys(object).sort().map((key) => `${object[key]} ${key}`).join(", ") || "none";
  console.log(`PASS${final ? " (final)" : ""}: units: ${describe(counts)}; records: ${describe(verdicts)}`);
  return 0;
}

module.exports = { INCOMPLETE_REASONS, main };

if (require.main === module) process.exit(main(process.argv.slice(2)));

#!/usr/bin/env node

/**
 * Edits coverage-ledger.json so nobody has to hand-edit its state machine.
 * Every command validates the result and writes nothing if it would be invalid.
 *
 * Usage:
 *   node ledger.cjs add <run-dir> <units.json>
 *   node ledger.cjs assign <run-dir> <agent-id> <coverage-id>...
 *   node ledger.cjs fold <run-dir> <agent-answer.json>
 *   node ledger.cjs check <run-dir> <coverage-id> <check.json>
 *   node ledger.cjs close <run-dir> <deferred|out_of_scope|not_applicable|planned> <reason> <coverage-id>...
 *   node ledger.cjs reopen <run-dir> <coverage-id> <reason>
 *   node ledger.cjs list <run-dir> [status]
 *   node ledger.cjs records <run-dir> <answer.json>...
 *
 * A unit is named by its full coverage ID or by the 8-character handle that
 * "list" prints. "assign <run-dir> <agent-id> all" takes every planned unit.
 *
 * add     Seeds units. units.json is an array; each unit needs canonical_refs
 *         (surface, boundary, subsystem, attack_class, optional lifecycle) and
 *         starting_paths. Labels default to the references, the coverage ID is
 *         computed, and the ordinary block is taken from an ATTACK-CLASSES.md
 *         class reference. Optional: surface, boundary, subsystem, attack_class,
 *         lifecycle (labels), selected_companion_blocks, excluded_blocks,
 *         prior_status, and status with unresolved for a unit seeded as
 *         out_of_scope, deferred or not_applicable.
 * assign  planned -> in_progress for one owner, and creates the agent's scratch directory.
 * fold    Applies a hunter answer (the JSON object from HUNTER-BRIEF.md) to the
 *         units it names: disposition, paths, checks, fingerprints, unresolved
 *         facts, and hardening notes.
 * check   Appends verifier checks to a unit and extends its reviewed paths. The
 *         file holds one check object (agent_id, reviewed_paths, invariant,
 *         method, result, artifact) or an array of them.
 * close   Sets units to deferred, out_of_scope or not_applicable with a reason,
 *         or returns a failed in_progress assignment to planned.
 * reopen  Archives a blocked, covered or candidate unit in attempts with the
 *         critic's reason and returns it to planned for a fresh owner.
 * list    Prints handle, status, owner and labels, optionally for one status.
 * records Builds findings.json from agent answers so records are typed once.
 *         Each file is a hunter answer (its candidates, with proposed_verdict)
 *         or a verifier answer (an object or array with decision and record).
 *         Later files replace earlier ones for the same fingerprint, and
 *         records already in findings.json are kept unless replaced. Run
 *         check-run.cjs afterwards: it checks the schema and every quote.
 *
 * Exit status: 0 done, 1 refused, 2 usage error. Zero dependencies.
 */

const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { canonicalCoverageId, validateDocument } = require("./validate-coverage-ledger.cjs");

const AGENT_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const DISPOSITIONS = new Set(["covered", "candidate", "blocked"]);
const CLOSED = new Set(["deferred", "out_of_scope", "not_applicable"]);
const MAX_BYTES = 5 * 1024 * 1024;

class Refusal extends Error {}

function readJsonFile(file, label) {
  let stat;
  try {
    stat = fs.lstatSync(file);
  } catch {
    throw new Refusal(`${label} does not exist: ${file}`);
  }
  if (!stat.isFile() || stat.size > MAX_BYTES) throw new Refusal(`${label} must be a regular file under ${MAX_BYTES} bytes`);
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    throw new Refusal(`${label} is not valid JSON. It must be the JSON value alone, with no prose around it`);
  }
}

function loadLedger(runDir) {
  const file = path.join(runDir, "coverage-ledger.json");
  if (!fs.existsSync(file)) return [];
  const ledger = readJsonFile(file, "coverage-ledger.json");
  if (!Array.isArray(ledger)) throw new Refusal("coverage-ledger.json must be an array");
  return ledger;
}

function saveLedger(runDir, ledger) {
  ledger.sort((left, right) => (left.coverage_id < right.coverage_id ? -1 : left.coverage_id > right.coverage_id ? 1 : 0));
  const errors = validateDocument(ledger);
  if (errors.length > 0) {
    throw new Refusal(`the change would make the ledger invalid, nothing was written:\n${errors.slice(0, 20).map((error) => `  ${error}`).join("\n")}`);
  }
  const file = path.join(runDir, "coverage-ledger.json");
  const temporary = `${file}.tmp-${process.pid}`;
  fs.writeFileSync(temporary, `${JSON.stringify(ledger, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(temporary, file);
}

function handleOf(coverageId) {
  return crypto.createHash("sha256").update(String(coverageId), "utf8").digest("hex").slice(0, 8);
}

// Accepts the full coverage ID or the 8-character handle printed by "list".
function findUnit(ledger, name) {
  const exact = ledger.find((entry) => entry.coverage_id === name);
  if (exact) return exact;
  const byHandle = ledger.filter((entry) => handleOf(entry.coverage_id) === name);
  if (byHandle.length === 1) return byHandle[0];
  throw new Refusal(`no unit has coverage ID or handle ${name}; run "ledger.cjs list" to see them`);
}

function union(...lists) {
  return [...new Set(lists.flat().filter((entry) => typeof entry === "string"))].sort();
}

function clearEvidence(unit) {
  unit.agent_id = null;
  unit.reviewed_paths = [];
  unit.local_checks = [];
  unit.result_fingerprints = [];
  unit.unresolved = [];
}

function add(runDir, file) {
  const input = readJsonFile(file, "units file");
  if (!Array.isArray(input)) throw new Refusal("the units file must be a JSON array of units");
  const ledger = loadLedger(runDir);
  const hasPrior = ledger.some((unit) => unit.prior_status !== "none");
  for (const [index, seed] of input.entries()) {
    if (!seed || typeof seed !== "object" || !seed.canonical_refs) throw new Refusal(`units[${index}]: canonical_refs is required`);
    const refs = seed.canonical_refs;
    let coverageId;
    try {
      coverageId = canonicalCoverageId(refs);
    } catch (error) {
      throw new Refusal(`units[${index}].canonical_refs: ${error.message}`);
    }
    if (ledger.some((unit) => unit.coverage_id === coverageId)) throw new Refusal(`units[${index}]: a unit with these canonical_refs already exists (${coverageId})`);
    const ordinary = typeof refs.attack_class === "string" && refs.attack_class.startsWith("ATTACK-CLASSES.md#") ? refs.attack_class : null;
    const status = seed.status || "planned";
    if (status !== "planned" && !CLOSED.has(status)) throw new Refusal(`units[${index}].status: a seeded unit is planned, deferred, out_of_scope or not_applicable`);
    const unit = {
      coverage_id: coverageId,
      canonical_refs: refs,
      surface: seed.surface || refs.surface,
      boundary: seed.boundary || refs.boundary,
      subsystem: seed.subsystem || refs.subsystem,
      attack_class: seed.attack_class || String(refs.attack_class).replace(/^.*#/, ""),
      starting_paths: seed.starting_paths || [],
      ordinary_attack_class_block: seed.ordinary_attack_class_block === undefined ? ordinary : seed.ordinary_attack_class_block,
      selected_companion_blocks: seed.selected_companion_blocks || [],
      excluded_blocks: seed.excluded_blocks || [],
      prior_status: seed.prior_status || (hasPrior ? "new" : "none"),
      attempts: [],
      wave: 1,
      status,
      agent_id: null,
      reviewed_paths: [],
      local_checks: [],
      result_fingerprints: [],
      unresolved: status === "planned" ? [] : seed.unresolved || [],
    };
    if (refs.lifecycle !== undefined) unit.lifecycle = seed.lifecycle || refs.lifecycle;
    ledger.push(unit);
  }
  saveLedger(runDir, ledger);
  return `added ${input.length} unit(s); the ledger has ${ledger.length}`;
}

function assign(runDir, agentId, coverageIds) {
  if (!AGENT_ID.test(agentId || "")) throw new Refusal("agent ID must match ^[a-z0-9][a-z0-9_-]{0,63}$");
  if (coverageIds.length === 0) throw new Refusal("name at least one coverage ID");
  const ledger = loadLedger(runDir);
  if (coverageIds.length === 1 && coverageIds[0] === "all") {
    coverageIds = ledger.filter((unit) => unit.status === "planned").map((unit) => unit.coverage_id);
    if (coverageIds.length === 0) throw new Refusal("no unit is planned");
  }
  for (const coverageId of coverageIds) {
    const unit = findUnit(ledger, coverageId);
    if (unit.status !== "planned") throw new Refusal(`${coverageId} is ${unit.status}; only a planned unit can be assigned`);
    unit.status = "in_progress";
    unit.agent_id = agentId;
  }
  saveLedger(runDir, ledger);
  fs.mkdirSync(path.join(runDir, "agents", agentId, "scratch"), { recursive: true, mode: 0o700 });
  return `assigned ${coverageIds.length} unit(s) to ${agentId}`;
}

function fold(runDir, file) {
  const answer = readJsonFile(file, "agent answer");
  if (!answer || typeof answer !== "object" || !Array.isArray(answer.units)) throw new Refusal("the answer must be an object with a units array");
  const ledger = loadLedger(runDir);
  const seen = new Set();
  let owner = null;
  for (const [index, result] of answer.units.entries()) {
    const where = `units[${index}]`;
    if (!result || typeof result !== "object") throw new Refusal(`${where}: expected an object`);
    const unit = findUnit(ledger, result.coverage_id);
    if (seen.has(unit.coverage_id)) throw new Refusal(`${where}: coverage_id appears twice in the answer`);
    seen.add(unit.coverage_id);
    if (unit.status !== "in_progress") throw new Refusal(`${where}: ${result.coverage_id} is ${unit.status}, not an open assignment`);
    if (!DISPOSITIONS.has(result.disposition)) throw new Refusal(`${where}.disposition: must be covered, candidate or blocked`);
    const checks = Array.isArray(result.checks) ? result.checks : [];
    owner = unit.agent_id;
    unit.status = result.disposition;
    unit.local_checks = checks;
    unit.reviewed_paths = union(result.reviewed_paths || [], ...checks.map((check) => (check && check.reviewed_paths) || []));
    unit.result_fingerprints = result.disposition === "candidate" ? result.candidate_fingerprints || [] : [];
    unit.unresolved = result.unresolved || [];
    if (result.disposition !== "candidate" && (result.candidate_fingerprints || []).length > 0) {
      throw new Refusal(`${where}: only a candidate unit carries candidate_fingerprints`);
    }
  }
  const notes = (Array.isArray(answer.hardening) ? answer.hardening : []).filter((note) => typeof note === "string" && note.trim() !== "");
  if (notes.length > 0 && answer.units.length > 0) {
    const first = findUnit(ledger, answer.units[0].coverage_id);
    first.hardening = union(first.hardening || [], notes);
  }
  saveLedger(runDir, ledger);
  const open = ledger.filter((unit) => unit.status === "in_progress" && unit.agent_id === owner).length;
  return `folded ${answer.units.length} unit(s)${open > 0 ? `; ${open} unit(s) assigned to ${owner} are still in_progress` : ""}`;
}

function addCheck(runDir, coverageId, file) {
  const content = readJsonFile(file, "check file");
  const checks = Array.isArray(content) ? content : [content];
  if (checks.length === 0 || checks.some((check) => !check || typeof check !== "object" || Array.isArray(check))) {
    throw new Refusal("the check file holds one check object, or an array of them, shaped like an entry of \"checks\" in the agent briefs");
  }
  const ledger = loadLedger(runDir);
  const unit = findUnit(ledger, coverageId);
  if (!DISPOSITIONS.has(unit.status)) throw new Refusal(`${coverageId} is ${unit.status}; a check is added to a covered, candidate or blocked unit`);
  for (const check of checks) {
    unit.local_checks.push(check);
    unit.reviewed_paths = union(unit.reviewed_paths, check.reviewed_paths || []);
  }
  saveLedger(runDir, ledger);
  return `added ${checks.length} check(s) to ${handleOf(unit.coverage_id)}`;
}

function close(runDir, status, reason, coverageIds) {
  if (status !== "planned" && !CLOSED.has(status)) throw new Refusal("status must be deferred, out_of_scope, not_applicable or planned");
  if (coverageIds.length === 0) throw new Refusal("name at least one coverage ID");
  if (status !== "planned" && (!reason || reason.trim() === "")) throw new Refusal("a reason is required");
  const ledger = loadLedger(runDir);
  for (const coverageId of coverageIds) {
    const unit = findUnit(ledger, coverageId);
    if (unit.status !== "planned" && unit.status !== "in_progress") {
      throw new Refusal(`${coverageId} is ${unit.status} and holds evidence; use reopen to archive it first`);
    }
    clearEvidence(unit);
    unit.status = status;
    if (status !== "planned") unit.unresolved = [reason];
  }
  saveLedger(runDir, ledger);
  return `set ${coverageIds.length} unit(s) to ${status}`;
}

function reopen(runDir, coverageId, reason) {
  if (!reason || reason.trim() === "") throw new Refusal("a source-backed reason is required");
  const ledger = loadLedger(runDir);
  const unit = findUnit(ledger, coverageId);
  if (!DISPOSITIONS.has(unit.status)) throw new Refusal(`${coverageId} is ${unit.status}; only a covered, candidate or blocked unit is reopened`);
  unit.attempts.push({
    wave: unit.wave,
    status: unit.status,
    agent_id: unit.agent_id,
    reviewed_paths: unit.reviewed_paths,
    local_checks: unit.local_checks,
    result_fingerprints: unit.result_fingerprints,
    unresolved: unit.unresolved,
    reassignment_reason: reason,
  });
  unit.wave += 1;
  clearEvidence(unit);
  unit.status = "planned";
  saveLedger(runDir, ledger);
  return `archived wave ${unit.wave - 1} of ${coverageId}; it is planned again and needs a fresh owner`;
}

function list(runDir, status) {
  const lines = loadLedger(runDir)
    .filter((unit) => status === undefined || unit.status === status)
    .map((unit) => `${handleOf(unit.coverage_id)}  ${unit.status.padEnd(14)} ${String(unit.agent_id || "-").padEnd(12)} ${unit.attack_class} | ${unit.surface} | ${unit.boundary}`);
  return lines.length > 0 ? ["handle    status         owner        class | surface | boundary", ...lines].join("\n") : "no units";
}

function records(runDir, files) {
  const findingsPath = path.join(runDir, "findings.json");
  const byFingerprint = new Map();
  if (fs.existsSync(findingsPath)) {
    const existing = readJsonFile(findingsPath, "findings.json");
    if (!Array.isArray(existing)) throw new Refusal("findings.json must be an array");
    for (const record of existing) byFingerprint.set(record.fingerprint, record);
  }
  let taken = 0;
  const take = (record, verdict, where) => {
    if (!record || typeof record !== "object" || typeof record.fingerprint !== "string") throw new Refusal(`${where}: a record needs a fingerprint`);
    if (!["confirmed", "needs_validation", "rejected"].includes(verdict)) throw new Refusal(`${where}: verdict must be confirmed, needs_validation or rejected`);
    const { proposed_verdict: _proposed, verdict: _verdict, ...rest } = record;
    byFingerprint.set(record.fingerprint, { verdict, ...rest });
    taken++;
  };
  for (const file of files) {
    const content = readJsonFile(file, path.basename(file));
    if (content && !Array.isArray(content) && Array.isArray(content.candidates)) {
      content.candidates.forEach((candidate, index) => take(candidate, candidate && (candidate.proposed_verdict || candidate.verdict), `${path.basename(file)} candidates[${index}]`));
      continue;
    }
    const answers = Array.isArray(content) ? content : [content];
    answers.forEach((answer, index) => {
      if (!answer || typeof answer !== "object" || !answer.record) throw new Refusal(`${path.basename(file)}[${index}]: expected a hunter answer with candidates, or verifier answers with decision and record`);
      take(answer.record, answer.decision, `${path.basename(file)}[${index}]`);
    });
  }
  const sorted = [...byFingerprint.values()].sort((left, right) => (left.fingerprint < right.fingerprint ? -1 : left.fingerprint > right.fingerprint ? 1 : 0));
  const temporary = `${findingsPath}.tmp-${process.pid}`;
  fs.writeFileSync(temporary, `${JSON.stringify(sorted, null, 2)}\n`, { mode: 0o600 });
  fs.renameSync(temporary, findingsPath);
  return `took ${taken} record(s); findings.json has ${sorted.length}. Run check-run.cjs now: it checks the schema and every quote`;
}

function main(argv) {
  const [command, runDirArgument, ...rest] = argv;
  const usage = "Usage: node ledger.cjs <add|assign|fold|check|close|reopen|list|records> <run-dir> ...   (ledger.cjs --help explains each command)";
  if (command === "--help" || command === "-h") {
    const header = fs.readFileSync(__filename, "utf8").split("*/")[0].split("\n").slice(2).map((line) => line.replace(/^ \* ?/, ""));
    console.log(header.join("\n").trim());
    return 0;
  }
  if (!command || !runDirArgument) {
    console.error(usage);
    return 2;
  }
  let runDir;
  try {
    runDir = fs.realpathSync(runDirArgument);
  } catch {
    console.error(`Run directory does not exist: ${runDirArgument}`);
    return 2;
  }
  try {
    let message;
    if (command === "add" && rest.length === 1) message = add(runDir, rest[0]);
    else if (command === "assign" && rest.length >= 2) message = assign(runDir, rest[0], rest.slice(1));
    else if (command === "fold" && rest.length === 1) message = fold(runDir, rest[0]);
    else if (command === "check" && rest.length === 2) message = addCheck(runDir, rest[0], rest[1]);
    else if (command === "close" && rest.length >= 3) message = close(runDir, rest[0], rest[1], rest.slice(2));
    else if (command === "reopen" && rest.length === 2) message = reopen(runDir, rest[0], rest[1]);
    else if (command === "list" && rest.length <= 1) message = list(runDir, rest[0]);
    else if (command === "records" && rest.length >= 1) message = records(runDir, rest);
    else {
      console.error(usage);
      return 2;
    }
    console.log(message);
    return 0;
  } catch (error) {
    if (!(error instanceof Refusal)) throw error;
    console.error(`REFUSED: ${error.message}`);
    return 1;
  }
}

module.exports = { main };

if (require.main === module) process.exit(main(process.argv.slice(2)));

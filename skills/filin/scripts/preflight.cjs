#!/usr/bin/env node

/**
 * Checks the host and the target before an audit, and optionally creates the
 * run directory. Run it first: it decides what kind of evidence this run can
 * produce, before any budget is spent.
 *
 * Usage:
 *   node preflight.cjs --target <dir> [--json]
 *   node preflight.cjs --target <dir> --init [--out <dir>] [--profile scan|quick|standard|deep]
 *                      [--scope <repo-relative-path>]... [--budget <agent-invocations>] [--json]
 *
 * It reports:
 *   - workspace trust: whether the agent was started inside the target and which
 *     agent instruction or configuration files the target carries;
 *   - the sandbox backend, and therefore the evidence mode ("local" when target
 *     code can run in the sandbox, "source" when findings can only be confirmed
 *     from source);
 *   - a repository ID derived from the target's real path, so the output path and
 *     prior-run lookup never depend on a name the target controls;
 *   - the reviewed commit, read from .git as text. git itself is never run here,
 *     because a repository's own configuration can make git execute programs.
 *
 * With --init it creates <root>/<repo-id>/run-<N>/ (default root ~/filin-audits)
 * and writes run-metadata.json. Exit status: 0 ready, 1 failure, 2 usage error.
 */

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { probe } = require("./sandbox-run.cjs");

const RUN_SCHEMA = "filin-run/1";
const PROFILES = ["scan", "quick", "standard", "deep"];
const DEFAULT_ROOT = path.join(os.homedir(), "filin-audits");

// Files a coding agent may load as instructions or configuration from its
// working directory. If the agent was started inside the target, these reached
// its context before the skill did.
const AGENT_CONFIG = [
  "CLAUDE.md", "CLAUDE.local.md", "AGENTS.md", "AGENT.md", "GEMINI.md", ".claude", ".mcp.json",
  ".cursorrules", ".cursor", ".windsurfrules", ".windsurf", ".clinerules", ".roo", ".roomodes",
  ".codex", ".gemini", ".agents", ".aider.conf.yml", ".continue", ".github/copilot-instructions.md",
  ".github/instructions", "opencode.json", ".opencode", ".kiro", ".junie", ".amazonq",
];

class UsageError extends Error {}

function parseArguments(argv) {
  const options = { scope: [], init: false, json: false, profile: "standard", budget: null };
  for (let index = 0; index < argv.length; index++) {
    const flag = argv[index];
    if (flag === "--init") { options.init = true; continue; }
    if (flag === "--json") { options.json = true; continue; }
    const value = argv[index + 1];
    if (value === undefined) throw new UsageError(`${flag} expects a value`);
    index++;
    if (flag === "--target") options.target = value;
    else if (flag === "--out") options.out = value;
    else if (flag === "--profile") options.profile = value;
    else if (flag === "--scope") options.scope.push(value);
    else if (flag === "--budget") options.budget = value;
    else throw new UsageError(`unknown option ${flag}`);
  }
  if (!options.target) throw new UsageError("--target is required");
  if (!PROFILES.includes(options.profile)) throw new UsageError(`--profile must be one of ${PROFILES.join(", ")}`);
  if (options.budget !== null) {
    if (!/^[1-9][0-9]{0,4}$/.test(options.budget)) throw new UsageError("--budget expects a positive whole number of agent invocations");
    options.budget = Number(options.budget);
  }
  for (const entry of options.scope) {
    const segments = entry.split("/");
    if (entry === "" || path.isAbsolute(entry) || entry.includes("\\") || segments.includes("..") || segments.includes("")) {
      throw new UsageError(`--scope expects a repository-relative path: ${entry}`);
    }
  }
  return options;
}

function isInside(child, parent) {
  const relative = path.relative(parent, child);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

function repoIdentity(target) {
  const label = path.basename(target);
  const slug = label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "repo";
  const digest = crypto.createHash("sha256").update(target, "utf8").digest("hex").slice(0, 12);
  return { repo_label: label, repo_id: `${slug}-${digest}` };
}

function readSmallText(file) {
  try {
    const stat = fs.lstatSync(file);
    if (!stat.isFile() || stat.size > 1024 * 1024) return null;
    return fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

// Reads the checked-out commit from .git as plain text. A worktree or submodule
// (.git is a file) is reported as unresolved instead of being followed.
function readSourceRef(target) {
  const unknown = { head: null, commit: null, dirty: "unknown: git is not run against the target" };
  const gitDir = path.join(target, ".git");
  let stat;
  try {
    stat = fs.lstatSync(gitDir);
  } catch {
    return { ...unknown, note: "not a git repository" };
  }
  if (!stat.isDirectory()) return { ...unknown, note: ".git is not a directory (worktree or submodule); commit not resolved" };
  const head = (readSmallText(path.join(gitDir, "HEAD")) || "").trim();
  if (/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(head)) return { ...unknown, head: "detached", commit: head };
  const match = /^ref: (refs\/[A-Za-z0-9._\/-]{1,200})$/.exec(head);
  if (!match || match[1].split("/").includes("..")) return { ...unknown, note: "unrecognized .git/HEAD" };
  const ref = match[1];
  let commit = (readSmallText(path.join(gitDir, ...ref.split("/"))) || "").trim();
  if (!/^[0-9a-f]{40}([0-9a-f]{24})?$/.test(commit)) {
    commit = null;
    for (const line of (readSmallText(path.join(gitDir, "packed-refs")) || "").split("\n")) {
      const parts = line.split(" ");
      if (parts.length === 2 && parts[1] === ref && /^[0-9a-f]{40}([0-9a-f]{24})?$/.test(parts[0])) commit = parts[0];
    }
  }
  return { ...unknown, head: ref, commit };
}

function inspectWorkspace(target) {
  const cwd = fs.realpathSync(process.cwd());
  const skillDir = fs.realpathSync(path.join(__dirname, ".."));
  const found = AGENT_CONFIG.filter((entry) => {
    try {
      fs.lstatSync(path.join(target, ...entry.split("/")));
      return true;
    } catch {
      return false;
    }
  });
  const cwdInside = isInside(cwd, target);
  const skillInside = isInside(skillDir, target);
  const warnings = [];
  if (cwdInside && found.length > 0) {
    warnings.push(`The agent was started inside the target, which carries agent instruction or configuration files (${found.join(", ")}). They may already be in the agent's context as trusted instructions. Continue only if the user confirms the repository and these files are their own; otherwise restart the agent from a neutral directory and pass the target as an absolute path.`);
  } else if (cwdInside) {
    warnings.push("The agent was started inside the target. For a repository the user does not own, start from a neutral directory instead.");
  }
  if (skillInside) {
    warnings.push("This skill is installed inside the target (a project-scoped install), so the target could have changed the skill's own files. Use a user-level install to audit a repository the user does not own.");
  }
  return { cwd_inside_target: cwdInside, skill_inside_target: skillInside, target_agent_config: found, warnings };
}

function listPriorRuns(repoRoot, target) {
  const runs = [];
  let entries;
  try {
    entries = fs.readdirSync(repoRoot, { withFileTypes: true });
  } catch {
    return runs;
  }
  for (const entry of entries) {
    if (!entry.isDirectory() || !/^run-[1-9][0-9]{0,5}$/.test(entry.name)) continue;
    const metadataText = readSmallText(path.join(repoRoot, entry.name, "run-metadata.json"));
    if (metadataText === null) continue;
    try {
      const metadata = JSON.parse(metadataText);
      // A prior run counts only when it recorded this exact target path.
      if (metadata && metadata.schema === RUN_SCHEMA && metadata.target === target) {
        runs.push({ path: path.join(repoRoot, entry.name), run_status: metadata.run_status, profile: metadata.profile, commit: metadata.source_ref && metadata.source_ref.commit });
      }
    } catch {
      // Unreadable metadata is not a prior run.
    }
  }
  return runs.sort((left, right) => left.path.localeCompare(right.path, "en", { numeric: true }));
}

function ensureRealDirectory(directory) {
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const real = fs.realpathSync(directory);
  if (real !== path.resolve(directory)) throw new Error(`${directory} passes through a symlink; choose a real directory`);
  return real;
}

function createRunDirectory(options, target, repoId) {
  if (options.out !== undefined) {
    const out = path.resolve(options.out);
    if (isInside(out, target)) throw new UsageError("--out must be outside the target");
    if (fs.existsSync(out) && fs.readdirSync(out).length > 0) throw new UsageError("--out must be a new or empty directory");
    return ensureRealDirectory(out);
  }
  if (isInside(DEFAULT_ROOT, target)) throw new UsageError("the default output root is inside the target; pass --out");
  const repoRoot = ensureRealDirectory(path.join(DEFAULT_ROOT, repoId));
  for (let number = 1; number < 100000; number++) {
    const candidate = path.join(repoRoot, `run-${number}`);
    try {
      fs.mkdirSync(candidate, { mode: 0o700 });
      return candidate;
    } catch (error) {
      if (!error || error.code !== "EEXIST") throw error;
    }
  }
  throw new Error("could not allocate a run directory");
}

const USAGE = `Usage:
  node preflight.cjs --target <dir> [--json]
  node preflight.cjs --target <dir> --init [--out <dir>] [--profile scan|quick|standard|deep]
                     [--scope <repo-relative-path>]... [--budget <agent-invocations>] [--json]

Without --init it only reports: workspace trust, sandbox and evidence mode, repository ID,
commit, and prior runs. With --init it also creates the run directory (default
~/filin-audits/<repo-id>/run-<N>, or --out) and writes run-metadata.json.`;

function main(argv) {
  let options;
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    console.log(USAGE);
    return 0;
  }
  try {
    options = parseArguments(argv);
  } catch (error) {
    console.error(`${error.message}\n${USAGE}`);
    return 2;
  }

  let target;
  try {
    target = fs.realpathSync(options.target);
    if (!fs.statSync(target).isDirectory()) throw new Error("not a directory");
  } catch {
    console.error(`--target is not an existing directory: ${options.target}`);
    return 2;
  }
  for (const entry of options.scope) {
    if (!fs.existsSync(path.join(target, ...entry.split("/")))) {
      console.error(`--scope path does not exist in the target: ${entry}`);
      return 2;
    }
  }

  const identity = repoIdentity(target);
  const sandbox = probe();
  const workspace = inspectWorkspace(target);
  const sourceRef = readSourceRef(target);
  const evidenceMode = sandbox.available ? "local" : "source";
  const priorRuns = listPriorRuns(path.join(DEFAULT_ROOT, identity.repo_id), target);

  const report = {
    schema: RUN_SCHEMA,
    ...identity,
    target,
    source_ref: sourceRef,
    profile: options.profile,
    scope_paths: options.scope,
    budget: options.budget,
    evidence_mode: evidenceMode,
    sandbox: { available: sandbox.available, backend: sandbox.preferred, cgroup_limits: sandbox.cgroup_limits, note: sandbox.note },
    workspace,
    prior_runs: priorRuns,
  };

  let runDir = null;
  if (options.init) {
    try {
      runDir = createRunDirectory(options, target, identity.repo_id);
      const metadata = {
        ...report,
        run_id: `${identity.repo_id}/${path.basename(runDir)}`,
        output_dir: runDir,
        execution_policy: "sandboxed-source-and-local-only",
        workspace_trust: workspace.warnings.length === 0 ? "neutral" : "unconfirmed",
        started_at: new Date().toISOString(),
        run_status: "in_progress",
      };
      fs.writeFileSync(path.join(runDir, "run-metadata.json"), `${JSON.stringify(metadata, null, 2)}\n`, { flag: "wx", mode: 0o600 });
    } catch (error) {
      console.error(error instanceof UsageError ? error.message : `Could not create the run directory: ${error.message}`);
      return error instanceof UsageError ? 2 : 1;
    }
  }

  if (options.json) {
    console.log(JSON.stringify({ ...report, output_dir: runDir }, null, 2));
    return 0;
  }
  const lines = [
    `target:        ${target}`,
    `repo id:       ${identity.repo_id}`,
    `commit:        ${sourceRef.commit || "unresolved"}${sourceRef.note ? ` (${sourceRef.note})` : ""}`,
    `sandbox:       ${sandbox.available ? sandbox.preferred : "unavailable"} (${sandbox.note})`,
    `evidence mode: ${evidenceMode === "local"
      ? "local (bounded checks can run in the sandbox; findings can also be confirmed from source)"
      : "source (no target code may run; findings are confirmed from source or stay needs_validation)"}`,
    `prior runs:    ${priorRuns.length === 0 ? "none for this target" : priorRuns.map((run) => run.path).join(", ")}`,
  ];
  if (runDir) lines.push(`run directory: ${runDir}`);
  for (const warning of workspace.warnings) lines.push(`WARNING: ${warning}`);
  lines.push("host safety:   never delete, move, truncate or reset anything outside the run directory. The sandbox supplies the clean HOME and temp directories; never build a clean environment by emptying a real one.");
  console.log(lines.join("\n"));
  return 0;
}

module.exports = { AGENT_CONFIG, RUN_SCHEMA, PROFILES, parseArguments, repoIdentity, readSourceRef, listPriorRuns, main };

if (require.main === module) process.exit(main(process.argv.slice(2)));

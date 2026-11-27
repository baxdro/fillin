#!/usr/bin/env node

/**
 * Runs one bounded check of target-controlled code inside an OS sandbox and
 * records what it printed as an evidence file.
 *
 * Usage:
 *   node sandbox-run.cjs --probe [--json]
 *   node sandbox-run.cjs --target <dir> --run-dir <output-dir> --agent <agent-id> --name <evidence-name>
 *        [--timeout <seconds>] [--memory <MiB>] [--scratch-size <MiB>] [--fsize <MiB>] [--pids <n>]
 *        [--tool <absolute-path>]... [--env NAME=VALUE]... [--stdin <file>] [--input <file>]...
 *        [--backend auto|bwrap|podman|docker] [--image <local-image>]
 *        -- <command> [args...]
 *
 * What the sandboxed process gets:
 *   - no network (a private namespace with loopback only);
 *   - an empty environment plus PATH, HOME, TMPDIR, LANG and the --env pairs;
 *   - the system toolchain (/usr) and the target mounted read-only at /target;
 *   - no view of the host home directory, credentials, sockets, or other mounts;
 *   - a size-limited in-memory /scratch and /tmp as its only writable paths, so
 *     it cannot write to the host disk at all;
 *   - CPU, file-size, memory, process-count and wall-clock limits.
 *
 * A harness the agent wrote (a test script, a fixture) goes in with --input: the
 * file must sit in that agent's own <run-dir>/agents/<agent-id>/scratch/ and
 * appears read-only at /input/<file-name>.
 *
 * Evidence is whatever the process printed. This runner, not the target, writes
 * <run-dir>/agents/<agent-id>/artifacts/<name>.json with the command, limits,
 * exit status and captured output, and never overwrites an existing file. Nothing
 * is copied out of the sandbox, so there is no file promotion step to get wrong.
 *
 * Exit status: 0 when the check ran and evidence was written (whatever the
 * command's own exit code), 2 on a usage error, 3 when no sandbox can enforce the
 * required controls. Zero dependencies.
 */

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawn, spawnSync } = require("node:child_process");

const EVIDENCE_SCHEMA = "filin-evidence/1";
const AGENT_ID = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const EVIDENCE_NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const RESERVED_ENV = new Set(["PATH", "HOME", "TMPDIR", "LANG"]);
const WINDOWS_DEVICE = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])$/;
const OUTPUT_CAP_BYTES = 256 * 1024;
const ECHO_CHARACTERS = 6000;
const MIB = 1024 * 1024;
const DEFAULTS = Object.freeze({ timeout: 60, memory: 2048, scratchSize: 1024, fsize: 256, pids: 256 });
const BOUNDS = Object.freeze({
  timeout: [1, 3600],
  memory: [64, 65536],
  scratchSize: [16, 16384],
  fsize: [1, 16384],
  pids: [8, 4096],
});
const SANDBOX_PATH = "/usr/local/bin:/usr/bin:/bin";
const ETC_READ_ONLY = [
  "/etc/ld.so.cache",
  "/etc/ld.so.conf",
  "/etc/ld.so.conf.d",
  "/etc/alternatives",
  "/etc/ssl",
  "/etc/pki",
  "/etc/ca-certificates",
  "/etc/localtime",
  "/etc/nsswitch.conf",
];

const USAGE = `Usage:
  node sandbox-run.cjs --probe [--json]
  node sandbox-run.cjs --target <dir> --run-dir <run-dir> --agent <agent-id> --name <evidence-name> [options] -- <command> [args...]

Options:
  --input <file>        harness file from <run-dir>/agents/<agent-id>/scratch/, visible at /input/<name> (repeatable)
  --stdin <file>        file fed to the command's standard input
  --env NAME=VALUE      extra environment variable (repeatable); PATH, HOME, TMPDIR and LANG are fixed
  --tool <abs-dir>      one toolchain directory to expose read-only at the same path (repeatable)
  --timeout <seconds>   wall-clock and CPU limit, default ${DEFAULTS.timeout}
  --memory <MiB>        memory limit, default ${DEFAULTS.memory}
  --scratch-size <MiB>  size of the in-memory /scratch, default ${DEFAULTS.scratchSize}
  --fsize <MiB>         largest file the command may write, default ${DEFAULTS.fsize}
  --pids <n>            process limit, default ${DEFAULTS.pids}
  --backend <name>      auto (default), bwrap, podman or docker
  --image <image>       local image for podman or docker

Inside the sandbox: the target is /target (read-only, the working directory), /scratch and /tmp are
writable memory, and the only network is a private loopback interface.
The evidence file is <run-dir>/agents/<agent-id>/artifacts/<evidence-name>.json.`;

class UsageError extends Error {}

function which(name) {
  for (const dir of (process.env.PATH || "").split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      if (fs.statSync(candidate).isFile()) return candidate;
    } catch {
      // Not here.
    }
  }
  return null;
}

function quiet(command, args, timeout = 10000) {
  const result = spawnSync(command, args, { stdio: "ignore", timeout });
  return result.status === 0;
}

// A cgroup scope is the only limit that covers the whole process tree. Without
// it the runner falls back to a per-process data limit and says so in evidence.
function probeCgroupScope() {
  const systemdRun = which("systemd-run");
  if (!systemdRun) return null;
  const ok = quiet(systemdRun, [
    "--user", "--scope", "--quiet", "--collect",
    "-p", "MemoryMax=64M", "-p", "MemorySwapMax=0", "-p", "TasksMax=32",
    "--", "/usr/bin/true",
  ]);
  return ok ? systemdRun : null;
}

function probeBwrap() {
  if (process.platform !== "linux") return null;
  const bwrap = which("bwrap");
  if (!bwrap) return null;
  const ok = quiet(bwrap, [
    "--unshare-all", "--die-with-parent", "--new-session",
    "--ro-bind", "/usr", "/usr", ...systemLinks(),
    "--proc", "/proc", "--dev", "/dev",
    "--size", String(MIB), "--tmpfs", "/scratch",
    "--clearenv", "--", "/usr/bin/true",
  ]);
  return ok ? bwrap : null;
}

function probeContainerEngine(name) {
  const engine = which(name);
  if (!engine) return null;
  return quiet(engine, ["info"], 15000) ? engine : null;
}

function probe() {
  const bwrap = probeBwrap();
  const podman = probeContainerEngine("podman");
  const docker = probeContainerEngine("docker");
  const cgroupScope = bwrap ? probeCgroupScope() : null;
  const backends = [];
  if (bwrap) backends.push("bwrap");
  if (podman) backends.push("podman");
  if (docker) backends.push("docker");
  return {
    platform: process.platform,
    available: backends.length > 0,
    backends,
    preferred: backends[0] || null,
    cgroup_limits: Boolean(cgroupScope),
    note: backends.length === 0
      ? "No sandbox backend can be enforced on this host. Do not run target code; confirm findings from source only."
      : bwrap
        ? (cgroupScope
          ? "bubblewrap with cgroup memory and process limits."
          : "bubblewrap without a cgroup scope: memory is limited per process and the process count is not limited.")
        : "Container engine only: checks need a local image that already holds the toolchain (--image).",
    paths: { bwrap, podman, docker, systemd_run: cgroupScope },
  };
}

// /bin, /lib, /lib64 and /sbin are symlinks into /usr on merged-usr systems and
// real directories elsewhere. Reproduce whichever the host has.
function systemLinks() {
  const args = [];
  for (const name of ["bin", "sbin", "lib", "lib64", "lib32"]) {
    const hostPath = `/${name}`;
    let stat;
    try {
      stat = fs.lstatSync(hostPath);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink()) args.push("--symlink", fs.readlinkSync(hostPath), hostPath);
    else if (stat.isDirectory()) args.push("--ro-bind", hostPath, hostPath);
  }
  return args;
}

function parseBounded(name, value, key) {
  if (!/^[0-9]{1,6}$/.test(value)) throw new UsageError(`--${name} expects a whole number`);
  const number = Number(value);
  const [low, high] = BOUNDS[key];
  if (number < low || number > high) throw new UsageError(`--${name} must be between ${low} and ${high}`);
  return number;
}

function parseArguments(argv) {
  const options = { ...DEFAULTS, tools: [], env: [], inputs: [], backend: "auto", probe: false, json: false, command: [] };
  const separator = argv.indexOf("--");
  const flags = separator === -1 ? argv : argv.slice(0, separator);
  options.command = separator === -1 ? [] : argv.slice(separator + 1);

  for (let index = 0; index < flags.length; index++) {
    const flag = flags[index];
    if (flag === "--help" || flag === "-h") { options.help = true; continue; }
    if (flag === "--probe") { options.probe = true; continue; }
    if (flag === "--json") { options.json = true; continue; }
    const value = flags[index + 1];
    if (value === undefined) throw new UsageError(`${flag} expects a value`);
    index++;
    switch (flag) {
      case "--target": options.target = value; break;
      case "--run-dir": options.runDir = value; break;
      case "--agent": options.agent = value; break;
      case "--name": options.name = value; break;
      case "--stdin": options.stdin = value; break;
      case "--image": options.image = value; break;
      case "--backend": options.backend = value; break;
      case "--tool": options.tools.push(value); break;
      case "--input": options.inputs.push(value); break;
      case "--env": options.env.push(value); break;
      case "--timeout": options.timeout = parseBounded("timeout", value, "timeout"); break;
      case "--memory": options.memory = parseBounded("memory", value, "memory"); break;
      case "--scratch-size": options.scratchSize = parseBounded("scratch-size", value, "scratchSize"); break;
      case "--fsize": options.fsize = parseBounded("fsize", value, "fsize"); break;
      case "--pids": options.pids = parseBounded("pids", value, "pids"); break;
      default: throw new UsageError(`unknown option ${flag}`);
    }
  }
  return options;
}

function realDirectory(value, label) {
  let resolved;
  try {
    resolved = fs.realpathSync(value);
  } catch {
    throw new UsageError(`${label} does not exist: ${value}`);
  }
  if (!fs.statSync(resolved).isDirectory()) throw new UsageError(`${label} is not a directory: ${value}`);
  return resolved;
}

function isInside(child, parent) {
  const relative = path.relative(parent, child);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

// Directories a check must never see. A --tool mount inside or above any of
// them would hand host credentials or agent configuration to target code.
function forbiddenToolRoots() {
  const home = os.homedir();
  return [".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".netrc", ".npmrc", ".pypirc", ".git-credentials",
    ".claude", ".codex", ".gemini", ".config", ".password-store", ".mozilla", ".local/share/keyrings"]
    .map((entry) => path.join(home, entry));
}

function validateTool(value) {
  if (!path.isAbsolute(value)) throw new UsageError(`--tool expects an absolute path: ${value}`);
  let resolved;
  try {
    resolved = fs.realpathSync(value);
  } catch {
    throw new UsageError(`--tool path does not exist: ${value}`);
  }
  const home = os.homedir();
  if (resolved === "/" || isInside(home, resolved)) {
    throw new UsageError(`--tool must name one toolchain directory, not the home directory or a parent of it: ${value}`);
  }
  for (const root of forbiddenToolRoots()) {
    if (isInside(resolved, root) || isInside(root, resolved)) {
      throw new UsageError(`--tool must not expose credentials or agent configuration: ${value}`);
    }
  }
  return resolved;
}

function validateOptions(options) {
  for (const required of ["target", "runDir", "agent", "name"]) {
    if (!options[required]) throw new UsageError(`--${required === "runDir" ? "run-dir" : required} is required`);
  }
  if (!AGENT_ID.test(options.agent) || WINDOWS_DEVICE.test(options.agent)) throw new UsageError("--agent must be a canonical lowercase agent ID");
  if (!EVIDENCE_NAME.test(options.name) || options.name.includes("..")) throw new UsageError("--name must match [a-z0-9][a-z0-9._-]{0,63}");
  if (options.command.length === 0) throw new UsageError("a command is required after --");
  if (!["auto", "bwrap", "podman", "docker"].includes(options.backend)) throw new UsageError("--backend must be auto, bwrap, podman or docker");

  options.target = realDirectory(options.target, "--target");
  options.runDir = realDirectory(options.runDir, "--run-dir");
  if (isInside(options.runDir, options.target)) throw new UsageError("--run-dir must be outside the target");
  if (isInside(options.target, options.runDir)) throw new UsageError("--target must not be inside the run directory");

  options.tools = options.tools.map(validateTool);
  // Only files the agent itself wrote into its own scratch directory go in.
  const agentScratch = path.join(options.runDir, "agents", options.agent, "scratch");
  const inputNames = new Set();
  options.inputs = options.inputs.map((value) => {
    let resolved;
    try {
      resolved = fs.realpathSync(value);
    } catch {
      throw new UsageError(`--input file does not exist: ${value}`);
    }
    const name = path.basename(resolved);
    if (!fs.lstatSync(resolved).isFile() || !isInside(resolved, agentScratch)) {
      throw new UsageError(`--input must be a regular file inside ${path.join("agents", options.agent, "scratch")} of the run directory: ${value}`);
    }
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name) || inputNames.has(name)) {
      throw new UsageError(`--input file names must be unique and match [A-Za-z0-9][A-Za-z0-9._-]*: ${value}`);
    }
    if (fs.statSync(resolved).size > 16 * MIB) throw new UsageError(`--input exceeds 16 MiB: ${value}`);
    inputNames.add(name);
    return resolved;
  });
  options.environment = {};
  for (const pair of options.env) {
    const split = pair.indexOf("=");
    const name = split === -1 ? pair : pair.slice(0, split);
    if (split === -1 || !ENV_NAME.test(name)) throw new UsageError(`--env expects NAME=VALUE: ${pair}`);
    if (RESERVED_ENV.has(name)) throw new UsageError(`--env cannot override ${name}`);
    const value = pair.slice(split + 1);
    if (/[\u0000-\u001f\u007f]/.test(value)) throw new UsageError(`--env value for ${name} contains a control character`);
    options.environment[name] = value;
  }
  if (options.stdin !== undefined) {
    const stat = fs.lstatSync(options.stdin);
    if (!stat.isFile()) throw new UsageError("--stdin must be a regular file");
    if (stat.size > 16 * MIB) throw new UsageError("--stdin exceeds 16 MiB");
  }
}

// Creates <run-dir>/agents/<agent>/artifacts one component at a time and refuses
// a component that already exists as anything but a real directory.
function ensureArtifactsDirectory(runDir, agent) {
  let current = runDir;
  for (const component of ["agents", agent, "artifacts"]) {
    current = path.join(current, component);
    try {
      fs.mkdirSync(current, { mode: 0o700 });
    } catch (error) {
      if (!error || error.code !== "EEXIST") throw error;
    }
    const stat = fs.lstatSync(current);
    if (stat.isSymbolicLink() || !stat.isDirectory()) throw new Error(`${current} is not a real directory`);
  }
  return current;
}

function sandboxEnvironment(options) {
  return { PATH: SANDBOX_PATH, HOME: "/scratch/home", TMPDIR: "/scratch/tmp", LANG: "C.UTF-8", ...options.environment };
}

function limitedCommand(options, memoryByRlimit) {
  const prlimit = ["/usr/bin/prlimit", `--cpu=${options.timeout}`, `--fsize=${options.fsize * MIB}`, "--core=0", "--nofile=4096"];
  if (memoryByRlimit) prlimit.push(`--data=${options.memory * MIB}`);
  return [...prlimit, "--", ...options.command];
}

function buildBwrap(options, capabilities) {
  const environment = sandboxEnvironment(options);
  const args = [
    "--unshare-all", "--die-with-parent", "--new-session",
    "--ro-bind", "/usr", "/usr", ...systemLinks(),
  ];
  for (const entry of ETC_READ_ONLY) args.push("--ro-bind-try", entry, entry);
  args.push(
    "--proc", "/proc", "--dev", "/dev",
    "--size", String(options.scratchSize * MIB), "--tmpfs", "/scratch",
    "--size", String(Math.min(options.scratchSize, 256) * MIB), "--tmpfs", "/tmp",
    "--dir", "/scratch/home", "--dir", "/scratch/tmp",
    "--ro-bind", options.target, "/target",
  );
  for (const tool of options.tools) args.push("--ro-bind", tool, tool);
  for (const input of options.inputs) args.push("--ro-bind", input, `/input/${path.basename(input)}`);
  args.push("--clearenv");
  for (const [name, value] of Object.entries(environment)) args.push("--setenv", name, value);
  args.push("--chdir", "/target", "--", ...limitedCommand(options, !capabilities.cgroup_limits));

  const controls = {
    network: "none (private namespace, loopback only)",
    environment: "cleared, allowlist only",
    filesystem: "/usr and target read-only; host home and other mounts not visible",
    writes: "in-memory /scratch and /tmp only",
    wall_clock_seconds: options.timeout,
    cpu_seconds: options.timeout,
    file_size_mib: options.fsize,
    scratch_mib: options.scratchSize,
  };
  if (capabilities.cgroup_limits) {
    controls.memory = `cgroup ${options.memory} MiB, no swap`;
    controls.processes = `cgroup ${options.pids}`;
    return {
      file: capabilities.paths.systemd_run,
      args: [
        "--user", "--scope", "--quiet", "--collect",
        "-p", `MemoryMax=${options.memory}M`, "-p", "MemorySwapMax=0", "-p", `TasksMax=${options.pids}`,
        "--", capabilities.paths.bwrap, ...args,
      ],
      controls,
      environment,
    };
  }
  controls.memory = `per-process data limit ${options.memory} MiB (no cgroup scope on this host)`;
  controls.processes = "not limited (no cgroup scope on this host)";
  return { file: capabilities.paths.bwrap, args, controls, environment };
}

function buildContainer(options, engineName, capabilities, containerName) {
  if (!options.image) throw new UsageError(`--backend ${engineName} needs --image <local-image> that already holds the toolchain`);
  const environment = sandboxEnvironment(options);
  const tmpfs = (dest, sizeMib) => `${dest}:rw,exec,mode=1777,size=${sizeMib * MIB}`;
  const args = [
    "run", "--rm", "--name", containerName, "--pull=never",
    "--network=none", "--read-only", "--cap-drop=ALL",
    "--security-opt", "no-new-privileges", "--security-opt", "label=disable",
    "--pids-limit", String(options.pids),
    "--memory", `${options.memory}m`, "--memory-swap", `${options.memory}m`,
    "--ulimit", `fsize=${options.fsize * MIB}:${options.fsize * MIB}`, "--ulimit", "core=0:0",
    "--ulimit", `cpu=${options.timeout}:${options.timeout}`,
    "--tmpfs", tmpfs("/scratch", options.scratchSize), "--tmpfs", tmpfs("/tmp", Math.min(options.scratchSize, 256)),
    "--volume", `${options.target}:/target:ro`,
    "--workdir", "/target", "--interactive",
  ];
  for (const tool of options.tools) args.push("--volume", `${tool}:${tool}:ro`);
  for (const input of options.inputs) args.push("--volume", `${input}:/input/${path.basename(input)}:ro`);
  for (const [name, value] of Object.entries(environment)) args.push("--env", `${name}=${value}`);
  args.push(options.image, ...options.command);
  return {
    file: capabilities.paths[engineName],
    args,
    environment,
    controls: {
      network: "none",
      environment: "image defaults plus allowlist",
      filesystem: "image read-only, target read-only; host home not mounted",
      writes: "in-memory /scratch and /tmp only",
      wall_clock_seconds: options.timeout,
      cpu_seconds: options.timeout,
      file_size_mib: options.fsize,
      scratch_mib: options.scratchSize,
      memory: `container ${options.memory} MiB, no swap`,
      processes: `container ${options.pids}`,
      image: options.image,
    },
  };
}

function capture(stream, state) {
  stream.on("data", (chunk) => {
    state.total += chunk.length;
    state.hash.update(chunk);
    const room = OUTPUT_CAP_BYTES - state.kept;
    if (room > 0) {
      const slice = chunk.length > room ? chunk.subarray(0, room) : chunk;
      state.chunks.push(slice);
      state.kept += slice.length;
    }
  });
}

function newCapture() {
  return { chunks: [], kept: 0, total: 0, hash: crypto.createHash("sha256") };
}

function finishCapture(state) {
  return {
    text: Buffer.concat(state.chunks, state.kept).toString("utf8"),
    bytes: state.total,
    truncated: state.total > state.kept,
    sha256: state.hash.digest("hex"),
  };
}

function runCheck(options, capabilities) {
  const backend = options.backend === "auto" ? capabilities.preferred : options.backend;
  if (!backend || !capabilities.backends.includes(backend)) {
    const wanted = options.backend === "auto" ? "a sandbox backend" : options.backend;
    console.error(`No sandbox: ${wanted} is not available on this host. Do not run target code; use execution.basis "source" or needs_validation.`);
    return Promise.resolve(3);
  }

  const artifactsDir = ensureArtifactsDirectory(options.runDir, options.agent);
  fs.mkdirSync(path.join(options.runDir, "agents", options.agent, "scratch"), { recursive: true, mode: 0o700 });
  const evidencePath = path.join(artifactsDir, `${options.name}.json`);
  if (fs.existsSync(evidencePath)) {
    console.error(`Evidence ${options.name}.json already exists for agent ${options.agent}; choose a new --name. Evidence is never overwritten.`);
    return Promise.resolve(2);
  }

  const containerName = `filin-${crypto.randomBytes(6).toString("hex")}`;
  const plan = backend === "bwrap"
    ? buildBwrap(options, capabilities)
    : buildContainer(options, backend, capabilities, containerName);

  return new Promise((resolve) => {
    const startedAt = new Date();
    const stdinSource = options.stdin === undefined ? "ignore" : fs.openSync(options.stdin, "r");
    // The parent environment is not passed through: the launcher gets only what
    // it needs to find the user session, and the sandbox clears even that.
    const launcherEnvironment = {};
    for (const name of ["PATH", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "HOME", "CONTAINER_HOST", "DOCKER_HOST"]) {
      if (process.env[name] !== undefined) launcherEnvironment[name] = process.env[name];
    }
    const child = spawn(plan.file, plan.args, {
      stdio: [stdinSource, "pipe", "pipe"],
      env: launcherEnvironment,
      detached: true,
    });
    const stdout = newCapture();
    const stderr = newCapture();
    capture(child.stdout, stdout);
    capture(child.stderr, stderr);

    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      if (backend !== "bwrap") spawnSync(plan.file, ["kill", containerName], { stdio: "ignore", timeout: 10000 });
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
        // Already gone.
      }
    }, options.timeout * 1000 + 2000);

    let spawnError = null;
    child.on("error", (error) => { spawnError = error; });
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      if (typeof stdinSource === "number") fs.closeSync(stdinSource);
      const out = finishCapture(stdout);
      const err = finishCapture(stderr);
      const evidence = {
        schema: EVIDENCE_SCHEMA,
        agent_id: options.agent,
        name: options.name,
        backend,
        command: options.command,
        working_directory: "/target",
        environment: plan.environment,
        tools: options.tools,
        inputs: options.inputs.map((input) => ({ name: path.basename(input), sha256: crypto.createHash("sha256").update(fs.readFileSync(input)).digest("hex") })),
        stdin: options.stdin === undefined ? null : path.basename(options.stdin),
        controls: plan.controls,
        started_at: startedAt.toISOString(),
        duration_ms: Date.now() - startedAt.getTime(),
        exit_code: code,
        signal,
        timed_out: timedOut,
        launch_error: spawnError ? String(spawnError.message) : null,
        stdout: out.text,
        stdout_bytes: out.bytes,
        stdout_truncated: out.truncated,
        stdout_sha256: out.sha256,
        stderr: err.text,
        stderr_bytes: err.bytes,
        stderr_truncated: err.truncated,
        stderr_sha256: err.sha256,
      };
      try {
        fs.writeFileSync(evidencePath, `${JSON.stringify(evidence, null, 2)}\n`, { flag: "wx", mode: 0o600 });
      } catch (error) {
        console.error(`Could not write evidence: ${error.message}`);
        resolve(1);
        return;
      }
      const relative = path.posix.join("agents", options.agent, "artifacts", `${options.name}.json`);
      const status = timedOut ? `killed after ${options.timeout}s` : signal ? `killed by ${signal}` : `exited with code ${code}`;
      console.log(`sandboxed command ${status}; evidence: ${relative}`);
      // Echo what was captured so the caller does not have to open the evidence file.
      const echo = (label, captured) => {
        if (captured.text === "") return;
        const shown = captured.text.length > ECHO_CHARACTERS ? `${captured.text.slice(0, ECHO_CHARACTERS)}\n[... ${label} continues in the evidence file]` : captured.text;
        console.log(`--- ${label} ---\n${shown.replace(/\n$/, "")}`);
      };
      echo("stdout", out);
      echo("stderr", err);
      if (code !== 0 && !timedOut && evidence.duration_ms < 1000) {
        console.log("note: the process ended within its first second. If this is a runtime dying under a limit (for example a file-size or memory cap below what the runtime needs to start), raise that one limit and re-run before concluding anything about the target.");
      }
      resolve(spawnError ? 1 : 0);
    });
  });
}

async function main(argv) {
  let options;
  try {
    options = parseArguments(argv);
    if (options.help || argv.length === 0) {
      console.log(USAGE);
      return 0;
    }
    if (options.probe) {
      const capabilities = probe();
      if (options.json) console.log(JSON.stringify(capabilities, null, 2));
      else console.log(`sandbox: ${capabilities.available ? capabilities.preferred : "unavailable"}\n${capabilities.note}`);
      return capabilities.available ? 0 : 3;
    }
    validateOptions(options);
  } catch (error) {
    if (error instanceof UsageError) {
      console.error(`${error.message}\nRun sandbox-run.cjs --help for usage.`);
      return 2;
    }
    throw error;
  }
  return runCheck(options, probe());
}

module.exports = { EVIDENCE_SCHEMA, parseArguments, probe, validateOptions, validateTool, main };

if (require.main === module) {
  main(process.argv.slice(2)).then((code) => process.exit(code), (error) => {
    console.error(`sandbox-run failed: ${error.message}`);
    process.exit(1);
  });
}

#!/usr/bin/env node

/**
 * Converts findings.json to SARIF 2.1.0 so audit results plug into GitHub code
 * scanning, VS Code SARIF viewers, DefectDojo, and other SARIF consumers.
 * Usage: node findings-to-sarif.cjs <path-to-findings.json> [output.sarif]
 *        (writes to stdout when no output path is given)
 *
 * Mapping:
 * - Only confirmed findings become results. needs_validation and rejected
 *   records are counted in run.properties, not reported as results.
 * - The trace maps to a codeFlow. The sink step is the primary location.
 * - overall_severity maps to the result level and to the rule's
 *   security-severity. Code scanning reads security-severity from the rule, so
 *   each finding gets its own rule, and the rule ID is the finding's fingerprint.
 * - The finding's fingerprint field is the result's partialFingerprint, so an
 *   alert keeps its identity across runs.
 * - Each step's quote becomes the region snippet. CWE identifiers become rule
 *   tags in the external/cwe/cwe-<n> form that code scanning understands.
 * - execution.basis is exported as properties.evidence_basis, so a consumer can
 *   tell a locally reproduced result from one confirmed from source alone.
 *
 * The input is validated against report-schema.json first; invalid findings
 * are refused. Zero dependencies. Exits 0 on success, 1 on failure.
 */

const fs = require("fs");
const path = require("path");
const { validateDocument } = require("./validate-findings.cjs");

const LEVEL_BY_SEVERITY = new Map([
  ["critical", "error"],
  ["high", "error"],
  ["medium", "warning"],
  ["low", "note"],
  ["informational", "note"],
]);

// Code scanning buckets: critical >= 9.0, high >= 7.0, medium >= 4.0, low > 0.0.
const SECURITY_SEVERITY_SCORE = new Map([
  ["critical", "9.5"],
  ["high", "7.5"],
  ["medium", "5.0"],
  ["low", "2.5"],
  ["informational", "0.0"],
]);

function slugify(title) {
  const slug = String(title || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
  return slug || "finding";
}

function toLocation(step) {
  const region = { startLine: step.line };
  if (typeof step.quote === "string" && step.quote.length > 0) region.snippet = { text: step.quote };
  return {
    physicalLocation: {
      artifactLocation: { uri: step.file, uriBaseId: "SRCROOT" },
      region,
    },
    logicalLocations: [{ name: step.scope, kind: "function" }],
    message: { text: `${step.kind}: ${step.description}` },
  };
}

function sinkOf(trace) {
  for (let i = trace.length - 1; i >= 0; i--) {
    if (trace[i] && trace[i].kind === "sink") return trace[i];
  }
  return trace.length > 0 ? trace[trace.length - 1] : null;
}

function cweTags(finding) {
  const identifiers = Array.isArray(finding.cwe) ? finding.cwe : [];
  return identifiers
    .filter((id) => typeof id === "string" && /^CWE-[1-9][0-9]{0,4}$/.test(id))
    .map((id) => `external/cwe/${id.toLowerCase()}`);
}

function toSarif(findings, { automationId = "filin/findings.json" } = {}) {
  const rules = [];
  const ruleIndexById = new Map();
  const results = [];
  const counts = { needsValidation: 0, rejected: 0, skipped: 0 };

  // One rule per (title, severity): the rule carries security-severity, so
  // findings that differ in either must not share it.
  // One rule per finding, identified by its fingerprint: the ID survives a reworded
  // title or a changed severity, so an alert keeps its identity across runs.
  function ruleIndexFor(f, overall) {
    const id = String(f.fingerprint);
    if (ruleIndexById.has(id)) return ruleIndexById.get(id);
    ruleIndexById.set(id, rules.length);
    rules.push({
      id,
      name: slugify(f.title),
      shortDescription: { text: f.title || id },
      fullDescription: { text: f.intended_behavior || f.title || id },
      help: { text: (f.remediation && f.remediation.strategy) || "See finding description." },
      properties: { "security-severity": SECURITY_SEVERITY_SCORE.get(overall), tags: ["security", ...cweTags(f)] },
    });
    return rules.length - 1;
  }

  for (const f of findings) {
    const verdict = f && typeof f === "object" ? f.verdict : undefined;
    if (verdict === "needs_validation") {
      counts.needsValidation++;
      continue;
    }
    if (verdict === "rejected") {
      counts.rejected++;
      continue;
    }
    if (verdict !== "confirmed") {
      counts.skipped++;
      continue;
    }

    const stated = f.severity && f.severity.overall_severity;
    const overall = SECURITY_SEVERITY_SCORE.has(stated) ? stated : "medium";
    const ruleIndex = ruleIndexFor(f, overall);
    const trace = Array.isArray(f.trace) ? f.trace : [];
    const sink = sinkOf(trace);

    const result = {
      ruleId: rules[ruleIndex].id,
      ruleIndex,
      level: LEVEL_BY_SEVERITY.get(overall),
      message: { text: `${f.description}\n\nRoot cause: ${f.root_cause}` },
      partialFingerprints: { "findingFingerprint/v1": String(f.fingerprint) },
      properties: {
        verdict: f.verdict,
        evidence_basis: f.execution && f.execution.basis,
        fingerprint: f.fingerprint,
        cwe: f.cwe,
        cvss: f.cvss,
        references: f.references,
        root_cause: f.root_cause,
        intended_behavior: f.intended_behavior,
        evidence: f.evidence,
        conditions: f.conditions,
        execution: f.execution,
        remediation: f.remediation,
        severity: f.severity,
        confidence: f.confidence,
      },
    };
    if (sink) result.locations = [toLocation(sink)];
    if (trace.length >= 2) {
      result.codeFlows = [{ threadFlows: [{ locations: trace.map((step) => ({ location: toLocation(step) })) }] }];
    }
    results.push(result);
  }

  const sarif = {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "filin",
            rules,
          },
        },
        automationDetails: { id: automationId },
        originalUriBaseIds: {
          SRCROOT: { description: { text: "Root of the audited repository." } },
        },
        columnKind: "utf16CodeUnits",
        results,
        properties: {
          confirmedFindings: results.length,
          needsValidationFindings: counts.needsValidation,
          rejectedFindings: counts.rejected,
        },
      },
    ],
  };
  return { sarif, skipped: counts.skipped };
}

function run(inputPath, outputPath) {
  if (!inputPath) {
    console.error("Usage: node findings-to-sarif.cjs <path-to-findings.json> [output.sarif]");
    return 1;
  }
  let findings;
  try {
    findings = JSON.parse(fs.readFileSync(inputPath, "utf8"));
  } catch (e) {
    console.error("Failed to parse JSON:", e.message);
    return 1;
  }
  if (!Array.isArray(findings)) {
    console.error("findings.json must be an array");
    return 1;
  }
  let schema;
  try {
    schema = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "assets", "report-schema.json"), "utf8"));
  } catch (e) {
    console.error("Failed to load report schema:", e.message);
    return 1;
  }
  const errors = validateDocument(findings, schema);
  if (errors.length > 0) {
    for (const message of errors.slice(0, 20)) console.error("ERROR:", message);
    console.error(`Refusing to convert: ${errors.length} validation error(s). Run validate-findings.cjs and fix them first.`);
    return 1;
  }

  const { sarif, skipped } = toSarif(findings, { automationId: `filin/${path.basename(inputPath)}` });
  const json = JSON.stringify(sarif, null, 2) + "\n";
  const { confirmedFindings, needsValidationFindings, rejectedFindings } = sarif.runs[0].properties;
  if (outputPath) {
    fs.writeFileSync(outputPath, json);
    console.log(
      `Wrote ${confirmedFindings} result(s) to ${outputPath} ` +
        `(${needsValidationFindings} needs_validation and ${rejectedFindings} rejected record(s) not reported as results)`,
    );
  } else {
    process.stdout.write(json);
  }
  if (skipped > 0) {
    console.error(`WARNING: ${skipped} entr(y/ies) had no recognized verdict and were skipped`);
  }
  return 0;
}

module.exports = { slugify, toSarif };

if (require.main === module) process.exit(run(process.argv[2], process.argv[3]));

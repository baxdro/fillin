#!/usr/bin/env node

/**
 * Prints the short hash a record uses in place of a secret's value, without
 * ever printing the value.
 *
 * Usage: node secret-hash.cjs <file> <line> <regex-with-one-capture-group>
 *
 * The capture group must match exactly the secret on that line, for example:
 *   node secret-hash.cjs /abs/target/app/config.py 6 'SIGNING_KEY = "([^"]+)"'
 * Output: sha256:<first 12 hex digits>, or a note that the value is shorter
 * than 16 characters and gets no hash. Exit status 1 when nothing matched.
 */

const fs = require("node:fs");
const crypto = require("node:crypto");

function main(argv) {
  if (argv.length !== 3 || argv.includes("--help")) {
    console.log("Usage: node secret-hash.cjs <file> <line> <regex-with-one-capture-group>\nPrints sha256:<12 hex digits> for the captured value on that line. The value itself is never printed.");
    return argv.includes("--help") ? 0 : 2;
  }
  const [file, lineArgument, pattern] = argv;
  const lineNumber = Number(lineArgument);
  let line;
  let expression;
  try {
    line = fs.readFileSync(file, "utf8").split("\n")[lineNumber - 1];
    expression = new RegExp(pattern);
  } catch (error) {
    console.error(`Could not read the file or the pattern: ${error.code || "invalid regular expression"}`);
    return 1;
  }
  const match = typeof line === "string" ? expression.exec(line) : null;
  if (!match || typeof match[1] !== "string") {
    console.error("The pattern did not capture a value on that line. Nothing is printed.");
    return 1;
  }
  if (match[1].length < 16) {
    console.log("value is shorter than 16 characters: record no hash");
    return 0;
  }
  console.log(`sha256:${crypto.createHash("sha256").update(match[1], "utf8").digest("hex").slice(0, 12)}`);
  return 0;
}

if (require.main === module) process.exit(main(process.argv.slice(2)));

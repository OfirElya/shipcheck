#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { formatHtml, formatMarkdown, formatTerminal } from "./reporters.js";
import { scanDirectory, SHIPCHECK_VERSION } from "./scanner.js";
import type { Severity } from "./types.js";

type OutputFormat = "terminal" | "json" | "markdown" | "html";

interface CliArgs {
  targetDir: string;
  format: OutputFormat;
  outFile?: string;
  failOn?: Severity;
  help: boolean;
  version: boolean;
}

function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    targetDir: ".",
    format: "terminal",
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (token === "-h" || token === "--help") {
      args.help = true;
    } else if (token === "-v" || token === "--version") {
      args.version = true;
    } else if (token === "--format" || token === "-f") {
      const next = argv[++i];
      if (next === "terminal" || next === "json" || next === "markdown" || next === "html") {
        args.format = next;
      } else {
        throw new Error(`Invalid --format value: ${next ?? "(missing)"}`);
      }
    } else if (token === "--out" || token === "-o") {
      const next = argv[++i];
      if (!next) throw new Error("Missing path after --out");
      args.outFile = next;
    } else if (token === "--fail-on") {
      const next = argv[++i];
      if (next === "critical" || next === "high" || next === "medium") {
        args.failOn = next;
      } else {
        throw new Error(`Invalid --fail-on value: ${next ?? "(missing)"}`);
      }
    } else if (!token.startsWith("-")) {
      args.targetDir = token;
    } else {
      throw new Error(`Unknown flag: ${token}`);
    }
  }

  return args;
}

function shouldFail(
  summary: { critical: number; high: number; medium: number },
  threshold?: Severity,
): boolean {
  if (!threshold) return false;
  if (threshold === "critical") return summary.critical > 0;
  if (threshold === "high") return summary.critical > 0 || summary.high > 0;
  return summary.critical > 0 || summary.high > 0 || summary.medium > 0;
}

function printHelp(): void {
  console.log(`shipcheck v${SHIPCHECK_VERSION} — Pre-flight security & launch scanner for AI-built apps

Usage:
  shipcheck [dir] [options]

Options:
  -f, --format <type>       Output format: terminal | json | markdown | html (default: terminal)
  -o, --out <file>          Write report output to a file
  --fail-on <severity>      Exit with code 1 if issues at/above severity exist: critical | high | medium
  -v, --version             Print version
  -h, --help                Show help
`);
}

function main(): void {
  try {
    const args = parseArgs(process.argv.slice(2));
    if (args.help) {
      printHelp();
      process.exit(0);
    }
    if (args.version) {
      console.log(SHIPCHECK_VERSION);
      process.exit(0);
    }

    const report = scanDirectory(args.targetDir);
    let rendered: string;
    if (args.format === "json") {
      rendered = JSON.stringify(report, null, 2);
    } else if (args.format === "markdown") {
      rendered = formatMarkdown(report);
    } else if (args.format === "html") {
      rendered = formatHtml(report);
    } else {
      rendered = formatTerminal(report, !args.outFile && Boolean(process.stdout.isTTY));
    }

    if (args.outFile) {
      const outPath = path.resolve(args.outFile);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, rendered, "utf8");
      console.log(
        `ShipCheck report saved to ${outPath} (Score: ${report.score}/100, Grade ${report.grade}, ${report.summary.total} issue(s))`,
      );
    } else {
      console.log(rendered);
    }

    if (shouldFail(report.summary, args.failOn)) {
      process.exit(1);
    }
  } catch (err) {
    console.error(`shipcheck error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(2);
  }
}

main();

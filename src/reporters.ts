import type { Finding, ScanReport, Severity } from "./types.js";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  yellow: "\x1b[33m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  magenta: "\x1b[35m",
};

function severityColor(sev: Severity): string {
  if (sev === "critical") return ANSI.red;
  if (sev === "high") return ANSI.yellow;
  return ANSI.cyan;
}

function escapeHtml(text: string): string {
  return text
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function formatTerminal(report: ScanReport, color = process.stdout.isTTY ?? true): string {
  const c = (code: string, str: string) => (color ? `${code}${str}${ANSI.reset}` : str);
  const gradeColor =
    report.score >= 85 ? ANSI.green : report.score >= 55 ? ANSI.yellow : ANSI.red;

  const lines: string[] = [];
  lines.push("");
  lines.push(c(ANSI.bold, `ShipCheck v${report.version} — Pre-Flight Production Audit`));
  lines.push(c(ANSI.dim, `Target: ${report.scannedDir} (${report.scannedFiles} files scanned)`));
  lines.push(
    `Score:  ${c(ANSI.bold + gradeColor, `${report.score}/100 (Grade ${report.grade})`)}  ` +
      `[Critical: ${report.summary.critical} | High: ${report.summary.high} | Medium: ${report.summary.medium}]`,
  );
  lines.push("");

  if (report.findings.length === 0) {
    lines.push(c(ANSI.green + ANSI.bold, "PASS — No pre-flight blockers detected. Ready to ship!"));
    lines.push("");
    return lines.join("\n");
  }

  for (const f of report.findings) {
    const tag = c(ANSI.bold + severityColor(f.severity), `[${f.severity.toUpperCase()}]`);
    lines.push(`${tag} ${c(ANSI.bold, `${f.ruleId}: ${f.title}`)}`);
    lines.push(`  Location: ${c(ANSI.cyan, `${f.file}:${f.line}`)}`);
    lines.push(`  Snippet:  ${c(ANSI.dim, f.snippet)}`);
    lines.push(`  Why:      ${f.whyItMatters}`);
    lines.push(`  Fix:      ${c(ANSI.green, f.fix)}`);
    lines.push("");
  }

  return lines.join("\n");
}

export function formatMarkdown(report: ScanReport): string {
  const lines: string[] = [];
  lines.push(`# ShipCheck Pre-Flight Report — Score: ${report.score}/100 (Grade ${report.grade})`);
  lines.push("");
  lines.push(
    `- **Scanned files:** ${report.scannedFiles}`,
    `- **Critical:** ${report.summary.critical} | **High:** ${report.summary.high} | **Medium:** ${report.summary.medium}`,
    `- **Timestamp:** ${report.scannedAt}`,
    "",
  );

  if (report.findings.length === 0) {
    lines.push("No pre-flight blockers detected. Ready to ship.");
    return lines.join("\n");
  }

  lines.push("| Severity | Rule | Location | Issue |");
  lines.push("| :--- | :--- | :--- | :--- |");
  for (const f of report.findings) {
    lines.push(
      `| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${f.file}:${f.line}\` | ${f.title} |`,
    );
  }
  lines.push("");
  lines.push("## Recommended Fixes");
  lines.push("");
  for (const f of report.findings) {
    lines.push(`### [${f.severity.toUpperCase()}] ${f.ruleId} — ${f.title}`);
    lines.push(`- **File:** \`${f.file}:${f.line}\``);
    lines.push(`- **Observed:** \`${f.snippet.replaceAll("`", "'")}\``);
    lines.push(`- **Why it matters:** ${f.whyItMatters}`);
    lines.push(`- **Fix:** ${f.fix}`);
    lines.push("");
  }

  return lines.join("\n");
}

function renderFindingCard(f: Finding): string {
  return `
    <article class="card sev-${f.severity}" data-severity="${f.severity}">
      <div class="card-head">
        <span class="badge badge-${f.severity}">${f.severity.toUpperCase()}</span>
        <span class="rule-id">${escapeHtml(f.ruleId)}</span>
        <h3>${escapeHtml(f.title)}</h3>
      </div>
      <div class="meta">${escapeHtml(f.file)}:${f.line} &middot; ${escapeHtml(f.category)}</div>
      <pre class="snippet"><code>${escapeHtml(f.snippet)}</code></pre>
      <p class="why"><strong>Why it matters:</strong> ${escapeHtml(f.whyItMatters)}</p>
      <div class="fix"><strong>Fix:</strong> ${escapeHtml(f.fix)}</div>
    </article>`;
}

export function formatHtml(report: ScanReport): string {
  const scoreClass =
    report.score >= 85 ? "score-good" : report.score >= 55 ? "score-warn" : "score-bad";

  const bodyCards =
    report.findings.length === 0
      ? `<div class="pass-box">No pre-flight blockers detected across ${report.scannedFiles} scanned files. Ready to ship!</div>`
      : report.findings.map(renderFindingCard).join("\n");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>ShipCheck Audit Report — ${report.score}/100 (Grade ${report.grade})</title>
  <style>
    :root {
      --bg: #0b0f19; --surface: #121826; --border: #232c40;
      --text: #e5e7eb; --muted: #9ca3af;
      --red: #f87171; --amber: #fbbf24; --cyan: #38bdf8; --green: #34d399;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0; padding: 32px 20px; background: var(--bg); color: var(--text);
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      line-height: 1.5;
    }
    .wrap { max-width: 920px; margin: 0 auto; }
    header {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 16px; padding: 24px; background: var(--surface); border: 1px solid var(--border);
      border-radius: 14px; margin-bottom: 24px;
    }
    h1 { margin: 0 0 6px; font-size: 22px; letter-spacing: -0.02em; }
    .sub { color: var(--muted); font-size: 13px; }
    .score-pill {
      padding: 12px 20px; border-radius: 12px; font-weight: 700; font-size: 22px;
      border: 1px solid var(--border); text-align: center; min-width: 150px;
    }
    .score-good { color: var(--green); border-color: rgba(52,211,153,.35); background: rgba(52,211,153,.08); }
    .score-warn { color: var(--amber); border-color: rgba(251,191,36,.35); background: rgba(251,191,36,.08); }
    .score-bad { color: var(--red); border-color: rgba(248,113,113,.35); background: rgba(248,113,113,.08); }
    .stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
    .stat {
      background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
      padding: 14px 16px;
    }
    .stat .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; }
    .stat .val { font-size: 24px; font-weight: 700; margin-top: 4px; }
    .card {
      background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--border);
      border-radius: 12px; padding: 18px 20px; margin-bottom: 14px;
    }
    .sev-critical { border-left-color: var(--red); }
    .sev-high { border-left-color: var(--amber); }
    .sev-medium { border-left-color: var(--cyan); }
    .card-head { display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }
    .card-head h3 { margin: 0; font-size: 16px; }
    .badge {
      font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 999px; letter-spacing: .04em;
    }
    .badge-critical { background: rgba(248,113,113,.15); color: var(--red); }
    .badge-high { background: rgba(251,191,36,.15); color: var(--amber); }
    .badge-medium { background: rgba(56,189,248,.15); color: var(--cyan); }
    .rule-id { font-family: ui-monospace, monospace; font-size: 12px; color: var(--muted); }
    .meta { margin-top: 8px; font-family: ui-monospace, monospace; font-size: 12px; color: var(--cyan); }
    .snippet {
      background: #070a12; border: 1px solid var(--border); border-radius: 8px;
      padding: 10px 12px; overflow-x: auto; font-size: 12px; margin: 12px 0;
    }
    .why { margin: 8px 0; font-size: 14px; color: #d1d5db; }
    .fix {
      margin-top: 10px; padding: 10px 12px; border-radius: 8px; font-size: 14px;
      background: rgba(52,211,153,.08); border: 1px solid rgba(52,211,153,.25); color: #d1fae5;
    }
    .pass-box {
      padding: 28px; border-radius: 12px; text-align: center; font-weight: 600;
      background: rgba(52,211,153,.1); border: 1px solid rgba(52,211,153,.35); color: var(--green);
    }
    footer {
      margin-top: 28px; padding: 18px 20px; border-radius: 12px;
      background: var(--surface); border: 1px solid var(--border);
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 12px; font-size: 13px; color: var(--muted);
    }
    @media (max-width: 640px) { .stats { grid-template-columns: repeat(2, 1fr); } }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>ShipCheck Pre-Flight Audit</h1>
        <div class="sub">Generated ${escapeHtml(report.scannedAt)} &middot; ${report.scannedFiles} files scanned</div>
      </div>
      <div class="score-pill ${scoreClass}">${report.score}/100 &middot; ${report.grade}</div>
    </header>
    <section class="stats">
      <div class="stat"><div class="label">Critical</div><div class="val" style="color:var(--red)">${report.summary.critical}</div></div>
      <div class="stat"><div class="label">High</div><div class="val" style="color:var(--amber)">${report.summary.high}</div></div>
      <div class="stat"><div class="label">Medium</div><div class="val" style="color:var(--cyan)">${report.summary.medium}</div></div>
      <div class="stat"><div class="label">Total Issues</div><div class="val">${report.summary.total}</div></div>
    </section>
    <main>${bodyCards}</main>
    <footer>
      <span>Generated by <strong>ShipCheck v${escapeHtml(report.version)}</strong> — Pre-flight scanner for AI-built apps (<a href="https://shipcheck-audit.cloud.run" style="color:var(--cyan);text-decoration:none">shipcheck-audit.cloud.run</a>).</span>
      <span>Want these fixed &amp; shipped asynchronously? Share this report to get a fixed-price turnaround.</span>
    </footer>
  </div>
</body>
</html>`;
}

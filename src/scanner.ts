import fs from "node:fs";
import path from "node:path";
import type { Finding, ScanOptions, ScanReport } from "./types.js";

export const SHIPCHECK_VERSION = "1.1.0";

const DEFAULT_IGNORE_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".vercel",
  "coverage",
  ".turbo",
  "out",
  "vendor",
  "__pycache__",
  ".venv",
]);

const SCANNABLE_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
  ".sql",
  ".rules",
  ".json",
  ".yaml",
  ".yml",
  ".toml",
  ".env",
  ".py",
  ".html",
]);

const PLACEHOLDER_REGEX =
  /(your[-_]?|example|replace[-_]?with|placeholder|dummy|changeme|xxx+|000000|fake[-_]?|sample[-_]?|test_placeholder)/i;

const SECRET_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "Stripe Secret Key", regex: /\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b/ },
  { label: "OpenAI API Key", regex: /\bsk-(?:proj-)?[0-9a-zA-Z_-]{24,}\b/ },
  { label: "Anthropic API Key", regex: /\bsk-ant-[0-9a-zA-Z_-]{20,}\b/ },
  { label: "AWS Access Key ID", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "GitHub Personal Access Token", regex: /\bgh[pousr]_[0-9a-zA-Z]{24,}\b/ },
  { label: "Slack Bot/User Token", regex: /\bxox[baprs]-[0-9a-zA-Z-]{16,}\b/ },
  {
    label: "Private Cryptographic Key",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
  },
];

function isEnvFile(basename: string): boolean {
  return basename === ".env" || basename.startsWith(".env.");
}

function isEnvTemplate(basename: string): boolean {
  return /\.(example|sample|template|dist)$/i.test(basename);
}

function isCodeFile(ext: string): boolean {
  return [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"].includes(ext);
}

function isTestFile(relPath: string): boolean {
  return /(^|\/)(__tests__|tests?|spec|mocks?)(\/|$)|\.(test|spec)\.[a-z]+$/i.test(relPath);
}

function isLikelyClientFile(relPath: string, content: string): boolean {
  if (
    /(^|\/)(api|server|actions|supabase\/functions|scripts|cli)(\/|$)/i.test(relPath) ||
    /(^|\/)(route|middleware)\.(?:ts|js|mjs|cjs)$/i.test(relPath)
  ) {
    return false;
  }
  const head = content.slice(0, 240);
  if (/^\s*(?:\/\*[\s\S]*?\*\/\s*|\/\/[^\n]*\n\s*)*["']use client["']/.test(head)) {
    return true;
  }
  return (
    /(^|\/)(components|hooks|contexts?|client|views|screens)(\/|$)/i.test(relPath) ||
    /\.(tsx|jsx)$/i.test(relPath)
  );
}

function hasSupabaseVerifyJwtDisabled(
  fileContents: Map<string, string>,
  configRelPath: string,
  fnName: string,
): boolean {
  const toml = fileContents.get(configRelPath);
  if (!toml) return false;
  const escaped = fnName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const sectionRegex = new RegExp(
    `\\[functions\\.(?:"${escaped}"|'${escaped}'|${escaped})\\]([\\s\\S]*?)(?=\\n\\s*\\[|$)`,
    "i",
  );
  const match = toml.match(sectionRegex);
  if (!match) return false;
  return /^\s*verify_jwt\s*=\s*false\b/m.test(match[1]);
}

function redactSecret(line: string, match: string): string {
  const safePrefix = match.slice(0, Math.min(8, match.length));
  return line.replace(match, `${safePrefix}...[REDACTED]`).trim().slice(0, 140);
}

function lineNumberAt(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) {
      line += 1;
    }
  }
  return line;
}

function walkFiles(
  rootDir: string,
  ignoreDirs: Set<string>,
  maxFileBytes: number,
): Array<{ absPath: string; relPath: string }> {
  const results: Array<{ absPath: string; relPath: string }> = [];

  function visit(currentDir: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      const absPath = path.join(currentDir, entry.name);
      const relPath = path.relative(rootDir, absPath).replaceAll("\\", "/");

      if (entry.isDirectory()) {
        if (!ignoreDirs.has(entry.name)) {
          visit(absPath);
        }
        continue;
      }

      if (!entry.isFile()) {
        continue;
      }

      const ext = path.extname(entry.name).toLowerCase();
      const shouldInclude =
        SCANNABLE_EXTENSIONS.has(ext) ||
        isEnvFile(entry.name) ||
        entry.name === ".gitignore" ||
        entry.name === "firestore.rules";

      if (!shouldInclude) {
        continue;
      }

      try {
        const stat = fs.statSync(absPath);
        if (stat.size <= maxFileBytes) {
          results.push({ absPath, relPath });
        }
      } catch {
        // Ignore unreadable files
      }
    }
  }

  visit(rootDir);
  results.sort((a, b) => a.relPath.localeCompare(b.relPath));
  return results;
}

function computeScore(findings: Finding[]): { score: number; grade: ScanReport["grade"] } {
  let score = 100;
  for (const f of findings) {
    if (f.severity === "critical") score -= 25;
    else if (f.severity === "high") score -= 12;
    else score -= 5;
  }
  score = Math.max(0, Math.min(100, score));

  const grade: ScanReport["grade"] =
    score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";
  return { score, grade };
}

export function scanDirectory(targetDir: string, options: ScanOptions = {}): ScanReport {
  const resolvedDir = path.resolve(targetDir);
  if (!fs.existsSync(resolvedDir) || !fs.statSync(resolvedDir).isDirectory()) {
    throw new Error(`Target directory does not exist: ${resolvedDir}`);
  }

  const ignoreDirs = new Set([...DEFAULT_IGNORE_DIRS, ...(options.ignoreDirs ?? [])]);
  const maxFileBytes = options.maxFileBytes ?? 512 * 1024;
  const files = walkFiles(resolvedDir, ignoreDirs, maxFileBytes);

  const findings: Finding[] = [];
  const fileContents = new Map<string, string>();
  let allSqlContent = "";

  for (const file of files) {
    try {
      const content = fs.readFileSync(file.absPath, "utf8");
      fileContents.set(file.relPath, content);
      if (file.relPath.endsWith(".sql")) {
        allSqlContent += `\n${content}`;
      }
    } catch {
      // Skip binary/unreadable files
    }
  }

  // Check .gitignore coverage for .env
  const gitignoreContent = fileContents.get(".gitignore");
  const gitignoreProtectsEnv =
    gitignoreContent !== undefined && /^\s*\.env(\b|\*|\.)/m.test(gitignoreContent);

  if (gitignoreContent !== undefined && !gitignoreProtectsEnv) {
    findings.push({
      ruleId: "SEC-003",
      severity: "high",
      category: "secrets",
      title: ".gitignore does not ignore .env files",
      file: ".gitignore",
      line: 1,
      snippet: "(missing .env rule)",
      whyItMatters:
        "Without `.env` in `.gitignore`, API keys and database URLs can easily be committed to GitHub on the next push.",
      fix: "Add `.env` and `.env*.local` to `.gitignore` immediately.",
    });
  }

  for (const { relPath } of files) {
    const content = fileContents.get(relPath);
    if (content === undefined) continue;

    const basename = path.basename(relPath);
    const ext = path.extname(basename).toLowerCase();
    const lines = content.split(/\r?\n/);

    // SEC-003: Live .env file present in repository tree
    if (isEnvFile(basename) && !isEnvTemplate(basename)) {
      const nonEmptySecrets = lines.filter(
        (l) => l.trim().length > 0 && !l.trim().startsWith("#") && l.includes("="),
      );
      if (nonEmptySecrets.length > 0) {
        findings.push({
          ruleId: "SEC-003",
          severity: "high",
          category: "secrets",
          title: `Live environment file present (${basename})`,
          file: relPath,
          line: 1,
          snippet: `${nonEmptySecrets.length} env variable(s) defined`,
          whyItMatters:
            "Shipping or committing real `.env` files leaks credentials to anyone with repo access.",
          fix: `Ensure \`${basename}\` is gitignored, rotate any secrets if already pushed, and commit only \`.env.example\` with empty placeholders.`,
        });
      }
    }

    // SEC-001: Hardcoded secrets (skip template files)
    if (!isEnvTemplate(basename)) {
      lines.forEach((lineText, idx) => {
        if (PLACEHOLDER_REGEX.test(lineText)) return;
        for (const { label, regex } of SECRET_PATTERNS) {
          const match = lineText.match(regex);
          if (match) {
            findings.push({
              ruleId: "SEC-001",
              severity: "critical",
              category: "secrets",
              title: `Hardcoded ${label} detected`,
              file: relPath,
              line: idx + 1,
              snippet: redactSecret(lineText, match[0]),
              whyItMatters:
                "Hardcoded keys in source files get scraped by bots within minutes of pushing to GitHub, causing account compromise or massive API bills.",
              fix: "Move the secret into a server-only environment variable (`process.env.<KEY>`) and immediately rotate the exposed key.",
            });
          }
        }
      });
    }

    // SEC-002: Sensitive server secrets exposed to client bundle via public prefix
    const publicSecretRegex =
      /\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|WEBHOOK_SECRET|DATABASE_URL|ADMIN_KEY|DB_PASSWORD)[A-Z0-9_]*\b/g;
    lines.forEach((lineText, idx) => {
      const match = lineText.match(publicSecretRegex);
      if (match) {
        findings.push({
          ruleId: "SEC-002",
          severity: "critical",
          category: "secrets",
          title: `Server secret exposed to browser via ${match[0]}`,
          file: relPath,
          line: idx + 1,
          snippet: lineText.trim().slice(0, 140),
          whyItMatters:
            "Variables prefixed with `NEXT_PUBLIC_`, `VITE_`, or `REACT_APP_` are inlined into client JavaScript—anyone can inspect them in DevTools.",
          fix: `Rename \`${match[0]}\` without the public prefix and call it only from a server route or Edge Function.`,
        });
      }
    });

    // DB-001: Open Firestore security rules
    if (basename === "firestore.rules" || ext === ".rules") {
      const openWriteRegex =
        /allow\s+(?:read\s*,\s*write|write|create|update|delete)\s*:\s*if\s+true\b/g;
      let m: RegExpExecArray | null;
      while ((m = openWriteRegex.exec(content)) !== null) {
        const line = lineNumberAt(content, m.index);
        findings.push({
          ruleId: "DB-001",
          severity: "critical",
          category: "database-rules",
          title: "Unauthenticated Firestore write rule (`if true`)",
          file: relPath,
          line,
          snippet: (lines[line - 1] ?? m[0]).trim().slice(0, 140),
          whyItMatters:
            "Anyone on the internet can read, overwrite, or delete your entire Firestore database using only your public Firebase config.",
          fix: "Restrict access with `request.auth != null` and document ownership checks (`request.auth.uid == resource.data.userId`), plus field/size validation.",
        });
      }
    }

    // DB-002: Supabase / Postgres tables missing RLS or open write policies
    if (ext === ".sql") {
      const createTableRegex =
        /CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+(?:public\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?/gi;
      let tm: RegExpExecArray | null;
      while ((tm = createTableRegex.exec(content)) !== null) {
        const tableName = tm[1];
        const rlsCheck = new RegExp(
          `ALTER\\s+TABLE\\s+(?:public\\.)?"?${tableName}"?\\s+ENABLE\\s+ROW\\s+LEVEL\\s+SECURITY`,
          "i",
        );
        if (!rlsCheck.test(allSqlContent)) {
          const line = lineNumberAt(content, tm.index);
          findings.push({
            ruleId: "DB-002",
            severity: "critical",
            category: "database-rules",
            title: `SQL table \`${tableName}\` missing Row Level Security (RLS)`,
            file: relPath,
            line,
            snippet: (lines[line - 1] ?? tm[0]).trim().slice(0, 140),
            whyItMatters:
              "In Supabase, tables in the `public` schema without RLS enabled are directly readable and writable via the public anon key.",
            fix: `Add \`ALTER TABLE public.${tableName} ENABLE ROW LEVEL SECURITY;\` and explicit per-user \`CREATE POLICY\` statements.`,
          });
        }
      }

      const openPolicyRegex =
        /CREATE\s+POLICY[\s\S]{0,240}?FOR\s+(?:ALL|INSERT|UPDATE|DELETE)[\s\S]{0,180}?(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/gi;
      let pm: RegExpExecArray | null;
      while ((pm = openPolicyRegex.exec(content)) !== null) {
        const line = lineNumberAt(content, pm.index);
        findings.push({
          ruleId: "DB-002",
          severity: "critical",
          category: "database-rules",
          title: "Overly permissive SQL RLS write policy (`true`)",
          file: relPath,
          line,
          snippet: (lines[line - 1] ?? pm[0]).trim().slice(0, 140),
          whyItMatters:
            "An RLS write policy evaluating to `true` lets any caller insert, modify, or wipe rows belonging to other users.",
          fix: "Scope write policies to the authenticated owner, e.g. `USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id)`.",
        });
      }

      // DB-003: Overly broad SQL RLS policy granting access to any authenticated user without row ownership
      const policyBlockRegex = /CREATE\s+POLICY\b[\s\S]{0,400}?;/gi;
      let bm: RegExpExecArray | null;
      while ((bm = policyBlockRegex.exec(content)) !== null) {
        const block = bm[0];
        const hasAnyAuthOnly =
          /(?:USING|WITH\s+CHECK)\s*\(\s*(?:auth\.uid\(\)\s+IS\s+NOT\s+NULL|auth\.role\(\)\s*=\s*'authenticated')\s*\)/i.test(
            block,
          );
        const hasOwnershipCheck =
          /auth\.uid\(\)\s*=|=\s*auth\.uid\(\)|\bEXISTS\s*\(|\bIN\s*\(\s*SELECT\b/i.test(block);
        if (hasAnyAuthOnly && !hasOwnershipCheck) {
          const line = lineNumberAt(content, bm.index);
          findings.push({
            ruleId: "DB-003",
            severity: "high",
            category: "database-rules",
            title: "Overly broad SQL RLS policy allows any logged-in user",
            file: relPath,
            line,
            snippet: (lines[line - 1] ?? block).trim().slice(0, 140),
            whyItMatters:
              "Policies checking only `auth.uid() IS NOT NULL` or `auth.role() = 'authenticated'` let any signed-up account read or alter other users' private rows.",
            fix: "Enforce per-row ownership (e.g., `USING (auth.uid() = user_id)`) or verify organization membership via an `EXISTS (SELECT ...)` check.",
          });
        }
      }
    }

    if (!isCodeFile(ext) || isTestFile(relPath)) {
      continue;
    }

    // SEC-004: Supabase service_role key referenced in browser/client code
    if (isLikelyClientFile(relPath, content)) {
      lines.forEach((lineText, idx) => {
        if (/^\s*(?:\/\/|\*)/.test(lineText)) return;
        if (publicSecretRegex.test(lineText)) {
          publicSecretRegex.lastIndex = 0;
          return;
        }
        publicSecretRegex.lastIndex = 0;
        if (/\b(?:SUPABASE_)?SERVICE_ROLE(?:_KEY)?\b/.test(lineText)) {
          findings.push({
            ruleId: "SEC-004",
            severity: "critical",
            category: "secrets",
            title: "Supabase service_role key referenced in client/browser code",
            file: relPath,
            line: idx + 1,
            snippet: lineText.trim().slice(0, 140),
            whyItMatters:
              "The Supabase `service_role` key bypasses all Row Level Security (RLS) rules. Using it inside client components or browser code exposes full admin database access.",
            fix: "Use the public anon key with strict RLS policies in browser code, and move `service_role` queries into a server-only API route or Edge Function.",
          });
        }
      });
    }

    // WH-003: Supabase Edge Function webhook missing verify_jwt = false in supabase/config.toml
    const edgeFnMatch = relPath.match(
      /^((?:.*\/)?)supabase\/functions\/([^/]+)\/index\.(?:ts|js|mjs)$/i,
    );
    if (edgeFnMatch) {
      const prefix = edgeFnMatch[1];
      const fnName = edgeFnMatch[2];
      const looksLikeWebhook =
        /(?:webhook|stripe|paddle|lemonsqueezy|svix|resend)/i.test(fnName) ||
        /(?:constructEvent|stripe-signature|svix-signature)/i.test(content);
      if (looksLikeWebhook) {
        const configRelPath = `${prefix}supabase/config.toml`;
        if (!hasSupabaseVerifyJwtDisabled(fileContents, configRelPath, fnName)) {
          const line = 1;
          findings.push({
            ruleId: "WH-003",
            severity: "high",
            category: "webhooks",
            title: `Supabase Edge Function \`${fnName}\` missing \`verify_jwt = false\``,
            file: relPath,
            line,
            snippet: (lines[0] ?? relPath).trim().slice(0, 140),
            whyItMatters:
              "Supabase Edge Functions enforce Supabase user JWT verification by default (`401 Unauthorized`). External providers like Stripe don't send a Supabase JWT, so live webhooks silently fail before your code runs.",
            fix: `Add \`[functions.${fnName}]\` with \`verify_jwt = false\` in \`${configRelPath}\` (or deploy with \`--no-verify-jwt\`) and verify the webhook signature inside the handler.`,
          });
        }
      }
    }

    // WH-001: Stripe constructEvent with parsed JSON body
    if (/constructEvent\s*\(/.test(content)) {
      const hasParsedJson =
        /await\s+(?:req|request)\.json\s*\(/.test(content) ||
        /constructEvent\s*\(\s*JSON\.stringify\s*\(/.test(content) ||
        (/express\.json\s*\(/.test(content) && !/express\.raw\s*\(/.test(content));

      if (hasParsedJson) {
        const idx = content.search(/constructEvent\s*\(/);
        const line = lineNumberAt(content, idx);
        findings.push({
          ruleId: "WH-001",
          severity: "critical",
          category: "webhooks",
          title: "Stripe webhook signature check uses parsed JSON body",
          file: relPath,
          line,
          snippet: (lines[line - 1] ?? "constructEvent(...)").trim().slice(0, 140),
          whyItMatters:
            "`stripe.webhooks.constructEvent` requires the exact raw UTF-8/Buffer request body. Parsing JSON first causes HTTP 400 signature failures in production.",
          fix: "In Next.js App Router use `await req.text()`. In Express mount `express.raw({ type: 'application/json' })` on the webhook route before `express.json()`.",
        });
      }
    }

    // WH-002: Webhook route missing signature verification entirely
    if (
      /(^|\/)webhooks?(\/|\.|-)/i.test(relPath) &&
      /(export\s+async\s+function\s+POST|\.(post)\s*\()/i.test(content)
    ) {
      const hasVerification =
        /(constructEvent|createHmac|timingSafeEqual|verifyWebhookSignature|verifySignature|svix)/i.test(
          content,
        );
      if (!hasVerification) {
        const idx = content.search(/(export\s+async\s+function\s+POST|\.(post)\s*\()/i);
        const line = lineNumberAt(content, Math.max(0, idx));
        findings.push({
          ruleId: "WH-002",
          severity: "high",
          category: "webhooks",
          title: "Webhook POST handler has no cryptographic signature verification",
          file: relPath,
          line,
          snippet: (lines[line - 1] ?? "POST webhook handler").trim().slice(0, 140),
          whyItMatters:
            "Without signature verification, anyone can forge fake payment or billing webhooks to grant themselves free Pro plans.",
          fix: "Verify the provider's HMAC signature (e.g., `stripe.webhooks.constructEvent` or `crypto.timingSafeEqual`) on the raw request body before processing.",
        });
      }
    }

    // AUTH-001: Wildcard CORS combined with credentials
    const hasWildcardHeader =
      /Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]/i.test(content) &&
      /Access-Control-Allow-Credentials['"]?\s*[:=,]\s*['"]?true['"]?/i.test(content);
    const hasWildcardCorsLib =
      /cors\s*\(\s*\{[\s\S]{0,200}?origin\s*:\s*(?:['"]\*['"]|true)[\s\S]{0,200}?credentials\s*:\s*true/i.test(
        content,
      );
    if (hasWildcardHeader || hasWildcardCorsLib) {
      const idx = content.search(/(Access-Control-Allow-Origin|cors\s*\()/i);
      const line = lineNumberAt(content, Math.max(0, idx));
      findings.push({
        ruleId: "AUTH-001",
        severity: "high",
        category: "cors-auth",
        title: "Unsafe wildcard CORS paired with credentials enabled",
        file: relPath,
        line,
        snippet: (lines[line - 1] ?? "CORS configuration").trim().slice(0, 140),
        whyItMatters:
          "Allowing any origin with `credentials: true` either fails in browsers (`*`) or exposes authenticated cookies/sessions to malicious cross-origin sites (`origin: true`).",
        fix: "Replace wildcard origin with an explicit allowlist array sourced from `process.env.ALLOWED_ORIGINS`.",
      });
    }

    // COST-001: Unbounded LLM call missing max token cap
    const llmCallRegex =
      /(?:chat\.completions\.create|messages\.create|generateContent|streamText|generateText|responses\.create)\s*\(/;
    const llmMatch = content.match(llmCallRegex);
    if (llmMatch && llmMatch.index !== undefined) {
      const hasTokenCap = /(max_tokens|maxTokens|max_completion_tokens|maxOutputTokens)\s*:/.test(
        content,
      );
      if (!hasTokenCap) {
        const line = lineNumberAt(content, llmMatch.index);
        findings.push({
          ruleId: "COST-001",
          severity: "high",
          category: "ai-costs",
          title: "LLM API call missing output token cap (`max_tokens`)",
          file: relPath,
          line,
          snippet: (lines[line - 1] ?? llmMatch[0]).trim().slice(0, 140),
          whyItMatters:
            "Uncapped LLM routes can be abused or loop into huge completions, causing surprise overnight API bills.",
          fix: "Set an explicit output cap (`max_tokens` / `maxOutputTokens`), validate input length, and enforce per-user authentication or rate limiting.",
        });
      }
    }

    // HYG-001: Hardcoded localhost URL without env fallback
    lines.forEach((lineText, idx) => {
      if (
        /['"`]https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?[^'"`]*['"`]/.test(lineText) &&
        !/(process\.env|import\.meta\.env|Deno\.env|^\s*\/\/|^\s*\*|new\s+URL\s*\(|console\.(?:log|info)\s*\()/.test(
          lineText,
        )
      ) {
        findings.push({
          ruleId: "HYG-001",
          severity: "medium",
          category: "hygiene",
          title: "Hardcoded localhost URL without environment variable fallback",
          file: relPath,
          line: idx + 1,
          snippet: lineText.trim().slice(0, 140),
          whyItMatters:
            "Hardcoded `localhost` API endpoints or OAuth redirect URLs silently break as soon as you deploy to production.",
          fix: "Read the base URL from `process.env.APP_URL` / `import.meta.env.VITE_API_URL` with localhost only as a dev fallback.",
        });
      }
    });

    // HYG-002: Unsanitized HTML injection sink
    const xssRegex = /(dangerouslySetInnerHTML|\.innerHTML\s*=)/;
    const xssMatch = content.match(xssRegex);
    if (xssMatch && xssMatch.index !== undefined && !/(DOMPurify|sanitize)/i.test(content)) {
      const line = lineNumberAt(content, xssMatch.index);
      findings.push({
        ruleId: "HYG-002",
        severity: "medium",
        category: "hygiene",
        title: "Unsanitized HTML injection sink detected",
        file: relPath,
        line,
        snippet: (lines[line - 1] ?? xssMatch[0]).trim().slice(0, 140),
        whyItMatters:
          "Rendering unescaped user or LLM output via `dangerouslySetInnerHTML`/`innerHTML` enables cross-site scripting (XSS).",
        fix: "Render plain text/Markdown safely or sanitize HTML through `DOMPurify.sanitize(...)` before injecting.",
      });
    }

    // HYG-003: Stack traces leaked in HTTP responses
    const stackLeakRegex = /(?:res\.(?:json|send)|Response\.json)\s*\([^);]{0,160}\.stack\b/;
    const stackMatch = content.match(stackLeakRegex);
    if (stackMatch && stackMatch.index !== undefined) {
      const line = lineNumberAt(content, stackMatch.index);
      findings.push({
        ruleId: "HYG-003",
        severity: "medium",
        category: "hygiene",
        title: "Raw error stack trace returned in HTTP response",
        file: relPath,
        line,
        snippet: (lines[line - 1] ?? "error.stack").trim().slice(0, 140),
        whyItMatters:
          "Returning internal stack traces leaks file paths, library versions, and query structure to attackers.",
        fix: "Log `err.stack` server-side only and return a generic `{ error: 'Internal server error' }` JSON response to clients.",
      });
    }
  }

  const severityRank: Record<Finding["severity"], number> = {
    critical: 0,
    high: 1,
    medium: 2,
  };
  findings.sort(
    (a, b) =>
      severityRank[a.severity] - severityRank[b.severity] ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );

  const summary = {
    critical: findings.filter((f) => f.severity === "critical").length,
    high: findings.filter((f) => f.severity === "high").length,
    medium: findings.filter((f) => f.severity === "medium").length,
    total: findings.length,
  };
  const { score, grade } = computeScore(findings);

  return {
    tool: "shipcheck",
    version: SHIPCHECK_VERSION,
    scannedDir: resolvedDir,
    scannedFiles: files.length,
    score,
    grade,
    summary,
    findings,
    scannedAt: new Date().toISOString(),
  };
}

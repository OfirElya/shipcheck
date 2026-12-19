import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { formatHtml, formatMarkdown, formatTerminal, scanDirectory } from "../dist/index.js";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");
const BROKEN_EXAMPLE_DIR = path.join(REPO_ROOT, "examples", "broken-vibe-app");
const CLI_PATH = path.join(REPO_ROOT, "dist", "cli.js");

function withTempProject(files: Record<string, string>, fn: (dir: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "shipcheck-test-"));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, "utf8");
    }
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe("ShipCheck Scanner Rules", () => {
  it("flags all expected blockers in examples/broken-vibe-app", () => {
    const report = scanDirectory(BROKEN_EXAMPLE_DIR);
    const ruleIds = new Set(report.findings.map((f) => f.ruleId));

    assert.ok(ruleIds.has("SEC-002"), "Expected SEC-002 (VITE_SUPABASE_SERVICE_ROLE_KEY)");
    assert.ok(ruleIds.has("DB-001"), "Expected DB-001 (open firestore.rules)");
    assert.ok(ruleIds.has("DB-002"), "Expected DB-002 (missing SQL RLS / open policy)");
    assert.ok(ruleIds.has("DB-003"), "Expected DB-003 (overly broad auth.uid() IS NOT NULL RLS)");
    assert.ok(ruleIds.has("WH-001"), "Expected WH-001 (parsed JSON Stripe webhook)");
    assert.ok(ruleIds.has("WH-003"), "Expected WH-003 (Edge Function webhook missing verify_jwt = false)");
    assert.ok(ruleIds.has("AUTH-001"), "Expected AUTH-001 (wildcard CORS + credentials)");
    assert.ok(ruleIds.has("COST-001"), "Expected COST-001 (unbounded LLM call)");
    assert.ok(ruleIds.has("HYG-001"), "Expected HYG-001 (hardcoded localhost)");
    assert.ok(ruleIds.has("HYG-003"), "Expected HYG-003 (leaked err.stack)");
    assert.ok(report.score < 35, `Expected failing score, got ${report.score}`);
    assert.equal(report.grade, "F");
  });

  it("detects hardcoded secrets and redacts them from snippets", () => {
    const fakeStripeSecret = ["sk", "live", "99887766554433221100aabbcc"].join("_");
    withTempProject(
      {
        ".gitignore": ".env\n",
        "src/pay.ts": `export const key = "${fakeStripeSecret}";\n`,
      },
      (dir) => {
        const report = scanDirectory(dir);
        const secFinding = report.findings.find((f) => f.ruleId === "SEC-001");
        assert.ok(secFinding, "Expected SEC-001 finding");
        assert.equal(secFinding.severity, "critical");
        assert.ok(!secFinding.snippet.includes(fakeStripeSecret), "Secret must be redacted");
        assert.ok(secFinding.snippet.includes("[REDACTED]"));
      },
    );
  });

  it("detects unverified webhook handlers (WH-002), live .env (SEC-003), and unsanitized XSS (HYG-002)", () => {
    withTempProject(
      {
        ".gitignore": "node_modules/\n",
        ".env": "DATABASE_URL=postgres://user:pass@host/db\n",
        "src/api/webhook/route.ts": `export async function POST(req: Request) { const data = await req.json(); return Response.json({ ok: true, data }); }\n`,
        "src/components/View.tsx": `export function View({ html }: { html: string }) { return <div dangerouslySetInnerHTML={{ __html: html }} />; }\n`,
      },
      (dir) => {
        const report = scanDirectory(dir);
        const ids = new Set(report.findings.map((f) => f.ruleId));
        assert.ok(ids.has("SEC-003"));
        assert.ok(ids.has("WH-002"));
        assert.ok(ids.has("HYG-002"));
      },
    );
  });

  it("detects overly broad Supabase RLS (DB-003), client service_role usage (SEC-004), and Edge Function JWT webhook trap (WH-003)", () => {
    withTempProject(
      {
        ".gitignore": ".env\n",
        "supabase/migrations/002_rls.sql": `
CREATE TABLE public.orders (id uuid PRIMARY KEY, user_id uuid NOT NULL);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY "any_signed_in_can_read" ON public.orders FOR SELECT USING (auth.uid() IS NOT NULL);
`,
        "src/components/AdminExport.tsx": `"use client";
import { createClient } from "@supabase/supabase-js";
export const admin = createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!);
`,
        "supabase/functions/stripe-webhook/index.ts": `Deno.serve(async (req: Request) => {
  const raw = await req.text();
  const sig = req.headers.get("stripe-signature");
  return new Response(JSON.stringify({ ok: Boolean(raw && sig) }));
});
`,
      },
      (dir) => {
        const report = scanDirectory(dir);
        const ids = new Set(report.findings.map((f) => f.ruleId));
        assert.ok(ids.has("DB-003"), "Expected DB-003 for USING (auth.uid() IS NOT NULL)");
        assert.ok(ids.has("SEC-004"), "Expected SEC-004 for service_role in client component");
        assert.ok(ids.has("WH-003"), "Expected WH-003 for Edge Function webhook missing verify_jwt = false");
      },
    );
  });

  it("does not false-positive on server-side service_role, owner-scoped RLS, or verify_jwt = false Edge Functions", () => {
    withTempProject(
      {
        ".gitignore": ".env\n",
        "supabase/config.toml": `[functions.stripe-webhook]\nverify_jwt = false\n`,
        "supabase/migrations/001_clean.sql": `
CREATE TABLE public.orders (id uuid PRIMARY KEY, user_id uuid NOT NULL);
ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY "owner_only" ON public.orders FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);
`,
        "src/app/api/admin/route.ts": `export async function POST() { return Response.json({ ok: Boolean(process.env.SUPABASE_SERVICE_ROLE_KEY) }); }\n`,
        "supabase/functions/stripe-webhook/index.ts": `Deno.serve(async (req: Request) => {
  const raw = await req.text();
  const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, Deno.env.get("STRIPE_WEBHOOK_SECRET")!);
  return new Response(event.id);
});
`,
        "supabase/functions/generate-summary/index.ts": `Deno.serve(async () => new Response("ok"));\n`,
      },
      (dir) => {
        const report = scanDirectory(dir);
        assert.equal(report.findings.length, 0, `Unexpected findings: ${JSON.stringify(report.findings)}`);
        assert.equal(report.score, 100);
        assert.equal(report.grade, "A");
      },
    );
  });

  it("reports 100/100 Grade A with zero false positives on a clean hardened project", () => {
    withTempProject(
      {
        ".gitignore": "node_modules/\n.env\n.env.local\n",
        ".env.example": "STRIPE_SECRET_KEY=replace-with-your-key\n",
        "firestore.rules": `rules_version = '2';\nservice cloud.firestore {\n  match /databases/{d}/documents/notes/{id} {\n    allow read, write: if request.auth != null && request.auth.uid == resource.data.userId;\n  }\n}\n`,
        "supabase/001.sql": `CREATE TABLE public.notes (id uuid PRIMARY KEY, user_id uuid NOT NULL);\nALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "owner" ON public.notes FOR ALL USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);\n`,
        "src/api/webhook/route.ts": `export async function POST(req: Request) {\n  const raw = await req.text();\n  const event = stripe.webhooks.constructEvent(raw, req.headers.get("stripe-signature")!, process.env.STRIPE_WEBHOOK_SECRET!);\n  return Response.json({ id: event.id });\n}\n`,
        "src/api/chat/route.ts": `export async function POST() {\n  return openai.chat.completions.create({ model: "gpt-4o-mini", max_tokens: 500, messages: [] });\n}\n`,
        "src/config.ts": `export const apiUrl = process.env.APP_URL ?? "http://localhost:3000";\n`,
      },
      (dir) => {
        const report = scanDirectory(dir);
        assert.equal(report.findings.length, 0, `Unexpected findings: ${JSON.stringify(report.findings)}`);
        assert.equal(report.score, 100);
        assert.equal(report.grade, "A");
      },
    );
  });
});

describe("Reporters & CLI", () => {
  it("renders terminal, Markdown, and standalone HTML reports", () => {
    const report = scanDirectory(BROKEN_EXAMPLE_DIR);
    assert.match(formatTerminal(report, false), /ShipCheck v/);
    assert.match(formatMarkdown(report), /# ShipCheck Pre-Flight Report/);
    const html = formatHtml(report);
    assert.match(html, /<!doctype html>/i);
    assert.match(html, /ShipCheck Pre-Flight Audit/);
    assert.match(html, /WH-001/);
  });

  it("exits with code 1 when --fail-on threshold is breached and 0 on clean repo", () => {
    const failRun = spawnSync(process.execPath, [CLI_PATH, BROKEN_EXAMPLE_DIR, "--fail-on", "critical", "--format", "json"], {
      encoding: "utf8",
    });
    assert.equal(failRun.status, 1);
    const parsed = JSON.parse(failRun.stdout) as { summary: { critical: number } };
    assert.ok(parsed.summary.critical > 0);

    withTempProject({ ".gitignore": ".env\n", "src/ok.ts": "export const x = 1;\n" }, (dir) => {
      const passRun = spawnSync(process.execPath, [CLI_PATH, dir, "--fail-on", "medium"], {
        encoding: "utf8",
      });
      assert.equal(passRun.status, 0);
      assert.match(passRun.stdout, /PASS/);
    });
  });
});

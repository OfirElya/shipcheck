export type Severity = "critical" | "high" | "medium";

export type FindingCategory =
  | "secrets"
  | "database-rules"
  | "webhooks"
  | "cors-auth"
  | "ai-costs"
  | "hygiene";

export interface Finding {
  ruleId: string;
  severity: Severity;
  category: FindingCategory;
  title: string;
  file: string;
  line: number;
  snippet: string;
  whyItMatters: string;
  fix: string;
}

export interface ScanSummary {
  critical: number;
  high: number;
  medium: number;
  total: number;
}

export interface ScanReport {
  tool: "shipcheck";
  version: string;
  scannedDir: string;
  scannedFiles: number;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  summary: ScanSummary;
  findings: Finding[];
  scannedAt: string;
}

export interface ScanOptions {
  ignoreDirs?: string[];
  maxFileBytes?: number;
}

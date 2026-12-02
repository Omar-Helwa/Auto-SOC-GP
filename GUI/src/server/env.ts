import fs from "node:fs";
import path from "node:path";

/** Repository root (GUI/ lives directly under it). Override with AUTOSOC_REPO_ROOT. */
export function repoRoot(): string {
  return process.env.AUTOSOC_REPO_ROOT
    ? path.resolve(process.env.AUTOSOC_REPO_ROOT)
    : path.resolve(process.cwd(), "..");
}

export function isDemoMode(): boolean {
  return process.env.NEXT_PUBLIC_AUTOSOC_DEMO === "1";
}

let cachedDotenv: Record<string, string> | null = null;

/** Minimal read-only parser for the repository-root .env. Values never leave the server. */
function rootDotenv(): Record<string, string> {
  if (cachedDotenv) return cachedDotenv;
  const out: Record<string, string> = {};
  try {
    const text = fs.readFileSync(path.join(repoRoot(), ".env"), "utf8");
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$/.exec(line);
      if (!m) continue;
      let value = m[2].trim();
      if ((value.startsWith("'") && value.endsWith("'")) || (value.startsWith('"') && value.endsWith('"'))) {
        value = value.slice(1, -1);
      } else {
        value = value.replace(/\s+#.*$/, "");
      }
      out[m[1]] = value;
    }
  } catch {
    /* no .env: fall back to process env only */
  }
  cachedDotenv = out;
  return out;
}

/** Process env wins over the root .env, matching python-dotenv(override=False). */
export function envVar(name: string): string | undefined {
  return process.env[name] ?? rootDotenv()[name];
}

export function mongoConfig(): { uri: string | null; db: string } {
  const uri = envVar("AUTOSOC_MONGO_URI") ?? envVar("MONGODB_URI") ?? null;
  // The assembled runner defaults AUTOSOC_DB to autosoc_assembled.
  return { uri, db: envVar("AUTOSOC_DB") ?? "autosoc_assembled" };
}

export function preparedRoot(): string {
  return path.join(repoRoot(), "05_platform_integrations", "labelled_data", "public_datasets", "prepared");
}

export const SAFE_ID = /^[A-Za-z0-9_.-]{1,128}$/;

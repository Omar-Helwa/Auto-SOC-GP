"use client";
import { useRef, useState } from "react";
import { Copy, Download } from "lucide-react";
import type { LogEntry } from "@/types/api";
import { cx } from "@/components/ui";

export function formatLogLine(e: LogEntry): string {
  const who = e.component ?? "system";
  const step = e.stepState ? ` ${e.stepState}` : "";
  const att = e.attempt !== null ? ` #${e.attempt}` : "";
  const status = e.status ? ` [${e.status}]` : "";
  return `${e.at} ${who}${step}${att} ${e.eventType}${status}${e.detail ? ` ${e.detail}` : ""}`;
}

/** Readable audit-record output with copy and download. Content comes from persisted audit records only. */
export function Terminal({ entries, filename, truncated }: { entries: LogEntry[]; filename: string; truncated?: boolean }) {
  const text = entries.map(formatLogLine).join("\n");
  const [copied, setCopied] = useState<"idle" | "ok" | "fail">("idle");
  const ref = useRef<HTMLPreElement>(null);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied("ok");
    } catch {
      setCopied("fail");
    }
    setTimeout(() => setCopied("idle"), 2000);
  }
  function download() {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }
  const btn = "inline-flex items-center gap-xs px-sm py-xs rounded border border-outline bg-surface text-label-md hover:bg-surface-container-low";
  return (
    <div className="flex flex-col gap-sm">
      <div className="flex items-center justify-between gap-sm flex-wrap">
        <p className="text-body-sm text-on-surface-variant">
          {entries.length} audit record{entries.length === 1 ? "" : "s"}{truncated ? " (capped; older or later records omitted)" : ""}
        </p>
        <div className="flex gap-sm">
          <button type="button" onClick={copy} className={btn} disabled={!entries.length}>
            <Copy className="w-3.5 h-3.5" aria-hidden="true" />
            {copied === "ok" ? "Copied" : copied === "fail" ? "Copy failed" : "Copy"}
          </button>
          <button type="button" onClick={download} className={btn} disabled={!entries.length}>
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            Download
          </button>
        </div>
      </div>
      <pre
        ref={ref}
        tabIndex={0}
        aria-label="Workflow audit log"
        className={cx("bg-slate-900 text-slate-100 rounded p-md font-mono text-mono-sm max-h-80 overflow-auto whitespace-pre-wrap break-words")}
      >
        {text || "No audit records for this run."}
      </pre>
    </div>
  );
}

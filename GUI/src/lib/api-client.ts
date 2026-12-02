"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiErrorResponse } from "@/types/api";

export type ApiState<T> =
  | { status: "loading"; data: null; error: null }
  | { status: "error"; data: null; error: string }
  | { status: "success"; data: T; error: null };

export async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(url, { cache: "no-store", ...init });
  } catch {
    throw new Error("The GUI server is not reachable.");
  }
  const body = (await res.json().catch(() => null)) as T | ApiErrorResponse | null;
  if (!res.ok) {
    const msg = body && typeof body === "object" && "error" in body ? (body as ApiErrorResponse).error.message : `Request failed (${res.status}).`;
    throw new Error(msg);
  }
  return body as T;
}

/** GET with loading/error state, manual reload and optional polling. */
export function useApi<T>(url: string | null, pollMs?: number): ApiState<T> & { reload: () => void } {
  const [state, setState] = useState<ApiState<T>>({ status: "loading", data: null, error: null });
  const alive = useRef(true);
  const load = useCallback(
    async (initial: boolean) => {
      if (!url) return;
      if (initial) setState({ status: "loading", data: null, error: null });
      try {
        const data = await fetchJson<T>(url);
        if (alive.current) setState({ status: "success", data, error: null });
      } catch (e) {
        if (alive.current) setState({ status: "error", data: null, error: e instanceof Error ? e.message : "Request failed." });
      }
    },
    [url],
  );
  useEffect(() => {
    alive.current = true;
    void load(true);
    const t = pollMs ? setInterval(() => void load(false), pollMs) : null;
    return () => {
      alive.current = false;
      if (t) clearInterval(t);
    };
  }, [load, pollMs]);
  return { ...state, reload: () => void load(true) };
}

/** Ticks once per second for elapsed-time displays. */
export function useNow(active = true): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    if (!active) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [active]);
  return now;
}

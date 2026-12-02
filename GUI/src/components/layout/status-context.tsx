"use client";
import { createContext, useContext, type ReactNode } from "react";
import { useApi, type ApiState } from "@/lib/api-client";
import type { StatusResponse } from "@/types/api";

type StatusCtx = ApiState<StatusResponse> & { reload: () => void };
const Ctx = createContext<StatusCtx | null>(null);

export function StatusProvider({ children }: { children: ReactNode }) {
  const status = useApi<StatusResponse>("/api/status", 5000);
  return <Ctx.Provider value={status}>{children}</Ctx.Provider>;
}

export function useStatus(): StatusCtx {
  const v = useContext(Ctx);
  if (!v) throw new Error("useStatus must be used inside StatusProvider");
  return v;
}

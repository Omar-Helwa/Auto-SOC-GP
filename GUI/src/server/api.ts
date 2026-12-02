import { NextResponse } from "next/server";
import type { ApiErrorResponse } from "@/types/api";
import { MongoUnavailableError } from "./mongo";

export function errorResponse(code: string, message: string, status: number): NextResponse<ApiErrorResponse> {
  return NextResponse.json({ error: { code, message } }, { status, headers: { "Cache-Control": "no-store" } });
}

export function ok<T>(body: T): NextResponse<T> {
  return NextResponse.json(body, { headers: { "Cache-Control": "no-store" } });
}

/** Maps thrown errors to safe responses; raw driver messages (which can hold URIs) are never forwarded. */
export function fromError(e: unknown): NextResponse<ApiErrorResponse> {
  if (e instanceof MongoUnavailableError) return errorResponse("mongo_unavailable", e.message, 503);
  return errorResponse("internal_error", "Unexpected server error.", 500);
}

import type { ApiErrorPayload } from "./types";

export class ApiError extends Error {
  readonly status: number;
  readonly errorCode: string;
  readonly requestId: string | undefined;
  readonly retryable: boolean;
  readonly retryAfterSeconds: number | undefined;

  constructor(status: number, payload: ApiErrorPayload) {
    super(payload.message || "Request failed.");
    this.name = "ApiError";
    this.status = status;
    this.errorCode = payload.error_code || "REQUEST_FAILED";
    this.requestId = payload.request_id;
    this.retryable = Boolean(payload.retryable);
    this.retryAfterSeconds = payload.retry_after_seconds;
  }
}

type UnauthenticatedHandler = (code: string, message: string) => void;
type StepUpRequester = () => Promise<boolean>;

// Strictly in-memory CSRF token. Never stored in localStorage, sessionStorage, or URLs.
let inMemoryCsrfToken: string | null = null;
let onUnauthenticated: UnauthenticatedHandler | null = null;
let onStepUpRequired: StepUpRequester | null = null;

export function setCsrfToken(token: string | null): void {
  inMemoryCsrfToken = token;
}

export function getCsrfToken(): string | null {
  return inMemoryCsrfToken;
}

export function registerApiHandlers(handlers: {
  onUnauthenticated: UnauthenticatedHandler | null;
  onStepUpRequired: StepUpRequester | null;
}): void {
  onUnauthenticated = handlers.onUnauthenticated;
  onStepUpRequired = handlers.onStepUpRequired;
}

export interface ApiRequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  skipAuthRedirect?: boolean;
  skipStepUpPrompt?: boolean;
  signal?: AbortSignal;
}

function parseErrorPayload(status: number, raw: unknown): ApiErrorPayload {
  if (raw && typeof raw === "object") {
    const obj = raw as Record<string, unknown>;
    if (typeof obj.error_code === "string" && typeof obj.message === "string") {
      return {
        error_code: obj.error_code,
        message: obj.message,
        request_id: typeof obj.request_id === "string" ? obj.request_id : undefined,
        retryable: Boolean(obj.retryable),
        retry_after_seconds:
          typeof obj.retry_after_seconds === "number" ? obj.retry_after_seconds : undefined,
        details: Array.isArray(obj.details) ? (obj.details as ApiErrorPayload["details"]) : undefined,
      };
    }
  }
  return {
    error_code: status >= 500 ? "SERVICE_UNAVAILABLE" : "REQUEST_FAILED",
    message:
      status >= 500
        ? "The service is temporarily unavailable. Please try again."
        : "The request could not be completed.",
    retryable: status >= 500,
  };
}

export async function apiRequest<T>(
  path: string,
  options: ApiRequestOptions = {},
  _isStepUpRetry = false,
): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  let body: BodyInit | undefined;
  if (options.body instanceof FormData) {
    // Let the browser set multipart/form-data with its generated boundary.
    body = options.body;
  } else if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  if (method !== "GET" && inMemoryCsrfToken) {
    headers["X-CSRF-Token"] = inMemoryCsrfToken;
  }

  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body,
      credentials: "same-origin",
      cache: "no-store",
      signal: options.signal,
    });
  } catch {
    throw new ApiError(0, {
      error_code: "NETWORK_ERROR",
      message: "Unable to reach the BreachLab server. Check your connection and try again.",
      retryable: true,
    });
  }

  const contentType = response.headers.get("content-type") || "";
  let parsed: unknown = null;
  if (contentType.includes("application/json")) {
    try {
      parsed = await response.json();
    } catch {
      parsed = null;
    }
  }

  if (response.ok) {
    return parsed as T;
  }

  const errPayload = parseErrorPayload(response.status, parsed);
  const apiErr = new ApiError(response.status, errPayload);

  if (
    response.status === 403 &&
    errPayload.error_code === "STEP_UP_REQUIRED" &&
    !options.skipStepUpPrompt &&
    !_isStepUpRetry &&
    onStepUpRequired
  ) {
    const verified = await onStepUpRequired();
    if (verified) {
      return apiRequest<T>(path, options, true);
    }
    throw apiErr;
  }

  if (
    response.status === 401 &&
    (errPayload.error_code === "UNAUTHENTICATED" || errPayload.error_code === "SESSION_EXPIRED") &&
    !options.skipAuthRedirect &&
    onUnauthenticated
  ) {
    onUnauthenticated(errPayload.error_code, errPayload.message);
  }

  throw apiErr;
}

function parseDownloadFilename(contentDisposition: string | null, fallback: string): string {
  if (!contentDisposition) return fallback;
  const starMatch = /filename\*=UTF-8''([^;\r\n]+)/i.exec(contentDisposition);
  if (starMatch) {
    try {
      const decoded = decodeURIComponent(starMatch[1]);
      const base = decoded.replace(/[/\\]/g, "_").trim();
      if (base) return base;
    } catch {
      // fall through
    }
  }
  const plainMatch = /filename="([^"\r\n]+)"/i.exec(contentDisposition);
  if (plainMatch) {
    const base = plainMatch[1].replace(/[/\\]/g, "_").trim();
    if (base) return base;
  }
  return fallback;
}

export async function apiDownload(
  path: string,
  options: ApiRequestOptions & { fallbackFilename?: string } = {},
  _isStepUpRetry = false,
): Promise<{ blob: Blob; filename: string; contentType: string }> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {};
  let body: BodyInit | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }
  if (method !== "GET" && inMemoryCsrfToken) {
    headers["X-CSRF-Token"] = inMemoryCsrfToken;
  }

  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body,
      credentials: "same-origin",
      cache: "no-store",
      signal: options.signal,
    });
  } catch {
    throw new ApiError(0, {
      error_code: "NETWORK_ERROR",
      message: "Unable to reach the BreachLab server. Check your connection and try again.",
      retryable: true,
    });
  }

  if (response.ok) {
    const blob = await response.blob();
    const contentType = response.headers.get("content-type") || "application/octet-stream";
    const filename = parseDownloadFilename(
      response.headers.get("content-disposition"),
      options.fallbackFilename || "download.bin",
    );
    return { blob, filename, contentType };
  }

  const contentType = response.headers.get("content-type") || "";
  let parsed: unknown = null;
  if (contentType.includes("application/json")) {
    try {
      parsed = await response.json();
    } catch {
      parsed = null;
    }
  }
  const errPayload = parseErrorPayload(response.status, parsed);
  const apiErr = new ApiError(response.status, errPayload);

  if (
    response.status === 403 &&
    errPayload.error_code === "STEP_UP_REQUIRED" &&
    !options.skipStepUpPrompt &&
    !_isStepUpRetry &&
    onStepUpRequired
  ) {
    const verified = await onStepUpRequired();
    if (verified) {
      return apiDownload(path, options, true);
    }
    throw apiErr;
  }

  if (
    response.status === 401 &&
    (errPayload.error_code === "UNAUTHENTICATED" || errPayload.error_code === "SESSION_EXPIRED") &&
    !options.skipAuthRedirect &&
    onUnauthenticated
  ) {
    onUnauthenticated(errPayload.error_code, errPayload.message);
  }

  throw apiErr;
}

export function triggerBlobDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}

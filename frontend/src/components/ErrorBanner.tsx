import { ApiError } from "../lib/api";

export function ErrorBanner({
  error,
  title,
}: {
  error: unknown;
  title?: string;
}) {
  if (!error) return null;
  const apiErr = error instanceof ApiError ? error : null;
  const message =
    apiErr?.message || (error instanceof Error ? error.message : "An unexpected error occurred.");
  const code = apiErr?.errorCode;
  const requestId = apiErr?.requestId;

  return (
    <div
      role="alert"
      className="rounded-lg border border-red-900 bg-[#2d1419] px-4 py-3 text-sm text-red-100"
    >
      <div className="flex flex-wrap items-center gap-2 font-semibold text-red-200">
        <span>{title || "Action could not be completed"}</span>
        {code ? (
          <span className="rounded border border-red-800 bg-[#1f0d11] px-1.5 py-0.5 text-xs bl-mono">
            {code}
          </span>
        ) : null}
      </div>
      <p className="mt-1 text-red-100/90">{message}</p>
      {requestId ? (
        <p className="mt-1 text-xs text-red-200/70 bl-mono">Request ID: {requestId}</p>
      ) : null}
    </div>
  );
}

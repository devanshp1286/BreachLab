import { useEffect, useRef } from "react";
import { getCsrfToken } from "./api";

export interface ProjectWsEvent {
  type: string;
  [key: string]: unknown;
}

/**
 * Subscribe to `project:<projectId>` updates over `/ws`.
 * Security invariant: CSRF token is sent strictly in the first JSON frame, never in the URL query string.
 */
export function useProjectWs(
  projectId: string | null | undefined,
  onEvent: (event: ProjectWsEvent) => void,
  enabled = true,
): void {
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    if (!enabled || !projectId || typeof WebSocket === "undefined") {
      return;
    }
    const csrf = getCsrfToken();
    if (!csrf) {
      return;
    }

    const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
    const wsUrl = `${proto}//${window.location.host}/ws`;
    let closed = false;
    let ws: WebSocket | null = null;

    try {
      ws = new WebSocket(wsUrl);
    } catch {
      return;
    }

    ws.addEventListener("open", () => {
      if (closed || !ws) return;
      ws.send(JSON.stringify({ action: "auth", csrf_token: csrf }));
    });

    ws.addEventListener("message", (evt) => {
      if (closed || !ws || typeof evt.data !== "string") return;
      let parsed: ProjectWsEvent | null = null;
      try {
        parsed = JSON.parse(evt.data) as ProjectWsEvent;
      } catch {
        return;
      }
      if (!parsed || typeof parsed.type !== "string") return;
      if (parsed.type === "auth.ok") {
        ws.send(JSON.stringify({ action: "subscribe", channel: `project:${projectId}` }));
        return;
      }
      if (parsed.type === "ping") {
        ws.send(JSON.stringify({ action: "pong" }));
        return;
      }
      onEventRef.current(parsed);
    });

    return () => {
      closed = true;
      try {
        ws?.close();
      } catch {
        // ignore close errors on unmount
      }
    };
  }, [enabled, projectId]);
}

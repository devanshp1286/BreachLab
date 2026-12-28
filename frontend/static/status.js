"use strict";

function setBadge(id, ok, text) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = text;
  el.className = ok ? "ok" : "fail";
}

async function checkHealth() {
  try {
    const resp = await fetch("/api/v1/health", {
      method: "GET",
      credentials: "same-origin",
      headers: { Accept: "application/json" },
    });
    const data = await resp.json();
    const ok = resp.ok && data.status === "ok";
    const checks = data.checks || {};
    setBadge("api-status", ok, ok ? "Healthy" : "Degraded");
    setBadge("db-status", checks.database === "ok", checks.database === "ok" ? "Healthy" : "Unavailable");
    setBadge("redis-status", checks.redis === "ok", checks.redis === "ok" ? "Healthy" : "Unavailable");
  } catch (_err) {
    setBadge("api-status", false, "Unavailable");
    setBadge("db-status", false, "Unavailable");
    setBadge("redis-status", false, "Unavailable");
  }
}

document.addEventListener("DOMContentLoaded", checkHealth);

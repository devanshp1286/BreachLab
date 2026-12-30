import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { apiDownload, apiRequest } from "../lib/api";
import { formatUtc } from "../lib/format";
import type {
  MintedProxyCredential,
  ProjectCaResponse,
  ProjectSummary,
  ProxyCredentialSummary,
  ProxyTlsSettings,
} from "../lib/types";
import { useProjectWs } from "../lib/useProjectWs";
import { useAuth } from "../state/auth";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ErrorBanner } from "../components/ErrorBanner";
import { ProjectTabs } from "../components/ProjectTabs";
import { StatusBadge } from "../components/StatusBadge";

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function ProxyCaPage({
  projectId,
  navigate,
}: {
  projectId: string;
  navigate: (to: string) => void;
}) {
  const { me } = useAuth();
  const isAdmin = me?.platform_role === "admin";
  const isAuditor = me?.platform_role === "auditor";

  const [project, setProject] = useState<ProjectSummary | null>(null);
  const [caResp, setCaResp] = useState<ProjectCaResponse | null>(null);
  const [tlsSettings, setTlsSettings] = useState<ProxyTlsSettings | null>(null);
  const [creds, setCreds] = useState<ProxyCredentialSummary[]>([]);
  const [mintedSecret, setMintedSecret] = useState<MintedProxyCredential | null>(null);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [busy, setBusy] = useState(false);
  const [rotateOpen, setRotateOpen] = useState(false);
  const [tlsDialogOpen, setTlsDialogOpen] = useState(false);
  const [tlsReason, setTlsReason] = useState("");
  const [pendingTlsValue, setPendingTlsValue] = useState<boolean>(false);
  const tlsDialogRef = useRef<HTMLDialogElement | null>(null);

  useEffect(() => {
    const dlg = tlsDialogRef.current;
    if (!dlg) return;
    if (tlsDialogOpen) {
      if (!dlg.open) dlg.showModal();
    } else if (dlg.open) {
      dlg.close();
      dlg.returnValue = "";
    }
  }, [tlsDialogOpen]);

  const isOwnerOrAdmin = isAdmin || project?.project_role === "project_owner";
  const canProxy =
    isAdmin || project?.project_role === "project_owner" || project?.project_role === "tester";

  const loadAll = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const p = await apiRequest<ProjectSummary>(`/api/v1/projects/${projectId}`);
      setProject(p);
      if (isAuditor) {
        setCaResp(null);
        setTlsSettings(null);
        setCreds([]);
        return;
      }
      const allowedProxy =
        isAdmin || p.project_role === "project_owner" || p.project_role === "tester";
      const [caData, tlsData] = await Promise.all([
        apiRequest<ProjectCaResponse>(`/api/v1/projects/${projectId}/ca`),
        apiRequest<ProxyTlsSettings>(`/api/v1/projects/${projectId}/proxy/tls-settings`),
      ]);
      setCaResp(caData);
      setTlsSettings(tlsData);
      if (allowedProxy) {
        const credData = await apiRequest<{ credentials: ProxyCredentialSummary[] }>(
          `/api/v1/projects/${projectId}/proxy-credentials`,
        );
        setCreds(credData.credentials);
      } else {
        setCreds([]);
      }
    } catch (err) {
      setError(err);
    } finally {
      setLoading(false);
    }
  }, [isAdmin, isAuditor, projectId]);

  useEffect(() => {
    setMintedSecret(null);
    void loadAll();
  }, [loadAll]);

  useProjectWs(
    projectId,
    (ev) => {
      if (ev.type === "ca.rotated" || ev.type === "proxy.tls_settings_updated") {
        void loadAll();
      }
    },
    !isAuditor,
  );

  const handleMintCredential = async () => {
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const minted = await apiRequest<MintedProxyCredential>(
        `/api/v1/projects/${projectId}/proxy-credentials`,
        { method: "POST" },
      );
      const credData = await apiRequest<{ credentials: ProxyCredentialSummary[] }>(
        `/api/v1/projects/${projectId}/proxy-credentials`,
      );
      setCreds(credData.credentials);
      setMintedSecret(minted);
      setNotice("New proxy credential minted. Copy the secret now; it will not be shown again.");
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeCredential = async (credId: string) => {
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      await apiRequest(`/api/v1/projects/${projectId}/proxy-credentials/${credId}`, {
        method: "DELETE",
      });
      setMintedSecret((prev) => (prev?.credential_id === credId ? null : prev));
      const credData = await apiRequest<{ credentials: ProxyCredentialSummary[] }>(
        `/api/v1/projects/${projectId}/proxy-credentials`,
      );
      setCreds(credData.credentials);
      setNotice("Proxy credential revoked.");
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleGenerateCa = async () => {
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await apiRequest<ProjectCaResponse>(`/api/v1/projects/${projectId}/ca`, {
        method: "POST",
      });
      setCaResp(res);
      setNotice("Per-project CA root certificate generated.");
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleRotateCa = async () => {
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const res = await apiRequest<ProjectCaResponse>(`/api/v1/projects/${projectId}/ca/rotate`, {
        method: "POST",
      });
      setCaResp(res);
      setRotateOpen(false);
      setNotice("Project CA rotated. Re-download and trust the new public certificate.");
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleDownloadCa = async (fmt: "pem" | "crt" | "der") => {
    setActionError(null);
    setNotice(null);
    try {
      const { blob, filename } = await apiDownload(
        `/api/v1/projects/${projectId}/ca/download?format=${fmt}`,
        { fallbackFilename: `breachlab-ca.${fmt}` },
      );
      triggerDownload(blob, filename);
      setNotice(`Downloaded public CA certificate (${filename}).`);
    } catch (err) {
      setActionError(err);
    }
  };

  const handleDownloadPac = async () => {
    setActionError(null);
    setNotice(null);
    try {
      const { blob, filename } = await apiDownload(`/api/v1/projects/${projectId}/proxy/pac`, {
        fallbackFilename: "breachlab-proxy.pac",
      });
      triggerDownload(blob, filename);
      setNotice(`Downloaded PAC file (${filename}).`);
    } catch (err) {
      setActionError(err);
    }
  };

  const handleTlsSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!tlsReason.trim()) return;
    setActionError(null);
    setNotice(null);
    setBusy(true);
    try {
      const updated = await apiRequest<ProxyTlsSettings>(
        `/api/v1/projects/${projectId}/proxy/tls-settings`,
        {
          method: "PUT",
          body: {
            allow_invalid_upstream_tls: pendingTlsValue,
            reason: tlsReason.trim(),
          },
        },
      );
      setTlsSettings(updated);
      setTlsDialogOpen(false);
      setTlsReason("");
      setNotice(
        updated.allow_invalid_upstream_tls
          ? "Invalid upstream TLS is now ALLOWED for this project (lab override audited)."
          : "Strict upstream TLS verification restored.",
      );
    } catch (err) {
      setActionError(err);
    } finally {
      setBusy(false);
    }
  };

  const handleCopySecret = async () => {
    if (!mintedSecret || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(mintedSecret.secret);
      setNotice("Proxy credential secret copied to clipboard.");
    } catch {
      setNotice("Select and copy the secret manually.");
    }
  };

  if (loading) {
    return (
      <p className="text-sm text-[#93a4bc]" role="status">
        Loading proxy and CA settings...
      </p>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h1 id="main-heading" tabIndex={-1} className="text-2xl font-semibold text-[#e6edf6]">
            Proxy &amp; CA Setup
          </h1>
          {project ? (
            <div className="flex items-center gap-2">
              <StatusBadge tone="neutral" label={project.slug} />
              {project.status !== "active" ? (
                <StatusBadge tone="warn" label={project.status} />
              ) : null}
            </div>
          ) : null}
        </div>
        <ProjectTabs
          projectId={projectId}
          active="proxy"
          projectRole={project?.project_role}
          navigate={navigate}
        />
      </div>

      <ErrorBanner error={error} title="Unable to load Proxy & CA settings" />
      <ErrorBanner error={actionError} />
      {notice ? (
        <div
          role="status"
          className="rounded-lg border border-emerald-800 bg-[#0d271f] px-4 py-3 text-sm text-emerald-100"
        >
          {notice}
        </div>
      ) : null}

      {isAuditor ? (
        <div
          role="alert"
          className="rounded-lg border border-amber-800 bg-[#2a210c] px-4 py-3 text-sm text-amber-100"
        >
          Auditors cannot access proxy credentials, CA certificates, or proxy configuration.
        </div>
      ) : !error && project ? (
        <>
          <section className="bl-card flex flex-col gap-3" aria-labelledby="proxy-conn-heading">
            <h2 id="proxy-conn-heading" className="text-lg font-semibold text-[#e6edf6]">
              Client Proxy Configuration
            </h2>
            <p className="text-sm text-[#93a4bc]">
              Configure your HTTP/HTTPS client or browser to route scoped traffic through the
              loopback-only BreachLab proxy. Use any non-empty username and your project proxy
              credential secret as the password.
            </p>
            <dl className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-sm">
              <div className="rounded border border-[#263244] bg-[#0b1016] p-3">
                <dt className="text-xs text-[#93a4bc]">Proxy Host</dt>
                <dd className="mt-1 bl-mono text-[#e6edf6]">127.0.0.1</dd>
              </div>
              <div className="rounded border border-[#263244] bg-[#0b1016] p-3">
                <dt className="text-xs text-[#93a4bc]">Proxy Port</dt>
                <dd className="mt-1 bl-mono text-[#e6edf6]">8888</dd>
              </div>
              <div className="rounded border border-[#263244] bg-[#0b1016] p-3">
                <dt className="text-xs text-[#93a4bc]">Proxy Auth</dt>
                <dd className="mt-1 text-[#e6edf6]">Basic (username ignored, secret as password)</dd>
              </div>
            </dl>
            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                className="bl-btn bl-btn-secondary"
                onClick={() => void handleDownloadPac()}
              >
                Download PAC file
              </button>
              <span className="self-center text-xs text-[#93a4bc]">
                Routes only in-scope hosts via proxy; contains zero credentials or DNS lookups.
              </span>
            </div>
          </section>

          <section className="bl-card flex flex-col gap-4" aria-labelledby="ca-heading">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 id="ca-heading" className="text-lg font-semibold text-[#e6edf6]">
                  Per-Project CA Certificate
                </h2>
                <p className="text-sm text-[#93a4bc]">
                  Private key is DEK-encrypted at rest and never downloadable by any role.
                </p>
              </div>
              {isOwnerOrAdmin ? (
                <div className="flex flex-wrap gap-2">
                  {!caResp?.ca ? (
                    <button
                      type="button"
                      className="bl-btn bl-btn-primary"
                      disabled={busy || project.status !== "active"}
                      onClick={() => void handleGenerateCa()}
                    >
                      Generate CA
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="bl-btn bl-btn-danger"
                      disabled={busy || project.status !== "active"}
                      onClick={() => setRotateOpen(true)}
                    >
                      Rotate CA
                    </button>
                  )}
                </div>
              ) : null}
            </div>

            {!caResp?.ca ? (
              <p className="text-sm text-[#93a4bc]">
                No active CA certificate exists for this project yet.
                {isOwnerOrAdmin
                  ? " Generate one to inspect HTTPS traffic."
                  : " Ask a Project Owner or Admin to generate one."}
              </p>
            ) : (
              <div className="flex flex-col gap-4">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusBadge
                    tone={caResp.ca.expired ? "danger" : caResp.ca.expires_soon ? "warn" : "ok"}
                    label={
                      caResp.ca.expired
                        ? "Expired"
                        : caResp.ca.expires_soon
                          ? `Expires in ${caResp.ca.days_remaining}d`
                          : `Active (${caResp.ca.days_remaining}d remaining)`
                    }
                  />
                  <StatusBadge tone="accent" label={caResp.ca.algorithm} />
                </div>
                {caResp.ca.expires_soon || caResp.ca.expired ? (
                  <p role="status" className="text-sm text-amber-200">
                    Warning: this project CA certificate expires soon or has expired. Rotate it to
                    maintain HTTPS interception.
                  </p>
                ) : null}
                <dl className="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm">
                  <div className="rounded border border-[#263244] bg-[#0b1016] p-3">
                    <dt className="text-xs text-[#93a4bc]">Common Name</dt>
                    <dd className="mt-1 bl-mono text-[#e6edf6] break-all">
                      {caResp.ca.common_name}
                    </dd>
                  </div>
                  <div className="rounded border border-[#263244] bg-[#0b1016] p-3">
                    <dt className="text-xs text-[#93a4bc]">SHA-256 Fingerprint</dt>
                    <dd className="mt-1 bl-mono text-xs text-[#e6edf6] break-all">
                      {caResp.ca.cert_fingerprint_sha256}
                    </dd>
                  </div>
                  <div className="rounded border border-[#263244] bg-[#0b1016] p-3">
                    <dt className="text-xs text-[#93a4bc]">Valid From</dt>
                    <dd className="mt-1 text-[#e6edf6]">{formatUtc(caResp.ca.not_before)}</dd>
                  </div>
                  <div className="rounded border border-[#263244] bg-[#0b1016] p-3">
                    <dt className="text-xs text-[#93a4bc]">Valid Until</dt>
                    <dd className="mt-1 text-[#e6edf6]">{formatUtc(caResp.ca.not_after)}</dd>
                  </div>
                </dl>
                {canProxy ? (
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      className="bl-btn bl-btn-secondary"
                      onClick={() => void handleDownloadCa("pem")}
                    >
                      Download .pem
                    </button>
                    <button
                      type="button"
                      className="bl-btn bl-btn-secondary"
                      onClick={() => void handleDownloadCa("crt")}
                    >
                      Download .crt
                    </button>
                    <button
                      type="button"
                      className="bl-btn bl-btn-secondary"
                      onClick={() => void handleDownloadCa("der")}
                    >
                      Download .der
                    </button>
                  </div>
                ) : (
                  <p className="text-xs text-[#93a4bc]">
                    Viewers cannot download the CA certificate or proxy credentials.
                  </p>
                )}
              </div>
            )}
          </section>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <section className="bl-card flex flex-col gap-4" aria-labelledby="creds-heading">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 id="creds-heading" className="text-lg font-semibold text-[#e6edf6]">
                  Proxy Credentials
                </h2>
                {canProxy ? (
                  <button
                    type="button"
                    className="bl-btn bl-btn-primary"
                    disabled={busy || project.status !== "active"}
                    onClick={() => void handleMintCredential()}
                  >
                    Mint / rotate credential
                  </button>
                ) : null}
              </div>
              <p className="text-sm text-[#93a4bc]">
                One active credential per user/project (12 h max TTL, bound to this session).
              </p>
              {mintedSecret ? (
                <div
                  role="status"
                  className="rounded-lg border border-amber-800 bg-[#2a210c] p-3 text-sm text-amber-100 flex flex-col gap-2"
                >
                  <span className="font-semibold">
                    Credential secret (shown once only — never stored in browser storage):
                  </span>
                  <code className="bl-mono text-xs break-all select-all">
                    {mintedSecret.secret}
                  </code>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      className="bl-btn bl-btn-secondary"
                      onClick={() => void handleCopySecret()}
                    >
                      Copy secret
                    </button>
                    <button
                      type="button"
                      className="bl-btn bl-btn-secondary"
                      onClick={() => setMintedSecret(null)}
                    >
                      Hide secret
                    </button>
                  </div>
                </div>
              ) : null}
              {!canProxy ? (
                <p className="text-sm text-[#93a4bc]">
                  Viewers cannot mint or view proxy credentials.
                </p>
              ) : creds.length === 0 ? (
                <p className="text-sm text-[#93a4bc]">No proxy credentials minted yet.</p>
              ) : (
                <ul className="flex flex-col gap-2 list-none p-0 m-0">
                  {creds.map((c) => (
                    <li
                      key={c.credential_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#263244] bg-[#0b1016] px-3 py-2 text-xs"
                    >
                      <div>
                        <span className="bl-mono text-[#e6edf6]">
                          {c.credential_id.slice(0, 8)}
                        </span>{" "}
                        <span className="text-[#93a4bc]">expires {formatUtc(c.expires_at)}</span>
                      </div>
                      {!c.revoked_at ? (
                        <button
                          type="button"
                          className="bl-btn bl-btn-danger"
                          disabled={busy}
                          onClick={() => void handleRevokeCredential(c.credential_id)}
                        >
                          Revoke
                        </button>
                      ) : (
                        <StatusBadge tone="neutral" label="Revoked" />
                      )}
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="bl-card flex flex-col gap-4" aria-labelledby="tls-heading">
              <h2 id="tls-heading" className="text-lg font-semibold text-[#e6edf6]">
                Upstream TLS Verification
              </h2>
              <p className="text-sm text-[#93a4bc]">
                Strict TLS certificate validation is enabled by default. Allowing invalid upstream
                certificates is a lab-only override requiring MFA step-up and a written reason.
              </p>
              <div className="flex items-center gap-2">
                <StatusBadge
                  tone={tlsSettings?.allow_invalid_upstream_tls ? "warn" : "ok"}
                  label={
                    tlsSettings?.allow_invalid_upstream_tls
                      ? "LAB_OVERRIDE: invalid upstream TLS allowed"
                      : "Strict upstream TLS enforced"
                  }
                />
              </div>
              {isOwnerOrAdmin ? (
                <button
                  type="button"
                  className={
                    tlsSettings?.allow_invalid_upstream_tls
                      ? "bl-btn bl-btn-primary self-start"
                      : "bl-btn bl-btn-danger self-start"
                  }
                  disabled={busy || project.status !== "active"}
                  onClick={() => {
                    setPendingTlsValue(!tlsSettings?.allow_invalid_upstream_tls);
                    setTlsReason("");
                    setTlsDialogOpen(true);
                  }}
                >
                  {tlsSettings?.allow_invalid_upstream_tls
                    ? "Restore strict TLS"
                    : "Allow invalid upstream TLS"}
                </button>
              ) : null}
            </section>
          </div>
        </>
      ) : null}

      <ConfirmDialog
        open={rotateOpen}
        title="Rotate Project CA Certificate?"
        description="Rotating immediately invalidates the active CA in proxy memory, terminates in-flight HTTPS sessions within 5 seconds, and requires clients to trust the new public certificate. Requires MFA step-up."
        confirmLabel="Rotate CA"
        danger
        busy={busy}
        onConfirm={handleRotateCa}
        onClose={() => setRotateOpen(false)}
      />

      <dialog
        ref={tlsDialogRef}
        aria-labelledby="tls-dlg-title"
        onClose={() => {
          if (tlsDialogRef.current) tlsDialogRef.current.returnValue = "";
          if (tlsDialogOpen) setTlsDialogOpen(false);
        }}
      >
        <form onSubmit={handleTlsSubmit} className="p-6 flex flex-col gap-4">
          <h1 id="tls-dlg-title" className="text-lg font-semibold text-[#e6edf6]">
            {pendingTlsValue
              ? "Allow invalid upstream TLS (Lab Override)?"
              : "Restore strict upstream TLS?"}
          </h1>
          <p className="text-sm text-[#93a4bc]">
            {pendingTlsValue
              ? "Disabling certificate verification exposes upstream proxy traffic to MITM against targets with untrusted certs. Audited and requires MFA step-up."
              : "Restores standard certificate and hostname verification for all upstream targets."}
          </p>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="tls-reason-input" className="text-sm font-medium text-[#e6edf6]">
              Reason <span aria-hidden="true">*</span>
            </label>
            <input
              id="tls-reason-input"
              type="text"
              required
              maxLength={500}
              className="bl-input"
              value={tlsReason}
              onChange={(e) => setTlsReason(e.target.value)}
            />
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              className="bl-btn bl-btn-secondary"
              autoFocus
              disabled={busy}
              onClick={() => tlsDialogRef.current?.close()}
            >
              Cancel
            </button>
            <button
              type="submit"
              className={`bl-btn ${pendingTlsValue ? "bl-btn-danger" : "bl-btn-primary"}`}
              disabled={busy || !tlsReason.trim()}
            >
              {busy ? "Saving..." : "Confirm change"}
            </button>
          </div>
        </form>
      </dialog>
    </div>
  );
}

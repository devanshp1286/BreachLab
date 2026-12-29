import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { ApiError, apiRequest, registerApiHandlers, setCsrfToken } from "../lib/api";
import type {
  LoginResponse,
  MeProfile,
  MfaEnrollConfirmResponse,
  MfaVerifyResponse,
  SessionBootstrapResponse,
  SessionState,
} from "../lib/types";

interface AuthContextValue {
  status: "loading" | "unauthenticated" | SessionState;
  me: MeProfile | null;
  authNotice: string | null;
  pendingRecoveryCodes: string[] | null;
  lowRecoveryWarning: boolean;
  stepUpOpen: boolean;
  clearAuthNotice: () => void;
  clearPendingRecoveryCodes: () => void;
  refreshMe: () => Promise<MeProfile | null>;
  completeLogin: (resp: LoginResponse) => Promise<void>;
  completeMfaEnroll: (resp: MfaEnrollConfirmResponse) => void;
  acknowledgeRecoveryCodes: () => Promise<void>;
  completeMfaVerify: (resp: MfaVerifyResponse) => Promise<void>;
  logout: () => Promise<void>;
  forceSignOutLocal: (notice?: string) => void;
  requestStepUp: () => Promise<boolean>;
  resolveStepUp: (verified: boolean, freshCsrf?: string) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({
  children,
  onForceRedirect,
}: {
  children: ReactNode;
  onForceRedirect: (to: string) => void;
}) {
  const [status, setStatus] = useState<"loading" | "unauthenticated" | SessionState>("loading");
  const [me, setMe] = useState<MeProfile | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [pendingRecoveryCodes, setPendingRecoveryCodes] = useState<string[] | null>(null);
  const [lowRecoveryWarning, setLowRecoveryWarning] = useState(false);
  const [stepUpOpen, setStepUpOpen] = useState(false);

  const stepUpResolversRef = useRef<Array<(ok: boolean) => void>>([]);

  const closeAllStepUp = useCallback((result: boolean) => {
    setStepUpOpen(false);
    const resolvers = stepUpResolversRef.current;
    stepUpResolversRef.current = [];
    for (const r of resolvers) {
      r(result);
    }
  }, []);

  const forceSignOutLocal = useCallback(
    (notice?: string) => {
      setCsrfToken(null);
      setMe(null);
      setPendingRecoveryCodes(null);
      setLowRecoveryWarning(false);
      closeAllStepUp(false);
      setStatus("unauthenticated");
      if (notice) {
        setAuthNotice(notice);
      }
      onForceRedirect("/login");
    },
    [closeAllStepUp, onForceRedirect],
  );

  const requestStepUp = useCallback((): Promise<boolean> => {
    return new Promise<boolean>((resolve) => {
      stepUpResolversRef.current.push(resolve);
      setStepUpOpen(true);
    });
  }, []);

  const resolveStepUp = useCallback(
    (verified: boolean, freshCsrf?: string) => {
      if (verified && freshCsrf) {
        setCsrfToken(freshCsrf);
        setMe((prev) => (prev ? { ...prev, step_up_active: true } : prev));
      }
      closeAllStepUp(verified);
    },
    [closeAllStepUp],
  );

  useEffect(() => {
    registerApiHandlers({
      onUnauthenticated: (code, msg) => {
        if (code === "SESSION_EXPIRED") {
          forceSignOutLocal(msg || "Your session has expired. Please sign in again.");
        } else {
          forceSignOutLocal("Your session is no longer active. Please sign in again.");
        }
      },
      onStepUpRequired: requestStepUp,
    });
    return () => {
      registerApiHandlers({ onUnauthenticated: null, onStepUpRequired: null });
    };
  }, [forceSignOutLocal, requestStepUp]);

  const refreshMe = useCallback(async (): Promise<MeProfile | null> => {
    try {
      const profile = await apiRequest<MeProfile>("/api/v1/me");
      setMe(profile);
      setLowRecoveryWarning(profile.low_recovery_codes_warning);
      return profile;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        return null;
      }
      throw err;
    }
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const boot = await apiRequest<SessionBootstrapResponse>("/api/v1/auth/session", {
          skipAuthRedirect: true,
          skipStepUpPrompt: true,
        });
        if (!active) return;
        setCsrfToken(boot.csrf_token);
        if (boot.state === "active") {
          const profile = await apiRequest<MeProfile>("/api/v1/me", {
            skipAuthRedirect: true,
          });
          if (!active) return;
          setMe(profile);
          setLowRecoveryWarning(profile.low_recovery_codes_warning);
        } else {
          setMe(null);
        }
        setStatus(boot.state);
      } catch (err) {
        if (!active) return;
        setCsrfToken(null);
        setMe(null);
        if (err instanceof ApiError && err.errorCode === "SESSION_EXPIRED") {
          setAuthNotice(err.message || "Your session has expired. Please sign in again.");
        }
        setStatus("unauthenticated");
      }
    })();
    return () => {
      active = false;
    };
  }, []);

  const completeLogin = useCallback(
    async (resp: LoginResponse) => {
      setAuthNotice(null);
      setCsrfToken(resp.csrf_token);
      if (resp.state === "active") {
        await refreshMe();
      } else {
        setMe(null);
      }
      setStatus(resp.state);
    },
    [refreshMe],
  );

  const completeMfaEnroll = useCallback((resp: MfaEnrollConfirmResponse) => {
    setCsrfToken(resp.csrf_token);
    if (resp.recovery_codes && resp.recovery_codes.length > 0) {
      // Keep user on enrollment page strictly until they acknowledge the once-only recovery codes.
      setPendingRecoveryCodes(resp.recovery_codes);
      setStatus("enrollment_only");
    } else {
      setPendingRecoveryCodes(null);
      setStatus("active");
    }
  }, []);

  const acknowledgeRecoveryCodes = useCallback(async () => {
    setPendingRecoveryCodes(null);
    await refreshMe();
    setStatus("active");
    onForceRedirect("/projects");
  }, [onForceRedirect, refreshMe]);

  const completeMfaVerify = useCallback(
    async (resp: MfaVerifyResponse) => {
      setAuthNotice(null);
      setCsrfToken(resp.csrf_token);
      setLowRecoveryWarning(resp.low_recovery_codes_warning);
      await refreshMe();
      setStatus(resp.state);
      onForceRedirect("/projects");
    },
    [onForceRedirect, refreshMe],
  );

  const logout = useCallback(async () => {
    try {
      await apiRequest<{ logged_out: boolean }>("/api/v1/auth/logout", {
        method: "POST",
        skipAuthRedirect: true,
        skipStepUpPrompt: true,
      });
    } catch {
      // Always clear local in-memory state even if session already expired server-side.
    }
    forceSignOutLocal();
  }, [forceSignOutLocal]);

  return (
    <AuthContext.Provider
      value={{
        status,
        me,
        authNotice,
        pendingRecoveryCodes,
        lowRecoveryWarning,
        stepUpOpen,
        clearAuthNotice: () => setAuthNotice(null),
        clearPendingRecoveryCodes: () => setPendingRecoveryCodes(null),
        refreshMe,
        completeLogin,
        completeMfaEnroll,
        acknowledgeRecoveryCodes,
        completeMfaVerify,
        logout,
        forceSignOutLocal,
        requestStepUp,
        resolveStepUp,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}

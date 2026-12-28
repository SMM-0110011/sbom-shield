import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api, onUnauthorized, refreshSession } from "../api/client.js";

const AuthContext = createContext(null);

// The session itself lives in an HttpOnly cookie that JavaScript cannot read.
// The app only keeps the signed-in user's name and role for display.
export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [checkingSession, setCheckingSession] = useState(true);

  useEffect(() => {
    let cancelled = false;
    api("/auth/session")
      .then(async (data) => {
        // access cookie expired but a refresh cookie exists: renew quietly
        if (!data.user && data.canRefresh && (await refreshSession())) return api("/auth/session");
        return data;
      })
      .then((data) => !cancelled && setUser(data.user || null))
      .catch(() => !cancelled && setUser(null))
      .finally(() => !cancelled && setCheckingSession(false));
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => onUnauthorized(() => setUser(null)), []);

  const login = useCallback(async (email, password) => {
    const data = await api("/auth/login", { method: "POST", body: { email, password } });
    if (data.twoFactorRequired) return { twoFactor: true, challenge: data.challenge };
    setUser(data.user);
    return {};
  }, []);

  const verifyTwoFactor = useCallback(async (challenge, input) => {
    const data = await api("/auth/2fa/verify", { method: "POST", body: { challenge, ...input } });
    setUser(data.user);
  }, []);

  const refreshUser = useCallback(async () => {
    const data = await api("/auth/me");
    setUser(data.user || data);
  }, []);

  const register = useCallback(async (name, email, password) => {
    const data = await api("/auth/register", { method: "POST", body: { name, email, password } });
    if (data.verificationRequired) return { verificationRequired: true };
    setUser(data.user);
    return {};
  }, []);

  const logout = useCallback(async () => {
    try {
      await api("/auth/logout", { method: "POST" });
    } finally {
      setUser(null);
    }
  }, []);

  const value = useMemo(
    () => ({ user, isAuthenticated: Boolean(user), checkingSession, login, register, logout, verifyTwoFactor, refreshUser }),
    [user, checkingSession, login, register, logout, verifyTwoFactor, refreshUser]
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}

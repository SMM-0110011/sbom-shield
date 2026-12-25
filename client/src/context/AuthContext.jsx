import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { api, setUnauthorizedHandler } from "../api.js";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [checkingSession, setCheckingSession] = useState(true);

  // On every page load / refresh, ask the server who the cookie belongs to
  useEffect(() => {
    let cancelled = false;
    setUnauthorizedHandler(() => setUser(null));
    api("/auth/session").then((r) => {
      if (cancelled) return;
      setUser(r.ok ? r.data.user || null : null);
      setCheckingSession(false);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const authenticate = useCallback(async (path, body) => {
    const r = await api(path, { method: "POST", body });
    if (r.ok) setUser(r.data.user);
    return r;
  }, []);

  const login = useCallback((email, password) => authenticate("/auth/login", { email, password }), [authenticate]);
  const register = useCallback((name, email, password) => authenticate("/auth/register", { name, email, password }), [authenticate]);
  const logout = useCallback(async () => {
    await api("/auth/logout", { method: "POST" });
    setUser(null);
  }, []);

  const value = useMemo(
    () => ({ user, isAuthenticated: Boolean(user), checkingSession, login, register, logout }),
    [user, checkingSession, login, register, logout]
  );
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}

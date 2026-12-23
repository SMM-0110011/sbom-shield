import { createContext, useContext, useEffect, useState, useCallback } from "react";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(() => localStorage.getItem("sbom_token") || "");
  const [user, setUser] = useState(() => {
    try {
      const raw = localStorage.getItem("sbom_user");
      return raw ? JSON.parse(raw) : null;
    } catch {
      return null;
    }
  });
  const [checkingSession, setCheckingSession] = useState(Boolean(localStorage.getItem("sbom_token")));

  const logout = useCallback(() => {
    localStorage.removeItem("sbom_token");
    localStorage.removeItem("sbom_user");
    setToken("");
    setUser(null);
  }, []);

  const persistSession = useCallback((nextToken, nextUser) => {
    localStorage.setItem("sbom_token", nextToken);
    localStorage.setItem("sbom_user", JSON.stringify(nextUser));
    setToken(nextToken);
    setUser(nextUser);
  }, []);

  const authHeaders = useCallback(
    (extra = {}) => ({
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...extra,
    }),
    [token]
  );

  // Verify stored JWT on page load / refresh
  useEffect(() => {
    if (!token) {
      setCheckingSession(false);
      return;
    }
    let cancelled = false;
    setCheckingSession(true);
    fetch("/api/auth/me", { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => {
        if (res.status === 401) throw new Error("Session expired");
        return res.json();
      })
      .then((data) => {
        if (!cancelled && data?.user) {
          setUser(data.user);
          localStorage.setItem("sbom_user", JSON.stringify(data.user));
        }
      })
      .catch(() => {
        if (!cancelled) logout();
      })
      .finally(() => {
        if (!cancelled) setCheckingSession(false);
      });
    return () => {
      cancelled = true;
    };
  }, [token, logout]);

  const value = {
    token,
    user,
    isAuthenticated: Boolean(token && user),
    checkingSession,
    persistSession,
    logout,
    authHeaders,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}

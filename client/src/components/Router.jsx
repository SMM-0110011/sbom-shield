import { createContext, useContext, useEffect, useState, useCallback } from "react";
import { useAuth } from "../context/AuthContext.jsx";

const RouterContext = createContext(null);

export function Router({ children }) {
  const [path, setPath] = useState(() => window.location.pathname || "/");

  useEffect(() => {
    const onPopState = () => setPath(window.location.pathname || "/");
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const navigate = useCallback((to, { replace = false } = {}) => {
    if (replace) window.history.replaceState({}, "", to);
    else window.history.pushState({}, "", to);
    setPath(to);
  }, []);

  return (
    <RouterContext.Provider value={{ path, navigate }}>
      {children}
    </RouterContext.Provider>
  );
}

export function useRouter() {
  const ctx = useContext(RouterContext);
  if (!ctx) throw new Error("useRouter must be used inside <Router>");
  return ctx;
}

export function ProtectedRoute({ children }) {
  const { isAuthenticated, checkingSession } = useAuth();
  const { navigate } = useRouter();

  useEffect(() => {
    if (!checkingSession && !isAuthenticated) {
      navigate("/login", { replace: true });
    }
  }, [checkingSession, isAuthenticated, navigate]);

  if (checkingSession) {
    return (
      <div className="state-box">
        <div className="spinner" />
        <p>Checking session...</p>
      </div>
    );
  }
  if (!isAuthenticated) return null;
  return children;
}

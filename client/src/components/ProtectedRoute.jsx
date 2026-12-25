import { Navigate, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../context/AuthContext.jsx";
import { LoadingState } from "./LoadingState.jsx";

// Only signed-in users reach the pages inside this route
export default function ProtectedRoute() {
  const { isAuthenticated, checkingSession } = useAuth();
  const location = useLocation();
  if (checkingSession) return <LoadingState message="Checking session..." />;
  if (!isAuthenticated) return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  return <Outlet />;
}

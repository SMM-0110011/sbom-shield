import { Link, Navigate, Outlet, Route, Routes } from "react-router-dom";
import AuthPage from "./components/AuthPage.jsx";
import Navbar from "./components/Navbar.jsx";
import ProtectedRoute from "./components/ProtectedRoute.jsx";
import { WorkspaceProvider } from "./context/WorkspaceContext.jsx";
import DashboardPage from "./pages/DashboardPage.jsx";
import SettingsPage from "./pages/SettingsPage.jsx";
import PackagesPage from "./pages/PackagesPage.jsx";
import HistoryPage from "./pages/HistoryPage.jsx";
import AccountPage from "./pages/AccountPage.jsx";
import HelpPage from "./pages/HelpPage.jsx";
import { ForgotPasswordPage, ResetPasswordPage, VerifyEmailPage } from "./pages/RecoveryPages.jsx";

function Layout() {
  return (
    <WorkspaceProvider>
      <div className="app-shell">
        <Navbar />
        <main className="page-container">
          <Outlet />
        </main>
      </div>
    </WorkspaceProvider>
  );
}

function NotFound() {
  return (
    <div className="state-box">
      <h4>Page not found</h4>
      <p className="muted">That address does not exist.</p>
      <Link to="/dashboard" className="btn-primary" style={{ display: "inline-block", marginTop: 10 }}>Back to dashboard</Link>
    </div>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<AuthPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route path="/reset-password" element={<ResetPasswordPage />} />
      <Route path="/verify-email" element={<VerifyEmailPage />} />
      <Route element={<ProtectedRoute />}>
        <Route element={<Layout />}>
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/packages" element={<PackagesPage />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="/account" element={<AccountPage />} />
          <Route path="/settings" element={<SettingsPage />} />
          <Route path="/help" element={<HelpPage />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Route>
      <Route path="/" element={<Navigate to="/dashboard" replace />} />
    </Routes>
  );
}

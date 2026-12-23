# Changelog

## 2.5.0 (2026-12-19)
### Security Fixes
- Removed `server/.env` from distribution archive; added `CORS_ORIGIN` and `NODE_ENV` to `server/.env.example`.
- Locked `POST /api/auth/register` so every public signup receives the `developer` role regardless of request body.
- Restricted CORS to explicit origins from `CORS_ORIGIN` (defaulting to `http://localhost:5173` and `http://127.0.0.1:5173`).
- Added HTTP security headers middleware (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, production HSTS).
- Added general per-IP API rate limiter (`180 req/min` default) alongside login failure lockout.
- Stripped `ciApiKey` from project responses for non-owner/non-lead collaborators.

### Architecture & Valuation Checklist Upgrades
- Added `server/controllers/` (`authController`, `projectController`, `scanController`, `findingController`).
- Added `server/middleware/errorHandler.js` (`asyncHandler`, `notFoundHandler`, `errorHandler`) and `validate.js`.
- Added `PUT /api/projects/:projectId`, `DELETE /api/projects/:projectId`, `DELETE /api/scans/:scanId`, `DELETE /api/projects/:projectId/members/:memberId`, `GET /api/projects/:projectId`, and `GET /api/auth/me`.
- Added Mongoose indexes and DB-level filtering, sorting, and pagination.
- Added realistic seed script (`server/scripts/seed.js`) and Postman collection (`docs/SBOMShield_v2.5.0.postman_collection.json`).
- Refactored React frontend into `AuthContext.jsx`, `Router.jsx` (`ProtectedRoute`), `Navbar.jsx`, `AuthPage.jsx`, `FindingsTable.jsx`, `FindingDrawer.jsx`, `SettingsPanel.jsx`, and `LoadingState.jsx`.
- Added responsive mobile & laptop CSS and 6 new unit tests (20/20 total passing).

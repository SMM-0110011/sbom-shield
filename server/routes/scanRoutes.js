const express = require("express");
const multer = require("multer");
const authMiddleware = require("../middleware/auth");
const createRateLimiter = require("../middleware/rateLimiter");
const { asyncHandler } = require("../middleware/errorHandler");
const {
  validateProjectCreate,
  validateProjectUpdate,
  validateInvite,
  validateGithubScan,
  validateFindingUpdate,
} = require("../middleware/validate");
const projectCtrl = require("../controllers/projectController");
const scanCtrl = require("../controllers/scanController");
const findingCtrl = require("../controllers/findingController");
const inventoryCtrl = require("../controllers/inventoryController");

const router = express.Router();
const { isSupportedUpload, UPLOAD_HELP } = require("../utils/uploadTypes");
const { httpError } = require("../utils/http");
const crypto = require("crypto");
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024, files: 1 },
  // Only dependency files are accepted; anything else is refused before it is read into memory
  fileFilter: (_req, file, cb) =>
    isSupportedUpload(file.originalname) ? cb(null, true) : cb(httpError(400, `Unsupported file type "${file.originalname}". ${UPLOAD_HELP}`)),
});

// Scans call several outside services, so they get a tighter limit than normal requests
// Two layers: a generous per-address limit (it also covers wrong keys) and a per-key limit for each pipeline
const ciIpLimiter = createRateLimiter({ max: 300, windowMs: 10 * 60 * 1000, message: "Too many CI requests from this address. Try again in a few minutes." });
const keyDigest = (req) => crypto.createHash("sha256").update(String(req.headers["x-api-key"] || "")).digest("hex").slice(0, 16);
const ciLimiter = createRateLimiter({
  max: 60,
  windowMs: 10 * 60 * 1000,
  keyFn: (req) => (req.headers["x-api-key"] ? `key:${keyDigest(req)}` : `ip:${req.ip}`),
  message: "CI scan limit reached. Try again in a few minutes.",
});
const scanLimiter = createRateLimiter({
  max: 30,
  windowMs: 10 * 60 * 1000,
  keyFn: (req) => `user:${req.user?.id || req.ip}`,
  message: "Scan limit reached (30 per 10 minutes). Please wait before scanning again.",
});

// Guard malformed MongoDB ObjectIds across all parameterized routes
for (const name of ["projectId", "scanId", "findingId", "memberId"]) {
  router.param(name, (req, res, next, id) =>
    /^[a-f0-9]{24}$/i.test(id) ? next() : res.status(404).json({ error: "Not found" })
  );
}

// CI/CD quality gate, authenticated with a project API key instead of a login
router.post("/ci/scan", ciIpLimiter, ciLimiter, upload.single("lockfile"), asyncHandler(scanCtrl.ciScan));

// Everything below needs a valid session
router.use(authMiddleware);

// Projects (CRUD) and team
router.get("/projects", asyncHandler(projectCtrl.listProjects));
router.post("/projects", validateProjectCreate, asyncHandler(projectCtrl.createProject));
router.get("/projects/:projectId", asyncHandler(projectCtrl.getProject));
router.put("/projects/:projectId", validateProjectUpdate, asyncHandler(projectCtrl.updateProject));
router.patch("/projects/:projectId", validateProjectUpdate, asyncHandler(projectCtrl.updateProject));
router.delete("/projects/:projectId", asyncHandler(projectCtrl.deleteProject));
router.post("/projects/:projectId/members", validateInvite, asyncHandler(projectCtrl.inviteMember));
router.delete("/projects/:projectId/members/:memberId", asyncHandler(projectCtrl.removeMember));
router.post("/projects/:projectId/rotate-key", asyncHandler(projectCtrl.rotateCiKey));
router.get("/projects/:projectId/activity", asyncHandler(projectCtrl.getActivity));
router.get("/history", asyncHandler(require("../controllers/historyController").getHistory));
router.get("/projects/:projectId/trend", asyncHandler(scanCtrl.getTrend));

// All packages across every project the user can open
router.get("/packages", asyncHandler(inventoryCtrl.listAllPackages));
router.get("/packages/export", asyncHandler(inventoryCtrl.exportAllPackages));

// Scans and exports
router.get("/projects/:projectId/scans", asyncHandler(scanCtrl.listScans));
router.post("/scans/:projectId", scanLimiter, upload.single("lockfile"), asyncHandler(scanCtrl.uploadScan));
router.post("/scans/:projectId/github", scanLimiter, validateGithubScan, asyncHandler(scanCtrl.githubScan));
// (compare must be declared before /scans/:scanId, or "compare" would be read as a scan id)
router.get("/scans/signing-key", asyncHandler(scanCtrl.signingKey));
router.get("/scans/compare", asyncHandler(scanCtrl.compareScans));
router.get("/scans/:scanId", asyncHandler(scanCtrl.getScan));
router.patch("/scans/:scanId/findings", asyncHandler(findingCtrl.bulkUpdateFindings));
router.delete("/scans/:scanId", asyncHandler(scanCtrl.deleteScan));
router.get("/scans/:scanId/export", asyncHandler(scanCtrl.exportScan));

// Findings: triage and automatic fix pull request
router.patch("/findings/:findingId", validateFindingUpdate, asyncHandler(findingCtrl.updateFinding));
router.post("/findings/:findingId/create-pr", scanLimiter, asyncHandler(findingCtrl.createRemediationPr));

module.exports = router;

const express = require("express");
const multer = require("multer");
const authMiddleware = require("../middleware/auth");
const { asyncHandler } = require("../middleware/errorHandler");
const { validateProjectCreate } = require("../middleware/validate");
const projectCtrl = require("../controllers/projectController");
const scanCtrl = require("../controllers/scanController");
const findingCtrl = require("../controllers/findingController");

const router = express.Router();
const ALLOWED_UPLOAD = /\.(json|txt|lock|mod|xml|cdx)$/i;
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) =>
    ALLOWED_UPLOAD.test(file.originalname)
      ? cb(null, true)
      : cb(Object.assign(new Error("Unsupported file type. Upload a lockfile, requirements.txt, go.mod, pom.xml or CycloneDX JSON."), { status: 400 })),
});

// Guard malformed MongoDB ObjectIds across all parameterized routes
for (const name of ["projectId", "scanId", "otherId", "findingId", "memberId"]) {
  router.param(name, (req, res, next, id) =>
    /^[a-f0-9]{24}$/i.test(id) ? next() : res.status(404).json({ error: "Not found" })
  );
}

// CI/CD quality-gate endpoint authenticated via x-api-key
router.post("/ci/scan", upload.single("lockfile"), asyncHandler(scanCtrl.ciScan));

// All routes below require a valid JWT
router.use(authMiddleware);

// Projects CRUD + Team/Policy
router.get("/projects", asyncHandler(projectCtrl.listProjects));
router.post("/projects", validateProjectCreate, asyncHandler(projectCtrl.createProject));
router.get("/projects/:projectId", asyncHandler(projectCtrl.getProject));
router.put("/projects/:projectId", asyncHandler(projectCtrl.updateProject));
router.patch("/projects/:projectId", asyncHandler(projectCtrl.updateProject));
router.delete("/projects/:projectId", asyncHandler(projectCtrl.deleteProject));
router.post("/projects/:projectId/members", asyncHandler(projectCtrl.inviteMember));
router.delete("/projects/:projectId/members/:memberId", asyncHandler(projectCtrl.removeMember));
router.post("/projects/:projectId/rotate-key", asyncHandler(projectCtrl.rotateCiKey));
router.get("/projects/:projectId/activity", asyncHandler(projectCtrl.getActivity));

// Scans CRUD + Exports
router.get("/projects/:projectId/scans", asyncHandler(scanCtrl.listScans));
router.post("/scans/:projectId", upload.single("lockfile"), asyncHandler(scanCtrl.uploadScan));
router.post("/scans/:projectId/github", asyncHandler(scanCtrl.githubScan));
router.get("/scans/:scanId", asyncHandler(scanCtrl.getScan));
router.delete("/scans/:scanId", asyncHandler(scanCtrl.deleteScan));
router.get("/scans/:scanId/compare/:otherId", asyncHandler(scanCtrl.compareScans));
router.patch("/scans/:scanId/findings", asyncHandler(findingCtrl.bulkUpdateFindings));
router.get("/scans/:scanId/export", asyncHandler(scanCtrl.exportScan));

// Findings Triage + Auto-PR
router.patch("/findings/:findingId", asyncHandler(findingCtrl.updateFinding));
router.post("/findings/:findingId/create-pr", asyncHandler(findingCtrl.createRemediationPr));

module.exports = router;

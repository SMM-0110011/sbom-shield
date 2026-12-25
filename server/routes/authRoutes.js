const express = require("express");
const authMiddleware = require("../middleware/auth");
const { asyncHandler } = require("../middleware/errorHandler");
const { validateRegister, validateLogin, validateChangePassword } = require("../middleware/validate");
const { register, login, logout, logoutAll, me, session, changePassword } = require("../controllers/authController");

const router = express.Router();

router.post("/register", validateRegister, asyncHandler(register));
router.post("/login", validateLogin, asyncHandler(login));
router.post("/logout", asyncHandler(logout));
router.post("/logout-all", authMiddleware, asyncHandler(logoutAll));
router.get("/session", asyncHandler(session));
router.get("/me", authMiddleware, asyncHandler(me));
router.post("/change-password", authMiddleware, validateChangePassword, asyncHandler(changePassword));

module.exports = router;

const express = require("express");
const authMiddleware = require("../middleware/auth");
const createRateLimiter = require("../middleware/rateLimiter");
const { asyncHandler } = require("../middleware/errorHandler");
const { validateRegister, validateLogin } = require("../middleware/validate");
const { register, login, logout, me, session, changePassword, logoutAll } = require("../controllers/authController");

const router = express.Router();

// Signup and login attempts are limited per IP on top of the failed-login lockout
const authLimiter = createRateLimiter({
    max: 40,
    windowMs: 15 * 60 * 1000,
    message: "Too many sign-in attempts from this address. Please wait a few minutes.",
});

router.post("/register", authLimiter, validateRegister, asyncHandler(register));
router.post("/login", authLimiter, validateLogin, asyncHandler(login));
router.post("/logout", asyncHandler(logout));
router.post("/password", authMiddleware, asyncHandler(changePassword));
router.post("/logout-all", authMiddleware, asyncHandler(logoutAll));
router.get("/me", authMiddleware, asyncHandler(me));
// Used on page load: answers 200 with {user:null} when nobody is signed in, so the browser console stays clean
router.get("/session", session(authMiddleware), asyncHandler(me));

module.exports = router;

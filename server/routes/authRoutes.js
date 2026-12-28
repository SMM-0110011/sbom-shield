const express = require("express");
const authMiddleware = require("../middleware/auth");
const createRateLimiter = require("../middleware/rateLimiter");
const { asyncHandler } = require("../middleware/errorHandler");
const { validateRegister, validateLogin, validateEmailOnly } = require("../middleware/validate");
const { register, login, logout, me, session, changePassword, logoutAll } = require("../controllers/authController");
const { refresh } = require("../controllers/sessionService");
const sec = require("../controllers/accountSecurityController");

const router = express.Router();

// Signup and login attempts are limited per IP on top of the failed-login lockout
const authLimiter = createRateLimiter({
    max: 40,
    windowMs: 15 * 60 * 1000,
    message: "Too many sign-in attempts from this address. Please wait a few minutes.",
});

router.post("/register", authLimiter, validateRegister, asyncHandler(register));
router.post("/login", authLimiter, validateLogin, asyncHandler(login));
router.post("/refresh", authLimiter, asyncHandler(refresh));
router.post("/logout", asyncHandler(logout));

// Emailed links: the limiter is per address, and every answer is the same whether or not the email has an account
const mailLimiter = createRateLimiter({ max: 8, windowMs: 60 * 60 * 1000, message: "Too many email requests from this address. Try again later." });
router.post("/forgot-password", mailLimiter, validateEmailOnly, asyncHandler(sec.forgotPassword));
router.post("/reset-password", authLimiter, asyncHandler(sec.resetPassword));
router.post("/verify-email", authLimiter, asyncHandler(sec.verifyEmail));
router.post("/resend-verification", mailLimiter, validateEmailOnly, asyncHandler(sec.resendVerification));

// Two-factor login (TOTP): the first step is /login, which answers {twoFactorRequired, challenge}
router.post("/2fa/verify", authLimiter, asyncHandler(sec.twoFactorLogin));
router.post("/2fa/setup", authMiddleware, asyncHandler(sec.twoFactorSetup));
router.post("/2fa/enable", authMiddleware, asyncHandler(sec.twoFactorEnable));
router.post("/2fa/disable", authMiddleware, asyncHandler(sec.twoFactorDisable));
router.post("/2fa/recovery-codes", authMiddleware, asyncHandler(sec.twoFactorNewRecoveryCodes));
router.post("/password", authMiddleware, asyncHandler(changePassword));
router.post("/logout-all", authMiddleware, asyncHandler(logoutAll));
router.get("/me", authMiddleware, asyncHandler(me));
// Used on page load: answers 200 with {user:null} when nobody is signed in, so the browser console stays clean
router.get("/session", session(authMiddleware), asyncHandler(me));

module.exports = router;

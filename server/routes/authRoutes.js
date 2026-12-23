const express = require("express");
const authMiddleware = require("../middleware/auth");
const { asyncHandler } = require("../middleware/errorHandler");
const { validateRegister, validateLogin } = require("../middleware/validate");
const { register, login, me } = require("../controllers/authController");

const router = express.Router();

router.post("/register", validateRegister, asyncHandler(register));
router.post("/login", validateLogin, asyncHandler(login));
router.get("/me", authMiddleware, asyncHandler(me));

module.exports = router;

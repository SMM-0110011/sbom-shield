const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const User = require("../models/User");

const createFailureLimiter = require("../middleware/failureLimiter");

const router = express.Router();
const loginLimiter = createFailureLimiter({ max: 5, windowMs: 15 * 60 * 1000 });

function signToken(user) {
  return jwt.sign(
    { id: user._id, email: user.email, name: user.name, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "7d" }
  );
}

router.post("/register", async (req, res) => {
  try {
    const { name, email, password, role } = req.body;
    if (!name || !email || !password) {
      return res.status(400).json({ error: "Name, email, and password are required" });
    }
    const existing = await User.findOne({ email: email.toLowerCase() });
    if (existing) return res.status(409).json({ error: "Email already registered" });

    const passwordHash = await bcrypt.hash(password, 10);
    const user = await User.create({
      name,
      email,
      passwordHash,
      role: role === "security_lead" ? "security_lead" : "developer",
    });

    res.status(201).json({
      token: signToken(user),
      user: { id: user._id, name: user.name, email: user.email, role: user.role },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const key = `${req.ip}|${String(email || "").toLowerCase()}`;
    const wait = loginLimiter.blockedFor(key);
    if (wait > 0) {
      res.set("Retry-After", String(Math.ceil(wait / 1000)));
      return res.status(429).json({ error: `Too many failed attempts. Try again in ${Math.ceil(wait / 60000)} minutes.` });
    }
    const user = await User.findOne({ email: String(email || "").toLowerCase() });
    const match = user && (await bcrypt.compare(String(password || ""), user.passwordHash));
    if (!match) {
      loginLimiter.fail(key);
      return res.status(401).json({ error: "Invalid credentials" });
    }
    loginLimiter.reset(key);

    res.json({
      token: signToken(user),
      user: { id: user._id, name: user.name, email: user.email, role: user.role },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

module.exports = router;

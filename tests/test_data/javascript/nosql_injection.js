// Vulnerable JavaScript file: NoSQL Injection
// CWE-943 | OWASP A03:2021 Injection

const express = require("express");
const router = express.Router();
const mongoose = require("mongoose");

const User = mongoose.model("User", { username: String, password: String, role: String });

// VULNERABILITY: NoSQL injection via unsanitised query object
router.post("/login", async (req, res) => {
  const { username, password } = req.body;
  // Attacker can send: { "username": {"$gt": ""}, "password": {"$gt": ""} }
  const user = await User.findOne({ username, password });
  if (user) {
    res.json({ message: "Logged in", user: user.username });
  } else {
    res.status(401).json({ error: "Invalid credentials" });
  }
});

// VULNERABILITY: $where with user input allows JS execution
router.get("/search", async (req, res) => {
  const { query } = req.query;
  const users = await User.find({
    $where: `this.username.indexOf('${query}') !== -1`,
  });
  res.json(users);
});

// VULNERABILITY: Unvalidated $regex from user input
router.get("/filter", async (req, res) => {
  const { pattern } = req.query;
  const users = await User.find({
    username: { $regex: pattern },
  });
  res.json(users);
});

module.exports = router;

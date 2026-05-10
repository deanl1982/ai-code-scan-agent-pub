// Vulnerable JavaScript file: Open Redirect
// CWE-601 | OWASP A01:2021 Broken Access Control

const express = require("express");
const router = express.Router();

// VULNERABILITY: Open redirect via query parameter
router.get("/redirect", (req, res) => {
  const target = req.query.url;
  res.redirect(target);
});

// VULNERABILITY: Open redirect via path parameter
router.get("/goto/:url", (req, res) => {
  const target = decodeURIComponent(req.params.url);
  res.redirect(302, target);
});

// VULNERABILITY: Open redirect after login
router.post("/login", (req, res) => {
  const { username, password, returnUrl } = req.body;
  // Assume authentication succeeds...
  // No validation on returnUrl — attacker can redirect to phishing site
  res.redirect(returnUrl || "/dashboard");
});

// VULNERABILITY: Header-based redirect without validation
router.get("/back", (req, res) => {
  const referer = req.headers.referer;
  res.redirect(referer || "/");
});

module.exports = router;

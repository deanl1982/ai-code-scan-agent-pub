// Vulnerable JavaScript file: Insecure JWT Handling
// CWE-347 | OWASP A02:2021 Cryptographic Failures

const jwt = require("jsonwebtoken");
const express = require("express");
const router = express.Router();

// VULNERABILITY: JWT signed with "none" algorithm accepted
function verifyTokenInsecure(token) {
  // algorithms not restricted — allows "none" algorithm attack
  return jwt.verify(token, "secret");
}

// VULNERABILITY: Weak secret for JWT signing
const JWT_SECRET = "secret";

router.post("/login", (req, res) => {
  const { username, password } = req.body;
  // Assume auth passes...
  // VULNERABILITY: No expiration set on token
  const token = jwt.sign({ username, role: "user" }, JWT_SECRET);
  res.json({ token });
});

// VULNERABILITY: JWT decoded without verification
router.get("/profile", (req, res) => {
  const token = req.headers.authorization?.split(" ")[1];
  // decode() does NOT verify the signature!
  const decoded = jwt.decode(token);
  res.json({ user: decoded });
});

// VULNERABILITY: Algorithm confusion — using HS256 with public key
const fs = require("fs");
const publicKey = fs.readFileSync("public.pem");

function verifyWithConfusion(token) {
  // Attacker can sign with HS256 using the public key
  return jwt.verify(token, publicKey);
}

module.exports = router;

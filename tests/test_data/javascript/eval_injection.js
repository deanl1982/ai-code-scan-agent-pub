// Vulnerable JavaScript file: eval() Injection
// CWE-95 | OWASP A03:2021 Injection

const express = require("express");
const router = express.Router();

// VULNERABILITY: eval() with user input
router.get("/calculate", (req, res) => {
  const expression = req.query.expr;
  try {
    const result = eval(expression);
    res.json({ result });
  } catch (e) {
    res.status(400).json({ error: "Invalid expression" });
  }
});

// VULNERABILITY: Function constructor with user input (equivalent to eval)
router.post("/transform", (req, res) => {
  const { code, data } = req.body;
  const transform = new Function("data", code);
  const result = transform(data);
  res.json({ result });
});

// VULNERABILITY: setTimeout with string argument (implicit eval)
router.post("/schedule", (req, res) => {
  const { callback, delay } = req.body;
  setTimeout(callback, delay);
  res.json({ status: "scheduled" });
});

// VULNERABILITY: vm.runInNewContext without proper sandboxing
const vm = require("vm");
router.post("/sandbox-run", (req, res) => {
  const { script } = req.body;
  const context = { result: null };
  vm.runInNewContext(script, context, { timeout: 1000 });
  res.json({ result: context.result });
});

module.exports = router;

// Vulnerable JavaScript file: Prototype Pollution
// CWE-1321 | OWASP A08:2021 Software and Data Integrity Failures

// VULNERABILITY: Deep merge without prototype check
function deepMerge(target, source) {
  for (const key in source) {
    if (typeof source[key] === "object" && source[key] !== null) {
      if (!target[key]) target[key] = {};
      deepMerge(target[key], source[key]);
    } else {
      target[key] = source[key];
    }
  }
  return target;
}

// VULNERABILITY: Object.assign with user-controlled input
function updateConfig(baseConfig, userInput) {
  return Object.assign(baseConfig, JSON.parse(userInput));
}

// VULNERABILITY: Bracket notation with user-controlled key
function setNestedValue(obj, path, value) {
  const keys = path.split(".");
  let current = obj;
  for (let i = 0; i < keys.length - 1; i++) {
    if (!current[keys[i]]) current[keys[i]] = {};
    current = current[keys[i]];
  }
  current[keys[keys.length - 1]] = value;
}

// VULNERABILITY: Lodash-style set without __proto__ check
function unsafeSet(object, path, value) {
  const segments = Array.isArray(path) ? path : path.split(".");
  let current = object;
  for (let i = 0; i < segments.length - 1; i++) {
    const segment = segments[i];
    if (current[segment] === undefined) {
      current[segment] = {};
    }
    current = current[segment];
  }
  current[segments[segments.length - 1]] = value;
  return object;
}

module.exports = { deepMerge, updateConfig, setNestedValue, unsafeSet };

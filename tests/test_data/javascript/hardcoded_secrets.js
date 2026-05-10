// Vulnerable JavaScript file: Hardcoded Secrets
// CWE-798 | OWASP A07:2021 Identification and Authentication Failures

// VULNERABILITY: Hardcoded API keys
const STRIPE_SECRET_KEY = "sk_test_FAKE_KEY_FOR_TESTING_0000000";
const SENDGRID_API_KEY = "SG.abc123def456ghi789jkl012mno345pqr678";
const GITHUB_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwxyz";

// VULNERABILITY: Hardcoded database connection string with credentials
const DATABASE_URL =
  "postgresql://admin:P@ssw0rd123@prod-db.example.com:5432/production";

// VULNERABILITY: Hardcoded JWT signing secret
const JWT_SECRET = "super-secret-key-that-should-not-be-here";

// VULNERABILITY: Hardcoded OAuth client secret
const OAUTH_CONFIG = {
  clientId: "my-app-client-id",
  clientSecret: "8f14e45f-ceea-367f-a27f-abc123def456",
  redirectUri: "https://myapp.com/callback",
};

// VULNERABILITY: Private key embedded in code
const PRIVATE_KEY = `-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHt3r3GKG3cBWT
NotARealKeyButLooksLikeOneForTestingPurposes
-----END RSA PRIVATE KEY-----`;

function sendEmail(to, subject, body) {
  // VULNERABILITY: Using hardcoded API key directly
  const sgMail = require("@sendgrid/mail");
  sgMail.setApiKey(SENDGRID_API_KEY);
  return sgMail.send({ to, from: "app@example.com", subject, text: body });
}

module.exports = { sendEmail, JWT_SECRET, OAUTH_CONFIG };

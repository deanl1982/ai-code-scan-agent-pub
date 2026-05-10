// Vulnerable JavaScript file: SQL Injection
// CWE-89 | OWASP A03:2021 Injection

const mysql = require("mysql");
const connection = mysql.createConnection({
  host: "localhost",
  user: "root",
  password: "password",
  database: "app",
});

// VULNERABILITY: String concatenation in SQL query
function getUserByName(name) {
  const query = "SELECT * FROM users WHERE name = '" + name + "'";
  return new Promise((resolve, reject) => {
    connection.query(query, (err, results) => {
      if (err) reject(err);
      resolve(results);
    });
  });
}

// VULNERABILITY: Template literal in SQL query
function getUserById(id) {
  const query = `SELECT * FROM users WHERE id = ${id}`;
  return new Promise((resolve, reject) => {
    connection.query(query, (err, results) => {
      if (err) reject(err);
      resolve(results);
    });
  });
}

// VULNERABILITY: SQL injection via order by clause
function listUsers(sortColumn) {
  const query = `SELECT * FROM users ORDER BY ${sortColumn}`;
  return new Promise((resolve, reject) => {
    connection.query(query, (err, results) => {
      if (err) reject(err);
      resolve(results);
    });
  });
}

module.exports = { getUserByName, getUserById, listUsers };

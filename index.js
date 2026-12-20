const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const http = require("http");
const _ = require("lodash");
const minimist = require("minimist");
const { exec } = require("child_process");

const app = express();
app.use(express.json());

// Intentional Vulnerability 1: Hardcoded Secret
const JWT_SECRET = "demo_hardcoded_jwt_secret_98765";

// Intentional Vulnerability 2: Reflected XSS
app.get("/greet", (req, res) => {
  const name = req.query.name || "Guest";
  res.send(`<h1>Hello, ${name}!</h1>`);
});

// Intentional Vulnerability 3: Prototype Pollution / Unsafe Merge (lodash 4.17.15)
app.post("/merge", (req, res) => {
  const target = {};
  _.merge(target, req.body);
  res.json({ merged: target });
});

// Intentional Vulnerability 4: Command Injection
app.get("/ping", (req, res) => {
  const host = req.query.host || "127.0.0.1";
  exec(`ping -n 1 ${host}`, (err, stdout) => {
    if (err) {
      return res.status(500).json({ error: err.message });
    }
    res.json({ output: stdout });
  });
});

// Intentional Vulnerability 5: Code Injection via eval
app.get("/calc", (req, res) => {
  const expr = req.query.expr || "1+1";
  const result = eval(expr);
  res.json({ result });
});

// Intentional Vulnerability 6: Path Traversal
app.get("/read", (req, res) => {
  const file = req.query.file || "package.json";
  const filePath = path.join(__dirname, file);
  fs.readFile(filePath, "utf8", (err, data) => {
    if (err) {
      return res.status(404).json({ error: err.message });
    }
    res.send(data);
  });
});

// Intentional Vulnerability 7: Open Redirect
app.get("/redirect", (req, res) => {
  const url = req.query.url || "/";
  res.redirect(url);
});

// Intentional Vulnerability 8: Weak Cryptography (MD5)
app.get("/hash", (req, res) => {
  const password = req.query.password || "123456";
  const hash = crypto.createHash("md5").update(password).digest("hex");
  res.json({ md5: hash });
});

// Intentional Vulnerability 9: Server-Side Request Forgery (SSRF)
app.get("/fetch", (req, res) => {
  const targetUrl = req.query.url || "http://127.0.0.1:3000/";
  http.get(targetUrl, (resp) => {
    res.json({ statusCode: resp.statusCode });
  }).on("error", (err) => {
    res.status(500).json({ error: err.message });
  });
});

// Intentional Vulnerability 10: ReDoS (User-controlled RegExp)
app.get("/match", (req, res) => {
  const pattern = req.query.pattern || "a+";
  const input = req.query.input || "aaa";
  const regex = new RegExp(pattern);
  res.json({ matched: regex.test(input) });
});

const args = minimist(process.argv.slice(2));
const port = args.port || 3000;

app.listen(port, "127.0.0.1", () => {
  console.log(`Demo vulnerable Node app listening on http://127.0.0.1:${port}`);
});

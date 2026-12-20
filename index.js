const express = require("express");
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

const args = minimist(process.argv.slice(2));
const port = args.port || 3000;

app.listen(port, "127.0.0.1", () => {
  console.log(`Demo vulnerable Node app listening on http://127.0.0.1:${port}`);
});

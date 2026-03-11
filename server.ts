import express from "express";
import { createServer as createViteServer } from "vite";
import Database from "better-sqlite3";
import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const db = new Database("smartlock.db");

// Initialize Database
db.exec(`
  CREATE TABLE IF NOT EXISTS scam_reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT,
    content TEXT,
    severity TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS user_stats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    score INTEGER DEFAULT 85,
    scans_performed INTEGER DEFAULT 0,
    threats_blocked INTEGER DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS learning_progress (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    module_id TEXT,
    completed BOOLEAN DEFAULT 0,
    score INTEGER DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE,
    password TEXT,
    name TEXT,
    language TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );
`);

// Seed initial stats if empty
const statsCount = db.prepare("SELECT COUNT(*) as count FROM user_stats").get() as { count: number };
if (statsCount.count === 0) {
  db.prepare("INSERT INTO user_stats (score, scans_performed, threats_blocked) VALUES (?, ?, ?)").run(92, 45, 12);
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json());

  // Auth Routes
  app.post("/api/auth/signup", (req, res) => {
    const { email, password, name } = req.body;
    try {
      const info = db.prepare("INSERT INTO users (email, password, name) VALUES (?, ?, ?)").run(email, password, name);
      res.json({ id: info.lastInsertRowid, email, name });
    } catch (error: any) {
      if (error.code === 'SQLITE_CONSTRAINT') {
        res.status(400).json({ error: "Email already exists" });
      } else {
        res.status(500).json({ error: "Internal server error" });
      }
    }
  });

  app.post("/api/auth/login", (req, res) => {
    const { email, password } = req.body;
    const user = db.prepare("SELECT * FROM users WHERE email = ? AND password = ?").get(email, password) as any;
    if (user) {
      res.json({ id: user.id, email: user.email, name: user.name, language: user.language });
    } else {
      res.status(401).json({ error: "Invalid email or password" });
    }
  });

  app.post("/api/auth/update-language", (req, res) => {
    const { email, language } = req.body;
    db.prepare("UPDATE users SET language = ? WHERE email = ?").run(language, email);
    res.json({ success: true });
  });

  // API Routes
  app.get("/api/stats", (req, res) => {
    console.log("GET /api/stats");
    const stats = db.prepare("SELECT * FROM user_stats LIMIT 1").get();
    res.json(stats);
  });

  app.get("/api/reports", (req, res) => {
    console.log("GET /api/reports");
    const reports = db.prepare("SELECT * FROM scam_reports ORDER BY timestamp DESC LIMIT 10").all();
    res.json(reports);
  });

  app.post("/api/reports", (req, res) => {
    console.log("POST /api/reports");
    const { type, content, severity } = req.body;
    const info = db.prepare("INSERT INTO scam_reports (type, content, severity) VALUES (?, ?, ?)").run(type, content, severity);
    
    // Update stats
    db.prepare("UPDATE user_stats SET threats_blocked = threats_blocked + 1").run();
    
    res.json({ id: info.lastInsertRowid });
  });

  app.post("/api/scan-complete", (req, res) => {
    console.log("POST /api/scan-complete");
    db.prepare("UPDATE user_stats SET scans_performed = scans_performed + 1").run();
    res.json({ success: true });
  });

  app.get("/api/learning", (req, res) => {
    console.log("GET /api/learning");
    const progress = db.prepare("SELECT * FROM learning_progress").all();
    res.json(progress);
  });

  // Catch-all for API routes to prevent falling through to Vite
  app.all("/api/*", (req, res) => {
    console.log(`404 API: ${req.method} ${req.url}`);
    res.status(404).json({ error: "API route not found" });
  });

  // Vite middleware for development
  if (process.env.NODE_ENV !== "production") {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: "spa",
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.join(__dirname, "dist")));
    app.get("*", (req, res) => {
      res.sendFile(path.join(__dirname, "dist", "index.html"));
    });
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log(`SMARTLOCK Server running on http://localhost:${PORT}`);
  });
}

startServer();

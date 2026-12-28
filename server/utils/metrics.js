// Minimal Prometheus metrics in the text exposition format (no extra dependency).
// Scrape GET /metrics. In production it needs METRICS_TOKEN (sent as "Authorization: Bearer <token>").
const mongoose = require("mongoose");

const counters = new Map();   // name -> { help, series: Map(labelString -> value) }
const histograms = new Map(); // name -> { help, buckets, series: Map(labelString -> {counts, sum, count}) }
const BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10];
const startedAt = Date.now();

const esc = (v) => String(v).replace(/\\/g, "\\\\").replace(/\n/g, "\\n").replace(/"/g, '\\"');
const labelString = (labels = {}) => Object.keys(labels).sort().map((k) => `${k}="${esc(labels[k])}"`).join(",");

function inc(name, labels = {}, help = name, by = 1) {
  if (!counters.has(name)) counters.set(name, { help, series: new Map() });
  const s = counters.get(name).series;
  const key = labelString(labels);
  s.set(key, (s.get(key) || 0) + by);
}

function observe(name, labels, seconds, help = name) {
  if (!histograms.has(name)) histograms.set(name, { help, series: new Map() });
  const series = histograms.get(name).series;
  const key = labelString(labels);
  if (!series.has(key)) series.set(key, { counts: BUCKETS.map(() => 0), sum: 0, count: 0 });
  const h = series.get(key);
  BUCKETS.forEach((b, i) => { if (seconds <= b) h.counts[i] += 1; });
  h.sum += seconds;
  h.count += 1;
}

const wrap = (key, extra) => (key ? `{${key}${extra ? "," + extra : ""}}` : extra ? `{${extra}}` : "");

function render() {
  const out = [];
  for (const [name, { help, series }] of counters) {
    out.push(`# HELP ${name} ${help}`, `# TYPE ${name} counter`);
    for (const [k, v] of series) out.push(`${name}${wrap(k)} ${v}`);
  }
  for (const [name, { help, series }] of histograms) {
    out.push(`# HELP ${name} ${help}`, `# TYPE ${name} histogram`);
    for (const [k, h] of series) {
      BUCKETS.forEach((b, i) => out.push(`${name}_bucket${wrap(k, `le="${b}"`)} ${h.counts[i]}`));
      out.push(`${name}_bucket${wrap(k, 'le="+Inf"')} ${h.count}`, `${name}_sum${wrap(k)} ${h.sum}`, `${name}_count${wrap(k)} ${h.count}`);
    }
  }
  const mem = process.memoryUsage();
  const gauge = (n, help, v) => out.push(`# HELP ${n} ${help}`, `# TYPE ${n} gauge`, `${n} ${v}`);
  gauge("sbomshield_db_up", "1 when MongoDB is connected", mongoose.connection.readyState === 1 ? 1 : 0);
  gauge("sbomshield_uptime_seconds", "Seconds since the server started", Math.round((Date.now() - startedAt) / 1000));
  gauge("process_resident_memory_bytes", "Resident memory", mem.rss);
  gauge("process_heap_used_bytes", "Heap used", mem.heapUsed);
  gauge("sbomshield_nodejs_version_info", "Node.js major version", Number(process.versions.node.split(".")[0]));
  return out.join("\n") + "\n";
}

function reset() { counters.clear(); histograms.clear(); }

// Express middleware: counts every request by method, matched route and status, and times it
function httpMetrics(req, res, next) {
  const start = process.hrtime.bigint();
  res.on("finish", () => {
    const route = req.route ? `${req.baseUrl || ""}${req.route.path}` : "unmatched";
    const labels = { method: req.method, route, status: String(res.statusCode) };
    inc("sbomshield_http_requests_total", labels, "HTTP requests");
    observe("sbomshield_http_request_duration_seconds", { method: req.method, route }, Number(process.hrtime.bigint() - start) / 1e9, "HTTP request duration in seconds");
  });
  next();
}

// GET /metrics. Open in development; in production it needs METRICS_TOKEN
function metricsHandler(req, res) {
  const token = process.env.METRICS_TOKEN;
  if (process.env.NODE_ENV === "production" && !token) return res.status(404).json({ error: "Not found" });
  if (token) {
    const given = String(req.headers.authorization || "").replace(/^Bearer /, "");
    const a = Buffer.from(given), b = Buffer.from(token);
    if (a.length !== b.length || !require("crypto").timingSafeEqual(a, b)) return res.status(401).json({ error: "Metrics token required" });
  }
  res.type("text/plain; version=0.0.4").send(render());
}

module.exports = { inc, observe, render, reset, httpMetrics, metricsHandler };

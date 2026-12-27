const cron = require("node-cron");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const executeScan = require("./runScan");
const { recordSystemActivity } = require("../controllers/projectController");
const { fetchWithTimeout } = require("./http");
const { isAllowedWebhook, isDiscordWebhook } = require("./urls");

async function sendWebhookAlert(webhookUrl, projectName, scan, extraLine = "") {
  // Re-checked at send time, in case an older record holds a URL that no longer passes
  if (!webhookUrl || !isAllowedWebhook(webhookUrl)) return false;
  const text =
    `[SBOMShield Alert] Project "${projectName}": ${scan.severityCounts.critical} Critical CVEs ` +
    `(${scan.kevCount} CISA KEV) and ${scan.licenseRiskCount} high-risk licenses.` +
    (extraLine ? ` ${extraLine}` : "");
  try {
    const res = await fetchWithTimeout(
      webhookUrl,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ [isDiscordWebhook(webhookUrl) ? "content" : "text"]: text }),
      },
      5000
    );
    return res.ok;
  } catch {
    return false; // a failed alert must never stop a scan
  }
}

let running = false;

// Re-scans every monitored project once. A new scan is saved only when something changed,
// and an alert is sent only for findings that were not in the previous scan.
async function runMonitorOnce() {
  if (running) return { skipped: true };
  running = true;
  const summary = { projects: 0, rescanned: 0, changed: 0, alerts: 0, errors: 0 };
  try {
    const monitored = await Project.find({ autoMonitor: true });
    for (const project of monitored) {
      summary.projects++;
      try {
        const history = await Scan.find({ projectId: project._id }).sort({ scannedAt: -1 }).select("_id fileName");
        if (!history.length) continue;
        const repoPrefix = history[0].fileName.match(/^[^/]+\/[^/]+\//)?.[0];
        const latestPerFile = new Map();
        for (const s of repoPrefix ? history.filter((h) => h.fileName.startsWith(repoPrefix)) : [history[0]]) {
          if (!latestPerFile.has(s.fileName)) latestPerFile.set(s.fileName, s._id);
        }
        for (const id of latestPerFile.values()) {
          const previous = await Scan.findById(id).select("+rawSnapshot");
          if (!previous?.rawSnapshot) continue;
          summary.rescanned++;
          const result = await executeScan({
            project,
            rawText: previous.rawSnapshot,
            fileName: previous.fileName,
            sourceType: "monitor",
            skipIfUnchanged: true,
          });
          if (result.unchanged) continue;
          summary.changed++;
          await recordSystemActivity(project, "Scheduled monitor", "system", "re-scanned and found changes", `${previous.fileName}: ${result.scan.diff?.newCount ?? 0} new, ${result.scan.diff?.resolvedCount ?? 0} resolved`, "automation");
          const alerts = result.scan.diff?.newAlerts || [];
          if (alerts.length > 0) {
            const sent = await sendWebhookAlert(
              project.webhookUrl,
              project.name,
              result.scan,
              `${alerts.length} new Critical/KEV finding${alerts.length === 1 ? "" : "s"} since the last scan.`
            );
            if (sent) summary.alerts++;
          }
        }
        project.lastMonitoredAt = new Date();
        await project.save();
      } catch (err) {
        summary.errors++;
        console.error(`Monitor scan failed for ${project.name}:`, err.message);
      }
    }
  } catch (err) {
    summary.errors++;
    console.error("Monitor job failed:", err.message);
  } finally {
    running = false;
  }
  return summary;
}

function startMonitorJob() {
  if (process.env.MONITOR_ENABLED === "false") return null;
  const expression = process.env.MONITOR_CRON || "0 */6 * * *";
  if (!cron.validate(expression)) {
    console.error(`MONITOR_CRON "${expression}" is not a valid cron expression; monitoring is off.`);
    return null;
  }
  return cron.schedule(expression, () => {
    runMonitorOnce().catch((err) => console.error("Monitor job crashed:", err.message));
  });
}

module.exports = { startMonitorJob, runMonitorOnce, sendWebhookAlert };

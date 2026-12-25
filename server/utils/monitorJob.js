const cron = require("node-cron");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const executeScan = require("./runScan");
const safeFetch = require("./safeFetch");
const { WEBHOOK_REGEX } = require("../middleware/validate");

async function sendWebhookAlert(webhookUrl, projectName, scan, newCount) {
  // Re-check at send time in case the stored value pre-dates the validation
  if (!webhookUrl || !WEBHOOK_REGEX.test(webhookUrl)) return;
  const extra = typeof newCount === "number" ? ` (${newCount} new since the last alert)` : "";
  try {
    await safeFetch(
      webhookUrl,
      {
        method: "POST",
        redirect: "error", // never follow a redirect to another host
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          [webhookUrl.includes("discord") ? "content" : "text"]: `[SBOMShield Alert] Project "${projectName}" re-scan found ${scan.severityCounts.critical} Critical CVEs (${scan.kevCount} CISA KEV) and ${scan.licenseRiskCount} High-Risk licenses${extra}.`,
        }),
      },
      8000
    );
  } catch {
    // Ignore webhook delivery failures in background job
  }
}

// Returns only the keys not announced before, and the full current list to remember
function diffAlertKeys(previous, current) {
  const seen = new Set(previous || []);
  return { fresh: current.filter((k) => !seen.has(k)), remembered: [...new Set(current)] };
}

async function monitorProject(project, scanFn = executeScan) {
  const history = await Scan.find({ projectId: project._id }).select("+rawSnapshot").sort({ scannedAt: -1 });
  if (!history.length) return;
  const repo = history[0].fileName.match(/^[^/]+\/[^/]+\//)?.[0];
  const latest = new Map();
  for (const s of repo ? history.filter((h) => h.fileName.startsWith(repo)) : [history[0]]) {
    if (!latest.has(s.fileName)) latest.set(s.fileName, s);
  }

  const current = [];
  let lastScan = null;
  for (const previous of latest.values()) {
    if (!previous.rawSnapshot) continue;
    try {
      const { scan, alertKeys } = await scanFn({
        project,
        rawText: previous.rawSnapshot,
        fileName: previous.fileName,
        sourceType: "monitor",
      });
      current.push(...alertKeys);
      lastScan = scan;
    } catch (err) {
      console.error(`Monitor scan failed for ${project.name}:`, err.message);
    }
  }
  if (!lastScan) return;

  // Alert only for findings that were not already reported; remember what is still open
  const withKeys = await Project.findById(project._id).select("+alertedKeys");
  const { fresh, remembered } = diffAlertKeys(withKeys?.alertedKeys, current);
  if (fresh.length > 0) await sendWebhookAlert(project.webhookUrl, project.name, lastScan, fresh.length);
  await Project.updateOne({ _id: project._id }, { $set: { alertedKeys: remembered } });
}

function startMonitorJob() {
  cron.schedule("0 */6 * * *", async () => {
    try {
      const monitoredProjects = await Project.find({ autoMonitor: true });
      for (const project of monitoredProjects) {
        await monitorProject(project).catch((err) => console.error(`Monitor failed for ${project.name}:`, err.message));
      }
    } catch (err) {
      console.error("Monitor job failed:", err.message);
    }
  });
}

module.exports = { startMonitorJob, sendWebhookAlert, diffAlertKeys, monitorProject };

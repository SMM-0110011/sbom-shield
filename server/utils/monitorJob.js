const cron = require("node-cron");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const executeScan = require("./runScan");

async function sendWebhookAlert(webhookUrl, projectName, scan) {
  if (!webhookUrl) return;
  try {
    await fetch(webhookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        [webhookUrl.includes("discord") ? "content" : "text"]: `[SBOMShield Alert] Project "${projectName}" re-scan found ${scan.severityCounts.critical} Critical CVEs (${scan.kevCount} CISA KEV) and ${scan.licenseRiskCount} High-Risk licenses.`,
      }),
    });
  } catch {
    // Ignore webhook delivery failures in background job
  }
}

function startMonitorJob() {
  cron.schedule("0 */6 * * *", async () => {
    const monitoredProjects = await Project.find({ autoMonitor: true });
    for (const project of monitoredProjects) {
      const latestScan = await Scan.findOne({ projectId: project._id }).sort({ scannedAt: -1 });
      if (!latestScan || !latestScan.rawSnapshot) continue;
      try {
      const { scan } = await executeScan({
        project,
        rawText: latestScan.rawSnapshot,
        fileName: latestScan.fileName,
        sourceType: "monitor",
      });
      if (scan.severityCounts.critical > 0 || scan.kevCount > 0) {
        await sendWebhookAlert(project.webhookUrl, project.name, scan);
      }
      } catch (err) {
        console.error(`Monitor scan failed for ${project.name}:`, err.message);
      }
    }
  });
}

module.exports = { startMonitorJob, sendWebhookAlert };

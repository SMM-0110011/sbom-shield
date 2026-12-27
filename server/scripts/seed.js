require("dotenv").config();
const bcrypt = require("bcryptjs");
const mongoose = require("mongoose");
const connectDB = require("../config/db");
const User = require("../models/User");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const Activity = require("../models/Activity");

async function seed() {
  if (process.env.NODE_ENV === "production" && !process.argv.includes("--force")) {
    throw new Error("Refusing to load demo accounts with known passwords in production. Pass --force to override.");
  }
  await connectDB();

  // Realistic demo accounts (passwords are hashed with bcrypt)
  const leadPass = await bcrypt.hash("ShieldLead@2026", 10);
  const devPass = await bcrypt.hash("ShieldDev@2026", 10);

  const lead = await User.findOneAndUpdate(
    { email: "ananya.rao@fintech-demo.local" },
    {
      name: "Ananya Rao",
      email: "ananya.rao@fintech-demo.local",
      passwordHash: leadPass,
      role: "security_lead",
    },
    { upsert: true, new: true }
  );

  const dev = await User.findOneAndUpdate(
    { email: "karthik.nair@fintech-demo.local" },
    {
      name: "Karthik Nair",
      email: "karthik.nair@fintech-demo.local",
      passwordHash: devPass,
      role: "developer",
    },
    { upsert: true, new: true }
  );

  // Clear previous demo project if re-seeding
  const existing = await Project.findOne({ name: "Payments Gateway API", ownerId: lead._id });
  if (existing) {
    await Promise.all([
      Finding.deleteMany({ projectId: existing._id }),
      Scan.deleteMany({ projectId: existing._id }),
      Activity.deleteMany({ projectId: existing._id }),
      Project.deleteOne({ _id: existing._id }),
    ]);
  }

  const project = new Project({
    name: "Payments Gateway API",
    description: "Core checkout and UPI settlement microservice monitored for supply-chain risk.",
    ownerId: lead._id,
    members: [
      { userId: dev._id, name: dev.name, email: dev.email, role: "developer" },
    ],
    allowedLicenses: ["MIT", "Apache-2.0", "ISC", "BSD-2-Clause", "BSD-3-Clause"],
    autoMonitor: true,
  });
  const ciKey = project.issueCiKey();
  await project.save();

  const scan = await Scan.create({
    projectId: project._id,
    scannedBy: lead._id,
    sourceType: "upload",
    ecosystem: "npm",
    fileName: "payments-gateway/package-lock.json",
    scannedAt: new Date(),
    totalPackages: 5,
    directCount: 3,
    transitiveCount: 2,
    kevCount: 1,
    severityCounts: { critical: 1, high: 2, medium: 1, low: 0 },
    licenseRiskCount: 1,
    gate: { passed: false, reasons: ["1 critical vulnerability", "1 known-exploited (CISA KEV) finding", "1 package with a high-risk license"] },
  });

  await Finding.insertMany([
    {
      scanId: scan._id,
      projectId: project._id,
      ecosystem: "npm",
      packageName: "lodash",
      installedVersion: "4.17.15",
      dependencyType: "direct",
      license: "MIT",
      licenseRisk: "low",
      cveId: "CVE-2021-23337",
      severity: "high",
      isKev: false,
      epssScore: 68.4,
      advisorySummary: "Command injection vulnerability in lodash template function.",
      fixedVersion: "4.17.21",
      status: "open",
    },
    {
      scanId: scan._id,
      projectId: project._id,
      ecosystem: "npm",
      packageName: "log4j-bridge",
      installedVersion: "2.14.1",
      dependencyType: "transitive",
      parentPackage: "audit-logger",
      license: "Apache-2.0",
      licenseRisk: "low",
      cveId: "CVE-2021-44228",
      severity: "critical",
      isKev: true,
      epssScore: 97.6,
      advisorySummary: "Remote code execution via crafted JNDI lookup string.",
      fixedVersion: "2.17.1",
      status: "in_progress",
      remediationNote: "Coordinating parent audit-logger upgrade for Sprint 12.",
      updatedByName: lead.name,
      updatedByRole: "security_lead",
    },
    {
      scanId: scan._id,
      projectId: project._id,
      ecosystem: "npm",
      packageName: "axios",
      installedVersion: "0.21.1",
      dependencyType: "direct",
      license: "MIT",
      licenseRisk: "low",
      cveId: "CVE-2021-3749",
      severity: "high",
      isKev: false,
      epssScore: 42.1,
      advisorySummary: "Regular Expression Denial of Service (ReDoS) in trim function.",
      fixedVersion: "0.21.4",
      status: "open",
    },
    {
      scanId: scan._id,
      projectId: project._id,
      ecosystem: "npm",
      packageName: "express",
      installedVersion: "4.17.1",
      dependencyType: "direct",
      license: "MIT",
      licenseRisk: "low",
      cveId: "CVE-2022-24999",
      severity: "medium",
      isKev: false,
      epssScore: 19.3,
      advisorySummary: "qs prototype pollution in Express query parsing.",
      fixedVersion: "4.18.2",
      status: "patched",
      remediationNote: "Verified fix in staging checkout flow.",
      updatedByName: dev.name,
      updatedByRole: "developer",
    },
    {
      scanId: scan._id,
      projectId: project._id,
      ecosystem: "npm",
      packageName: "pdf-codec-legacy",
      installedVersion: "1.0.3",
      dependencyType: "transitive",
      parentPackage: "invoice-exporter",
      license: "GPL-3.0-only",
      licenseRisk: "high",
      cveId: null,
      severity: "none",
      isKev: false,
      epssScore: 0,
      advisorySummary: "Strong copyleft license requires legal review before commercial distribution.",
      fixedVersion: "",
      status: "open",
    },
  ]);

  const ago = (hours) => new Date(Date.now() - hours * 3600 * 1000);
  const as = (u, role, type, action, detail, hours) => ({
    projectId: project._id, userId: u._id, userName: u.name, role, type, action, detail, createdAt: ago(hours),
  });
  await Activity.insertMany([
    as(lead, "security_lead", "project", "created the project", project.name, 72),
    as(lead, "security_lead", "team", "invited a member", `${dev.email} as developer`, 71),
    as(lead, "security_lead", "scan", "uploaded and scanned a file", scan.fileName, 70),
    as(dev, "developer", "finding", "started working on a finding", "express CVE-2022-24999: open -> in_progress", 30),
    as(dev, "developer", "finding", "marked a finding as patched", "express CVE-2022-24999: in_progress -> patched", 26),
    as(lead, "security_lead", "settings", "updated project settings", project.name, 20),
    { projectId: project._id, userName: "CI pipeline", role: "ci", type: "automation", action: "ran a CI gate scan", detail: `${scan.fileName}: gate failed`, createdAt: ago(5) },
  ]);

  console.log("Seed completed successfully!");
  console.log("Demo Owner / Security Lead: ananya.rao@fintech-demo.local / ShieldLead@2026");
  console.log("Demo Developer:             karthik.nair@fintech-demo.local / ShieldDev@2026");
  console.log(`Demo CI API key (shown once): ${ciKey}`);
  await mongoose.disconnect();
}

seed().catch((err) => {
  console.error("Seed failed:", err);
  process.exit(1);
});

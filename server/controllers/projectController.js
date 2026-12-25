const User = require("../models/User");
const Project = require("../models/Project");
const { POLICY_KEYS, normalizeGatePolicy } = require("../utils/gatePolicy");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const Activity = require("../models/Activity");
const { WEBHOOK_REGEX } = require("../middleware/validate");

function hasAccess(project, userId) {
  if (!project) return false;
  if (String(project.ownerId) === String(userId)) return true;
  return (project.members || []).some((m) => String(m.userId) === String(userId));
}

function isOwner(project, user) {
  return Boolean(project && String(project.ownerId) === String(user.id));
}

function getWorkspaceRole(project, user) {
  if (isOwner(project, user)) return "security_lead";
  const member = (project.members || []).find((m) => String(m.userId) === String(user.id));
  return member ? member.role : user.role;
}

function canAdminProject(project, user) {
  if (!hasAccess(project, user.id)) return false;
  return isOwner(project, user) || getWorkspaceRole(project, user) === "security_lead";
}

function sanitizeProjectForUser(project, user) {
  const obj = project.toObject ? project.toObject() : { ...project };
  delete obj.ciKeyHash;
  delete obj.alertedKeys;
  delete obj.ciApiKey; // legacy plain-text field from releases before 2.6.0
  if (!canAdminProject(project, user)) {
    delete obj.ciKeyPrefix;
  }
  return obj;
}

async function recordActivity(project, req, action, detail = "") {
  try {
    await Activity.create({
      projectId: project._id,
      userName: req.user.name,
      role: getWorkspaceRole(project, req.user),
      action,
      detail,
    });
  } catch (err) {
    console.error("Activity log failed:", err.message);
  }
}

async function listProjects(req, res) {
  const filter = {
    $or: [{ ownerId: req.user.id }, { "members.userId": req.user.id }],
  };
  if (req.query.q) {
    const escaped = String(req.query.q).trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    filter.name = { $regex: escaped, $options: "i" };
  }
  const sortField = req.query.sort === "name" ? { name: 1 } : { createdAt: -1 };
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 50));

  const projects = await Project.find(filter)
    .sort(sortField)
    .skip((page - 1) * limit)
    .limit(limit);
  res.set("X-Total-Count", String(await Project.countDocuments(filter)));

  res.json(projects.map((p) => sanitizeProjectForUser(p, req.user)));
}

async function getProject(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  res.json(sanitizeProjectForUser(project, req.user));
}

async function createProject(req, res) {
  const project = await Project.create({
    name: req.body.name,
    description: req.body.description || "",
    ownerId: req.user.id,
  });
  await recordActivity(project, req, "created the project", project.name);
  // The CI key is shown only now; afterwards only its prefix can be displayed
  res.status(201).json({ ...sanitizeProjectForUser(project, req.user), ciApiKey: project.$locals.plainCiKey });
}

async function updateProject(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can change project settings" });
  }
  if (req.body.webhookUrl && !WEBHOOK_REGEX.test(String(req.body.webhookUrl).trim())) {
    return res.status(400).json({ error: "Webhook must be a Slack or Discord https URL" });
  }
  if (req.body.name !== undefined) {
    const trimmed = String(req.body.name).trim();
    if (trimmed.length < 2) return res.status(400).json({ error: "Project name must be at least 2 characters" });
    project.name = trimmed.slice(0, 80);
  }
  if (req.body.description !== undefined) {
    project.description = String(req.body.description).trim().slice(0, 400);
  }
  if (Array.isArray(req.body.allowedLicenses)) {
    project.allowedLicenses = req.body.allowedLicenses.map((s) => String(s).trim().slice(0, 60)).filter(Boolean).slice(0, 50);
  }
  if (req.body.gatePolicy !== undefined) {
    const gp = req.body.gatePolicy;
    const valid = gp && typeof gp === "object" && !Array.isArray(gp) && Object.keys(gp).every((k) => POLICY_KEYS.includes(k) && typeof gp[k] === "boolean");
    if (!valid) return res.status(400).json({ error: `gatePolicy must contain only true/false values for: ${POLICY_KEYS.join(", ")}` });
    project.gatePolicy = { ...normalizeGatePolicy(project.gatePolicy), ...gp };
  }
  if (req.body.autoMonitor !== undefined) project.autoMonitor = Boolean(req.body.autoMonitor);
  if (req.body.webhookUrl !== undefined) project.webhookUrl = String(req.body.webhookUrl).trim();

  await project.save();
  await recordActivity(project, req, "updated project settings", project.name);
  res.json(sanitizeProjectForUser(project, req.user));
}

async function deleteProject(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!isOwner(project, req.user)) {
    return res.status(403).json({ error: "Only the project owner can delete this project" });
  }
  await Promise.all([
    Finding.deleteMany({ projectId: project._id }),
    Scan.deleteMany({ projectId: project._id }),
    Activity.deleteMany({ projectId: project._id }),
    Project.deleteOne({ _id: project._id }),
  ]);
  res.json({ deleted: true, id: String(project._id) });
}

async function inviteMember(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can invite members" });
  }

  const email = String(req.body.email || "").trim().toLowerCase();
  if (!email) return res.status(400).json({ error: "Member email is required" });

  const invitee = await User.findOne({ email });
  if (!invitee) return res.status(404).json({ error: "Registered user with that email not found" });

  if (String(invitee._id) === String(project.ownerId)) {
    return res.status(400).json({ error: "This user is already the project owner" });
  }

  const role = req.body.role === "security_lead" ? "security_lead" : "developer";
  const existing = project.members.find((m) => String(m.userId) === String(invitee._id));
  if (existing) {
    existing.role = role;
    await project.save();
    await recordActivity(project, req, "updated member role", `${invitee.email} -> ${role}`);
  } else {
    project.members.push({
      userId: invitee._id,
      name: invitee.name,
      email: invitee.email,
      role,
    });
    await project.save();
    await recordActivity(project, req, "invited a member", `${invitee.email} as ${role}`);
  }
  res.json(sanitizeProjectForUser(project, req.user));
}

async function removeMember(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can remove members" });
  }
  const before = project.members.length;
  project.members = project.members.filter((m) => String(m.userId) !== String(req.params.memberId));
  if (project.members.length === before) {
    return res.status(404).json({ error: "Member not found in project" });
  }
  await project.save();
  await recordActivity(project, req, "removed a member", req.params.memberId);
  res.json(sanitizeProjectForUser(project, req.user));
}

async function rotateCiKey(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can rotate the CI key" });
  }
  const plainKey = project.rotateCiKey();
  await project.save();
  await recordActivity(project, req, "rotated the CI key");
  res.json({ ...sanitizeProjectForUser(project, req.user), ciApiKey: plainKey });
}

async function getActivity(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can view the activity log" });
  }
  const logs = await Activity.find({ projectId: project._id }).sort({ createdAt: -1 }).limit(100);
  res.json(logs);
}

module.exports = {
  hasAccess,
  isOwner,
  getWorkspaceRole,
  canAdminProject,
  recordActivity,
  listProjects,
  getProject,
  createProject,
  updateProject,
  deleteProject,
  inviteMember,
  removeMember,
  rotateCiKey,
  getActivity,
};

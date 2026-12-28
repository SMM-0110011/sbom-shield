const User = require("../models/User");
const Project = require("../models/Project");
const Scan = require("../models/Scan");
const Finding = require("../models/Finding");
const Activity = require("../models/Activity");

// ownerId is a plain id, or an object when the owner was loaded with populate()
const ownerIdOf = (project) => String(project.ownerId?._id ?? project.ownerId);

function hasAccess(project, userId) {
  if (!project) return false;
  if (ownerIdOf(project) === String(userId)) return true;
  return (project.members || []).some((m) => String(m.userId) === String(userId));
}

function isOwner(project, user) {
  return Boolean(project && ownerIdOf(project) === String(user.id));
}

function getWorkspaceRole(project, user) {
  if (isOwner(project, user)) return "security_lead";
  const member = (project.members || []).find((m) => String(m.userId) === String(user.id));
  return member ? member.role : "developer";
}

function canAdminProject(project, user) {
  if (!hasAccess(project, user.id)) return false;
  return getWorkspaceRole(project, user) === "security_lead";
}

// What the browser may see. The CI key hash never leaves the server, and secrets such as the
// webhook URL are shown only to people who can manage the project.
function sanitizeProjectForUser(project, user, { newCiKey } = {}) {
  const obj = project.toObject ? project.toObject() : { ...project };
  delete obj.ciApiKey;
  delete obj.ciApiKeyHash;
  if (obj.ownerId && typeof obj.ownerId === "object" && obj.ownerId._id) {
    obj.ownerName = obj.ownerId.name;
    obj.ownerId = obj.ownerId._id;
  }
  if (!canAdminProject(project, user)) {
    delete obj.ciApiKeyPrefix;
    obj.webhookConfigured = Boolean(obj.webhookUrl);
    delete obj.webhookUrl;
  } else if (newCiKey) {
    obj.ciApiKeyPlain = newCiKey; // returned only once, on creation or rotation
  }
  return obj;
}

const ACTIVITY_TYPES = ["project", "scan", "finding", "team", "security", "settings", "automation", "deletion", "package"];

// Keeps one line small: counts plus at most 100 package names
const capList = (list, n = 100) => (Array.isArray(list) ? list.slice(0, n).map((x) => String(x).slice(0, 120)) : undefined);

// One line in the project's history: who did what. Never blocks the real action if saving the line fails.
async function recordActivity(project, req, action, detail = "", type = "project", meta) {
  return writeActivity({
    projectId: project._id,
    projectName: project.name,
    projectOwnerId: project.ownerId,
    meta,
    userId: req.user.id,
    userName: req.user.name,
    role: getWorkspaceRole(project, req.user),
    action,
    detail,
    type,
  });
}

// For actions with no signed-in person: the CI pipeline or the scheduled monitor
function recordSystemActivity(project, who, role, action, detail = "", type = "automation", meta) {
  return writeActivity({ projectId: project._id, projectName: project.name, projectOwnerId: project.ownerId, userName: who, role, action, detail, type, meta });
}

async function writeActivity({ detail, ...rest }) {
  try {
    await Activity.create({ ...rest, detail: String(detail || "").slice(0, 300) });
  } catch (err) {
    console.error("Activity log failed:", err.message);
  }
}

const escapeRegex = (s) => String(s).trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

async function listProjects(req, res) {
  const filter = { $or: [{ ownerId: req.user.id }, { "members.userId": req.user.id }] };
  if (req.query.q) filter.name = { $regex: escapeRegex(req.query.q), $options: "i" };
  const sortField = req.query.sort === "name" ? { name: 1 } : { createdAt: -1 };
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 50));

  const projects = await Project.find(filter)
    .sort(sortField)
    .skip((page - 1) * limit)
    .limit(limit)
    .populate("ownerId", "name email");

  res.json(projects.map((p) => sanitizeProjectForUser(p, req.user)));
}

async function getProject(req, res) {
  const project = await Project.findById(req.params.projectId).populate("ownerId", "name email");
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  res.json(sanitizeProjectForUser(project, req.user));
}

async function createProject(req, res) {
  const project = new Project({
    name: req.body.name,
    description: req.body.description || "",
    ownerId: req.user.id,
  });
  const newCiKey = project.issueCiKey();
  await project.save();
  await recordActivity(project, req, "created the project", project.name, "project");
  res.status(201).json(sanitizeProjectForUser(project, req.user, { newCiKey }));
}

// PUT and PATCH both apply only the validated fields that were sent
async function updateProject(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can change project settings" });
  }
  Object.assign(project, req.body);
  await project.save();
  await recordActivity(project, req, "updated project settings", project.name, "settings");
  res.json(sanitizeProjectForUser(project, req.user));
}

async function deleteProject(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!isOwner(project, req.user)) {
    return res.status(403).json({ error: "Only the project owner can delete this project" });
  }
  // The history is KEPT (it is the audit trail): one last line says who deleted the project and how much went with it.
  const [scanCount, findingCount] = await Promise.all([Scan.countDocuments({ projectId: project._id }), Finding.countDocuments({ projectId: project._id })]);
  await recordActivity(project, req, "deleted the project", `${project.name}: ${scanCount} scan(s) and ${findingCount} finding(s) removed`, "deletion", { scanCount, findingCount });
  // Children first, the project last, one step at a time. If anything fails part-way the project still
  // exists, so the owner can simply press Delete again (every step is safe to repeat). No orphans are possible.
  await Finding.deleteMany({ projectId: project._id });
  await Scan.deleteMany({ projectId: project._id });
  await Project.deleteOne({ _id: project._id });
  res.json({ deleted: true, id: String(project._id) });
}

const INVITE_NEUTRAL = "Invitation processed. If that email belongs to a registered user, they now appear in the team list.";

async function inviteMember(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can invite members" });
  }

  const { email, role } = req.body;
  const invitee = await User.findOne({ email });
  // Same answer whether or not the email has an account, so this route cannot be used to look up who is registered
  if (!invitee || String(invitee._id) === ownerIdOf(project)) {
    return res.json({ ...sanitizeProjectForUser(project, req.user), inviteMessage: INVITE_NEUTRAL });
  }

  const existing = project.members.find((m) => String(m.userId) === String(invitee._id));
  if (existing) {
    existing.role = role;
    await project.save();
    await recordActivity(project, req, "updated member role", `${invitee.email} -> ${role}`, "team");
  } else {
    project.members.push({ userId: invitee._id, name: invitee.name, email: invitee.email, role });
    await project.save();
    await recordActivity(project, req, "invited a member", `${invitee.email} as ${role}`, "team");
  }
  res.json({ ...sanitizeProjectForUser(project, req.user), inviteMessage: INVITE_NEUTRAL });
}

async function removeMember(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can remove members" });
  }
  const removed = project.members.find((m) => String(m.userId) === String(req.params.memberId));
  if (!removed) return res.status(404).json({ error: "Member not found in project" });
  project.members = project.members.filter((m) => String(m.userId) !== String(req.params.memberId));
  await project.save();
  await recordActivity(project, req, "removed a member", removed.email, "team");
  res.json(sanitizeProjectForUser(project, req.user));
}

async function rotateCiKey(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });
  if (!canAdminProject(project, req.user)) {
    return res.status(403).json({ error: "Only the owner or a security_lead can rotate the CI key" });
  }
  const newCiKey = project.issueCiKey();
  await project.save();
  await recordActivity(project, req, "rotated the CI key", "", "security");
  res.json(sanitizeProjectForUser(project, req.user, { newCiKey }));
}

// The project history is open to every member: seeing who did what is part of working as a team.
// Filters: ?user=<name>&type=<group>&page=&limit=
async function getActivity(req, res) {
  const project = await Project.findById(req.params.projectId);
  if (!hasAccess(project, req.user.id)) return res.status(404).json({ error: "Project not found" });

  const filter = { projectId: project._id };
  if (typeof req.query.user === "string" && req.query.user && req.query.user !== "all") filter.userName = req.query.user.slice(0, 80);
  if (req.query.type && req.query.type !== "all") {
    if (!ACTIVITY_TYPES.includes(req.query.type)) return res.status(400).json({ error: "Unknown activity type" });
    filter.type = req.query.type;
  }
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 25));

  const [total, items, people] = await Promise.all([
    Activity.countDocuments(filter),
    Activity.find(filter).sort({ createdAt: -1, _id: -1 }).skip((page - 1) * limit).limit(limit).lean(),
    Activity.distinct("userName", { projectId: project._id }),
  ]);
  res.json({
    items,
    people: [...people].sort((a, b) => a.localeCompare(b)),
    types: ACTIVITY_TYPES,
    pagination: { total, page, limit, totalPages: Math.max(1, Math.ceil(total / limit)) },
  });
}

module.exports = {
  capList,
  recordSystemActivity,
  ACTIVITY_TYPES,
  hasAccess,
  isOwner,
  getWorkspaceRole,
  canAdminProject,
  sanitizeProjectForUser,
  recordActivity,
  escapeRegex,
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

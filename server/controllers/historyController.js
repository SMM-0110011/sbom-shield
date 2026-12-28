const mongoose = require("mongoose");
const Project = require("../models/Project");
const Activity = require("../models/Activity");
const { ACTIVITY_TYPES, escapeRegex } = require("./projectController");

const asId = (v) => new mongoose.Types.ObjectId(String(v));
const isObjectId = (v) => /^[a-f0-9]{24}$/i.test(String(v || ""));

// The complete history across projects: GET /api/history?projectId=all|<id>&user=&type=&q=&page=&limit=
//  - every project the person can open is included;
//  - projects that were DELETED stay visible to the person who owned them (the audit trail is kept);
//  - deletions record who removed which scan, and which packages went with it.
async function getHistory(req, res) {
  const userId = req.user.id;
  const projects = await Project.find({ $or: [{ ownerId: userId }, { "members.userId": userId }] }).select("_id name").lean();
  const liveIds = projects.map((p) => p._id);

  // Projects deleted by their owner: known only from their kept history lines
  const deleted = await Activity.aggregate([
    { $match: { projectOwnerId: asId(userId), projectId: { $nin: liveIds } } },
    { $sort: { createdAt: 1 } },
    { $group: { _id: "$projectId", name: { $last: "$projectName" } } },
  ]);
  const projectList = [
    ...projects.map((p) => ({ _id: String(p._id), name: p.name, deleted: false })),
    ...deleted.map((d) => ({ _id: String(d._id), name: d.name || "Deleted project", deleted: true })),
  ].sort((a, b) => a.name.localeCompare(b.name));

  const wanted = req.query.projectId && req.query.projectId !== "all" ? String(req.query.projectId) : "";
  let scopeIds = [...liveIds, ...deleted.map((d) => d._id)];
  if (wanted) {
    if (!isObjectId(wanted) || !projectList.some((p) => p._id === wanted)) return res.status(404).json({ error: "Project not found" });
    scopeIds = [asId(wanted)];
  }

  const filter = { projectId: { $in: scopeIds } };
  // a deleted project's lines are only for the person who owned it
  filter.$or = [{ projectId: { $in: liveIds } }, { projectOwnerId: asId(userId) }];

  if (typeof req.query.user === "string" && req.query.user && req.query.user !== "all") filter.userName = req.query.user.slice(0, 80);
  if (req.query.type && req.query.type !== "all") {
    if (!ACTIVITY_TYPES.includes(req.query.type)) return res.status(400).json({ error: "Unknown activity type" });
    filter.type = req.query.type;
  }
  const needle = typeof req.query.q === "string" ? req.query.q.trim().slice(0, 80) : "";
  if (needle) {
    const rx = { $regex: escapeRegex(needle), $options: "i" };
    filter.$and = [{ $or: [{ action: rx }, { detail: rx }, { userName: rx }, { projectName: rx }] }];
  }

  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 25));
  const peopleFilter = { projectId: { $in: scopeIds }, $or: filter.$or };

  const [total, items, people] = await Promise.all([
    Activity.countDocuments(filter),
    Activity.find(filter).sort({ createdAt: -1, _id: -1 }).skip((page - 1) * limit).limit(limit).lean(),
    Activity.distinct("userName", peopleFilter),
  ]);

  const liveSet = new Set(liveIds.map(String));
  res.json({
    items: items.map((a) => ({ ...a, projectDeleted: !liveSet.has(String(a.projectId)) })),
    projects: projectList,
    people: [...people].sort((a, b) => a.localeCompare(b)),
    types: ACTIVITY_TYPES,
    pagination: { total, page, limit, totalPages: Math.max(1, Math.ceil(total / limit)) },
  });
}

module.exports = { getHistory };

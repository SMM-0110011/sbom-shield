function extractNameFromPath(pkgPath) {
  const parts = pkgPath.split("node_modules/");
  return parts[parts.length - 1];
}

// bun.lock is JSON with trailing commas, which JSON.parse rejects
function stripTrailingCommas(text) {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inString) {
      out += c;
      if (c === "\\") out += text[++i] ?? "";
      else if (c === '"') inString = false;
      continue;
    }
    if (c === '"') inString = true;
    else if (c === ",") {
      let j = i + 1;
      while (/\s/.test(text[j] || "")) j++;
      if (text[j] === "}" || text[j] === "]") continue;
    }
    out += c;
  }
  return out;
}

function parseJsonLoose(text) {
  try {
    return JSON.parse(text);
  } catch {
    return JSON.parse(stripTrailingCommas(text));
  }
}

const isBunLock = (j) =>
  j.workspaces && j.packages && Object.values(j.packages).some((p) => Array.isArray(p));

function parseBunLock(json) {
  const root = json.workspaces[""] || {};
  const directSet = new Set([
    ...Object.keys(root.dependencies || {}),
    ...Object.keys(root.devDependencies || {}),
    ...Object.keys(root.optionalDependencies || {}),
  ]);
  const entries = Object.values(json.packages).filter((p) => Array.isArray(p) && typeof p[0] === "string");
  const parentMap = new Map();
  for (const entry of entries) {
    const parent = entry[0].slice(0, entry[0].lastIndexOf("@"));
    for (const child of Object.keys({ ...entry[2]?.dependencies, ...entry[2]?.optionalDependencies })) {
      if (!parentMap.has(child)) parentMap.set(child, parent);
    }
  }
  const results = [];
  const seen = new Set();
  for (const entry of entries) {
    const at = entry[0].lastIndexOf("@");
    const name = entry[0].slice(0, at);
    const version = entry[0].slice(at + 1);
    if (at <= 0 || !/^\d/.test(version)) continue; // skips workspace, git and file packages
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const isDirect = directSet.has(name);
    results.push({
      name,
      version,
      ecosystem: "npm",
      dependencyType: isDirect ? "direct" : "transitive",
      parentPackage: isDirect ? "" : parentMap.get(name) || "",
      license: "UNKNOWN",
    });
  }
  return results;
}

function parsePurl(purl) {
  const m = String(purl || "").match(/^pkg:([^/]+)\/(.+?)(?:@([^?#]+))?(?:[?#].*)?$/);
  if (!m) return null;
  const parts = m[2].split("/").map(decodeURIComponent);
  return { type: m[1], name: parts.pop(), namespace: parts.join("/"), version: m[3] ? decodeURIComponent(m[3]) : "" };
}

function parseCycloneDx(rawJson) {
  const results = [];
  const seen = new Set();
  for (const comp of rawJson.components || []) {
    if (!comp.name || !comp.version) continue;
    const p = parsePurl(comp.purl);
    let name = comp.name;
    let version = comp.version;
    if (p?.type === "maven") name = `${p.namespace || comp.group}:${p.name}`;
    else if (p?.type === "golang") {
      name = p.namespace ? `${p.namespace}/${p.name}` : p.name;
      version = version.replace(/^v/, "");
    } else if (p?.type === "npm") name = p.namespace ? `${p.namespace}/${p.name}` : p.name;
    else if (!p && comp.group) name = `${comp.group}${comp.group.startsWith("@") ? "/" : ":"}${comp.name}`;
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    let ecosystem = "npm";
    if (comp.purl?.startsWith("pkg:pypi/")) ecosystem = "PyPI";
    else if (comp.purl?.startsWith("pkg:maven/")) ecosystem = "Maven";
    else if (comp.purl?.startsWith("pkg:golang/")) ecosystem = "Go";

    const firstLic = comp.licenses?.[0]?.license;
    const license = firstLic?.id || firstLic?.name || "UNKNOWN";
    results.push({
      name,
      version,
      ecosystem,
      dependencyType: comp.scope === "required" ? "direct" : "transitive",
      parentPackage: "",
      license,
    });
  }
  return results;
}


class ParseError extends Error {
  constructor(message) {
    super(message);
    this.name = "ParseError";
    this.status = 400;
    this.expose = true;
  }
}

function dep(name, version, ecosystem, dependencyType = "direct", parentPackage = "", license = "UNKNOWN") {
  return { name, version, ecosystem, dependencyType, parentPackage, license };
}

function parseRequirementsTxt(text, warnings) {
  const results = [];
  const seen = new Set();
  let unpinned = 0;
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.split(/\s#/)[0].replace(/^#.*$/, "").trim();
    if (!line || line.startsWith("-")) continue;
    // name, optional [extras], operator, version; environment markers after ";" are ignored
    const match = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(===|==|~=|>=)\s*([^\s;,]+)/);
    if (!match) continue;
    const [, name, op, version] = match;
    if (op !== "==" && op !== "===") unpinned += 1;
    const key = `${name.toLowerCase()}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push(dep(name, version, "PyPI"));
  }
  if (unpinned > 0) {
    warnings.push(
      `${unpinned} requirement(s) are not pinned with ==. The version written was scanned, but pip may install a newer one. Pin versions (pip freeze) for exact results.`
    );
  }
  return results;
}

function parseGoMod(text) {
  const results = [];
  const seen = new Set();
  let block = ""; // which "( ... )" block we are inside
  for (const rawLine of text.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith("//")) continue;
    const open = line.match(/^(require|replace|exclude|retract|tool|godebug)\s*\($/);
    if (open) {
      block = open[1];
      continue;
    }
    if (line === ")") {
      block = "";
      continue;
    }
    if (block) {
      if (block !== "require") continue;
    } else if (line.startsWith("require ")) {
      line = line.slice(8).trim();
    } else {
      continue;
    }
    const match = line.match(/^([a-zA-Z0-9.\-_~/]+)\s+v([0-9]+\.[0-9]+\.[0-9]+[^\s]*)/);
    if (!match) continue;
    const [, name, version] = match;
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push(dep(name, version, "Go", line.includes("// indirect") ? "transitive" : "direct"));
  }
  return results;
}

function parsePomXml(rawText, warnings) {
  let text = rawText.replace(/<!--[\s\S]*?-->/g, "");
  const props = {};
  const propsBlock = text.match(/<properties>([\s\S]*?)<\/properties>/);
  if (propsBlock) {
    for (const m of propsBlock[1].matchAll(/<([A-Za-z0-9_.\-]+)>([^<]*)<\/\1>/g)) props[m[1]] = m[2].trim();
  }
  const resolve = (value) => String(value).replace(/\$\{([^}]+)\}/g, (all, k) => (k in props ? props[k] : all));

  // versions declared in <dependencyManagement> apply to dependencies that omit <version>
  const managed = new Map();
  const mgmt = text.match(/<dependencyManagement>([\s\S]*?)<\/dependencyManagement>/);
  const readDeps = (xml) => {
    const out = [];
    for (const m of xml.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const block = m[1].replace(/<exclusions>[\s\S]*?<\/exclusions>/g, "");
      const g = block.match(/<groupId>([^<]+)<\/groupId>/);
      const a = block.match(/<artifactId>([^<]+)<\/artifactId>/);
      const v = block.match(/<version>([^<]+)<\/version>/);
      if (g && a) out.push({ name: `${g[1].trim()}:${a[1].trim()}`, version: v ? resolve(v[1].trim()) : "" });
    }
    return out;
  };
  if (mgmt) {
    for (const d of readDeps(mgmt[1])) if (d.version) managed.set(d.name, d.version);
    text = text.replace(mgmt[0], "");
  }
  text = text.replace(/<build>[\s\S]*?<\/build>/g, "");

  const results = [];
  const seen = new Set();
  let unresolved = 0;
  for (const d of readDeps(text)) {
    const version = d.version || managed.get(d.name) || "";
    if (!version || version.includes("${")) {
      unresolved += 1;
      continue;
    }
    const key = `${d.name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push(dep(d.name, version, "Maven"));
  }
  if (unresolved > 0) {
    warnings.push(`${unresolved} Maven dependenc${unresolved === 1 ? "y has" : "ies have"} no resolvable version (parent POM or BOM) and was not scanned.`);
  }
  return results;
}

// yarn.lock (classic v1 and berry) does not mark direct dependencies, so packages that no other package
// depends on are treated as direct.
function markRoots(entries, ecosystem) {
  const children = new Set(entries.flatMap((e) => e.deps));
  const parentOf = new Map();
  for (const e of entries) for (const d of e.deps) if (!parentOf.has(d)) parentOf.set(d, e.name);
  const seen = new Set();
  const results = [];
  for (const e of entries) {
    const key = `${e.name}@${e.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const direct = !children.has(e.name);
    results.push(dep(e.name, e.version, ecosystem, direct ? "direct" : "transitive", direct ? "" : parentOf.get(e.name) || ""));
  }
  return results;
}

function parseYarnLock(text) {
  const entries = [];
  for (const block of text.split(/\r?\n\r?\n/)) {
    const lines = block.split(/\r?\n/).filter((l) => l && !l.startsWith("#"));
    if (!lines.length || /^\s/.test(lines[0]) || !lines[0].endsWith(":") || lines[0].startsWith("__metadata")) continue;
    const spec = lines[0].slice(0, -1).split(",")[0].trim().replace(/^"|"$/g, "");
    const at = spec.indexOf("@", 1);
    if (at < 1) continue;
    const name = spec.slice(0, at);
    const ver = lines.map((l) => l.match(/^\s{2}version:?\s+"?([^"\s]+)"?/)).find(Boolean);
    if (!ver) continue;
    const deps = [];
    let inDeps = false;
    for (const l of lines.slice(1)) {
      if (/^\s{2}(dependencies|optionalDependencies):/.test(l)) inDeps = true;
      else if (/^\s{2}\S/.test(l)) inDeps = false;
      else if (inDeps) {
        const d = l.match(/^\s{4}"?(@?[^"\s:]+)"?:?\s/);
        if (d) deps.push(d[1]);
      }
    }
    entries.push({ name, version: ver[1], deps });
  }
  return markRoots(entries, "npm");
}

function parsePoetryLock(text) {
  const entries = [];
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = block.match(/^name\s*=\s*"([^"]+)"/m);
    const version = block.match(/^version\s*=\s*"([^"]+)"/m);
    if (!name || !version) continue;
    const deps = [];
    const depBlock = block.match(/^\[package\.dependencies\]\s*\n([\s\S]*?)(?=^\[|$(?![\s\S]))/m);
    if (depBlock) for (const m of depBlock[1].matchAll(/^([A-Za-z0-9._-]+)\s*=/gm)) deps.push(m[1].toLowerCase());
    entries.push({ name: name[1], version: version[1], deps, lower: name[1].toLowerCase() });
  }
  const children = new Set(entries.flatMap((e) => e.deps));
  return entries.map((e) =>
    dep(e.name, e.version, "PyPI", children.has(e.lower) ? "transitive" : "direct", "")
  );
}

function parsePipfileLock(json, warnings) {
  const results = [];
  const seen = new Set();
  for (const section of ["default", "develop"]) {
    for (const [name, meta] of Object.entries(json[section] || {})) {
      const version = String(meta?.version || "").replace(/^===?/, "");
      if (!version) continue;
      const key = `${name}@${version}`;
      if (seen.has(key)) continue;
      seen.add(key);
      results.push(dep(name, version, "PyPI"));
    }
  }
  warnings.push("Pipfile.lock does not separate direct from transitive packages, so all are listed as direct.");
  return results;
}

function detect(rawText, lower) {
  const t = rawText.trimStart();
  if (lower.endsWith("yarn.lock") || /^# yarn lockfile v1/m.test(t.slice(0, 200)) || t.startsWith("__metadata:")) return "yarn.lock";
  if (lower.endsWith("poetry.lock") || t.includes("[[package]]")) return "poetry.lock";
  if (lower.endsWith("pipfile.lock")) return "Pipfile.lock";
  if (lower.endsWith("go.mod") || /^module\s+\S+/m.test(t)) return "go.mod";
  if (lower.endsWith(".xml") || t.startsWith("<")) return "pom.xml";
  if (lower.endsWith(".txt") || (!t.startsWith("{") && !t.startsWith("["))) return "requirements.txt";
  return "json";
}

function parseNpmLockJson(rawJson) {
  const results = [];
  const seen = new Set();

  if (rawJson.packages && typeof rawJson.packages === "object") {
    const rootPkg = rawJson.packages[""] || {};
    const directSet = new Set([
      ...Object.keys(rootPkg.dependencies || {}),
      ...Object.keys(rootPkg.devDependencies || {}),
      ...Object.keys(rootPkg.optionalDependencies || {}),
    ]);

    const parentMap = new Map();
    for (const [pkgPath, meta] of Object.entries(rawJson.packages)) {
      if (!pkgPath || !meta) continue;
      const parentName = extractNameFromPath(pkgPath);
      for (const child of Object.keys(meta.dependencies || {})) {
        if (!parentMap.has(child) && !directSet.has(child)) parentMap.set(child, parentName);
      }
    }

    for (const [pkgPath, meta] of Object.entries(rawJson.packages)) {
      if (!pkgPath || !meta || !meta.version || meta.link) continue;
      const name = extractNameFromPath(pkgPath);
      if (!name) continue;
      const key = `${name}@${meta.version}`;
      if (seen.has(key)) continue;
      seen.add(key);

      // a package nested under another package's node_modules was installed for that package
      const segments = pkgPath.split("node_modules/").filter(Boolean);
      const nestedParent = segments.length > 1 ? segments[segments.length - 2].replace(/\/$/, "") : "";
      const isDirect = directSet.has(name) && segments.length === 1;
      results.push(
        dep(
          name,
          meta.version,
          "npm",
          isDirect ? "direct" : "transitive",
          isDirect ? "" : nestedParent || parentMap.get(name) || "",
          typeof meta.license === "string" ? meta.license : "UNKNOWN"
        )
      );
    }
    return results;
  }

  const rootDeps = rawJson.dependencies || {};
  function walk(deps, isDirect, parentName) {
    for (const [name, meta] of Object.entries(deps)) {
      if (!meta || typeof meta !== "object" || !meta.version) continue;
      const key = `${name}@${meta.version}`;
      if (!seen.has(key)) {
        seen.add(key);
        results.push(
          dep(name, meta.version, "npm", isDirect ? "direct" : "transitive", isDirect ? "" : parentName,
            typeof meta.license === "string" ? meta.license : "UNKNOWN")
        );
      }
      if (meta.dependencies) walk(meta.dependencies, false, name);
    }
  }
  walk(rootDeps, true, "");
  return results;
}

function parseDependencyInput(rawText, fileName = "package-lock.json") {
  const text = String(rawText ?? "");
  const lower = String(fileName).toLowerCase();
  const warnings = [];
  let format;
  let ecosystem;
  let packages;

  try {
    const kind = detect(text, lower);
    if (kind === "yarn.lock") {
      [format, ecosystem, packages] = ["yarn.lock", "npm", parseYarnLock(text)];
    } else if (kind === "poetry.lock") {
      [format, ecosystem, packages] = ["poetry.lock", "PyPI", parsePoetryLock(text)];
    } else if (kind === "go.mod") {
      [format, ecosystem, packages] = ["go.mod", "Go", parseGoMod(text)];
    } else if (kind === "pom.xml") {
      [format, ecosystem, packages] = ["pom.xml", "Maven", parsePomXml(text, warnings)];
    } else if (kind === "requirements.txt") {
      [format, ecosystem, packages] = ["requirements.txt", "PyPI", parseRequirementsTxt(text, warnings)];
    } else {
      const rawJson = parseJsonLoose(text);
      if (kind === "Pipfile.lock" || (rawJson._meta && (rawJson.default || rawJson.develop))) {
        [format, ecosystem, packages] = ["Pipfile.lock", "PyPI", parsePipfileLock(rawJson, warnings)];
      } else if (isBunLock(rawJson)) {
        [format, ecosystem, packages] = ["bun.lock", "npm", parseBunLock(rawJson)];
        warnings.push("bun.lock does not contain license data, so licenses are shown as unknown.");
      } else if (rawJson.bomFormat === "CycloneDX") {
        packages = parseCycloneDx(rawJson);
        [format, ecosystem] = ["cyclonedx", packages[0]?.ecosystem || "npm"];
      } else {
        [format, ecosystem, packages] = ["lockfile", "npm", parseNpmLockJson(rawJson)];
      }
    }
  } catch (err) {
    if (err instanceof ParseError) throw err;
    throw new ParseError(
      `Could not read "${fileName}" as a supported dependency file (package-lock.json, yarn.lock, bun.lock, requirements.txt, poetry.lock, Pipfile.lock, go.mod, pom.xml or CycloneDX JSON).`
    );
  }

  if (!packages.length) {
    throw new ParseError(
      `No dependencies were found in "${fileName}". Upload a lockfile such as package-lock.json, not package.json.`
    );
  }
  return { format, ecosystem, packages, warnings };
}

module.exports = parseDependencyInput;
module.exports.ParseError = ParseError;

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

function parseRequirementsTxt(text) {
  const results = [];
  const seen = new Set();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.split("#")[0].trim();
    if (!line || line.startsWith("-")) continue;
    const match = line.match(/^([A-Za-z0-9_.-]+)\s*(?:==|>=|~=)\s*([^\s;]+)/);
    if (!match) continue;
    const [, name, version] = match;
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push({
      name,
      version,
      ecosystem: "PyPI",
      dependencyType: "direct",
      parentPackage: "",
      license: "UNKNOWN",
    });
  }
  return results;
}

function parseGoMod(text) {
  const results = [];
  const seen = new Set();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("//") || line.startsWith("module ") || line.startsWith("go ")) continue;
    const match = line.match(/^([a-zA-Z0-9.\-_/]+)\s+v([0-9]+\.[0-9]+\.[0-9]+[^\s]*)/);
    if (!match) continue;
    const [, name, version] = match;
    const isIndirect = line.includes("// indirect");
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push({
      name,
      version,
      ecosystem: "Go",
      dependencyType: isIndirect ? "transitive" : "direct",
      parentPackage: "",
      license: "UNKNOWN",
    });
  }
  return results;
}

function parsePomXml(text) {
  const results = [];
  const seen = new Set();
  const depRegex = /<dependency>([\s\S]*?)<\/dependency>/g;
  let m;
  while ((m = depRegex.exec(text)) !== null) {
    const block = m[1];
    const g = block.match(/<groupId>([^<]+)<\/groupId>/);
    const a = block.match(/<artifactId>([^<]+)<\/artifactId>/);
    const v = block.match(/<version>([^<]+)<\/version>/);
    if (!g || !a || !v) continue;
    const name = `${g[1].trim()}:${a[1].trim()}`;
    const version = v[1].trim();
    const key = `${name}@${version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    results.push({
      name,
      version,
      ecosystem: "Maven",
      dependencyType: "direct",
      parentPackage: "",
      license: "UNKNOWN",
    });
  }
  return results;
}

function parseDependencyInput(rawText, fileName = "package-lock.json") {
  const lower = fileName.toLowerCase();
  if (lower.endsWith(".txt") || (!rawText.trim().startsWith("{") && !rawText.trim().startsWith("<"))) {
    if (lower.includes("go.mod") || rawText.includes("require (")) {
      return { format: "go.mod", ecosystem: "Go", packages: parseGoMod(rawText) };
    }
    return { format: "requirements.txt", ecosystem: "PyPI", packages: parseRequirementsTxt(rawText) };
  }
  if (lower.endsWith(".xml") || rawText.trim().startsWith("<")) {
    return { format: "pom.xml", ecosystem: "Maven", packages: parsePomXml(rawText) };
  }

  const rawJson = parseJsonLoose(rawText);
  if (isBunLock(rawJson)) return { format: "bun.lock", ecosystem: "npm", packages: parseBunLock(rawJson) };
  if (rawJson.bomFormat === "CycloneDX") {
    const pkgs = parseCycloneDx(rawJson);
    return { format: "cyclonedx", ecosystem: pkgs[0]?.ecosystem || "npm", packages: pkgs };
  }

  const results = [];
  const seen = new Set();

  if (rawJson.packages && typeof rawJson.packages === "object") {
    const rootPkg = rawJson.packages[""] || {};
    const directSet = new Set([
      ...Object.keys(rootPkg.dependencies || {}),
      ...Object.keys(rootPkg.devDependencies || {}),
    ]);

    const parentMap = new Map();
    for (const [pkgPath, meta] of Object.entries(rawJson.packages)) {
      if (!pkgPath || !meta) continue;
      const parentName = extractNameFromPath(pkgPath);
      for (const child of Object.keys(meta.dependencies || {})) {
        if (!parentMap.has(child) && !directSet.has(child)) {
          parentMap.set(child, parentName);
        }
      }
    }

    for (const [pkgPath, meta] of Object.entries(rawJson.packages)) {
      if (!pkgPath || !meta || !meta.version) continue;
      const name = extractNameFromPath(pkgPath);
      if (!name) continue;
      const key = `${name}@${meta.version}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const isDirect = directSet.has(name);
      results.push({
        name,
        version: meta.version,
        ecosystem: "npm",
        dependencyType: isDirect ? "direct" : "transitive",
        parentPackage: isDirect ? "" : parentMap.get(name) || "",
        license: typeof meta.license === "string" ? meta.license : "UNKNOWN",
      });
    }
    return { format: "lockfile", ecosystem: "npm", packages: results };
  }

  const rootDeps = rawJson.dependencies || {};
  function walk(deps, isDirect, parentName) {
    for (const [name, meta] of Object.entries(deps)) {
      if (!meta || !meta.version) continue;
      const key = `${name}@${meta.version}`;
      if (!seen.has(key)) {
        seen.add(key);
        results.push({
          name,
          version: meta.version,
          ecosystem: "npm",
          dependencyType: isDirect ? "direct" : "transitive",
          parentPackage: isDirect ? "" : parentName,
          license: typeof meta.license === "string" ? meta.license : "UNKNOWN",
        });
      }
      if (meta.dependencies) walk(meta.dependencies, false, name);
    }
  }
  walk(rootDeps, true, "");
  return { format: "lockfile", ecosystem: "npm", packages: results };
}

module.exports = parseDependencyInput;

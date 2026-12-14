function extractNameFromPath(pkgPath) {
  const parts = pkgPath.split("node_modules/");
  return parts[parts.length - 1];
}

function parseCycloneDx(rawJson) {
  const results = [];
  const seen = new Set();
  for (const comp of rawJson.components || []) {
    if (!comp.name || !comp.version) continue;
    const key = `${comp.name}@${comp.version}`;
    if (seen.has(key)) continue;
    seen.add(key);

    let ecosystem = "npm";
    if (comp.purl?.startsWith("pkg:pypi/")) ecosystem = "PyPI";
    else if (comp.purl?.startsWith("pkg:maven/")) ecosystem = "Maven";
    else if (comp.purl?.startsWith("pkg:golang/")) ecosystem = "Go";

    const firstLic = comp.licenses?.[0]?.license;
    const license = firstLic?.id || firstLic?.name || "UNKNOWN";
    results.push({
      name: comp.name,
      version: comp.version,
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

  const rawJson = JSON.parse(rawText);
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

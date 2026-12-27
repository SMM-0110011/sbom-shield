// Which uploaded file names are accepted as dependency files (the parser still decides the exact format)
const NAMES = new Set([
  "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "poetry.lock",
  "pipfile.lock", "pipfile", "go.mod", "go.sum", "pom.xml", "requirements.txt", "sbom.json", "bom.json",
]);
const EXTENSIONS = [".json", ".lock", ".txt", ".xml", ".mod", ".yaml", ".yml", ".toml"];

function isSupportedUpload(fileName) {
  const base = String(fileName || "").split(/[\\/]/).pop().toLowerCase();
  if (!base || base.length > 200) return false;
  return NAMES.has(base) || EXTENSIONS.some((e) => base.endsWith(e));
}

const UPLOAD_HELP = "Upload a dependency file such as package-lock.json, yarn.lock, requirements.txt, poetry.lock, Pipfile.lock, go.mod, pom.xml or a CycloneDX .json file.";

module.exports = { isSupportedUpload, UPLOAD_HELP };

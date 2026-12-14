const test = require("node:test");
const assert = require("node:assert/strict");
const findManifests = require("../utils/githubManifests");

test("finds manifests in subfolders and skips node_modules", async (t) => {
  const tree = ["server/package-lock.json", "a/node_modules/x/package-lock.json", "README.md"]
    .map((path) => ({ path, type: "blob" }));
  t.mock.method(global, "fetch", async (url) =>
    url.includes("api.github.com")
      ? { ok: true, status: 200, json: async () => ({ tree }) }
      : { ok: true, text: async () => "{}" }
  );
  const { files } = await findManifests("o", "r");
  assert.deepEqual(files.map((f) => f.path), ["server/package-lock.json"]);
});

test("reports GitHub rate limiting", async (t) => {
  t.mock.method(global, "fetch", async () => ({ ok: false, status: 403, headers: new Headers({ "x-ratelimit-remaining": "0" }) }));
  await assert.rejects(findManifests("o", "r"), /limit reached/);
});

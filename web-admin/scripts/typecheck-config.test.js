/** @file Checks actual compiler configuration, execution contexts and maintained-source coverage. */
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import ts from "typescript";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
/** @type {{schema_version:number,baseline:string[],browser_entrypoints:string[],node_entrypoints:string[]}} */
const targets = JSON.parse(readFileSync(join(root, "typecheck-targets.json"), "utf8"));

/** @param {string} name */
function project(name) {
  const path = join(root, name);
  const loaded = ts.readConfigFile(path, ts.sys.readFile);
  assert.equal(loaded.error, undefined, `${name} must be a readable compiler project`);
  const parsed = ts.parseJsonConfigFileContent(loaded.config, ts.sys, root, undefined, path);
  assert.deepEqual(parsed.errors, [], `${name} must parse without config diagnostics`);
  return parsed;
}

/** @param {string} directory @returns {string[]} */
function maintainedSources(directory) {
  return readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    if (["node_modules", "dist"].includes(entry.name)) return [];
    const path = join(directory, entry.name);
    if (entry.isDirectory()) return maintainedSources(path);
    return entry.isFile() && /(?:\.js|\.d\.ts)$/.test(entry.name) ? [relative(root, path)] : [];
  });
}

test("the development compiler is pinned and resolves locally", () => {
  const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  assert.equal(manifest.devDependencies.typescript, "5.9.3");
  assert.equal(ts.version, manifest.devDependencies.typescript);
  assert.equal(targets.schema_version, 1);
  assert.equal(targets.baseline.length, 26);
  assert.equal(new Set(targets.baseline).size, 26);
});

test("both projects retain every effective strict setting and no-emit JavaScript checking", () => {
  for (const name of ["tsconfig.json", "tsconfig.node.json"]) {
    const { options } = project(name);
    for (const key of /** @type {const} */ (["allowJs", "checkJs", "noEmit", "strict"])) assert.equal(options[key], true);
    for (const key of /** @type {const} */ (["noImplicitAny", "noImplicitThis", "strictNullChecks", "strictFunctionTypes", "strictBindCallApply", "strictPropertyInitialization", "strictBuiltinIteratorReturn", "alwaysStrict", "useUnknownInCatchVariables"])) assert.notEqual(options[key], false, key);
    assert.notEqual(options.skipLibCheck, true);
    assert.notEqual(options.noCheck, true);
    assert.notEqual(options.noResolve, true);
  }
});

test("browser entrypoints include the console tool, with no Node-only roots or ambient Node declarations", () => {
  const parsed = project("tsconfig.json");
  assert.deepEqual(parsed.options.types, []);
  assert.deepEqual(parsed.fileNames.filter(p => p.endsWith(".js")).map(p => relative(root, p)).sort(), targets.browser_entrypoints);
  assert(targets.browser_entrypoints.includes("scripts/measure-output-render.js"));
  const program = ts.createProgram(parsed.fileNames, parsed.options);
  assert(!program.getSourceFiles().some(p => p.fileName.includes("/node_modules/@types/node/")), "Node globals must not enter the browser program");
});

test("Node entrypoints and transitive browser imports preserve the complete source union", () => {
  const parsed = project("tsconfig.node.json");
  assert.deepEqual(parsed.options.types, ["node"]);
  assert.deepEqual(parsed.fileNames.filter(p => p.endsWith(".js")).map(p => relative(root, p)).sort(), targets.node_entrypoints);
  const covered = new Set(["tsconfig.json", "tsconfig.node.json"].flatMap(name => {
    const p = project(name);
    return ts.createProgram(p.fileNames, p.options).getSourceFiles().map(file => relative(root, file.fileName));
  }));
  for (const name of new Set([...targets.baseline, ...maintainedSources(root)])) assert(covered.has(name), `Unchecked maintained source: ${name}`);
});

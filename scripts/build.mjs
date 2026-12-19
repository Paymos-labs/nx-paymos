import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const srcDir = path.join(rootDir, "src");
const distDir = path.join(rootDir, "dist");

function copyRecursive(src, dest) {
  const stat = fs.lstatSync(src);
  if (stat.isSymbolicLink()) {
    throw new Error(`Refusing to copy symbolic link during build: ${src}`);
  }
  if (stat.isDirectory()) {
    fs.mkdirSync(dest, { recursive: true });
    for (const entry of fs.readdirSync(src)) {
      copyRecursive(path.join(src, entry), path.join(dest, entry));
    }
    return;
  }
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.copyFileSync(src, dest);
}

// 1. Clean dist/
fs.rmSync(distDir, { recursive: true, force: true });

// 2. Compile TypeScript with tsconfig.build.json
const tscPath = require.resolve("typescript/bin/tsc");
execFileSync(process.execPath, [tscPath, "-p", path.join(rootDir, "tsconfig.build.json")], {
  cwd: rootDir,
  stdio: "inherit",
});

// 3. Copy generator/executor schema.json and generator template files/ directories into dist/
for (const group of ["generators", "executors"]) {
  const groupSrc = path.join(srcDir, group);
  if (!fs.existsSync(groupSrc)) continue;
  for (const entry of fs.readdirSync(groupSrc, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const itemSrc = path.join(groupSrc, entry.name);
    const itemDist = path.join(distDir, group, entry.name);

    const schemaSrc = path.join(itemSrc, "schema.json");
    if (fs.existsSync(schemaSrc)) {
      copyRecursive(schemaSrc, path.join(itemDist, "schema.json"));
    }

    const filesSrc = path.join(itemSrc, "files");
    if (fs.existsSync(filesSrc)) {
      copyRecursive(filesSrc, path.join(itemDist, "files"));
    }
  }
}

// 4. Verify all manifest targets exist in dist/
const generatorsManifest = JSON.parse(
  fs.readFileSync(path.join(rootDir, "generators.json"), "utf8"),
);
for (const [name, entry] of Object.entries(generatorsManifest.generators ?? {})) {
  const factoryPath = path.resolve(rootDir, `${entry.factory}.js`);
  const schemaPath = path.resolve(rootDir, entry.schema);
  if (!fs.existsSync(factoryPath)) {
    throw new Error(`Missing compiled generator factory for "${name}": ${factoryPath}`);
  }
  if (!fs.existsSync(schemaPath)) {
    throw new Error(`Missing generator schema for "${name}": ${schemaPath}`);
  }
}

const executorsManifest = JSON.parse(
  fs.readFileSync(path.join(rootDir, "executors.json"), "utf8"),
);
for (const [name, entry] of Object.entries(executorsManifest.executors ?? {})) {
  const implPath = path.resolve(rootDir, `${entry.implementation}.js`);
  const schemaPath = path.resolve(rootDir, entry.schema);
  if (!fs.existsSync(implPath)) {
    throw new Error(`Missing compiled executor implementation for "${name}": ${implPath}`);
  }
  if (!fs.existsSync(schemaPath)) {
    throw new Error(`Missing executor schema for "${name}": ${schemaPath}`);
  }
}

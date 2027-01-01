#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateReleaseNotes } from "./release-notes.mjs";

const rootDir = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);
const scriptsDir = path.join(rootDir, "scripts");

const RELEASE_FILES = [
  "apps/api-rust/package.json",
  "apps/api-rust/Cargo.lock",
  "apps/api-rust/crates/safe-app/Cargo.toml",
  "apps/api-rust/crates/safe-cli/Cargo.toml",
  "apps/api-rust/crates/safe-server/Cargo.toml",
  "apps/desktop/package.json",
  "apps/web/package.json",
  "apps/mobile/package.json",
  "apps/mobile/app.json",
  "apps/desktop/src-tauri/Cargo.toml",
  "apps/desktop/src-tauri/tauri.conf.json",
  "apps/desktop/src-tauri/release-notes.json",
  "apps/web/src/lib/core/release-notes.json",
  "bun.lock",
];

function git(args, options = {}) {
  const output = execFileSync("git", args, {
    cwd: rootDir,
    encoding: "utf8",
    stdio: options.stdio ?? "pipe",
  });
  return (output ?? "").trim();
}

function runScript(script, forwardedArgs) {
  execFileSync(
    process.execPath,
    [path.join(scriptsDir, script), ...forwardedArgs],
    { cwd: rootDir, stdio: "inherit" },
  );
}

function printHelp() {
  console.log(`Mulverse Safe Release CLI

Usage:
  bun run release prepare [patch|minor|major|x.y.z] [--dry-run]
  bun run release notes [--force]
  bun run release commit

Shortcuts:
  bun run release:prepare ...
  bun run release:notes ...
  bun run release:commit`);
}

function prepareRelease(args) {
  if (args.some((arg) => arg.startsWith("--") && arg !== "--dry-run")) {
    throw new Error(
      "Supported option: --dry-run. Otherwise provide patch, minor, major, or a SemVer version.",
    );
  }
  const versionArgs = args.filter((arg) => arg !== "--dry-run");
  if (versionArgs.length > 1) {
    throw new Error(
      "Provide one version bump type or one explicit SemVer version.",
    );
  }

  if (args.includes("--dry-run")) {
    runScript("release-version.mjs", [...versionArgs, "--dry-run"]);
    return;
  }

  if (git(["status", "--porcelain"])) {
    throw new Error(
      "Release preparation requires a clean working tree. Commit or stash current changes first.",
    );
  }

  runScript("release-version.mjs", versionArgs);
  runScript("release-notes.mjs", []);
  console.log(
    "Review and complete releases/vX.Y.Z.md, then run bun run release:commit.",
  );
}

function commitRelease() {
  const { version } = JSON.parse(
    fs.readFileSync(path.join(rootDir, "apps/desktop/package.json"), "utf8"),
  );
  const tag = `v${version}`;
  const notesPath = path.join(rootDir, "releases", `${tag}.md`);
  const notes = fs.readFileSync(notesPath, "utf8");
  validateReleaseNotes(
    notes,
    `Release notes at ${path.relative(rootDir, notesPath)}`,
  );

  if (git(["tag", "--list", tag])) {
    throw new Error(`Tag ${tag} already exists.`);
  }
  if (git(["diff", "--cached", "--name-only"])) {
    throw new Error(
      "The Git index has staged changes. Commit or unstage them before preparing a release commit.",
    );
  }

  const existingFiles = RELEASE_FILES.filter((file) =>
    fs.existsSync(path.join(rootDir, file)),
  );
  git(["add", "--", ...existingFiles, path.relative(rootDir, notesPath)]);
  if (git(["diff", "--cached", "--name-only"])) {
    git(["commit", "-m", `chore(release): ${tag}`], { stdio: "inherit" });
  }

  const releaseCommit =
    git(["log", "--format=%H%x1f%s", "HEAD"])
      .split(/\r?\n/)
      .map((record) => record.split("\x1f"))
      .find(([, subject]) => subject === `chore(release): ${tag}`)?.[0] ?? null;

  if (!releaseCommit) {
    throw new Error(
      `No release changes are staged, and no release commit for ${tag} exists in the current branch.`,
    );
  }

  git(["tag", "-a", tag, releaseCommit, "-m", `Mulverse Safe ${tag}`], {
    stdio: "inherit",
  });
  console.log(
    `Created release commit and annotated tag ${tag}. Push the commit and tag to trigger CI.`,
  );
}

function main() {
  const [command, ...rest] = process.argv.slice(2);
  switch (command) {
    case "prepare":
      prepareRelease(rest);
      break;
    case "notes":
      runScript("release-notes.mjs", rest);
      break;
    case "commit":
      commitRelease();
      break;
    case undefined:
    case "help":
    case "--help":
    case "-h":
      printHelp();
      break;
    default:
      throw new Error(
        `Unknown release command "${command}". Run "bun run release --help" for usage.`,
      );
  }
}

try {
  main();
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
}

// Usage: node check-licenses.mjs <package-dir> <allowed-licenses-file> [extra-licenses]
//
// Reads the installed production dependency tree of <package-dir>, the
// package itself included unless it is private, and fails when a
// package's license is not permitted. Packages that are installed only
// for the package's own optional peer dependencies are left out, because
// installing the package does not bring them. license-checker-rseidelsohn's
// own --onlyAllow does a substring match, which accepts
// "MIT AND GPL-3.0-only", so the SPDX expression is evaluated here.
import { copyFileSync, existsSync, mkdtempSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import Arborist from "@npmcli/arborist";
import { init } from "license-checker-rseidelsohn";
import satisfies from "spdx-satisfies";
import { parseList, readList } from "./lists.mjs";

/**
 * Returns why `license` is not permitted, or undefined when it is.
 * license-checker-rseidelsohn marks a license it inferred from a license
 * file, rather than read from package.json, with a trailing `*`; the
 * inferred identifier is evaluated like a declared one.
 */
export function licenseProblem(license, allowed) {
  if (typeof license !== "string" || license.trim() === "") {
    return "no license declared";
  }
  const expression = license.trim().replace(/\*$/u, "");
  if (expression === "UNKNOWN" || expression === "UNLICENSED") {
    return `license is ${expression}`;
  }
  try {
    return satisfies(expression, allowed) ? undefined : `"${expression}" is not permitted`;
  } catch {
    return `"${expression}" is not a valid SPDX expression`;
  }
}

/**
 * Returns why `entry` cannot be a permitted license, or undefined when it
 * can. spdx-satisfies accepts only single SPDX identifiers, optionally
 * with `+` or `WITH <exception>`, in the permitted list, and throws on
 * anything else, which would otherwise surface as an error against
 * whichever package is checked first.
 */
export function allowedEntryProblem(entry) {
  try {
    satisfies(entry, [entry]);
    return undefined;
  } catch {
    return `"${entry}" is not a single SPDX license identifier`;
  }
}

/**
 * Checks a license-checker-rseidelsohn result map. A package whose
 * `licenses` field is a list (the legacy package.json `licenses` array)
 * must have every entry permitted.
 */
export function findViolations(packages, allowed) {
  const violations = [];
  for (const [id, info] of Object.entries(packages).sort(([a], [b]) => a.localeCompare(b))) {
    const licenses = Array.isArray(info.licenses) ? info.licenses : [info.licenses];
    const problems =
      licenses.length === 0
        ? ["no license declared"]
        : licenses.map((license) => licenseProblem(license, allowed)).filter(Boolean);
    if (problems.length > 0) violations.push({ id, problems });
  }
  return violations;
}

function scan(start) {
  return new Promise((resolve, reject) => {
    init({ start, production: true }, (error, packages) => {
      if (error) reject(error);
      else resolve(Object.values(packages));
    });
  });
}

// Scans one package at a time, because a scan of the whole tree keeps one
// entry per name@version. Scans a copy without the dependency fields, because
// npm rejects some `overrides` in a root package that it ignores in others.
async function readLicense(node) {
  const { name = node.name, version, license, licenses, readme } = node.package;
  const copy = mkdtempSync(join(realpathSync(tmpdir()), "check-licenses-"));
  try {
    for (const entry of readdirSync(node.realpath, { withFileTypes: true })) {
      if (entry.isFile()) copyFileSync(join(node.realpath, entry.name), join(copy, entry.name));
    }
    rmSync(join(copy, "package.json"), { force: true });
    writeFileSync(join(copy, "package.json"), JSON.stringify({ name, version, license, licenses, readme }));
    const [info] = await scan(copy);
    return { licenses: info.licenses };
  } catch (error) {
    throw new Error(`the license of ${idOf(node)} could not be read: ${error.message}`);
  } finally {
    rmSync(copy, { recursive: true, force: true });
  }
}

// Arborist treats a node_modules folder it cannot list as an empty one.
function listingProblem({ realpath }) {
  const folder = join(realpath, "node_modules");
  if (!existsSync(folder)) return [];
  try {
    for (const entry of readdirSync(folder)) {
      if (entry.startsWith("@")) readdirSync(join(folder, entry));
    }
    return [];
  } catch (error) {
    return [error.message];
  }
}

// Arborist reads a list of names as dependencies called "0", "1" and so on,
// and reports nothing when those are optional.
function malformedFields(node) {
  return ["dependencies", "optionalDependencies", "peerDependencies"]
    .filter((field) => {
      const value = node.package[field];
      return (Array.isArray(value) || typeof value === "string") && value.length > 0;
    })
    .map((field) => `${field} of ${idOf(node)} is not an object`);
}

function idOf(node) {
  return `${node.packageName ?? node.name}@${node.version}`;
}

// Goes by the names in package.json, not by Arborist's edge type: a name
// that is also in devDependencies has a "dev" edge, whatever else it is.
function isInstalledFor({ package: pkg }, name) {
  return [pkg.dependencies, pkg.optionalDependencies, pkg.peerDependencies].some(
    (names) => names && Object.hasOwn(names, name),
  );
}

function isRequired({ package: pkg }, name) {
  if (Object.hasOwn(pkg.optionalDependencies ?? {}, name)) return false;
  return Object.hasOwn(pkg.dependencies ?? {}, name) || !pkg.peerDependenciesMeta?.[name]?.optional;
}

function isOnlyOptionalPeer({ package: pkg }, name) {
  return (
    pkg.peerDependenciesMeta?.[name]?.optional === true &&
    !Object.hasOwn(pkg.dependencies ?? {}, name) &&
    !Object.hasOwn(pkg.optionalDependencies ?? {}, name)
  );
}

/**
 * Returns `root` and every package reachable from it, and the dependencies
 * that should be installed but are not. `skip` names the direct
 * dependencies of `root` not to follow.
 */
function walk(root, skip = () => false) {
  const nodes = new Set();
  const missing = [];
  const queue = [root];
  while (queue.length > 0) {
    const node = queue.pop().target;
    if (nodes.has(node)) continue;
    nodes.add(node);
    for (const [name, edge] of node.edgesOut) {
      if (!isInstalledFor(node, name) || (node === root && skip(name))) continue;
      if (edge.to) queue.push(edge.to);
      else if (isRequired(node, name)) missing.push(`${idOf(node)} needs ${name}, which is not installed`);
    }
    // A published package can carry bundled packages it declares nowhere
    // else. npm pack leaves those out of the root's own tarball.
    for (const name of node === root ? [] : (node.package.bundleDependencies ?? [])) {
      if (node.children.has(name)) queue.push(node.children.get(name));
    }
  }
  return { nodes, missing };
}

/**
 * Returns the installed packages that installing the package in `start`
 * brings, as a license-checker-rseidelsohn result map, and the sorted IDs
 * (`name@version`) of those left out because only its optional peer
 * dependencies bring them. Throws when the tree is incomplete or cannot be
 * read, because a package could then be left out by mistake.
 */
export async function readShippedPackages(start) {
  // Without forceActual, Arborist can read npm's record of the tree in
  // node_modules/.package-lock.json instead of the installed packages.
  const tree = await new Arborist({ path: start }).loadActual({ forceActual: true });
  const root = tree.target;
  const shipped = walk(root, (name) => isOnlyOptionalPeer(root, name));
  const problems = [...shipped.missing];
  for (const node of shipped.nodes) {
    problems.push(...node.errors.map((error) => `${node.location || "."}: ${error.message}`));
    problems.push(...malformedFields(node), ...listingProblem(node));
  }
  if (problems.length > 0) throw new Error(problems.join("; "));

  const packages = {};
  for (const node of shipped.nodes) {
    if (node.package.private) continue;
    const id = idOf(node);
    packages[Object.hasOwn(packages, id) ? `${id} (${node.location})` : id] = await readLicense(node);
  }
  const shippedIds = new Set([...shipped.nodes].map(idOf));
  const installedIds = new Set([...walk(root).nodes].map(idOf));
  return { packages, leftOut: [...installedIds].filter((id) => !shippedIds.has(id)).sort() };
}

async function main() {
  const [start, allowedPath, extra = ""] = process.argv.slice(2);
  if (!start || !allowedPath) {
    console.error("usage: node check-licenses.mjs <package-dir> <allowed-licenses-file> [extra-licenses]");
    process.exit(2);
  }
  const sources = [
    [allowedPath, readList(allowedPath)],
    ["additional licenses", parseList(extra)],
  ];
  let invalid = false;
  for (const [source, entries] of sources) {
    for (const entry of entries) {
      const problem = allowedEntryProblem(entry);
      if (problem) {
        console.log(`::error title=Invalid permitted license::${source}: ${problem}`);
        invalid = true;
      }
    }
  }
  if (invalid) process.exit(2);
  const allowed = sources.flatMap(([, entries]) => entries);
  let shipped;
  try {
    shipped = await readShippedPackages(start);
  } catch (error) {
    console.log(`::error title=Dependency tree not readable::${error.message}`);
    process.exit(1);
  }
  const { packages, leftOut } = shipped;
  const violations = findViolations(packages, allowed);
  console.log(`Checked ${Object.keys(packages).length} packages against ${allowed.length} permitted licenses.`);
  if (leftOut.length > 0) {
    console.log(`Left out ${leftOut.length} installed only for optional peer dependencies: ${leftOut.join(", ")}`);
  }
  for (const { id, problems } of violations) {
    console.log(`::error title=License not permitted::${id}: ${problems.join("; ")}`);
  }
  if (violations.length > 0) process.exit(1);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  await main();
}

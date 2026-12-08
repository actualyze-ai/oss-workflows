// Usage: node check-audit.mjs [--root <repository-root>] [--fail-on-stale] [<directory>...]
//
// Runs `npm audit` over the full dependency tree of each <directory>,
// given relative to the repository root (default "."), and fails on any
// advisory of moderate or higher severity that no line of
// <repository-root>/.github/audit-exceptions.txt covers. The root
// defaults to the current directory.
//
// Each exception line reads
//
//   <GHSA-ID> <expires YYYY-MM-DD> <directory or *> <reason>
//
// The directory scopes the line to the audit of that directory; `*`
// covers every audited directory. A line fails the audit when it is
// malformed, when its expiry date has passed, or when the expiry is more
// than 90 days after the day of the run. `#` starts a comment line.
//
// A line whose advisory the audit no longer reports is stale. Stale lines
// are warnings, so a dependency update that fixes an excepted advisory
// passes; --fail-on-stale makes them failures. A `*` line is stale only
// when none of the directories audited in the same run reports its
// advisory, so it is never stale when one directory is audited.
//
// The exception file must be a regular file, and neither it nor `.github`
// may be a symbolic link.
//
// Exit codes: 0 when every advisory at moderate or higher is excepted,
// 1 on findings, 2 when the audit could not run or its report could not
// be read. A tool error never counts as a clean audit.
import { spawnSync } from "node:child_process";
import { lstatSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, join, posix } from "node:path";
import { pathToFileURL } from "node:url";

export const EXCEPTIONS_FILE = ".github/audit-exceptions.txt";
export const MAX_EXCEPTION_DAYS = 90;
export const EXIT_CLEAN = 0;
export const EXIT_FINDINGS = 1;
export const EXIT_TOOL_ERROR = 2;
export const AUDIT_TIMEOUT_MS = 10 * 60_000;

const SEVERITY_RANK = { info: 0, low: 1, moderate: 2, high: 3, critical: 4 };
const GATED_RANK = SEVERITY_RANK.moderate;
const GHSA = "GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}";
const GHSA_ID = new RegExp(`^${GHSA}$`, "iu");
const GHSA_IN_URL = new RegExp(`/(${GHSA})/?$`, "iu");

function isSeverity(value) {
  return typeof value === "string" && Object.hasOwn(SEVERITY_RANK, value);
}

/** An `npm audit` run that produced no report the check can trust. */
export class AuditToolError extends Error {}

function normalizeGhsa(id) {
  return `GHSA${id.slice(4).toLowerCase()}`;
}

/**
 * Returns `directory` as a normalized POSIX path relative to the
 * repository root ("." for the root itself), or undefined when it is
 * absolute or leaves the root.
 */
export function normalizeDirectory(directory) {
  if (typeof directory !== "string" || directory.trim() === "") return undefined;
  const slashed = directory.trim().replaceAll("\\", "/");
  if (isAbsolute(slashed) || posix.isAbsolute(slashed)) return undefined;
  const normalized = posix.normalize(slashed).replace(/\/+$/u, "");
  if (normalized === ".." || normalized.startsWith("../")) return undefined;
  return normalized === "" ? "." : normalized;
}

function parseDate(text) {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/u.exec(text);
  if (!match) return undefined;
  const [year, month, day] = match.slice(1).map(Number);
  const date = new Date(Date.UTC(year, month - 1, day));
  if (date.getUTCFullYear() !== year || date.getUTCMonth() !== month - 1 || date.getUTCDate() !== day) {
    return undefined;
  }
  return date;
}

function addDays(date, days) {
  return new Date(date.getTime() + days * 86_400_000);
}

/**
 * Parses the exception file. `today` is the run date as YYYY-MM-DD in
 * UTC. Returns the lines that may except an advisory and the problems
 * that fail the audit: malformed, duplicated, expired, or too far out.
 */
export function parseExceptions(text, today) {
  const todayDate = parseDate(today);
  if (!todayDate) throw new Error(`today must be a YYYY-MM-DD date, not ${today}`);
  const latest = addDays(todayDate, MAX_EXCEPTION_DAYS);
  const entries = [];
  const problems = [];
  const seen = new Set();
  text.split(/\r?\n/u).forEach((raw, index) => {
    const line = index + 1;
    const trimmed = raw.trim();
    if (trimmed === "" || trimmed.startsWith("#")) return;
    const [id, expires, directory, ...reasonWords] = trimmed.split(/\s+/u);
    const problem = (message) => problems.push({ line, message });
    if (!GHSA_ID.test(id)) {
      problem(`"${id}" is not a GHSA ID; expected <GHSA-ID> <expires YYYY-MM-DD> <directory or *> <reason>`);
      return;
    }
    const expiresDate = parseDate(expires ?? "");
    if (!expiresDate) {
      problem(`"${expires ?? ""}" is not a YYYY-MM-DD expiry date`);
      return;
    }
    const scope = directory === "*" ? "*" : normalizeDirectory(directory ?? "");
    if (!scope) {
      problem(`"${directory ?? ""}" is not a directory relative to the repository root or *`);
      return;
    }
    if (reasonWords.length === 0) {
      problem(`${id} needs a reason after the directory`);
      return;
    }
    const entry = { id: normalizeGhsa(id), expires, directory: scope, reason: reasonWords.join(" "), line };
    const key = `${entry.id} ${entry.directory}`;
    if (seen.has(key)) {
      problem(`${entry.id} is already listed for ${entry.directory}`);
      return;
    }
    seen.add(key);
    if (expiresDate < todayDate) {
      problem(`the exception for ${entry.id} expired on ${expires}`);
      return;
    }
    if (expiresDate > latest) {
      problem(
        `the exception for ${entry.id} expires on ${expires}, more than ${MAX_EXCEPTION_DAYS} days after ${today}`,
      );
      return;
    }
    entries.push(entry);
  });
  return { entries, problems };
}

function describeOutput(result) {
  const stderr = (result.stderr ?? "").trim().split(/\r?\n/u).slice(-5).join(" / ");
  return stderr === "" ? `exit status ${result.status}` : `exit status ${result.status}: ${stderr}`;
}

/**
 * Reads an `npm audit --json` run into a map of advisory ID to advisory.
 * Throws AuditToolError for anything other than an audit report npm
 * completed: a failed spawn, output that is not JSON, an npm or registry
 * error object, a report format this check does not know, or a report
 * that contradicts itself or its exit status.
 */
export function parseAuditReport(result) {
  if (result.error) throw new AuditToolError(`npm audit did not run: ${result.error.message}`);
  if (result.status === null) throw new AuditToolError(`npm audit was stopped by signal ${result.signal}`);
  let report;
  try {
    report = JSON.parse(result.stdout ?? "");
  } catch {
    throw new AuditToolError(`npm audit printed no JSON report (${describeOutput(result)})`);
  }
  if (report === null || typeof report !== "object" || Array.isArray(report)) {
    throw new AuditToolError("npm audit printed JSON that is not a report object");
  }
  if ("error" in report) {
    const error = report.error ?? {};
    const detail = [error.code, error.summary, report.message].filter((part) => part).join(": ");
    throw new AuditToolError(`npm audit reported an error: ${detail || JSON.stringify(report.error)}`);
  }
  if (
    report.auditReportVersion !== 2 ||
    report.vulnerabilities === null ||
    typeof report.vulnerabilities !== "object" ||
    Array.isArray(report.vulnerabilities)
  ) {
    throw new AuditToolError(`unknown npm audit report format (auditReportVersion ${report.auditReportVersion})`);
  }

  // npm audit exits 1 when it finds vulnerabilities and 0 when it finds
  // none or the caller's audit-level hides them; anything else is a failure.
  if (result.status !== 0 && result.status !== 1) {
    throw new AuditToolError(`npm audit exited unexpectedly (${describeOutput(result)})`);
  }

  const vulnerabilities = report.vulnerabilities;
  const names = Object.keys(vulnerabilities);
  const counts = Object.fromEntries(Object.keys(SEVERITY_RANK).map((severity) => [severity, 0]));
  const advisories = new Map();
  for (const name of names) {
    const vulnerability = vulnerabilities[name];
    if (!isSeverity(vulnerability?.severity) || !Array.isArray(vulnerability.via)) {
      throw new AuditToolError(`unknown npm audit report format for package ${name}`);
    }
    counts[vulnerability.severity] += 1;
    for (const via of vulnerability.via) {
      if (typeof via === "string") {
        if (!Object.hasOwn(vulnerabilities, via)) {
          throw new AuditToolError(
            `npm audit lists package ${name} as vulnerable through ${via}, which it does not report`,
          );
        }
        continue;
      }
      if (via === null || typeof via !== "object" || !isSeverity(via.severity)) {
        throw new AuditToolError(`unknown npm audit advisory format under package ${name}`);
      }
      const url = typeof via.url === "string" ? via.url : "";
      const ghsa = GHSA_IN_URL.exec(url)?.[1];
      const id = ghsa ? normalizeGhsa(ghsa) : url || `npm advisory ${via.source}`;
      const advisory = advisories.get(id) ?? {
        id,
        ghsa: Boolean(ghsa),
        severity: via.severity,
        title: typeof via.title === "string" ? via.title : "",
        url,
        packages: new Set(),
      };
      if (SEVERITY_RANK[via.severity] > SEVERITY_RANK[advisory.severity]) advisory.severity = via.severity;
      advisory.packages.add(typeof via.name === "string" ? via.name : name);
      advisories.set(id, advisory);
    }
  }

  // The summary counts vulnerable packages by severity and must agree with
  // the package list.
  const summary = report.metadata?.vulnerabilities;
  if (summary === null || typeof summary !== "object") {
    throw new AuditToolError("unknown npm audit report format (no metadata.vulnerabilities summary)");
  }
  const mismatch = [...Object.keys(counts), "total"].find(
    (key) => summary[key] !== (key === "total" ? names.length : counts[key]),
  );
  if (mismatch) {
    throw new AuditToolError(
      `npm audit's summary lists ${summary[mismatch]} ${mismatch} vulnerabilities but its package list has ${
        mismatch === "total" ? names.length : counts[mismatch]
      }`,
    );
  }

  // npm rates a package by the most severe advisory it reaches, so every
  // package must lead to an advisory at least as severe as its rating.
  // Otherwise the gate would judge the package by a weaker advisory than
  // the one npm saw.
  for (const name of names) {
    const rank = strongestAdvisoryRank(vulnerabilities, name);
    if (rank < 0) throw new AuditToolError(`npm audit lists package ${name} as vulnerable but no advisory for it`);
    if (rank < SEVERITY_RANK[vulnerabilities[name].severity]) {
      throw new AuditToolError(
        `npm audit rates package ${name} ${vulnerabilities[name].severity} but lists no advisory that severe for it`,
      );
    }
  }

  if (result.status !== 0 && names.length === 0) {
    throw new AuditToolError(`npm audit found no vulnerabilities but failed (${describeOutput(result)})`);
  }
  return advisories;
}

/** Returns the highest severity rank of the advisories `name` reaches through `via`, or -1 for none. */
function strongestAdvisoryRank(vulnerabilities, name, seen = new Set()) {
  if (seen.has(name)) return -1;
  seen.add(name);
  let rank = -1;
  for (const via of vulnerabilities[name].via) {
    const viaRank =
      typeof via === "string" ? strongestAdvisoryRank(vulnerabilities, via, seen) : SEVERITY_RANK[via.severity];
    rank = Math.max(rank, viaRank);
  }
  return rank;
}

/**
 * Compares the audits of `directories` with the exception entries.
 * `reports` maps each directory to its advisories, or to an
 * AuditToolError. Returns everything the run reports, per directory.
 */
export function evaluate({ directories, reports, entries, failOnStale = false }) {
  const toolErrors = [];
  const findings = [];
  const excepted = [];
  const stale = [];

  for (const directory of directories) {
    const report = reports.get(directory);
    if (report instanceof AuditToolError || !(report instanceof Map)) {
      toolErrors.push({ directory, message: report?.message ?? "no audit report" });
      continue;
    }
    for (const advisory of report.values()) {
      if (SEVERITY_RANK[advisory.severity] < GATED_RANK) continue;
      const entry = entries.find(
        (candidate) =>
          candidate.id === advisory.id && (candidate.directory === directory || candidate.directory === "*"),
      );
      if (entry) excepted.push({ directory, advisory, entry });
      else findings.push({ directory, advisory });
    }
    for (const entry of entries) {
      if (entry.directory === directory && !report.has(entry.id)) stale.push({ entry, directories: [directory] });
    }
  }

  // A `*` line is stale only if every audited directory has a report and
  // none of them lists the advisory.
  if (directories.length > 1 && toolErrors.length === 0) {
    for (const entry of entries) {
      if (entry.directory === "*" && directories.every((directory) => !reports.get(directory).has(entry.id))) {
        stale.push({ entry, directories: [...directories] });
      }
    }
  }

  let exitCode = EXIT_CLEAN;
  if (findings.length > 0 || (failOnStale && stale.length > 0)) exitCode = EXIT_FINDINGS;
  if (toolErrors.length > 0) exitCode = EXIT_TOOL_ERROR;
  return { exitCode, toolErrors, findings, excepted, stale };
}

/** Escapes text for the data part of a GitHub Actions workflow command. */
function escapeData(text) {
  return String(text).replaceAll("%", "%25").replaceAll("\r", "%0D").replaceAll("\n", "%0A");
}

function command(level, title, message) {
  return `::${level} title=${escapeData(title).replaceAll(":", "%3A").replaceAll(",", "%2C")}::${escapeData(message)}`;
}

function describeAdvisory(advisory) {
  const packages = [...advisory.packages].sort().join(", ");
  const title = advisory.title ? `: ${advisory.title}` : "";
  return `${advisory.id} (${advisory.severity}) in ${packages}${title}`;
}

/** Returns the Dependabot alert search for `id` in `repository`, or undefined without one. */
export function alertSearchUrl(id, { serverUrl = "https://github.com", repository } = {}) {
  if (!repository) return undefined;
  return `${serverUrl}/${repository}/security/dependabot?q=${encodeURIComponent(id)}`;
}

/** Formats the result of evaluate() as log lines with workflow commands. */
export function formatResult(result, { problems = [], failOnStale = false, repository, serverUrl } = {}) {
  const lines = [];
  for (const { directory, message } of result.toolErrors) {
    lines.push(command("error", "Audit could not run", `${directory}: ${message}`));
  }
  for (const { line, message } of problems) {
    lines.push(command("error", "Invalid audit exception", `${EXCEPTIONS_FILE} line ${line}: ${message}`));
  }
  for (const { directory, advisory } of result.findings) {
    const where = advisory.url ? ` ${advisory.url}` : "";
    lines.push(command("error", "Vulnerable dependency", `${directory}: ${describeAdvisory(advisory)}${where}`));
  }
  for (const { directory, advisory, entry } of result.excepted) {
    const search = alertSearchUrl(advisory.id, { repository, serverUrl });
    const alert = search ? ` Dependabot alerts: ${search}` : "";
    lines.push(
      command(
        "notice",
        "Excepted advisory",
        `${directory}: ${describeAdvisory(advisory)}, excepted by ${EXCEPTIONS_FILE} line ${entry.line} until ${entry.expires}: ${entry.reason}.${alert}`,
      ),
    );
  }
  for (const { entry, directories } of result.stale) {
    lines.push(
      command(
        failOnStale ? "error" : "warning",
        "Stale audit exception",
        `${EXCEPTIONS_FILE} line ${entry.line}: ${entry.id} is no longer reported in ${directories.join(", ")}; remove the line`,
      ),
    );
  }
  const outcome =
    result.exitCode === EXIT_TOOL_ERROR
      ? "the audit could not run"
      : `${result.findings.length} findings, ${result.excepted.length} excepted, ${result.stale.length} stale exceptions`;
  lines.push(`Audit result: ${outcome}.`);
  return lines;
}

/** Runs `npm audit` over the full tree in `cwd`, whatever the caller's npm configuration omits. */
export function runNpmAudit(cwd) {
  const failed = (message) => ({ status: null, stdout: "", stderr: "", error: new Error(message) });
  try {
    if (!statSync(cwd, { throwIfNoEntry: false })?.isDirectory()) return failed(`${cwd} is not a directory`);
  } catch (error) {
    return failed(`cannot read ${cwd}: ${error.message}`);
  }
  const result = spawnSync("npm", ["audit", "--json", "--include=dev", "--include=optional", "--include=peer"], {
    cwd,
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
    timeout: AUDIT_TIMEOUT_MS,
  });
  if (result.error?.code === "ETIMEDOUT") {
    return failed(`npm audit did not finish within ${AUDIT_TIMEOUT_MS / 60_000} minutes`);
  }
  return result;
}

/**
 * Reads the caller's exception file, or returns "" when there is none.
 * Refuses a symbolic link at `.github` or at the file, because the review
 * rule protects the path and a link would let another file's edits change
 * the exceptions.
 */
export function readExceptions(root) {
  const github = join(root, ".github");
  const file = join(root, EXCEPTIONS_FILE);
  try {
    for (const path of [github, file]) {
      const stats = lstatSync(path, { throwIfNoEntry: false });
      if (!stats) return "";
      if (stats.isSymbolicLink()) throw new AuditToolError(`${path} is a symbolic link`);
    }
    if (!lstatSync(file).isFile()) throw new AuditToolError(`${EXCEPTIONS_FILE} is not a regular file`);
    return readFileSync(file, "utf8");
  } catch (error) {
    if (error instanceof AuditToolError) throw error;
    throw new AuditToolError(`cannot read ${EXCEPTIONS_FILE}: ${error.message}`);
  }
}

/**
 * Audits `directories` under `root` against the exception file and
 * returns the exit code and log lines. `runAudit` and `today` stand in
 * for npm and the clock in tests.
 */
export function checkAudit({
  root = ".",
  directories = ["."],
  failOnStale = false,
  today = new Date().toISOString().slice(0, 10),
  runAudit = runNpmAudit,
  repository,
  serverUrl,
}) {
  let exceptionsText;
  try {
    exceptionsText = readExceptions(root);
  } catch (error) {
    if (!(error instanceof AuditToolError)) throw error;
    return {
      exitCode: EXIT_TOOL_ERROR,
      lines: [command("error", "Audit could not run", error.message), "Audit result: the audit could not run."],
    };
  }
  const { entries, problems } = parseExceptions(exceptionsText, today);

  const reports = new Map();
  for (const directory of directories) {
    try {
      reports.set(directory, parseAuditReport(runAudit(join(root, directory))));
    } catch (error) {
      if (!(error instanceof AuditToolError)) throw error;
      reports.set(directory, error);
    }
  }
  const result = evaluate({ directories, reports, entries, failOnStale });
  if (problems.length > 0 && result.exitCode === EXIT_CLEAN) result.exitCode = EXIT_FINDINGS;
  return { exitCode: result.exitCode, lines: formatResult(result, { problems, failOnStale, repository, serverUrl }) };
}

function parseArguments(argv) {
  const options = { root: ".", failOnStale: false, directories: [] };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--fail-on-stale") options.failOnStale = true;
    else if (argument === "--root") {
      options.root = argv[index + 1];
      index += 1;
      if (!options.root) throw new Error("--root needs a directory");
    } else if (argument.startsWith("--")) throw new Error(`unknown option ${argument}`);
    else {
      const directory = normalizeDirectory(argument);
      if (!directory) throw new Error(`"${argument}" is not a directory relative to the repository root`);
      if (!options.directories.includes(directory)) options.directories.push(directory);
    }
  }
  if (options.directories.length === 0) options.directories.push(".");
  return options;
}

function main() {
  let options;
  try {
    options = parseArguments(process.argv.slice(2));
  } catch (error) {
    console.error(`check-audit: ${error.message}`);
    console.error("usage: node check-audit.mjs [--root <repository-root>] [--fail-on-stale] [<directory>...]");
    process.exit(EXIT_TOOL_ERROR);
  }
  const { exitCode, lines } = checkAudit({
    ...options,
    repository: process.env.GITHUB_REPOSITORY,
    serverUrl: process.env.GITHUB_SERVER_URL,
  });
  for (const line of lines) console.log(line);
  process.exitCode = exitCode;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}

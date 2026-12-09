// Usage: node check-audit.mjs [--root <repository-root>] [--warn-only] [--] [<directory>]
//
// Runs `npm audit` over the full dependency tree of <directory>, given
// relative to the repository root (default "."), and fails on any
// advisory of moderate or higher severity that no line of
// <repository-root>/.github/audit-exceptions.txt covers. The root
// defaults to the current directory.
//
// Each exception line reads
//
//   <GHSA-ID> <expires YYYY-MM-DD> <reason>
//
// A line fails the audit when it is malformed, when its expiry date has
// passed, or when the expiry is more than 90 days after the day of the
// run. `#` starts a comment line. The exception file must be a regular
// file, and neither it nor `.github` may be a symbolic link.
//
// Exit codes: 0 when every advisory at moderate or higher is excepted,
// 1 on findings, 2 when the audit could not run or its report could not
// be read. A tool error never counts as a clean audit. With --warn-only
// the same results are reported as warnings and the exit code is 0.
//
// When GITHUB_STEP_SUMMARY is set, the result is also appended to the job
// summary.
import { spawnSync } from "node:child_process";
import { appendFileSync, closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, statSync } from "node:fs";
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
 * that fail the audit: malformed, expired, or too far out.
 */
export function parseExceptions(text, today) {
  const todayDate = parseDate(today);
  if (!todayDate) throw new Error(`today must be a YYYY-MM-DD date, not ${today}`);
  const latest = addDays(todayDate, MAX_EXCEPTION_DAYS);
  const entries = [];
  const problems = [];
  text.split(/\r?\n/u).forEach((raw, index) => {
    const line = index + 1;
    const trimmed = raw.trim();
    if (trimmed === "" || trimmed.startsWith("#")) return;
    const [id, expires, ...reasonWords] = trimmed.split(/\s+/u);
    const problem = (message) => problems.push({ line, message });
    if (!GHSA_ID.test(id)) {
      problem(`"${id}" is not a GHSA ID; expected <GHSA-ID> <expires YYYY-MM-DD> <reason>`);
      return;
    }
    const expiresDate = parseDate(expires ?? "");
    if (!expiresDate) {
      problem(`"${expires ?? ""}" is not a YYYY-MM-DD expiry date`);
      return;
    }
    if (reasonWords.length === 0) {
      problem(`${id} needs a reason after the expiry date`);
      return;
    }
    const entry = { id: normalizeGhsa(id), expires, reason: reasonWords.join(" "), line };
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
 * Splits the advisories at moderate or higher into the ones an exception
 * entry covers and the ones it does not.
 */
export function evaluate(advisories, entries) {
  const findings = [];
  const excepted = [];
  for (const advisory of advisories.values()) {
    if (SEVERITY_RANK[advisory.severity] < GATED_RANK) continue;
    const entry = entries.find((candidate) => candidate.id === advisory.id);
    if (entry) excepted.push({ advisory, entry });
    else findings.push(advisory);
  }
  return { findings, excepted };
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

/**
 * Makes untrusted text render as literal text in a Markdown table cell or
 * list item: line breaks become spaces and every ASCII punctuation mark is
 * backslash-escaped, so the text cannot end the cell or form a link, an
 * image or HTML.
 */
function cell(text) {
  return String(text)
    .replace(/[\r\n]+/gu, " ")
    .replace(/[!-/:-@[-`{-~]/gu, "\\$&");
}

/** Links `text` to `url` only when the URL cannot break out of a table cell. */
function cellLink(text, url) {
  return /^https:\/\/[^\s|()<>\\]+$/u.test(url) ? `[${cell(text)}](${url})` : cell(text);
}

/**
 * Formats a result as log lines with workflow commands and as Markdown
 * for the job summary. Failures are errors, or warnings with `warnOnly`.
 */
export function formatResult(
  { directory, toolError, problems = [], findings = [], excepted = [] },
  { warnOnly = false, repository, serverUrl } = {},
) {
  const level = warnOnly ? "warning" : "error";
  const lines = [];
  const summary = [`### Dependency audit of ${cell(directory)}`, ""];

  if (toolError) {
    lines.push(command(level, "Audit could not run", `${directory}: ${toolError}`));
    summary.push(`The audit could not run: ${cell(toolError)}`, "");
  }
  for (const { line, message } of problems) {
    lines.push(command(level, "Invalid audit exception", `${EXCEPTIONS_FILE} line ${line}: ${message}`));
  }
  if (problems.length > 0) {
    summary.push(`Invalid lines in \`${EXCEPTIONS_FILE}\`:`, "");
    for (const { line, message } of problems) summary.push(`- Line ${line}: ${cell(message)}`);
    summary.push("");
  }
  for (const advisory of findings) {
    const where = advisory.url ? ` ${advisory.url}` : "";
    lines.push(command(level, "Vulnerable dependency", `${directory}: ${describeAdvisory(advisory)}${where}`));
  }
  if (findings.length > 0) {
    summary.push("| Advisory | Severity | Packages | Title |", "| --- | --- | --- | --- |");
    for (const advisory of findings) {
      const id = cellLink(advisory.id, advisory.url);
      summary.push(
        `| ${id} | ${advisory.severity} | ${cell([...advisory.packages].sort().join(", "))} | ${cell(advisory.title)} |`,
      );
    }
    summary.push("");
  }
  for (const { advisory, entry } of excepted) {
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
  if (excepted.length > 0) {
    summary.push("Excepted:", "");
    for (const { advisory, entry } of excepted) {
      summary.push(`- ${cell(advisory.id)} (${advisory.severity}) until ${entry.expires}: ${cell(entry.reason)}`);
    }
    summary.push("");
  }

  const outcome = toolError
    ? "the audit could not run"
    : `${findings.length} findings, ${excepted.length} excepted, ${problems.length} invalid exceptions`;
  lines.push(`Audit result: ${outcome}.`);
  summary.push(`Result: ${outcome}.`, "");
  return { lines, summary: `${summary.join("\n")}\n` };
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
  let descriptor;
  try {
    const stats = lstatSync(github, { throwIfNoEntry: false });
    if (!stats) return "";
    if (stats.isSymbolicLink()) throw new AuditToolError(`${github} is a symbolic link`);
    // O_NOFOLLOW refuses a symbolic link at the file itself, and the type
    // check reads the opened file, so nothing can swap the file between the
    // check and the read. O_NONBLOCK keeps a FIFO from blocking the open
    // before the type check rejects it. A platform without O_NOFOLLOW
    // cannot refuse a link, so any entry at the path, a dangling link
    // included, is an error there and is never read.
    const file = join(root, EXCEPTIONS_FILE);
    if (constants.O_NOFOLLOW === undefined) {
      if (!lstatSync(file, { throwIfNoEntry: false })) return "";
      throw new AuditToolError(`${EXCEPTIONS_FILE} cannot be read safely on a platform without O_NOFOLLOW`);
    }
    try {
      descriptor = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | (constants.O_NONBLOCK ?? 0));
    } catch (error) {
      if (error.code === "ENOENT") return "";
      if (error.code === "ELOOP") throw new AuditToolError(`${EXCEPTIONS_FILE} is a symbolic link`);
      throw error;
    }
    if (!fstatSync(descriptor).isFile()) throw new AuditToolError(`${EXCEPTIONS_FILE} is not a regular file`);
    return readFileSync(descriptor, "utf8");
  } catch (error) {
    if (error instanceof AuditToolError) throw error;
    throw new AuditToolError(`cannot read ${EXCEPTIONS_FILE}: ${error.message}`);
  } finally {
    if (descriptor !== undefined) closeSync(descriptor);
  }
}

/**
 * Audits `directory` under `root` against the exception file and returns
 * the exit code, log lines and job summary. `runAudit` and `today` stand
 * in for npm and the clock in tests.
 */
export function checkAudit({
  root = ".",
  directory = ".",
  warnOnly = false,
  today = new Date().toISOString().slice(0, 10),
  runAudit = runNpmAudit,
  repository,
  serverUrl,
}) {
  const options = { warnOnly, repository, serverUrl };
  const finish = (exitCode, result) => ({
    exitCode: warnOnly ? EXIT_CLEAN : exitCode,
    ...formatResult({ directory, ...result }, options),
  });

  let entries;
  let problems;
  let advisories;
  try {
    ({ entries, problems } = parseExceptions(readExceptions(root), today));
    advisories = parseAuditReport(runAudit(join(root, directory)));
  } catch (error) {
    if (!(error instanceof AuditToolError)) throw error;
    return finish(EXIT_TOOL_ERROR, { toolError: error.message, problems });
  }
  const { findings, excepted } = evaluate(advisories, entries);
  const failed = findings.length > 0 || problems.length > 0;
  return finish(failed ? EXIT_FINDINGS : EXIT_CLEAN, { problems, findings, excepted });
}

function parseArguments(argv) {
  const options = { root: ".", warnOnly: false, directory: undefined };
  let optionsEnded = false;
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (!optionsEnded && argument === "--") optionsEnded = true;
    else if (!optionsEnded && argument === "--warn-only") options.warnOnly = true;
    else if (!optionsEnded && argument === "--root") {
      options.root = argv[index + 1];
      index += 1;
      if (!options.root) throw new Error("--root needs a directory");
    } else if (!optionsEnded && argument.startsWith("--")) throw new Error(`unknown option ${argument}`);
    else if (options.directory !== undefined) throw new Error("give one directory to audit");
    else {
      options.directory = normalizeDirectory(argument);
      if (!options.directory) throw new Error(`"${argument}" is not a directory relative to the repository root`);
    }
  }
  options.directory ??= ".";
  return options;
}

function main() {
  let options;
  try {
    options = parseArguments(process.argv.slice(2));
  } catch (error) {
    console.error(`check-audit: ${error.message}`);
    console.error("usage: node check-audit.mjs [--root <repository-root>] [--warn-only] [--] [<directory>]");
    process.exit(EXIT_TOOL_ERROR);
  }
  const { exitCode, lines, summary } = checkAudit({
    ...options,
    repository: process.env.GITHUB_REPOSITORY,
    serverUrl: process.env.GITHUB_SERVER_URL,
  });
  for (const line of lines) console.log(line);
  if (process.env.GITHUB_STEP_SUMMARY) {
    try {
      appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary);
    } catch (error) {
      console.log(command("warning", "No job summary", `cannot write the job summary: ${error.message}`));
    }
  }
  process.exitCode = exitCode;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}

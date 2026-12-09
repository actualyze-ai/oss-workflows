import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join, relative } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { checkAudit } from "../check-audit.mjs";

const script = fileURLToPath(new URL("../check-audit.mjs", import.meta.url));
// The real path, so directories match the $PWD the fake npm records.
const scratch = realpathSync(mkdtempSync(join(tmpdir(), "check-audit-")));
after(() => rmSync(scratch, { recursive: true, force: true }));

const TODAY = "2026-03-01";
const LODASH = "GHSA-35jh-r3h4-6jhm";
const OTHER = "GHSA-2345-6789-cfgh";
const EXCEPT_LODASH = `${LODASH} 2026-04-01 no fixed version yet\n`;

let rootCount = 0;
function makeRoot(exceptions, { github = true } = {}) {
  rootCount += 1;
  const root = join(scratch, `root-${rootCount}`);
  mkdirSync(github ? join(root, ".github") : root, { recursive: true });
  if (exceptions !== undefined) writeFileSync(join(root, ".github/audit-exceptions.txt"), exceptions);
  return root;
}

function via(id, severity, name = "lodash", title = `Problem in ${name}`) {
  return {
    source: 1106913,
    name,
    dependency: name,
    title,
    url: `https://github.com/advisories/${id}`,
    severity,
    range: "<4.17.21",
  };
}

// Builds an `npm audit --json` report with one vulnerable package per
// advisory, plus a package that depends on the first one, as npm prints it.
function reportJson(advisories) {
  const vulnerabilities = {};
  for (const advisory of advisories) {
    vulnerabilities[advisory.name] = {
      name: advisory.name,
      severity: advisory.severity,
      isDirect: true,
      via: [advisory],
      effects: [],
      range: "<=4.17.23",
      nodes: [`node_modules/${advisory.name}`],
      fixAvailable: true,
    };
  }
  if (advisories.length > 0) {
    vulnerabilities["pkg-that-depends"] = {
      name: "pkg-that-depends",
      severity: advisories[0].severity,
      via: [advisories[0].name],
      effects: [],
      nodes: ["node_modules/pkg-that-depends"],
    };
  }
  return withSummary(vulnerabilities);
}

// Wraps a package list in a version 2 report whose metadata summary counts
// the packages by severity, as npm prints it.
function withSummary(vulnerabilities) {
  const summary = { info: 0, low: 0, moderate: 0, high: 0, critical: 0, total: 0 };
  for (const vulnerability of Object.values(vulnerabilities)) {
    // A severity npm would never print still counts under the name it
    // coerces to, so the summary stays consistent and only the severity is wrong.
    const severity = String(vulnerability.severity);
    if (severity !== "total" && Object.hasOwn(summary, severity)) summary[severity] += 1;
    summary.total += 1;
  }
  return { auditReportVersion: 2, vulnerabilities, metadata: { vulnerabilities: summary } };
}

function audit(advisories) {
  return { status: advisories.length > 0 ? 1 : 0, stdout: JSON.stringify(reportJson(advisories)), stderr: "" };
}

// An audit run that printed `report` and exited with `status`.
function printed(report, status = 1) {
  return { status, stdout: JSON.stringify(report), stderr: "" };
}

function pkg(name, severity, viaList) {
  return { name, severity, via: viaList, effects: [], nodes: [`node_modules/${name}`] };
}

const CLEAN = audit([]);
const BROKEN = { status: 1, stdout: "", stderr: "" };

// Runs checkAudit over `directory` with a fake npm that returns `run`.
function check({ exceptions, run = CLEAN, directory = ".", today = TODAY, ...rest }) {
  const root = makeRoot(exceptions);
  const calls = [];
  const result = checkAudit({
    root,
    directory,
    today,
    runAudit(cwd) {
      calls.push(relative(root, cwd) || ".");
      return run;
    },
    ...rest,
  });
  return { ...result, calls, output: result.lines.join("\n") };
}

function linesWith(result, prefix) {
  return result.lines.filter((line) => line.startsWith(prefix));
}

// Splits a Markdown table row into cells the way GitHub does: a backslash
// escapes the next character, and every other `|` separates cells.
function tableCells(row) {
  const cells = [""];
  for (let index = 0; index < row.length; index += 1) {
    const char = row[index];
    if (char === "\\" && index + 1 < row.length) {
      cells[cells.length - 1] += char + row[index + 1];
      index += 1;
    } else if (char === "|") cells.push("");
    else cells[cells.length - 1] += char;
  }
  // Drop the empty text before the leading pipe and after the trailing one.
  return cells.slice(1, -1).map((text) => text.trim());
}

// Returns Markdown text as GitHub shows it outside code spans: a backslash
// before an ASCII punctuation mark is dropped and the mark shown as is.
function rendered(markdown) {
  return markdown.replace(/\\([!-/:-@[-`{-~])/gu, "$1");
}

// Whether `markdown` holds any of `chars` without a backslash escape.
function hasUnescaped(markdown, chars) {
  for (let index = 0; index < markdown.length; index += 1) {
    if (markdown[index] === "\\") index += 1;
    else if (chars.includes(markdown[index])) return true;
  }
  return false;
}

function tableRows(summary) {
  return summary.split("\n").filter((line) => line.startsWith("|"));
}

describe("checkAudit outcomes", () => {
  it("passes a clean audit with no exception file", () => {
    const result = check({});
    assert.equal(result.exitCode, 0);
    assert.deepEqual(linesWith(result, "::error"), []);
  });

  it("audits the given directory under the root", () => {
    const result = check({ directory: "tools" });
    assert.deepEqual(result.calls, ["tools"]);
  });

  it("fails on an unexcepted moderate advisory and names it", () => {
    const result = check({ run: audit([via(LODASH, "moderate")]) });
    assert.equal(result.exitCode, 1);
    const errors = linesWith(result, "::error");
    assert.equal(errors.length, 1);
    assert.match(errors[0], new RegExp(LODASH, "u"));
    assert.match(errors[0], /lodash/u);
  });

  it("does not fail on low or info advisories", () => {
    const result = check({ run: audit([via(LODASH, "low"), via(OTHER, "info", "minimist")]) });
    assert.equal(result.exitCode, 0);
    assert.deepEqual(linesWith(result, "::error"), []);
  });

  it("fails on an advisory that has no GitHub advisory URL", () => {
    const advisory = { ...via(LODASH, "high"), url: "" };
    const result = check({ run: audit([advisory]) });
    assert.equal(result.exitCode, 1);
  });

  it("passes when an exception covers the advisory and reports it as a notice", () => {
    const result = check({ exceptions: EXCEPT_LODASH, run: audit([via(LODASH, "critical")]) });
    assert.equal(result.exitCode, 0);
    const notices = linesWith(result, "::notice");
    assert.equal(notices.length, 1);
    assert.match(notices[0], /no fixed version yet/u);
  });

  it("fails on the advisories an exception does not cover", () => {
    const result = check({
      exceptions: EXCEPT_LODASH,
      run: audit([via(LODASH, "high"), via(OTHER, "high", "minimist")]),
    });
    assert.equal(result.exitCode, 1);
    const errors = linesWith(result, "::error");
    assert.equal(errors.length, 1);
    assert.match(errors[0], new RegExp(OTHER, "u"));
  });

  it("matches the GHSA ID case-insensitively", () => {
    const advisory = { ...via(LODASH, "high"), url: `https://github.com/advisories/${LODASH.toUpperCase()}` };
    const result = check({ exceptions: `ghsa-35JH-r3h4-6JHM 2026-04-01 mixed case\n`, run: audit([advisory]) });
    assert.equal(result.exitCode, 0);
  });
});

describe("exception line format", () => {
  const run = audit([via(LODASH, "high")]);

  it("takes everything after the date as the reason", () => {
    const result = check({ exceptions: `${LODASH} 2026-04-01 . tools waiting   for upstream\n`, run });
    assert.equal(result.exitCode, 0);
    assert.match(linesWith(result, "::notice")[0], /: \. tools waiting for upstream\./u);
  });

  it("ignores comment and blank lines and keeps a later # in the reason", () => {
    const result = check({ exceptions: `# comment line\n\n   \n${LODASH} 2026-04-01 see issue #12\n`, run });
    assert.equal(result.exitCode, 0);
    assert.match(linesWith(result, "::notice")[0], /see issue #12/u);
  });

  it("allows the same advisory on more than one line", () => {
    const result = check({ exceptions: `${EXCEPT_LODASH}${LODASH.toLowerCase()} 2026-04-02 again\n`, run });
    assert.equal(result.exitCode, 0);
    assert.doesNotMatch(result.output, /Invalid audit exception/u);
  });

  it("neither warns about nor fails on a line whose advisory the audit does not report", () => {
    const result = check({ exceptions: `${OTHER} 2026-04-01 fixed upstream\n` });
    assert.equal(result.exitCode, 0);
    assert.deepEqual(
      result.lines.filter((line) => line.startsWith("::")),
      [],
    );
  });
});

describe("exception expiry", () => {
  const run = audit([via(LODASH, "high")]);

  it("rejects an expired exception and leaves the advisory unexcepted", () => {
    const result = check({ exceptions: `${LODASH} 2026-02-28 expired yesterday\n`, run });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /Invalid audit exception.*line 1.*expired on 2026-02-28/u);
    assert.match(result.output, /Vulnerable dependency/u);
    assert.deepEqual(linesWith(result, "::notice"), []);
  });

  it("accepts an exception on its expiry date", () => {
    const result = check({ exceptions: `${LODASH} ${TODAY} last day\n`, run });
    assert.equal(result.exitCode, 0);
  });

  it("accepts an exception expiring exactly 90 days after the run date", () => {
    const result = check({ exceptions: `${LODASH} 2026-05-30 ninety days\n`, run });
    assert.equal(result.exitCode, 0);
  });

  it("rejects an exception expiring 91 days after the run date", () => {
    const result = check({ exceptions: `${LODASH} 2026-05-31 too far out\n`, run });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /Invalid audit exception.*more than 90 days/u);
    assert.match(result.output, /Vulnerable dependency/u);
  });
});

describe("malformed exception lines", () => {
  const cases = [
    ["a bad GHSA ID", `GHSA-1111-1111-1111 2026-04-01 reason`],
    ["a CVE instead of a GHSA ID", `CVE-2021-23337 2026-04-01 reason`],
    ["a date in the wrong format", `${LODASH} 2026-4-1 reason`],
    ["an impossible date", `${LODASH} 2026-02-30 reason`],
    ["a missing reason", `${LODASH} 2026-04-01`],
    ["only an ID", `${LODASH}`],
  ];
  for (const [name, line] of cases) {
    it(`rejects ${name} and excepts nothing`, () => {
      const result = check({ exceptions: `${line}\n`, run: audit([via(LODASH, "high")]) });
      assert.equal(result.exitCode, 1);
      assert.match(result.output, /::error title=Invalid audit exception::.*line 1/u);
      assert.match(result.output, /Vulnerable dependency/u);
    });
  }

  it("fails a clean audit when a line is malformed", () => {
    const result = check({ exceptions: `${LODASH} 2026-02-30 reason\n` });
    assert.equal(result.exitCode, 1);
  });

  it("fails on an expired line for an advisory the audit does not report", () => {
    const result = check({ exceptions: `${OTHER} 2026-01-01 expired\n` });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /Invalid audit exception.*expired/u);
  });

  it("reports the line number of the bad line", () => {
    const result = check({
      exceptions: `# header\n${EXCEPT_LODASH}\n${OTHER} soon bad date\n`,
      run: audit([via(LODASH, "high"), via(OTHER, "low", "minimist")]),
    });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /line 4: "soon"/u);
  });
});

describe("audit tool errors", () => {
  const toolErrors = [
    ["npm could not be spawned", { status: null, stdout: "", stderr: "", error: new Error("spawn npm ENOENT") }],
    ["npm was killed by a signal", { status: null, signal: "SIGKILL", stdout: "", stderr: "" }],
    ["npm printed no JSON", { status: 1, stdout: "npm ERR! something", stderr: "boom" }],
    ["npm printed empty output", { status: 0, stdout: "", stderr: "" }],
    ["npm printed JSON null", { status: 0, stdout: "null", stderr: "" }],
    ["npm printed a JSON array", { status: 0, stdout: "[]", stderr: "" }],
    [
      "the registry could not be reached",
      {
        status: 1,
        stdout: JSON.stringify({
          message:
            "request to https://registry.npmjs.org/-/npm/v1/security/advisories/bulk failed, reason: connect ECONNREFUSED 127.0.0.1:443",
          error: { summary: "", detail: "" },
        }),
        stderr: "",
      },
    ],
    [
      "there is no lockfile",
      {
        status: 1,
        stdout: JSON.stringify({
          error: {
            code: "ENOLOCK",
            summary: "This command requires an existing lockfile.",
            detail: "Try creating one first with: npm i --package-lock-only",
          },
        }),
        stderr: "",
      },
    ],
    [
      "the report is an older format",
      { status: 0, stdout: JSON.stringify({ auditReportVersion: 1, advisories: {} }), stderr: "" },
    ],
    ["the report has no vulnerabilities object", { status: 0, stdout: '{"auditReportVersion":2}', stderr: "" }],
    [
      "the vulnerabilities are an array",
      { status: 0, stdout: '{"auditReportVersion":2,"vulnerabilities":[]}', stderr: "" },
    ],
    [
      "a package has an unknown severity",
      printed(withSummary({ lodash: pkg("lodash", "severe", [via(LODASH, "high")]) })),
    ],
    ["an advisory entry is not an object", printed(withSummary({ lodash: pkg("lodash", "high", [null]) }))],
    ["npm failed but reported no vulnerabilities", printed(reportJson([]), 1)],
    ["npm exited with status 2 after a clean report", printed(reportJson([]), 2)],
    ["npm exited with status 2 after a report with findings", printed(reportJson([via(LODASH, "high")]), 2)],
    [
      "the report has no metadata summary",
      printed({ auditReportVersion: 2, vulnerabilities: reportJson([via(LODASH, "high")]).vulnerabilities }),
    ],
    [
      "the metadata summary is not an object",
      printed({ ...reportJson([via(LODASH, "high")]), metadata: { vulnerabilities: null } }),
    ],
    [
      "the summary is missing a severity count",
      (() => {
        const report = reportJson([via(LODASH, "high")]);
        delete report.metadata.vulnerabilities.info;
        return printed(report);
      })(),
    ],
    [
      "the summary counts a package under the wrong severity",
      (() => {
        const report = reportJson([via(LODASH, "high")]);
        report.metadata.vulnerabilities.high -= 1;
        report.metadata.vulnerabilities.critical += 1;
        return printed(report);
      })(),
    ],
    [
      "the summary total disagrees with the package list",
      (() => {
        const report = reportJson([via(LODASH, "high")]);
        report.metadata.vulnerabilities.total += 1;
        return printed(report);
      })(),
    ],
    [
      "the summary counts vulnerabilities in a clean report",
      printed(
        {
          ...reportJson([]),
          metadata: { vulnerabilities: { ...reportJson([via(LODASH, "low")]).metadata.vulnerabilities } },
        },
        0,
      ),
    ],
    [
      "a package is vulnerable through a package the report does not list",
      printed(
        withSummary({ lodash: pkg("lodash", "high", [via(LODASH, "high")]), app: pkg("app", "high", ["missing"]) }),
      ),
    ],
    ["a package lists no advisory at all", printed(withSummary({ lodash: pkg("lodash", "low", []) }))],
    [
      "packages in a cycle reach no advisory",
      printed(withSummary({ a: pkg("a", "high", ["b"]), b: pkg("b", "high", ["a"]) })),
    ],
    [
      "a high package reaches only a low advisory",
      printed(withSummary({ lodash: pkg("lodash", "high", [via(LODASH, "low")]) })),
    ],
    [
      "a moderate package reaches only a low advisory through a dependency",
      printed(
        withSummary({
          lodash: pkg("lodash", "low", [via(LODASH, "low")]),
          app: pkg("app", "moderate", ["lodash"]),
        }),
      ),
    ],
  ];
  for (const [name, run] of toolErrors) {
    it(`exits 2 when ${name}`, () => {
      const outcome = check({ run });
      assert.equal(outcome.exitCode, 2);
      assert.match(outcome.output, /::error title=Audit could not run::\.: /u);
    });
  }

  it("names the npm error code and the registry message", () => {
    const enolock = check({ run: printed({ error: { code: "ENOLOCK", summary: "needs lockfile" } }) });
    assert.match(enolock.output, /ENOLOCK/u);
    const outage = check({ run: printed({ message: "connect ECONNREFUSED", error: { summary: "" } }) });
    assert.match(outage.output, /ECONNREFUSED/u);
  });

  it("accepts a report with vulnerabilities and exit status 0", () => {
    const result = check({ run: { ...audit([via(LODASH, "high")]), status: 0 } });
    assert.equal(result.exitCode, 1);
    assert.doesNotMatch(result.output, /Audit could not run/u);
  });

  it("treats a report with an unexpected exit status as a tool error even when everything is excepted", () => {
    const result = check({ exceptions: EXCEPT_LODASH, run: printed(reportJson([via(LODASH, "high")]), 2) });
    assert.equal(result.exitCode, 2);
  });

  it("exits 2, not 1, when the audit failed and an exception line is invalid", () => {
    const result = check({ exceptions: `${LODASH} 2026-01-01 expired\n`, run: BROKEN });
    assert.equal(result.exitCode, 2);
  });
});

describe("package severity against the advisories it reaches", () => {
  const cases = [
    ["critical", "moderate"],
    ["high", "moderate"],
    ["moderate", "low"],
    ["low", "info"],
  ];
  for (const [packageSeverity, advisorySeverity] of cases) {
    it(`exits 2 for a ${packageSeverity} package whose only advisory is ${advisorySeverity}, even when excepted`, () => {
      const report = withSummary({ lodash: pkg("lodash", packageSeverity, [via(LODASH, advisorySeverity)]) });
      const result = check({ exceptions: EXCEPT_LODASH, run: printed(report) });
      assert.equal(result.exitCode, 2, result.output);
      assert.doesNotMatch(result.output, /Excepted advisory/u);
    });
  }

  it("exits 2 for a critical package that reaches only an excepted moderate advisory through a dependency", () => {
    const report = withSummary({
      lodash: pkg("lodash", "moderate", [via(LODASH, "moderate")]),
      app: pkg("app", "critical", ["lodash"]),
    });
    const result = check({ exceptions: EXCEPT_LODASH, run: printed(report) });
    assert.equal(result.exitCode, 2, result.output);
  });

  it("accepts a package whose strongest reachable advisory matches its severity", () => {
    const report = withSummary({
      lodash: pkg("lodash", "moderate", [via(LODASH, "moderate")]),
      minimist: pkg("minimist", "critical", [via(OTHER, "critical", "minimist")]),
      app: pkg("app", "critical", ["lodash", "minimist"]),
    });
    const result = check({ exceptions: `${EXCEPT_LODASH}${OTHER} 2026-04-01 reason\n`, run: printed(report) });
    assert.equal(result.exitCode, 0, result.output);
  });
});

describe("severity values", () => {
  // Values that coerce to a severity name or resolve through the object
  // prototype; npm never prints them.
  const invalid = [["low"], "toString", "constructor", "__proto__"];

  for (const severity of invalid) {
    const label = JSON.stringify(severity);

    it(`exits 2 for package severity ${label} in an otherwise clean report`, () => {
      const report = withSummary({ lodash: pkg("lodash", severity, [via(LODASH, "low")]) });
      const result = check({ run: printed(report) });
      assert.equal(result.exitCode, 2, result.output);
    });

    it(`exits 2 for advisory severity ${label} in an otherwise clean report`, () => {
      const report = withSummary({ lodash: pkg("lodash", "low", [via(LODASH, severity)]) });
      const result = check({ run: printed(report) });
      assert.equal(result.exitCode, 2, result.output);
    });
  }

  it('exits 2 for a package severity of ["high"] whose advisory is excepted', () => {
    const report = withSummary({ lodash: pkg("lodash", ["high"], [via(LODASH, "high")]) });
    const result = check({ exceptions: EXCEPT_LODASH, run: printed(report) });
    assert.equal(result.exitCode, 2, result.output);
  });

  it('exits 2 for an advisory severity of ["high"] that is excepted', () => {
    const report = withSummary({ lodash: pkg("lodash", "high", [via(LODASH, ["high"])]) });
    const result = check({ exceptions: EXCEPT_LODASH, run: printed(report) });
    assert.equal(result.exitCode, 2, result.output);
  });
});

describe("advisory chains in the report", () => {
  it("follows via references through several packages to an advisory", () => {
    const report = withSummary({
      lodash: pkg("lodash", "high", [via(LODASH, "high")]),
      middle: pkg("middle", "high", ["lodash"]),
      app: pkg("app", "high", ["middle"]),
    });
    const result = check({ exceptions: EXCEPT_LODASH, run: printed(report) });
    assert.equal(result.exitCode, 0, result.output);
  });

  it("accepts a cycle when a package in it has an advisory", () => {
    const report = withSummary({
      a: pkg("a", "high", ["b"]),
      b: pkg("b", "high", ["a", via(LODASH, "high", "b")]),
    });
    const result = check({ exceptions: EXCEPT_LODASH, run: printed(report) });
    assert.equal(result.exitCode, 0, result.output);
  });

  it("accepts a low package that reaches a more severe advisory", () => {
    const report = withSummary({
      lodash: pkg("lodash", "high", [via(LODASH, "high")]),
      app: pkg("app", "low", ["lodash"]),
    });
    const result = check({ exceptions: EXCEPT_LODASH, run: printed(report) });
    assert.equal(result.exitCode, 0, result.output);
  });

  // The excepted advisory alone would make the run pass; the unexplained
  // high package must not be dropped silently.
  it("exits 2 when a high package depends only on an unlisted package beside an excepted advisory", () => {
    const report = withSummary({
      lodash: pkg("lodash", "high", [via(LODASH, "high")]),
      app: pkg("app", "high", ["missing"]),
    });
    const result = check({ exceptions: EXCEPT_LODASH, run: printed(report) });
    assert.equal(result.exitCode, 2);
  });

  it("exits 2 when a high package depends only on an advisory-less package beside an excepted advisory", () => {
    const report = withSummary({
      lodash: pkg("lodash", "high", [via(LODASH, "high")]),
      empty: pkg("empty", "high", []),
      app: pkg("app", "high", ["empty"]),
    });
    const result = check({ exceptions: EXCEPT_LODASH, run: printed(report) });
    assert.equal(result.exitCode, 2);
  });
});

describe("reading the exception file", () => {
  const findings = audit([via(LODASH, "high")]);

  function run(root, auditResult = findings, options = {}) {
    const result = checkAudit({ root, directory: ".", today: TODAY, runAudit: () => auditResult, ...options });
    return { ...result, output: result.lines.join("\n") };
  }

  // No audit result may be trusted: the findings are not reported and the
  // run is not clean.
  function assertRefused(result) {
    assert.equal(result.exitCode, 2);
    assert.match(result.output, /::error title=Audit could not run::/u);
    assert.doesNotMatch(result.output, /Vulnerable dependency|Excepted advisory/u);
  }

  it("treats a missing .github directory as no exceptions", () => {
    const root = makeRoot(undefined, { github: false });
    assert.equal(run(root, CLEAN).exitCode, 0);
    assert.equal(run(root).exitCode, 1);
  });

  it("exits 2 when the exception file is a directory", () => {
    const root = makeRoot();
    mkdirSync(join(root, ".github/audit-exceptions.txt"));
    assertRefused(run(root));
  });

  it("exits 2 when the exception file is a symbolic link", () => {
    const root = makeRoot();
    writeFileSync(join(root, "elsewhere.txt"), EXCEPT_LODASH);
    symlinkSync(join(root, "elsewhere.txt"), join(root, ".github/audit-exceptions.txt"));
    assertRefused(run(root));
  });

  it("refuses a relative symbolic link to a file that would except the finding", () => {
    const root = makeRoot();
    writeFileSync(join(root, "exceptions.txt"), EXCEPT_LODASH);
    // The same content as a regular file excepts the finding.
    const copy = makeRoot(EXCEPT_LODASH);
    assert.equal(run(copy).exitCode, 0);
    symlinkSync("../exceptions.txt", join(root, ".github/audit-exceptions.txt"));
    const result = run(root);
    assertRefused(result);
    assert.match(result.output, /symbolic link/u);
  });

  // Opening a FIFO for reading blocks until a writer appears, and a blocked
  // synchronous open cannot be interrupted in-process, so the check runs in
  // a child process with a deadline.
  it("exits 2 promptly when the exception file is a FIFO, and 0 with warnOnly", { timeout: 20_000 }, (t) => {
    const root = makeRoot();
    const fifo = spawnSync("mkfifo", [join(root, ".github/audit-exceptions.txt")]);
    if (fifo.error || fifo.status !== 0) {
      t.skip("mkfifo is not available");
      return;
    }
    const module = new URL("../check-audit.mjs", import.meta.url).href;
    const program = `
      import { checkAudit } from ${JSON.stringify(module)};
      const report = ${JSON.stringify(findings)};
      const run = (warnOnly) =>
        checkAudit({ root: ${JSON.stringify(root)}, today: "${TODAY}", warnOnly, runAudit: () => report });
      console.log(JSON.stringify({ strict: run(false), warnOnly: run(true) }));
    `;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", program], {
      encoding: "utf8",
      timeout: 10_000,
    });
    assert.equal(child.error?.code, undefined, "the check blocked on the FIFO");
    assert.equal(child.status, 0, child.stderr);
    const { strict, warnOnly } = JSON.parse(child.stdout);
    const strictOutput = strict.lines.join("\n");
    assert.equal(strict.exitCode, 2);
    assert.match(strictOutput, /::error title=Audit could not run::.*not a regular file/u);
    assert.doesNotMatch(strictOutput, /Vulnerable dependency|Excepted advisory/u);
    assert.equal(warnOnly.exitCode, 0);
    assert.match(warnOnly.lines.join("\n"), /::warning title=Audit could not run::.*not a regular file/u);
  });

  it("exits 2 when the exception file is a dangling symbolic link", () => {
    const root = makeRoot();
    symlinkSync(join(root, "nowhere.txt"), join(root, ".github/audit-exceptions.txt"));
    assertRefused(run(root, CLEAN));
  });

  it("exits 2 when .github is a symbolic link", () => {
    const root = makeRoot(undefined, { github: false });
    mkdirSync(join(root, "real-github"));
    writeFileSync(join(root, "real-github/audit-exceptions.txt"), EXCEPT_LODASH);
    symlinkSync(join(root, "real-github"), join(root, ".github"));
    assertRefused(run(root));
  });

  it("exits 2 when .github is a symbolic link without an exception file", () => {
    const root = makeRoot(undefined, { github: false });
    mkdirSync(join(root, "real-github"));
    symlinkSync(join(root, "real-github"), join(root, ".github"));
    assertRefused(run(root, CLEAN));
  });

  it("exits 0 with a warning for a symbolic link with warnOnly", () => {
    const root = makeRoot();
    writeFileSync(join(root, "elsewhere.txt"), EXCEPT_LODASH);
    symlinkSync(join(root, "elsewhere.txt"), join(root, ".github/audit-exceptions.txt"));
    const result = run(root, findings, { warnOnly: true });
    assert.equal(result.exitCode, 0);
    assert.match(result.output, /::warning title=Audit could not run::/u);
    assert.doesNotMatch(result.output, /::error/u);
  });
});

describe("warnOnly", () => {
  function assertWarnsOnly(result) {
    assert.equal(result.exitCode, 0, result.output);
    assert.deepEqual(linesWith(result, "::error"), []);
  }

  it("exits 0 and warns about findings", () => {
    const result = check({ run: audit([via(LODASH, "high")]), warnOnly: true });
    assertWarnsOnly(result);
    assert.match(result.output, /::warning title=Vulnerable dependency::.*GHSA-35jh-r3h4-6jhm/u);
  });

  it("exits 0 and warns about invalid exception lines", () => {
    const result = check({ exceptions: `${LODASH} 2026-01-01 expired\n`, warnOnly: true });
    assertWarnsOnly(result);
    assert.match(result.output, /::warning title=Invalid audit exception::/u);
  });

  for (const [name, run] of [
    ["npm could not be spawned", { status: null, stdout: "", stderr: "", error: new Error("spawn npm ENOENT") }],
    ["npm printed no JSON", BROKEN],
    ["npm exited with status 2", printed(reportJson([]), 2)],
  ]) {
    it(`exits 0 and warns when ${name}`, () => {
      const result = check({ run, warnOnly: true });
      assertWarnsOnly(result);
      assert.match(result.output, /::warning title=Audit could not run::/u);
    });
  }

  it("keeps excepted advisories as notices", () => {
    const result = check({
      exceptions: EXCEPT_LODASH,
      run: audit([via(LODASH, "high"), via(OTHER, "high", "minimist")]),
      warnOnly: true,
    });
    assertWarnsOnly(result);
    assert.equal(linesWith(result, "::notice").length, 1);
    assert.equal(linesWith(result, "::warning").length, 1);
  });
});

describe("workflow command output", () => {
  it("escapes %, CR and LF in untrusted text so it cannot start a new command", () => {
    const advisory = via(LODASH, "high", "lodash", "100% bad\r\n::error::injected\nmore");
    const result = check({ run: audit([advisory]) });
    assert.equal(result.exitCode, 1);
    const finding = result.lines.find((line) => line.includes("Vulnerable dependency"));
    assert.match(finding, /100%25 bad%0D%0A::error::injected%0Amore/u);
    for (const line of result.lines) assert.doesNotMatch(line, /[\r\n]/u);
    assert.equal(linesWith(result, "::error").length, 1);
  });

  it("escapes % in an exception reason", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 50% of callers unaffected\n`,
      run: audit([via(LODASH, "high")]),
    });
    assert.match(linesWith(result, "::notice")[0], /50%25 of callers/u);
  });

  it("links the Dependabot alert search when the repository is known", () => {
    const result = check({
      exceptions: EXCEPT_LODASH,
      run: audit([via(LODASH, "high")]),
      repository: "actualyze-ai/example",
    });
    assert.ok(
      linesWith(result, "::notice")[0].includes(
        `https://github.com/actualyze-ai/example/security/dependabot?q=${LODASH}`,
      ),
    );
  });

  it("uses the configured server for the Dependabot alert search", () => {
    const result = check({
      exceptions: EXCEPT_LODASH,
      run: audit([via(LODASH, "high")]),
      repository: "actualyze-ai/example",
      serverUrl: "https://ghe.example.com",
    });
    assert.ok(
      linesWith(result, "::notice")[0].includes(`https://ghe.example.com/actualyze-ai/example/security/dependabot?q=`),
    );
  });

  it("omits the Dependabot link without a repository", () => {
    const result = check({ exceptions: EXCEPT_LODASH, run: audit([via(LODASH, "high")]) });
    assert.doesNotMatch(linesWith(result, "::notice")[0], /dependabot/u);
  });
});

describe("job summary", () => {
  function lastLine(summary) {
    return summary.trimEnd().split("\n").at(-1);
  }

  // The finding row of a summary with one finding, split into cells.
  function findingCells(summary) {
    const rows = tableRows(summary);
    assert.equal(rows.length, 3, summary);
    for (const row of rows) assert.equal(tableCells(row).length, 4, row);
    return tableCells(rows[2]);
  }

  function listItems(summary) {
    return summary.split("\n").filter((line) => line.startsWith("- "));
  }

  // Splits `[text](url)` into its text and destination, or returns undefined
  // when the cell is not exactly one link.
  function link(cellText) {
    const match = /^\[(.*)\]\(([^()\s]*)\)$/u.exec(cellText);
    return match ? { text: match[1], url: match[2] } : undefined;
  }

  it("names the directory in a heading and ends with the result", () => {
    const result = check({ directory: "tools" });
    assert.match(result.summary.split("\n")[0], /^#+ .*tools/u);
    assert.match(lastLine(result.summary), /^Result: /u);
    assert.deepEqual(tableRows(result.summary), []);
  });

  // Backslash escapes are not processed inside a code span, so the heading
  // must show the directory as it is.
  for (const directory of [".", "tools/sub-dir"]) {
    it(`shows the directory ${directory} in the heading as GitHub renders it`, () => {
      const heading = check({ directory }).summary.split("\n")[0];
      const codeSpan = /`([^`]*)`/u.exec(heading);
      const shown = codeSpan ? codeSpan[1] : rendered(heading.replace(/^#+\s*/u, ""));
      assert.ok(shown === directory || shown.endsWith(` ${directory}`), `heading shows "${shown}"`);
    });
  }

  it("tabulates each finding with a linked ID, severity, packages and title", () => {
    const result = check({ run: audit([via(LODASH, "high", "lodash", "Command Injection in lodash")]) });
    const cells = findingCells(result.summary);
    const id = link(cells[0]);
    assert.ok(id, cells[0]);
    assert.equal(rendered(id.text), LODASH);
    assert.equal(id.url, `https://github.com/advisories/${LODASH}`);
    assert.equal(cells[1], "high");
    assert.equal(rendered(cells[2]), "lodash");
    assert.equal(rendered(cells[3]), "Command Injection in lodash");
  });

  it("shows an advisory without a URL as plain text", () => {
    const advisory = { ...via(LODASH, "high"), url: "", source: 4242 };
    const cells = findingCells(check({ run: audit([advisory]) }).summary);
    assert.equal(link(cells[0]), undefined);
    assert.ok(!hasUnescaped(cells[0], "["), cells[0]);
    assert.match(rendered(cells[0]), /4242/u);
  });

  const unsafeUrls = [
    ["an http URL", `http://github.com/advisories/${LODASH}`],
    ["a javascript: URL", "javascript:alert(1)"],
    ["a URL with a space", `https://example.com/a b/${LODASH}`],
    ["a URL with parentheses", `https://example.com/a(b)/${LODASH}`],
    ["a URL with angle brackets", `https://example.com/<b>/${LODASH}`],
    ["a URL with a backslash", `https://example.com/a\\b/${LODASH}`],
    ["a URL with a pipe", `https://example.com/a|b/${LODASH}`],
  ];
  for (const [name, url] of unsafeUrls) {
    it(`does not link ${name}`, () => {
      const advisory = { ...via(LODASH, "high"), url };
      const cells = findingCells(check({ run: audit([advisory]) }).summary);
      assert.ok(!hasUnescaped(cells[0], "[(<"), cells[0]);
      assert.notEqual(rendered(cells[0]), "");
    });
  }

  it("keeps the table intact when a title or package name holds a pipe or a line break", () => {
    const advisory = via(LODASH, "high", "evil|pkg\nname", "a | b\r\n| --- |\nc");
    const cells = findingCells(check({ run: audit([advisory]) }).summary);
    assert.equal(rendered(cells[2]), "evil|pkg name");
    assert.equal(rendered(cells[3]), "a | b | --- | c");
  });

  const markupTitles = [
    "[click](https://evil.example)",
    "![x](y)",
    "<b>x</b>",
    "<img src=x onerror=alert(1)>",
    "**bold** _em_ `code` ~~gone~~",
    "&lt;b&gt; &#42;",
  ];
  for (const title of markupTitles) {
    it(`renders the title ${title} as literal text`, () => {
      const cells = findingCells(check({ run: audit([via(LODASH, "high", "lodash", title)]) }).summary);
      assert.ok(!hasUnescaped(cells[3], "[]()<>!*_`~&"), cells[3]);
      assert.equal(rendered(cells[3]), title);
    });
  }

  it("renders a package name with link markup as literal text", () => {
    const name = "[pkg](https://evil.example)";
    const cells = findingCells(check({ run: audit([via(LODASH, "high", name)]) }).summary);
    assert.ok(!hasUnescaped(cells[2], "[]()<>"), cells[2]);
    assert.equal(rendered(cells[2]), name);
  });

  // GitHub reads `\\|` as an escaped backslash followed by a cell separator.
  it("keeps the table intact when a title has a backslash before a pipe", () => {
    const advisory = via(LODASH, "high", "lodash", "C:\\|D:");
    const result = check({ run: audit([advisory]) });
    for (const row of tableRows(result.summary)) assert.equal(tableCells(row).length, 4, row);
  });

  it("keeps the table intact when an advisory URL holds a pipe or a line break", () => {
    const advisory = { ...via(LODASH, "high"), url: "https://example.com/a|b\n| x | y |" };
    const result = check({ run: audit([advisory]) });
    const rows = tableRows(result.summary);
    assert.equal(rows.length, 3, result.summary);
    for (const row of rows) assert.equal(tableCells(row).length, 4, row);
  });

  it("lists invalid exception lines", () => {
    const result = check({ exceptions: `# header\n${LODASH} 2026-01-01 expired\n` });
    const items = result.summary.split("\n").filter((line) => line.startsWith("- "));
    assert.equal(items.length, 1);
    assert.match(items[0], /2/u);
    assert.match(items[0], /expired/u);
  });

  it("lists excepted advisories with their reason as literal text", () => {
    const reason = "waiting | upstream, see [issue](https://evil.example) <b>now</b>";
    const result = check({ exceptions: `${LODASH} 2026-04-01 ${reason}\n`, run: audit([via(LODASH, "high")]) });
    assert.deepEqual(tableRows(result.summary), []);
    const items = listItems(result.summary);
    assert.equal(items.length, 1);
    const text = items[0].slice(2);
    // The item's own text holds parentheses around the severity; without a
    // bracket before them they form no link.
    assert.ok(!hasUnescaped(text, "[]<>|"), text);
    assert.ok(rendered(text).includes(LODASH), text);
    assert.ok(rendered(text).endsWith(reason), text);
  });

  it("lists an invalid line's text as literal text", () => {
    const result = check({ exceptions: `[x](https://evil.example) 2026-04-01 reason\n` });
    const items = listItems(result.summary);
    assert.equal(items.length, 1);
    assert.ok(!hasUnescaped(items[0].slice(2), "[]()<>"), items[0]);
    assert.ok(rendered(items[0]).includes("[x](https://evil.example)"), items[0]);
  });

  it("says the audit could not run, on one line and as literal text, for a tool error", () => {
    const message = "first\nsecond | third [x](https://evil.example) <b>";
    const result = check({ run: { status: null, stdout: "", stderr: "", error: new Error(message) } });
    const line = result.summary.split("\n").find((text) => text.startsWith("The audit could not run: "));
    assert.ok(line, result.summary);
    const detail = line.slice("The audit could not run: ".length);
    assert.ok(!hasUnescaped(detail, "[]()<>|"), detail);
    assert.ok(rendered(detail).includes("first second | third [x](https://evil.example) <b>"), detail);
    assert.match(lastLine(result.summary), /^Result: /u);
  });
});

describe("check-audit.mjs CLI", () => {
  const bin = join(scratch, "bin");
  const log = join(scratch, "npm-calls.log");
  mkdirSync(bin, { recursive: true });
  // Stands in for npm: records its directory and arguments, then prints
  // fake-audit.json from the directory and exits with the status in
  // fake-status.
  writeFileSync(
    join(bin, "npm"),
    `#!/usr/bin/env bash
echo "$PWD $*" >>"$FAKE_NPM_LOG"
cat fake-audit.json
exit "$(cat fake-status)"
`,
  );
  chmodSync(join(bin, "npm"), 0o755);

  function tree(root, directory, result) {
    const path = join(root, directory);
    mkdirSync(path, { recursive: true });
    writeFileSync(join(path, "fake-audit.json"), result.stdout);
    writeFileSync(join(path, "fake-status"), String(result.status));
  }

  function run(args, { env: extraEnv = {}, ...options } = {}) {
    rmSync(log, { force: true });
    const env = { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH}`, FAKE_NPM_LOG: log, ...extraEnv };
    delete env.GITHUB_REPOSITORY;
    if (!("GITHUB_STEP_SUMMARY" in extraEnv)) delete env.GITHUB_STEP_SUMMARY;
    const result = spawnSync(process.execPath, [script, ...args], { encoding: "utf8", env, ...options });
    let calls = [];
    try {
      calls = readFileSync(log, "utf8").trim().split("\n");
    } catch {
      // npm was not run.
    }
    return { ...result, calls };
  }

  it("audits the normalized directory with the full tree and exits 1 on findings", () => {
    const root = makeRoot();
    tree(root, "tools", audit([via(LODASH, "high")]));
    const result = run(["--root", root, "./tools/"]);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stdout, /::error title=Vulnerable dependency::tools: /u);
    assert.deepEqual(result.calls, [
      `${join(root, "tools")} audit --json --include=dev --include=optional --include=peer`,
    ]);
  });

  it("audits the current directory by default and exits 0 when clean", () => {
    const root = makeRoot();
    tree(root, ".", CLEAN);
    const result = run([], { cwd: root });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.equal(result.calls.length, 1);
  });

  it("exits 2 when the audited directory does not exist", () => {
    const root = makeRoot();
    const result = run(["--root", root, "missing"]);
    assert.equal(result.status, 2);
    assert.match(result.stdout, /Audit could not run::missing: /u);
    assert.deepEqual(result.calls, []);
  });

  it("exits 2 when checking the audited directory fails with a filesystem error", () => {
    const root = makeRoot();
    tree(root, ".", CLEAN);
    // A path through a regular file fails with ENOTDIR rather than ENOENT.
    writeFileSync(join(root, "package.json"), "{}");
    const result = run(["--root", root, "package.json/sub"]);
    assert.equal(result.status, 2, result.stdout + result.stderr);
    assert.match(result.stdout, /Audit could not run::package\.json\/sub: /u);
    assert.deepEqual(result.calls, []);
  });

  it("exits 2 when npm exits with an unexpected status", () => {
    const root = makeRoot();
    tree(root, ".", printed(reportJson([]), 2));
    const result = run(["--root", root]);
    assert.equal(result.status, 2, result.stdout + result.stderr);
    assert.equal(result.calls.length, 1);
  });

  it("exits 0 with --warn-only on findings and on an npm failure", () => {
    const root = makeRoot();
    tree(root, "tools", audit([via(LODASH, "high")]));
    tree(root, "broken", printed(reportJson([]), 2));
    const findings = run(["--root", root, "--warn-only", "tools"]);
    assert.equal(findings.status, 0, findings.stdout + findings.stderr);
    assert.match(findings.stdout, /::warning title=Vulnerable dependency::/u);
    assert.doesNotMatch(findings.stdout, /::error/u);
    const broken = run(["--root", root, "--warn-only", "broken"]);
    assert.equal(broken.status, 0, broken.stdout + broken.stderr);
    assert.match(broken.stdout, /::warning title=Audit could not run::/u);
  });

  const usageErrors = [
    ["/etc", ["/etc"]],
    ["../outside", ["../outside"]],
    ["tools/../..", ["tools/../.."]],
    ["two directories", ["tools", "."]],
    ["--fail-on-stale", ["--fail-on-stale"]],
    ["two directories with --warn-only", ["--warn-only", "tools", "."]],
    ["a directory outside the root with --warn-only", ["--warn-only", "../outside"]],
    ["an unknown option with --warn-only", ["--warn-only", "--fail-on-stale"]],
    ["two directories after --", ["--", "tools", "."]],
    ["a directory before -- and another after it", ["tools", "--", "."]],
    ["a directory outside the root after --", ["--", "../outside"]],
  ];
  for (const [name, args] of usageErrors) {
    it(`rejects ${name} as a usage error without running npm`, () => {
      const root = makeRoot();
      tree(root, ".", CLEAN);
      tree(root, "tools", CLEAN);
      const result = run(["--root", root, ...args]);
      assert.equal(result.status, 2);
      assert.match(result.stderr, /usage:/u);
      assert.deepEqual(result.calls, []);
    });
  }

  it("treats an argument after -- as the directory, not as an option", () => {
    const root = makeRoot();
    tree(root, "--warn-only", audit([via(LODASH, "high")]));
    const result = run(["--root", root, "--", "--warn-only"]);
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.match(result.stdout, /::error title=Vulnerable dependency::--warn-only: /u);
    assert.deepEqual(
      result.calls.map((call) => call.split(" ")[0]),
      [join(root, "--warn-only")],
    );
  });

  it("keeps options given before --", () => {
    const root = makeRoot();
    tree(root, "tools", audit([via(LODASH, "high")]));
    const result = run(["--warn-only", "--root", root, "--", "tools"]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /::warning title=Vulnerable dependency::tools: /u);
  });

  it("audits the current directory when nothing follows --", () => {
    const root = makeRoot();
    tree(root, ".", CLEAN);
    const result = run(["--root", root, "--"]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.deepEqual(
      result.calls.map((call) => call.split(" ")[0]),
      [root],
    );
  });

  it("appends the summary to GITHUB_STEP_SUMMARY", () => {
    const root = makeRoot();
    tree(root, "tools", audit([via(LODASH, "high", "lodash", "a | b")]));
    const summaryFile = join(root, "step-summary.md");
    writeFileSync(summaryFile, "earlier step\n");
    const result = run(["--root", root, "tools"], { env: { GITHUB_STEP_SUMMARY: summaryFile } });
    assert.equal(result.status, 1, result.stdout + result.stderr);
    const written = readFileSync(summaryFile, "utf8");
    assert.ok(written.startsWith("earlier step\n"), written);
    const added = written.slice("earlier step\n".length);
    assert.match(added.split("\n")[0], /^#+ .*tools/u);
    const rows = tableRows(added);
    assert.equal(rows.length, 3, added);
    for (const row of rows) assert.equal(tableCells(row).length, 4, row);
    assert.match(added, /\nResult: /u);
  });

  it("keeps its exit code and warns when the summary cannot be written", () => {
    const root = makeRoot();
    tree(root, ".", audit([via(LODASH, "high")]));
    // A directory cannot be appended to.
    const result = run(["--root", root], { env: { GITHUB_STEP_SUMMARY: join(root, ".github") } });
    assert.equal(result.status, 1, result.stdout + result.stderr);
    assert.match(result.stdout, /::warning .*summary/iu);
  });
});

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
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
const THIRD = "GHSA-wxwx-jmpq-rv23";

let rootCount = 0;
function makeRoot(exceptions) {
  rootCount += 1;
  const root = join(scratch, `root-${rootCount}`);
  mkdirSync(join(root, ".github"), { recursive: true });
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
  return { auditReportVersion: 2, vulnerabilities, metadata: { vulnerabilities: {} } };
}

function audit(advisories) {
  return { status: advisories.length > 0 ? 1 : 0, stdout: JSON.stringify(reportJson(advisories)), stderr: "" };
}

const CLEAN = audit([]);

// Runs checkAudit with a fake npm that returns `audits[directory]` for each
// audited directory.
function check({ exceptions, audits = { ".": CLEAN }, directories, failOnStale = false, today = TODAY, ...rest }) {
  const root = makeRoot(exceptions);
  const calls = [];
  const result = checkAudit({
    root,
    directories: directories ?? Object.keys(audits),
    failOnStale,
    today,
    runAudit(cwd) {
      const directory = relative(root, cwd) || ".";
      calls.push(directory);
      return audits[directory];
    },
    ...rest,
  });
  return { ...result, calls, output: result.lines.join("\n") };
}

function linesWith(result, prefix) {
  return result.lines.filter((line) => line.startsWith(prefix));
}

describe("checkAudit outcomes", () => {
  it("passes a clean audit with no exception file", () => {
    const result = check({});
    assert.equal(result.exitCode, 0);
    assert.deepEqual(linesWith(result, "::error"), []);
  });

  it("fails on an unexcepted moderate advisory and names it", () => {
    const result = check({ audits: { ".": audit([via(LODASH, "moderate")]) } });
    assert.equal(result.exitCode, 1);
    const errors = linesWith(result, "::error");
    assert.equal(errors.length, 1);
    assert.match(errors[0], new RegExp(LODASH, "u"));
    assert.match(errors[0], /lodash/u);
  });

  it("does not fail on low or info advisories", () => {
    const result = check({ audits: { ".": audit([via(LODASH, "low"), via(OTHER, "info", "minimist")]) } });
    assert.equal(result.exitCode, 0);
    assert.deepEqual(linesWith(result, "::error"), []);
  });

  it("fails on an advisory that has no GitHub advisory URL", () => {
    const advisory = { ...via(LODASH, "high"), url: "" };
    const result = check({ audits: { ".": audit([advisory]) } });
    assert.equal(result.exitCode, 1);
  });

  it("passes when an exception covers the advisory and reports it as a notice", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 . no fixed version yet\n`,
      audits: { ".": audit([via(LODASH, "critical")]) },
    });
    assert.equal(result.exitCode, 0);
    const notices = linesWith(result, "::notice");
    assert.equal(notices.length, 1);
    assert.match(notices[0], /no fixed version yet/u);
  });

  it("fails on the advisories an exception does not cover", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 . no fixed version yet\n`,
      audits: { ".": audit([via(LODASH, "high"), via(OTHER, "high", "minimist")]) },
    });
    assert.equal(result.exitCode, 1);
    const errors = linesWith(result, "::error");
    assert.equal(errors.length, 1);
    assert.match(errors[0], new RegExp(OTHER, "u"));
  });

  it("matches the GHSA ID case-insensitively", () => {
    const advisory = { ...via(LODASH, "high"), url: `https://github.com/advisories/${LODASH.toUpperCase()}` };
    const result = check({
      exceptions: `ghsa-35JH-r3h4-6JHM 2026-04-01 . mixed case\n`,
      audits: { ".": audit([advisory]) },
    });
    assert.equal(result.exitCode, 0);
  });

  it("keeps a # after the start of a line as part of the reason", () => {
    const result = check({
      exceptions: `# comment line\n\n   \n${LODASH} 2026-04-01 . see issue #12\n`,
      audits: { ".": audit([via(LODASH, "high")]) },
    });
    assert.equal(result.exitCode, 0);
    assert.match(linesWith(result, "::notice")[0], /see issue #12/u);
  });
});

describe("exception expiry", () => {
  const audits = { ".": audit([via(LODASH, "high")]) };

  it("rejects an expired exception and leaves the advisory unexcepted", () => {
    const result = check({ exceptions: `${LODASH} 2026-02-28 . expired yesterday\n`, audits });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /Invalid audit exception.*line 1.*expired on 2026-02-28/u);
    assert.match(result.output, /Vulnerable dependency/u);
    assert.deepEqual(linesWith(result, "::notice"), []);
  });

  it("accepts an exception on its expiry date", () => {
    const result = check({ exceptions: `${LODASH} ${TODAY} . last day\n`, audits });
    assert.equal(result.exitCode, 0);
  });

  it("accepts an exception expiring exactly 90 days after the run date", () => {
    const result = check({ exceptions: `${LODASH} 2026-05-30 . ninety days\n`, audits });
    assert.equal(result.exitCode, 0);
  });

  it("rejects an exception expiring 91 days after the run date", () => {
    const result = check({ exceptions: `${LODASH} 2026-05-31 . too far out\n`, audits });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /Invalid audit exception.*more than 90 days/u);
    assert.match(result.output, /Vulnerable dependency/u);
  });
});

describe("malformed and duplicate exception lines", () => {
  const cases = [
    ["a bad GHSA ID", `GHSA-1111-1111-1111 2026-04-01 . reason`],
    ["a CVE instead of a GHSA ID", `CVE-2021-23337 2026-04-01 . reason`],
    ["a date in the wrong format", `${LODASH} 2026-4-1 . reason`],
    ["an impossible date", `${LODASH} 2026-02-30 . reason`],
    ["an absolute directory", `${LODASH} 2026-04-01 /etc reason`],
    ["a directory outside the root", `${LODASH} 2026-04-01 ../other reason`],
    ["a missing reason", `${LODASH} 2026-04-01 .`],
    ["only an ID", `${LODASH}`],
  ];
  for (const [name, line] of cases) {
    it(`rejects ${name} and excepts nothing`, () => {
      const result = check({ exceptions: `${line}\n`, audits: { ".": audit([via(LODASH, "high")]) } });
      assert.equal(result.exitCode, 1);
      assert.match(result.output, /::error title=Invalid audit exception::.*line 1/u);
      assert.match(result.output, /Vulnerable dependency/u);
    });
  }

  it("fails a clean audit when a line is malformed", () => {
    const result = check({ exceptions: `${LODASH} 2026-02-30 . reason\n` });
    assert.equal(result.exitCode, 1);
  });

  it("fails on a problem line that names a directory not audited in the run", () => {
    const result = check({ exceptions: `${LODASH} 2026-01-01 docs expired\n` });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /Invalid audit exception.*expired/u);
  });

  it("reports the line number of the bad line", () => {
    const result = check({
      exceptions: `# header\n${LODASH} 2026-04-01 . fine\n\n${OTHER} soon . bad date\n`,
      audits: { ".": audit([via(LODASH, "high"), via(OTHER, "low", "minimist")]) },
    });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /line 4: "soon"/u);
  });

  it("rejects a second line for the same ID and directory, written differently", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 tools first\n${LODASH.toLowerCase()} 2026-04-02 ./tools/ second\n`,
      audits: { tools: audit([via(LODASH, "high")]) },
    });
    assert.equal(result.exitCode, 1);
    const invalid = result.lines.filter((line) => line.includes("Invalid audit exception"));
    assert.equal(invalid.length, 1);
    assert.match(invalid[0], /line 2/u);
  });

  it("allows the same ID for different directories", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 . root\n${LODASH} 2026-04-01 tools tools\n`,
      audits: { ".": audit([via(LODASH, "high")]), tools: audit([via(LODASH, "high")]) },
    });
    assert.equal(result.exitCode, 0);
  });
});

describe("stale exceptions", () => {
  it("warns about a line whose advisory is not reported, without failing", () => {
    const result = check({ exceptions: `${LODASH} 2026-04-01 . fixed upstream\n` });
    assert.equal(result.exitCode, 0);
    const warnings = linesWith(result, "::warning");
    assert.equal(warnings.length, 1);
    assert.match(warnings[0], /Stale audit exception.*line 1/u);
  });

  it("fails on a stale line with --fail-on-stale", () => {
    const result = check({ exceptions: `${LODASH} 2026-04-01 . fixed upstream\n`, failOnStale: true });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /::error title=Stale audit exception::/u);
    assert.deepEqual(linesWith(result, "::warning"), []);
  });

  it("does not treat a line for a reported low advisory as stale", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 . low but listed\n`,
      audits: { ".": audit([via(LODASH, "low")]) },
      failOnStale: true,
    });
    assert.equal(result.exitCode, 0);
  });

  it("never treats a * line as stale in a single-directory run", () => {
    const result = check({ exceptions: `${LODASH} 2026-04-01 * everywhere\n`, failOnStale: true });
    assert.equal(result.exitCode, 0);
    assert.doesNotMatch(result.output, /Stale/u);
  });

  it("ignores a line for a directory not audited in the run", () => {
    const result = check({ exceptions: `${LODASH} 2026-04-01 docs elsewhere\n`, failOnStale: true });
    assert.equal(result.exitCode, 0);
    assert.doesNotMatch(result.output, /Stale/u);
  });

  it("treats a * line as stale when no audited directory reports its advisory", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 * everywhere\n`,
      audits: { ".": CLEAN, tools: CLEAN },
      failOnStale: true,
    });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /Stale audit exception/u);
  });

  it("does not stale-check * lines when a directory had a tool error", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 * everywhere\n`,
      audits: { ".": CLEAN, tools: { status: 1, stdout: "not json", stderr: "" } },
      failOnStale: true,
    });
    assert.equal(result.exitCode, 2);
    assert.doesNotMatch(result.output, /Stale/u);
  });
});

describe("an advisory reported in one of two audited directories", () => {
  // The advisory is in tools only; the root tree is clean.
  const audits = { ".": CLEAN, tools: audit([via(LODASH, "high")]) };

  it("is excepted by a * line, which is not stale", () => {
    const result = check({ exceptions: `${LODASH} 2026-04-01 * everywhere\n`, audits, failOnStale: true });
    assert.equal(result.exitCode, 0);
    assert.doesNotMatch(result.output, /Stale/u);
    assert.match(linesWith(result, "::notice")[0], /^::notice title=Excepted advisory::tools: /u);
  });

  it("is excepted by a line for its own directory", () => {
    const result = check({ exceptions: `${LODASH} 2026-04-01 tools scoped\n`, audits, failOnStale: true });
    assert.equal(result.exitCode, 0);
  });

  it("is not excepted by a line for the other directory, which is stale", () => {
    const result = check({ exceptions: `${LODASH} 2026-04-01 . wrong tree\n`, audits });
    assert.equal(result.exitCode, 1);
    assert.match(result.output, /::error title=Vulnerable dependency::tools: /u);
    assert.match(result.output, /::warning title=Stale audit exception::.*line 1/u);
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
      {
        status: 1,
        stdout: JSON.stringify({
          auditReportVersion: 2,
          vulnerabilities: { lodash: { name: "lodash", severity: "severe", via: [via(LODASH, "high")] } },
        }),
        stderr: "",
      },
    ],
    [
      "an advisory entry is not an object",
      {
        status: 1,
        stdout: JSON.stringify({
          auditReportVersion: 2,
          vulnerabilities: { lodash: { name: "lodash", severity: "high", via: [null] } },
        }),
        stderr: "",
      },
    ],
    [
      "packages at moderate or higher have no advisory",
      {
        status: 1,
        stdout: JSON.stringify({
          auditReportVersion: 2,
          vulnerabilities: {
            a: { name: "a", severity: "high", via: ["b"] },
            b: { name: "b", severity: "high", via: ["a"] },
          },
        }),
        stderr: "",
      },
    ],
    ["npm failed but reported no vulnerabilities", { status: 1, stdout: JSON.stringify(reportJson([])), stderr: "" }],
  ];
  for (const [name, result] of toolErrors) {
    it(`exits 2 when ${name}`, () => {
      const outcome = check({ audits: { ".": result } });
      assert.equal(outcome.exitCode, 2);
      assert.match(outcome.output, /::error title=Audit could not run::\.: /u);
    });
  }

  it("names the npm error code and the registry message", () => {
    const enolock = check({
      audits: {
        ".": {
          status: 1,
          stdout: JSON.stringify({ error: { code: "ENOLOCK", summary: "needs lockfile" } }),
          stderr: "",
        },
      },
    });
    assert.match(enolock.output, /ENOLOCK/u);
    const outage = check({
      audits: {
        ".": {
          status: 1,
          stdout: JSON.stringify({ message: "connect ECONNREFUSED", error: { summary: "" } }),
          stderr: "",
        },
      },
    });
    assert.match(outage.output, /ECONNREFUSED/u);
  });

  it("accepts a report with vulnerabilities and exit status 0", () => {
    const result = check({ audits: { ".": { ...audit([via(LODASH, "high")]), status: 0 } } });
    assert.equal(result.exitCode, 1);
    assert.doesNotMatch(result.output, /Audit could not run/u);
  });

  it("exits 2 when the exception file cannot be read", () => {
    const root = makeRoot();
    mkdirSync(join(root, ".github/audit-exceptions.txt"));
    const result = checkAudit({ root, directories: ["."], today: TODAY, runAudit: () => CLEAN });
    assert.equal(result.exitCode, 2);
    assert.match(result.lines.join("\n"), /::error title=Audit could not run::/u);
  });
});

describe("exit code precedence", () => {
  const broken = { status: 1, stdout: "", stderr: "" };

  it("exits 2 when one directory has a tool error and another has findings", () => {
    const result = check({ audits: { ".": audit([via(LODASH, "high")]), tools: broken } });
    assert.equal(result.exitCode, 2);
    assert.match(result.output, /Vulnerable dependency/u);
    assert.match(result.output, /Audit could not run::tools: /u);
  });

  it("exits 2 when the audit failed and an exception line is invalid", () => {
    const result = check({ exceptions: `${LODASH} 2026-01-01 . expired\n`, audits: { ".": broken } });
    assert.equal(result.exitCode, 2);
  });

  it("exits 2 when the audit failed and a line is stale with --fail-on-stale", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 . stale\n`,
      audits: { ".": CLEAN, tools: broken },
      failOnStale: true,
    });
    assert.equal(result.exitCode, 2);
  });

  it("does not let a clean directory hide a tool error in another", () => {
    const result = check({ audits: { ".": CLEAN, tools: broken } });
    assert.equal(result.exitCode, 2);
  });
});

describe("workflow command output", () => {
  it("escapes %, CR and LF in untrusted text so it cannot start a new command", () => {
    const advisory = via(LODASH, "high", "lodash", "100% bad\r\n::error::injected\nmore");
    const result = check({ audits: { ".": audit([advisory]) } });
    assert.equal(result.exitCode, 1);
    const finding = result.lines.find((line) => line.includes("Vulnerable dependency"));
    assert.match(finding, /100%25 bad%0D%0A::error::injected%0Amore/u);
    for (const line of result.lines) assert.doesNotMatch(line, /[\r\n]/u);
    assert.equal(linesWith(result, "::error").length, 1);
  });

  it("escapes % in an exception reason", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 . 50% of callers unaffected\n`,
      audits: { ".": audit([via(LODASH, "high")]) },
    });
    assert.match(linesWith(result, "::notice")[0], /50%25 of callers/u);
  });

  it("links the Dependabot alert search when the repository is known", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 . reason\n`,
      audits: { ".": audit([via(LODASH, "high")]) },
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
      exceptions: `${LODASH} 2026-04-01 . reason\n`,
      audits: { ".": audit([via(LODASH, "high")]) },
      repository: "actualyze-ai/example",
      serverUrl: "https://ghe.example.com",
    });
    assert.ok(
      linesWith(result, "::notice")[0].includes(`https://ghe.example.com/actualyze-ai/example/security/dependabot?q=`),
    );
  });

  it("omits the Dependabot link without a repository", () => {
    const result = check({
      exceptions: `${LODASH} 2026-04-01 . reason\n`,
      audits: { ".": audit([via(LODASH, "high")]) },
    });
    assert.doesNotMatch(linesWith(result, "::notice")[0], /dependabot/u);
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

  function run(args, options = {}) {
    rmSync(log, { force: true });
    const env = { ...process.env, PATH: `${bin}${delimiter}${process.env.PATH}`, FAKE_NPM_LOG: log };
    delete env.GITHUB_REPOSITORY;
    const result = spawnSync(process.execPath, [script, ...args], { encoding: "utf8", env, ...options });
    let calls = [];
    try {
      calls = readFileSync(log, "utf8").trim().split("\n");
    } catch {
      // npm was not run.
    }
    return { ...result, calls };
  }

  it("audits each normalized directory once with the full tree and exits 1 on findings", () => {
    const root = makeRoot();
    tree(root, ".", CLEAN);
    tree(root, "tools", audit([via(LODASH, "high")]));
    const result = run(["--root", root, "./tools/", "tools", "."]);
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stdout, /::error title=Vulnerable dependency::tools: /u);
    assert.equal(result.calls.length, 2);
    const flags = "audit --json --include=dev --include=optional --include=peer";
    assert.deepEqual(result.calls.sort(), [`${root} ${flags}`, `${join(root, "tools")} ${flags}`].sort());
  });

  it("audits the current directory by default and exits 0 when clean", () => {
    const root = makeRoot();
    tree(root, ".", CLEAN);
    const result = run([], { cwd: root });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.equal(result.calls.length, 1);
  });

  it("exits 2 when an audited directory does not exist", () => {
    const root = makeRoot();
    const result = run(["--root", root, "missing"]);
    assert.equal(result.status, 2);
    assert.match(result.stdout, /Audit could not run::missing: /u);
    assert.deepEqual(result.calls, []);
  });

  for (const directory of ["/etc", "../outside", "tools/../.."]) {
    it(`rejects ${directory} as a usage error without running npm`, () => {
      const root = makeRoot();
      const result = run(["--root", root, directory]);
      assert.equal(result.status, 2);
      assert.match(result.stderr, /usage:/u);
      assert.deepEqual(result.calls, []);
    });
  }
});

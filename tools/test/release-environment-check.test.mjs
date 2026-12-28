import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { after, describe, it } from "node:test";

const stepName = "Check that the release environment requires another person's approval";
const workflow = readFileSync(new URL("../../.github/workflows/release-npm.yml", import.meta.url), "utf8");

// Reads just enough YAML for the layout these workflows use. Anything
// else fails here instead of leaving a check untested.
function indented(lines, start) {
  const indent = /^ */u.exec(lines[start])[0].length;
  const end = lines.findIndex(
    (line, index) => index > start && line.trim() !== "" && /^ */u.exec(line)[0].length <= indent,
  );
  return lines.slice(start + 1, end === -1 ? undefined : end);
}

function only(lines, line) {
  assert.equal(lines.filter((candidate) => candidate === line).length, 1, `expected one "${line.trim()}"`);
  return lines.indexOf(line);
}

const publishJob = (() => {
  const lines = workflow.split("\n");
  return indented(lines, only(lines, "  publish:"));
})();

const steps = (() => {
  const result = [];
  for (const line of indented(publishJob, only(publishJob, "    steps:"))) {
    if (/^ {0,7}#/u.test(line)) continue;
    if (line.startsWith("      - ")) result.push([]);
    assert.ok(result.length > 0, `unexpected line before the first step: ${line}`);
    result.at(-1).push(line.replace(/^ {6}- /u, "        "));
  }
  return result;
})();

const nameOf = (step) => step.map((line) => /^ {8}name: (.+)$/u.exec(line)?.[1]).find(Boolean);

function keysOf(lines, indent) {
  return lines.flatMap((line) => {
    const key = new RegExp(`^ {${indent}}["']?([\\w-]+)["']?\\s*:`, "u").exec(line);
    return key ? [key[1]] : [];
  });
}

const step = (() => {
  const matches = steps.filter((candidate) => nameOf(candidate) === stepName);
  assert.equal(matches.length, 1, `the publish job must have one step named "${stepName}"`);
  return matches[0];
})();

const script = indented(step, only(step, "        run: |"))
  .map((line) => line.slice(10))
  .join("\n");
assert.match(script, /\S/u, "the step's run block is empty");

const contexts = { "github.token": "token-for-tests", "github.repository": "actualyze-ai/example" };
const stepEnv = Object.fromEntries(
  indented(step, only(step, "        env:")).map((line) => {
    const entry = /^ {10}(\w+): \$\{\{ ([\w.]+) \}\}$/u.exec(line);
    assert.ok(entry && Object.hasOwn(contexts, entry[2]), `cannot evaluate the step's env line: ${line}`);
    return [entry[1], contexts[entry[2]]];
  }),
);

const dir = mkdtempSync(join(tmpdir(), "release-environment-check-"));
after(() => rmSync(dir, { recursive: true, force: true }));
const scriptPath = join(dir, "step.sh");
writeFileSync(scriptPath, script);
const calls = { gh: join(dir, "gh-arguments"), curl: join(dir, "curl-arguments") };
writeFileSync(
  join(dir, "gh"),
  `#!/usr/bin/env bash
printf '%s\\n' "$@" >>"$FAKE_GH_ARGUMENTS"
if [[ -z "$GH_TOKEN" ]]; then
  echo "gh: To use GitHub CLI in a GitHub Actions workflow, set the GH_TOKEN environment variable." >&2
  exit 4
fi
printf '%s' "$FAKE_GH_ANSWER"
exit "$FAKE_GH_STATUS"
`,
);
writeFileSync(
  join(dir, "curl"),
  `#!/usr/bin/env bash
printf '%s\\n' "$@" >>"$FAKE_CURL_ARGUMENTS"
printf '%s' "$FAKE_CURL_ANSWER"
exit "$FAKE_CURL_STATUS"
`,
);
for (const name of Object.keys(calls)) chmodSync(join(dir, name), 0o755);

const text = (answer) => (typeof answer === "string" ? answer : JSON.stringify(answer));
// curl prints nothing and exits with 22 when --fail meets an HTTP error.
const refusedByCurl = { answer: "", status: 22 };

// `bash -e <file>` is what a runner uses for a step with no shell key.
function run(gh, curl = refusedByCurl) {
  const { GH_TOKEN, GITHUB_TOKEN, REPO, ...inherited } = process.env;
  for (const path of Object.values(calls)) rmSync(path, { force: true });
  const result = spawnSync("bash", ["-e", scriptPath], {
    encoding: "utf8",
    env: {
      ...inherited,
      ...stepEnv,
      PATH: `${dir}${delimiter}${process.env.PATH}`,
      FAKE_GH_ANSWER: text(gh.answer),
      FAKE_GH_ARGUMENTS: calls.gh,
      FAKE_GH_STATUS: String(gh.status ?? 0),
      FAKE_CURL_ANSWER: text(curl.answer),
      FAKE_CURL_ARGUMENTS: calls.curl,
      FAKE_CURL_STATUS: String(curl.status ?? 0),
    },
  });
  const argumentsOf = (path) => (existsSync(path) ? readFileSync(path, "utf8").trimEnd().split("\n") : undefined);
  return { ...result, gh: argumentsOf(calls.gh), curl: argumentsOf(calls.curl) };
}

function assertFails(result, message) {
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stdout, message);
}

const insufficientEnvironment = /^::error::The release environment of actualyze-ai\/example must have/mu;
const unreadableEnvironment = /^::error::Could not read the release environment of actualyze-ai\/example/mu;

const team = { type: "Team", reviewer: { id: 20063240, name: "oss-release-approvers", slug: "oss-release-approvers" } };
const branchPolicy = { id: 68597892, type: "branch_policy" };

function environment({ rule = {}, rules, ...fields } = {}) {
  const reviewers = { id: 68597891, type: "required_reviewers", prevent_self_review: true, reviewers: [team], ...rule };
  return {
    id: 24136744762,
    name: "release",
    can_admins_bypass: false,
    protection_rules: rules ?? [reviewers, branchPolicy],
    deployment_branch_policy: { protected_branches: false, custom_branch_policies: true },
    ...fields,
  };
}

const documentation_url = "https://docs.github.com/rest/deployments/environments#get-an-environment";
const refused = {
  answer: { message: "Resource not accessible by integration", documentation_url, status: "403" },
  status: 1,
};

describe("the release environment check", () => {
  it("passes for an environment that needs another person's approval", () => {
    const result = run({ answer: environment() });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.doesNotMatch(result.stdout, /::error::/u);
    assert.equal(result.curl, undefined);
  });

  it("passes when gh is refused and the anonymous answer is sufficient", () => {
    const result = run(refused, { answer: environment() });
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.doesNotMatch(result.stdout, /::error::/u);
  });

  it("reads the environment that the publish job runs in, without a token in curl's request", () => {
    const [name] = publishJob.flatMap((line) => /^ {4}environment: ([\w-]+)$/u.exec(line)?.[1] ?? []);
    const path = `repos/actualyze-ai/example/environments/${name}`;
    const { gh, curl } = run(refused, { answer: environment() });
    assert.deepEqual(gh, ["api", path]);
    // The whole list, because a header, a netrc or a config file could carry a token.
    const options = ["--fail", "--silent", "--show-error", "--max-time", "30", "--retry", "3"];
    assert.deepEqual(curl, [...options, `https://api.github.com/${path}`]);
  });

  const insufficient = [
    [
      "has no protection, as when GitHub creates it",
      environment({ rules: [], can_admins_bypass: true, deployment_branch_policy: null }),
    ],
    ["lets administrators bypass its rules", environment({ can_admins_bypass: true })],
    ["does not say whether administrators can bypass its rules", environment({ can_admins_bypass: undefined })],
    ["lets people approve their own release", environment({ rule: { prevent_self_review: false } })],
    ["does not say whether self-review is prevented", environment({ rule: { prevent_self_review: undefined } })],
    ["has no reviewer left", environment({ rule: { reviewers: [] } })],
    ["names a reviewer that no longer exists", environment({ rule: { reviewers: [{ type: "Team", reviewer: null }] } })],
    ["has no rules but forbids administrators to bypass them", environment({ rules: [] })],
    [
      "has only a wait timer and a branch policy",
      environment({ rules: [{ id: 1, type: "wait_timer", wait_timer: 30 }, branchPolicy] }),
    ],
  ];
  for (const [description, answer] of insufficient) {
    it(`fails for an environment that ${description}`, () => {
      const result = run({ answer }, { answer: environment() });
      assertFails(result, insufficientEnvironment);
      assert.equal(result.curl, undefined);
      assertFails(run(refused, { answer }), insufficientEnvironment);
    });
  }

  it("fails when the environment does not exist", () => {
    const result = run({ answer: { message: "Not Found", documentation_url, status: "404" }, status: 1 });
    assertFails(result, unreadableEnvironment);
  });

  it("fails when gh and curl both fail, whatever they printed", () => {
    const failed = { answer: environment(), status: 1 };
    assertFails(run(failed), unreadableEnvironment);
    assertFails(run(failed, failed), unreadableEnvironment);
  });

  it("goes by curl's answer rather than what a failed gh printed", () => {
    const failed = { answer: environment(), status: 1 };
    assertFails(run(failed, { answer: environment({ can_admins_bypass: true }) }), insufficientEnvironment);
  });

  for (const [description, answer] of [
    ["empty", ""],
    ["not JSON", "<html>Service unavailable</html>"],
    ["JSON without an environment", "{}"],
    ["null", "null"],
  ]) {
    it(`fails when the answer is ${description}`, () => {
      const result = run({ answer }, { answer: environment() });
      assertFails(result, insufficientEnvironment);
      assert.equal(result.curl, undefined);
      assertFails(run({ answer: environment(), status: 1 }, { answer }), insufficientEnvironment);
    });
  }
});

describe("the release environment check's place in the publish job", () => {
  it("comes right after Harden runner, before anything else", () => {
    assert.deepEqual(steps.slice(0, 2).map(nameOf), ["Harden runner", stepName]);
  });

  it("always runs, and its failure stops the job", () => {
    for (const key of ["if", "continue-on-error"]) {
      assert.ok(!keysOf(step, 8).includes(key), `the step must not set ${key}`);
    }
    assert.ok(!keysOf(publishJob, 4).includes("continue-on-error"), "the job must not set continue-on-error");
    // A later step with always() or failure() would run after this one failed.
    for (const other of steps) {
      const condition = other.find((line) => /^ {8}["']?if["']?\s*:/u.test(line)) ?? "";
      assert.doesNotMatch(condition, /always\(|failure\(|cancelled\(/u, nameOf(other));
    }
  });

  it("runs in the default shell, as the tests above run it", () => {
    assert.ok(!keysOf(step, 8).includes("shell"));
    assert.ok(!keysOf(publishJob, 4).includes("defaults"));
    assert.ok(!keysOf(workflow.split("\n"), 0).includes("defaults"));
    assert.doesNotMatch(script, /\$\{\{/u);
  });
});

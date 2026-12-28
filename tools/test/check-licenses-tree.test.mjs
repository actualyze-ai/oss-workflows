import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../check-licenses.mjs", import.meta.url));
// The real path, because macOS has a symlink in its temp path and Linux has not.
const base = realpathSync(mkdtempSync(join(tmpdir(), "check-licenses-tree-")));
const allowedPath = join(base, "allowed.txt");
writeFileSync(allowedPath, "MIT\nISC\n");
after(() => rmSync(base, { recursive: true, force: true }));

const any = (...names) => Object.fromEntries(names.map((name) => [name, "*"]));
const optionalPeer = (name) => ({
  peerDependencies: { [name]: "*" },
  peerDependenciesMeta: { [name]: { optional: true } },
});

// Writes the package being released and its installed packages, given as
// { "<path under the package>": <package.json fields> }. A string is
// written as is, and null leaves the folder without a package.json.
function install(root, installed = {}) {
  const dir = mkdtempSync(join(base, "package-"));
  for (const [location, fields] of Object.entries({ ".": { name: "released", ...root }, ...installed })) {
    const folder = join(dir, location);
    mkdirSync(folder, { recursive: true });
    if (fields === null) continue;
    const parent = basename(dirname(folder));
    const name = parent.startsWith("@") ? `${parent}/${basename(folder)}` : basename(folder);
    writeFileSync(
      join(folder, "package.json"),
      typeof fields === "string" ? fields : JSON.stringify({ name, version: "1.0.0", license: "MIT", ...fields }),
    );
  }
  return dir;
}

function run(dir, extra = "", env = {}) {
  return spawnSync(process.execPath, [script, dir, allowedPath, extra], {
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
}

function violations({ stdout }) {
  return [...stdout.matchAll(/^::error title=License not permitted::(.+?): /gmu)].map(([, id]) => id);
}

function leftOut({ stdout }) {
  const line = /^Left out .*: (.+)$/mu.exec(stdout);
  return line ? line[1].split(", ") : [];
}

function assertPasses(result, { leavesOut }) {
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.deepEqual(leftOut(result), leavesOut);
}

function assertViolates(result, ids) {
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.deepEqual(violations(result), ids);
}

function assertUnreadable(result, reason) {
  assert.equal(result.status, 1, result.stdout + result.stderr);
  assert.match(result.stdout, /^::error title=Dependency tree not readable::/mu);
  assert.match(result.stdout, reason);
}

const gpl = { license: "GPL-3.0-only" };

describe("packages that only an optional peer dependency brings", () => {
  const installed = {
    "node_modules/shipped": {},
    "node_modules/host": { ...gpl, dependencies: any("@host/core") },
    "node_modules/@host/core": gpl,
  };

  it("leaves them out at any depth and names them", () => {
    const result = run(install({ dependencies: any("shipped"), ...optionalPeer("host") }, installed));
    assertPasses(result, { leavesOut: ["@host/core@1.0.0", "host@1.0.0"] });
  });

  it("leaves them out when the peer is also a devDependency", () => {
    const result = run(
      install({ dependencies: any("shipped"), devDependencies: any("host"), ...optionalPeer("host") }, installed),
    );
    assertPasses(result, { leavesOut: ["@host/core@1.0.0", "host@1.0.0"] });
  });

  it("still fails for a forbidden license in a shipped dependency", () => {
    const result = run(
      install(
        { dependencies: any("shipped"), ...optionalPeer("host") },
        { ...installed, "node_modules/shipped": gpl },
      ),
    );
    assertViolates(result, ["shipped@1.0.0"]);
    assert.deepEqual(leftOut(result), ["@host/core@1.0.0", "host@1.0.0"]);
  });

  it("passes when the optional peer is not installed", () => {
    const result = run(install({ dependencies: any("shipped"), ...optionalPeer("host") }, { "node_modules/shipped": {} }));
    assertPasses(result, { leavesOut: [] });
  });
});

// In every tree here the optional peer "host" also depends on "gpl", so
// leaving out all that the peer reaches would pass by mistake.
describe("packages that an optional peer dependency and something else bring", () => {
  const host = { "node_modules/host": { dependencies: any("gpl") }, "node_modules/gpl": gpl };
  const peers = (...required) => ({
    peerDependencies: any("host", ...required),
    peerDependenciesMeta: { host: { optional: true } },
  });

  const cases = [
    ["dependencies", { dependencies: any("gpl"), ...peers() }],
    ["optionalDependencies", { optionalDependencies: any("gpl"), ...peers() }],
    ["a required peer", peers("gpl")],
    ["a required peer that is also a devDependency", { devDependencies: any("gpl"), ...peers("gpl") }],
    [
      "a dependency several levels down",
      { dependencies: any("a"), ...peers() },
      {
        "node_modules/a": { dependencies: any("b") },
        "node_modules/b": { optionalDependencies: any("c") },
        "node_modules/c": { dependencies: any("gpl") },
      },
    ],
    [
      "a dependency of a required peer",
      peers("a"),
      { "node_modules/a": { dependencies: any("gpl") } },
    ],
    [
      "a required peer of a dependency",
      { dependencies: any("a"), ...peers() },
      { "node_modules/a": { peerDependencies: any("gpl") } },
    ],
    [
      "an optional peer of a dependency",
      { dependencies: any("a"), ...peers() },
      { "node_modules/a": optionalPeer("gpl") },
    ],
  ];

  for (const [description, root, installed] of cases) {
    it(`checks one reached through ${description}`, () => {
      assertViolates(run(install(root, { ...host, ...installed })), ["gpl@1.0.0"]);
    });
  }

  it("checks the optional peer and what it brings when a dependency needs the peer", () => {
    const result = run(
      install(
        { dependencies: any("a"), ...peers() },
        { ...host, "node_modules/host": { ...gpl, dependencies: any("gpl") }, "node_modules/a": optionalPeer("host") },
      ),
    );
    assertViolates(result, ["gpl@1.0.0", "host@1.0.0"]);
  });

  for (const [description, fields] of [
    ["in dependencies", { dependencies: any("host") }],
    ["in optionalDependencies", { optionalDependencies: any("host") }],
  ]) {
    it(`checks an optional peer that is also ${description}`, () => {
      assertViolates(run(install({ ...fields, ...peers() }, host)), ["gpl@1.0.0"]);
    });
  }

  // npm pack does not put a bundled peer dependency in the tarball.
  for (const field of ["bundleDependencies", "bundledDependencies"]) {
    it(`leaves out an optional peer that is otherwise only in ${field}`, () => {
      const result = run(install({ [field]: ["host"], ...peers() }, host));
      assertPasses(result, { leavesOut: ["gpl@1.0.0", "host@1.0.0"] });
    });
  }

  it("checks a peer whose optional flag is false", () => {
    const result = run(
      install({ peerDependencies: any("host"), peerDependenciesMeta: { host: { optional: false } } }, host),
    );
    assertViolates(result, ["gpl@1.0.0"]);
  });
});

describe("a package that is installed in more than one place", () => {
  const root = { dependencies: any("a"), ...optionalPeer("host") };
  const a = { dependencies: any("twice") };

  it("checks a version that is shipped and also under the optional peer", () => {
    const result = run(
      install(root, {
        "node_modules/a": a,
        "node_modules/a/node_modules/twice": gpl,
        "node_modules/host": a,
        "node_modules/host/node_modules/twice": gpl,
      }),
    );
    assertViolates(result, ["twice@1.0.0"]);
    assert.deepEqual(leftOut(result), ["host@1.0.0"]);
  });

  it("leaves out only the version under the optional peer", () => {
    const result = run(
      install(root, {
        "node_modules/a": a,
        "node_modules/twice": {},
        "node_modules/host": a,
        "node_modules/host/node_modules/twice": { ...gpl, version: "2.0.0" },
      }),
    );
    assertPasses(result, { leavesOut: ["host@1.0.0", "twice@2.0.0"] });
  });

  it("checks the shipped version when the one under the optional peer is permitted", () => {
    const result = run(
      install(root, {
        "node_modules/a": a,
        "node_modules/a/node_modules/twice": { ...gpl, version: "2.0.0" },
        "node_modules/host": a,
        "node_modules/twice": {},
      }),
    );
    assertViolates(result, ["twice@2.0.0"]);
    assert.deepEqual(leftOut(result), ["host@1.0.0", "twice@1.0.0"]);
  });

  // Both name orders, because the names can decide which copy is found first.
  for (const [shipped, peer] of [["a", "z"], ["z", "a"]]) {
    for (const [description, peerCopy] of [["permitted", {}], ["private", { ...gpl, private: true }]]) {
      it(`judges the copy shipped under ${shipped} by itself when the one under the peer ${peer} is ${description}`, () => {
        const result = run(
          install(
            { dependencies: any(shipped), ...optionalPeer(peer) },
            {
              [`node_modules/${shipped}`]: { dependencies: any("twice") },
              [`node_modules/${shipped}/node_modules/twice`]: gpl,
              [`node_modules/${peer}`]: { dependencies: any("twice") },
              [`node_modules/${peer}/node_modules/twice`]: peerCopy,
            },
          ),
        );
        assertViolates(result, ["twice@1.0.0"]);
        assert.deepEqual(leftOut(result), [`${peer}@1.0.0`]);
      });
    }
  }

  const twoShipped = (first, second) =>
    run(
      install(
        { dependencies: any("a", "z") },
        {
          "node_modules/a": { dependencies: any("twice") },
          "node_modules/a/node_modules/twice": first,
          "node_modules/z": { dependencies: any("twice") },
          "node_modules/z/node_modules/twice": second,
        },
      ),
    );

  it("fails when either of two shipped copies is forbidden", () => {
    for (const result of [twoShipped(gpl, {}), twoShipped({}, gpl)]) {
      assert.equal(result.status, 1, result.stdout + result.stderr);
      assert.equal(violations(result).length, 1);
      assert.match(violations(result)[0], /^twice@1\.0\.0(?: \(node_modules\/[az]\/node_modules\/twice\))?$/u);
    }
  });

  it("reports every forbidden copy, the second one with its location", () => {
    const result = twoShipped(gpl, gpl);
    assert.equal(result.status, 1, result.stdout + result.stderr);
    const [first, second, ...others] = violations(result);
    assert.equal(first, "twice@1.0.0");
    assert.match(second, /^twice@1\.0\.0 \(node_modules\/[az]\/node_modules\/twice\)$/u);
    assert.deepEqual(others, []);
  });

  describe("and whose second copy has a nested dependency of its own", () => {
    const withNested = (nested) => {
      const x = { dependencies: { y: "^1.0.0" } };
      return run(
        install(
          { dependencies: any("a", "b") },
          {
            "node_modules/a": { dependencies: any("x") },
            "node_modules/a/node_modules/x": x,
            "node_modules/a/node_modules/y": { version: "1.1.0" },
            "node_modules/b": { dependencies: { x: "*", y: "^2.0.0" } },
            "node_modules/b/node_modules/x": x,
            "node_modules/b/node_modules/x/node_modules/y": { version: "1.2.0", ...nested },
            "node_modules/b/node_modules/y": { version: "2.0.0" },
          },
        ),
      );
    };

    it("checks all of them", () => {
      const result = withNested({});
      assertPasses(result, { leavesOut: [] });
      assert.match(result.stdout, /^Checked 8 packages /mu);
    });

    it("fails when the nested dependency is forbidden", () => {
      assertViolates(withNested(gpl), ["y@1.2.0"]);
    });
  });
});

describe("a package that another package bundles without needing it", () => {
  const bundler = { bundleDependencies: ["absent", "inner"] };

  it("checks it when nothing else declares it", () => {
    const result = run(
      install({ dependencies: any("a") }, { "node_modules/a": bundler, "node_modules/a/node_modules/inner": gpl }),
    );
    assertViolates(result, ["inner@1.0.0"]);
  });

  it("checks it when it is a devDependency of the bundling package", () => {
    const result = run(
      install(
        { dependencies: any("a") },
        {
          "node_modules/a": { ...bundler, devDependencies: any("inner") },
          "node_modules/a/node_modules/inner": gpl,
        },
      ),
    );
    assertViolates(result, ["inner@1.0.0"]);
  });

  it("checks what it depends on", () => {
    const result = run(
      install(
        { dependencies: any("a") },
        {
          "node_modules/a": bundler,
          "node_modules/a/node_modules/inner": { dependencies: any("gpl") },
          "node_modules/a/node_modules/gpl": gpl,
        },
      ),
    );
    assertViolates(result, ["gpl@1.0.0"]);
  });

  it("leaves it out when only the optional peer brings the bundling package", () => {
    const result = run(
      install(optionalPeer("host"), { "node_modules/host": bundler, "node_modules/host/node_modules/inner": gpl }),
    );
    assertPasses(result, { leavesOut: ["host@1.0.0", "inner@1.0.0"] });
  });

  it("does not take a development-only package of the same name for it", () => {
    const result = run(
      install(
        { dependencies: any("a"), devDependencies: any("inner") },
        { "node_modules/a": bundler, "node_modules/inner": gpl },
      ),
    );
    assertPasses(result, { leavesOut: [] });
  });

  // npm pack leaves a bundled devDependency out of the tarball.
  it("does not check a devDependency that the released package bundles", () => {
    const result = run(install({ ...bundler, devDependencies: any("inner") }, { "node_modules/inner": gpl }));
    assertPasses(result, { leavesOut: [] });
  });
});

describe("how packages are found", () => {
  it("checks the dependencies of a linked dependency", () => {
    const dir = install(
      { dependencies: { linked: "file:linked" }, ...optionalPeer("host") },
      {
        linked: { dependencies: any("gpl") },
        "linked/node_modules/gpl": gpl,
        "node_modules/host": { dependencies: any("gpl") },
        "node_modules/gpl": gpl,
      },
    );
    symlinkSync("../linked", join(dir, "node_modules/linked"));
    assertViolates(run(dir), ["gpl@1.0.0"]);
  });

  // Every npm install leaves this record. Arborist prefers it to the
  // package.json files, and the released package's peers are not in it.
  it("finds the optional peer when npm's record of the installed packages is present", () => {
    const dir = install(
      { dependencies: any("a"), ...optionalPeer("host") },
      {
        "node_modules/a": {},
        "node_modules/host": { dependencies: any("gpl") },
        "node_modules/gpl": gpl,
      },
    );
    const record = join(dir, "node_modules/.package-lock.json");
    writeFileSync(
      record,
      JSON.stringify({
        name: "released",
        version: "1.0.0",
        lockfileVersion: 3,
        requires: true,
        packages: {
          "node_modules/a": { version: "1.0.0", license: "MIT" },
          "node_modules/gpl": { version: "1.0.0", license: "GPL-3.0-only", peer: true },
          "node_modules/host": { version: "1.0.0", license: "MIT", peer: true, dependencies: any("gpl") },
        },
      }),
    );
    const later = new Date(Date.now() + 60_000);
    utimesSync(record, later, later);
    assertPasses(run(dir), { leavesOut: ["gpl@1.0.0", "host@1.0.0"] });
  });
});

describe("packages the check covers", () => {
  it("judges a package by its own license rather than that of one nested in it", () => {
    const result = run(
      install(
        { dependencies: any("outer") },
        { "node_modules/outer": { ...gpl, dependencies: any("inner") }, "node_modules/outer/node_modules/inner": {} },
      ),
    );
    assertViolates(result, ["outer@1.0.0"]);
  });

  it("accepts a version written with a leading v", () => {
    const result = run(install({ dependencies: any("a") }, { "node_modules/a": { version: "v1.0.0" } }));
    assertPasses(result, { leavesOut: [] });
  });

  it("checks the license of a version written with a leading v", () => {
    const result = run(install({ dependencies: any("a") }, { "node_modules/a": { version: "v1.0.0", ...gpl } }));
    assertViolates(result, ["a@v1.0.0"]);
  });

  it("does not check a private package, but checks what it depends on", () => {
    const result = run(
      install(
        { private: true, license: "UNLICENSED", dependencies: any("internal") },
        {
          "node_modules/internal": { ...gpl, private: true, dependencies: any("gpl") },
          "node_modules/gpl": gpl,
        },
      ),
    );
    assertViolates(result, ["gpl@1.0.0"]);
  });

  it("checks the package being released when it is not private", () => {
    assertViolates(run(install(gpl)), ["released@1.0.0"]);
  });

  it("does not check packages that only a devDependency brings", () => {
    const result = run(
      install(
        { devDependencies: any("tool") },
        { "node_modules/tool": { ...gpl, dependencies: any("gpl") }, "node_modules/gpl": gpl },
      ),
    );
    assertPasses(result, { leavesOut: [] });
  });

  it("permits an additional license", () => {
    const dir = install({ dependencies: any("gpl") }, { "node_modules/gpl": gpl });
    assertPasses(run(dir, "GPL-3.0-only"), { leavesOut: [] });
  });
});

describe("how the license of a shipped package is read", () => {
  // npm refuses each of these in the package it runs in, but ignores the
  // overrides of an installed one.
  for (const [description, fields] of [
    ["conflict with its dependencies", { dependencies: { b: "^1.0.0" }, overrides: { b: "2.0.0" } }],
    ["conflict with its devDependencies", { devDependencies: { b: "^1.0.0" }, overrides: { b: "2.0.0" } }],
    ["refer to a package it does not list", { dependencies: { b: "^1.0.0" }, overrides: { b: "$absent" } }],
  ]) {
    it(`judges a package whose overrides ${description}`, () => {
      const withLicense = (license) =>
        run(install({ dependencies: any("a") }, { "node_modules/a": { ...fields, ...license }, "node_modules/b": {} }));
      assertPasses(withLicense({}), { leavesOut: [] });
      assertViolates(withLicense(gpl), ["a@1.0.0"]);
    });
  }

  const mitText = "Permission is hereby granted, free of charge, to any person obtaining a copy\n";
  const gplText = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n";
  for (const file of ["LICENSE", "README.md"]) {
    it(`infers a license that only ${file} gives`, () => {
      const withText = (content) => {
        const dir = install({ dependencies: any("a") }, { "node_modules/a": { license: undefined } });
        writeFileSync(join(dir, "node_modules/a", file), content);
        return run(dir);
      };
      assertPasses(withText(mitText), { leavesOut: [] });
      assertViolates(withText(gplText), ["a@1.0.0"]);
      assertViolates(withText("Nothing about terms.\n"), ["a@1.0.0"]);
    });
  }

  for (const [description, permitted, forbidden] of [
    ["the older licenses field", { licenses: [{ type: "MIT" }] }, { licenses: [{ type: "GPL-3.0-only" }] }],
    ["the readme field", { readme: mitText }, { readme: gplText }],
  ]) {
    it(`goes by ${description} before a LICENSE file`, () => {
      const withFields = (fields, content) => {
        const dir = install({ dependencies: any("a") }, { "node_modules/a": { license: undefined, ...fields } });
        writeFileSync(join(dir, "node_modules/a/LICENSE"), content);
        return run(dir);
      };
      assertPasses(withFields(permitted, gplText), { leavesOut: [] });
      assertViolates(withFields(forbidden, mitText), ["a@1.0.0"]);
    });
  }

  it("leaves no temporary files behind", () => {
    const temporary = mkdtempSync(join(base, "tmp-"));
    const withA = (fields) =>
      run(install({ dependencies: any("a") }, { "node_modules/a": fields }), "", { TMPDIR: temporary });
    assertPasses(withA({}), { leavesOut: [] });
    assert.deepEqual(readdirSync(temporary), []);
    assertViolates(withA(gpl), ["a@1.0.0"]);
    assert.deepEqual(readdirSync(temporary), []);
    assertUnreadable(withA({ version: undefined }), /the license of a@ could not be read/u);
    assert.deepEqual(readdirSync(temporary), []);
  });
});

describe("a tree that cannot be read with certainty", () => {
  const cases = [
    ["a missing dependency", { dependencies: any("a") }, {}, /a, which is not installed/u],
    ["a missing required peer", { peerDependencies: any("a") }, {}, /a, which is not installed/u],
    [
      "a missing required peer that is also a devDependency",
      { peerDependencies: any("a"), devDependencies: any("a") },
      {},
      /a, which is not installed/u,
    ],
    [
      "a missing dependency that is also a devDependency and an optional peer",
      { dependencies: any("a"), devDependencies: any("a"), ...optionalPeer("a") },
      {},
      /a, which is not installed/u,
    ],
    [
      "a package.json that is not valid JSON in a package that a dependency and the optional peer need",
      { dependencies: any("a"), ...optionalPeer("host") },
      {
        "node_modules/a": { dependencies: any("b") },
        "node_modules/host": { dependencies: any("b") },
        "node_modules/b": '{ "name": "b", ',
      },
      /node_modules\/b/u,
    ],
    [
      "a missing dependency of a dependency",
      { dependencies: any("a") },
      { "node_modules/a": { dependencies: any("b") } },
      /a@1\.0\.0 needs b, which is not installed/u,
    ],
    [
      "a missing required peer of a dependency",
      { dependencies: any("a") },
      { "node_modules/a": { peerDependencies: any("b") } },
      /a@1\.0\.0 needs b, which is not installed/u,
    ],
    [
      "a package.json that is not valid JSON",
      { dependencies: any("a") },
      { "node_modules/a": '{ "name": "a", ' },
      /node_modules\/a/u,
    ],
    [
      "a package.json that is not valid JSON in an optional dependency",
      { optionalDependencies: any("a") },
      { "node_modules/a": '{ "name": "a", ' },
      /node_modules\/a/u,
    ],
    [
      "an installed folder without a package.json",
      { optionalDependencies: any("a") },
      { "node_modules/a": null },
      /node_modules\/a/u,
    ],
    [
      "a shipped package without a version",
      { dependencies: any("a") },
      { "node_modules/a": { version: undefined, ...gpl } },
      /a@/u,
    ],
    [
      "optional dependencies given as a list",
      { dependencies: any("a") },
      { "node_modules/a": { optionalDependencies: ["gpl"] }, "node_modules/gpl": gpl },
      /optionalDependencies of a@1\.0\.0 is not an object/u,
    ],
    [
      "optional dependencies given as text",
      { dependencies: any("a") },
      { "node_modules/a": { optionalDependencies: "gpl" }, "node_modules/gpl": gpl },
      /optionalDependencies of a@1\.0\.0 is not an object/u,
    ],
  ];

  for (const [description, root, installed, reason] of cases) {
    it(`fails on ${description}`, () => {
      assertUnreadable(run(install(root, installed)), reason);
    });
  }

  it("fails when the package directory does not exist", () => {
    assertUnreadable(run(join(base, "no-such-package")), /no-such-package/u);
  });

  it("fails when the package directory has no package.json", () => {
    assertUnreadable(run(mkdtempSync(join(base, "empty-"))), /Could not read package\.json/u);
  });

  // The hidden package is optional, so nothing else shows that it is there.
  const asRoot = process.getuid?.() === 0 && "root can list every folder";
  for (const [description, name, hidden] of [
    ["node_modules folder", "gpl", "node_modules/a/node_modules"],
    ["scope folder", "@scope/gpl", "node_modules/a/node_modules/@scope"],
  ]) {
    it(`fails when the ${description} of a shipped package cannot be listed`, { skip: asRoot }, () => {
      const dir = install(
        { dependencies: any("a") },
        { "node_modules/a": { optionalDependencies: any(name) }, [`node_modules/a/node_modules/${name}`]: gpl },
      );
      chmodSync(join(dir, hidden), 0o000);
      try {
        assertUnreadable(run(dir), /EACCES.*node_modules\/a\/node_modules/u);
      } finally {
        chmodSync(join(dir, hidden), 0o755);
      }
    });
  }

  it("passes when a dependency field is an empty list", () => {
    const result = run(
      install({ dependencies: any("a") }, { "node_modules/a": { dependencies: [], optionalDependencies: [] } }),
    );
    assertPasses(result, { leavesOut: [] });
  });

  it("passes when an optional dependency is not installed, at any depth", () => {
    const result = run(
      install(
        { dependencies: any("a"), optionalDependencies: any("for-linux") },
        { "node_modules/a": { optionalDependencies: any("for-windows"), ...optionalPeer("absent") } },
      ),
    );
    assertPasses(result, { leavesOut: [] });
  });

  // Arborist reads the devDependencies of the released package and of
  // linked ones, and calls such a name required.
  describe("when an absent package is also a devDependency", () => {
    const withLinked = (fields) => {
      const dir = install({ dependencies: { linked: "file:linked" } }, { linked: fields, node_modules: null });
      symlinkSync("../linked", join(dir, "node_modules/linked"));
      return run(dir);
    };

    for (const [description, fields] of [
      ["an optional dependency", { optionalDependencies: any("absent") }],
      ["an optional peer", optionalPeer("absent")],
    ]) {
      it(`passes for ${description}`, () => {
        const both = { ...fields, devDependencies: any("absent") };
        assertPasses(run(install(both)), { leavesOut: [] });
        assertPasses(withLinked(both), { leavesOut: [] });
      });
    }

    it("fails for a required peer of a linked dependency", () => {
      const result = withLinked({ peerDependencies: any("absent"), devDependencies: any("absent") });
      assertUnreadable(result, /linked@1\.0\.0 needs absent, which is not installed/u);
    });
  });

  for (const [description, root] of [
    ["a devDependency", { devDependencies: any("host") }],
    ["the optional peer", optionalPeer("host")],
  ]) {
    it(`passes when only ${description} brings a package.json that is not valid JSON`, () => {
      const result = run(
        install(root, { "node_modules/host": { dependencies: any("broken") }, "node_modules/broken": '{ "name": ' }),
      );
      assert.equal(result.status, 0, result.stdout + result.stderr);
    });
  }
});

describe("check-licenses.mjs without its arguments", () => {
  it("exits with a usage error", () => {
    for (const args of [[], [base]]) {
      const result = spawnSync(process.execPath, [script, ...args], { encoding: "utf8" });
      assert.equal(result.status, 2);
      assert.match(result.stderr, /^usage: /u);
    }
  });
});

const { evaluate } = require("./release-gate.js");

let pass = 0, fail = 0;
function t(name, body, expectDecision, expectViolations) {
  const r = evaluate(body);
  const gotSet = new Set(r.violations);
  const expSet = new Set(expectViolations);
  const sameSet =
    gotSet.size === expSet.size && [...gotSet].every((v) => expSet.has(v));
  const ok = r.decision === expectDecision && sameSet;
  if (ok) {
    pass++;
  } else {
    fail++;
    console.log(`FAIL: ${name}`);
    console.log(`  got: ${JSON.stringify(r)}`);
    console.log(
      `  expected: decision=${expectDecision} violations=${JSON.stringify(
        expectViolations
      )}`
    );
  }
}

function base() {
  return {
    target: "preview",
    event: "pull_request",
    ref: "refs/heads/feature/x",
    workflow: {
      trigger: "pull_request",
      permissions: { contents: "read", packages: "write", "id-token": "none" },
      testsPassed: true,
      matrixComplete: true,
      failFast: false,
      actions: [
        { owner: "actions", name: "checkout", ref: "v4" },
        {
          owner: "acme",
          name: "deploy-action",
          ref: "08ef4a38b21013968e5d6cb7a478364bdb42dd28",
        },
      ],
    },
    image: {
      multiStage: true,
      runsAsRoot: false,
      secretMode: "none",
      criticalVulnerabilities: 0,
      digestPinned: true,
    },
  };
}

function prodBase() {
  const b = base();
  b.target = "production";
  b.event = "push";
  b.ref = "refs/heads/main";
  b.workflow.trigger = "push";
  b.workflow.environmentApproval = true;
  return b;
}

// ---- fully clean cases ----
t("clean preview PR", base(), "promote", []);
t("clean production", prodBase(), "promote", []);

// ---- EXCESS_PERMISSION ----
{
  const b = base();
  b.workflow.permissions = { contents: "read", packages: "write", "id-token": "write" };
  t("id-token write not none", b, "block", ["EXCESS_PERMISSION"]);
}
{
  const b = base();
  b.workflow.permissions = {
    contents: "read",
    packages: "write",
    "id-token": "none",
    "pull-requests": "write",
  };
  t("extra scope present", b, "block", ["EXCESS_PERMISSION"]);
}
{
  const b = base();
  b.workflow.permissions = { contents: "write", packages: "write", "id-token": "none" };
  t("contents write instead of read", b, "block", ["EXCESS_PERMISSION"]);
}
{
  const b = base();
  b.workflow.permissions = { contents: "read", "id-token": "none" };
  t("missing packages scope", b, "block", ["EXCESS_PERMISSION"]);
}

// ---- UNSAFE_PR_TRIGGER ----
{
  const b = base();
  b.workflow.trigger = "pull_request_target";
  t("pull_request_target trigger", b, "block", ["UNSAFE_PR_TRIGGER"]);
}

// ---- TESTS_INCOMPLETE ----
{
  const b = base();
  b.workflow.testsPassed = false;
  t("tests failed", b, "block", ["TESTS_INCOMPLETE"]);
}
{
  const b = base();
  b.workflow.matrixComplete = false;
  t("matrix incomplete", b, "block", ["TESTS_INCOMPLETE"]);
}
{
  const b = base();
  b.workflow.failFast = true;
  t("failFast true", b, "block", ["TESTS_INCOMPLETE"]);
}

// ---- MUTABLE_ACTION ----
{
  const b = base();
  b.workflow.actions = [{ owner: "acme", name: "setup-action", ref: "v3" }];
  t("third-party action tag not sha", b, "block", ["MUTABLE_ACTION"]);
}
{
  const b = base();
  b.workflow.actions = [
    { owner: "acme", name: "x", ref: "08EF4A38B21013968E5D6CB7A478364BDB42DD28" }, // uppercase
  ];
  t("uppercase sha rejected", b, "block", ["MUTABLE_ACTION"]);
}
{
  const b = base();
  b.workflow.actions = [{ owner: "acme", name: "x", ref: "08ef4a38b21013968e5d6cb7a478364bdb42dd2" }]; // 39 chars
  t("short sha rejected", b, "block", ["MUTABLE_ACTION"]);
}
{
  const b = base();
  b.workflow.actions = [{ owner: "actions", name: "checkout", ref: "v4" }];
  t("actions/* with tag is fine", b, "promote", []);
}

// ---- image checks ----
{
  const b = base();
  b.image.multiStage = false;
  t("single stage image", b, "block", ["SINGLE_STAGE_IMAGE"]);
}
{
  const b = base();
  b.image.runsAsRoot = true;
  t("runs as root", b, "block", ["ROOT_RUNTIME"]);
}
{
  const b = base();
  b.image.secretMode = "arg";
  t("secret via arg", b, "block", ["SECRET_IN_LAYER"]);
}
{
  const b = base();
  b.image.secretMode = "copy";
  t("secret via copy", b, "block", ["SECRET_IN_LAYER"]);
}
{
  const b = base();
  b.image.secretMode = "buildkit";
  t("secret via buildkit ok", b, "promote", []);
}
{
  const b = base();
  b.image.criticalVulnerabilities = 3;
  t("critical CVEs present", b, "block", ["CRITICAL_CVE"]);
}
{
  const b = base();
  b.image.digestPinned = false;
  t("image not digest pinned", b, "block", ["UNPINNED_IMAGE"]);
}

// ---- production-specific ----
{
  const b = prodBase();
  b.ref = "refs/heads/feature/x";
  t("production wrong ref", b, "block", ["INVALID_PRODUCTION_REF"]);
}
{
  const b = prodBase();
  b.event = "pull_request";
  b.workflow.trigger = "pull_request";
  t("production via pull_request event", b, "block", ["INVALID_PRODUCTION_REF"]);
}
{
  const b = prodBase();
  b.workflow.environmentApproval = false;
  t("production missing approval", b, "block", ["APPROVAL_REQUIRED"]);
}
{
  const b = prodBase();
  delete b.workflow.environmentApproval;
  t("production approval field absent", b, "block", ["APPROVAL_REQUIRED"]);
}
{
  const b = base();
  // preview target should NOT require production-only checks even with bad ref
  b.ref = "refs/heads/whatever";
  t("preview ignores production-only checks", b, "promote", []);
}

// ---- multi-failure combos ----
{
  const b = prodBase();
  b.workflow.permissions = { contents: "write", packages: "write", "id-token": "write" };
  b.image.runsAsRoot = true;
  b.image.digestPinned = false;
  b.ref = "refs/heads/dev";
  b.workflow.environmentApproval = false;
  t("multi-failure combo", b, "block", [
    "EXCESS_PERMISSION",
    "ROOT_RUNTIME",
    "UNPINNED_IMAGE",
    "INVALID_PRODUCTION_REF",
    "APPROVAL_REQUIRED",
  ]);
}
{
  const b = base();
  b.workflow.trigger = "pull_request_target";
  b.workflow.testsPassed = false;
  b.workflow.actions.push({ owner: "foo", name: "bar", ref: "not-a-sha" });
  b.image.secretMode = "arg";
  b.image.criticalVulnerabilities = 1;
  t("multi-failure PR combo", b, "block", [
    "UNSAFE_PR_TRIGGER",
    "TESTS_INCOMPLETE",
    "MUTABLE_ACTION",
    "SECRET_IN_LAYER",
    "CRITICAL_CVE",
  ]);
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);

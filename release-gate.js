// Core release-gate policy logic — testable in Node, portable to a Worker.

const SHA_RE = /^[0-9a-f]{40}$/;

function checkPermissions(perms) {
  if (!perms || typeof perms !== "object") return false;
  const keys = Object.keys(perms);
  if (keys.length !== 3) return false;
  return (
    perms.contents === "read" &&
    perms.packages === "write" &&
    perms["id-token"] === "none"
  );
}

function checkActions(actions) {
  if (!Array.isArray(actions)) return true; // nothing to flag if malformed/empty
  for (const a of actions) {
    if (!a || typeof a !== "object") continue;
    if (a.owner === "actions") continue; // first-party, tag is fine
    if (typeof a.ref !== "string" || !SHA_RE.test(a.ref)) {
      return false; // found an unpinned third-party action
    }
  }
  return true;
}

function evaluate(body) {
  const violations = [];

  const target = body && body.target;
  const event = body && body.event;
  const ref = body && body.ref;
  const workflow = (body && body.workflow) || {};
  const image = (body && body.image) || {};

  // Permissions
  if (!checkPermissions(workflow.permissions)) {
    violations.push("EXCESS_PERMISSION");
  }

  // PR trigger safety
  if (workflow.trigger === "pull_request_target") {
    violations.push("UNSAFE_PR_TRIGGER");
  }

  // Tests / matrix / failFast
  if (
    workflow.testsPassed !== true ||
    workflow.matrixComplete !== true ||
    workflow.failFast !== false
  ) {
    violations.push("TESTS_INCOMPLETE");
  }

  // Action pinning
  if (!checkActions(workflow.actions)) {
    violations.push("MUTABLE_ACTION");
  }

  // Image checks
  if (image.multiStage !== true) {
    violations.push("SINGLE_STAGE_IMAGE");
  }
  if (image.runsAsRoot !== false) {
    violations.push("ROOT_RUNTIME");
  }
  if (image.secretMode !== "none" && image.secretMode !== "buildkit") {
    violations.push("SECRET_IN_LAYER");
  }
  if (
    typeof image.criticalVulnerabilities !== "number" ||
    image.criticalVulnerabilities > 0
  ) {
    violations.push("CRITICAL_CVE");
  }
  if (image.digestPinned !== true) {
    violations.push("UNPINNED_IMAGE");
  }

  // Production-only checks
  if (target === "production") {
    if (!(event === "push" && ref === "refs/heads/main")) {
      violations.push("INVALID_PRODUCTION_REF");
    }
    if (workflow.environmentApproval !== true) {
      violations.push("APPROVAL_REQUIRED");
    }
  }

  return {
    decision: violations.length === 0 ? "promote" : "block",
    violations,
  };
}

module.exports = { evaluate };

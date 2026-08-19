# CI/CD Container Release Gate

Deterministic policy service for `POST /release-gate`. See `release-gate.js`
for the policy logic (shared between the deployed Cloudflare Worker and this
repo's CI tests) and `test-release-gate.js` for the test suite that the
`TDS GA7 Release Gate` workflow runs on every push to `main`.

Live service: deployed separately as a Cloudflare Worker, exposing
`POST /release-gate` with the same logic as `release-gate.js`.

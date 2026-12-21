# UpgradeBrief

Use Node.js 24 (`.nvmrc`) and install dependencies with `npm ci`. See [README.md](README.md) for local development and deployment.

- For app or Worker changes, run the relevant tests with `npm test -- --run`, then run `npm run lint` and `npm run build`.
- For catalog data, source adapters, upgrade routes, or refresh and repair workflows, start with the [catalog source-review runbook](docs/catalogue-source-review.md). Run `npm run verify:catalog-repair` from the repository root. The runbook covers source review, live refresh, and publication verification when required.
- Keep catalog changes grounded in official sources. Preserve product boundaries and update reviewed baselines, fingerprints, and regression fixtures together when the runbook calls for it. Retain the prior validated product data when new evidence fails review. See the [refresh isolation design](docs/catalog-refresh-isolation-design.md) for shared dependencies and publication behavior.
- Record source evidence, relevant checks, and unresolved limitations in public issues, PRs, or [catalog repair notes](docs/catalog-repairs/). Keep operator handoffs, environment-specific tooling, and internal attribution in private storage.

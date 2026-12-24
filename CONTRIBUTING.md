# Contributing to Canary

Use Node.js 24 or later. Start from a clean checkout. The runtime and tests have no npm dependencies.

```sh
npm test
npm run quickstart
node --check public/app.js
```

The quickstart is an isolated end-to-end run with synthetic data. For dashboard work, run `npm run demo` and sign in at [127.0.0.1:3000](http://127.0.0.1:3000) on the machine running Canary.

## Find the right place

| Change | Code and guidance |
| --- | --- |
| Admission, validation, or incident behavior | [`src/safety.js`](src/safety.js), [responsible scaling](docs/responsible-scaling.md) |
| HTTP service and integration client | [`src/server.js`](src/server.js), [`packages/sdk/src/client.js`](packages/sdk/src/client.js), [API contracts](docs/integration.md) |
| Agent SDKs and framework adapters | [`packages/sdk/`](packages/sdk/README.md), [`python/`](python/README.md), [SDK guide](docs/sdk.md) |
| Operator interface | [`public/`](public/) and [operations](docs/operations.md) |
| Evidence, recovery, or release packaging | [`scripts/`](scripts/) and [deployment options](docs/packaging.md) |
| Regression coverage | [`test/`](test/) and [`examples/`](examples/) |

Use the GitHub forms for bugs and feature requests. Include a minimal synthetic reproduction or a measurable acceptance case. For changes that affect execution, cover approval, expiry, replay, and scope mismatch where relevant. For changes to persisted data or API contracts, explain how existing installations and callers upgrade.

Update the [architecture](docs/architecture.md) when trust boundaries or component responsibilities change, the [integration guide](docs/integration.md) when an API changes, and the [changelog](CHANGELOG.md) for user-facing changes. Before a release, build from the exact committed revision using the [release procedure](docs/packaging.md#reproduce-a-release).

## Lint and coverage

CI runs these checks. The lint tools are pinned in [`tools/lint/`](tools/lint/), apart from the service:

```sh
npm --prefix tools/lint ci && npm run lint
npm run test:coverage
pip install -r tools/lint/requirements.txt
ruff check --config tools/lint/ruff.toml python
zizmor --offline .github
```

`npm run test:coverage` fails when coverage of `src/` drops below 91% of lines, 85% of branches or 90% of functions. Raise the floor as coverage grows. Pin every GitHub Action to a full commit with its version in a comment. Dependabot proposes updates each week.

## Report a vulnerability

Report suspected vulnerabilities through the [security policy](SECURITY.md).

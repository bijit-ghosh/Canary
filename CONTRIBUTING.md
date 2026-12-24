# Contributing to Canary

Use Node.js 24 or later. Start from a clean checkout. The runtime and tests have no npm dependencies.

```sh
npm test
npm run quickstart
node --check public/app.js
```

The quickstart is an isolated end-to-end run with synthetic data. For dashboard work, run `npm run demo` and sign in at [127.0.0.1:3000](http://127.0.0.1:3000) on the machine running Canary. Then run the browser and accessibility tests, which keep their two development dependencies in [`browser/`](browser/) so the service has none:

```sh
npm --prefix browser ci
npx --prefix browser playwright install chromium
npm run test:browser
```

The dashboard is one page with a view for each entry in its navigation. The **Urgent** view lists what the signed-in role can act on now; add new kinds of work to `workItems` in [`public/app.js`](public/app.js).

## Find the right place

| Change | Code and guidance |
| --- | --- |
| Admission, validation, or incident behavior | [`src/safety.js`](src/safety.js), [responsible scaling](docs/responsible-scaling.md) |
| HTTP service and integration client | [`src/server.js`](src/server.js), [`packages/sdk/src/client.js`](packages/sdk/src/client.js), [API contracts](docs/integration.md) |
| Agent SDKs and framework adapters | [`packages/sdk/`](packages/sdk/README.md), [`python/`](python/README.md), [SDK guide](docs/sdk.md) |
| Operator interface | [`public/`](public/) and [operations](docs/operations.md) |
| Evidence, recovery, or release packaging | [`scripts/`](scripts/) and [deployment options](docs/packaging.md) |
| Regression coverage | [`test/`](test/), [`browser/`](browser/) and [`examples/`](examples/) |

Use the GitHub forms for bugs and feature requests. Include a minimal synthetic reproduction or a measurable acceptance case. For changes that affect execution, cover approval, expiry, replay, and scope mismatch where relevant. For changes to persisted data or API contracts, explain how existing installations and callers upgrade.

Update the [architecture](docs/architecture.md) when trust boundaries or component responsibilities change, the [integration guide](docs/integration.md) when an API changes, and the [changelog](CHANGELOG.md) for user-facing changes. Before a release, build from the exact committed revision using the [release procedure](docs/packaging.md#reproduce-a-release).

Report suspected vulnerabilities through the [security policy](SECURITY.md).

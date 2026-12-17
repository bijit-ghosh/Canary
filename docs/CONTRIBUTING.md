# Contributing

Use Node.js 24 or later, and work from a clean checkout. No dependency installation is required for the repository’s runtime or tests.

```sh
npm test
npm run quickstart
npm pack --dry-run
```

The quickstart uses synthetic data and an isolated in-memory database. For live integration changes, include evidence that the adapter rejects missing, expired, replayed, and mismatched authorization. For control or storage changes, document how existing data and callers are handled.

Update the [architecture](architecture.md) for a changed component or trust boundary, the [integration guide](integration.md) for public API changes, and the [release notes](../releases/v0.1.0/README.md) or a new versioned note for a release. Keep planned work in the [roadmap](../ROADMAP.md).

Report security issues through the [security policy](../SECURITY.md).

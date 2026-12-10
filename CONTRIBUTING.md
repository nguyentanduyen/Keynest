# Contributing to Keynest

Thanks for helping. Bug reports, documentation fixes, new service templates and translations are all welcome.

> Security problems: do not open an issue. Follow [the security policy](.github/SECURITY.md).

## Before you start

- For anything bigger than a small fix, open an issue first so we can agree on the approach.
- Keynest guards credentials. Changes to the proxy, the MCP gateway, authentication or crypto get a careful review and need tests.

## Set up

You need Node.js 22.13 or newer and git (the git proxy tests run the real git client).

```bash
npm install
npm test               # unit and integration tests
npm run typecheck
npm run dev:server     # admin :8443, proxy :9443
npm run dev:web        # UI on http://localhost:5173

npm run build && npm run test:e2e -w web   # Playwright end-to-end tests (uses installed Chrome)
```

See the [README](README.md#development) for details.

## Pull requests

- Keep each pull request to one change, with a clear description of what and why.
- Add or update tests: `server/test/` (Vitest) for server behaviour, `web/e2e/` (Playwright) for UI flows.
- `npm run typecheck`, `npm test` and `npm run build` must pass. CI also runs the E2E tests and a Docker smoke test.
- UI text goes through i18n: add every new key to both `web/src/i18n/locales/en.ts` and `vi.ts`.
- Update the README (`README.md` and `README.vi.md`) and `docs/` when behaviour or configuration changes.
- Never commit real tokens, keys or databases, not even in tests. Use obviously fake values.

## Adding a service template

Templates live in `server/src/templates.ts`. A good template:

- uses the narrowest auth that works for the service;
- opens the API but denies endpoints that mint credentials (tokens, keys, OAuth apps, webhooks, member invites);
- sets a harmless read-only test path;
- comes with tests for its allow and deny rules (`server/test/unit.test.ts`).

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).

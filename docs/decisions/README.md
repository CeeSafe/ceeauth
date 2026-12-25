# ceeauth's design decisions

A change to a public API, or to what its documented behaviour means, is written here first: its context, the decision,
the alternatives, the consequences, how it is tested, and the questions the owner settles.

| # | Decision | Status |
|---|---|---|
| [0001](0001-foundations.md) | What ceeauth is, its packages and phases, the storage interface, and Argon2id | Accepted 2026-12-24; phase 0 built (§7) |
| [0002](0002-organizations.md) | Organisations, their members and roles, and invitations | Accepted 2026-12-24; built (§7) |
| [0003](0003-login-flows.md) | Signing up, logging in, sessions, resetting a password and changing an address | Accepted 2026-12-24; built (§7) |
| [0004](0004-http-and-stores.md) | Cookies, middleware and routes for httpserver; stores on SQLite and PostgreSQL | Accepted 2026-12-24; built (§7) |
| [0005](0005-second-factor.md) | Codes from an authenticator app, and recovery codes | Accepted 2026-12-24; built (§7) |
| [0006](0006-passkeys.md) | Passkeys, and a switch that makes the password no longer enough | Accepted 2026-12-24; built (§7) |
| [0007](0007-other-providers.md) | Logging in with Google, Microsoft and others (OpenID Connect) | Accepted 2026-12-25; being built |

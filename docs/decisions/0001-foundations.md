# ceeauth ADR 0001 — Foundations

- Status: accepted by the owner 2026-12-24, with the answers in §6. Phase 0 is built (§7).
- Scope: every package of ceeauth.

## 1 Context

httpserver's `auth` package signs and checks tokens and cookies. It has no accounts, password login, revocable
sessions, password reset or second factor. An application that needs them writes them itself, and these are the parts
where mistakes are easy to make and hard to notice. ceeauth is to be that library. What it defends against is in
[the threat model](../threat-model.md).

## 2 Decision

### 2.1 Packages

A build takes one source for each package, and an application should not compile what it does not use, so there are
several small packages. The core depends on the standard library only.

| Package | What it has | Phase |
|---|---|---|
| `ceeauth` | types, `AuthStore`, `MemoryStore`, throttle arithmetic; later the login, session, reset and verification flows | 0, 1 |
| `ceeauth_conformance` | the rules of `AuthStore` as checks that any store can be put through | 0 |
| `ceeauth_password` | Argon2id; later PHC strings, verification and upgrades of old hashes | 0, 1 |
| `ceeauth_http` | cookies, CSRF and middleware for httpserver | 2 |
| `ceeauth_sqlite`, `ceeauth_postgres` | stores | 2 |
| `ceeauth_mfa`, `ceeauth_passkey` | TOTP and recovery codes; WebAuthn | 3, 4 |
| `ceeauth_oidc` | login with other providers. `ceeauth_jwt`, for tokens for APIs, was dropped (0007 §2.10) | 5 |

SAML, LDAP, SCIM and being an identity provider are out of scope until somebody needs them.

### 2.2 Rules for the whole library

1. **Sessions are kept on the server.** The cookie has a random 32-byte token and the store has its SHA-256. A session
   has an idle limit and an absolute one, gets a new token at login, and can be listed and ended one by one.
2. **One storage interface, whose methods are each one transaction.** No security decision rests on two calls.
3. **Passwords are hashed off the event loop,** through `Async.blocking`, with a limit on how many at once: each takes
   about 19 MiB, which httpserver's memory budget for a request does not see.
4. **Throttling is by account and by address, and slows down.** It never locks an account, which would let anyone lock
   out anyone.
5. **Whether an address has an account is not told,** in words or by how long the answer takes.
6. **Accounts are never joined by an address that is not verified.**
7. **Sensitive actions ask for a recent login** (`Session.authenticatedAt`).
8. ~~CSRF tokens belong to a session.~~ Replaced by decision 0004 §2.4: cross-site requests are refused by where they
   come from.

### 2.3 The storage interface

`AuthStore` in `src/store.cee` is the definition. The points that shaped it:

- **The epoch.** `User.epoch` goes up when the password changes or the account is disabled. A login reads it with the
  password's hash, and `createSession` refuses an epoch that is no longer the user's. Without it, a login with the old
  password that is still hashing while the password changes would open a session after all the others were ended.
- **A token is used up by the method that acts on it.** `resetPassword` and `verifyEmail` find the token, use it and
  make the change in one transaction. `tokenOwner` only looks, so that a wrong token is refused before a hash is paid
  for.
- **A reset token is only stored for the user's present address,** and changing the address ends those there are.
  Either rule alone leaves an order of events in which the old mailbox takes the account.
- **Outcomes are results, not errors.** `StoreError` is for a store that failed. An address that is taken or a token
  that was used is an ordinary answer, which the caller cannot overlook as "some error".
- **The caller gives the time,** in Unix milliseconds, so tests choose it. A database store must use the time it is
  given and not its own clock.
- **Throttles are one number a key** (GCRA). `Throttle.take` has the arithmetic, for every store to share.
- **The audit log gates nothing.** A login does not fail because its event could not be written.

### 2.4 Argon2id

`Argon2id.derive` is RFC 9106, version 1.3, written in CeeSafe. The default cost is 19 MiB, two passes and one lane.
Lanes are filled one after the other on the calling thread. The memory is wiped before it is freed.

## 3 Alternatives

- **Signed tokens (JWT) as sessions:** they cannot be ended before they expire without a table of ended ones, which is
  a session table again. They remain for APIs, in phase 5.
- **A small store with `get`, `put` and `compareAndSwap`:** easier to implement, but each flow would build its own
  transactions from them, and a mistake there is a hole. Here a mistake is in one method that a shared suite checks.
- **bcrypt from CeeSafeLibs:** the fallback had Argon2id been too slow. It was not (§7). bcrypt uses little memory and
  reads only the first 72 bytes of a password.
- **PBKDF2 from the standard library:** at the 600 000 rounds that are advised it takes nearly seven times as long as
  Argon2id here, and uses no memory to speak of, which favours an attacker's hardware.
- **The reference C code of Argon2:** about twice as fast, but it is C code in a memory-safe library.

## 4 Consequences

- A store has 24 methods. That is work for whoever writes one; the conformance suite tells them when it is right.
- The interface may gain methods until 1.0, which breaks stores written elsewhere.
- ceeauth has an implementation of Argon2id to look after. **It has not been reviewed by anyone outside,** and nor has
  the rest.

## 5 Testing

- `ceeauth_conformance` has 17 rules, each checked on an empty store. The last has eight callers at once at each method
  that only one may win, and logins racing a change of password.
- `tools/mutate.py` checks the suite: it breaks `MemoryStore` in one way at a time and expects a failure.
- The suite is run with every allocation failing in turn and with every wait cancelled in turn.
- Argon2id is compared with RFC 9106's vector and with nine hashes made by `argon2-cffi`, chosen for the edges of its
  block and lane arithmetic and for lengths around BLAKE2b's block.

## 6 Questions for the owner

Answered on 2026-12-24.

1. Who is it for first? **Applications on httpserver.**
2. Organisations or tenants? **Yes.** Phase 0 was built without them; decision 0002 adds them before phase 1.
3. Licence? **GPL-2.0-only,** as httpserver.

## 7 As built

Phase 0, 2026-12-24, with ceesafec 0.95.121.

**Tests.** All pass on Windows 11 and on Ubuntu (WSL). The sweeps of the conformance suite, run on Windows, found
nothing. `tools/mutate.py` has 50 mutations, three of which make a method look in one transaction and act in
another; the suite catches every one, by the rule that it breaks.

**The time of one hash** on an Intel Core i7-8700B under Windows, compiled with Visual Studio's `cl`; medians of 15
(`tools/argon2_bench`):

| Hash | ceeauth or CeeSafe | Reference C code (`argon2-cffi`) |
|---|---|---|
| Argon2id, 19 MiB, 2 passes (the default) | 57 ms | 29 ms |
| Argon2id, 46 MiB, 1 pass | 85 ms | 55 ms |
| Argon2id, 64 MiB, 3 passes | 317 ms | 146 ms |
| PBKDF2-HMAC-SHA256, 600 000 rounds | 384 ms | |
| bcrypt, cost 10 | 49 ms | |
| bcrypt, cost 12 | 201 ms | |

So Argon2id is fast enough and the fallback is not needed. At the default cost one core makes about 17 hashes a
second: that is the most logins it can check, and why §2.2's third and fourth rules matter. Its speed on a Linux
server has not been measured.

**Found while building.** The first draft let a reset token be stored for an address that the user had just left
(§2.3, third point). `putToken` refuses it now, and the suite checks that.

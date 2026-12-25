# ceeauth ADR 0004 — HTTP, and stores that keep things

- Status: accepted by the owner 2026-12-24, with the first answer to each question in §6. Built, as §7 says.
- Scope: phase 2 of decision 0001: `ceeauth_http`, `ceeauth_sqlite`, `ceeauth_postgres`.

## 1 Context

The login flows are built (0003), but nothing connects them to httpserver, and the only store forgets everything when
the process ends. Phase 2 is what an application needs before it can use ceeauth at all.

§5 says what was tried before writing this. Four things found there shape the design:

- httpserver cannot tell whether a connection came over TLS (its finding S8).
- httpserver's `Context` carries bytes from a middleware to a handler, not values of a type.
- `transaction` of CeeSafe's `sqlite` starts with a plain `BEGIN`. When eight callers wanted one token, that failed in
  every one of 200 rounds. `BEGIN IMMEDIATE` failed in none.
- `postgres` connects with `sslmode=prefer` unless told otherwise, which does not check the server's certificate.

## 2 Decision

### 2.1 Order

1. `ceeauth_http` and `ceeauth_sqlite`, with an example application that has pages for every flow.
2. `ceeauth_postgres`.

SQLite is first because it needs no server: the example runs with nothing installed, and every test runs everywhere.

### 2.2 The site's own origin is configured

`AuthSite.create(auth, "https://app.example.org")` is given the origin that users see. Nothing security depends on is
read from the `Host` header, which the client writes. From the origin follow:

- **The cookie.** For `https`, it is `__Host-session` with `Secure`, `HttpOnly`, `Path=/` and `SameSite=Lax`. The prefix
  makes browsers refuse one that a subdomain or plain HTTP tries to set. `Lax` and not `Strict`, or a user who follows a
  link from a mail would arrive logged out. `Max-Age` is what is left of the session's absolute limit.
- **Development.** `http` is accepted for `localhost`, `127.0.0.1` and `[::1]` only, with a cookie named `session` and
  without `Secure`. Any other `http` origin is an error when the program starts.
- **Links in mails.** `site.link(path, token)` puts the token after a `#`, so it is in no server's log and no `Referer`.
  The page it opens reads it and sends it by `POST`. Opening a link changes nothing, since mail scanners open them too.

### 2.3 Middleware

| Middleware | Lets through | Answers otherwise |
|---|---|---|
| `LoadSession` | everybody; notes who it is, if anybody | |
| `RequireLogin` | a live session | 401 |
| `RequireRecent` | a session that logged in within the last 15 minutes | 401, or 403 with the code `login-again` |
| `RequireRole(parameter, role)` | a member, with at least this role, of the organisation that the route names | 404 to those who are not a member, 403 to those whose role is too low |

- A handler asks `SignedIn.of(ctx)` for the user, the session and whether the login is recent. It is null, and never
  a made-up user, when no middleware ran.
- **When the store fails, the answer is 503.** No failure lets a request through or counts as logged out.
- Every answer behind them has `Cache-Control: no-store`. httpserver's `OutputCache` must not hold what depends on who
  asks, and its documentation says so; ceeauth cannot check that.
- **Sessions are read from the store on each request, and not cached.** A cache would keep an ended session alive. It
  costs about 0.07 ms with SQLite (§5).

### 2.4 Cross-site requests: by origin, without tokens

This replaces rule 8 of decision 0001, "CSRF tokens belong to a session". For every request but `GET`, `HEAD` and
`OPTIONS`, **and for a `GET` that opens a WebSocket**, in this order:

1. With `Sec-Fetch-Site`: `same-origin` and `none` pass. `same-site`, which is what a sibling subdomain is, and
   `cross-site` are answered 403.
2. Without it, with `Origin`: it must be the configured origin, scheme and port included.
3. With neither: it passes only without a session cookie. It is not a browser, or a very old one.

The check is inside the middleware above and the routes below, not one more middleware that can be left out. It also
covers logging in, where there is no session yet that a token could belong to.

Browsers have all sent `Sec-Fetch-Site` since March 2023. OWASP accepts this method for modern browsers if there is a
fallback to `Origin`, and Go's standard library has had it since 1.25. Rule 3 is stricter than Go's, which lets such a
request through. OWASP's general advice is still tokens, so this is question 2.

### 2.5 Routes

`AuthRoutes.mount(app, "/auth", site)` adds every flow as JSON. They exist because turning a result into an answer is
where a careful flow can still give away who has an account.

| Route | Answers when it worked |
|---|---|
| `POST /sign-up`, `/password-reset`, `/change-email/link` (decision 0005 §2.5), `/change-email` | 202, the same whether there is an account or not |
| `POST /password/check` | 200, whether a link is still good |
| `POST /password`, `/login`, `/confirm-login`, `/change-password` | 200 and a new cookie |
| `POST /confirm-email`, `/logout` | 204 |
| `GET /session`, `/sessions` | 200 |
| `DELETE /sessions/{id}`, `/sessions` | 204; the second ends all the others |

- What went wrong is an `application/problem+json` with a `code` that a program can compare, such as `too-short`. A
  refused login is 401 with one text for every reason. Too many tries is 429 with `Retry-After`. `Busy` and
  `Unavailable` are 503.
- A body must be `application/json` and at most 8 KiB. No token is ever in a reply's body.
- Organisations have no routes yet: inviting has no flow (0003 §4).

### 2.6 The client's address

`Client.address`, which throttles go by, is an IPv4 address, or the first 64 bits of an IPv6 one. Behind a proxy it is
the last address of `X-Forwarded-For`, only when the application asks for it and only on a connection from the same
machine. httpserver's `RateLimit.behindProxy` has this rule already, but private. **It should be made public there,** so
that both always agree; that is a small change to httpserver.

### 2.7 What both stores share

- The tables are in the application's own database, named `ceeauth_…`: users, sessions, tokens, organizations, members,
  invitations, throttles and events, and one row with the schema's version. Ids and digests are bytes; times are Unix
  milliseconds.
- What must be unique is a constraint of the database as well as a check of the method, and what a method deletes is
  written out, not left to cascades.
- **`migrate()` is called by the application, never by `open`.** `open` refuses a schema that is older or newer than the
  one it knows, so a program that is half rolled out cannot damage it.
- What is read and is nothing this library writes is `StoreError.Corrupt`.
- **One method more:** `purgeEvents(before)`. The audit log has network addresses in it, and nothing removes them now.
  The application says how long they are kept; `purge` leaves them alone.

### 2.8 SQLite

- **A method runs whole, in `BEGIN IMMEDIATE`, in one `Async.blocking`.** It takes the write lock before it reads, so
  what it decides by cannot change under it. A cancelled task does not stop a transaction that has begun.
- `session` and the other methods that only read take no write lock.
- **`journal_mode=WAL` and `synchronous=FULL`.** With `NORMAL`, a power cut can undo the last commits, and a session
  that had been ended would be alive again.
- Several worker processes on one machine can share the file. Several machines cannot: that is what PostgreSQL is for.

### 2.9 PostgreSQL

- **A method that reads and then writes is a `SERIALIZABLE` transaction,** run again when the server refuses it
  (`40001`, `40P01`), five times at most, then `Unavailable`. The rule "as if one after the other" is then the
  server's to keep, and not ours to prove for each pair of methods.
- `session`, `touchSession`, `takeTry` and `record` are single statements at the default level. A throttle's row is the
  one that an attack makes many callers want at once, where refusing and trying again would do the attacker's work.
- A cancelled method leaves its connection unusable; the pool drops it, and the server rolls back. When that happens
  during `COMMIT`, nobody knows which it was. `StoreError.Unavailable` already says so.
- **`create` refuses a connection to another machine that does not check the server's certificate**
  (`sslmode=verify-full`), unless the application says in so many words that it wants that.

## 3 Alternatives

- **CSRF tokens derived from the session's token.** They work in every browser. Every form and every script has to send
  them, a login has no session to derive one from, and one route that is forgotten is a hole.
- **Row locks in PostgreSQL** (`SELECT … FOR UPDATE`): fewer retries, but each method then has to lock the right rows in
  the right order. A foreign key's own lock, for one, does not stop a password from changing while a login opens a
  session.
- **Middleware without routes:** less to look after, but every application writes the same answers, and each of
  them can give away who has an account.
- **One package for all SQL databases:** they differ in just what matters here, which is how a transaction is kept
  whole.
- **The session in a signed cookie,** as `httpserver_auth` has it: it cannot be ended (0001 §3).

## 4 Consequences

- **SQLite writes go one at a time.** A write takes about 1 ms, and eight at the very same moment took about 110 ms
  together, since those that wait sleep in between. Logins write a few rows each. That is plenty for one machine; it is
  not for a site under a heavy attack.
- CeeSafe's `sqlite` is a young engine. Its users table would hold accounts, so the example's file is also checked with
  the original `sqlite3` in the tests.
- **A backup that is restored brings back what had ended since:** sessions, reset links, old passwords. The guide has to
  say: after a restore, end every session and token.
- A WebSocket that is open stays open when its session ends. The application has to look again, or close it.
- `app.timeout` has to leave room for a hash that waits its turn: 10 seconds or more for these routes.
- **An application cannot use `ceeauth_postgres` and `httpserver_auth` together yet.** They ask for different revisions
  of `sha256`, `encoding` and `ceetls`, and a build takes one of each (N0326, tried). One of the two has to move to the
  other's revisions first. With `ceeauth_sqlite` there is no such conflict.
- A form without a script cannot use the routes or the links after `#`. It can call the flows itself.

## 5 Testing

**Tried for this decision,** with ceesafec 0.95.121 on Windows 11, in programs that were thrown away:

| Tried | Result |
|---|---|
| Eight callers use one token, 200 rounds, `BEGIN IMMEDIATE` | exactly one got it, in every round |
| The same with a plain `BEGIN` | a caller failed, or not exactly one got it, in every round |
| Reading one of 10 000 sessions from async code, SQLite | about 70 µs |
| One durable write, SQLite, on this machine's disk | about 1 ms |
| `RequireLogin` against httpserver's `Middleware` | type-checks |
| ceeauth, httpserver, `sqlite` and `postgres` in one program | resolves and type-checks |

Nothing was run against a PostgreSQL server, on Linux, or with more than one process.

**To be built with it:**

- Both stores pass `ceeauth_conformance`, also with allocations failing and waits cancelled, and `tools/mutate.py`
  breaks each of them.
- The races again with several processes, and a process that is killed while it writes, over and over: what is there
  afterwards is whole.
- PostgreSQL's tests run in Docker. Without a server they are reported as not run, not as passed.
- Every row of the tables in §2.3 to §2.5 is a test, among them that the answers for an address with and without an
  account are the same bytes.
- The cookie and the cross-site rules are also tried in a real browser, from another site and from a sibling subdomain.

## 6 Questions for the owner

The first answer to each is what §2 describes. The owner accepted all four on 2026-12-24.

1. SQLite first and then PostgreSQL, or another order, or SQL Server as well? CeeSafe has a client for it (`sqlclient`).
2. Cross-site requests refused by origin (§2.4), which changes rule 8 of decision 0001, or by tokens as it says now?
3. Ready JSON routes (§2.5), or middleware only?
4. May httpserver get the small change of §2.6?

## 7 As built

All of it is there: `ceeauth_sqlite`, `ceeauth_postgres`, `ceeauth_http`, the example and `purgeEvents`.

**What is not as §2 has it:**

- **SQLite's writers of one process wait in line** for one connection (an `AsyncMutex`), and only those of other
  processes meet SQLite's own lock, where they sleep and try again. That answers the first consequence of §4 for a
  single process. A store gives up after 5 seconds of another process's writing, with `Unavailable`.
- **`migrate` waits by itself for others who turn on a new file's log.** The engine waited for a lock everywhere but there:
  when six programs started together on a new file, one of them was at times told "database is locked" at once, in one
  round of 40 to 300 on Linux. Twenty rounds on Windows had not shown it. `store_race.py` now does 300. The engine is
  mended ([sqlite #5](https://github.com/CeeSafe/sqlite/pull/5)): the log was on and it said that it was not. We
  still wait here, for whoever builds with an older one.
- **The engine reads `STRICT` and does not keep to it**: it puts text in an `INTEGER` column. So every column also has a
  `CHECK` of its type. The original SQLite would refuse such a value by itself.
- **PostgreSQL's transactions are tried ten times and not five, and read by the indexes** (`enable_seqscan = off` for
  that transaction). In a small table the server prefers to read all of it, and whoever has read a whole table is in the
  way of everybody who writes to it. Six processes with eight tasks each, one operation in four a new password, 200
  people, 4 seconds:

  | Reads | Tries | Went through | Given up on |
  |---|---|---|---|
  | as the server likes | 1 | 2247 | 3060 |
  | | 5 | 1469 | 14 |
  | | 10 | 2654 | 1 |
  | by the indexes | 1 | 2734 | 1497 |
  | | 5 | 3050 | 2 |
  | | 10 | 4824 | 0 |

  Other programs were busy on the machine at the time, so the numbers that went through say little. Ten tries are no
  promise: a longer run gave up on 1 of 8300. That is a load to provoke it. Whoever gets `Unavailable` there finds nothing
  changed, and can try again.
- **`takeTry` is two statements in PostgreSQL:** it reads, and writes only if nobody wrote in between. `Throttle` keeps
  the arithmetic to itself that way, and a try that is refused, as nearly all of an attack's are, writes nothing. It starts
  again no more often than there are tries to take.
- Whether to trust the network is `Trust`, which `PostgresStore.migrate` and `open` both ask for. `localhost`,
  `127.0.0.1` and `::1` need no certificate.
- Ids are `uuid`s in PostgreSQL, so that the application's tables can refer to them, and a database that is not in UTF-8 is
  refused. It cannot keep a U+0000, which ceeauth's own texts never have: an organisation's name with one is `Corrupt`.
- A question that finds its connection gone is asked again on another, and so is a transaction that was not being
  committed. A change of one statement is not, since it may have been done: after a restart of the database some of
  those are `Unavailable`.
- `AuthSite.link` takes the origin and needs no site, because a `Mailer` is made before there is one.
- `/confirm-login` and `/change-password` answer a wrong password with 403 and not 401: the user is logged in, and a page
  that takes 401 for the end of the session would be wrong.
- `/login` and `/password` end the session that the browser had before, which nobody could use or end any more.
- A cookie that opens nothing is left as it is with the 401. Taking it away could hit the new one that another answer,
  on its way at the same time, has just set.
- `Membership.of(ctx)` gives a handler behind `RequireRole` the organisation and the role.
- `Id` got a text form, `text` and `parse`, with one spelling for each id.

**Tested:**

| What | How |
|---|---|
| Both rules of §2.7 that a database can get wrong | two rules more in `ceeauth_conformance`, 26 in all |
| `SqliteStore` | the suite, one task and four threads; the tables' own checks; older, newer and half-made schemas; a writer that does not finish; two stores on one file; a method that fails halfway; an application's table that refers to a user; one test with every allocation failing in turn (200 of them) and every wait cancelled |
| `PostgresStore` | the suite, one task and four threads, also in a database that puts text in another order and has other settings turned round; the tables' own checks; older, newer and half-made schemas; a user who may only change rows; a row that is locked; connections that the server ends; 64 people at once; the same sweeps (200 and 121) |
| Several processes | `tools/store_race.py`, for each store: six processes, 200 rounds, one winner of each address, session and token; 100 writers killed; the files then read by the original SQLite, the tables by `psql` |
| `ceeauth_http` | every row of the tables in §2.3 to §2.5, over a mock connection |
| A real browser | `tools/browser.mjs`: Chrome without a window goes through every flow of the example over HTTPS, and pages of a sibling subdomain and of another site try forms, scripts, WebSockets and setting the cookie |
| The tests | `tools/mutate.py` breaks each of these too |

httpserver builds on Linux and macOS only, so `ceeauth_http` and the example were tested on Ubuntu; `ceeauth_sqlite` and
`ceeauth_postgres` on Ubuntu and Windows, but `store_race.py` and the sweeps on Windows only. The server was PostgreSQL
18.7. **Not tested:** another version of PostgreSQL; TLS to it; a pooler such as PgBouncer; `ceeauth_postgres` under
`ceeauth_http`; macOS; browsers other than Chrome; a power cut.

`ClientAddress` (§2.6) came into httpserver with its pull request 7.

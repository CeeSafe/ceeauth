# ceeauth

Accounts, logins and sessions for [CeeSafe](https://ceesafe.github.io/CeeSafe/) applications.

**Not ready to protect anything.** The login flows, stores on SQLite and PostgreSQL, and the HTTP part are there; a
second factor and passkeys are not. Nobody outside has reviewed it.

| Package | What it has now |
|---|---|
| `ceeauth` (this directory) | `Auth`: signing up, logging in, sessions, resetting a password, changing an address; `User`, `Session`, `OneTimeToken`, `Event`; `Organization`, `Member`, `Invitation`; the storage interface `AuthStore`; `MemoryStore`, for tests and development |
| [`conformance`](conformance) | the rules of `AuthStore` as checks for any store |
| [`sqlite`](sqlite) | `SqliteStore`, which keeps it all in an SQLite file |
| [`postgres`](postgres) | `PostgresStore`, which keeps it in a PostgreSQL database |
| [`http`](http) | for [httpserver](https://github.com/CeeSafe/httpserver): the cookie, middleware (`RequireLogin`, `RequireRecent`, `RequireRole`), and every flow as a JSON route |
| [`example`](example) | an application with a page for every flow |
| [`password`](password) | `Argon2Passwords`, the password hash for `Auth`; Argon2id (RFC 9106) |
| [`tools`](tools) | `argon2_bench` times password hashing; `mutate.py` checks the tests; `store_race.py` runs a store in several processes, and kills them; `postgres.py` starts a PostgreSQL in Docker for the tests; `browser.mjs` checks the example in Chrome |

- [Threat model](docs/threat-model.md): what is defended, and what is not yet
- [Decisions](docs/decisions/README.md): the plan, and why it is so

## Logging in

```ceesafe
let auth = Auth.create(store, passwords, mailer, AuthSettings.defaults())!;

let _ = await auth.signUp(email, borrow client);                  // mails a link with a token
let _ = await auth.choosePassword(token, password, borrow client); // logs in too

match (await auth.login(email, password, borrow client)) {
    Ok(LoginResult.Done(login)) => { /* set the cookie to login.token */ }
    Ok(LoginResult.Refused) => { /* the address or the password is wrong */ }
    Ok(LoginResult.Wait(ms)) => { /* too many tries */ }
    Err(e) => { /* the server's fault: 503 */ }
}

let session = await auth.session(cookie);                         // on every request
```

`password/tests/hasher.cee` has it whole (`aWholeLogin`). An application writes a `Mailer`, whose `send` should only
queue the mail.

## In an httpserver application

On Linux or macOS, `cd example && ceesafec build && out/example accounts.db`, and open http://localhost:8080. It writes
its mails on the terminal. `example/src/main.cee` has everything that an application does:

```ceesafe
await SqliteStore.migrate(path)?;                                 // when the program is installed or updated
let store = await SqliteStore.open(path, 4)?;
// ...
let site = Arc<AuthSite>.create(AuthSite.create(auth, "https://app.example.org")!)!;
AuthRoutes.mount<St>(mut app, "/auth", site.clone())?;            // POST /auth/login, and the others
app.useIn(users, Box.create(RequireLogin.create(site.clone()))!)?; // and SignedIn.of(ctx) in the handlers behind it
```

- With several machines, `PostgresStore.migrate` and `PostgresStore.open` take the place of `SqliteStore`'s. The server
  has to show a certificate for its name (`sslmode=verify-full`), unless it is on the same machine.
- Behind a reverse proxy on the same machine, use `site.behindProxy()`, or all its clients are throttled as one.
- The application calls `store.purge` now and then, and `store.purgeEvents` for as long as it keeps network addresses.
- The database has everybody's address and password hash in it: only the server's user should be able to read it. After a
  restored backup, end every session and token: it brings back those that had ended.

On Windows, read [this](docs/msvc-optimizer.md) before building with Visual Studio's compiler.

## Checking a store

A store's tests give the suite a maker of empty stores; `conformance/tests/memory.cee` is a whole example.

```ceesafe
@test
async fn myStoreKeepsTheRules() -> Result<void, TestFailure> => await Conformance.run(borrow MyStores {});
```

## Developing

Each package is checked and tested in its own directory, with CeeSafe 0.95.121 or later:

```sh
ceesafec check && ceesafec fmt --check && ceesafec test
(cd conformance && ceesafec test --sweep alloc && ceesafec test --sweep cancel)
python3 tools/store_race.py sqlite                        # or postgres, which needs Docker
(cd postgres && python3 ../tools/postgres.py ceesafec test)
node tools/browser.mjs google-chrome example/out/example    # Node 22 or later, and openssl
python3 tools/mutate.py       # slow: builds the tests once for each mutation
```

## Licence

GPL-2.0-only ([COPYING](COPYING)).

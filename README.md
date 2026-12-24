# ceeauth

Accounts, logins and sessions for [CeeSafe](https://ceesafe.github.io/CeeSafe/) applications.

**Not ready to protect anything.** The login flows, a second factor, stores on SQLite and PostgreSQL, and the HTTP
part are there; passkeys are not. Nobody outside has reviewed it.

| Package | What it has now |
|---|---|
| `ceeauth` (this directory) | `Auth`: signing up, logging in, sessions, resetting a password, changing an address, codes from an authenticator app; `User`, `Session`, `OneTimeToken`, `Event`; `Organization`, `Member`, `Invitation`; the storage interface `AuthStore`; `MemoryStore`, for tests and development |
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

match (await auth.login(email, password, code, borrow client)) {     // code: null at first
    Ok(LoginResult.Done(login)) => { /* set the cookie to login.token */ }
    Ok(LoginResult.Refused) => { /* the address or the password is wrong */ }
    Ok(LoginResult.Wait(ms)) => { /* too many tries */ }
    Ok(LoginResult.NeedsCode) => { /* the password is right: ask for a code, and send all three again */ }
    Ok(LoginResult.WrongCode) => { /* the password is right, the code is not */ }
    Ok(LoginResult.CodesStopped) => { /* too many wrong ones: only a recovery code logs in */ }
    Err(e) => { /* the server's fault: 503 */ }
}

let session = await auth.session(cookie);                         // on every request
```

`password/tests/hasher.cee` has it whole (`aWholeLogin`). An application writes a `Mailer`, whose `send` should only
queue the mail.

## A second factor

Each user can turn it on, once the application has given a key:

```ceesafe
let auth = Auth.create(store, passwords, mailer, AuthSettings.defaults())!
    .withSecondFactor(String.from("Example")!, keys);             // SecretKey.parse(…) of `openssl rand -hex 32`
```

The key encrypts the apps' secrets in the store. It belongs in the environment or a file, not in the database, and in a
backup of its own: **if it is lost, nobody's app works any more,** and only recovery codes log in. To change it, put the
new one first and leave the old one behind it.

- `requestSecondFactor` mails a link, `beginSecondFactor` takes it and gives what the app scans, and
  `confirmSecondFactor` takes the first code and gives ten recovery codes, which are never shown again.
- Whoever has lost the phone and the recovery codes needs the application's help: `AuthStore.dropSecondFactor` turns it
  off for them. How you make sure who is asking is then the weakest way into the account.
- A store that was made before this has to be migrated: `SqliteStore.migrate`, `PostgresStore.migrate`.

## In an httpserver application

On Linux or macOS, `cd example && ceesafec build && out/example accounts.db`, and open http://localhost:8080. It writes
its mails on the terminal. With `CEEAUTH_KEY=$(openssl rand -hex 32)` before it, users can turn a second factor on. `example/src/main.cee` has everything that an application does:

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

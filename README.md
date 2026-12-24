# ceeauth

Accounts, logins and sessions for [CeeSafe](https://ceesafe.github.io/CeeSafe/) applications.

**Not ready to protect anything.** The login flows are there (phase 1). Of phase 2 there is the SQLite store; HTTP is
still missing. Nobody outside has reviewed it.

| Package | What it has now |
|---|---|
| `ceeauth` (this directory) | `Auth`: signing up, logging in, sessions, resetting a password, changing an address; `User`, `Session`, `OneTimeToken`, `Event`; `Organization`, `Member`, `Invitation`; the storage interface `AuthStore`; `MemoryStore`, for tests and development |
| [`conformance`](conformance) | the rules of `AuthStore` as checks for any store |
| [`sqlite`](sqlite) | `SqliteStore`, which keeps it all in an SQLite file |
| [`password`](password) | `Argon2Passwords`, the password hash for `Auth`; Argon2id (RFC 9106) |
| [`tools`](tools) | `argon2_bench` times password hashing; `mutate.py` checks the tests; `sqlite_race.py` runs the SQLite store in several processes, and kills them |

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
python3 tools/sqlite_race.py
python3 tools/mutate.py       # slow: builds the tests once for each mutation
```

## Licence

GPL-2.0-only ([COPYING](COPYING)).

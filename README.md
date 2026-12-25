# ceeauth

Accounts, logins and sessions for [CeeSafe](https://ceesafe.github.io/CeeSafe/) applications.

**Not ready to protect anything.** The login flows, a second factor, passkeys, logging in with other providers, stores on
SQLite and PostgreSQL, and the HTTP part are there. Nobody outside has reviewed it.

| Package | What it has now |
|---|---|
| `ceeauth` (this directory) | `Auth`: signing up, logging in, sessions, resetting a password, changing an address, codes from an authenticator app, passkeys, accounts at other providers; `User`, `Session`, `OneTimeToken`, `Event`; `Organization`, `Member`, `Invitation`; the storage interface `AuthStore`; `MemoryStore`, for tests and development |
| [`conformance`](conformance) | the rules of `AuthStore` as checks for any store |
| [`sqlite`](sqlite) | `SqliteStore`, which keeps it all in an SQLite file |
| [`postgres`](postgres) | `PostgresStore`, which keeps it in a PostgreSQL database |
| [`http`](http) | for [httpserver](https://github.com/CeeSafe/httpserver): the cookie, middleware (`RequireLogin`, `RequireRecent`, `RequireRole`), and every flow as a JSON route |
| [`example`](example) | an application with a page for every flow |
| [`password`](password) | `Argon2Passwords`, the password hash for `Auth`; Argon2id (RFC 9106) |
| [`passkey`](passkey) | `WebAuthn`, which reads what browsers send about passkeys and checks the signatures, with [ceetls](https://github.com/CeeSafe/ceetls) |
| [`oidc`](oidc) | `Oidc`, which logs users in with Google, Microsoft and any other provider that has OpenID Connect |
| [`tools`](tools) | `argon2_bench` times password hashing; `mutate.py` checks the tests; `store_race.py` runs a store in several processes, and kills them; `postgres.py` starts a PostgreSQL in Docker for the tests; `browser.mjs` checks the example in Chrome |

- [Threat model](docs/threat-model.md): what is defended, and what is not yet
- [Decisions](docs/decisions/README.md): the plan, and why it is so
- [Reviewing ceeauth](docs/review-guide.md): for somebody who wants to look for mistakes in it, and how to report them

## Logging in

```ceesafe
let auth = Auth.create(store, passwords, mailer, AuthSettings.defaults())!;

let _ = await auth.signUp(email, borrow client);                  // mails a link with a token
let _ = await auth.choosePassword(token, password, false, borrow client); // logs in too

match (await auth.login(email, password, code, borrow client)) {     // code: null at first
    Ok(LoginResult.Done(login)) => { /* set the cookie to login.token */ }
    Ok(LoginResult.Refused) => { /* the address or the password is wrong */ }
    Ok(LoginResult.Wait(ms)) => { /* too many tries */ }
    Ok(LoginResult.NeedsCode) => { /* the password is right: ask for a code, and send all three again */ }
    Ok(LoginResult.WrongCode) => { /* the password is right, the code is not */ }
    Ok(LoginResult.CodesStopped) => { /* too many wrong ones: only a recovery code logs in */ }
    Ok(LoginResult.NeedsPasskey) => { /* the password is right, and this user logs in with a passkey only */ }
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

## Passkeys

A false page can ask for a password and a code, and use both at once. A passkey is good on the real site only. Users can
add them once the application has said what its site is:

```ceesafe
let site = PasskeySite.create("Example", "https://app.example.com", Some("example.com"))! ?? { … };
let auth = Auth.create(store, passwords, mailer, AuthSettings.defaults())!
    .withPasskeys(site, Box.create(WebAuthn.create())!);          // from ceeauth_passkey
```

**The last name is for good.** Passkeys are made for it, and another one makes all of them useless. It is the host of the
origin (`null`) or a domain above it: take `example.com` if the site may ever move to `www.example.com`.

- Adding one takes a link by mail, or a second factor. It logs in by itself then, without a password or a code.
- **As long as the password logs in too, a false page can ask for that.** `requirePasskeys` ends it for a user who wants
  that: from then on it is a passkey, or the password with a recovery code. Advise a second passkey first.
- `ceeauth_http` has the routes, and the browser's part as a script. A page does this:

```js
import * as passkeys from "/auth/passkeys.js";

const r = await passkeys.logIn();                 // and offer(), add(name, token), requirePasskeys(), …
if (r.ok) location.assign("/account"); else show(r.code);
```

## Google, Microsoft and others

A user can log in with an account at another provider, once the application knows it there. Register the application at the
provider: it gives a client ID and a secret, and wants the address that browsers come back to, which is
`https://app.example.com/auth/login/provider/google/callback`.

```ceesafe
var tls = TlsConfig.client()!;                                    // from ceetls_web
tls.trustSystem()!;
let network = Web.create(Box.create(TlsConnector.create(tls)!)!)!;  // from ceeauth_oidc

var providers = Vector<OidcProvider>.create();
providers.push(OidcProvider.google(clientId, clientSecret)!)!;    // or microsoft(tenant, …), or of(name, issuer, …)
let place = "https://app.example.com/auth/login/provider";
let auth = Auth.create(store, passwords, mailer, AuthSettings.defaults())!
    .withProviders(Box.create(Oidc.create(providers, place, Box.create(network)!)!)!);
```

- **The first login takes a link by mail,** which is good only in the browser that began. What a provider says about an
  address is not believed: that is how accounts are stolen ([decision 0007](docs/decisions/0007-other-providers.md)). From
  then on it is one click.
- A second factor is asked for after the provider too, and who only logs in with a passkey does not get in this way.
- `startLogin` gives the address to send the browser to, and `returnFromProvider` takes what it brings back. With
  `ceeauth_http`, a page sends `POST /auth/login/provider/google`, goes to the `address` in the answer, and the browser
  comes back to `/provider?result=…` (`AuthSite.returningTo` for another page).
- For Microsoft, take one company's tenant, or `OidcProvider.PERSONAL` for people's own accounts.
- `ceetls_web` needs a newer `ceetls` than the libraries here ask for, and a program has one only: put it under `[patch]`,
  as `example/ceesafe.toml` does. With `ceeauth_postgres`, `ceetls_tls` (`dir = "tls"`) goes there too.

## In an httpserver application

On Linux or macOS, `cd example && ceesafec build && out/example accounts.db`, and open http://localhost:8080. It writes
its mails on the terminal. With `CEEAUTH_KEY=$(openssl rand -hex 32)` before it, users can turn a second factor on.
Passkeys work there too, and other providers whose settings are in the environment: the first lines of
`example/src/main.cee` name them. That file has everything that an application does:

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
node tools/browser.mjs google-chrome example/out/example    # Node 22 or later, and openssl; its first lines say more
python3 tools/mutate.py       # slow: builds the tests once for each mutation
```

## Licence

GPL-2.0-only ([COPYING](COPYING)).

# Reviewing ceeauth

For somebody who knows security and has not seen ceeauth or CeeSafe before. It says what ceeauth promises, where a
mistake would cost most, what we are least sure of, and how to run and attack it.

**Nobody outside has reviewed any of this.** Know too that most of the code was written by an AI model (Claude), as the
commits say, and that the same author wrote the tests, the threat model and this guide. What it did not think of is in
none of them. So please do not start from our tests, but from what you would try.

- [Reporting what you find](#reporting-what-you-find)
- [What to try to break](#what-to-try-to-break)
- [Where to read](#where-to-read)
- [What we are least sure of](#what-we-are-least-sure-of)
- [Reading CeeSafe](#reading-ceesafe)
- [Running it](#running-it)
- [What the tests show, and what they do not](#what-the-tests-show-and-what-they-do-not)
- [What it stands on](#what-it-stands-on)

## Reporting what you find

**Privately, please:** "Report a vulnerability" on the [security page](https://github.com/CeeSafe/ceeauth/security) of
the repository. Questions, and anything that is no vulnerability, can be ordinary issues.

What helps: the commit that you read, what an attacker needs, what they get, and how you saw it. A finding that you
could not prove is welcome if you say so. So is a list of what you read and found nothing in, and of what you did not
read.

What is already known is in the [threat model](threat-model.md#known-limits). If you think that one of those is worse
than it says there, that is a finding.

## What to try to break

An attacker is a client on the internet, another site that the user visits, somebody with a leaked password or a stolen
cookie, somebody who reads a mailbox, or a thief of the database. The [threat model](threat-model.md) has them all, and
who is not defended against.

| # | What ceeauth promises | Where it is kept |
|---|---|---|
| 1 | Nobody gets a session who has not proven what the account asks for: a password, a code, a passkey, or another provider with a code where the user has one | `createSession` and `renewSession` of each store, by `prove` in `factors.cee` |
| 2 | Changing the password ends every other session, and disabling the account ends all, also that of a login which is on its way at that moment | the *epoch*: `Auth.open`, `createSession`, `setPassword` |
| 3 | Links, codes, challenges and visits work once, also for two requests at the same time | one transaction of the store for each |
| 4 | A password thief can open a session, but cannot turn it into a way in that lasts: not another address, passkey, provider or app | `putToken`, `addPasskey`, `connectIdentity`, `draftSecondFactor` |
| 5 | Somebody who can have a provider say the victim's address does not get the account, also if the victim presses the link in the mail | `Auth.returnFromProvider`, `followVisitLink`, `connectIdentity`; [0007 §2.2 and §2.3](decisions/0007-other-providers.md) |
| 6 | With the switch on, nothing but a passkey opens a session, except the password (or a provider) with a recovery code | `Auth.second`, `prove`; [0006 §2.5](decisions/0006-passkeys.md) |
| 7 | No other site, and no sibling subdomain, can make a browser act for the user, or log them in as somebody else | `AuthSite.suspect`; [0004 §2.4](decisions/0004-http-and-stores.md) |
| 8 | A stolen database has no password, token, code or secret in it that can be used | `Digest`, `SecretKey.seal`, `ceeauth_password` |
| 9 | Nobody learns whether an address has an account, by words or by time | `Auth.login`, `askForMail`, `settle` |
| 10 | Guessing is slowed down, and nobody can lock somebody else out for good just by guessing passwords | `tryLogin`, `tryKey`, `takeTry`, `takeCodeTry` |

One fact makes the first easier to check: in `sqlite/src` and in `postgres/src`, **one statement each creates a session
and one gives it a new token**. Look for `INSERT INTO ceeauth_sessions` and `UPDATE ceeauth_sessions SET token`, and for
who gets there.

**What the store takes on the word of the flow** in `src/auth.cee`: that the password was right, that a code belongs to
its time step, that a passkey's signature or a provider's token is good. The store checks what can only be checked
there: that the step, the challenge or the visit is fresh and this user's, and that the account needs no more. It uses
that up in the same transaction. Recovery codes and links it checks whole. So a flow that makes a `Proof` too early is a
way in, and `grep -n "Proof\." src/auth.cee` finds most of them.

## Where to read

In this order, if there is not time for all. The sizes are lines, with comments.

| | Read | Lines | Look for |
|---|---|---|---|
| 1 | `src/auth.cee`: every flow | 2400 | a proof that is claimed and not checked; something that changes between a check and the store's transaction; answers that differ |
| 2 | `src/store.cee`: what a store has to do | 480 | a rule that is missing or can be read in two ways |
| 3 | One store whole: `sqlite/src` or `postgres/src` | 2400, 2600 | a condition that is missing from a statement; for PostgreSQL also `run.cee`, which tries again |
| 4 | `oidc/src`: other providers | 880 | what a token is checked for, and which key it is checked with |
| 5 | `passkey/src`: what browsers send about passkeys | 530 | the same, and the CBOR reader |
| 6 | `http/src`: `site.cee`, `guard.cee`, `visits.cee`, `routes.cee` | 1900 | cookies, cross-site requests, the client's address behind a proxy |
| 7 | `password/src`: Argon2id, BLAKE2b and PHC strings | 670 | a stored hash that is read wrongly; the arithmetic |
| 8 | `src/totp.cee`: codes, recovery codes, sealed secrets | 310 | keys, nonces, codes that are good for too long |

`src/memory.cee` is a third store, for tests. `example/` is an application with a page for every flow. Neither is meant
to protect anything, but people will copy the example.

**Why it is as it is** is in the [decisions](decisions/README.md). Each has what we decided, what we turned down, and in
"As built" where the code differs from the plan.

| About | Decision |
|---|---|
| The storage interface, the epoch | [0001 §2.3](decisions/0001-foundations.md) |
| Organisations and roles | [0002](decisions/0002-organizations.md) |
| Logging in, throttles, what is not told | [0003](decisions/0003-login-flows.md) |
| Cookies, cross-site requests, transactions of both databases | [0004](decisions/0004-http-and-stores.md) |
| Codes, recovery codes, the key of the application | [0005](decisions/0005-second-factor.md) |
| Passkeys and the switch | [0006](decisions/0006-passkeys.md) |
| Other providers | [0007](decisions/0007-other-providers.md) |

## What we are least sure of

We know of no way in through any of these. They are where we would look first if we were not the authors.

1. **Signatures rest on `ceetls`,** which is young, written in CeeSafe, and not reviewed either. RSA, P-256 and Ed25519
   there decide who has a passkey and who is Google. If you can review one thing outside this repository, take that.
2. **Argon2id and BLAKE2b are our own,** checked against the standard's examples. Nobody has looked at them for what
   those examples do not show.
3. **The challenge of a passkey login is not bound to a browser.** Whoever has a whole answer can use it once, from
   anywhere. We think that getting one takes a script in the page or broken HTTPS. Is there another way?
4. **Coming back from a provider is a `GET` that changes something,** so the check for other sites does not cover it.
   `state`, PKCE and the visit's cookie have to do it alone.
5. **There are no CSRF tokens.** `Sec-Fetch-Site` and `Origin` decide. A client that sends neither passes when it has no
   cookie of ours.
6. **What can somebody make the server do, or keep, without a limit?** Mails, hashes, rows in tables, waiting requests.
   Throttles go by account and by network address; look for what goes past them.
7. **Time.** Requests that send mail are answered after half a second at least, and an address without an account costs
   a hash as well. Whether that is enough over a real network, we have not measured.
8. **Addresses.** Only ASCII letters are put in lower case. Letters that look alike, or that Unicode writes in two ways,
   are different addresses. Does something between us and the mailbox think otherwise?
9. **An application can hold it wrongly.** It gives the origin, the key, whether there is a proxy, and the mails' text.
   Which mistake is easy to make and hard to notice?
10. **Visual Studio's compiler makes wrong code** of some functions like ours ([msvc-optimizer.md](msvc-optimizer.md)).
    We avoid the form that we know of.

## Reading CeeSafe

It looks like C# or TypeScript and has ownership like Rust's. What a reviewer has to know:

| In the code | Means |
|---|---|
| `T?`, `Some(x)`, `null` | a value that may be missing; the compiler makes the caller look |
| `x ?? { return …; }` | the value, or leave the function. Most checks look like this |
| `f()?` | the value, or hand the error to the caller |
| `f()!` | the value, or stop |
| `match (x) { … }` | has to name every case. A `_ =>` is where a new case would be missed |
| `x is Some(y) && …` | a test that also gives `y` a value |
| `borrow x`, `borrow mut x` | lent, for reading or for changing |
| `let _ = f();` | the result is thrown away on purpose. **Worth a look each time** |
| `@effects()`, `@effects(alloc)` | what a function may do at most: nothing, or allocate |

- Outside `unsafe` there is no use after free, no reading past an end, and no data race. Arithmetic that overflows stops
  the program instead of wrapping. **No package here has `unsafe` or C of its own;** `ceesafec audit` lists what the
  dependencies have.
- So look for wrong logic, not for corrupted memory. A stop that a request can cause is worth reporting too.
- Secrets are wiped with `Secret.wipe`, and compared with `ConstantTime.equal` where that matters.

More: the [guide](https://ceesafe.github.io/CeeSafe/guide/introduction), and the language's own [threat
model](https://github.com/CeeSafe/CeeSafe/blob/main/spec/threat-model.md), which says what its compiler and libraries
are trusted for.

## Running it

On Linux or macOS, with git and a C compiler. On Windows all but `http` and `example` work, which need
[httpserver](https://github.com/CeeSafe/httpserver).

```sh
curl -fsSL https://ceesafe.github.io/CeeSafe/install.sh | CEESAFE_VERSION=v0.95.121 sh
export PATH="$HOME/.ceesafe/bin:$PATH"
git clone https://github.com/CeeSafe/ceeauth.git && cd ceeauth

ceesafec test                                              # the flows; then the same in each package:
for d in conformance password passkey oidc sqlite http; do (cd $d && ceesafec test); done
(cd postgres && python3 ../tools/postgres.py ceesafec test)     # starts a PostgreSQL of its own; needs Docker
python3 tools/store_race.py sqlite                         # several processes on one file
```

**To attack a running one,** build the example. It writes its mails, with their links, on the terminal:

```sh
cd example && ceesafec build
CEEAUTH_KEY=$(openssl rand -hex 32) out/example accounts.db     # and open http://localhost:8080
```

The routes are under `/auth`, and take and give JSON. `http/src/routes.cee` has them all, and `accounts.db` can be
opened with `sqlite3`. For logging in with a provider, the first lines of `example/src/main.cee` name the settings.
`tools/browser.mjs` puts HTTPS and two hostile sites before the example, which is a start for attacks from a browser.

**To try an idea quickly,** write a test. Those in `tests/` have a clock that a test moves, a mailbox that it reads, and
a provider that says what it is told to. This one, at the end of `tests/auth.cee`, sees that a wrong password is
refused:

```ceesafe
@test
async fn myIdea() -> Result<void, TestFailure> {
    let w = world(0, 0)?;
    let ann = await w.join("ann@x.org", LONG)?;
    return denied(await w.login("ann@x.org", OTHER)?, "a wrong password");
}
```

`ceesafec test --filter myIdea` runs it alone.

## What the tests show, and what they do not

- **The rules of the store** are tests that every store has to pass (`conformance/`), some with eight callers at once.
  `tools/store_race.py` does it with six processes, and kills some of them. **What needs an exact moment can still be
  missed:** a mistake in setting up a new SQLite file was there from the start, and showed itself when we tried this
  guide's steps on another machine.
- **Every rule was broken on purpose:** `tools/mutate.py` makes 977 changes to the code, one at a time, and the tests
  have to fail for each. That shows that a rule which we wrote is tested. **It says nothing of a rule that we forgot.**
- **Failures:** tests run again with each allocation failing in turn, and with waits cancelled.
- **Input:** tokens, passkeys and metadata are cut short at every byte and changed at random, a few thousand times.
  There is no fuzzer that is led by coverage, and one would be worth having.
- **Browsers:** Chrome only. Safari, Firefox, phones and security keys have not been tried.
- **Providers:** Google with a personal account, and `oidc-provider`, which somebody else wrote. No login with
  Microsoft.
- **Nothing has been measured** under heavy load, or for differences in time.

## What it stands on

All of it is pinned to a commit in each package's `ceesafe.toml`, and is young.

| Library | For | If it is wrong |
|---|---|---|
| [ceetls](https://github.com/CeeSafe/ceetls) | signatures; TLS to providers and to PostgreSQL | somebody could be anybody |
| [CeeSafe](https://github.com/CeeSafe/CeeSafe)'s own library | SHA-256, HMAC, ChaCha20-Poly1305, random numbers | everything |
| [sqlite](https://github.com/CeeSafe/sqlite), an SQLite engine in CeeSafe | `ceeauth_sqlite` | what had ended could come back; "once" could be twice |
| [PostgresClient](https://github.com/CeeSafe/PostgresClient) | `ceeauth_postgres` | the same |
| [httpserver](https://github.com/CeeSafe/httpserver), [CeeSafe.Web](https://github.com/CeeSafe/CeeSafe.Web) | requests, cookies, the client's address; requests to providers | a request could be read in two ways |
| [CeeSafeLibs](https://github.com/CeeSafe/CeeSafeLibs) `json` | tokens, metadata, passkeys, bodies | a document could be read in two ways |

A review of ceeauth does not have to cover these. Please say which of them you took on trust.
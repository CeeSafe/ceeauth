# ceeauth ADR 0007 — Logging in with Google, Microsoft and others

- Status: accepted by the owner 2026-12-25, with the first answer to each question in §6. Built (§7), and tried with the
  real Google.
- Scope: the part of phase 5 of decision 0001 that lets users log in through another provider (OpenID Connect). Tokens
  for APIs (`ceeauth_jwt`) are in §2.10.

## 1 Context

"Log in with Google" spares the user a password. The site sends the browser to the provider, the provider asks the user,
and the browser comes back with a code. The site exchanges the code for a signed statement, the **ID token**: "this is
user 1234 of ours, and it is for this site".

The hard question is not the protocol. It is **which account here belongs to user 1234 there.** The obvious answer, the
one with the same address, is how accounts get stolen:

- Microsoft says that the address in its token may be wrong and must never be used to say who a user is.
- Google says that it vouches for an address only when that is a Gmail one or belongs to a company that uses Google.
  Others were checked once, and may have changed hands since.
- The standard names only two fields that identify a user: who issued the token, and the user's number there.

An attacker who gets a provider to say the victim's address would be let into the victim's account.

## 2 Decision

### 2.1 What the user sees

- **Every time but the first:** they press "Log in with Google" and are logged in.
- **The first time:** they press it, and are told to look at their mailbox. They open the link in the same browser, and
  are logged in. If the address had no account here, it has one now. If it had one, Google is connected to it.
- **Their account page** lists the connected providers, with the date and the address of each. They can connect others,
  and disconnect them.

### 2.2 The provider says who it is, and our own mail says whose the address is

- **A connection is the pair of issuer and number** (`iss`, `sub`). It belongs to one user here, and a user may have
  several. The address is kept with it to be shown, and decides nothing.
- **The provider's word for an address is never taken.** ceeauth sends a mail to it, as when somebody signs up. This is
  one rule for all providers, with no list of who can be trusted for what.
- **The answer is the same whether there was an account or not,** as 0003 §2.3 asks: "we sent you a mail".

### 2.3 The link works only in the browser that began

Without this, the mail itself would be a way in. An attacker makes a provider say the victim's address, and the victim
gets a mail from a site that they know, and presses the link. That would connect **the attacker's** Google account to the
victim's account.

So the link needs the cookie of the browser that started. The victim's browser does not have it, and the attacker's
browser does not have the link. Somebody who opens the mail on the phone, after starting on the computer, is told to open
it on the computer. The mail says that too, and which provider and address were used.

### 2.4 Other protections stay in force

| The user has | Logging in with a connected provider |
|---|---|
| neither an app nor the switch | logs in |
| an authenticator app | asks for a code too, or a recovery code |
| "only log in with a passkey" (0006 §2.5) | is refused, and so is all else but a recovery code |

- **The store decides,** as in 0005 and 0006: `Proof` gets a case for this, and the connection has to be there still in
  the transaction that opens the session.
- **The mailbox does not get past a second factor.** Whoever has an app or the switch connects a provider from their
  account page only, after a recent login. The mail for a first login says so to them.
- **Connecting from the account page** takes a recent login, and a link that is mailed to the account's address. That is
  the rule for passkeys (0006 §2.4), for the same reason: a stolen password must not become a way in that lasts. With an
  app or the switch, no link is needed.
- **Disconnecting ends every other session,** and the user is mailed about both. It is always possible, since the mailbox
  is a way in too (0003 §2.5).
- **After a password that was chosen by mail,** the box "Remove my passkeys too" removes the connections as well.
- **A recent login** (0001 §2.2, rule 7) can be proven by going to the provider once more. ceeauth asks for a fresh login
  there and checks its time where the token tells it. Google's metadata does not list that field, so for Google it proves
  only that the browser is still logged in there.

### 2.5 One trip, one row

A visit starts with 32 random bytes in a cookie of its own (`__Host-`, `HttpOnly`, `SameSite=Lax`, good for 15 minutes).
The store keeps their SHA-256. `state`, `nonce` and the secret of PKCE are all computed from those bytes, so that a stolen
database has none of them, and another browser cannot go on with the visit.

The row goes through these steps, each of which happens once, in one transaction:

| Step | What is stored | What comes next |
|---|---|---|
| Sent to the provider | which one, and what for: to log in, to connect, to prove it again | its answer |
| Came back | who the provider says it is | a session; or a code of the app; or a mail |
| Mailed | the digest of the link's token | the link, in the same browser |

`AuthStore` gets about seven methods, and both databases two tables with one more step of `migrate`.

### 2.6 What is checked

| What | Choice |
|---|---|
| The provider's addresses | read from its metadata, whose `issuer` has to be exactly the configured one; `https` only |
| The code | exchanged once, never sent again, with PKCE (`S256`), also where the provider does not announce it |
| `state` | computed from the cookie, and compared in constant time |
| `iss` beside the code (RFC 9207) | when it is there it has to match; required where the metadata promises it |
| The signature | **always,** though the standard lets it be skipped for a token that came straight over TLS |
| `alg` | RS256 or ES256, as the key says; never `none`, and never a shared secret |
| `iss`, `aud`, `azp` | exactly the provider and exactly this site; another audience beside it is refused |
| `nonce`, `exp`, `iat` | the one of this visit; not over; not older than ten minutes, with one minute for the clocks |
| The way back | an address of its own for each provider, so that one cannot answer for another |
| Where the user goes next | the application's own page. No request says where, so that nobody can send users elsewhere |

Only `openid` and `email` are asked for. **No access token is kept,** so a stolen database opens nothing at Google.

### 2.7 Which providers

**Any that keeps to the standard,** by its issuer, client ID and secret: Google, Microsoft, GitLab, Keycloak and others.
Three that need a word:

- **Microsoft:** one company's tenant, or personal accounts. Not "anybody at any company": there the issuer in the metadata
  is a pattern (`{tenantid}`), and the check in §2.6 would have to give way. That can come later, with a list of tenants.
- **Apple: later.** Its secret is a token that the site signs again and again, with a key from Apple, and it sends the
  answer as a form from its own pages, which 0004 §2.4 refuses. Both can be solved. I could not read Apple's own
  documentation for this decision, and testing it needs a paid developer account.
- **GitHub: no.** Its login for people has no ID token. It would need code of its own.

### 2.8 When the provider is slow, down or lies

- Ten seconds for each request, 256 KiB for each answer, and no redirects.
- Metadata and keys are kept for an hour. A key that is not known makes them be read again, once a minute at most.
- A provider that is down stops logins through it, and no others. The link by mail is still a way in.
- Starting a visit is throttled by network address, and the mails like those of signing up.

### 2.9 Where it goes

- **`ceeauth_oidc`** reads the metadata and tokens and checks them. It uses `ceetls` for the signatures, as
  `ceeauth_passkey` does, CeeSafeLibs' `json`, and CeeSafe.Web's `web_client` for the requests.
- **The flows are in the core,** behind an interface: `auth.withProviders(providers)`. An application without it compiles
  none of it.
- **The application gives the TLS** for the requests, as a `Connector`: `ceetls_web`, written in CeeSafe, or `web_tls`,
  which is OpenSSL. The example uses `ceetls_web`. That needs **a change of one line in the `ceetls` repository** first,
  since it asks for an older `web_core` than httpserver does.
- `ceeauth_http` gets these routes:

| Route | What it does |
|---|---|
| `POST /login/provider/{name}` | starts a visit; answers where to send the browser |
| `GET /login/provider/{name}/callback` | the way back; goes to a page of the application |
| `POST /login/provider/code` | the code of the app, or a recovery code |
| `POST /login/provider/link` | the token of the mailed link |
| `POST /confirm-login/provider/{name}` | starts a visit for a recent login |
| `GET /providers` | what is connected |
| `POST /providers/{name}`, `DELETE /providers/{id}` | starts a visit to connect; disconnects |

- The example gets a button for each provider whose settings are in its environment.

### 2.10 No package for tokens for APIs

Decision 0001 planned `ceeauth_jwt`. **httpserver's `auth` package makes and checks such tokens already,** so a second one
would be the same code twice. What it cannot do is end a token early. If somebody needs keys for programs, the better
fit here is a random key in the store, which can be listed and ended like a session. That would be a decision of its own.

## 3 Alternatives

- **Joining by address when the provider says that it is verified.** What most sites do, with one step fewer. It rests on
  every provider, and §1 has two who warn against it.
- **The same, only where the provider vouches for it:** Google for Gmail and its companies' addresses. The first login
  would need no mail there. It is safe by Google's own rules, and one more rule to get right for each provider. It can be
  added later without changing what is stored.
- **Joining after the user types their old password.** It tells whoever asks that there is an account, and helps nobody
  who has forgotten it.
- **A code in the mail, typed into the waiting page,** in place of the link. It works across devices, and an attacker can
  ask the victim for it on the telephone.
- **The browser's side with Google's own button** (its script in the page). Another site's script would run in the login
  page, against the example's `Content-Security-Policy`, and it works for one provider only.

## 4 Consequences

- **The first login costs a look at the mailbox,** and it has to be in the same browser. Some people will give up there.
- **Whoever gets into the user's Google account is in here too,** unless the user has an app or the switch.
- **Logging out or being removed there does not end sessions here.** Somebody who leaves a company keeps their session
  until it ends, 30 days at most. The application or an admin has to end it. The standard has an extension for this,
  which could come later.
- The provider learns when each user logs in here.
- Microsoft's number for a user is different for every registered application: registering a new one breaks all its
  connections. The mailbox is the way back.
- ceeauth relies on `ceetls` for one more thing: a mistake there could now also let a false server answer for Google.
- The client secret is the application's to keep, outside the database.
- Stores that others wrote need the new methods.

## 5 Testing

**Tried for this decision,** on 2026-12-24 with ceesafec 0.95.121 on Windows 11, in programs that were thrown away:

| Tried | Result |
|---|---|
| `web_client`, `ceeauth_http`, `ceeauth_passkey` and `ceeauth_postgres` in one program | resolves and type-checks |
| httpclient in place of `web_client` | does not resolve: it asks for another `web_core` |
| `ceetls_web` with its one line changed | its 25 tests pass |
| Metadata of Google, Microsoft and Apple, and keys of the first two, with `web_client` and `ceetls_web` | read, in 0.5 to 1.1 seconds each, with the start of the program |
| Certificates that are too old, for another host, self-signed or from an unknown root (badssl.com) | all four refused |
| The metadata of Google, Microsoft, Apple and GitLab | all sign with RS256; only Google promises `iss` beside the code; Microsoft and Apple do not announce PKCE |

**To be built with it:**

- Tokens with each line of §2.6 wrong in turn, cut short at every byte, and with random bytes.
- New rules in `ceeauth_conformance`: every row of §2.4 and every step of §2.5, with eight callers at once at each.
- The flows: a provider that says the victim's address gets nowhere, also when the victim presses the link; a mailbox thief
  does not get past a second factor; a password thief connects nothing.
- `tools/mutate.py`, the sweeps and `tools/store_race.py`, for all three stores.
- **Against a provider that somebody else wrote,** running on the same machine, in the automatic browser check.
- With the real Google, by hand. That needs a client ID, which the owner registers (§6).

## 6 Questions for the owner

The first answer to each is what §2 describes. The owner accepted all five on 2026-12-25.

1. The first login needs a link by mail for every provider (§2.2), or not for addresses that Google vouches for (§3)?
2. The user's authenticator app is asked for after a provider too (§2.4), or is the provider enough?
3. Google, Microsoft and others that keep to the standard now, and Apple later (§2.7), or Apple at once?
4. `ceetls_web` for the example, with the one-line change in the `ceetls` repository (§2.9), or OpenSSL?
5. No `ceeauth_jwt` (§2.10), or do you want it all the same?

For the trial with the real Google, the owner makes an OAuth client in Google's console. It can wait until the rest works.

## 7 As built

All of it is there: the flows in `ceeauth`, `ceeauth_oidc`, both databases (version 4 of their tables), the routes, and the
example with its buttons.

**What §2 does not say, or has otherwise:**

- **A visit is good for 15 minutes until the browser is back, and then for an hour,** as long as the link in the mail. Its
  cookie lasts for both together.
- The store keeps the digest of the visit's token, and the user it is for. It never sees `state`, `nonce` or the secret of
  PKCE.
- **A user who turns a second factor on before they press the link** is not let in by it: the store looks again.
- The user says who they are again at the provider with an account that is connected already. Another one is refused, and
  not offered.
- A user has ten connections at most (`AuthSettings.identitiesMost`).
- **Going on with a visit is limited by network address too:** 30 answers and codes, then one in five seconds
  (`AuthSettings.visitsByAddress`, counted apart from the visits). At first only starting one was. A single visit could be
  answered wrongly without end, and each time was a row in the audit log. Who has to wait keeps the visit, and the
  provider's code.
- A provider that says no address, or something that cannot be one, makes no account (`no-address`). The user signs up with
  their address, and connects it from the account page. An address is not needed to log in with what is connected.
- **For a fresh login** ceeauth sends `max_age=0`, and `prompt=login`, or `prompt=select_account` to Google, which has no
  other. If the token has `auth_time`, it has to be from the last quarter of an hour.
- The provider's name in addresses is lower-case letters, digits and hyphens, and neither `code` nor `link`, which are
  routes.
- A document that has a name twice is refused, since two readers may understand it in two ways. So is a token with `crit`.
- A key without `alg` is good for the one algorithm of its kind. A token that names no key is taken if only one fits, and
  two keys with one name are none.
- No connection to a provider is kept open. One that the provider has just closed would lose a code, which is good once.
- `http` is taken for `localhost` and `127.0.0.1` only, to try things out.
- **Starting a visit is a `POST` that answers with the address,** and the page sends the browser there. The way back
  answers 302 to one page of the application with `?result=`: `done`, `connected`, `mailed`, or the code of what went
  wrong. The page is `/provider`, or what `AuthSite.returningTo` says.
- New codes: `no-visit`, `no-address`, `log-in-first`, `too-many-providers`, `provider-down`.
- The box after a reset says that it removes the other providers too, and its field is `removeOthers` now, which was
  `removePasskeys`.
- The change in the `ceetls` repository was more than one line: its other packages and its checks had to move along.
- **An application with `ceetls_web` names its `ceetls` under `[patch]`.** The libraries here stay with the one that the
  PostgreSQL client asks for. With a newer one, no program could have both.

**Tested:**

| What | How |
|---|---|
| Tokens | keys and tokens made by OpenSSL (Node); every claim wrong in turn, also at the edges of the times; cut short at every byte; 1000 random changes; other algorithms, forms of a signature and lengths of keys |
| Metadata and keys | wrong in turn, cut short at every byte, changed at random; keys that come, go and have one name |
| Each row of §2.4 and each step of §2.5, for all three stores | five rules more in `ceeauth_conformance`, 41 in all; eight callers at once |
| The flows | a provider that says the victim's address, also when the victim presses the link; a mailbox thief before a second factor; a password thief who connects; every allocation failing |
| Several processes | `tools/store_race.py`: six processes, one winner of each way back, connection and login |
| A real browser | `tools/browser.mjs`, in Chrome, against `oidc-provider` 9, which somebody else wrote and which is certified: 14 checks |
| Real providers | on 2026-12-25, with a made-up client: the metadata of Google and Microsoft read over `ceetls_web`, and Google's refusal; a server with a certificate that is over was refused |
| The tests | `tools/mutate.py` breaks each of these rules, for each store, in the package and in the routes |

**With the real Google,** by hand on 2026-12-25, in Chrome, with a client in testing mode that the owner registered, and the
example with SQLite on `localhost`: a first login with the link by mail made the account and connected Google; after logging
out, the next one took no mail.

**Not tested:** a whole login with the real Microsoft, a company's Google accounts, and proving again who one is at the real
Google.

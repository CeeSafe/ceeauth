# ceeauth ADR 0005 — A second factor

- Status: accepted by the owner 2026-12-24, with the first answer to each question in §6. Built, as §7 says.
- Scope: phase 3 of decision 0001: codes from an authenticator app (TOTP, RFC 6238), and recovery codes.

## 1 Context

Whoever has a user's password is that user today. So is whoever reads their mailbox, since a link by mail is always a
way in (0003 §2, rule 5). A second factor is to stop both.

It can also do harm. Somebody with only a stolen password could turn it on and keep the owner out for good, and a user
who loses their phone could keep themselves out. Most of this decision is about those two.

**Writing this showed a hole.** `changeEmail` took a recent login and a link that went to the new address; the old one
was only told. So whoever had a password could move the account to a mailbox of their own, and the owner had no way
back. §2.5 closed it.

## 2 Decision

### 2.1 What the user sees

- **Turning it on:** the user is logged in, confirms their password, opens a link that is mailed to them, scans a
  picture with the app, and types a code from it. They get ten recovery codes, once. Every other session of theirs ends.
- **Logging in:** address and password, and then a code. A recovery code goes into the same field.
- **A lost phone:** a recovery code logs in, and the app is set up again.
- **A forgotten password:** the link by mail changes it, as now, but does not log in. That takes a code too.

It is each user's own choice. Whoever does not turn it on notices nothing.

### 2.2 The store refuses a login without it

`createSession`, `renewSession` and `setPassword` are told what was proven, and check it in their own transaction:

| Proof | Accepted when |
|---|---|
| `Password` | the user has no second factor |
| `Code(step)` | they have one, and no code of this time step or a later one was used before |
| `Recovery(digest)` | they have one, and this recovery code is not used up; it is then |

So no flow can forget to ask, and a login that has passed the password check while the second factor is being turned on
does not slip through. A code works once, also for two requests at the same moment, as RFC 6238 demands. `setPassword`
therefore also gives the session that it keeps its new token, which is a second call today: the code would be used up by
then.

### 2.3 Logging in is one call

`login(email, password, code, client)`. Without a code, for a user who needs one, the answer is `NeedsCode`, and the
page asks for it and sends all three again.

- **There is no half-open session,** in the store or in a cookie, that something could take for a whole one.
- It costs a second hash of the password, and the page has to keep the password until the code is typed.
- `NeedsCode` says that the password is right. Nobody is told that there is a second factor without the password.
- **Whatever asks for the password asks for the code too:** `confirmLogin` and `changePassword`. Both make a login
  recent, and a recent login may turn the second factor off. With the password alone, a stolen session and a stolen
  password would be enough for that.
- `choosePassword`, by the link from a mail, changes the password and ends the sessions, and answers `LogIn` in place of
  a new session.

### 2.4 Turning it on needs the mailbox

`Auth` gets four calls for it: ask for the link (recent login), open it in the same session and get the secret, confirm
with a code, and turn it off (recent login). The link has a `Purpose` of its own.

Without the link, a stolen password would be enough to turn a second factor on, and the owner, who can always choose a
new password by mail, would still not get in. With it, the attacker needs the mailbox as well, provided that they cannot
swap it for their own first (§2.5).

A secret that is not confirmed within 10 minutes is gone, and until it is confirmed any earlier one goes on working. The
user is mailed when it is turned on or off.

### 2.5 Changing the address needs more than the password

**Built 2026-12-24,** before the rest. Beside a recent login and the link to the new address, it takes a link to the
**present** one:

1. `requestEmailChange` mails it (`MailKind.ChangeEmail`), and it is good for an hour.
2. It opens the form for the new address. `changeEmail` takes the link's token, and mails the new address.
3. `confirmEmail` makes the change, as before.

- **The store decides.** `putToken` takes a token for another address only with a good `Purpose.ChangeEmail` token of
  the same user, so no flow can leave it out.
- The first link stays good until the address changes, for one that was mistyped. A new password, a reset and disabling
  end it.
- Its mail tells an owner who did not ask that somebody has their password.
- Once there are second factors, a user who has one needs no such link: their recent login has that proof in it.

This changes rule 6 of decision 0003. A user without a second factor who has lost the old mailbox needs the
application's help. It can store both tokens itself, once it knows who is asking.

### 2.6 The codes

- **SHA-1, six digits, 30 seconds, and a secret of 20 random bytes.** Google's description of the link that apps scan
  says that its own apps ignore other algorithms and periods, and some of them other lengths. What is broken in SHA-1 is
  finding two inputs with one digest, which is of no use against HMAC.
- The step before and the one after are accepted, for clocks that differ. So three codes of a million are right at any
  time.
- `HMAC-SHA1`, base32 and the arithmetic are written in ceeauth: the standard library has `Sha1` and no more.

### 2.7 Guessing

A code is only looked at after a right password, so a stranger cannot use up anybody's tries.

- **The try is counted before the secret is read.** One method of the store, `takeCodeTry`, adds one and returns the
  secret, so a thousand guesses at once are a thousand tries.
- Five tries, then one a minute.
- **After 100 wrong ones in a row the app's codes stop working** until it is set up again, by way of a recovery code.
  That is the most that NIST SP 800-63B-4 §3.2.2 allows. A hundred guesses find a code with a chance of about 0.03%.
- A right code from the app sets the count back to nothing. A new password does not, or a mailbox would buy more
  guesses.
- **At the fifth wrong one in a row the user gets a mail:** somebody has their password. They can change it, and that
  stops the guessing.

This is the one place where ceeauth locks something. Rule 4 of decision 0001 forbids locking an account because anyone
could do it to anyone. Here it takes the password, and the recovery codes stay a way in.

### 2.8 Recovery codes

- Ten, each of 80 random bits, as `ABCD-EFGH-JKMN-PQRS`: letters and digits that are not mistaken for each other, read
  in either case and without the dashes. NIST asks for 64 bits at least.
- The store has SHA-256 of the user's id and the code. With the id in it, a guess counts against one user and not all.
- They are not throttled by account, since 80 bits cannot be guessed over a network, and whoever keeps the app's codes
  waiting must not close this way as well. The throttle by network address holds for them.
- Each use is mailed to the user, with how many are left. Ten new ones can be had with a recent login; the old ones end.

### 2.9 The secret is encrypted in the store

A code can only be checked with the secret itself, so a digest will not do, and a stolen database would have the second
factor of everybody in it.

- **The application gives a key of 32 bytes,** from its environment or a file, and never from the database. Without a
  key nobody can turn a second factor on: that call answers `NotSetUp`.
- Each secret is sealed with ChaCha20-Poly1305 under a key made for it alone: HMAC-SHA256 of the application's key, the
  user's id and 16 random bytes. So no nonce is ever used twice, and a row that is copied to another user does not open.
- Several keys can be given. The first seals and all of them open, so the key can be changed without anybody setting up
  their app again.
- **If the key is lost, the app's codes stop working for everybody.** Recovery codes still work.

### 2.10 Where it goes

- **In the core, and not in `ceeauth_mfa`,** which changes §2.1 of decision 0001. A login has to know of it, and it
  needs the standard library only.
- `AuthStore` gets seven methods, and three change (§2.2). Both databases get three tables, with one more step
  of `migrate`.
- `ceeauth_http` gets routes, and `/login`, `/confirm-login` and `/change-password` take a `code`:

| Route | Answers when it worked |
|---|---|
| `GET /second-factor` | 200: whether it is on, and how many recovery codes are left |
| `POST /second-factor/link` | 202; the mail is on its way |
| `POST /second-factor` | 200: the secret as a picture (SVG), as a link and as text |
| `POST /second-factor/confirm` | 200: the recovery codes, and a new cookie |
| `POST /recovery-codes` | 200: ten new ones |
| `DELETE /second-factor` | 204 |

- The picture is drawn on the server, with `qrcode` from CeeSafeLibs. An application that has to draw it itself might
  send the secret to a website that makes such pictures.
- New codes of problems: `needs-code`, `code-refused`, `codes-stopped`.

## 3 Alternatives

- **A half-open login between the password and the code,** as a row and a cookie. Pages need not keep the password, and
  forms without a script work. It is one more thing to steal, to expire and to mistake for a session. Passkeys (phase 4)
  need something like it, for their challenge.
- **Codes by SMS or by mail.** SMS costs money and a phone number can be taken over. NIST forbids mail for this, and
  here the mailbox is already the way to a new password.
- **Turning it on without the link from a mail,** and telling the user afterwards with a link that undoes it: a step
  fewer. But then the mailbox alone turns a second factor off for as long as that link is good.
- **Making the password void when codes are guessed,** instead of stopping the codes. The owner would keep their app.
  But whoever has the mailbox too could go on for ever.
- **The plain secret in the store,** as many applications have it: no key to look after. A stolen backup then has them
  all.

## 4 Consequences

- **Whoever loses both the phone and the recovery codes is out,** and no mail lets them in. The application can turn the
  second factor off for them (`AuthStore.dropSecondFactor`). How it makes sure who is asking is its own to decide, and
  is now the weakest way into such an account.
- Somebody who has the password can stop the app's codes in about an hour and a half. The user has been mailed after the
  fifth wrong one, and a recovery code gets them in.
- Somebody who has the password and guesses at a slow pace for years, between the owner's own logins, does get there.
  The mail is the defence.
- **It does not stop phishing.** A false page can ask for the code and use it at once. Passkeys do stop that.
- Another key to look after, and to back up apart from the database.
- The server's clock has to be right to within half a minute.
- `login`, `confirmLogin` and `changePassword` take one argument more, and stores that others wrote need the new
  methods.
- Somebody who changes jobs and has lost the old mailbox cannot move the account by themselves (§2.5).
- An organisation cannot yet demand a second factor of its members.
- The least length of a password stays 15, also with a second factor, since a password is chosen before there is one.

## 5 Testing

**Tried for this decision,** with ceesafec 0.95.121 on Windows 11, in a program that was thrown away:

| Tried | Result |
|---|---|
| The six SHA-1 vectors of RFC 6238, appendix B, with an HMAC written over the standard library's `Sha1` | all six right |
| A sealed secret opened under its own user's id, and under another's | opens; does not |
| `qrcode`, httpserver and ceeauth in one program | resolves and type-checks |

**To be built with it:**

- New rules in `ceeauth_conformance`: every row of §2.2, a code used by eight callers at once, a login that passes the
  password check while the second factor is turned on, and the count of tries.
- The flows: a password thief gets neither a second factor nor another address; each way to a session with the second
  factor on and no code, among them the link by mail.
- `tools/mutate.py` and the sweeps, for all three stores, and `tools/store_race.py` with one code in six processes.
- The picture is read back, by the reader in `qrcode`, and by an authenticator app on a real phone, which the owner
  would have to do.
- The whole way in a real browser, with the example.

## 6 Questions for the owner

The first answer to each is what §2 describes. The owner accepted all five on 2026-12-24.

1. Turning it on by a link from the mailbox (§2.4), or with the password only and one step fewer?
2. A link from the old mailbox to change the address without a second factor (§2.5), or the hole of §1 left as it was,
   or something between: the change happens at once, and the old address gets a link that undoes it for 7 days?
3. A lost phone without recovery codes: only the application can help (§4), or also a link by mail that works after a
   wait of some days, with a mail that lets the user stop it? The second needs nobody's time, but lets whoever has the
   mailbox and patience in.
4. The code in the same call as the password (§2.3), or a half-open login between the two?
5. A key that the application has to give (§2.9), or the secrets as they are?

## 7 As built

All of it is there: the flows in `ceeauth`, both databases (version 2 of their tables), the routes, and the example.

**What §2 does not say, or has otherwise:**

- **An application's own `setPassword` and `resetPassword` need no proof.** The first is told `null` for it. The
  second is the link from a mail. Neither opens a session: `choosePassword` asks for one afterwards, and does not get it.
- **What is refused uses no code up.** The store asks for the proof last, once the session, the epoch and the user are
  known to be right.
- The try is counted before the secret is read, and the pace before that. A code that was used already counts as a wrong
  one, but only the store finds that out, so it is not told of in the mail.
- **A right code gives the tries back also when the login is the hundredth,** since a login may have read the secret
  before another one stopped the codes.
- Codes are read with or without spaces and dashes. `O` is read as 0 in a recovery code, and `I` and `L` as 1.
- **A key that does not open a user's secret looks to the user like stopped codes** (`CodesStopped`): a recovery code
  gets them in, and setting the app up again seals a new secret with the present key.
- `POST /password` answers 204, without a cookie, to a user who has to log in after it. `/login` answers `needs-code`,
  `code-refused` and `codes-stopped` with 401, and `/confirm-login` and `/change-password` with 403 (0004 §7).
- One code more: `not-set-up` (501), if the application gave no key.
- A link that is used or old is `needs-link` here, as in `/change-email`.
- The picture is black on white whatever the page's colours are, with four modules around it, and has no script, style
  or address in it. The example shows it without loosening its `Content-Security-Policy`.
- The mails for this count with the others to one address. Whoever sets an app up, resets a password and changes an
  address within a few minutes may have to wait for the last one.

**Tested:**

| What | How |
|---|---|
| The codes | the vectors of RFC 6238 and RFC 2202, and base32's of RFC 4648 |
| Each row of §2.2, for all three stores | five rules more in `ceeauth_conformance`, 31 in all; eight callers at once with one code, with one recovery code and with the last three tries; logins with the password while the second factor is turned on |
| The flows | each way to a session with the second factor on and no code; a password thief who wants to turn it on; guessing up to the hundredth; keys changed, lost and missing |
| The databases | version 1 brought up to date, with its users; what the tables refuse; turning it on with every allocation failing in turn (200) and every wait cancelled (11 in SQLite, 154 in PostgreSQL) |
| Several processes | `tools/store_race.py`: six processes, 200 rounds, one winner of each code and each recovery code, and ten tries out of 1200 |
| The picture | read back by the reader in `qrcode`, and each module compared |
| A real browser | the whole way in the example, in Chrome |
| The tests | `tools/mutate.py` breaks each of these rules, for each store |

**Not tested:** an authenticator app on a real phone.

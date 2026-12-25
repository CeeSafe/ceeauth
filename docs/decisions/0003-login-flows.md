# ceeauth ADR 0003 — The login flows

- Status: accepted by the owner 2026-12-24, as built (§7), with the first answer to each question in §6.
- Scope: `ceeauth` (`Auth`, `PasswordHasher`, `Mailer`, `AuthSettings`) and `ceeauth_password` (`Argon2Passwords`).

## 1 Context

Phase 1 of decision 0001: signing up, logging in, sessions, resetting a password and verifying an address. The storage
interface has the operations. These are the flows that put them together, without HTTP, which is phase 2.

## 2 Decision

1. **`Auth` has the flows,** over a store, a `PasswordHasher`, a `Mailer` and settings. Each returns an enum of what a
   user can do something about; `AuthError` is for what they cannot.
2. **Signing up takes an address and no password.** The mail has a link, and the password is chosen with it. So a
   password only ever comes from the mailbox. Where a sign-up form takes a password, an attacker can sign up with a
   victim's address and a password of their own, and wait for the victim to verify it.
3. **What is true of an address is only said in its mailbox.** Signing up, asking for a reset and changing an address
   answer `Sent` whether there is an account or not, and no sooner than after half a second. A login hashes a password
   also when there is no account, or none with a password, and says `Refused` for every reason.
4. **Throttles come before the hash,** by network address and by account, in the store. An account that does not exist
   is throttled like one that does. A right password gives the account its tries back, and not the address, or an
   attacker could log in to an account of their own in between. Guessing with a stolen session (`confirmLogin`,
   `changePassword`) counts as logging in.
5. **A mailbox is always a way in.** Choosing a password by link opens a session at once, and does not pass the login
   throttles, so whoever keeps an account waiting cannot keep its owner out.
6. **`changeEmail` asks for a login in the last 15 minutes, and `confirmEmail` for a session of the same user.** A link
   to a mistyped address reaches a stranger, whose click must not make the account theirs. The old address is told.
   *Decision 0005 §2.5 adds a link to the present address, which comes first.*
7. **A token is 32 random bytes in hexadecimal.** The store gets its SHA-256.
8. **`Argon2Passwords` hashes on worker threads,** so many at once and so many waiting, and answers `Busy` beyond that.
   It writes the PHC string format, refuses stored costs above 1 GiB, and a hash at another cost is made again at the
   next login.
9. **A mail that cannot be sent is the mailer's to deal with.** `Mailer.send` returns nothing: an error that only
   addresses with an account can cause would tell which have one.

## 3 Alternatives

- **A password when signing up,** taking effect only when the link is opened in the same browser: a step fewer for the
  user, but a link opened on another device fails, and it takes one more table.
- **Returning the mail to the caller** instead of a `Mailer`: then every application would hold in its hands whether
  there was one, and most would say so.
- **Locking an account after some failures:** anybody could lock out anybody.

## 4 Consequences

- Whoever tries an account all the time, from many addresses, keeps password logins to it waiting. Sessions that are
  open go on, and the mailbox is a way in (rule 5). Remembering devices that logged in before would help more.
- An address that signs up and never opens the link leaves a user without a password in the store.
- Passwords are compared by their bytes: `é` typed as one character and as two are different passwords. Unicode's
  normal form is in CeeSafeLibs, and the core has no dependencies; a `PasswordHasher` can apply it.
- There is no check against lists of leaked passwords yet. An application can make it before calling.
- Inviting to an organisation has no flow yet: an application makes the token itself, or waits for it.

## 5 Testing

`tests/auth.cee` runs the flows with a clock, a mailbox and a hash of its own, which counts how often it is asked.
`password/tests/hasher.cee` reads hashes that the reference implementation wrote, and logs in with Argon2id.
`tools/mutate.py` breaks both.

## 6 Questions for the owner

The owner accepted the first answer to each on 2026-12-24.

1. Signing up with an address first and the password by link (built), or with both in one form?
2. At least 15 characters for a password (built: what NIST SP 800-63B-4 asks for where there is no second factor), or
   fewer, such as 12 or 8? It is `AuthSettings.passwordLength`.
3. Sessions of 30 days that end after 7 days unused (built), or shorter?

## 7 As built

2026-12-24, with ceesafec 0.95.121. All tests pass on Windows 11 and on Ubuntu (WSL). The sweeps of the flows, with an
allocation failing in 2214 places and with waits cancelled, found nothing. The flows' tests also ran under ASan and
UBSan on Ubuntu, a few small edits before the end; the hasher's have not. `sessionsAreAnsweredWhole` was added after
that, and has run on Windows only, with its own sweep of failing allocations.

`tools/mutate.py` has 142 mutations, 46 of them new here, and the tests catch every one. One was missed at first: no
test had a stored hash cut to between 4 and 15 bytes, which `readPhc` refuses.

**Refused logins are noted once a minute for each network address** (2026-12-25). Before, each refusal by a throttle was
a row in the audit log, so whoever went on trying could fill the database. The line says that an address is kept
waiting, not how often it tried.

Two mistakes of others' and ours came up. `cl` compiles some async functions wrongly
([msvc-optimizer.md](../msvc-optimizer.md)), so `src/auth.cee` avoids the form that it does not get right. And the
count that `endSessions` returns has expired rows in it, so `endOtherSessions` does not pass it on.

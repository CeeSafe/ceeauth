# ceeauth ADR 0006 — Passkeys

- Status: accepted by the owner 2026-12-24, with the first answer to each question in §6. Built (§7).
- Scope: phase 4 of decision 0001: logging in with a passkey (WebAuthn Level 3, a W3C Recommendation since
  2026-08-25).

## 1 Context

A false page can ask for a password and a code and use both at once. Nothing that a user can read and type stops that.

A passkey does. The user's device keeps a private key for one site and signs what the site sends it. The browser says
which site is asking, so a false page gets no signature that is good for the real one. The user only unlocks the
device, with a finger, a face or a PIN. A stolen database has public keys in it, which log nobody in.

**But a passkey beside a password stops no phishing by itself.** The false page asks for the password. So this
decision has two parts: passkeys, and a switch with which a user makes the password no longer enough (§2.5).

A passkey can also do harm. Whoever adds one of their own to somebody's account has a way in that a new password does
not close.

## 2 Decision

### 2.1 What the user sees

- **Adding one:** the user is logged in, opens a link that is mailed to them, unlocks the device, and gives the
  passkey a name ("My phone"). Up to 20 of them.
- **Logging in:** they choose the passkey that the browser offers in the address field, or press "Log in with a
  passkey", and unlock the device. No address, no password and no code.
- **Proving again who they are,** as before a change of the address: the same.
- **Their account page** lists the passkeys: the name, when each was added and last used, and whether it is copied to
  their other devices. They can rename and remove them.
- **"Only log in with a passkey":** a switch, off until they turn it on.

Whoever does not add a passkey notices nothing but a button.

### 2.2 A passkey is enough by itself

The library always asks for user verification, and refuses an answer without it. So a passkey is two factors: the
device, and what unlocks it. It logs in a user with an authenticator app too, and no code is asked for.

The site is not asked who the user is: the browser shows what it has, and the answer says whose it is. So nobody
learns from it whether an address has an account, or a passkey.

### 2.3 The store decides, as with codes

`Proof` gets a case, and the table of 0005 §2.2 becomes this:

| Proof | Accepted when |
|---|---|
| `Password` | the user has neither an app nor the switch of §2.5 on |
| `Code(step)` | they have an app, the switch is off, and no code of this time step or a later one was used |
| `Recovery(digest)` | they have an app or the switch on, and this code is not used up; it is then |
| `Passkey(id, challenge, counter)` | the passkey is theirs, the challenge is good and for this, and the counter has gone up |

- **The challenge is used up in the transaction that opens the session,** so an answer logs in once, also when it is
  sent twice at the same moment.
- A passkey that was removed while its answer was on the way opens nothing.
- **The counter:** many passkeys always say 0, and then it means nothing. If one has counted before, an answer that is
  not higher is refused, and the user is mailed: there may be a copy of it. The standard leaves this to the site.

`AuthStore` gets about seven methods, for challenges, for passkeys and for the switch, and both databases get two
tables with one more step of `migrate`. A passkey's id belongs to one user only, which the tables enforce too.

### 2.4 Adding one needs the mailbox

As with a second factor (0005 §2.4): a recent login, and a link that is mailed to the user, with a `Purpose` of its
own. The link stays good until a passkey is added, for whoever closes the browser's window by mistake.

- Without it, a stolen password would be enough for a way in that lasts after the owner has changed it.
- A user with an app, or with the switch on, needs no link: their recent login has more than a password in it.
- **The store asks for the link** when it adds the passkey, so no flow can leave it out.
- The user is mailed when one is added or removed, and the name is in the mail.
- **Removing one ends every other session,** since the usual reason is a lost device.

**After a password that was chosen by mail, passkeys stay.** Forgetting the password is what happens to people who
always use a passkey. But if somebody else was in the account, one of the passkeys may be theirs. So the form for the
new password has a box, "Remove my passkeys too", and `resetPassword` does it in the same transaction. For a user with
an app or with the switch on it does nothing, because the mailbox alone must not take away what protects them from it.

### 2.5 Only with a passkey

With the switch on, a password logs in with a recovery code and no other way. A code from an app no longer does, since
a false page can ask for it.

- **It is turned on with a passkey,** in the same step, so nobody turns it on who cannot use one.
- The user gets ten recovery codes, as in 0005 §2.8, if they have none. If they have them, the old ones stay.
- A link by mail changes the password and does not log in, as with an app.
- The last passkey cannot be removed while the switch is on.
- If the only passkey is on one device, the page advises a second one before the switch.
- `login` answers `NeedsPasskey` after a right password.
- Turning it off takes a recent login, which with the switch on is a passkey or a recovery code.
- `AuthStore.dropSecondFactor`, with which an application helps somebody who has lost everything, turns it off too.

A recovery code can still be asked for by a false page, together with the password. It is good once, and the user is
mailed. That is the price of a way back.

### 2.6 What is checked

Everything that chapter 7 of the standard asks for, and these where it leaves a choice:

| What | Choice |
|---|---|
| The page's origin | exactly the site's. No subdomain, and no page inside a frame |
| The site's name in a passkey (RP ID) | the host of the site's origin, unless the application gives another |
| Kinds of keys | ECDSA P-256, Ed25519, and RSA for older Windows computers |
| Who made the device (attestation) | not asked for. NIST SP 800-63B-4 advises against demanding it from the public |
| The user's name in a passkey | their address, to tell accounts apart; the handle is `User.id`, which is random |
| A challenge | 32 random bytes, good for 10 minutes; its SHA-256 is stored |
| Whether it may be copied to other devices | noted and shown. It may never change, and an answer where it has is refused |

**The RP ID cannot be changed later:** every passkey of the site would stop working. An application that is at
`app.example.com` today and may move to `www.example.com` has to choose `example.com` before its first user. Then
every other subdomain can ask for its passkeys too, but its answers are refused because of the origin.

### 2.7 Trying again and again

Signatures cannot be guessed. So logging in with a passkey is throttled by network address and not by account, and
**somebody who keeps an account's password logins waiting (0003 §4) does not keep its passkeys waiting.**

Each visit to the login page stores a challenge, which anyone can cause. The throttle by address limits it, and
`purge` removes what is old, as with the throttles themselves.

### 2.8 Where it goes

- **`ceeauth_passkey`,** as decision 0001 planned: it reads what the browser sends (JSON, CBOR) and checks the
  signature. It uses `ceetls` and the `json` of CeeSafeLibs.
- **The flows are in the core,** which goes on needing the standard library only. They reach the package through an
  interface, as they reach the password's hash: `auth.withPasskeys(site, passkeys)`. An application without passkeys
  does not compile any of it.
- `changePassword` gets a sibling that takes a passkey in place of the old password.
- `ceeauth_http` gets these routes:

| Route | What it does |
|---|---|
| `POST /login/passkey/options`, `POST /login/passkey` | a challenge; logs in |
| `POST /confirm-login/passkey/options`, `POST /confirm-login/passkey` | the same for a recent login |
| `GET /passkeys` | the list, and whether the switch is on |
| `POST /passkeys/link` | mails the link |
| `POST /passkeys/options`, `POST /passkeys` | a challenge; adds the passkey |
| `POST /passkeys/{id}`, `DELETE /passkeys/{id}` | renames; removes |
| `PUT /passkeys/only`, `DELETE /passkeys/only` | the switch |
| `GET /passkeys.js` | the browser's part |

- **The browser's part is a script,** since a page cannot reach passkeys without one. The library has it, about a
  hundred lines without dependencies, so that applications do not each write their own. A `Content-Security-Policy` of
  `script-src 'self'` allows it.
- The example gets the button, the list and the switch.

## 3 Alternatives

- **A passkey only as a second step, after the password.** Simpler to explain next to codes. But the user types more,
  the password can still be taken and tried elsewhere, and it protects no better than the switch.
- **The password stops working as soon as there is a passkey,** without a switch. Safest, and it locks out whoever
  tries a passkey on a device that they then lose.
- **Challenges in a signed cookie,** with nothing stored for a visitor. It needs a key on the server, and the used
  ones have to be stored anyway, or an answer is good twice.
- **OpenSSL for the signatures.** Reviewed by many, and C code that every application would have to have installed.
  The interface allows it: somebody can write that package later.
- **Comparing the browser's JSON with a fixed text** instead of parsing it, which the standard allows. Chrome writes
  into some of its answers that sites should not do it (§5).
- **Adding a passkey silently after a login with a password,** which newer browsers can do. More people would have
  one. It would go round §2.4, and the user would not know.

## 4 Consequences

- **ceeauth will rely on `ceetls` for logins,** in applications that turn passkeys on. ceetls says that it has had no
  outside review. A mistake in its check of signatures would let somebody in as anybody. It is tested with Google's
  Wycheproof vectors, and §5 adds the standard's own.
- **Without the switch, phishing works as before.** The page has to say so in words that people understand.
- Whoever synchronises passkeys trusts Apple, Google or their password manager with the account.
- Whoever can unlock the user's device, such as a child who knows the PIN, can log in.
- **The RP ID is for good** (§2.6).
- Somebody with the switch on who loses the passkeys and the recovery codes is out, as in 0005 §4.
- An application cannot use `ceeauth_passkey` and `httpserver_auth` together until they ask for the same revision of
  `ceetls`: the limit of 0004 §4, now also with SQLite.
- Passkeys work on `https://` sites, and on `localhost` for development.
- Stores that others wrote need the new methods.
- **Left for later:** accounts without a password at all; an organisation that demands passkeys of its members; apps
  that are not web pages; one passkey for several domains.

## 5 Testing

**Tried for this decision,** with ceesafec 0.95.121 on Windows 11, in programs that were thrown away:

| Tried | Result |
|---|---|
| Three of the standard's test vectors (P-256, RSA, Ed25519), checked with `ceetls` | right; refused with one bit changed |
| Passkeys of the same three kinds, made by Chrome with its virtual device, checked with `ceetls` | right; refused with one bit changed |
| Logging in without naming the user first, in Chrome | works, and says whose passkey it is |
| Another subdomain asks for the site's passkey, in Chrome | refused by the browser (`SecurityError`) |
| ceeauth, `ceeauth_http`, both databases, `ceetls` and `json` in one program | resolves and type-checks |

In these trials the CBOR was read by a script; the reader in CeeSafe is still to be written.

**To be built with it:**

- All test vectors of the standard for the three kinds of keys, and what must be refused: each field of §2.6 wrong in
  turn, answers cut short at every byte, CBOR that is nested, too long or has a key twice, and random bytes.
- New rules in `ceeauth_conformance`: every row of §2.3, one answer sent by eight callers at once, a passkey removed
  while it logs in, one that another user has already, and the switch turned on while a password logs in.
- The flows: a password thief gets no passkey, a mailbox thief does not pass the switch, and each way to a session
  with the switch on and no passkey.
- `tools/mutate.py`, the sweeps and `tools/store_race.py`, for all three stores.
- The whole way in Chrome with its virtual device, and a false page that hands everything on to the real site.
- A real phone, and Safari and Firefox, which the owner would have to try.

## 6 Questions for the owner

The first answer to each is what §2 describes. The owner accepted all five on 2026-12-24.

1. A passkey logs in by itself (§2.2), or only after the password?
2. The switch "only log in with a passkey" now (§2.5), or passkeys first and the switch later? Without it, false pages
   go on working.
3. A link by mail to add a passkey (§2.4), or a recent login only, and one step fewer?
4. After a password chosen by mail (§2.4): a box to remove the passkeys, or always remove them, or always keep them?
5. `ceetls` for the signatures (§4), or OpenSSL?

## 7 As built

All of it is there: the flows in `ceeauth`, `ceeauth_passkey`, both databases (version 3 of their tables), the routes,
the script, and the example.

**What §2 does not say, or has otherwise:**

- **Turning the switch on always gives ten new recovery codes,** and the old ones end. §2.5 kept them. But then the user
  may have none left that they know of, and the store cannot tell.
- Turning the app off leaves the switch on, and the other way round. `AuthStore.dropSecondFactor(user, null)` turns all
  of it off.
- The store checks more than the table of §2.3 says when a passkey is added: the session is still there and is the
  user's, and the link is theirs. What is refused uses up neither the link nor the challenge.
- Adding a passkey counts with the other questions and answers of an address. A wrong one is noted, and had no limit at
  first.
- **A challenge for a login is not bound to a browser.** Whoever has the whole answer can use it once, from anywhere. To
  get one, somebody has to be in the page or in the connection already.
- The origin that is given to `PasskeySite.create` has to be written as browsers write it: `https://x:443` is refused,
  since no browser says that. `AuthSite.create` refuses an `Auth` whose passkeys are for another origin.
- A page in a frame of another site is refused, and so is any answer with `topOrigin`.
- CBOR is read strictly: one form of each number, no key twice, no tags, eight levels, 64 entries of a map. The order of
  a map's keys is not looked at, except that a key's kind comes before its numbers.
- Extensions are skipped. Nobody asked for any.
- A name has up to 100 bytes, and what is longer is cut off after a letter. Control characters are refused.
- The mail about a copy goes out as often as other mails to one address, so that whoever has the copy cannot fill the
  mailbox.
- Bodies with an answer may have 16 KiB, since the name of a passkey may have 1023 bytes. The others stay at 8.
- **One route more:** `POST /change-password/passkey`. New codes: `needs-passkey` (401 or 403), `passkey-refused` (401
  for a login, else 403), `too-many-passkeys` and `last-passkey` (409), `bad-name` (400).
- The script is longer than §2.8 said, about 160 lines with its comments. Its `offer()` is what shows passkeys in the
  field for the address; it asks for a new challenge before the old one ends.

**Tested:**

| What | How |
|---|---|
| Reading and checking answers | the standard's 15 examples (§16), and what Chrome made with each of the three kinds of keys; every field wrong in turn; cut short at every byte; 3000 random changes; every allocation failing |
| Each row of §2.3, for all three stores | five rules more in `ceeauth_conformance`, 36 in all; eight callers at once with one answer |
| The flows | a password thief who wants to add a passkey, a mailbox thief before the switch, and each way to a session with the switch on |
| The databases | versions 1 and 2 brought up to date, with their users; what the tables refuse; failures and cancelled waits |
| Several processes | `tools/store_race.py`: six processes, one winner of each answer and of each link to add a passkey |
| A real browser | `tools/browser.mjs`, in Chrome with its virtual device: the whole way in the example. A page of another server on the site's own host gets an answer and hands it on, and it is refused; pages of a sibling subdomain and of another site get none |
| A real passkey | by hand on 2026-12-24, in Chrome 159 on Windows 11: adding it, logging in with the button and from the field for the address, the switch, and the password refused after it |
| The tests | `tools/mutate.py` breaks each of these rules, for each store, in the reader and in the routes |

**Not tested:** a phone or a security key, and Safari and Firefox.

# Threat model

What ceeauth is to defend, against whom, and where. "Built" is in the code now. "Phase N" is planned in
[decision 0001](decisions/0001-foundations.md) and **not there yet**: an application cannot rely on it.

## What is protected

Accounts (who can act as a user), passwords (also for the other sites where the same one is used), session and
one-time tokens, and whether a person has an account at all.

## Who attacks

| Attacker | Can | Cannot, by assumption |
|---|---|---|
| A client on the internet | send any request, many at once, from many addresses | read the server's memory or storage |
| Somebody with a list of leaked passwords | try them, slowly, from many addresses | |
| A thief of the database | read every row, now or in an old backup | change rows, read the process |
| Another site the user visits | make the browser send requests | read the replies |
| Somebody with a stolen cookie | act as that session | |
| Somebody who reads an old mailbox | use links that are sent there | |
| A member of one organisation, or somebody who was removed from it | send any request with their own session | |

Not defended against: whoever runs code in the server's process or can write to its database, malware on the user's
device, and, for a user without a second factor, a mailbox that the attacker reads at the time of a reset.

## Threats and defences

| Threat | Defence | State |
|---|---|---|
| Stolen database: tokens | only SHA-256 digests of random tokens are stored | built |
| Stolen database: passwords | Argon2id, 19 MiB and two passes | built |
| Session used after logout, password change or disabling | sessions are rows; those methods remove them | built |
| Login finishing after the password changed | the epoch, checked by `createSession` | built |
| One-time token used twice, or by two requests at once | used up in the transaction that acts on it | built |
| Reset link sent to an address the user has left | refused when stored, ended when the address changes | built |
| Token for one purpose used for another | the purpose is part of the lookup | built |
| Session that never ends | idle and absolute limits; use does not move the absolute one | built |
| Another user's session ended by guessing its name | `endSessionOf` takes the user too | built |
| A member raising their own role, or acting after losing it | the role of whoever asks is read in the transaction of the change | built |
| A removed member coming back | their invitations end, and any to their address | built |
| Joining with an address that is not theirs | an invitation needs the address verified before, and verifies nothing | built |
| An organisation left without an owner, also by two leaving at once | refused in the transaction | built |
| One organisation's data shown to another | `AuthStore.member` says who belongs; **naming the organisation in every query is the application's part** | lookup and middleware (`RequireRole`) built |
| Session fixation | a new token at login, and when the user proves who they are again | built |
| Password guessing, credential stuffing | throttles by account and by address, in the store that all processes share | built |
| Locking somebody out on purpose | throttles slow down and never lock; a link by mail is a way in that they do not close | built |
| Finding out who has an account | same words and a least time for what sends mail; a hash is computed for unknown addresses too | built |
| Exhausting memory or threads with logins | a limit on hashes at once, and throttling before hashing | built |
| Account made in advance with the victim's address | a password is only chosen by a link from the mailbox | built |
| A stolen password used to move the account to another mailbox | it takes a link that was mailed to the present address, which the store asks for (0005 §2.5) | built |
| Link to a mistyped address opened by a stranger | it needs a session of the user who asked for it | built |
| Guessing the password with a stolen session | counted with the tries at logging in | built |
| CSRF, also of the login itself | requests from another origin are refused, also those of a sibling subdomain (0004 §2.4); `SameSite` cookies | built |
| Cookie read by script or over plain HTTP, or set by a subdomain | `HttpOnly`, `Secure`, `__Host-` | built |
| A token of a link in a log or a `Referer` | it comes after a `#`, which browsers send to nobody (`AuthSite.link`) | built; the page is the application's |
| A store that fails taken for "nobody is logged in", or for a login | 503, and nothing passes | built |
| Many clients behind a proxy throttled as one, or a client that makes up its address | the proxy of the same machine is believed, and only when the application says that there is one | built |
| Another machine that answers for the PostgreSQL server | no connection without a certificate for its name (`verify-full`), unless the application says that it trusts the network | built |
| A session or a password brought back by a power cut | SQLite with `synchronous=FULL`; PostgreSQL's `synchronous_commit` is the administrator's, and on unless they turn it off | built; tested with killed processes, not with a power cut |
| Stolen password, or mailbox | a user may turn codes from an app on ([decision 0005](decisions/0005-second-factor.md)); the store opens no session without one | built |
| A code used twice, or by two requests at once | used up in the transaction that opens the session | built |
| Guessing codes after a right password | five tries, then one a minute; after 100 wrong ones in a row the app's codes stop; the user is told at the fifth | built |
| A second factor turned on by a password thief, to keep the owner out | it takes a link that was mailed to the user | built |
| A second factor turned off with a stolen session and password | what makes a login recent asks for a code too | built |
| Stolen database: the apps' secrets | sealed with a key that the application keeps elsewhere, each under a key of its own for its user | built |
| Stolen database: recovery codes | SHA-256 of 80 random bits and the user's id | built |
| A false page that asks for the password and the code and uses them at once | passkeys ([decision 0006](decisions/0006-passkeys.md)), **for a user who has turned the password off** (`requirePasskeys`) | built |
| A passkey's answer used twice, by two requests at once, or for something else | the challenge is good once, for one purpose and one user, and is used up in the transaction that acts on it | built |
| An answer that a page of another origin got | the origin that the browser signs has to be the site's own; a page in another site's frame is refused | built |
| A passkey added by a password thief, as a way in that lasts | it takes a link that was mailed to the user, or a second factor; the user is told | built |
| A passkey of somebody who was in the account before a reset | the form for the new password has a box that removes them all | built |
| A lost device | removing its passkey ends every other session; the device asks for a finger, a face or a PIN | built |
| A copy of a passkey | a counter that does not go up is refused and the user told. Most passkeys count nothing | built |
| Stolen database: passkeys | there are public keys in it only | built |
| The mailbox used to get past the switch | a reset does not log in, and does not remove passkeys then | built |
| Taking an account by having a provider say its address | what a provider says of an address is not believed: a link is mailed to it, and is good only in the browser that began ([decision 0007](decisions/0007-other-providers.md)) | built |
| An answer of a provider that is another browser's, another provider's, or used before | `state`, `nonce` and PKCE come from a cookie of the browser; the issuer is compared; each step of a visit happens once, in a transaction | built |
| A forged token of a provider, or one for another application | the signature is always checked, with keys that the provider publishes over TLS; the issuer, the audience, the times | built |
| A provider used to get past a second factor, or the switch | the store asks for the code after a provider too, and lets nobody with the switch in | built |
| A provider connected by a password thief, as a way in that lasts | it takes a recent login, and a link that was mailed to the user or a second factor; the user is told | built |
| A provider connected by somebody who was in the account before a reset | the box that removes the passkeys removes these too | built |
| Stolen database: other providers | there is who somebody is there, and no token. The secrets of a visit are not in it, only a digest | built |
| Filling the audit log without an account | what is refused is throttled by address before it is noted: logins, passkeys, and each answer or code after a provider. That an address is kept waiting is noted once a minute | built |
| The site sending users elsewhere after a login | the page is the application's own, and no request names it | built |

## Known limits

- **Nobody outside has reviewed any of this,** Argon2id included.
- The second half of Argon2id's first pass, and later passes, read memory at places that depend on the password. That
  is the algorithm, chosen to cost attackers more; a neighbour who sees the cache might learn something.
- A request that traps does not run its `drop`s, so secrets it held stay in memory until that is used again.
- Whoever has lost their old mailbox cannot change their address by themselves. The application has to help them, and to
  make sure of who is asking. So can nobody who has a second factor and has lost the phone and the recovery codes log in.
- **A second factor is each user's choice,** and whoever has not turned it on has the password and the mailbox only. An
  organisation cannot demand it of its members yet.
- **Codes from an app do not stop phishing, nor does a passkey as long as the password logs in too.** With the switch on,
  a false page can still ask for the password and a recovery code. That is good once, and the user is told.
- Whoever can unlock the user's device can use its passkeys. Passkeys that are on all of somebody's devices are as safe as
  their account with Apple, Google or their password manager.
- A passkey is good for one RP ID. A site that changes it loses all of them.
- The challenge of a login is not bound to the browser that asked for it. Somebody who takes a whole answer on its way,
  which takes breaking HTTPS or a script in the page, can use it once.
- If the application loses its key, every app's codes stop working. Whoever has both the key and the database can make
  everybody's codes.
- Somebody who has the password can stop the codes of the app within two hours. The user has been told by then, and
  their recovery codes work.
- What a logged-in user does is noted each time, also when it is the same again and again, such as ending all other
  sessions. `purgeEvents` removes what is old; an application that lets anybody sign up may want a limit of its own.
- An audit event can be lost: it is written after what it tells of, and its failure stops nothing.
- **ceetls, CeeSafe's TLS library, says it has had no outside review.** `ceeauth_passkey` checks signatures with it: a
  mistake there could let somebody in as anybody. An application without passkeys does not use it, unless it serves HTTPS
  with it.
- **Whoever gets into a user's account at a connected provider is in here too,** unless the user has a second factor. Being
  logged out or removed there does not end a session here.
- With providers, `ceetls` also decides who is Google, if the application gives `Web` its connector: a mistake there could
  let a false server answer for a provider.
- A provider knows when each of its users logs in here.
- For Google, proving again who one is shows only that the browser is still logged in there: its tokens do not say when
  the user last gave a password.
- Somebody who keeps trying an account from many addresses keeps password logins to it waiting (decision 0003 §4).
- How long the answer to a login takes shows a little of the store's work, and of hashes that were made at another cost.
- A script that runs in one of the site's own pages can do what the user can. ceeauth cannot see that; the application
  sends a `Content-Security-Policy`, as the example does.
- `SqliteStore` is built on an SQLite engine in CeeSafe that is young. Its files are checked with the original SQLite in
  `tools/store_race.py`.
- **A backup that is restored brings back what had ended since:** sessions, links, old passwords. After a restore, end
  every session and token.
- `MemoryStore` is for tests and development: worker processes do not share it, so neither sessions nor throttles hold
  across them.

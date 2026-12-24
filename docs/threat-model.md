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
| A false page that asks for the code and uses it at once | passkeys | phase 4 |
| Taking an account through another provider | never joined by an unverified address | phase 5 |

## Known limits

- **Nobody outside has reviewed any of this,** Argon2id included.
- The second half of Argon2id's first pass, and later passes, read memory at places that depend on the password. That
  is the algorithm, chosen to cost attackers more; a neighbour who sees the cache might learn something.
- A request that traps does not run its `drop`s, so secrets it held stay in memory until that is used again.
- Whoever has lost their old mailbox cannot change their address by themselves. The application has to help them, and to
  make sure of who is asking. So can nobody who has a second factor and has lost the phone and the recovery codes log in.
- **A second factor is each user's choice,** and whoever has not turned it on has the password and the mailbox only. An
  organisation cannot demand it of its members yet.
- **Codes from an app do not stop phishing.**
- If the application loses its key, every app's codes stop working. Whoever has both the key and the database can make
  everybody's codes.
- Somebody who has the password can stop the codes of the app within two hours. The user has been told by then, and
  their recovery codes work.
- An audit event can be lost: it is written after what it tells of, and its failure stops nothing.
- ceetls, CeeSafe's TLS library, says it has had no outside review. ceeauth does not use it; an application that
  serves HTTPS with it has that risk as well.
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

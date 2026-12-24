# ceeauth ADR 0002 — Organisations

- Status: accepted by the owner 2026-12-24, as built (§7), with the first answer to each question in §6.
- Scope: `ceeauth` (types, `AuthStore`, `MemoryStore`) and `ceeauth_conformance`.

## 1 Context

Applications whose customers are companies or teams need to know which of them a user belongs to, and who in each may
add and remove people. It has to come before the login flows and the database stores of phases 1 and 2, because it
changes the storage interface, and because deleting or disabling a user touches both.

## 2 Decision

1. **An account is one person's, and belongs to any number of organisations.** An address has one account in the whole
   store, with one password. `Member` says which organisation, which user, which `Role` and since when.
2. **Three roles, for managing people only.** An `Owner` manages everybody and may delete the organisation; an `Admin`
   manages those whose role is `Member` and may rename it; a `Member` manages nobody. `Role.manages` is the whole rule,
   for every store to share. What members may do with an application's own things is not in this library.
3. **Who asks is checked with the change.** Methods take `by`, and read that user's role in the same transaction, so an
   admin who is being removed cannot finish something they began. Null is the application itself, as for an operator's
   console.
4. **An organisation always keeps an owner who is not disabled.** `setRole`, `removeMember` and `deleteUser` answer
   `LastOwner` instead. `setDisabled` is the exception: an account that was broken into can always be stopped, and the
   application can then name another owner.
5. **People join by an invitation to an address.** Accepting it takes an account whose *verified* address is the one
   invited. The token does not verify the address: whoever invites is often shown the link to copy, and could otherwise
   claim an address that is not theirs.
6. **What somebody sent ends with their right to send it.** When a member is removed, lowered, disabled or deleted, the
   invitations that they may no longer send end. Removing a member also ends an invitation to their own address.
7. **A session names no organisation.** A request says which one it is about (in its path, say) and the application
   asks `AuthStore.member` each time, so that removing somebody works at once. It costs one lookup a request.
8. **Outsiders are told `Missing`,** not `Forbidden`, about an organisation that exists.
9. **Events** have `organization` and `by`, who did it when that is not the user it is about.

The signatures are in `src/store.cee`: `createOrganization` to `acceptInvitation`, and `eventsOfOrganization`.
`deleteUser` returns a `Change` now, and no longer a `bool`.

## 3 Alternatives

- **An account for each organisation,** so that one address may have several, each with its own password: complete
  separation, but somebody in two organisations has two passwords, and every login has to know the organisation first.
  An application that needs this can give each tenant a store of its own.
- **The organisation in the session:** saves the lookup, but a removed member keeps their access until the session
  ends, and two browser tabs cannot be in two organisations.
- **Roles that the application names:** then the library cannot tell who may manage whom, which is the part worth
  sharing. An application can keep more beside the membership.
- **An interface of its own for organisations:** `deleteUser` and `setDisabled` have to change both in one transaction.

## 4 Consequences

- **The library does not keep one tenant's data from another's.** It says who is a member; every query of the
  application must still name the organisation it is for. This is the likeliest hole in an application with tenants.
- A database store has to lock the organisation before it counts owners. Two owners who leave at the same moment each
  see the other staying, and transactions that only read those rows let both go.
- `AuthStore` has 39 methods, 15 of them for this.

## 5 Testing

Seven more rules in `ceeauth_conformance`, 24 in all. The last has two owners leave, step down and delete their
accounts at the same moment, and eight requests accept one invitation. `tools/mutate_store.py` breaks these rules too.

## 6 Questions for the owner

The owner accepted the first answer to each on 2026-12-24.

1. One account in many organisations (built), or an account for each organisation?
2. Are `Owner`, `Admin` and `Member` enough for managing people (built)?
3. May an admin manage other admins? Built: no, only an owner does.

## 7 As built

2026-12-24, with ceesafec 0.95.121. All tests pass on Windows 11 and on Ubuntu (WSL); the sweeps, run on Windows,
found nothing. The suite catches all 96 mutations, 46 of them new here. One has owners look in one transaction and
leave in another, and only the last rule notices it. Stepping down and deleting an account at the same moment have
checks of the same kind, but no mutation yet.

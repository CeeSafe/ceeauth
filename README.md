# ceeauth

Accounts, logins and sessions for [CeeSafe](https://ceesafe.github.io/CeeSafe/) applications.

**Not ready to protect anything.** This is phase 0: the foundations, without a login. Nobody outside has reviewed it.

| Package | What it has now |
|---|---|
| `ceeauth` (this directory) | `User`, `Session`, `OneTimeToken`, `Event`; `Organization`, `Member`, `Invitation`; the storage interface `AuthStore`; `MemoryStore`, for tests and development |
| [`conformance`](conformance) | the rules of `AuthStore` as checks for any store |
| [`password`](password) | Argon2id (RFC 9106) |
| [`tools`](tools) | `argon2_bench` times password hashing; `mutate_store.py` checks the conformance suite |

- [Threat model](docs/threat-model.md): what is defended, and what is not yet
- [Decisions](docs/decisions/README.md): the plan, and why it is so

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
python3 tools/mutate_store.py       # slow: builds the suite once for each mutation
```

## Licence

GPL-2.0-only ([COPYING](COPYING)).

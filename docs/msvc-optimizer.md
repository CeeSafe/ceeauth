# MSVC's optimiser and optionals after `await`

Found on 2026-12-24 with ceesafec 0.95.121 and Visual Studio's `cl` 14.52.37025, on Windows 11 x64.

**A program in safe CeeSafe can crash, or get wrong values without any error, when `cl` compiles it with
optimisation,** which is what `ceesafec build` and `ceesafec test` do on Windows when neither clang nor gcc is there.
What does it is an async function that unwraps an optional struct with `?? { return …; }` after an `await`, and returns
it inside an enum. The program below prints `[a device]` when it is right.

| Compiled by | Result |
|---|---|
| `cl /O2` (the default), `/O1` | crash, or an empty string |
| `cl /Od`, `/Ob0`, `/Og-` | right |
| gcc on Ubuntu, also with ASan and UBSan | right |
| `ceesafec run --interp` | right |

The C that ceesafec writes for it is a row of plain struct copies, and reads as correct. With the results above, that
points at `cl`'s optimiser and not at ceesafec. It is not proven, and we have reported it to nobody yet.

**What to do:** build with `--cflag /Od`, or install clang, which ceesafec prefers when it finds it (not tried here). In
ceeauth, `src/auth.cee` uses `match` in the two places that hit this, with a comment. Other flows there still unwrap with
`??`; `cl` 14.52 compiles those right, and the test `sessionsAreAnsweredWhole` compares the session that each flow
answers with, so another version of `cl` that does not would show there. Linux with gcc is not affected.

```ceesafe
public struct Part { public key: [u8; 32]; public device: String; public a: i64; public b: i64; public c: i64; }
public struct Whole { public token: String; public part: Part; }
public enum Outcome { Done(Whole), Refused, Wait(u64) }
public fn whole() -> Result<Whole, AllocError> => Ok(Whole {
    token: String.from("a token that is long")?,
    part: Part { key: [1u8; 32], device: String.from("a device")?, a: 1, b: 2, c: 3 },
});
public async fn maybe() -> Result<Whole?, AllocError> => Ok(Some(whole()?));
public async fn unwrapped() -> Result<Outcome, AllocError> {
    let w = await maybe()? ?? { return Ok(Outcome.Refused); };
    return Ok(Outcome.Done(w));
}
fn main() {
    match (Async.run(unwrapped())) {
        Ok(r) => { match (borrow r) { Outcome.Done(w) => { let d = w.part.device.view(); Console.writeLine($"[{d}]"); } _ => {} } }
        Err(_) => {}
    }
}
```

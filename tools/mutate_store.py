#!/usr/bin/env python3
"""Checks the conformance suite itself: each mutation below breaks one rule of AuthStore in a copy of the in-memory
store, and the suite must fail on every one of them.

usage: python3 tools/mutate_store.py [TEXT]     only the mutations whose name contains TEXT
"""
import pathlib, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent

# (name, the text in src/memory.cee, what replaces it, which occurrence of the text)
MUTATIONS = [
    ("an address may be taken twice", "|| t.emailAt(user.email.view()).isSome()", "", 0),
    ("an id may be taken twice", "t.userAt(user.id).isSome() || ", "", 0),
    ("setPassword ignores the epoch", "if (t.users[i].epoch != epoch) {", "if (false) {", 0),
    ("setPassword leaves the epoch", "t.users[i].epoch += 1;", "", 0),
    ("setPassword keeps every session", "let _ = t.dropSessions(user, keep);", "", 0),
    ("setPassword keeps no session", "let _ = t.dropSessions(user, keep);", "let _ = t.dropSessions(user, null);", 0),
    ("setPassword leaves reset tokens", "t.dropTokens(user, Some(Purpose.ResetPassword));", "", 0),
    ("setPassword drops every token", "t.dropTokens(user, Some(Purpose.ResetPassword));", "t.dropTokens(user, null);", 0),
    ("upgrade replaces any hash", "Some(h) => h.view() == old,", "Some(h) => true,", 0),
    ("disabling leaves the epoch", "t.users[i].epoch += 1;", "", 1),
    ("disabling leaves sessions", "let _ = t.dropSessions(user, null);", "", 0),
    ("disabling leaves tokens", "t.dropTokens(user, null);", "", 0),
    ("deleting leaves sessions", "let _ = t.dropSessions(user, null);", "", 1),
    ("deleting leaves tokens", "t.dropTokens(user, null);", "", 1),
    ("a disabled user logs in", "t.users[i].disabled || t.users[i].epoch != epoch", "t.users[i].epoch != epoch", 0),
    ("a login from before a change opens", "t.users[i].disabled || t.users[i].epoch != epoch", "t.users[i].disabled", 0),
    ("sessions never expire", "return if (this.sessions[i].liveAt(now)) Some(i) else null;", "return Some(i);", 0),
    ("touch takes seenAt back", "if (now > t.sessions[i].seenAt) {", "if (true) {", 0),
    ("touch takes idleUntil back", "if (idleUntil > t.sessions[i].idleUntil) {", "if (true) {", 0),
    ("renewing leaves authenticatedAt", "t.sessions[i].authenticatedAt = now;", "", 0),
    ("renewing keeps the old token", "t.sessions[i].token = next;", "", 0),
    ("anyone ends a session", " && t.sessions[i].user == user) {\n                let _", ") {\n                let _", 0),
    ("the list has dead sessions", "t.sessions[i].user == user && t.sessions[i].liveAt(now)", "t.sessions[i].user == user", 0),
    ("the list has others' sessions", "t.sessions[i].user == user && t.sessions[i].liveAt(now)", "t.sessions[i].liveAt(now)", 0),
    ("the list is not ordered", "while (at > 0 && found[at - 1].seenAt < t.sessions[i].seenAt) {", "while (false) {", 0),
    ("a disabled user gets a token", "if (t.users[i].disabled) {", "if (false) {", 0),
    ("a reset token for another address", "token.purpose == Purpose.ResetPassword && token.email.view() != t.users[i].email.view()", "false", 0),
    ("a token replaces none", "t.dropTokens(token.user, Some(token.purpose));", "", 0),
    ("a token replaces every purpose's", "t.dropTokens(token.user, Some(token.purpose));", "t.dropTokens(token.user, null);", 0),
    ("a token is for any purpose", "t.token == token && t.purpose == purpose &&", "t.token == token &&", 0),
    ("tokens never expire", " && now < t.expiresAt) {\n                return", ") {\n                return", 0),
    ("a verification token is good twice", "let used = t.tokens.swapRemove(i);", "let used = OneTimeToken { token: token, user: user, purpose: Purpose.VerifyEmail, email: t.tokens[i].email.clone().mapErr(storeMemory)?, expiresAt: 0 };", 0),
    ("another's address is given away", "if (h != at) {", "if (false) {", 0),
    ("a new address leaves reset tokens", "t.dropTokens(user, Some(Purpose.ResetPassword));", "", 1),
    ("verifying notes nothing", "t.users[at].emailVerifiedAt = Some(now);\n        return Ok(Verified", "return Ok(Verified", 0),
    ("a reset leaves the epoch", "t.users[at].epoch += 1;", "", 0),
    ("a reset verifies nothing", "if (t.users[at].emailVerifiedAt.isNull()) {", "if (false) {", 0),
    ("a reset moves the first proof", "if (t.users[at].emailVerifiedAt.isNull()) {", "if (true) {", 0),
    ("a reset leaves sessions", "let _ = t.dropSessions(user, null);", "", 2),
    ("a reset token is good twice", "t.dropTokens(user, Some(Purpose.ResetPassword));", "", 2),
    ("tries are not kept", "Some(i) => { t.tries[i].until = next; }", "Some(i) => {}", 0),
    ("tries are not forgotten", "let _ = t.tries.swapRemove(i);\n                return Ok();", "return Ok();", 0),
    ("events have no limit", "i > 0 && found.length < limit as usize", "i > 0", 0),
    ("events are everybody's", "if (t.events[i].user == Some(user)) {", "if (true) {", 0),
    ("purge takes live sessions", "if (t.sessions[i].liveAt(now)) {\n                i += 1;", "if (false) {\n                i += 1;", 0),
    ("purge leaves tokens", "if (now < t.tokens[i].expiresAt) {", "if (true) {", 0),
    # Those that look in one transaction and act in another: only callers at the same moment can tell.
    ("race: a reset looks, then acts",
     """        var guard = await this.lock()?;
        let t = guard.data();
        let i = t.tokenAt(token, Purpose.ResetPassword, now) ?? { return Ok(null); };
        let user = t.tokens[i].user;
""",
     """        let user = await this.tokenOwner(token, Purpose.ResetPassword, now)? ?? { return Ok(null); };
        let _ = await Timer.sleep(5);
        var guard = await this.lock()?;
        let t = guard.data();
""", 0),
    ("race: a new user looks, then acts",
     """        var guard = await this.lock()?;
        let t = guard.data();
        if (t.userAt(user.id).isSome() || t.emailAt(user.email.view()).isSome()) {
            return Ok(Created.Taken);
        }
""",
     """        if (await this.userById(user.id)?.isSome() || await this.userByEmail(user.email.view())?.isSome()) {
            return Ok(Created.Taken);
        }
        let _ = await Timer.sleep(5);
        var guard = await this.lock()?;
        let t = guard.data();
""", 0),
    ("race: a login looks, then acts",
     """        var guard = await this.lock()?;
        let t = guard.data();
        let i = t.userAt(session.user) ?? { return Ok(false); };
        if (t.users[i].disabled || t.users[i].epoch != epoch) {
            return Ok(false);
        }
""",
     """        let found = await this.userById(session.user)? ?? { return Ok(false); };
        if (found.disabled || found.epoch != epoch) {
            return Ok(false);
        }
        let _ = await Timer.sleep(5);
        var guard = await this.lock()?;
        let t = guard.data();
""", 0),
    ("purge takes live throttles", "if (now < t.tries[i].until) {", "if (false) {", 0),
]


def replaced(text, old, new, nth):
    at = -1
    for _ in range(nth + 1):
        at = text.find(old, at + 1)
        if at < 0:
            raise SystemExit(f"mutate_store: not in src/memory.cee: {old!r} ({nth})")
    return text[:at] + new + text[at + len(old):]


def reason(out):
    """The line under the failed test's header: the rule's name and what was expected."""
    lines = out.splitlines()
    return next((b.strip() for a, b in zip(lines, lines[1:]) if a.startswith("---- ")), "?")


def main():
    wanted = sys.argv[1] if len(sys.argv) > 1 else ""
    survived, broken, ran = [], [], 0
    with tempfile.TemporaryDirectory() as tmp:
        copy = pathlib.Path(tmp) / "ceeauth"
        shutil.copytree(ROOT, copy, ignore=shutil.ignore_patterns(".git", "out"))
        source = copy / "src" / "memory.cee"
        original = source.read_text(encoding="utf-8")
        for name, old, new, nth in MUTATIONS:
            if wanted not in name:
                continue
            ran += 1
            source.write_text(replaced(original, old, new, nth), encoding="utf-8", newline="\n")
            r = subprocess.run(["ceesafec", "test", "--filter", "theMemoryStoreKeepsTheRules"], cwd=copy / "conformance",
                               capture_output=True, text=True, encoding="utf-8", errors="replace")
            out = r.stdout + r.stderr
            if "1 passed" in out:
                survived.append(name)
                verdict = "SURVIVED"
            elif "0 passed, 1 failed" in out:
                verdict = "caught: " + reason(out)
            else:
                broken.append(name)
                verdict = "DID NOT BUILD\n" + out[-800:]
            print(f"{name:42} {verdict}", flush=True)
    print(f"{ran} mutations, {len(survived)} survived, {len(broken)} did not build")
    sys.exit(1 if survived or broken else 0)


main()

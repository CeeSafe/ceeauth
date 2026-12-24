#!/usr/bin/env python3
"""Checks the SQLite store with several processes on one file, and with writers that are killed. The files are looked at
with the original SQLite (Python's sqlite3), which did not write them.

usage: python3 tools/sqlite_race.py [ROUNDS] [KILLS]     200 and 100
"""
import contextlib, pathlib, random, shutil, sqlite3, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent / "sqlite_race"
PROCESSES = 6


def start(*args):
    return subprocess.Popen([str(PROGRAM), *map(str, args)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)


def finish(processes):
    """What each printed; all of them must have ended well."""
    outs = []
    for p in processes:
        out, err = p.communicate()
        if p.returncode != 0:
            raise SystemExit(f"FAILED: exit {p.returncode}: {err.strip()}")
        outs.append(out)
    return outs


def expect(what, wanted, got):
    if wanted != got:
        raise SystemExit(f"FAILED: {what}: {got!r}, not {wanted!r}")


def rows(file, sql):
    with contextlib.closing(sqlite3.connect(file)) as c:
        return c.execute(sql).fetchall()


def sound(file):
    expect("integrity_check", [("ok",)], rows(file, "PRAGMA integrity_check"))
    expect("foreign_key_check", [], rows(file, "PRAGMA foreign_key_check"))


def races(folder, rounds):
    for n in range(20):
        finish([start("migrate", folder / f"m{n}.db") for _ in range(PROCESSES)])
        expect("versions", [(1,)], rows(folder / f"m{n}.db", "SELECT version FROM ceeauth_schema"))
    print(f"{PROCESSES} processes migrate one new file, 20 times: ok")

    file = folder / "race.db"
    finish([start("migrate", file)])
    finish([start("prepare", file, rounds)])
    began = time.monotonic()
    processes = [start("race", file, rounds, n) for n in range(PROCESSES)]
    winners = [[0] * PROCESSES for _ in range(4)]
    for r in range(rounds):
        for p in processes:
            p.stdin.write("\n")
            p.stdin.flush()
        said = [p.stdout.readline().split() for p in processes]
        if any(len(s) != 4 for s in said):
            raise SystemExit(f"FAILED: a process gave up: {[p.stderr.read() for p, s in zip(processes, said) if len(s) != 4]}")
        for what, name in enumerate(("address", "session", "token", "try")):
            won = [n for n, s in enumerate(said) if s[what] == "true"]
            if name != "try":
                expect(f"winners of the {name} in round {r}", 1, len(won))
            for n in won:
                winners[what][n] += 1
    finish(processes)
    took = time.monotonic() - began
    expect("tries taken", min(10, rounds * PROCESSES), sum(winners[3]))
    sound(file)
    if any(sum(1 for n in w if n > 0) < 2 for w in winners[:3]):
        raise SystemExit(f"FAILED: one process won everything, so nothing raced: {winners}")
    print(f"{PROCESSES} processes, {rounds} rounds, {took:.1f} s: one winner each time; who won how often: {winners[:3]}")


def kills(folder, times):
    file = folder / "kill.db"
    finish([start("migrate", file)])
    halfway = 0
    for n in range(times):
        p = start("write", file)
        first = p.stdout.readline()
        if not first:
            raise SystemExit(f"FAILED: the writer did not start again: {p.wait()} {p.stderr.read()}")
        time.sleep(random.random() * 0.05)
        p.kill()
        said = [int(line) for line in (first + p.stdout.read()).split("\n")[:-1] if line]
        p.wait()
        (epoch, hash), = rows(file, "SELECT epoch, password_hash FROM ceeauth_users")
        # What was said to be done is; one more may be, whose writer did not live to say so.
        if not said[-1] <= epoch <= said[-1] + 1:
            raise SystemExit(f"FAILED: epoch {epoch} after {said[-1]} was said")
        expect("the hash of the epoch", str(epoch), hash)
        # A change of password ends every session, so there is at most the one that came after it.
        sessions = rows(file, "SELECT device FROM ceeauth_sessions")
        if sessions not in ([], [(str(epoch),)]):
            raise SystemExit(f"FAILED: sessions {sessions} at epoch {epoch}")
        halfway += epoch != said[-1]
        sound(file)
    print(f"{times} writers killed ({halfway} between a commit and saying so), {epoch} changes: nothing lost or half done")


def main():
    global PROGRAM
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    times = int(sys.argv[2]) if len(sys.argv) > 2 else 100
    subprocess.run(["ceesafec", "build"], cwd=HERE, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PROGRAM = next(p for p in (HERE / "out" / "sqlite_race.exe", HERE / "out" / "sqlite_race") if p.exists())
    folder = pathlib.Path(tempfile.mkdtemp())
    try:
        races(folder, rounds)
        kills(folder, times)
    finally:
        shutil.rmtree(folder, ignore_errors=True)


main()

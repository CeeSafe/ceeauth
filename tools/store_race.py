#!/usr/bin/env python3
"""Checks a store with several processes on one database, and with writers that are killed. SQLite's files are looked at
with the original SQLite (Python's sqlite3), which did not write them, and PostgreSQL's tables with psql.

usage: python3 tools/store_race.py sqlite|postgres [ROUNDS] [KILLS]     200 and 100; postgres needs Docker
"""
import contextlib, pathlib, random, shutil, sqlite3, subprocess, sys, tempfile, time

import postgres

HERE = pathlib.Path(__file__).resolve().parent / "store_race"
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


class Files:
    """Databases that are files in a folder."""
    # Turning on a new file's log went wrong once in 40 to 300 times, which twenty did not show.
    new_ones = 300

    def __init__(self, folder):
        self.folder = folder

    def new(self, name):
        return self.folder / f"{name}.db"

    def rows(self, file, sql):
        with contextlib.closing(sqlite3.connect(file)) as c:
            return [tuple(str(v) for v in row) for row in c.execute(sql)]

    def sound(self, file):
        expect("integrity_check", [("ok",)], self.rows(file, "PRAGMA integrity_check"))
        expect("foreign_key_check", [], self.rows(file, "PRAGMA foreign_key_check"))


class Served:
    """Databases of a PostgreSQL server."""
    new_ones = 20

    def __init__(self, server):
        self.server = server

    def new(self, name):
        self.server.psql(f"CREATE DATABASE {name}")
        return self.server.url(name)

    def rows(self, url, sql):
        return self.server.psql(sql, url.split("/")[-1].split("?")[0])

    def sound(self, url):
        # What the constraints say is the server's to keep. A transaction that somebody left open is ours.
        for _ in range(20):
            left = self.rows(url, "SELECT state FROM pg_stat_activity WHERE datname = current_database() AND xact_start IS NOT NULL AND pid <> pg_backend_pid()")
            if not left:
                return
            time.sleep(0.1)
        raise SystemExit(f"FAILED: transactions are left open: {left}")


# What each process says after a round, in this order: whether it was the one to get it.
NAMES = ("address", "session", "token", "try", "code", "recovery code", "guess", "passkey", "new passkey", "way back", "provider",
         "provider's login")


def races(databases, rounds):
    for n in range(databases.new_ones):
        file = databases.new(f"m{n}")
        finish([start("migrate", file) for _ in range(PROCESSES)])
        expect("versions", [("4",)], databases.rows(file, "SELECT version FROM ceeauth_schema"))
    print(f"{PROCESSES} processes migrate one new database, {databases.new_ones} times: ok")

    file = databases.new("race")
    finish([start("migrate", file)])
    finish([start("prepare", file, rounds)])
    began = time.monotonic()
    processes = [start("race", file, rounds, n) for n in range(PROCESSES)]
    winners = [[0] * PROCESSES for _ in NAMES]
    for r in range(rounds):
        for p in processes:
            p.stdin.write("\n")
            p.stdin.flush()
        said = [p.stdout.readline().split() for p in processes]
        if any(len(s) != len(NAMES) for s in said):
            raise SystemExit(f"FAILED: a process gave up: {[p.stderr.read() for p, s in zip(processes, said) if len(s) != len(NAMES)]}")
        for what, name in enumerate(NAMES):
            won = [n for n, s in enumerate(said) if s[what] == "true"]
            if name not in ("try", "guess"):
                expect(f"winners of the {name} in round {r}", 1, len(won))
            for n in won:
                winners[what][n] += 1
    finish(processes)
    took = time.monotonic() - began
    for name in ("try", "guess"):
        expect(f"taken of the kind {name}", min(10, rounds * PROCESSES), sum(winners[NAMES.index(name)]))
    single = [w for w, name in zip(winners, NAMES) if name not in ("try", "guess")]
    databases.sound(file)
    if any(sum(1 for n in w if n > 0) < 2 for w in single):
        raise SystemExit(f"FAILED: one process won everything, so nothing raced: {winners}")
    print(f"{PROCESSES} processes, {rounds} rounds, {took:.1f} s: one winner each time; who won how often: {single}")


def kills(databases, times):
    file = databases.new("kill")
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
        (epoch, hash), = databases.rows(file, "SELECT epoch, password_hash FROM ceeauth_users")
        epoch = int(epoch)
        # What was said to be done is; one more may be, whose writer did not live to say so.
        if not said[-1] <= epoch <= said[-1] + 1:
            raise SystemExit(f"FAILED: epoch {epoch} after {said[-1]} was said")
        expect("the hash of the epoch", str(epoch), hash)
        # A change of password ends every session, so there is at most the one that came after it.
        sessions = databases.rows(file, "SELECT device FROM ceeauth_sessions")
        if sessions not in ([], [(str(epoch),)]):
            raise SystemExit(f"FAILED: sessions {sessions} at epoch {epoch}")
        halfway += epoch != said[-1]
        databases.sound(file)
    print(f"{times} writers killed ({halfway} between a commit and saying so), {epoch} changes: nothing lost or half done")


def logins(databases, seconds):
    """How many logins and new passwords a store does in a second. PostgreSQL may give up on one in a thousand, which it says:
    each go is refused about one time in three here, where so many change so few rows (decision 0004 §7)."""
    for processes in (1, PROCESSES):
        file = databases.new(f"logins{processes}")
        finish([start("migrate", file)])
        finish([start("prepare", file, 200)])
        said = finish([start("logins", file, seconds, n) for n in range(processes)])
        good, bad = (sum(int(out.split()[i]) for out in said) for i in (0, 1))
        print(f"{processes} process(es), 8 at a time in each: {good / seconds:.0f} a second, {bad} of {good + bad} given up on")
        if bad * 1000 > good:
            raise SystemExit("FAILED: too many")


def main():
    global PROGRAM
    if len(sys.argv) < 2 or sys.argv[1] not in ("sqlite", "postgres"):
        sys.exit(__doc__)
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    times = int(sys.argv[3]) if len(sys.argv) > 3 else 100
    subprocess.run(["ceesafec", "build"], cwd=HERE, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    PROGRAM = next(p for p in (HERE / "out" / "store_race.exe", HERE / "out" / "store_race") if p.exists())
    with contextlib.ExitStack() as stack:
        if sys.argv[1] == "sqlite":
            folder = pathlib.Path(tempfile.mkdtemp())
            stack.callback(shutil.rmtree, folder, ignore_errors=True)
            databases = Files(folder)
        else:
            databases = Served(stack.enter_context(postgres.server()))
        races(databases, rounds)
        kills(databases, times)
        logins(databases, 5)


main()

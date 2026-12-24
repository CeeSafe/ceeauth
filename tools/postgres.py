#!/usr/bin/env python3
"""Starts a PostgreSQL of its own in Docker, on a free port that only this machine reaches, runs a command that finds
it by CEEAUTH_PG_PORT, and removes it. Without Docker nothing is run, and that is an error (exit 3).

usage: python3 tools/postgres.py COMMAND...      such as: python3 ../tools/postgres.py ceesafec test

CEEAUTH_PG_IMAGE is the image to use, postgres:18 if it is not set.
"""
import contextlib, os, shutil, socket, subprocess, sys, time

USER, PASSWORD = "ceeauth", "ceeauth_test_pw"


class Server:
    def __init__(self, name, port):
        self.name, self.port = name, port

    def psql(self, sql, database=USER):
        """The rows that `sql` gives, each a tuple of texts."""
        r = subprocess.run(["docker", "exec", "-i", self.name, "psql", "-h", "127.0.0.1", "-U", USER, "-d", database,
                            "-X", "-q", "-A", "-t", "-F", "\t", "-v", "ON_ERROR_STOP=1"],
                           input=sql, capture_output=True, text=True, encoding="utf-8")
        if r.returncode != 0:
            raise SystemExit(f"FAILED: psql: {r.stderr.strip()}")
        return [tuple(line.split("\t")) for line in r.stdout.splitlines()]

    def url(self, database=USER):
        return f"postgres://{USER}:{PASSWORD}@127.0.0.1:{self.port}/{database}?sslmode=disable"


@contextlib.contextmanager
def server():
    if not shutil.which("docker") or subprocess.run(["docker", "version"], capture_output=True).returncode != 0:
        print("NOT RUN: PostgreSQL's checks need Docker, and it does not answer here", file=sys.stderr)
        sys.exit(3)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    name = f"ceeauth-postgres-{os.getpid()}"
    image = os.environ.get("CEEAUTH_PG_IMAGE", "postgres:18")
    subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:5432",
                    "-e", f"POSTGRES_USER={USER}", "-e", f"POSTGRES_PASSWORD={PASSWORD}", image,
                    "-c", "max_connections=200"], check=True, stdout=subprocess.DEVNULL)
    try:
        # While the image prepares its files, its server listens on no address.
        for _ in range(120):
            if subprocess.run(["docker", "exec", name, "pg_isready", "-q", "-h", "127.0.0.1", "-U", USER]).returncode == 0:
                break
            time.sleep(0.5)
        else:
            raise SystemExit("FAILED: the server does not start")
        yield Server(name, port)
    finally:
        subprocess.run(["docker", "rm", "-f", "-v", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    with server() as s:
        code = subprocess.run(sys.argv[1:], env={**os.environ, "CEEAUTH_PG_PORT": str(s.port)}).returncode
    sys.exit(code)

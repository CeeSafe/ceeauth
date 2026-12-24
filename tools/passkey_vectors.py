#!/usr/bin/env python3
"""Writes passkey/tests/vectors.cee from the test vectors of WebAuthn Level 3 (§16).

usage: python3 tools/passkey_vectors.py SPEC.txt     the text of https://www.w3.org/TR/webauthn-3/
"""
import pathlib, re, sys

# Each section of a kind of key, and what the reader is to say of it once the user is verified.
SECTIONS = {2: "Good", 3: "Good", 4: "Framed", 5: "Framed", 6: "Good", 7: "Good", 8: "Kind", 9: "Long", 10: "Good",
            11: "Good", 12: "Kind", 13: "Good", 14: "Good", 15: "Good", 16: "Good"}

spec = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
out = ["""// The test vectors of WebAuthn Level 3, §16.2 to §16.16 (https://www.w3.org/TR/webauthn-3/#sctn-test-vectors), written by
// tools/passkey_vectors.py.

/// What the reader is to say of a vector.
@derive(Equal)
enum Expected {
    Good,
    /// It was made in a frame of another site.
    Framed,
    /// A kind of key that is not taken.
    Kind,
    /// Its challenge has another length than ceeauth's (and its key is of another kind).
    Long,
}

struct Known<region r> {
    name: StringView<r>;
    expected: Expected;
    /// In hexadecimal digits, as all of them.
    credential: StringView<r>;
    created: StringView<r>;
    attestation: StringView<r>;
    client: StringView<r>;
    device: StringView<r>;
    signature: StringView<r>;
}

fn vectors() -> [Known<static>; %d] => [""" % len(SECTIONS)]
for n, expected in SECTIONS.items():
    part = spec.split(f"### 16.{n}. ")[-1].split("\n### ")[0]
    title = part.split("\n")[0].replace('"', "")
    values = lambda name: re.findall(r"(?m)^" + name + r" = h'([0-9a-f]+)'", part)
    fields = {"credential": values("credential_id")[0], "created": values("clientDataJSON")[0],
              "attestation": values("attestationObject")[0], "client": values("clientDataJSON")[1],
              "device": values("authenticatorData")[0], "signature": values("signature")[0]}
    out.append(f'    Known {{\n        name: "{title}",\n        expected: Expected.{expected},')
    out += [f'        {name}: "{value}",' for name, value in fields.items()]
    out.append("    },")
out.append("];\n")
target = pathlib.Path(__file__).resolve().parent.parent / "passkey" / "tests" / "vectors.cee"
target.write_text("\n".join(out), encoding="utf-8", newline="\n")

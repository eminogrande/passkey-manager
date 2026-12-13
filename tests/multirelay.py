"""Offline regression. Run python3 tests/multirelay.py ./pmtool [second-tool].
Requires Python 3 and the OpenSSL CLI. No accounts, public relays or real files.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile

if not __debug__:
    sys.exit("Run without -O to enable assertions.")
if len(sys.argv) not in (2, 3):
    sys.exit(__doc__)

tool_a = sys.argv[1]
tool_b = sys.argv[2] if len(sys.argv) == 3 else os.getenv("PM_SECOND_TOOL", tool_a)
stub = Path(__file__).with_name("loopback.py")
env = dict(os.environ, PM_RELAY_IP="127.0.0.1")
env.pop("PM_RELAY_IPS", None)  # No inherited public relay routing.
servers = []
filekey = ("https://filekey.app", "filekey.app", hashlib.sha256(b"FILEKEY-v1/prf-input/identity").digest())
nuri = ("https://app.nuri.com", "nuri.com", b"nuri-prf-salt-v1")


def encode(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def url(port):
    return f"wss://localhost:{port}/demo"


def relay():
    # Each fixture is independent, accepting exactly one EVENT then one REQ.
    proc = subprocess.Popen([sys.executable, stub, cert, key], stdout=subprocess.PIPE, text=True)
    servers.append(proc)
    return url(int(proc.stdout.readline()))


def call(tool, op, state, *, reject=False, **fields):
    data = json.dumps(dict(state, op=op, **fields))
    proc = subprocess.run([tool], input=data, text=True, capture_output=True,
                          env=env, check=True, timeout=60)
    result = json.loads(proc.stdout)
    if reject:
        assert result.get("error") and "blob" not in result, f"{op} did not fail closed"
    elif result.get("error"):
        raise RuntimeError(f"{op} failed: {result['error']}")
    return result


def create(tool, state, site):
    origin, rp, salt = site
    opts = {"rp": {"id": rp, "name": rp}, "challenge": encode(secrets.token_bytes(32)),
            "user": {"id": encode(secrets.token_bytes(16)), "name": "Relay fixture"},
            "pubKeyCredParams": [{"alg": -7, "type": "public-key"}],
            "authenticatorSelection": {"residentKey": "required", "userVerification": "required"},
            "extensions": {"prf": {"eval": {"first": encode(salt)}}}}
    result = call(tool, "create", state, origin=origin, options=opts)
    state["blob"] = result["blob"]
    cred = result["response"]
    first = cred["clientExtensionResults"]["prf"]["results"]["first"]
    assert len(first) == 43
    return cred["id"], site, first


def check(tool, state, *expected):
    rows = call(tool, "list", state)["entries"]
    assert len(rows) == len(expected) and all(r["prf"] for r in rows)
    assert {r["id"] for r in rows} == {item[0] for item in expected}
    for identifier, (origin, rp, salt), first in expected:
        opts = {"rpId": rp, "challenge": encode(secrets.token_bytes(32)),
                "userVerification": "required", "extensions": {"prf": {"eval": {"first": encode(salt)}}}}
        cred = call(tool, "get", state, id=identifier, origin=origin, options=opts)["response"]
        assert cred["id"] == identifier
        assert cred["clientExtensionResults"]["prf"]["results"]["first"] == first


def publish(tool, state, *targets):
    # Exercise the same split used by Android. The second process has no keys.
    signed = call(tool, "prepare", state)
    assert set(signed) == {"event"} and isinstance(signed["event"], str)
    event = json.loads(signed["event"])
    assert base64.b64decode(event["content"], validate=True) == base64.urlsafe_b64decode(state["blob"] + "==")
    result = call(tool, "publish", signed, relays=[offline, *targets])
    assert result["accepted"] == len(targets)


def exercise():
    initial = call(tool_a, "init", {})
    a = {"local": initial["local"], "blob": initial["blob"]}
    fresh = {"root": call(tool_a, "recovery", a)["root"]}
    common = create(tool_a, a, filekey)
    call(tool_a, "backup", a, relays=[offline], reject=True)
    call(tool_b, "restore", fresh, relays=[offline], reject=True)
    first, duplicate, stale, old = (relay() for _ in range(4))
    # Validate the entire list before contacting any relay.
    call(tool_a, "backup", a, relays=[first, first], reject=True)
    call(tool_a, "backup", a, relays=[first, duplicate, stale, old, offline, offline + "2"], reject=True)
    publish(tool_a, a, first, duplicate, stale, old)
    b = dict(fresh, blob=call(tool_b, "restore", fresh, relays=[offline, first, duplicate])["blob"])
    check(tool_b, b, common)
    print("PASS  Four acknowledgments with one offline relay, duplicate restore, full outage rejection")

    # Simulate two snapshots published from the original device after
    # diverging offline. The secondary also has a local-only credential.
    branch = dict(a)
    left = create(tool_a, a, filekey)
    right = create(tool_a, branch, nuri)
    local = create(tool_b, b, filekey)
    a1, a2, b1, b2 = (relay() for _ in range(4))
    publish(tool_a, a, a1, a2)
    publish(tool_a, branch, b1, b2)
    # A rejected role must not consume the pending read on any relay.
    call(tool_a, "pull", a, relays=[a1], reject=True)
    call(tool_b, "backup", b, relays=[b1], reject=True)
    b["blob"] = call(tool_b, "pull", b, relays=[stale, offline, a1, b1])["blob"]
    check(tool_b, b, common, left, right, local)
    c = dict(fresh, blob=call(tool_b, "restore", fresh, relays=[a2, old, b2, offline])["blob"])
    check(tool_b, c, common, left, right)
    print("PASS  One-way roles, divergent and stale snapshots, four PRFs preserved including local-only key")

    # Re-pulling a strict subset keeps the original encrypted bytes intact.
    subset = relay()
    publish(tool_a, a, subset)
    assert call(tool_b, "pull", b, relays=[subset])["blob"] == b["blob"]
    call(tool_b, "pull", b, relays=[offline], reject=True)

    # A separately signed, authenticated snapshot claims the same ID with a
    # different synthetic private key. Reject it without returning partial data.
    pem = subprocess.check_output(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                                   "ec_paramgen_curve:prime256v1"])
    different = {"type": "passkey", "credentialId": common[0], "rpId": "filekey.app",
                 "userHandle": encode(secrets.token_bytes(16)), "username": "Collision",
                 "key": encode(base64.b64decode(b"".join(pem.splitlines()[1:-1]), validate=True))}
    conflict = {"local": a["local"]}
    conflict["blob"] = call(tool_a, "import", conflict, exchange=different)["blob"]
    bad = relay()
    publish(tool_a, conflict, bad)
    call(tool_b, "pull", b, relays=[bad], reject=True)
    check(tool_b, b, common, left, right, local)
    print("PASS  Conflicting credential ID aborted pull without replacing existing keys")


with tempfile.TemporaryDirectory() as folder, socket.socket() as down:
    # Keep this local port reserved but deliberately never listen on it.
    down.bind(("127.0.0.1", 0))
    offline = url(down.getsockname()[1])
    cert, key = Path(folder) / "test.pem", Path(folder) / "test.key"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=localhost",
                    "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
    env["SSL_CERT_FILE"] = str(cert)
    try:
        exercise()
        for server in servers:
            assert server.wait(timeout=8) == 0, "loopback fixture failed"
    finally:
        for server in servers:
            if server.poll() is None:
                server.kill()
            server.wait()
            server.stdout.close()

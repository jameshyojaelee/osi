"""Stand-in for chem-rdkit-sidecar. It speaks the real protocol with the standard library only.

Handshake, one JSON object per line, HMAC-SHA256 over a role-separated transcript:
  host    -> {"serverNonce", "serverPid"}
  sidecar -> {"clientNonce", "clientPid", "clientMac"}
  host    -> {"serverMac"}
Then JSON-RPC 2.0, each message preceded by its length as a 4-byte big-endian integer.

The chemistry is canned. Special SMILES strings trigger faults.
"""

import hashlib
import hmac
import json
import os
import secrets
import socket
import struct
import subprocess
import sys
import time

MODE = os.environ.get("MOCK_MODE", "")
STATE = os.environ.get("MOCK_STATE", "")


def transcript(role, first, second, pid):
    return b"osi-ipc-v1:%s:%s:%s:" % (role, first.encode(), second.encode()) + struct.pack("<I", pid)


def mac(key, message):
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def read_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            sys.exit(0)  # The host closed the socket: a normal shutdown.
        data += chunk
    return data


def read_line(sock):
    line = b""
    while not line.endswith(b"\n"):
        line += read_exact(sock, 1)
    return json.loads(line)


def connect():
    with open(os.environ["OSI_IPC_KEY_FILE"]) as f:
        key = bytes.fromhex(f.read().strip())
    if MODE == "wrong-key":
        key = bytes(32)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(os.environ["OSI_IPC_SOCKET"])
    hello = read_line(sock)
    nonce, pid = secrets.token_hex(32), os.getpid()
    proof = mac(key, transcript(b"client", nonce, hello["serverNonce"], pid))
    reply = {"clientNonce": nonce, "clientPid": pid, "clientMac": proof}
    sock.sendall(json.dumps(reply).encode() + b"\n")
    expected = mac(key, transcript(b"server", hello["serverNonce"], nonce, hello["serverPid"]))
    if not hmac.compare_digest(read_line(sock)["serverMac"], expected):
        sys.exit("the host does not hold the key")
    return sock


def answer(method, params):
    smiles = params.get("smiles", "")
    if smiles == "HANG":
        time.sleep(60)
    if smiles == "CRASH":
        os._exit(139)
    if smiles == "CRASH-ONCE" and not os.path.exists(STATE):
        open(STATE, "w").close()
        os._exit(139)
    if smiles == "WRONG-SHAPE":
        return {"hill_formula": 1}
    if method == "canonicalize_smiles":
        return {"canonical_smiles": smiles}
    if method == "coordgen_2d":
        return {"coords": [[0.0, 0.0], [1.0, 0.0], [1.5, 0.866]]}
    extra = {}
    if smiles == "HELPER":
        extra["helper_pid"] = subprocess.Popen(["sleep", "60"]).pid
    env = {k: v for k, v in os.environ.items() if k.startswith(("OSI_", "SECRET"))}
    return {
        "canonical_smiles": "CCO",
        "hill_formula": "C2H6O",
        "monoisotopic_mass": 46.041865,
        "pid": os.getpid(),
        "env": env,
        **extra,
    }


def main():
    if MODE == "exit":
        sys.exit(3)
    if MODE == "silent":
        time.sleep(60)
    sock = connect()
    while True:
        (size,) = struct.unpack(">I", read_exact(sock, 4))
        request = json.loads(read_exact(sock, size))
        response = {"jsonrpc": "2.0", "id": request["id"]}
        if request["params"].get("smiles") == "BAD":
            data = {
                "schemaVersion": "error.v1",
                "code": "INVALID_ARGUMENT",
                "executed": False,
                "message": "cannot parse /home/someone/private.mol",
            }
            response["error"] = {"code": -32602, "message": "bad", "data": data}
        else:
            response["result"] = answer(request["method"], request["params"])
        if request["params"].get("smiles") == "WRONG-ID":
            response["id"] += 1
        body = json.dumps(response).encode()
        sock.sendall(struct.pack(">I", len(body)) + body)


main()

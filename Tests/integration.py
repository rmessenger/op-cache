#!/usr/bin/env python3
import base64
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / ".build/OP Cache Demo.app/Contents/MacOS/OPCache"
OP = ROOT / ".build/demo/op"
ACCOUNT = "demo.1password.com"
FIRST = "op://Demo/Example/first"
SECOND = "op://Demo/Example/second"
THIRD = "op://Demo/Example/third"
FORGOTTEN = "op://Demo/Example/forget-me"


def main():
    namespace = uuid.uuid4().hex[:8]
    environment = {
        **{name: value for name, value in os.environ.items() if not name.startswith("OP_")},
        "OPCACHE_DEMO_AUTOMATIC": "1",
        "OPCACHE_DEMO_NAMESPACE": namespace,
    }

    def op(*arguments, version="v1", expected_status=0, **variables):
        result = subprocess.run(
            [OP, *arguments],
            env={**environment, "OPCACHE_DEMO_VERSION": version, **variables},
            capture_output=True,
            timeout=15,
        )
        assert result.returncode == expected_status, (arguments, result)
        return result.stdout

    def policy(action, reference=FIRST):
        return subprocess.run(
            [APP, "__opcache_demo", action, reference], env=environment, timeout=10
        ).returncode

    def menu():
        return json.loads(subprocess.check_output(
            [APP, "__opcache_demo", "status", FIRST], env=environment, timeout=10
        ))

    def request(payload):
        path = Path.home() / f"Library/Application Support/opcache-demo-{namespace}/cache.sock"
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(10)
            client.connect(str(path))
            client.sendall(json.dumps(payload).encode())
            client.shutdown(socket.SHUT_WR)
            with client.makefile("rb") as reply:
                return json.load(reply)

    def start():
        agent = subprocess.Popen([APP], env=environment)
        for _ in range(40):
            if policy("clear", "op://Demo/Example/startup") == 0:
                return agent
            time.sleep(0.25)
        agent.terminate()
        agent.wait(timeout=10)
        raise RuntimeError("the demo agent did not listen")

    def stop(agent):
        agent.terminate()
        agent.wait(timeout=10)

    assert op("--version") == b"Demo 1Password CLI\n"
    assert op("read", FIRST) == b"synthetic-first-v1\n"
    agent = start()
    try:
        assert op("read", FIRST, "-n") == b"synthetic-first-v1"
        assert op("read", FIRST, "--account", ACCOUNT, version="v2") == b"synthetic-first-v1\n"
        assert op("read", FIRST, version="v2", OP_CACHE="false") == b"synthetic-first-v2\n"
        stop(agent)
        agent = start()
        assert op("read", FIRST, version="v3") == b"synthetic-first-v1\n"
        assert policy("clear") == 0
        assert op("read", FIRST, version="v4") == b"synthetic-first-v4\n"
        assert policy("expire") == 0
        assert op("read", FIRST, version="v5") == b"synthetic-first-v5\n"
        assert policy("never") == 0
        assert op("read", FIRST, version="v6") == b"synthetic-first-v6\n"
        before = menu()[0]["lastAccessedAt"]
        assert op("read", FIRST, version="v7") == b"synthetic-first-v7\n"
        assert menu()[0]["lastAccessedAt"] > before

        with tempfile.TemporaryDirectory() as directory:
            base, override = (Path(directory) / name for name in ("base.env", "local.env"))
            base.write_text(f'ONE={FIRST}\nTWO={SECOND}\nOVERRIDE=base\nWORD="two words"\n')
            override.write_text(f"TWO={THIRD}\nOVERRIDE=local\n")
            arguments = (
                "run", "--no-masking", "--env-file", str(base), "--env-file=" + str(override),
                "--", "/bin/sh", "-c", 'printf "%s\n" "$ONE" "$TWO" "$OVERRIDE" "$WORD" "$INHERITED"; exit 12'
            )
            assert op(*arguments, INHERITED=SECOND, version="v8", expected_status=12) == (
                b"synthetic-first-v8\nsynthetic-third-v8\nlocal\ntwo words\nsynthetic-second-v8\n"
            )
            assert op(*arguments, INHERITED=SECOND, version="v9", expected_status=12) == (
                b"synthetic-first-v9\nsynthetic-third-v8\nlocal\ntwo words\nsynthetic-second-v8\n"
            )
        assert op("read", SECOND, version="v10") == b"synthetic-second-v8\n"
        second = menu()[0]
        assert second["path"] == "Demo / Example / second"
        assert op("read", THIRD, version="v10") == b"synthetic-third-v8\n"
        assert [item["path"] for item in menu()[:2]] == ["Demo / Example / third", second["path"]]
        assert menu()[0]["lastAccessedAt"] > second["lastAccessedAt"]

        secret = {"account": "fixture-account", "user": "fixture-user", "reference": FORGOTTEN}
        key = hashlib.sha256(f"fixture-account\nfixture-user\n{FORGOTTEN.lower()}".encode()).hexdigest()
        pending = request({"lookup": {"_0": [secret]}})["entries"][key]
        assert op("read", FORGOTTEN, version="v10") == b"synthetic-forget-me-v10\n"
        assert menu()[0]["path"] == "Demo / Example / forget-me"
        query = ["/usr/bin/security", "find-generic-password", "-s", f"local.opcache.demo-{namespace}", "-a", key]
        assert subprocess.run(query, capture_output=True, timeout=10).returncode == 0
        assert policy("forget", FORGOTTEN) == 0
        assert subprocess.run(query, capture_output=True, timeout=10).returncode == 44
        assert menu()[0]["path"] == "Demo / Example / third"

        late = {"secret": secret, "revision": pending["revision"], "value": base64.b64encode(b"stale").decode()}
        request({"store": {"_0": [late]}})
        assert menu()[0]["path"] == "Demo / Example / third"
        stop(agent)
        agent = start()
        assert menu()[0]["path"] == "Demo / Example / third"
        assert op("read", FORGOTTEN, version="v11") == b"synthetic-forget-me-v11\n"
        assert menu()[0]["path"] == "Demo / Example / forget-me"
    finally:
        if agent.poll() is None:
            assert policy("reset") == 0
            stop(agent)
    print("Demo Keychain and CLI integration passed.")


if __name__ == "__main__":
    main()

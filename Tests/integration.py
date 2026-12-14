#!/usr/bin/env python3
import base64
from datetime import datetime, timedelta
import hashlib
import json
import os
import select
import socket
import subprocess
import sys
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
MASKED = "op://Demo/Example/masked-example"
CONCEALED = b"<concealed by 1Password>"


def main():
    namespace = uuid.uuid4().hex[:8]
    environment = {
        **{name: value for name, value in os.environ.items() if not name.startswith("OP_")},
        "OPCACHE_DEMO_NAMESPACE": namespace,
    }

    def invoke(*arguments, version="v1", expected_status=0, input_bytes=None, **variables):
        result = subprocess.run(
            [OP, *arguments],
            env={**environment, "OPCACHE_DEMO_VERSION": version, **variables},
            input=input_bytes,
            capture_output=True,
            timeout=15,
        )
        assert result.returncode == expected_status, (arguments, result)
        return result

    def op(*arguments, **options):
        return invoke(*arguments, **options).stdout

    def policy(action, reference=FIRST):
        return subprocess.run(
            [APP, "__opcache_demo", action, reference], env=environment, timeout=10
        ).returncode

    def menu(action="status"):
        return json.loads(subprocess.check_output(
            [APP, "__opcache_demo", action, FIRST], env=environment, timeout=10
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

    legacy_reference = "op://Demo/Legacy/previous"
    legacy_id = hashlib.sha256(f"fixture-account\nfixture-user\n{legacy_reference.lower()}".encode()).hexdigest()
    legacy = {
        legacy_id: {
            "secret": {"account": "fixture-account", "user": "fixture-user", "reference": legacy_reference},
            "duration": 900,
            "storedAt": 1
        }
    }
    domain = f"local.opcache.demo-{namespace}.settings"
    subprocess.run(
        ["/usr/bin/defaults", "write", domain, "policies", "-data", json.dumps(legacy).encode().hex()],
        check=True, timeout=10
    )

    assert op("--version") == b"Demo 1Password CLI\n"
    assert op("read", FIRST) == b"synthetic-first-v1\n"
    agent = start()
    try:
        assert menu() == [{
            "path": "Demo / Legacy / previous", "duration": 604800, "lastAccessedAt": 1, "period": "Older",
            "cacheStatus": "unavailable", "groupCacheStatus": "unavailable"
        }]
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
        assert policy("duration:0") == 0
        assert op("read", FIRST, version="v6") == b"synthetic-first-v6\n"
        before = menu()[0]["lastAccessedAt"]
        assert op("read", FIRST, version="v7") == b"synthetic-first-v7\n"
        assert menu()[0]["lastAccessedAt"] > before
        assert policy("duration:604800") == 0
        assert op("read", SECOND, version="v8") == b"synthetic-second-v8\n"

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
            mixed = menu()[:3]
            assert {item["path"] for item in mixed} == {
                "Demo / Example / first", "Demo / Example / second", "Demo / Example / third"
            }
            assert len({item["batchID"] for item in mixed}) == 1
            assert op(*arguments, INHERITED=SECOND, version="v9", expected_status=12) == (
                b"synthetic-first-v8\nsynthetic-third-v8\nlocal\ntwo words\nsynthetic-second-v8\n"
            )
            cached = menu()[:3]
            assert len({item["batchID"] for item in cached}) == 1
            assert cached[0]["batchID"] != mixed[0]["batchID"]
            assert {item["groupCacheStatus"] for item in cached} == {"active"}
            assert len({item["nextGroupExpiration"] for item in cached}) == 1

            assert policy("cached-at", FIRST) == 0
            low = menu()[:3]
            assert {item["groupCacheStatus"] for item in low} == {"low"}
            assert [item["path"] for item in low if item["cacheStatus"] == "low"] == ["Demo / Example / first"]
            assert low[0]["nextGroupExpiration"] < cached[0]["nextGroupExpiration"]

            assert policy("clear", SECOND) == 0
            partial = menu()[:3]
            assert {item["groupCacheStatus"] for item in partial} == {"unavailable"}
            assert partial[0]["nextGroupExpiration"] == low[0]["nextGroupExpiration"]

            assert policy("clear-group", THIRD) == 0
            cleared = menu()[:3]
            assert {item["batchID"] for item in cleared} == {cached[0]["batchID"]}
            assert {item["lastAccessedAt"] for item in cleared} == {cached[0]["lastAccessedAt"]}
            assert {item["cacheStatus"] for item in cleared} == {"unavailable"}
            assert all("nextGroupExpiration" not in item for item in cleared)
            assert op(*arguments, INHERITED=SECOND, version="v19", expected_status=12) == (
                b"synthetic-first-v19\nsynthetic-third-v19\nlocal\ntwo words\nsynthetic-second-v19\n"
            )
        assert op("read", SECOND, version="v10") == b"synthetic-second-v19\n"
        second = menu()[0]
        assert second["path"] == "Demo / Example / second"
        assert op("read", THIRD, version="v10") == b"synthetic-third-v19\n"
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
        assert policy("duration:0") == 0
        assert subprocess.run(query, capture_output=True, timeout=10).returncode == 44
        assert op("read", FORGOTTEN, version="v12") == b"synthetic-forget-me-v12\n"
        assert subprocess.run(query, capture_output=True, timeout=10).returncode == 44
        stop(agent)
        agent = start()
        assert menu()[0]["duration"] == 0
        assert policy("duration:604800") == 0

        split_output = r"""
import os
import sys
from time import sleep

secret = os.fsencode(os.environ["MASKED"])
assert secret == b"synthetic-masked-example-v12"
assert sys.stdin.buffer.read() == b"stdin works"
os.write(1, b"stdout: ")
os.write(2, b"stderr: ")
for index in range(len(secret)):
    os.write(1, secret[index:index + 1])
    os.write(2, secret[index:index + 1])
    sleep(0.005)
os.write(1, b"\x00\xff\n")
sys.exit(23)
"""
        for masking_args, version in (((), "v12"), (("--no-masking=false",), "v13")):
            result = invoke(
                "run", *masking_args, "--", sys.executable, "-c", split_output,
                MASKED=MASKED, version=version, expected_status=23, input_bytes=b"stdin works"
            )
            assert result.stdout == b"stdout: " + CONCEALED + b"\x00\xff\n"
            assert result.stderr == b"stderr: " + CONCEALED

        test_prefix = """
import os
from time import sleep

short = os.fsencode(os.environ["SHORT"])
long = os.fsencode(os.environ["LONG"])
assert long.startswith(short)
os.write(1, short)
sleep(0.1)
os.write(1, long[len(short):])
os.write(1, b"/" + short + b"/" + short[:-1])
"""
        result = invoke(
            "run", "--", sys.executable, "-c", test_prefix,
            SHORT="op://Demo/Example/prefix", LONG="op://Demo/Example/prefix-v1-extra"
        )
        assert result.stdout == CONCEALED + b"/" + CONCEALED + b"/synthetic-prefix-v"

        test_overlap = """
import os
from time import sleep

first = os.fsencode(os.environ["FIRST"])
second = os.fsencode(os.environ["SECOND"])
overlap = b"synthetic-neighbor-v1"
assert first.endswith(overlap) and second.startswith(overlap)
os.write(1, first)
sleep(0.1)
os.write(1, second[len(overlap):])
"""
        result = invoke(
            "run", "--", sys.executable, "-c", test_overlap,
            FIRST="op://Demo/Example/overlap-synthetic-neighbor", SECOND="op://Demo/Example/neighbor-v1-extra"
        )
        assert result.stdout == CONCEALED

        read_after_ready = 'import signal; print("ready", flush=True); signal.pause()'
        with subprocess.Popen(
            [OP, "run", "--", sys.executable, "-c", read_after_ready],
            env={**environment, "MASKED": MASKED},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE
        ) as child:
            try:
                assert select.select([child.stdout], [], [], 5)[0]
                assert child.stdout.readline() == b"ready\n"
            finally:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait(timeout=5)
                    raise
            assert child.returncode == 143
        invoke("run", "--", "/nonexistent/op-cache-test-command", MASKED=MASKED, expected_status=127)

        auth_miss = "op://Demo/Example/auth-miss"
        diagnostic = Path.home() / f"Library/Application Support/opcache-demo-{namespace}/native-errors.jsonl"
        assert not diagnostic.exists()
        try:
            read = invoke("read", auth_miss, expected_status=17, OPCACHE_DEMO_NATIVE_FAILURE="read")
            run = invoke(
                "run", "--", "/usr/bin/true", AUTH_MISS=auth_miss, expected_status=17, OPCACHE_DEMO_NATIVE_FAILURE="run"
            )
            account = invoke("read", auth_miss, OPCACHE_DEMO_NATIVE_FAILURE="account")
            assert account.stderr == b""
            assert read.stdout == run.stdout == b""
            assert read.stderr == run.stderr
            assert b"RequestDelegatedSession" in read.stderr and b"fixture-credential" in read.stderr

            lines = diagnostic.read_text()
            records = [json.loads(line) for line in lines.splitlines()]
            assert [record["operation"] for record in records] == ["read", "run-prefetch", "account-list"]
            assert all(record["exitStatus"] == 17 and record["durationMS"] >= 0 for record in records)
            assert all(record["nativePID"] > 0 for record in records)
            assert all(record["stderrPresent"] and "requestdelegatedsession" in record["indicators"] for record in records)
            assert "fixture-credential" not in lines and "op://" not in lines and "auth-miss" not in lines
            assert diagnostic.stat().st_mode & 0o777 == 0o600
        finally:
            diagnostic.unlink(missing_ok=True)

        now = datetime(2026, 12, 16, 16)
        examples = (
            (FIRST, timedelta(minutes=30), "Past Hour"),
            (SECOND, timedelta(hours=2), "Today"),
            (THIRD, timedelta(days=1), "This Week"),
            (FORGOTTEN, timedelta(days=7), "Last Week"),
            (MASKED, timedelta(days=21), "Older"),
        )
        for reference, age, period in examples:
            assert policy(f"accessed:{(now - age).timestamp()}", reference) == 0
        sections = {item["path"].rsplit(" / ", 1)[-1]: item["period"] for item in menu(f"status:{now.timestamp()}")}
        assert [sections[reference.rsplit("/", 1)[-1]] for reference, _, _ in examples] == [
            period for _, _, period in examples
        ]
    finally:
        if agent.poll() is None:
            assert policy("reset") == 0
            stop(agent)
    print("Demo Keychain and CLI integration passed.")


if __name__ == "__main__":
    main()

"""Linux smoke test. Run python tools/qd-isolated.py /path/to/qd-client after a debug build.

Requires bubblewrap, user namespaces and the pinned Linux amd64 executable.
The test owns a throwaway root, network namespace, passwd entry and state.
No pkexec, desktop, tunnel or external service is involved.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from xml.etree import ElementTree


def isolate(qd):
    root = Path(__file__).resolve().parents[1] / "src-tauri"
    policy = ElementTree.parse(root / "linux/com.umiray.client.policy")
    for action, flag in [("helper", "--helper"), ("admin", "--helper-admin")]:
        node = policy.find(f"./action[@id='com.umiray.client.{action}']")
        assert node.findtext("./defaults/allow_active") == "auth_admin"
        assert node.findtext("./annotate[@key='org.freedesktop.policykit.exec.argv1']") == flag
    with tempfile.TemporaryDirectory() as temp:
        passwd = Path(temp) / "passwd"
        passwd.write_text("root:x:0:0:root:/root:/bin/sh\n")
        subprocess.run([
            "bwrap", "--unshare-all", "--die-with-parent", "--clearenv",
            "--uid", "0", "--gid", "0", "--cap-add", "CAP_SYS_ADMIN",
            "--setenv", "HOME", "/root", "--setenv", "PATH", "/usr/bin",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib", "/lib64", "--symlink", "usr/bin", "/bin",
            "--proc", "/proc", "--dev", "/dev", "--dir", "/run", "--dir", "/root",
            "--dir", "/var/lib", "--tmpfs", "/tmp", "--ro-bind", passwd, "/etc/passwd",
            "--ro-bind", qd, "/qd-dev", "--ro-bind", root / "target/debug/umiray-dev", "/umiray",
            "--ro-bind", Path(__file__).resolve(), "/check.py", "--chdir", "/tmp",
            "/usr/bin/python3", "-c", "import runpy; runpy.run_path('/check.py')['exercise']()",
        ], check=True, timeout=60)


def request(hello, path, body=None, success=True):
    req = urllib.request.Request(
        hello["api"] + "/client/api/" + path,
        headers={"X-QD-Token": hello["token"], "Content-Type": "application/json"},
        data=None if body is None else json.dumps(body).encode(),
    )
    try:
        response = urllib.request.urlopen(req, timeout=4)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        result = json.load(response)
    assert result["success"] == success, path
    return result.get("obj")


def exercise():
    db = Path("/root/umiray-dev/qd/client.db")
    db.parent.mkdir(parents=True)
    bad = Path("/tmp/qd-dev")
    bad.write_bytes(b"\x7fELF-invalid")
    rejected = subprocess.run(["/umiray", "--helper", "qd", bad, db], capture_output=True)
    assert rejected.returncode and "контрольная сумма" in rejected.stderr.decode()
    assert not db.exists()
    broker = subprocess.Popen(["/umiray", "--helper", "broker", "umiray-test"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert broker.stdout.readline().strip() == "UMIRAY_BROKER_READY"
    for first in (True, False):
        cmd = ["/umiray", "--helper-proxy", "umiray-test", "/tmp/exit", str(broker.pid),
               "qd", "/qd-dev", db]
        child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        hello = next(json.loads(line)["qdEmbedded"] for line in child.stdout
                     if line.startswith('{"qdEmbedded"'))
        assert "error" not in hello, hello.get("error")
        assert not request(hello, "state")["connected"]
        if first:
            initial = request(hello, "settings")
            for minutes in (0, 30, 480):
                got = request(hello, "settings", {"refreshMinutes": minutes, "fixedRate": 33})
                assert got["refreshMinutes"] == max(1, minutes)
                assert got["fixedRate"] == initial["fixedRate"]
            routes = request(hello, "routing", {
                "defaultRole": "direct", "rules": [{"process": "firefox", "role": "default"}],
                "domains": [{"domain": "test.invalid", "role": "direct"}],
            })
            assert routes["rules"][0]["role"] == "default"
            request(hello, "import", {"uri": "qd://synthetic@192.0.2.42:443#Trial"})
            request(hello, "import", {"uri": "qd://other@192.0.2.43:443#Other"}, False)
        else:
            assert request(hello, "about")["tag"] == "Trial"
            assert request(hello, "routing")["domains"][0]["domain"] == "test.invalid"
            assert not request(hello, "reset", {"subscription": True})["imported"]
            assert not request(hello, "routing")["rules"]
            child.terminate()  # proxy must wait for the broker's reply
        child.stdin.close()
        assert child.wait(timeout=8) == 0
    broker.stdin.close()
    assert broker.wait(timeout=6) == 0
    print("OK: policy, checksum rejection, broker, QD settings, routes, import, restart, reset")


if __name__ == "__main__":
    if len(sys.argv) != 2 or os.getuid() == 0:
        sys.exit("Run as a regular user with a path to the QD executable")
    isolate(Path(sys.argv[1]).resolve(strict=True))

"""Linux smoke & lifecycle test. Run python3 tools/qd-isolated.py /path/to/qd-client after a debug build.

Requires bubblewrap, user namespaces and the pinned Linux amd64 executable.
Tests app-lifetime native QD ownership, embedded QD isolation, broker EOF crash
reclaim, stale-session reclaim guard, inactive service preservation, and 50
consecutive acquire/release cycles without touching live host services.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from xml.etree import ElementTree


def isolate(qd):
    root = Path(__file__).resolve().parents[1] / "src-tauri"
    policy = ElementTree.parse(root / "linux/com.umiray.client.policy")
    for action, flag in [("helper", "--helper"), ("admin", "--helper-admin")]:
        node = policy.find(f"./action[@id='com.umiray.client.{action}']")
        assert node.findtext("./defaults/allow_active") == "auth_admin"
        assert node.findtext("./annotate[@key='org.freedesktop.policykit.exec.argv1']") == flag
    with tempfile.TemporaryDirectory() as temp:
        qd = shutil.copy(qd, Path(temp) / "qd-dev")  # owned by the uid mapped to root
        passwd = Path(temp) / "passwd"
        passwd.write_text("root:x:0:0:root:/root:/bin/sh\n")
        systemctl = Path(temp) / "systemctl"
        systemctl.write_text("""#!/bin/sh
state_file=/run/svc-state
[ -f "$state_file" ] || echo active > "$state_file"
echo "$1" >> /run/actions
case "$1" in
  is-system-running)
    if [ -f /run/sys-stopping ]; then
      echo stopping
    else
      echo running
    fi
    ;;
  list-jobs)
    echo "No jobs running."
    ;;
  show)
    cur=$(cat "$state_file")
    echo "ActiveState=$cur"
    echo "UnitFileState=enabled"
    ;;
  stop)
    echo inactive > "$state_file"
    rm -rf /run/qd-client
    ;;
  start)
    echo active > "$state_file"
    echo native > /run/restarted
    ;;
esac
""")
        systemctl.chmod(0o755)
        subprocess.run([
            "bwrap", "--unshare-all", "--die-with-parent", "--clearenv",
            "--uid", "0", "--gid", "0", "--cap-add", "CAP_SYS_ADMIN",
            "--setenv", "HOME", "/root", "--setenv", "PATH", "/usr/bin",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib", "/lib64", "--symlink", "usr/bin", "/bin",
            "--proc", "/proc", "--dev", "/dev", "--dir", "/run", "--dir", "/root",
            "--dir", "/var/lib", "--tmpfs", "/tmp", "--ro-bind", passwd, "/etc/passwd",
            "--dir", "/run/systemd/system", "--ro-bind", systemctl, "/usr/bin/systemctl",
            "--ro-bind", qd, "/qd-dev", "--ro-bind", root / "target/debug/umiray-dev", "/umiray",
            "--ro-bind", Path(__file__).resolve(), "/check.py", "--chdir", "/tmp",
            "/usr/bin/python3", "-c", "import runpy; runpy.run_path('/check.py')['exercise']()",
        ], check=True, timeout=120)


def proc_start_ticks(pid):
    raw = Path(f"/proc/{pid}/stat").read_text()
    after_comm = raw.rsplit(") ", 1)[1]
    return after_comm.split()[19]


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


def broker_call(broker_pid, sock_name, args):
    cmd = ["/umiray", "--helper-proxy", sock_name, "/tmp/exit", str(broker_pid), *args]
    res = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15)
    assert res.returncode == 0, f"broker_call {args} failed: {res.stderr}"
    return res.stdout


def exercise():
    db = Path("/root/umiray-dev/qd/client.db")
    db.parent.mkdir(parents=True)
    bad = Path("/tmp/qd-dev")
    bad.write_bytes(b"\x7fELF-invalid")
    rejected = subprocess.run(["/umiray", "--helper", "qd", bad, db], capture_output=True)
    assert rejected.returncode and "контрольная сумма" in rejected.stderr.decode()
    assert not db.exists()

    # 1. App-lifetime ownership via broker: service stays paused across embedded QD start/stop/restart.
    broker = subprocess.Popen(["/umiray", "--helper", "broker", "umiray-test"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert broker.stdout.readline().strip() == "UMIRAY_BROKER_READY"

    my_pid = str(os.getpid())
    my_ticks = proc_start_ticks(os.getpid())
    acq = broker_call(broker.pid, "umiray-test", ["qd-native", "acquire", my_pid, my_ticks, "sess-life"])
    assert "service_was_active=1" in acq
    assert Path("/run/svc-state").read_text().strip() == "inactive"
    owner_file = Path("/run/umiray-dev/native-qd-owner.json")
    assert owner_file.is_file()

    for first in (True, False):
        cmd = ["/umiray", "--helper-proxy", "umiray-test", "/tmp/exit", str(broker.pid),
               "qd", "/qd-dev", db]
        child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        hello = next(json.loads(line)["qdEmbedded"] for line in child.stdout
                     if line.startswith('{"qdEmbedded"'))
        pane = Path("/run/qd-client/ui.json")
        assert not pane.exists(), "embedded QD exposed its API to the native window"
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
            child.terminate()
        child.stdin.close()
        assert child.wait(timeout=8) == 0
        # Crucial T-210 invariant: service stays paused until full exit release!
        assert Path("/run/svc-state").read_text().strip() == "inactive"
        assert not Path("/run/restarted").exists()
        assert not pane.exists()

    # Stale session reclaim must be a no-op.
    stale = subprocess.run(["/umiray", "--helper", "qd-native", "reclaim", "sess-stale", "0"],
                           capture_output=True, text=True)
    assert stale.returncode == 0
    assert owner_file.is_file()
    assert Path("/run/svc-state").read_text().strip() == "inactive"

    # Explicit release on full exit restores service once.
    broker_call(broker.pid, "umiray-test", ["qd-native", "release", "sess-life"])
    assert Path("/run/restarted").read_text().strip() == "native"
    assert Path("/run/svc-state").read_text().strip() == "active"
    assert not owner_file.exists()

    broker.stdin.close()
    assert broker.wait(timeout=6) == 0

    # 2. Simulated GUI crash (broker EOF) automatically reclaims and restores service.
    Path("/run/restarted").unlink()
    crash_broker = subprocess.Popen(["/umiray", "--helper", "broker", "umiray-crash"],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert crash_broker.stdout.readline().strip() == "UMIRAY_BROKER_READY"
    # Spawn a short-lived dummy owner process that exits before broker EOF.
    dummy = subprocess.Popen(["/usr/bin/sleep", "30"])
    dummy_ticks = proc_start_ticks(dummy.pid)
    acq2 = broker_call(crash_broker.pid, "umiray-crash",
                       ["qd-native", "acquire", str(dummy.pid), dummy_ticks, "sess-crash"])
    assert "service_was_active=1" in acq2
    assert Path("/run/svc-state").read_text().strip() == "inactive"
    dummy.kill()
    dummy.wait(timeout=5)
    crash_broker.stdin.close()
    assert crash_broker.wait(timeout=8) == 0
    assert Path("/run/svc-state").read_text().strip() == "active"
    assert Path("/run/restarted").read_text().strip() == "native"
    assert not owner_file.exists()

    # 3. Initially inactive service is never started on release.
    Path("/run/restarted").unlink()
    Path("/run/svc-state").write_text("inactive\n")
    Path("/run/actions").write_text("")
    subprocess.run(["/umiray", "--helper", "qd-native", "acquire", my_pid, my_ticks, "sess-off"],
                   check=True, capture_output=True)
    subprocess.run(["/umiray", "--helper", "qd-native", "release", "sess-off"],
                   check=True, capture_output=True)
    assert Path("/run/svc-state").read_text().strip() == "inactive"
    assert not Path("/run/restarted").exists()
    assert "start" not in Path("/run/actions").read_text().splitlines()

    # 4. 50 consecutive acquire/release cycles with initially active service.
    Path("/run/svc-state").write_text("active\n")
    Path("/run/actions").write_text("")
    for i in range(50):
        sid = f"cycle-{i}"
        subprocess.run(["/umiray", "--helper", "qd-native", "acquire", my_pid, my_ticks, sid],
                       check=True, capture_output=True)
        subprocess.run(["/umiray", "--helper", "qd-native", "release", sid],
                       check=True, capture_output=True)
    assert not owner_file.exists()
    assert Path("/run/svc-state").read_text().strip() == "active"
    actions = Path("/run/actions").read_text().splitlines()
    assert actions.count("stop") == 50
    assert actions.count("start") == 50

    # 5. T-218: OS shutdown skips restarting qd-client.service and cleans owner record.
    Path("/run/svc-state").write_text("active\n")
    Path("/run/actions").write_text("")
    subprocess.run(["/umiray", "--helper", "qd-native", "acquire", my_pid, my_ticks, "sess-shut"],
                   check=True, capture_output=True)
    assert Path("/run/svc-state").read_text().strip() == "inactive"
    Path("/run/sys-stopping").write_text("1\n")
    subprocess.run(["/umiray", "--helper", "qd-native", "release", "sess-shut"],
                   check=True, capture_output=True)
    Path("/run/sys-stopping").unlink()
    assert not owner_file.exists()
    assert Path("/run/svc-state").read_text().strip() == "inactive"
    assert "start" not in Path("/run/actions").read_text().splitlines()

    # 6. T-216: qd-hosts helper validates entries and writes private hosts file without touching /etc/hosts.
    subprocess.run(["/umiray", "--helper", "qd-hosts", "203.0.113.55=a.inb.example,2001:db8::55=a.inb.example"],
                   check=True, capture_output=True)
    hosts_text = Path("/run/umiray-dev/qd-hosts-0").read_text()
    assert "203.0.113.55 a.inb.example\n" in hosts_text
    assert "2001:db8::55 a.inb.example\n" in hosts_text
    bad_hosts = subprocess.run(["/umiray", "--helper", "qd-hosts", "not-ip=a.example"],
                               capture_output=True)
    assert bad_hosts.returncode != 0

    print("OK: policy, checksum, app-lifetime ownership, broker EOF reclaim, stale guard, inactive preserve, 50 cycles, os-shutdown skip, qd-hosts")


if __name__ == "__main__":
    if len(sys.argv) != 2 or os.getuid() == 0:
        sys.exit("Run as a regular user with a path to the QD executable")
    isolate(Path(sys.argv[1]).resolve(strict=True))

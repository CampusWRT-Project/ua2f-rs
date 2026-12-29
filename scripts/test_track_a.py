"""Live NFQUEUE and receipt checks. Run under unshare -n with a private TMPDIR."""
import argparse
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

QUEUE_FILE = Path("/proc/net/netfilter/nfnetlink_queue")


def wait_for(path, process, check):
    deadline = time.monotonic() + 7
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(process.stderr.read())
        if path.exists():
            data = json.loads(path.read_bytes())
            if check(data):
                return data
        time.sleep(0.02)
    raise TimeoutError(path)


def launch(binary, root, role, port, stats):
    status = root / (role + ".json")
    cmd = [binary, "-q", str(port), "-n", "1", "--maxlen", "256",
           "--role", role, "--shard-cap", "64", "--session-limit", "1024",
           "--reserve-kib", "16384", "--rcvbuf-bytes", "262144",
           "--operation-id", "0123456789abcdef0123456789abcdef", "--generation", "42",
           "--status-file", str(status), "--ecn-policy", "qos_managed"]
    if stats:
        cmd.extend(["--stats-file", str(root / "stats.json")])
    return subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True)


def check_custom_queues(binary, root):
    status = root / "custom-pc.json"
    args = [binary, "--role", "pc", "-q", "10020", "-n", "2", "--reserve-kib", "32768",
            "--operation-id", "0123456789abcdef0123456789abcdef", "--generation", "42",
            "--status-file", str(status), "--peer-queues", "2", "--peer-queue-start"]
    rejected = subprocess.run([*args, "10021"], capture_output=True, text=True, timeout=3)
    assert rejected.returncode != 0 and "conflicting dual queue ownership" in rejected.stderr, rejected
    assert not status.exists() and "starting on NFQUEUE" not in rejected.stderr
    with subprocess.Popen([*args, "10030"], stderr=subprocess.PIPE, text=True) as proc:
        try:
            doc = wait_for(status, proc, lambda d: d["ready"])
            assert doc["pid"] == proc.pid and doc["queue_ids"] == [10020, 10021]
            listeners = {int(row.split()[0]): int(row.split()[1])
                         for row in QUEUE_FILE.read_text().splitlines()}
            assert doc["port_ids"] == [listeners[10020], listeners[10021]]
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    assert proc.returncode == 0
    print("custom PC 10020/2 bound with peer 10030/2, rejected overlap 10021/2 before bind")


def main(binary, baseline):
    if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
        raise RuntimeError("run in an isolated network namespace")
    caps = json.loads(subprocess.check_output([binary, "--print-capabilities"]))
    assert caps["budget_version"] == caps["receipt_version"] == 1
    assert "--role" in caps["flags"] and "--ecn-policy" in caps["flags"]
    assert {"--peer-queue-start", "--peer-queues"} <= set(caps["flags"])
    invalid = [["--unknown-budget"], ["--session-limit", "18446744073709551616"],
               ["--ecn-policy", "qos_managed", "--clear-ecn"],
               ["-q", "65535", "-n", "2"], ["--maxlen", "0"], ["--queues", "0"]]
    for flags in invalid:
        run = subprocess.run([binary, *flags], capture_output=True, text=True, timeout=3)
        assert run.returncode and "starting on NFQUEUE" not in run.stderr, run
    print("pre-bind rejections", len(invalid), "of", len(invalid))
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        check_custom_queues(binary, root)
        stats = root / "stats.json"
        if baseline:
            with launch(baseline, root, "pc", 10010, True) as proc:
                try:
                    doc = wait_for(stats, proc, lambda d: d["state"] == "running")
                    print("baseline schema", doc.get("schema_version"), "receipt", (root/"pc.json").exists(),
                          "exact", "counters_u64" in doc["nfq"])
                finally:
                    proc.terminate()
            stats.unlink()
        pc = launch(binary, root, "pc", 10010, True)
        mb = launch(binary, root, "mb", 10020, False)
        try:
            receipts = []
            for role, proc, queue in [("pc", pc, 10010), ("mb", mb, 10020)]:
                path = root / (role + ".json")
                doc = wait_for(path, proc, lambda d: d["ready"])
                listeners = {int(row.split()[0]): int(row.split()[1]) for row in
                             QUEUE_FILE.read_text().splitlines()}
                assert doc["checks"] == dict.fromkeys(["links", "workers", "queues", "ecn"], True)
                assert doc["role"] == role and doc["pid"] == proc.pid
                assert doc["queue_ids"] == [queue] and doc["port_ids"] == [listeners[queue]]
                assert doc["rcvbuf_request"] == 262144 and doc["rcvbuf_granted"] == [524288]
                assert doc["ct_rcvbuf_granted"] == 524288
                assert doc["ecn_policy"] == "qos_managed" and not doc["clear_ecn_effective"]
                assert doc["applied_generation"] == 42 and len(doc["instance_id"]) == 32
                assert doc["start_ticks"] == int(Path(f"/proc/{proc.pid}/stat").read_text().split()[21])
                assert path.stat().st_size <= 4096 and path.stat().st_mode & 0o777 == 0o600
                print(role, "ready", doc["queue_ids"], doc["port_ids"], "grant", doc["rcvbuf_granted"],
                      "CT", doc["ct_rcvbuf_granted"], "receipt_bytes", path.stat().st_size)
                receipts.append(doc)
            assert sum(d["replay_limit"] for d in receipts) == 6291456
            assert sum(d["session_limit"] for d in receipts) == 2048
            assert receipts[0]["instance_id"] != receipts[1]["instance_id"]
            assert not (root/"mb_stats.json").exists()
            print("dual total sessions=2048 replay=6291456 maxlen=256 queues=2")
            first = wait_for(stats, pc, lambda s: s["seq"] > 0)
            subprocess.run(["nft", "-f", "-"], check=True, text=True,
                           input="table inet test { chain out { type filter hook output priority 0; udp dport 29091 queue num 10010; }\n}\n")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.bind(("127.0.0.1", 29091))
                sock.settimeout(2)
                for _ in range(32):
                    sock.sendto(b"probe", sock.getsockname())
                    assert sock.recv(16) == b"probe"
            pc.send_signal(signal.SIGHUP)
            second = wait_for(stats, pc, lambda s: s["seq"] > first["seq"] and s["nfq"]["packets_received"] >= 32)
            assert second["instance_id"] == first["instance_id"] and second["schema_version"] == 2
            assert second["valid_for_ms"] == 6000 and second["applied_generation"] == 42
            assert second["instance_start_ms"] <= first["monotonic_ms"] <= second["monotonic_ms"] <= second["published_ms"]
            assert 0 <= time.clock_gettime_ns(time.CLOCK_BOOTTIME)//1000000 - second["monotonic_ms"] < 6000
            nfq = second["nfq"]
            for key in ("packets_received", "handler_entries", "verdicts_sent"):
                assert nfq[key] == 32 and nfq["counters_u64"][key] == "32"
            assert nfq["startup_accepted"] == nfq["verdict_errors"] == nfq["receive_errors"] == 0
            print("stats seq", first["seq"], second["seq"], "received=32 handlers=32 sent=32 errors=0")
            renewed = wait_for(root/"mb.json", mb, lambda d: d["verified_ms"] > receipts[1]["verified_ms"])
            assert renewed["ready"]
            print("stats-off receipt refresh_ms", renewed["verified_ms"] - receipts[1]["verified_ms"])
        finally:
            for proc in (pc, mb):
                proc.terminate()
                proc.wait(timeout=5)
        assert not json.loads((root/"pc.json").read_bytes())["ready"]
        assert not json.loads((root/"mb.json").read_bytes())["ready"]
        print("shutdown invalidated both receipts")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("--baseline")
    options = parser.parse_args()
    main(options.binary, options.baseline)

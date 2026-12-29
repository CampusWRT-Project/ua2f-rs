#!/usr/bin/env python3
"""Automated 3-netns E2E verification suite for uarf (TC-01 through TC-05 + RSS check)."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


def run_ns(
    ns: str, cmd: list[str], check: bool = True, timeout: int = 30
) -> subprocess.CompletedProcess[str]:
    """Runs a command inside the specified lab namespace."""
    full = ["ip", "netns", "exec", ns] + cmd
    return subprocess.run(full, capture_output=True, text=True, check=check, timeout=timeout)


def get_conntrack() -> str:
    """Reads the router connection table."""
    return run_ns("ns_router", ["conntrack", "-L"], check=False).stdout


def lab_flow(line: str, sport: int, dport: int) -> bool:
    """Match the original tuple before conntrack's translated reply tuple."""
    original = re.search(r"\bsrc=\S+ dst=\S+ sport=\d+ dport=\d+\b", line)
    return bool(original and original.group() == (
        f"src=10.10.1.2 dst=10.10.2.2 sport={sport} dport={dport}"
    ) and line.split()[0] == "tcp")


def low_mark(line: str) -> int:
    mark = re.search(r"\bmark=(0x[\da-fA-F]+|\d+)\b", line)
    return (int(mark[1], 0) & 0x000fffff) if mark else -1


def active_http(sport: int) -> str | None:
    for line in get_conntrack().splitlines():
        if lab_flow(line, sport, 8080) and "ESTABLISHED" in line:
            assert "[OFFLOAD]" not in line and "[HW_OFFLOAD]" not in line, line
            if low_mark(line) == 44:
                return line
    return None


def wait_lab(bypass: bool = False) -> None:
    """Wait for an actual HTTP response from the private test server."""
    for _ in range(60):
        reply = run_ns("ns_client", [
            "curl", "-fsS", "--max-time", "1", "-A", "LabProbe",
            "http://10.10.2.2:8080/1k",
        ], check=False)
        if reply.returncode == 0:
            if bypass:
                assert reply.stdout.strip() == "UA=LabProbe", reply.stdout
                print("[PASS] Private destination bypass kept the original UA")
            return
        time.sleep(0.1)
    raise AssertionError("lab HTTP server or NFQUEUE workers not ready")


def tc01_single_http():
    print("=== TC-01: Standard single-packet HTTP + checksum check ===")
    ua = "Mozilla/5.0 TestAgent/1.0"
    pcap = os.path.join(tempfile.gettempdir(), "uarf_tc01.pcap")
    # The capture process may drop privileges. Open the private output in
    # the parent and request immediate delivery for short loopback transfers.
    with open(pcap, "wb") as output:
        tcpdump = subprocess.Popen(
            ["ip", "netns", "exec", "ns_server", "tcpdump", "--immediate-mode",
             "-U", "-nn", "-i", "s-eth0", "-w", "-", "tcp", "port", "8080"],
            stdout=output,
        )
        try:
            time.sleep(0.3)
            res = run_ns("ns_client", ["curl", "-fsS", "-A", ua, "http://10.10.2.2:8080/"])
            out = res.stdout.strip()
        finally:
            time.sleep(0.2)
            tcpdump.terminate()
            tcpdump.wait(timeout=5)

    expected = "UA=" + ("F" * len(ua))
    assert out == expected, f"TC-01 failed: got {out!r}, expected {expected!r}"

    # Verify zero bad TCP checksums on ns_server
    chk = subprocess.run(
        ["tcpdump", "-nnvv", "-r", pcap],
        capture_output=True,
        text=True,
        check=False,
    )
    chk.check_returncode()
    assert chk.stdout.strip(), "TC-01 failed: tcpdump captured no packets"
    bad_cksum = [
        line for line in chk.stdout.splitlines()
        if "bad cksum" in line.lower() or "incorrect" in line.lower()
    ]
    assert not bad_cksum, f"TC-01 failed: bad TCP checksums detected:\n" + "\n".join(bad_cksum[:5])
    print(f"  [PASS] Received {out!r}, 0 bad TCP checksums.")


def tc02_keepalive():
    print("=== TC-02: HTTP Keep-Alive 10 consecutive requests (mark=44, no [OFFLOAD]) ===")
    client_code = r"""
import socket
import sys
s = socket.create_connection(("10.10.2.2", 8080), timeout=10)
def receive():
    chunk = s.recv(4096)
    if not chunk:
        raise EOFError("TC-02 premature EOF")
    return chunk
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
for i in range(10):
    ua = f"KeepAliveAgent-{i:02d}-Secret"
    req = f"GET /ka/{i} HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Agent: {ua}\r\nConnection: keep-alive\r\n\r\n".encode()
    s.sendall(req)
    data = b""
    while b"\r\n\r\n" not in data:
        data += receive()
    hdr, body = data.split(b"\r\n\r\n", 1)
    cl = 0
    for line in hdr.decode().splitlines():
        if line.lower().startswith("content-length:"):
            cl = int(line.split(":", 1)[1].strip())
    while len(body) < cl:
        body += receive()
    got = body.decode().strip()
    exp = "UA=" + ("F" * len(ua))
    assert got == exp, f"req {i}: got {got!r}, expected {exp!r}"
# Keep the exact tested connection alive until the parent checks its mark.
print(s.getsockname()[1], flush=True)
sys.stdin.readline()
s.close()
"""
    with subprocess.Popen(
        ["ip", "netns", "exec", "ns_client", "python3", "-c", client_code],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as client:
        try:
            port = client.stdout.readline().strip()
            assert port.isdigit(), "TC-02 client failed before finishing all 10 requests"
            line = active_http(int(port))
            assert line, f"TC-02 missing HTTP mark 44 on source port {port}"
        finally:
            client.communicate(input="done\n", timeout=15)
        assert client.returncode == 0, f"TC-02 client exited {client.returncode}"
    print(f"  [PASS] 10/10 Keep-Alive UAs rewritten; conntrack: {line.strip()}")


def tc03_split_tcp_segments():
    print("=== TC-03: Split User-Agent across multiple TCP segments ===")
    client_code = r"""
import socket
import time
s = socket.create_connection(("10.10.2.2", 8080), timeout=10)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.sendall(b"GET /split HTTP/1.1\r\nHost: 10.10.2.2\r\nUser-Ag")
time.sleep(0.05)
s.sendall(b"ent: Secret")
time.sleep(0.05)
s.sendall(b"UA/1.0\r\nConnection: close\r\n\r\n")
resp = b""
while True:
    chunk = s.recv(4096)
    if not chunk:
        break
    resp += chunk
s.close()
body = resp.split(b"\r\n\r\n", 1)[1].decode().strip()
exp = "UA=" + ("F" * len("SecretUA/1.0"))
assert body == exp, f"got {body!r}, expected {exp!r}"
print("SPLIT_OK:", body)
"""
    res = run_ns("ns_client", ["python3", "-c", client_code])
    assert "SPLIT_OK:" in res.stdout, f"TC-03 failed: {res.stdout} {res.stderr}"
    print(f"  [PASS] {res.stdout.strip()}")


def tc04_non_http_offload():
    print("=== TC-04: Non-HTTP traffic on non-standard port 8081 -> mark=43 + [OFFLOAD] ===")
    iperf_srv = subprocess.Popen(
        ["ip", "netns", "exec", "ns_server", "iperf3", "-s", "-p", "8081"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.4)
    try:
        iperf_cli = subprocess.Popen(
            ["ip", "netns", "exec", "ns_client", "iperf3", "-c", "10.10.2.2", "-p", "8081", "--cport", "21004", "-t", "3"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        seen_offload = None
        for _ in range(15):
            time.sleep(0.2)
            ct = get_conntrack()
            for line in ct.splitlines():
                if lab_flow(line, 21004, 8081) and low_mark(line) == 43 and "[OFFLOAD]" in line:
                    seen_offload = line.strip()
                    break
            if seen_offload:
                break
        out, err = iperf_cli.communicate(timeout=15)
        assert iperf_cli.returncode == 0, f"TC-04 iperf3 failed: {out} {err}"
        assert seen_offload, f"TC-04 failed: never saw mark=43 + [OFFLOAD] on port 8081.\nconntrack:\n{get_conntrack()}"
        # Extract throughput summary line
        bw_lines = [l.strip() for l in out.splitlines() if "sender" in l or "receiver" in l]
        print(f"  [PASS] conntrack: {seen_offload}")
        for bl in bw_lines:
            print(f"         iperf3: {bl}")
    finally:
        iperf_srv.terminate()
        iperf_srv.wait(timeout=5)


def tc05_connection_close():
    print("=== TC-05: Connection: close download, rewritten UA, mark 44, no offload ===")
    ua = "CurlDownloadAgent/9.9"
    headers = os.path.join(tempfile.gettempdir(), "uarf_tc05_hdr.txt")
    p = subprocess.Popen(
        [
            "ip", "netns", "exec", "ns_client",
            "curl", "-fsS", "--local-port", "21005", "-D", headers,
            "-H", "Connection: close",
            "-A", ua,
            "-o", "/dev/null",
            "--limit-rate", "25M",
            "http://10.10.2.2:8080/100m.bin?mb=40",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    observed = None
    try:
        for _ in range(20):
            if p.poll() is not None:
                break
            observed = active_http(21005) or observed
            time.sleep(0.15)
        out, err = p.communicate(timeout=30)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    assert p.returncode == 0, f"TC-05 curl failed: {out} {err}"

    with open(headers, "r", encoding="utf-8") as f:
        hdrs = f.read()
    exp_hdr = "X-Received-UA: " + ("F" * len(ua))
    assert exp_hdr.lower() in hdrs.lower(), f"TC-05 failed: UA not rewritten in headers:\n{hdrs}"
    assert observed, "TC-05 missing active mark 44 on the download connection"
    print(f"  [PASS] Header verified ({exp_hdr}), conntrack: {observed}")


def check_rss(pid: int) -> int:
    """Checks the live RSS against the router memory budget."""
    with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("VmRSS:"):
                kb = int(line.split()[1])
                print(f"=== Memory Baseline: uarf-core VmRSS = {kb} kB ({kb / 1024:.2f} MiB) ===")
                assert kb <= 3072, f"VmRSS {kb} kB exceeds 3 MiB budget!"
                return kb
    raise AssertionError("missing VmRSS measurement")


def tc_attached(proc: Path, ifindex: int) -> bool:
    """Require a live link or a legacy ingress filter owned by this process."""
    programs = set()
    for fd in (proc / "fdinfo").iterdir():
        try:
            fields = dict(re.findall(r"^(\w+):\s*(\S+)", fd.read_text(), re.M))
        except FileNotFoundError:
            continue
        if (fields.get("link_type") == "tcx" and fields.get("ifindex") == str(ifindex)
                and fields.get("attach_type") in ("46", "tcx_ingress")):
            return True
        if "prog_id" in fields:
            programs.add(fields["prog_id"])
    filters = run_ns("ns_router", ["tc", "filter", "show", "dev", "lan0", "ingress"])
    for line in filters.stdout.splitlines():
        match = re.search(r"\bid (\d+)\b", line)
        if match and match[1] in programs and re.search(r"\b(uarf_tc_fastpat[h]?|uarf-ebpf)\b", line):
            return True
    return False


def require_stage2(pid: int, stats: str, obj: str) -> None:
    """Reject load fallback, stale snapshots and unrelated classifiers."""
    proc = Path("/proc") / str(pid)
    for _ in range(100):
        if not proc.is_dir():
            raise RuntimeError(f"Stage 2 process {pid} exited")
        if Path(stats).is_file():
            snapshot = json.loads(Path(stats).read_text())
            if snapshot.get("pid") == pid:
                break
        time.sleep(0.05)
    else:
        raise RuntimeError(f"no current Stage 2 snapshot for PID {pid}")
    ebpf = snapshot.get("ebpf", {})
    if (snapshot.get("state") != "running" or snapshot.get("ebpf_direction") != "ingress"
            or ebpf.get("attached") is not True or ebpf.get("iface") != "lan0"):
        raise RuntimeError(f"Stage 2 did not attach on lan0 ingress: {ebpf}")
    args = (proc / "cmdline").read_bytes().split(b"\0")
    if (b"--ebpf", os.fsencode(obj)) not in zip(args, args[1:]):
        raise RuntimeError("Stage 2 process did not receive the specified ELF")
    device = run_ns("ns_router", ["ip", "-j", "link", "show", "dev", "lan0"])
    if not tc_attached(proc, json.loads(device.stdout)[0]["ifindex"]):
        raise RuntimeError("no active Stage 2 TC attachment on lan0 ingress")
    print(f"[PASS] Stage 2 attached on lan0 ingress by PID {pid}")


def main() -> None:
    """Runs all five network cases and the optional memory check."""
    parser = argparse.ArgumentParser()
    parser.add_argument("pid", nargs="?", type=int)
    parser.add_argument("--ready", action="store_true")
    parser.add_argument("--bypass", action="store_true")
    parser.add_argument("--stage2", nargs=2, metavar=("STATS", "ELF"))
    args = parser.parse_args()
    uarf_pid = args.pid
    if args.stage2:
        if not uarf_pid:
            parser.error("--stage2 requires a PID")
        require_stage2(uarf_pid, *args.stage2)
    wait_lab(args.bypass)
    if args.bypass or args.ready:
        return
    tc01_single_http()
    tc02_keepalive()
    tc03_split_tcp_segments()
    tc04_non_http_offload()
    tc05_connection_close()
    if args.stage2:
        require_stage2(uarf_pid, *args.stage2)
    if uarf_pid:
        check_rss(uarf_pid)
    print("\nALL E2E TESTS (TC-01 .. TC-05) PASSED!")


if __name__ == "__main__":
    main()

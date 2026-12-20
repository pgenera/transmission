#!/usr/bin/env python3
import argparse
import base64
import hashlib
import json
import os
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

PIECE_SIZE = 2 * 1024 * 1024
MIB = 1024 * 1024
CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
DEFAULT_SCENARIOS = ["single-dl", "single-dl-mse", "multi-dl", "verify", "mixed"]


def bencode(obj):
    if isinstance(obj, int):
        return f"i{obj}e".encode()
    if isinstance(obj, bytes):
        return f"{len(obj)}:".encode() + obj
    if isinstance(obj, str):
        b = obj.encode()
        return f"{len(b)}:".encode() + b
    if isinstance(obj, list):
        return b"l" + b"".join(bencode(x) for x in obj) + b"e"
    if isinstance(obj, dict):
        items = sorted(obj.items(), key=lambda kv: kv[0].encode() if isinstance(kv[0], str) else kv[0])
        return b"d" + b"".join(bencode(k) + bencode(v) for k, v in items) + b"e"
    raise TypeError(type(obj))


def generate_file_and_torrent(data_dir: Path, name: str, size_bytes: int, seed_tag: int):
    bin_path = data_dir / f"{name}.bin"
    tor_path = data_dir / f"{name}.torrent"
    meta_path = data_dir / f"{name}.ih"

    if bin_path.exists() and tor_path.exists() and meta_path.exists() and bin_path.stat().st_size == size_bytes:
        return bin_path, tor_path, meta_path.read_text().strip()

    assert size_bytes % PIECE_SIZE == 0, f"size_bytes ({size_bytes}) must be a multiple of {PIECE_SIZE}"
    num_pieces = size_bytes // PIECE_SIZE

    base = bytearray()
    block = hashlib.sha256(f"seed-{seed_tag}".encode()).digest()
    while len(base) < PIECE_SIZE:
        block = hashlib.sha256(block).digest()
        base.extend(block)
    base = base[:PIECE_SIZE]

    hashes = bytearray()
    with open(bin_path, "wb") as f:
        for p in range(num_pieces):
            piece = bytearray(base)
            tag = (seed_tag * 1_000_003 + p).to_bytes(8, "big")
            piece[0:8] = tag
            piece[PIECE_SIZE // 2 : PIECE_SIZE // 2 + 8] = tag
            f.write(piece)
            hashes.extend(hashlib.sha1(piece).digest())

    info = {
        "length": size_bytes,
        "name": f"{name}.bin",
        "piece length": PIECE_SIZE,
        "pieces": bytes(hashes),
    }
    info_hash = hashlib.sha1(bencode(info)).hexdigest()
    tor_path.write_bytes(bencode({"info": info}))
    meta_path.write_text(info_hash)
    return bin_path, tor_path, info_hash


def pick_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def read_proc_cpu_secs(pid: int) -> float:
    stat = Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1].split()
    return (int(stat[11]) + int(stat[12])) / CLK_TCK


def stop_proc(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def pct(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, int(round((p / 100.0) * (len(s) - 1))))
    return s[idx]


class DaemonRpc:
    def __init__(self, port: int):
        self.url = f"http://127.0.0.1:{port}/transmission/rpc"
        self.sid = ""

    def call(self, method: str, arguments=None):
        payload = json.dumps({"method": method, "arguments": arguments or {}}).encode()
        t0 = time.perf_counter()
        for _ in range(3):
            req = urllib.request.Request(
                self.url,
                data=payload,
                headers={"Content-Type": "application/json", "X-Transmission-Session-Id": self.sid},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    data = json.loads(resp.read().decode())
                    dt_ms = (time.perf_counter() - t0) * 1000.0
                    if data.get("result") != "success":
                        raise RuntimeError(f"RPC {method} failed: {data}")
                    return data.get("arguments", {}), dt_ms
            except urllib.error.HTTPError as e:
                if e.code == 409:
                    self.sid = e.headers.get("X-Transmission-Session-Id", "")
                    continue
                raise
        raise RuntimeError(f"RPC {method} failed after retries")


class DaemonInstance:
    def __init__(self, binary: str, label: str, work_dir: Path, encryption: int = 0):
        self.binary = binary
        self.label = label
        self.encryption = encryption
        self.peer_port = pick_free_port()
        self.rpc_port = pick_free_port()
        self.cfg_dir = work_dir / f"cfg-{label}-{self.rpc_port}"
        self.dl_dir = work_dir / f"dl-{label}-{self.rpc_port}"
        self.cfg_dir.mkdir(parents=True, exist_ok=True)
        self.dl_dir.mkdir(parents=True, exist_ok=True)
        self.rpc = DaemonRpc(self.rpc_port)
        self.proc = None

    def start(self):
        settings = {
            "bind-address-ipv4": "127.0.0.1",
            "dht-enabled": False,
            "download-dir": str(self.dl_dir),
            "download-queue-enabled": False,
            "encryption": self.encryption,
            "incomplete-dir-enabled": False,
            "lpd-enabled": False,
            "peer-limit-global": 200,
            "peer-limit-per-torrent": 50,
            "peer-port": self.peer_port,
            "pex-enabled": False,
            "port-forwarding-enabled": False,
            "preallocation": 0,
            "rpc-authentication-required": False,
            "rpc-bind-address": "127.0.0.1",
            "rpc-enabled": True,
            "rpc-port": self.rpc_port,
            "rpc-whitelist-enabled": False,
            "speed-limit-down-enabled": False,
            "speed-limit-up-enabled": False,
            "utp-enabled": False,
        }
        (self.cfg_dir / "settings.json").write_text(json.dumps(settings, indent=2))
        self.log_file = open(self.cfg_dir / "daemon.log", "w")
        self.proc = subprocess.Popen(
            [self.binary, "-f", "-g", str(self.cfg_dir), "--no-portmap", "--log-level=error"],
            stdout=self.log_file,
            stderr=subprocess.STDOUT,
        )
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"Daemon exited early ({self.proc.returncode}): {(self.cfg_dir / 'daemon.log').read_text()}")
            try:
                self.rpc.call("session-get")
                return
            except Exception:
                time.sleep(0.05)
        raise RuntimeError("Timed out waiting for daemon RPC")

    def add_torrent(self, tor_path: Path, paused: bool = False) -> int:
        metainfo = base64.b64encode(tor_path.read_bytes()).decode()
        args, _ = self.rpc.call(
            "torrent-add",
            {"metainfo": metainfo, "download-dir": str(self.dl_dir), "paused": paused},
        )
        tor = args.get("torrent-added") or args.get("torrent-duplicate")
        return int(tor["id"])

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        if hasattr(self, "log_file"):
            self.log_file.close()
        shutil.rmtree(self.cfg_dir, ignore_errors=True)
        shutil.rmtree(self.dl_dir, ignore_errors=True)


def run_single_dl(bt_peer: str, binary: str, label: str, work_dir: Path, assets: dict, encrypt: bool):
    bin_path, tor_path, ih = assets["single"]
    size = bin_path.stat().st_size
    d = DaemonInstance(binary, label, work_dir, encryption=2 if encrypt else 0)
    seed = None
    try:
        d.start()
        tid = d.add_torrent(tor_path, paused=False)
        t_launch = time.perf_counter()
        cmd = [
            bt_peer,
            "--mode=seed",
            f"--port={d.peer_port}",
            f"--infohash-hex={ih}",
            f"--file={bin_path}",
            f"--piece-size={PIECE_SIZE}",
            "--peers=4",
            "--ip-start=2",
        ]
        if encrypt:
            cmd.append("--encrypt")
        seed = subprocess.Popen(cmd)

        t_start = None
        cpu0 = None
        bytes0 = 0
        rpc_lat = []
        while True:
            args, dt = d.rpc.call("torrent-get", {"ids": [tid], "fields": ["id", "leftUntilDone", "downloadedEver", "corruptEver"]})
            t = args["torrents"][0]
            if t["corruptEver"] != 0:
                raise RuntimeError(f"corruptEver={t['corruptEver']} on {label}")
            if t_start is None and int(t["downloadedEver"]) > 0:
                t_start = time.perf_counter()
                cpu0 = read_proc_cpu_secs(d.proc.pid)
                bytes0 = int(t["downloadedEver"])
            elif t_start is not None:
                rpc_lat.append(dt)
            if t["leftUntilDone"] == 0:
                if t_start is None:
                    raise RuntimeError(f"Download finished before active window captured on {label}")
                break
            if time.perf_counter() - t_launch > 180:
                raise RuntimeError(f"Timeout in single-dl ({label}, encrypt={encrypt}), left={t['leftUntilDone']}")
            time.sleep(0.02 if t_start is None else 0.05)

        t_end = time.perf_counter()
        cpu1 = read_proc_cpu_secs(d.proc.pid)
        wall = t_end - t_start
        return {
            "wall_s": wall,
            "mib_s": ((size - bytes0) / MIB) / wall,
            "cores": (cpu1 - cpu0) / wall,
            "rpc_p50": statistics.median(rpc_lat) if rpc_lat else 0.0,
            "rpc_p95": pct(rpc_lat, 95),
            "rpc_max": max(rpc_lat) if rpc_lat else 0.0,
        }
    finally:
        stop_proc(seed)
        d.stop()


def run_multi_dl(bt_peer: str, binary: str, label: str, work_dir: Path, assets: dict):
    items = [assets[f"multi_{i}"] for i in range(4)]
    total_size = sum(p.stat().st_size for p, _, _ in items)
    d = DaemonInstance(binary, label, work_dir, encryption=0)
    seeds = []
    try:
        d.start()
        tids = [d.add_torrent(tp, paused=False) for _, tp, _ in items]
        t_launch = time.perf_counter()
        for i, (bp, _, ih) in enumerate(items):
            seeds.append(
                subprocess.Popen(
                    [
                        bt_peer,
                        "--mode=seed",
                        f"--port={d.peer_port}",
                        f"--infohash-hex={ih}",
                        f"--file={bp}",
                        f"--piece-size={PIECE_SIZE}",
                        "--peers=2",
                        f"--ip-start={2 + i * 2}",
                    ]
                )
            )

        t_start = None
        cpu0 = None
        bytes0 = 0
        rpc_lat = []
        while True:
            args, dt = d.rpc.call("torrent-get", {"ids": tids, "fields": ["id", "leftUntilDone", "downloadedEver", "corruptEver"]})
            tors = args["torrents"]
            for t in tors:
                if t["corruptEver"] != 0:
                    raise RuntimeError(f"corruptEver={t['corruptEver']} on {label}")
            dl_ever = sum(int(t["downloadedEver"]) for t in tors)
            if t_start is None and dl_ever > 0:
                t_start = time.perf_counter()
                cpu0 = read_proc_cpu_secs(d.proc.pid)
                bytes0 = dl_ever
            elif t_start is not None:
                rpc_lat.append(dt)
            if all(t["leftUntilDone"] == 0 for t in tors):
                if t_start is None:
                    raise RuntimeError(f"Multi download finished before active window captured on {label}")
                break
            if time.perf_counter() - t_launch > 180:
                raise RuntimeError(f"Timeout in multi-dl ({label}), left={sum(t['leftUntilDone'] for t in tors)}")
            time.sleep(0.02 if t_start is None else 0.05)

        t_end = time.perf_counter()
        cpu1 = read_proc_cpu_secs(d.proc.pid)
        wall = t_end - t_start
        return {
            "wall_s": wall,
            "mib_s": ((total_size - bytes0) / MIB) / wall,
            "cores": (cpu1 - cpu0) / wall,
            "rpc_p50": statistics.median(rpc_lat) if rpc_lat else 0.0,
            "rpc_p95": pct(rpc_lat, 95),
            "rpc_max": max(rpc_lat) if rpc_lat else 0.0,
        }
    finally:
        for s in seeds:
            stop_proc(s)
        d.stop()


def run_verify(binary: str, label: str, work_dir: Path, assets: dict):
    bin_path, tor_path, _ = assets["single"]
    size = bin_path.stat().st_size
    d = DaemonInstance(binary, label, work_dir)
    try:
        shutil.copyfile(bin_path, d.dl_dir / bin_path.name)
        d.start()
        cpu0 = read_proc_cpu_secs(d.proc.pid)
        t0 = time.perf_counter()
        tid = d.add_torrent(tor_path, paused=True)
        d.rpc.call("torrent-verify", {"ids": [tid]})
        while True:
            args, _ = d.rpc.call("torrent-get", {"ids": [tid], "fields": ["id", "haveValid", "status"]})
            t = args["torrents"][0]
            if t["haveValid"] == size and t["status"] not in (1, 2):
                break
            if time.perf_counter() - t0 > 180:
                raise RuntimeError(f"Timeout in verify ({label}): {t}")
            time.sleep(0.02)
        wall = time.perf_counter() - t0
        cpu1 = read_proc_cpu_secs(d.proc.pid)
        return {
            "wall_s": wall,
            "mib_s": (size / MIB) / wall,
            "cores": (cpu1 - cpu0) / wall,
        }
    finally:
        d.stop()


def run_mixed(bt_peer: str, binary: str, label: str, work_dir: Path, assets: dict):
    dl_bin, dl_tor, dl_ih = assets["mix_dl"]
    ul_bin, ul_tor, ul_ih = assets["mix_ul"]
    dl_size = dl_bin.stat().st_size
    ul_size = ul_bin.stat().st_size
    d = DaemonInstance(binary, label, work_dir, encryption=0)
    seed = None
    leech = None
    try:
        shutil.copyfile(ul_bin, d.dl_dir / ul_bin.name)
        d.start()
        ul_tid = d.add_torrent(ul_tor, paused=False)
        while True:
            args, _ = d.rpc.call("torrent-get", {"ids": [ul_tid], "fields": ["haveValid", "status"]})
            t = args["torrents"][0]
            if t["haveValid"] == ul_size and t["status"] not in (1, 2):
                break
            time.sleep(0.02)

        dl_tid = d.add_torrent(dl_tor, paused=False)
        t_launch = time.perf_counter()
        seed = subprocess.Popen(
            [
                bt_peer,
                "--mode=seed",
                f"--port={d.peer_port}",
                f"--infohash-hex={dl_ih}",
                f"--file={dl_bin}",
                f"--piece-size={PIECE_SIZE}",
                "--peers=4",
                "--ip-start=2",
            ]
        )
        leech = subprocess.Popen(
            [
                bt_peer,
                "--mode=leech",
                f"--port={d.peer_port}",
                f"--infohash-hex={ul_ih}",
                f"--size={ul_size}",
                f"--piece-size={PIECE_SIZE}",
                "--peers=4",
                "--ip-start=10",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        t_any_start = None
        cpu0 = None
        t_dl_start = None
        dl_bytes0 = 0
        t_dl_end = None
        t_ul_start = None
        ul_bytes0 = 0
        t_ul_end = None
        rpc_lat = []
        while t_dl_end is None or t_ul_end is None:
            args, dt = d.rpc.call("torrent-get", {"ids": [dl_tid, ul_tid], "fields": ["id", "leftUntilDone", "downloadedEver", "uploadedEver", "corruptEver"]})
            by_id = {int(t["id"]): t for t in args["torrents"]}
            dl_t = by_id[dl_tid]
            ul_t = by_id[ul_tid]
            if dl_t["corruptEver"] != 0:
                raise RuntimeError(f"corruptEver={dl_t['corruptEver']} on {label}")

            now = time.perf_counter()
            if t_dl_start is None and int(dl_t["downloadedEver"]) > 0:
                t_dl_start = now
                dl_bytes0 = int(dl_t["downloadedEver"])
            if t_ul_start is None and int(ul_t["uploadedEver"]) > 0:
                t_ul_start = now
                ul_bytes0 = int(ul_t["uploadedEver"])
            if t_any_start is None and (t_dl_start is not None or t_ul_start is not None):
                t_any_start = now
                cpu0 = read_proc_cpu_secs(d.proc.pid)
            elif t_any_start is not None:
                rpc_lat.append(dt)

            if t_dl_end is None and dl_t["leftUntilDone"] == 0:
                t_dl_end = now

            if t_ul_end is None and leech.poll() is not None:
                out, err = leech.communicate()
                if leech.returncode != 0:
                    raise RuntimeError(f"bt-peer leech failed ({label}): rc={leech.returncode} out={out} err={err}")
                t_ul_end = time.perf_counter()

            if now - t_launch > 180:
                raise RuntimeError(f"Timeout in mixed ({label}): dl_end={t_dl_end} ul_end={t_ul_end}")
            time.sleep(0.02 if t_any_start is None else 0.05)

        if t_dl_start is None or t_ul_start is None or t_any_start is None:
            raise RuntimeError(f"Mixed finished without capturing start times on {label}")
        cpu1 = read_proc_cpu_secs(d.proc.pid)
        dl_wall = t_dl_end - t_dl_start
        ul_wall = t_ul_end - t_ul_start
        total_wall = max(t_dl_end, t_ul_end) - t_any_start
        total_bytes = (dl_size - dl_bytes0) + (ul_size - ul_bytes0)
        return {
            "wall_s": total_wall,
            "dl_wall_s": dl_wall,
            "ul_wall_s": ul_wall,
            "dl_mib_s": ((dl_size - dl_bytes0) / MIB) / dl_wall,
            "ul_mib_s": ((ul_size - ul_bytes0) / MIB) / ul_wall,
            "mib_s": (total_bytes / MIB) / total_wall,
            "cores": (cpu1 - cpu0) / total_wall,
            "rpc_p50": statistics.median(rpc_lat) if rpc_lat else 0.0,
            "rpc_p95": pct(rpc_lat, 95),
            "rpc_max": max(rpc_lat) if rpc_lat else 0.0,
        }
    finally:
        stop_proc(seed)
        stop_proc(leech)
        d.stop()


def compile_bt_peer(build_dir: Path) -> str:
    src = Path(__file__).resolve().parent / "bt-peer.cc"
    out = build_dir / "bt-peer"
    build_dir.mkdir(parents=True, exist_ok=True)
    if out.exists() and out.stat().st_mtime >= src.stat().st_mtime:
        return str(out)
    cmd = ["g++", "-O2", "-DNDEBUG", "-std=c++20", "-pthread", str(src), "-lcrypto", "-o", str(out)]
    print(f"Compiling bt-peer: {' '.join(cmd)}", flush=True)
    subprocess.run(cmd, check=True)
    return str(out)


def default_work_dir() -> Path:
    shm = Path("/dev/shm")
    if shm.is_dir() and os.access(shm, os.W_OK):
        return shm / "tr-e2e-bench"
    return Path("/tmp/tr-e2e-bench/run")


def main():
    parser = argparse.ArgumentParser(description="End-to-end transmission-daemon BitTorrent benchmark suite")
    parser.add_argument("--perf", default="./build/daemon/transmission-daemon", help="Path to candidate transmission-daemon")
    parser.add_argument("--base", default="", help="Optional baseline transmission-daemon for A/B comparison")
    parser.add_argument("--scenarios", default=",".join(DEFAULT_SCENARIOS), help="Comma-separated scenario list")
    parser.add_argument("--size-mb", type=int, default=1024, help="Dataset size in MiB (multiple of 8 recommended)")
    parser.add_argument("--iters", type=int, default=2, help="Iterations per binary per scenario")
    parser.add_argument("--build-dir", default="/tmp/tr-e2e-bench", help="Build directory for bt-peer binary")
    parser.add_argument("--work-dir", default=str(default_work_dir()), help="Directory for daemon configs/downloads")
    parser.add_argument("--data-dir", default="/tmp/tr-e2e-bench/data", help="Directory for generated source datasets")
    parser.add_argument("--keep-data", action="store_true", help="Keep generated datasets after exit")
    parser.add_argument("--json-out", default="", help="Optional JSON output path")
    args = parser.parse_args()

    scenarios = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    unknown = [s for s in scenarios if s not in DEFAULT_SCENARIOS]
    if unknown:
        parser.error(f"Unknown scenario(s): {unknown}. Valid: {DEFAULT_SCENARIOS}")

    if args.size_mb < 16 or (args.size_mb % 8) != 0:
        parser.error("--size-mb must be >= 16 and divisible by 8")

    perf_bin = str(Path(args.perf).resolve())
    base_bin = str(Path(args.base).resolve()) if args.base else ""
    if not Path(perf_bin).is_file():
        parser.error(f"--perf binary not found: {perf_bin}")
    if base_bin and not Path(base_bin).is_file():
        parser.error(f"--base binary not found: {base_bin}")

    build_dir = Path(args.build_dir)
    work_dir = Path(args.work_dir)
    data_dir = Path(args.data_dir)
    work_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)

    bt_peer = compile_bt_peer(build_dir)
    report = {"size_mb": args.size_mb, "iters": args.iters, "work_dir": str(work_dir), "scenarios": {}}

    try:
        assets = {}
        if any(s in scenarios for s in ("single-dl", "single-dl-mse", "verify")):
            assets["single"] = generate_file_and_torrent(data_dir, f"single_{args.size_mb}m", args.size_mb * MIB, 201)
        if "multi-dl" in scenarios:
            part_mb = args.size_mb // 4
            for i in range(4):
                assets[f"multi_{i}"] = generate_file_and_torrent(data_dir, f"multi_{part_mb}m_{i}", part_mb * MIB, 210 + i)
        if "mixed" in scenarios:
            half_mb = args.size_mb // 2
            assets["mix_dl"] = generate_file_and_torrent(data_dir, f"mix_dl_{half_mb}m", half_mb * MIB, 220)
            assets["mix_ul"] = generate_file_and_torrent(data_dir, f"mix_ul_{half_mb}m", half_mb * MIB, 221)

        runners = {
            "single-dl": lambda bin_path, lbl: run_single_dl(bt_peer, bin_path, lbl, work_dir, assets, encrypt=False),
            "single-dl-mse": lambda bin_path, lbl: run_single_dl(bt_peer, bin_path, lbl, work_dir, assets, encrypt=True),
            "multi-dl": lambda bin_path, lbl: run_multi_dl(bt_peer, bin_path, lbl, work_dir, assets),
            "verify": lambda bin_path, lbl: run_verify(bin_path, lbl, work_dir, assets),
            "mixed": lambda bin_path, lbl: run_mixed(bt_peer, bin_path, lbl, work_dir, assets),
        }

        targets = ([("base", base_bin)] if base_bin else []) + [("perf", perf_bin)]
        summary_rows = []

        for scen in scenarios:
            print(f"\n=== {scen} (size={args.size_mb} MiB, work_dir={work_dir}) ===", flush=True)
            results = {k: [] for k, _ in targets}
            for it in range(1, args.iters + 1):
                for key, bin_path in targets:
                    r = runners[scen](bin_path, f"{key}{it}")
                    results[key].append(r)
                    extras = ""
                    if "dl_mib_s" in r:
                        extras += f" dl={r['dl_mib_s']:.1f}({r['dl_wall_s']:.2f}s) ul={r['ul_mib_s']:.1f}({r['ul_wall_s']:.2f}s)"
                    if "rpc_p50" in r:
                        extras += f" rpc_ms(p50/p95/max)={r['rpc_p50']:.2f}/{r['rpc_p95']:.2f}/{r['rpc_max']:.2f}"
                    print(
                        f"  iter {it} {key:4s}: wall={r['wall_s']:.2f}s rate={r['mib_s']:.1f} MiB/s cores={r['cores']:.2f}{extras}",
                        flush=True,
                    )

            report["scenarios"][scen] = results
            p_rate = statistics.mean(r["mib_s"] for r in results["perf"])
            p_core = statistics.mean(r["cores"] for r in results["perf"])
            p_p50 = statistics.mean(r["rpc_p50"] for r in results["perf"]) if "rpc_p50" in results["perf"][0] else None
            if base_bin:
                b_rate = statistics.mean(r["mib_s"] for r in results["base"])
                b_core = statistics.mean(r["cores"] for r in results["base"])
                print(
                    f"  AVG speedup: {p_rate / b_rate:.2f}x ({b_rate:.1f} -> {p_rate:.1f} MiB/s), cores {b_core:.2f} -> {p_core:.2f}",
                    flush=True,
                )
                summary_rows.append((scen, f"{b_rate:.1f}", f"{p_rate:.1f}", f"{p_rate / b_rate:.2f}x", f"{b_core:.2f} -> {p_core:.2f}"))
            else:
                rpc_str = f"{p_p50:.2f} ms" if p_p50 is not None else "-"
                summary_rows.append((scen, f"{p_rate:.1f}", f"{p_core:.2f}", rpc_str))

        print("\n## Summary", flush=True)
        if base_bin:
            print("| Scenario | Base (MiB/s) | Perf (MiB/s) | Speedup | Cores |", flush=True)
            print("| --- | ---: | ---: | ---: | ---: |", flush=True)
            for row in summary_rows:
                print(f"| {row[0]} | {row[1]} | {row[2]} | {row[3]} | {row[4]} |", flush=True)
        else:
            print("| Scenario | Rate (MiB/s) | Cores | RPC p50 |", flush=True)
            print("| --- | ---: | ---: | ---: |", flush=True)
            for row in summary_rows:
                print(f"| {row[0]} | {row[1]} | {row[2]} | {row[3]} |", flush=True)

        if args.json_out:
            Path(args.json_out).write_text(json.dumps(report, indent=2))
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)
        if not args.keep_data:
            shutil.rmtree(data_dir, ignore_errors=True)
            shutil.rmtree(build_dir, ignore_errors=True)


if __name__ == "__main__":
    main()

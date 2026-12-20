# End-to-End `transmission-daemon` Benchmarks

Self-contained loopback BitTorrent benchmark suite that lives outside CMake/CTest so rebases stay conflict-free and `ctest` stays deterministic.

## Scenarios

| Name | Description |
| --- | --- |
| `single-dl` | 1 torrent downloaded from 4 plaintext TCP peers (`encryption: 0`) |
| `single-dl-mse` | 1 torrent downloaded from 4 MSE/RC4-encrypted TCP peers (`encryption: 2`) |
| `multi-dl` | 4 concurrent torrents (`size-mb / 4` each) from 8 plaintext TCP peers |
| `verify` | Local full-torrent verification of a pre-populated file in `--work-dir` |
| `mixed` | Concurrent download (`size-mb / 2`, 4 seed peers) + upload (`size-mb / 2`, 4 leech peers) |

Transfer scenarios measure strictly over the **active transfer window** (starting once bytes move) so `tr_peerMgr`'s `10s` `RechokePeriod` does not dilute throughput, CPU core usage, or RPC latency. Every download asserts `corruptEver == 0`.

## Requirements

- `g++` with C++20 support and OpenSSL development headers (`-lcrypto`)
- Python 3.10+
- Linux loopback addresses (`127.0.0.2+`)

## Usage

Run all scenarios against a single build (uses `/dev/shm` by default when writable to avoid disk writeback throttling):

```bash
python3 benchmarks/run-e2e-bench.py \
  --perf ./build/daemon/transmission-daemon \
  --size-mb 1024 \
  --iters 2
```

Compare a baseline build against a candidate build (alternating runs):

```bash
python3 benchmarks/run-e2e-bench.py \
  --base /path/to/baseline/transmission-daemon \
  --perf ./build/daemon/transmission-daemon \
  --size-mb 2048 \
  --iters 2 \
  --json-out /tmp/tr-bench.json
```

Measure disk-bound behavior by pointing `--work-dir` at real storage instead of `tmpfs`:

```bash
python3 benchmarks/run-e2e-bench.py \
  --perf ./build/daemon/transmission-daemon \
  --scenarios single-dl,single-dl-mse \
  --work-dir /path/to/disk/tmp
```

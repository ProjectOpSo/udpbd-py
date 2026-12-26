# udpbd-py

Read-only UDP Block Device (`UDPBD`) server in Python that exposes a local folder as a virtual `exFAT` disk (with an MBR partition table) for PlayStation 2 / Open PS2 Loader (`OPL`), including setups running in Termux on Android.

## Features

- **Virtual exFAT filesystem (`VirtualExfat`):** Builds MBR, exFAT boot region, FAT, bitmap, upcase table, and directory entries in memory over a local folder without modifying source files.
- **Read-only by design:** Prevents accidental corruption of ISOs or virtual disk layout; write commands return `-1` / are ignored.
- **Block read cache & LRU file handles:** Uses `FILE_READ_CACHE_BLOCK` (`8 MiB` / `8388608` bytes) and `MAX_OPEN_FILE_HANDLES` (`16`) to reduce repeated storage calls during sequential reads.
- **RDMA packet streaming:** Serves block reads over UDP port `0xBDBD` (`48573`) with dynamic block-shift selection and retry handling on transient network errors.

## Requirements

- Python 3 (standard library only; no third-party packages required).
- Network connectivity between the host running `udpbd.py` and the PS2 running OPL on UDP port `48573` (`0xBDBD`).

## Usage

Run `udpbd.py` with a single argument pointing to the shared folder:

```bash
python3 udpbd.py /path/to/shared/folder

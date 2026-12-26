#!/usr/bin/env python3
"""Read-only UDP Block Device (UDPBD) server backed by a virtual exFAT disk."""

import bisect
import collections
import errno
import math
import os
import pathlib
import select
import socket
import stat
import struct
import sys
import time


UDPBD_PORT = 0xBDBD
CMD_INFO = 0x00
CMD_INFO_REPLY = 0x01
CMD_READ = 0x02
CMD_READ_RDMA = 0x03
CMD_WRITE = 0x04
CMD_WRITE_RDMA = 0x05
CMD_WRITE_DONE = 0x06

SECTOR_SIZE = 512
SECTOR = 512
CLUSTER = 32768
PARTITION = 2048
RECV_BUFLEN = 2048
STOP_POLL_SECONDS = 1.0
RDMA_MAX_PAYLOAD = 1472 - 2 - 4
FILE_READ_CACHE_BLOCK = 8388608
MAX_OPEN_FILE_HANDLES = 16
SOCKET_SNDBUF_BYTES = 1 << 20
TRANSIENT_NET_ERRNOS = {
    errno.ENETUNREACH,
    errno.EHOSTUNREACH,
    errno.ENOBUFS,
    errno.EAGAIN,
    errno.EWOULDBLOCK,
}


def pack_header(cmd, cmdid, cmdpkt):
    """Pack command, command ID, and packet counter into a 16-bit little-endian header."""
    value = (cmd & 0x1F) | ((cmdid & 0x07) << 5) | ((cmdpkt & 0xFF) << 8)
    return struct.pack("<H", value)


def header_cmd(datagram):
    """Extract the 5-bit command code from the first byte of a UDPBD datagram."""
    return datagram[0] & 0x1F


def unpack_header(datagram):
    """Unpack a UDPBD packet header into (cmd, cmdid, cmdpkt)."""
    value = struct.unpack_from("<H", datagram, 0)[0]
    return value & 0x1F, (value >> 5) & 0x07, (value >> 8) & 0xFF


def pack_block_type(block_shift, block_count):
    """Pack RDMA block size shift and block count into a 32-bit little-endian field."""
    return struct.pack("<I", (block_shift & 0x0F) | ((block_count & 0x1FF) << 4))


def unpack_block_type(datagram, offset=2):
    """Unpack RDMA (block_shift, block_count) from a datagram at the given byte offset."""
    value = struct.unpack_from("<I", datagram, offset)[0]
    return value & 0x0F, (value >> 4) & 0x1FF


def checksum(data, bits=32, skip=()):
    """Compute a rotating right-shift additive checksum over a byte sequence."""
    mask = (1 << bits) - 1
    value = 0
    skip_set = set(skip)
    for i, byte in enumerate(data):
        if i not in skip_set:
            value = (((value >> 1) | ((value & 1) << (bits - 1))) + byte) & mask
    return value


def name_units(name):
    """Validate and encode a filename into UTF-16LE code units for exFAT entries."""
    raw = name.encode("utf-16le")
    units = struct.unpack("<" + "H" * (len(raw) // 2), raw)
    if not units or len(units) > 255 or any(c < 32 or chr(c) in '"*/:<>?\\|' for c in units):
        raise ValueError(f"Name cannot be represented in exFAT: {name!r}")
    return units


def upcase_table():
    """Build a 65536-entry BMP uppercase lookup table for case-insensitive exFAT matching."""
    values = []
    for c in range(65536):
        upper = chr(c).upper()
        values.append(ord(upper) if len(upper) == 1 and ord(upper) <= 65535 else c)
    return values


class Node:
    """Represent a file or directory entry inside the virtual exFAT filesystem."""

    def __init__(self, path, directory, info):
        """Initialize node metadata, size, and cluster allocation placeholders from stat info."""
        self.path = path
        self.directory = directory
        self.identity = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        self.children = []
        self.size = 0 if directory else info.st_size
        self.cluster = 0
        self.clusters = 0
        self.payload = None


class VirtualExfat:
    """Expose a local directory tree as a read-only MBR + exFAT raw block device."""

    read_only = True
    is_raw = True

    def __init__(self, root):
        """Scan the target folder, build virtual exFAT structures, and initialize read caches."""
        self.path = str(pathlib.Path(root).resolve())
        self._handles = collections.OrderedDict()
        self._cache = {}
        self._position = 0
        self._request_end = None
        self._upper = upcase_table()
        self._nodes = []
        self.root = self._scan(pathlib.Path(self.path), 0)
        encoded = []
        c = 0
        while c < 65536:
            end = c
            while end < 65536 and self._upper[end] == end and end - c < 65535:
                end += 1
            if end - c > 1 or c == 65535:
                encoded.extend((0xFFFF, end - c))
                c = end
            else:
                encoded.append(self._upper[c])
                c += 1
        upcase = struct.pack("<" + "H" * len(encoded), *encoded)
        upcase_clusters = math.ceil(len(upcase) / CLUSTER)
        for node in self._nodes:
            if node.directory:
                entries = 3 if node is self.root else 0
                entries += sum(
                    2 + math.ceil(len(name_units(ch.path.name)) / 15) for ch in node.children
                )
                node.size = (entries + 1) * 32
            node.clusters = math.ceil(node.size / CLUSTER)
        payload_clusters = sum(n.clusters for n in self._nodes)
        bitmap_clusters = 1
        while True:
            cluster_count = max(64, payload_clusters + bitmap_clusters + upcase_clusters + 16)
            needed = math.ceil(math.ceil(cluster_count / 8) / CLUSTER)
            if needed == bitmap_clusters:
                break
            bitmap_clusters = needed
        self.cluster_count = cluster_count
        self.bitmap_length = math.ceil(cluster_count / 8)
        self.bitmap_cluster = 2
        self.upcase_cluster = 2 + bitmap_clusters
        next_cluster = self.upcase_cluster + upcase_clusters
        for node in self._nodes:
            node.cluster = next_cluster if node.clusters else 0
            next_cluster += node.clusters
        self.allocated_clusters = next_cluster - 2
        self.fat_length = math.ceil((cluster_count + 2) * 4 / SECTOR)
        self.heap_sector = math.ceil((24 + self.fat_length) / 64) * 64
        volume_sectors = self.heap_sector + cluster_count * (CLUSTER // SECTOR)
        self.size = (PARTITION + volume_sectors) * SECTOR
        if self.size // SECTOR > 0xFFFFFFFF:
            raise ValueError("Virtual disk exceeds UDPBD's 32-bit sector capacity")
        self._chains = [
            (self.bitmap_cluster, bitmap_clusters),
            (self.upcase_cluster, upcase_clusters),
        ]
        self._chains += [(n.cluster, n.clusters) for n in self._nodes if n.directory]
        self._chains.sort()
        self._chain_starts = [start for start, _ in self._chains]
        self._extents = []
        self._add_extent(self.upcase_cluster, len(upcase), upcase)
        for node in self._nodes:
            if node.directory:
                node.payload = self._directory_bytes(node, upcase)
            self._add_extent(node.cluster, node.size, node)
        self._extents.sort(key=lambda x: x[0])
        self._starts = [x[0] for x in self._extents]
        self._boot = self._boot_region(volume_sectors)
        self._fat_cache = self._build_full_fat()
        self._bitmap_cache = self._build_full_bitmap()
        mbr = bytearray(SECTOR)
        mbr[446:462] = struct.pack(
            "<B3sB3sII", 0, b"\xfe\xff\xff", 7, b"\xfe\xff\xff", PARTITION, volume_sectors
        )
        mbr[510:] = b"\x55\xaa"
        self._mbr = bytes(mbr)

    def _scan(self, path, depth):
        """Recursively scan a directory tree and enforce depth, entry, and name constraints."""
        if depth > 64:
            raise ValueError("Virtual exFAT folder nesting exceeds 64 levels")
        info = path.lstat()
        if (
            stat.S_ISLNK(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & 0x400
            or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
        ):
            raise ValueError(
                f"Virtual exFAT excludes symlinks, reparse points and special files: {path}"
            )
        node = Node(path, stat.S_ISDIR(info.st_mode), info)
        self._nodes.append(node)
        if len(self._nodes) > 100000:
            raise ValueError("Virtual exFAT supports at most 100000 entries")
        if node.directory:
            names = set()
            for child in sorted(path.iterdir(), key=lambda p: p.name):
                key = tuple(self._upper[c] for c in name_units(child.name))
                if key in names:
                    raise ValueError(f"Duplicate exFAT name in {path}: {child.name}")
                names.add(key)
                node.children.append(self._scan(child, depth + 1))
        elif depth == 0:
            raise ValueError("Virtual exFAT requires a folder")
        return node

    def _heap_offset(self, cluster):
        """Convert a 1-based exFAT cluster index (starting at cluster 2) to a byte offset."""
        return (PARTITION + self.heap_sector) * SECTOR + (cluster - 2) * CLUSTER

    def _add_extent(self, cluster, length, payload):
        """Register a non-empty payload extent at the byte offset of the given cluster."""
        if length:
            self._extents.append((self._heap_offset(cluster), length, payload))

    def _directory_bytes(self, node, upcase):
        """Serialize directory entries (bitmap, upcase, label, file, stream, name) into bytes."""
        entries = bytearray()
        if node is self.root:
            bitmap = bytearray(32)
            bitmap[0] = 0x81
            struct.pack_into("<IQ", bitmap, 20, self.bitmap_cluster, self.bitmap_length)
            case = bytearray(32)
            case[0] = 0x82
            struct.pack_into("<I", case, 4, checksum(upcase))
            struct.pack_into("<IQ", case, 20, self.upcase_cluster, len(upcase))
            label = bytearray(32)
            label[0:2] = bytes((0x83, 9))
            label[2:20] = "PS2SERVER".encode("utf-16le")
            entries += bitmap + case + label
        for child in node.children:
            units = name_units(child.path.name)
            primary = bytearray(32)
            primary[0:2] = bytes((0x85, 1 + math.ceil(len(units) / 15)))
            struct.pack_into("<H", primary, 4, 0x10 if child.directory else 0x20)
            struct.pack_into("<III", primary, 8, 0x00210000, 0x00210000, 0x00210000)
            stream = bytearray(32)
            stream[0:2] = bytes((0xC0, 1 if child.directory or not child.clusters else 3))
            stream[3] = len(units)
            upper = struct.pack("<" + "H" * len(units), *(self._upper[c] for c in units))
            struct.pack_into("<H", stream, 4, checksum(upper, 16))
            length = child.clusters * CLUSTER if child.directory else child.size
            struct.pack_into("<Q", stream, 8, length)
            struct.pack_into("<IQ", stream, 20, child.cluster, length)
            secondary = bytearray()
            for start in range(0, len(units), 15):
                name = bytearray(32)
                name[0] = 0xC1
                chunk = units[start : start + 15]
                struct.pack_into("<" + "H" * len(chunk), name, 2, *chunk)
                secondary += name
            group = primary + stream + secondary
            struct.pack_into("<H", group, 2, checksum(group, 16, (2, 3)))
            entries += group
        return bytes(entries) + bytes(32)

    def _boot_region(self, volume_sectors):
        """Build the 12-sector exFAT main and backup boot region with checksum sectors."""
        boot = bytearray(11 * SECTOR)
        boot[0:11] = b"\xeb\x76\x90EXFAT   "
        struct.pack_into(
            "<QQIIIIIIHHBBBBB",
            boot,
            64,
            PARTITION,
            volume_sectors,
            24,
            self.fat_length,
            self.heap_sector,
            self.cluster_count,
            self.root.cluster,
            0x50533253,
            0x100,
            0,
            9,
            6,
            1,
            0x80,
            math.ceil(self.allocated_clusters * 100 / self.cluster_count),
        )
        boot[510:512] = b"\x55\xaa"
        for i in range(1, 9):
            struct.pack_into("<I", boot, (i + 1) * SECTOR - 4, 0xAA550000)
        crc = checksum(boot, skip=(106, 107, 112))
        region = bytes(boot) + struct.pack("<I", crc) * (SECTOR // 4)
        return region + region

    def _build_full_fat(self):
        """Construct the FAT table with reserved entries and contiguous cluster chains."""
        total_entries = (self.fat_length * SECTOR) // 4
        values = [0] * total_entries
        if total_entries > 0:
            values[0] = 0xFFFFFFF8
        if total_entries > 1:
            values[1] = 0xFFFFFFFF
        for start, length in self._chains:
            for idx in range(start, min(start + length, total_entries)):
                values[idx] = idx + 1 if idx < start + length - 1 else 0xFFFFFFFF
        return struct.pack("<" + "I" * total_entries, *values)

    def _build_full_bitmap(self):
        """Construct the allocation bitmap marking allocated clusters as in-use."""
        full, remainder = divmod(self.allocated_clusters, 8)
        out = bytearray(self.bitmap_length)
        for i in range(min(full, self.bitmap_length)):
            out[i] = 255
        if full < self.bitmap_length and remainder:
            out[full] = (1 << remainder) - 1
        return bytes(out)

    def sector_count(self):
        """Return the total virtual disk size in 512-byte sectors."""
        return self.size // SECTOR

    def seek(self, sector, sector_count=None):
        """Set the current read cursor and optional read window end by sector index."""
        position = sector * SECTOR
        request_end = self.size if sector_count is None else position + sector_count * SECTOR
        if not 0 <= position <= request_end <= self.size:
            raise OSError(errno.EINVAL, "Virtual disk request is out of bounds")
        self._position = position
        self._request_end = request_end

    def _file_bytes(self, node, offset, count):
        """Read `count` bytes at `offset` from a backing file using an LRU handle and block cache."""
        handle = self._handles.pop(node.path, None)
        if handle is None:
            handle = open(node.path, "rb")
        self._handles[node.path] = handle
        while len(self._handles) > MAX_OPEN_FILE_HANDLES:
            old_path, old_handle = self._handles.popitem(last=False)
            old_handle.close()
            self._cache.pop(old_path, None)
        info = os.fstat(handle.fileno())
        if info.st_size < node.size:
            raise OSError(errno.EIO, f"Short virtual file: {node.path}")

        file_key = (info.st_size, info.st_mtime_ns)
        file_cache = self._cache.get(node.path)
        if file_cache is None or file_cache[0] != file_key:
            file_cache = (file_key, -1, b"")
            self._cache[node.path] = file_cache

        _, blk_idx, blk_data = file_cache
        out = bytearray(count)
        written = 0
        cur_off = offset
        rem = count
        while rem > 0:
            cur_blk = cur_off // FILE_READ_CACHE_BLOCK
            blk_start = cur_blk * FILE_READ_CACHE_BLOCK
            if cur_blk != blk_idx:
                handle.seek(blk_start)
                blk_data = handle.read(FILE_READ_CACHE_BLOCK)
                if not blk_data:
                    break
                blk_idx = cur_blk
                self._cache[node.path] = (file_key, blk_idx, blk_data)
            in_blk = cur_off - blk_start
            avail = len(blk_data) - in_blk
            if avail <= 0:
                break
            take = min(rem, avail)
            out[written : written + take] = blk_data[in_blk : in_blk + take]
            written += take
            cur_off += take
            rem -= take
        return bytes(out)

    def read(self, count):
        """Read up to `count` bytes across MBR, boot region, FAT, bitmap, and extents."""
        if count < 0:
            raise ValueError("Negative read size")
        limit = self.size if self._request_end is None else self._request_end
        count = min(count, limit - self._position)
        end = self._position + count
        pieces = []
        position = self._position
        boot_start = PARTITION * SECTOR
        fat_start = (PARTITION + 24) * SECTOR
        fat_end = fat_start + len(self._fat_cache)
        bitmap_start = self._heap_offset(self.bitmap_cluster)
        bitmap_end = bitmap_start + len(self._bitmap_cache)
        while position < end:
            if position < SECTOR:
                size = min(end - position, SECTOR - position)
                data = self._mbr[position : position + size]
            elif boot_start <= position < boot_start + len(self._boot):
                offset = position - boot_start
                size = min(end - position, len(self._boot) - offset)
                data = self._boot[offset : offset + size]
            elif fat_start <= position < fat_end:
                offset = position - fat_start
                size = min(end - position, fat_end - position)
                data = self._fat_cache[offset : offset + size]
            elif bitmap_start <= position < bitmap_end:
                offset = position - bitmap_start
                size = min(end - position, bitmap_end - position)
                data = self._bitmap_cache[offset : offset + size]
            else:
                i = bisect.bisect_right(self._starts, position) - 1
                extent = self._extents[i] if i >= 0 else None
                if extent and position < extent[0] + extent[1]:
                    start, length, payload = extent
                    offset = position - start
                    size = min(end - position, length - offset)
                    if isinstance(payload, bytes):
                        data = payload[offset : offset + size]
                    elif payload.directory:
                        data = payload.payload[offset : offset + size]
                    else:
                        data = self._file_bytes(payload, offset, size)
                else:
                    boundaries = [end, boot_start, fat_start, bitmap_start] + self._starts[i + 1 : i + 2]
                    size = min(p for p in boundaries if p > position) - position
                    data = bytes(size)
            pieces.append(data)
            position += size
        self._position = end
        return b"".join(pieces)

    def write(self, data):
        """Reject write attempts because the virtual disk is strictly read-only."""
        raise PermissionError(errno.EROFS, "Virtual exFAT is read-only; VMC writes are unavailable")

    def close(self):
        """Close all open file descriptors and clear cached file blocks."""
        for handle in self._handles.values():
            handle.close()
        self._handles.clear()
        self._cache.clear()


def validate_folder(folder_path):
    """Verify that `folder_path` exists, is a directory, and is readable/traversable."""
    if not os.path.exists(folder_path):
        raise ValueError("The specified folder does not exist.")
    if not os.path.isdir(folder_path):
        raise ValueError("The specified path is not a folder.")
    if not os.access(folder_path, os.R_OK | os.X_OK):
        raise PermissionError("Insufficient permissions to access the folder.")
    try:
        with os.scandir(folder_path) as it:
            next(it, None)
    except OSError as exc:
        raise OSError("Failed to read the contents of the folder.") from exc


class UdpbdServer:
    """UDP server implementing UDPBD protocol commands over a block device."""

    def __init__(self, device, folder_path):
        """Bind the UDPBD socket, configure buffer options, and store the backing device."""
        self.bd = device
        self.folder_path = folder_path
        self._write_left = 0
        self._write_owner = None
        self._block_shift = None
        self._set_block_shift(5)

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, SOCKET_SNDBUF_BYTES)
            except OSError:
                pass
            self.sock.bind(("0.0.0.0", UDPBD_PORT))
        except OSError as exc:
            self.sock.close()
            raise OSError("UDPBD port 0x{:X} is unavailable.".format(UDPBD_PORT)) from exc

    def _safe_sendto(self, packet, addr):
        """Send a UDP packet with retries on transient network errors."""
        for _ in range(5):
            try:
                self.sock.sendto(packet, addr)
                return True
            except OSError as exc:
                if exc.errno in TRANSIENT_NET_ERRNOS:
                    time.sleep(0.002)
                    continue
                raise
        return False

    def _set_block_shift(self, shift):
        """Update cached RDMA block size and packet/sector packing counts for `shift`."""
        if shift == self._block_shift:
            return
        self._block_shift = shift
        self._block_size = 1 << (shift + 2)
        self._blocks_per_packet = RDMA_MAX_PAYLOAD // self._block_size
        self._blocks_per_sector = SECTOR_SIZE // self._block_size

    def _set_block_shift_for_sectors(self, sectors):
        """Choose an RDMA block shift that minimizes packet count for `sectors` requested."""
        size = sectors * SECTOR_SIZE
        packets_min = -(-size // 1440)
        if -(-size // 1024) == packets_min:
            shift = 7
        elif -(-size // 1280) == packets_min:
            shift = 6
        elif -(-size // 1408) == packets_min:
            shift = 5
        else:
            shift = 3
        self._set_block_shift(shift)

    def _handle_info(self, addr, datagram):
        """Reply to CMD_INFO with virtual sector size and total sector count."""
        _, cmdid, _ = unpack_header(datagram)
        self._write_left = 0
        reply = pack_header(CMD_INFO_REPLY, cmdid, 1) + struct.pack(
            "<II", SECTOR_SIZE, self.bd.sector_count()
        )
        self._safe_sendto(reply, addr)

    def _handle_read(self, addr, datagram):
        """Stream requested sectors back to the client using CMD_READ_RDMA packets."""
        _, cmdid, _ = unpack_header(datagram)
        _, sector_nr, sector_count = struct.unpack_from("<HIH", datagram, 0)
        if getattr(self.bd, "is_raw", False) and sector_nr + sector_count > self.bd.sector_count():
            raise OSError(errno.EINVAL, "Read request exceeds raw-device capacity")
        self._write_left = 0
        self._set_block_shift_for_sectors(sector_count)
        blocks_left = sector_count * self._blocks_per_sector
        if getattr(self.bd, "is_raw", False):
            self.bd.seek(sector_nr, sector_count)
        else:
            self.bd.seek(sector_nr)

        cmdpkt = 1
        bshift = self._block_shift
        bsize = self._block_size
        bperpkt = self._blocks_per_packet
        while blocks_left > 0:
            block_count = min(blocks_left, bperpkt)
            blocks_left -= block_count
            data = self.bd.read(block_count * bsize)
            packet = pack_header(CMD_READ_RDMA, cmdid, cmdpkt) + pack_block_type(bshift, block_count) + data
            if not self._safe_sendto(packet, addr):
                break
            cmdpkt = (cmdpkt + 1) & 0xFF

    def _handle_write(self, addr, datagram):
        """Reply to CMD_WRITE with -1 to indicate write operations are unsupported."""
        _, cmdid, _ = unpack_header(datagram)
        self._write_left = 0
        reply = pack_header(CMD_WRITE_DONE, cmdid, (cmdid + 1) & 0xFF)
        self._safe_sendto(reply + struct.pack("<i", -1), addr)

    def _handle_write_rdma(self, addr, datagram):
        """Ignore incoming CMD_WRITE_RDMA payloads on a read-only server."""
        return

    def run(self):
        """Run the main select/recvfrom event loop until interrupted or closed."""
        print("Starting UDPBD server.")
        print("Shared folder: {}".format(self.folder_path))
        print("Listening for connections on UDP port {}...".format(UDPBD_PORT))
        try:
            while True:
                try:
                    readable, _, _ = select.select([self.sock], [], [], STOP_POLL_SECONDS)
                except (OSError, ValueError):
                    break
                if not readable:
                    continue
                try:
                    datagram, addr = self.sock.recvfrom(RECV_BUFLEN)
                except OSError as exc:
                    if exc.errno in TRANSIENT_NET_ERRNOS:
                        continue
                    break
                if len(datagram) < 2:
                    continue
                try:
                    cmd = header_cmd(datagram)
                    if cmd == CMD_INFO:
                        self._handle_info(addr, datagram)
                    elif cmd == CMD_READ and len(datagram) >= 8:
                        self._handle_read(addr, datagram)
                    elif cmd == CMD_WRITE and len(datagram) >= 8:
                        self._handle_write(addr, datagram)
                    elif cmd == CMD_WRITE_RDMA and len(datagram) >= 6:
                        self._handle_write_rdma(addr, datagram)
                except (struct.error, IndexError):
                    continue
                except OSError as exc:
                    if exc.errno in TRANSIENT_NET_ERRNOS:
                        continue
                    print("Network/I/O error: {}".format(exc), file=sys.stderr)
        except KeyboardInterrupt:
            pass
        finally:
            self.sock.close()
            self.bd.close()


def main(argv=None):
    """Parse CLI arguments, build the virtual exFAT device, and start the server."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("Usage: python3 udpbd.py /path/to/folder", file=sys.stderr)
        return 1

    folder_path = args[0]
    try:
        validate_folder(folder_path)
        device = VirtualExfat(folder_path)
    except (OSError, ValueError) as exc:
        print("Error preparing folder: {}".format(exc), file=sys.stderr)
        return 1

    try:
        server = UdpbdServer(device, folder_path)
    except OSError as exc:
        device.close()
        print("Error: {}".format(exc), file=sys.stderr)
        return 1

    server.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())

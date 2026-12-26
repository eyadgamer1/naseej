"""Put a capture from standard input onto the lab wire with its original timing. $1: seconds to wait first."""
import socket
import struct
import sys
import time


def frames(data: bytes) -> list[tuple[float, bytes]]:
    if data[:4] != b"\xd4\xc3\xb2\xa1":
        raise SystemExit("not a little-endian microsecond capture")
    out, pos = [], 24
    while pos + 16 <= len(data):
        sec, usec, size, _ = struct.unpack_from("<IIII", data, pos)
        out.append((sec + usec / 1e6, data[pos + 16:pos + 16 + size]))
        pos += 16 + size
    return [(ts - out[0][0], frame) for ts, frame in out]


if __name__ == "__main__":
    begin = time.monotonic() + float(sys.argv[1])
    todo = frames(sys.stdin.buffer.read())
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW) as wire:
        wire.bind(("lab0", 0))
        for at, frame in todo:
            time.sleep(max(0, begin + at - time.monotonic()))
            wire.send(frame)

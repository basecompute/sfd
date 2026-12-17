"""Prints the length of the leading part of a classic pcap file that holds whole packets.

usage: pcap_valid_length.py <file.pcap>
Several published captures end in a cut or damaged record, which stops Zeek before it
writes its open connections. Prints the file size for pcapng and unknown formats.
"""
import os
import struct
import sys


def main(path):
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        head = f.read(24)
        if len(head) < 24:
            return size
        magic = head[:4]
        if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
            order = "<"
        elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
            order = ">"
        else:
            return size
        snaplen = struct.unpack(order + "I", head[16:20])[0]
        limit = max(snaplen, 262144)
        pos = 24
        while pos + 16 <= size:
            f.seek(pos)
            record = f.read(16)
            incl, orig = struct.unpack(order + "II", record[8:16])
            if incl > limit or pos + 16 + incl > size:
                break
            pos += 16 + incl
        return pos


if __name__ == "__main__":
    print(main(sys.argv[1]))

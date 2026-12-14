"""Labelled IoT-23 conn log (Zeek TSV) -> Zeek JSON conn records, one per line.

usage: convert.py <capture>.conn.log.labeled <out>.conn.jsonl
The label columns are dropped; score.py reads them from the labelled file.
"""
import ipaddress
import json
import sys


def split(line):
    # The label columns are separated by three spaces in the published files.
    return line.rstrip("\n").replace("   ", "\t").split("\t")


def private(addr):
    try:
        return ipaddress.ip_address(addr).is_private
    except ValueError:
        return False


def main(src, dst):
    fields = None
    count = 0
    with open(src, errors="replace") as lines, open(dst, "w") as out:
        for line in lines:
            if line.startswith("#fields"):
                fields = split(line)[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            row = dict(zip(fields, split(line)))
            record = {
                "_path": "conn",
                "ts": float(row["ts"]),
                "uid": row["uid"],
                "id.orig_h": row["id.orig_h"],
                "id.orig_p": int(row["id.orig_p"]),
                "id.resp_h": row["id.resp_h"],
                "id.resp_p": int(row["id.resp_p"]),
                "proto": row["proto"],
                "conn_state": row["conn_state"],
                "local_orig": private(row["id.orig_h"]),
                "local_resp": private(row["id.resp_h"]),
            }
            if row["service"] != "-":
                record["service"] = row["service"]
            for key, cast in (("duration", float), ("orig_bytes", int), ("resp_bytes", int)):
                if row.get(key, "-") not in ("-", ""):
                    record[key] = cast(row[key])
            out.write(json.dumps(record) + "\n")
            count += 1
    print(count)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

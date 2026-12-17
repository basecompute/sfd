"""Reads the infected host addresses that a capture's README states.

usage: infected_hosts.py <README.md>...
Prints "<path>\t<comma-separated addresses>" per file. Recognised: "Infected host: <ip>",
"Infected device: <ip>", "IP of infected machine: <ip>" and lines with "Label: Botnet".
"""
import re
import sys

IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
PATTERNS = [
    re.compile(r"infected\s+(?:hosts?|devices?|machines?)\s*:?\s*" + IP, re.I),
    re.compile(r"IP of infected machine\s*:?\s*" + IP, re.I),
    re.compile(IP + r".*\(?Label:\s*Botnet", re.I),
    re.compile(r"IP:\s*" + IP + r"\s*\(Label:\s*Botnet", re.I),
]


def infected(path):
    found = []
    with open(path, errors="replace") as lines:
        for line in lines:
            for pattern in PATTERNS:
                m = pattern.search(line)
                if m and m.group(1) not in found:
                    found.append(m.group(1))
    return found


if __name__ == "__main__":
    for path in sys.argv[1:]:
        print(path + "\t" + ",".join(infected(path)))

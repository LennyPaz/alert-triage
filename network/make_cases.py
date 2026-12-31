#!/usr/bin/env python3
"""make_cases.py: cases for the agent from a whole network, the CTU-13 recordings.

Usage:  python3 network/make_cases.py FOLDER

FOLDER holds the .binetflow files, each with the number of its recording in front:
42-capture20110810.binetflow and so on. They may be packed with zstd (.zst).
network/README.md says where they are and which rules were set before the run.

Writes network/build/: one SQLite file for each recording with everything
hidden, cases.json, and truth/, which no part of the agent reads.
"""
import calendar
import collections
import glob
import ipaddress
import json
import multiprocessing
import os
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]        # this folder first: it has a newer beacons.py

import beacons
import cases
import hide

BUILD = os.path.join(HERE, "build")
SOURCES = os.path.join(os.path.dirname(HERE), "sources.json")
OWN_NETWORK = ipaddress.ip_network("147.32.0.0/16")
RECORDINGS = ["42", "43", "49", "50", "54"]          # the five in which the tool flags the attacker's server
OTHERS, SEED = 60, 20261230                          # so many random cases of each recording
KINDS = ("attacker", "infected", "ordinary", "unknown")
COLUMNS = ("StartTime", "Dur", "Proto", "SrcAddr", "Sport", "Dir", "DstAddr", "Dport", "State", "TotBytes", "SrcBytes", "Label")

Flow = collections.namedtuple("Flow", "time computer port server server_port proto seconds sent received ended label size")


def ending(proto, state, received):
    """Argus writes the TCP flags of both sides, like FSPA_FSPA. The look-ups know the words of Zeek."""
    if proto == "udp":
        return "SF" if received else "S0"
    mine, _, theirs = state.partition("_")
    if not theirs and not received:
        return "S0"
    if "R" in theirs and not set("SFP") & set(theirs):
        return "REJ"
    if "F" in mine and "F" in theirs:
        return "SF"
    if "S" not in mine:
        return "OTH"
    return "RSTO" if "R" in mine else "RSTR" if "R" in theirs else "S1"


def open_flows(path):
    if path.endswith(".zst"):
        return subprocess.Popen(["zstd", "-dc", path], stdout=subprocess.PIPE, text=True, errors="replace").stdout
    return open(path, encoding="utf-8", errors="replace")


def read_flows(path):
    """Every TCP and UDP flow, always written from the side that began."""
    with open_flows(path) as lines:
        head = next(lines).strip().split(",")
        at = [head.index(name) for name in COLUMNS]
        minutes = {}                                 # reading the date once for each minute saves most of the time
        for line in lines:
            cells = line.rstrip("\n").split(",")
            if len(cells) < len(head):
                continue
            start, seconds, proto, source, sport, way, target, dport, state, total, sent, label = (cells[i] for i in at)
            if proto not in ("tcp", "udp"):
                continue
            sent = int(sent or 0)
            received = max(0, int(total or 0) - sent)
            size = sent
            if "<" in way and ">" not in way:        # the other side began
                source, sport, target, dport = target, dport, source, sport
                sent, received, size = received, sent, 0
                state = "_".join(reversed(state.split("_", 1)))
            if not dport.isdigit():
                continue
            minute = start[:16]
            if minute not in minutes:
                minutes[minute] = calendar.timegm(time.strptime(minute, "%Y/%m/%d %H:%M"))
            yield Flow(minutes[minute] + float(start[17:]), sys.intern(source), int(sport) if sport.isdigit() else None,
                       sys.intern(target), int(dport), sys.intern(proto), round(float(seconds or 0), 3), sent, received,
                       sys.intern(ending(proto, state, received)), sys.intern(label), size)


def is_own(address, seen={}):
    if address not in seen:
        try:
            seen[address] = ipaddress.ip_address(address) in OWN_NETWORK
        except ValueError:
            seen[address] = False
    return seen[address]


def read_labels(flows):
    """What the authors marked: infected computers, clean ones, and calls to the attacker's server."""
    infected, clean, attacker = set(), set(), set()
    for f in flows:
        if "From-Botnet" in f.label and is_own(f.computer):
            infected.add(f.computer)
            if re.search(r"-CC\d*-", f.label + "-"):
                attacker.add((f.computer, f.server, f.server_port))
        elif "From-Normal" in f.label:
            clean.add(f.computer)
    return infected, clean, attacker


def write_database(path, flows, alerts, hider, owners):
    """The same tables that cases.py writes for a Zeek recording. Flows have no names, so those tables stay empty."""
    names, shift = hider.token, hider.shift
    db = sqlite3.connect(path)
    db.execute("pragma journal_mode=off")
    db.execute("pragma synchronous=off")
    db.executescript(cases.TABLES)
    db.executemany("insert into conn values (?,?,?,?,?,?,null,?,?,?,?)",
                   ((f.time + shift, names[f.computer], f.port, names[f.server], f.server_port, f.proto, f.seconds, f.sent,
                     f.received, f.ended) for f in flows if f.computer in names and f.server in names))
    db.executescript(cases.INDEXES)
    db.executemany("insert into address values (?,?,?,?,null)",
                   ((name, name.split("-")[0], cases.owner_of(real, owners) if name.startswith("server") else None,
                     cases.RESOLVERS.get(real)) for real, name in names.items()))
    first, last = min(f.time for f in flows), max(f.time for f in flows)
    db.executemany("insert into info values (?,?)",
                   [("first", str(first + shift)), ("last", str(last + shift)), ("has_dns", "0"), ("has_ssl", "0"), ("has_http", "0"),
                    ("has_service", "0")])
    db.executemany("insert into alarm values (?,?,?,?,?)",
                   [(names[a["computer"]], names[a["destination"]], a["port"], a["score"], cases.pause_of(a)) for a in alerts])
    db.execute("create index alarm_server on alarm (server)")
    db.commit()
    db.execute("analyze")
    db.close()


def build_recording(path):
    """Everything for one recording: its database, the cases that are looked at, all cases, and its numbers."""
    number = os.path.basename(path)[:2]
    with open(SOURCES, encoding="utf-8") as f:
        owners = cases.load_owners(json.load(f)["owners"])
    flows = list(read_flows(path))
    rows = [(f.time, f.computer, f.server, f.server_port, f.size) for f in flows]
    alerts = [a for a in beacons.find_beacons(rows, inside=[OWN_NETWORK]) if a["alert"]]
    infected, clean, attacker = read_labels(flows)

    addresses = {a for f in flows for a in (f.computer, f.server) if hide.kind_of(a)}
    hider = hide.Hider("ctu13-" + number, addresses, min(f.time for f in flows), max(f.time for f in flows),
                       home={a for a in addresses if is_own(a)})
    file = "rec-" + hide.keyed("ctu13-" + number, "file").hex()[:8]
    write_database(os.path.join(BUILD, file + ".sqlite"), flows, alerts, hider, owners)

    def kind(alert):
        computer = alert["computer"]
        if (computer, alert["destination"], alert["port"]) in attacker:
            return "attacker"
        return "infected" if computer in infected else "ordinary" if computer in clean else "unknown"

    groups = collections.defaultdict(list)           # one case: a server and a port, with every computer that has an alert for it
    for a in alerts:
        groups[(a["destination"], a["port"])].append(a)
    made = collections.defaultdict(list)
    for (server, port), members in sorted(groups.items()):
        members.sort(key=lambda a: (-a["score"], hider.token[a["computer"]]))
        kinds = [kind(a) for a in members]
        case = {"recording_file": file, "split": "third", "server": hider.token[server], "port": port,
                "port_note": members[0]["known"], "computers_calling_server": members[0]["computers"],
                "alarms": [{"computer": hider.token[a["computer"]], "score": a["score"], "calls": a["connections"],
                            "what_beacons_py_says": a["why"]} for a in members]}
        truth = {"recording": number, "kinds": kinds, "server": server, "port": port, "computers": [a["computer"] for a in members]}
        made[min(kinds, key=KINDS.index)].append((case, truth))

    drawn = random.Random(SEED + int(number)).sample(made["unknown"], min(OTHERS, len(made["unknown"])))
    chosen = made["attacker"] + made["infected"] + made["ordinary"] + drawn
    numbers = {"recording": number, "alerts": len(alerts), "infected_computers": len(infected),
               "cases": {k: len(made[k]) for k in KINDS}, "alerts_of_unknown_cases": sum(len(t["kinds"]) for _, t in made["unknown"])}
    return chosen, numbers


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__.strip())
    files = {os.path.basename(f)[:2]: f for f in glob.glob(os.path.join(sys.argv[1], "*"))}
    missing = [n for n in RECORDINGS if n not in files]
    if missing:
        sys.exit(f"make_cases.py: no file for {', '.join(missing)} in {sys.argv[1]}")
    if os.path.isdir(BUILD):
        shutil.rmtree(BUILD)                         # always start clean, so old files can't mix in
    os.makedirs(os.path.join(BUILD, "truth"))
    everything, numbers = [], []
    with multiprocessing.Pool(2, maxtasksperchild=1) as pool:      # a big recording needs a few gigabytes of memory
        for chosen, about in pool.imap_unordered(build_recording, [files[n] for n in RECORDINGS]):
            everything += chosen
            numbers.append(about)
            print(json.dumps(about), flush=True)
    everything.sort(key=lambda pair: (pair[0]["recording_file"], pair[0]["server"], pair[0]["port"]))
    random.Random(SEED).shuffle(everything)          # so the order says nothing
    named = [(f"net-{n:03d}", case, truth) for n, (case, truth) in enumerate(everything, 1)]
    with open(os.path.join(BUILD, "cases.json"), "w", encoding="utf-8") as f:
        json.dump([{"id": i, **case} for i, case, _ in named], f, indent=1)
    with open(os.path.join(BUILD, "truth", "truth.json"), "w", encoding="utf-8") as f:
        json.dump({i: truth for i, _, truth in named}, f, indent=1)
    with open(os.path.join(BUILD, "truth", "numbers.json"), "w", encoding="utf-8") as f:
        json.dump(sorted(numbers, key=lambda n: n["recording"]), f, indent=1)
    print(len(named), "cases to look at, with", sum(len(case["alarms"]) for _, case, _ in named), "alerts, of",
          sum(n["alerts"] for n in numbers), "alerts in all")


if __name__ == "__main__":
    main()

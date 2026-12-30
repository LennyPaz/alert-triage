#!/usr/bin/env python3
"""cases.py: run beacons.py over every recording and make the cases.

For each recording it
  1. runs beacons.py on the connection log and keeps the alarms,
  2. writes all logs into one SQLite file in build/, with every address, name
     and time hidden (see hide.py). The look-ups only ever read these files,
  3. groups the alarms into cases: one server and port, with every computer
     that raised an alarm for it,
  4. works out the truth of each case from the documentation and the authors'
     labels, and writes it to build/truth/, which the agent never reads.

Usage:  python3 cases.py        (after fetch.py; takes about two minutes)
"""
import bisect
import collections
import csv
import gzip
import io
import ipaddress
import json
import os
import random
import re
import shutil
import sqlite3
import tarfile

import beacons
import hide

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")
BUILD = os.path.join(HERE, "build")
SEED = 20261230                 # fixes the order of the cases

# Public DNS services that anybody may use. A real analyst knows these addresses by heart.
RESOLVERS = {"8.8.8.8": "Google Public DNS", "8.8.4.4": "Google Public DNS",
             "1.1.1.1": "Cloudflare public DNS", "1.0.0.1": "Cloudflare public DNS",
             "9.9.9.9": "Quad9 public DNS", "208.67.222.222": "OpenDNS public DNS",
             "208.67.220.220": "OpenDNS public DNS"}

TABLES = """
create table conn (ts real, orig text, orig_p int, resp text, port int, proto text, service text,
                   duration real, sent int, received int, state text);
create table dns  (ts real, orig text, resp text, port int, query text, qtype text, rcode text, answers text);
create table answer (server text, query text, asker text, ts real);
create table ssl  (ts real, orig text, resp text, port int, version text, server_name text,
                   subject text, issuer text, established text, validation text);
create table http (ts real, orig text, resp text, port int, method text, host text, uri text,
                   user_agent text, status text, mime text, sent int, received int);
create table address (token text primary key, kind text, owner text, known text, name text);
create table alarm (computer text, server text, port int, score int, usual_pause text);
create table info (key text primary key, value text);
"""
INDEXES = """
create index conn_pair on conn (orig, resp, port, ts);
create index conn_resp on conn (resp, ts);
create index conn_orig on conn (orig, ts);
create index dns_orig on dns (orig, ts);
create index dns_resp on dns (resp, ts);
create index answer_server on answer (server);
create index ssl_resp on ssl (resp, orig);
create index ssl_orig on ssl (orig, ts);
create index http_resp on http (resp, orig);
create index http_orig on http (orig, ts);
"""


# ---------------------------------------------------------------- reading

def read_zeek(path):
    """Yield every row of a tab separated Zeek log as a dict. Missing values are None."""
    opener = gzip.open if path.endswith(".gz") else open
    names = []
    with opener(path, "rt", encoding="utf-8", errors="replace", newline="") as f:
        for line in f:
            line = line.rstrip("\r\n")
            if line.startswith("#fields"):
                names = split_cells(line)[1:]
            if not line or line.startswith("#"):
                continue
            cells = split_cells(line)
            yield {n: (None if c in ("-", "(empty)") else c) for n, c in zip(names, cells)}


def split_cells(line):
    """Cells are separated by tabs. IoT-23 glued its two label columns on with three spaces."""
    cells = line.split("\t")
    return cells[:-1] + cells[-1].split("   ") if "   " in cells[-1] else cells


def number(value, kind=int):
    try:
        return kind(value)
    except (TypeError, ValueError):
        return None


def log_path(recording, log):
    for ending in (".log", ".log.gz"):
        path = os.path.join(DATA, recording, log + ending)
        if os.path.exists(path):
            return path
    return None


def load_owners(entry):
    """The table of network owners: sorted starts of ranges, their ends and the owner names."""
    starts, ends, owners = [], [], []
    with tarfile.open(os.path.join(DATA, entry["name"])) as tar:
        text = io.TextIOWrapper(tar.extractfile(entry["member"]), encoding="utf-8")
        for start, end, _number, owner in csv.reader(text):
            starts.append(int(start))
            ends.append(int(end))
            owners.append(owner)
    return starts, ends, owners


def owner_of(address, table):
    starts, ends, owners = table
    try:
        value = int(ipaddress.IPv4Address(address))
    except ValueError:
        return None                         # IPv6 isn't in the table I use
    place = bisect.bisect_right(starts, value) - 1
    return owners[place] if place >= 0 and value <= ends[place] else None


# ---------------------------------------------------------------- one recording

def addresses_and_times(recording, logs):
    """First pass: every address in any log, and the first and last time."""
    found, first, last = set(), None, None
    for log in logs:
        for row in read_zeek(log_path(recording, log)):
            found.add(row.get("id.orig_h"))
            found.add(row.get("id.resp_h"))
            if log == "dns" and row.get("answers"):
                found.update(a for a in row["answers"].split(",") if hide.kind_of(a))
            ts = number(row.get("ts"), float)
            if ts is not None:
                first = ts if first is None else min(first, ts)
                last = ts if last is None else max(last, ts)
    found.discard(None)
    return found, first, last


def write_database(path, recording, logs, hider, owners, watch):
    """Second pass: write the hidden rows. Returns the authors' labels of the watched groups, and of every server."""
    labels = collections.defaultdict(collections.Counter)
    of_server = collections.defaultdict(collections.Counter)
    A, N, T = hider.address, hider.name, hider.text
    db = sqlite3.connect(path)
    db.executescript(TABLES)

    def conn_rows():
        for r in read_zeek(log_path(recording, "conn")):
            group = (r.get("id.orig_h"), r.get("id.resp_h"), number(r.get("id.resp_p")))
            label = (r.get("label") or "none").lower()
            if group in watch:
                labels[group][label] += 1
            if label != "none":
                of_server[f"{A(group[1])}:{group[2]}"][label] += 1
            ts = number(r.get("ts"), float)
            if ts is None:
                continue
            yield (hider.time(ts), A(group[0]), number(r.get("id.orig_p")), A(group[1]), group[2],
                   r.get("proto"), r.get("service"), number(r.get("duration"), float),
                   number(r.get("orig_bytes")), number(r.get("resp_bytes")), r.get("conn_state"))

    answers = []

    def answer_of(item):
        return A(item) if hide.kind_of(item) else N(item) if hide.NAME_LIKE.fullmatch(item) else T(item)

    def dns_rows():
        for r in read_zeek(log_path(recording, "dns")):
            ts = number(r.get("ts"), float)
            if ts is None:
                continue
            query, when, asker = N(r.get("query")), hider.time(ts), A(r.get("id.orig_h"))
            got = (r.get("answers") or "").split(",") if r.get("answers") else []
            answers.extend((A(a), query, asker, when) for a in got if hide.kind_of(a))
            yield (when, asker, A(r.get("id.resp_h")), number(r.get("id.resp_p")), query,
                   r.get("qtype_name"), r.get("rcode_name"), ",".join(answer_of(a) for a in got) or None)

    def ssl_rows(log):
        for r in read_zeek(log_path(recording, log)):
            ts = number(r.get("ts"), float)
            if ts is None:
                continue
            yield (hider.time(ts), A(r.get("id.orig_h")), A(r.get("id.resp_h")), number(r.get("id.resp_p")),
                   "QUIC" if log == "quic" else r.get("version"), N(r.get("server_name")),
                   T(r.get("subject")), T(r.get("issuer")), r.get("established"), r.get("validation_status"))

    def http_rows():
        for r in read_zeek(log_path(recording, "http")):
            ts = number(r.get("ts"), float)
            if ts is None:
                continue
            yield (hider.time(ts), A(r.get("id.orig_h")), A(r.get("id.resp_h")), number(r.get("id.resp_p")),
                   r.get("method"), N(r.get("host")), T(r.get("uri")), T(r.get("user_agent")),
                   r.get("status_code"), r.get("resp_mime_types"),
                   number(r.get("request_body_len")), number(r.get("response_body_len")))

    db.executemany("insert into conn values (?,?,?,?,?,?,?,?,?,?,?)", conn_rows())
    if "dns" in logs:
        db.executemany("insert into dns values (?,?,?,?,?,?,?,?)", dns_rows())
        db.executemany("insert into answer values (?,?,?,?)", answers)
    for log in ("ssl", "quic"):
        if log in logs:
            db.executemany("insert into ssl values (?,?,?,?,?,?,?,?,?,?)", ssl_rows(log))
    if "http" in logs:
        db.executemany("insert into http values (?,?,?,?,?,?,?,?,?,?,?,?)", http_rows())
    db.executescript(INDEXES)

    # One row per address: what kind it is, who owns the network today, and its usual name.
    db.executemany("insert into address values (?,?,?,?,null)",
                   [(token, token.split("-")[0], owner_of(real, owners) if token.startswith("server") else None,
                     RESOLVERS.get(real)) for real, token in hider.token.items()])
    for table, column in (("answer", "query"), ("ssl", "server_name"), ("http", "host")):
        key = "server" if table == "answer" else "resp"
        db.execute(f"""update address set name = (select {column} from {table} where {key} = token
                       and {column} is not null group by {column} order by count(*) desc, {column} limit 1)
                       where name is null and kind = 'server'""")
    first, last = db.execute("select min(ts), max(ts) from conn").fetchone()
    has = {"dns": "dns" in logs, "ssl": "ssl" in logs or "quic" in logs, "http": "http" in logs}
    db.executemany("insert into info values (?,?)",
                   [("first", str(first)), ("last", str(last))] + [("has_" + k, str(int(v))) for k, v in has.items()])
    db.commit()
    db.execute("analyze")
    db.close()
    return labels, of_server


def truth_of(pcs, server, port, documented, labels):
    """real, bad, benign or unnamed. See README.md for what each one means."""
    named = any(server == s and p in (None, port) for s, p in documented["servers"])
    if named and set(pcs) & set(documented["infected"]):
        return "real"
    votes = collections.Counter()
    for pc in pcs:
        votes.update(labels.get((pc, server, port), {}))
    majority = votes.most_common(1)[0][0] if votes else "none"
    if majority.startswith("malicious"):
        return "bad"
    return "benign" if majority.startswith("benign") else "unnamed"


def pause_of(alarm):
    """The usual pause, in the words of beacons.py: '10 s' out of '... usual gap 10 s (100% of the gaps fit) ...'."""
    found = re.search(r"usual (?:gap|round) (.+?) \(", alarm["why"])
    return found.group(1) if found else None


def build_recording(recording, sources, documented, owners):
    logs = [f["log"] for f in sources["files"] if f["recording"] == recording]
    rows, _broken = beacons.read_log(log_path(recording, "conn"))
    # Calls from the internet to a computer with a public address are left out: the question here is what a computer inside calls.
    home = documented.get("home", [])
    alarms = [a for a in beacons.find_beacons(rows) if a["alert"] and a["destination"] not in home]
    del rows
    watch = {(a["computer"], a["destination"], a["port"]) for a in alarms}
    found, first, last = addresses_and_times(recording, logs)
    hider = hide.Hider(recording, found, first, last, home=home)
    name = "rec-" + hide.keyed(recording, "file").hex()[:8]
    path = os.path.join(BUILD, name + ".sqlite")
    labels, of_server = write_database(path, recording, logs, hider, owners, watch)
    db = sqlite3.connect(path)
    db.executemany("insert into alarm values (?,?,?,?,?)",
                   [(hider.address(a["computer"]), hider.address(a["destination"]), a["port"], a["score"], pause_of(a)) for a in alarms])
    db.execute("create index alarm_server on alarm (server)")
    db.commit()
    db.close()
    with open(os.path.join(BUILD, "truth", name + ".key.json"), "w", encoding="utf-8") as f:
        json.dump(hider.key(), f)
    # For the servers the agent names besides the alarm: which are the attacker's, and what the authors say about the rest.
    with open(os.path.join(BUILD, "truth", name + ".servers.json"), "w", encoding="utf-8") as f:
        json.dump({"recording": recording,
                   "controllers": [[hider.address(s), p] for s, p in documented["servers"] if s in found],
                   "labels": {k: v.most_common(1)[0][0] for k, v in of_server.items()}}, f)

    groups = collections.defaultdict(list)
    for a in alarms:
        groups[(a["destination"], a["port"])].append(a)
    cases = []
    for (server, port), members in groups.items():
        members.sort(key=lambda a: (-a["score"], hider.address(a["computer"])))
        pcs = [a["computer"] for a in members]
        truth = truth_of(pcs, server, port, documented, labels)
        case = {"recording_file": name, "split": sources["recordings"][recording]["split"],
                "server": hider.address(server), "port": port, "port_note": members[0]["known"],
                "computers_calling_server": members[0]["computers"],
                "alarms": [{"computer": hider.address(a["computer"]), "score": a["score"],
                            "calls": a["connections"], "what_beacons_py_says": a["why"]} for a in members]}
        secret = {"recording": recording, "truth": truth,
                  "expected": "look closer" if truth in ("real", "bad") else "harmless",
                  "server": server, "port": port, "computers": pcs,
                  "labels": {pc: dict(labels.get((pc, server, port), {})) for pc in pcs}}
        cases.append((case, secret))
    return cases


def main():
    with open(os.path.join(HERE, "sources.json"), encoding="utf-8") as f:
        sources = json.load(f)
    with open(os.path.join(HERE, "documented.json"), encoding="utf-8") as f:
        documented = json.load(f)["recordings"]
    if os.path.isdir(BUILD):
        shutil.rmtree(BUILD)                # always start clean, so old files can't mix in
    os.makedirs(os.path.join(BUILD, "truth"))
    owners = load_owners(sources["owners"])
    everything = []
    for recording in sources["recordings"]:
        made = build_recording(recording, sources, documented[recording], owners)
        everything += made
        print(f"{recording:28} {sum(len(c['alarms']) for c, _ in made):4} alarms  {len(made):3} cases")
    # Shuffle, then number. So a case id says nothing about the recording. The recordings of the second test
    # came later, so they get the numbers after the others, and the old numbers stay the same.
    everything.sort(key=lambda pair: (pair[0]["recording_file"], pair[0]["server"], pair[0]["port"]))
    old, new = [p for p in everything if p[0]["split"] != "second"], [p for p in everything if p[0]["split"] == "second"]
    random.Random(SEED).shuffle(old)
    random.Random(SEED).shuffle(new)
    everything = old + new
    cases, truth = [], {}
    for number_, (case, secret) in enumerate(everything, 1):
        case_id = f"case-{number_:03d}"
        cases.append({"id": case_id, **case})
        truth[case_id] = secret
    with open(os.path.join(BUILD, "cases.json"), "w", encoding="utf-8") as f:
        json.dump(cases, f, indent=1)
    with open(os.path.join(BUILD, "truth", "truth.json"), "w", encoding="utf-8") as f:
        json.dump(truth, f, indent=1)
    count = collections.Counter((c["split"], truth[c["id"]]["truth"]) for c in cases)
    for (split, kind), n in sorted(count.items()):
        print(f"{split:5} {kind:8} {n}")
    print(f"{len(cases)} cases from {sum(len(c['alarms']) for c in cases)} alarms")


if __name__ == "__main__":
    main()

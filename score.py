#!/usr/bin/env python3
"""score.py: count how often the agent was right.

Reads results/run.jsonl and the truth, prints tables and writes them to
results/score.md. Next to each model there are five simple rules for
comparison. Truth of a case:

  real     the server the documentation names as the attacker's      -> should be "look closer"
  bad      the authors labeled these calls malicious (scans, attacks) -> should be "look closer"
  benign   the authors labeled these calls benign                     -> should be "harmless"
  unnamed  nobody says anything about them. Counted on their own, because nobody proved them harmless.

Usage:  python3 score.py [results/run.jsonl]
"""
import collections
import json
import os
import sys

import lookups

HERE = os.path.dirname(os.path.abspath(__file__))
COLUMNS = ["alarms", "cases", "real kept", "bad kept", "benign closed", "unnamed closed",
           "still open", "no verdict", "dollars", "seconds"]


def read_json(*parts):
    with open(os.path.join(HERE, *parts), encoding="utf-8") as f:
        return json.load(f)


def read_lines(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def count(cases, truth, verdict_of, cost_of=None):
    """One row of a table. verdict_of(case) is "harmless", "look closer" or None for no verdict."""
    n = collections.Counter()
    for case in cases:
        kind, verdict = truth[case["id"]]["truth"], verdict_of(case)
        n["alarms"] += len(case["alarms"])
        n["cases"] += 1
        n[kind] += 1
        n[(kind, verdict)] += 1
        n["still open"] += verdict != "harmless"
        n["no verdict"] += verdict is None
        if cost_of:
            dollars, seconds = cost_of(case)
            n["dollars"] += dollars
            n["seconds"] += seconds
    return {"alarms": n["alarms"], "cases": n["cases"],
            "real kept": f"{n[('real', 'look closer')]} of {n['real']}",
            "bad kept": f"{n[('bad', 'look closer')]} of {n['bad']}",
            "benign closed": f"{n[('benign', 'harmless')]} of {n['benign']}",
            "unnamed closed": f"{n[('unnamed', 'harmless')]} of {n['unnamed']}",
            "still open": n["still open"], "no verdict": n["no verdict"],
            "dollars": f"{n['dollars']:.2f}" if cost_of else "", "seconds": round(n["seconds"]) if cost_of else ""}


def table(title, rows):
    """rows: list of (name, dict). Returns Markdown."""
    lines = [f"### {title}", "", "| | " + " | ".join(COLUMNS) + " |", "|---|" + "---:|" * len(COLUMNS)]
    for name, row in rows:
        lines.append(f"| {name} | " + " | ".join(str(row[c]) for c in COLUMNS) + " |")
    return "\n".join(lines) + "\n"


def everything(case):
    return "look closer"


def one_computer(case):
    return "look closer" if case["computers_calling_server"] == 1 else "harmless"


def clock_sync(case):
    return "harmless" if case["port"] == 123 else "look closer"


def well_known(case):
    """Clock sync, a public DNS service, or a name from the list in well_known.json."""
    book = lookups.Lookups(case["recording_file"])
    _kind, _owner, known, name = book.known(case["server"])
    book.close()
    names = tuple("." + n for n in read_json("well_known.json")["names"])
    return "harmless" if case["port"] == 123 or known or ("." + (name or "").lower()).endswith(names) else "look closer"


def both(case):
    """The two rules above together. I put them together after the test, to give the simple rules their best chance."""
    return "harmless" if "harmless" in (well_known(case), one_computer(case)) else "look closer"


RULES = [("look closer at everything", everything),
         ("look closer if only one computer calls the server", one_computer),
         ("harmless if it is clock sync, port 123", clock_sync),
         ("harmless if it is clock sync, a public DNS service or a well-known name", well_known),
         ("the same, and harmless if more than one computer calls the server (put together after the test)", both)]


def kind_of_server(server, port, servers):
    """What a server is that the agent named besides the alarm."""
    if any(server == s and p in (None, port) for s, p in servers["controllers"]):
        return "attacker"
    label = servers["labels"].get(f"{server}:{port}", "none")
    return "attack traffic" if label.startswith("malicious") else "ordinary" if label.startswith("benign") else "nobody knows"


def also_named(lines, cases, truth, servers_of):
    """A table per model: which servers it named besides the alarm, and what they are."""
    out = ["## Servers it named besides the alarm", "",
           "While it looks at one alarm, the agent may name another server of the same computer that worries it more. "
           "\"Attacker's server\" is the one the documentation names.", ""]
    alarmed = collections.defaultdict(set)
    for c in cases:
        alarmed[c["recording_file"]].add((c["server"], c["port"]))
    for model in sorted({r["model"] for r in lines}):
        out += [f"### {model}", "", "| | attacker's server | cases that named it | attack traffic | ordinary | nobody knows |",
                "|---|---|---:|---:|---:|---:|"]
        mine = {r["case"]: r for r in lines if r["model"] == model and r["repeat"] == 0}
        for file in sorted({c["recording_file"] for c in cases}, key=lambda f: servers_of(f)["recording"]):
            servers = servers_of(file)
            here = [c for c in cases if c["recording_file"] == file and c["id"] in mine]
            kinds = collections.defaultdict(set)
            named_in = 0
            for c in here:
                named = {(w["server"], w["port"]) for w in mine[c["id"]].get("also_worrying") or []} - {(c["server"], c["port"])}
                for s, p in named:
                    kinds[kind_of_server(s, p, servers)].add((s, p))
                named_in += any(kind_of_server(s, p, servers) == "attacker" for s, p in named)
            has_alarm = any((s, port) in alarmed[file] for s, p in servers["controllers"]
                            for a, port in alarmed[file] if a == s and p in (None, port))
            state = "none in this recording" if not servers["controllers"] else "has an alarm" if has_alarm else "NO alarm"
            out.append(f"| {servers['recording']} | {state} | {named_in} of {len(here)} | {len(kinds['attack traffic'])} | "
                       f"{len(kinds['ordinary'])} | {len(kinds['nobody knows'])} |")
        out.append("")
    return "\n".join(out)


def report(lines, cases, truth, rules=RULES, servers_of=None):
    out = ["# What the agent said, against the truth", ""]
    if not lines:
        out.append("No results yet. The simple rules are below.\n")
    splits = {r["split"] for r in lines} or {read_json("run.json")["split"]}
    cases = [c for c in cases if c["split"] in splits or "all" in splits]
    out.append(f"Split: {', '.join(sorted(splits))}.\n")
    recordings = sorted({truth[c["id"]]["recording"] for c in cases})
    by_recording = {r: [c for c in cases if truth[c["id"]]["recording"] == r] for r in recordings}
    out.append("real and bad should be kept (\"look closer\"). benign should be closed (\"harmless\"). "
               "Nobody knows what the unnamed ones are, so closing them is neither right nor wrong. "
               "Tables count the first run of each case.\n")
    mistakes = []
    for model in sorted({r["model"] for r in lines}):
        mine = [r for r in lines if r["model"] == model]
        first = {r["case"]: r for r in mine if r["repeat"] == 0}
        seen = [c for c in cases if c["id"] in first]

        def verdict_of(case):
            return first[case["id"]]["verdict"]

        def cost_of(case):
            return first[case["id"]]["dollars"], first[case["id"]]["seconds"]

        rows = [("all", count(seen, truth, verdict_of, cost_of))]
        rows += [(r, count([c for c in by_recording[r] if c["id"] in first], truth, verdict_of, cost_of))
                 for r in recordings]
        out.append(table(f"{model}, {len(seen)} of {len(cases)} cases done", rows))
        # How often do repeated runs give the same answer?
        answers = collections.defaultdict(dict)
        for r in mine:
            answers[r["case"]][r["repeat"]] = r["verdict"]
        twice = {c: list(a.values()) for c, a in answers.items() if len(a) > 1}
        if twice:
            same = sum(len(set(a)) == 1 for a in twice.values())
            out.append(f"Repeated runs: {same} of {len(twice)} cases got the same answer every time. "
                       f"All runs together cost ${sum(r['dollars'] for r in mine):.2f}.\n")
            differ = sorted(c for c, a in twice.items() if len(set(a)) > 1)
            if differ:
                out.append("Different answers for: " + ", ".join(
                    f"{c} ({truth[c]['truth']}: {' / '.join(str(v) for v in twice[c])})" for c in differ) + "\n")
        for case in seen:
            r, t = first[case["id"]], truth[case["id"]]
            if t["truth"] != "unnamed" and r["verdict"] and r["verdict"] != t["expected"]:
                mistakes.append((model, case, r, t))
    out.append(table("Simple rules, without any AI", [(name, count(cases, truth, rule)) for name, rule in rules]))
    if servers_of and lines:
        out.append(also_named(lines, cases, truth, servers_of))
    out.append("## Every mistake\n")
    if not mistakes:
        out.append("None so far.\n")
    for model, case, r, t in mistakes:
        out.append(f"**{case['id']}**, {model}: said \"{r['verdict']}\" ({r.get('how_sure')} of 100 sure), "
                   f"truth is {t['truth']} ({t['recording']}, {case['server']} port {case['port']}).  ")
        out.append(f"It thought: {r.get('what_it_is')}  ")
        for reason in r.get("reasons") or []:
            out.append(f"- {reason.get('what_i_saw')} ({reason.get('which_lookup')})")
        out.append(f"- Against: {r.get('against')}\n- Can't know: {r.get('cannot_know')}\n")
    return "\n".join(out)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "results", "run.jsonl")
    text = report(read_lines(path), read_json("build", "cases.json"), read_json("build", "truth", "truth.json"),
                  servers_of=lambda file: read_json("build", "truth", file + ".servers.json"))
    print(text)
    os.makedirs(os.path.join(HERE, "results"), exist_ok=True)
    with open(os.path.join(HERE, "results", "score.md"), "w", encoding="utf-8") as f:
        f.write(text + "\n")


if __name__ == "__main__":
    main()

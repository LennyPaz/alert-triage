#!/usr/bin/env python3
"""count.py: what the agent and the simple rules left open on the whole network.

Reads network/results/run.jsonl and network/build/truth/. The rules for counting
were set before the run (network/README.md). Everything is counted in alerts:
a case is one server and port, and can hold alerts from several computers.

Usage:  python3 network/count.py [results/run.jsonl]
"""
import collections
import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

import lookups
import score

lookups.BUILD = os.path.join(HERE, "build")          # one of the rules looks up a server
KINDS = ("attacker", "infected", "ordinary", "unknown")
NAMES = {"attacker": "infected computer, attacker's server", "infected": "infected computer, other server",
         "ordinary": "clean computer", "unknown": "nobody marked it"}
TRIES = 4000                                         # so often the random cases are drawn again for the interval


def read(*parts):
    with open(os.path.join(HERE, "build", *parts), encoding="utf-8") as f:
        return json.load(f)


def table(cases, truth, is_left):
    """(recording, kind) -> [alerts, alerts left open]"""
    n = collections.defaultdict(lambda: [0, 0])
    for case in cases:
        for kind in truth[case["id"]]["kinds"]:
            cell = n[(truth[case["id"]]["recording"], kind)]
            cell[0] += 1
            cell[1] += is_left(case)
    return n


def estimate(cases, truth, numbers, is_left, tries=TRIES):
    """How many of all the alerts would stay open. Only the cases without any known computer are a sample, so only they are scaled up.
    Returns the estimate and the range that holds 95 percent of new drawings."""
    certain, samples = 0, []
    for about in numbers:
        mine = [c for c in cases if truth[c["id"]]["recording"] == about["recording"]]
        drawn = [c for c in mine if set(truth[c["id"]]["kinds"]) == {"unknown"}]
        certain += sum(len(c["alarms"]) for c in mine if c not in drawn and is_left(c))
        samples.append((about["alerts_of_unknown_cases"], [(len(c["alarms"]), len(c["alarms"]) * is_left(c)) for c in drawn]))

    def total(pick):
        return certain + sum(alerts * sum(left for _, left in s) / sum(n for n, _ in s) for alerts, s in ((a, pick(s)) for a, s in samples))

    dice = random.Random(1)
    again = sorted(total(lambda s: dice.choices(s, k=len(s))) for _ in range(tries))
    return total(lambda s: s), again[tries // 40], again[-tries // 40 - 1]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "results", "run.jsonl")
    cases, truth, numbers = read("cases.json"), read("truth", "truth.json"), read("truth", "numbers.json")
    lines = {line["case"]: line for line in score.read_lines(path)}
    missing = [c["id"] for c in cases if c["id"] not in lines]
    if missing:
        sys.exit(f"count.py: no answer yet for {len(missing)} of {len(cases)} cases")
    sorters = [("The agent", lambda c: lines[c["id"]]["verdict"] != "harmless"),
               ("Simple rules", lambda c: score.both(c) != "harmless")]
    alerts = sum(n["alerts"] for n in numbers)
    print(f"{len(cases)} cases with {sum(len(c['alarms']) for c in cases)} alerts, of {alerts} alerts in all")
    for name, is_left in sorters:
        n = table(cases, truth, is_left)
        print(f"\n{name}: alerts left open")
        for kind in KINDS:
            each = [n[(about["recording"], kind)] for about in numbers]
            print(f"  {NAMES[kind]:38} {sum(e[1] for e in each):4} of {sum(e[0] for e in each):4}   "
                  + "  ".join(f"{about['recording']}: {left}/{raised}" for about, (raised, left) in zip(numbers, each)))
        middle, low, high = estimate(cases, truth, numbers, is_left)
        print(f"  of all {alerts} alerts, about {middle:.0f} would stay open ({low:.0f} to {high:.0f})")
    print("\nHow sure the agent was about the alerts it left open")
    bad = lambda i: bool({"attacker", "infected"} & set(truth[i]["kinds"]))
    for low, high in ((90, 100), (80, 89), (70, 79), (0, 69)):
        here = [i for i, line in lines.items() if line["verdict"] != "harmless" and low <= (line["how_sure"] or 0) <= high]
        print(f"  {low:3} to {high:3}: {sum(len(truth[i]['kinds']) for i in here if bad(i)):4} from infected computers, "
              f"{sum(len(truth[i]['kinds']) for i in here if not bad(i)):4} others")
    print(f"\n{sum(line['dollars'] for line in lines.values()):.2f} dollars")


if __name__ == "__main__":
    main()

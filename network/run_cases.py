#!/usr/bin/env python3
"""run_cases.py: run.py for the cases of a whole network. The settings are in network/run.json.

  python3 network/run_cases.py --plan    how many cases, and what they may cost
  python3 network/run_cases.py           let the AI look at them (needs a key, costs money)

The only difference to run.py: an answer of a look-up is kept. On a network with
millions of flows the same question about a busy computer comes up again and
again. The recordings never change, so a kept answer is the same as a new one.
"""
import json
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]

import lookups
import run

lookups.BUILD = os.path.join(HERE, "build")
run.HERE = HERE
run.RESULTS = os.path.join(HERE, "results")

KEPT, LOCKS, ONE_AT_A_TIME = {}, {}, threading.Lock()


class Lookups(lookups.Lookups):
    def __init__(self, recording_file, layer=None):
        super().__init__(recording_file, layer)
        self.file = recording_file


def keep(name):
    plain = getattr(lookups.Lookups, name)

    def answer(self, *args, **named):
        key = (self.file, name, args, tuple(sorted(named.items())))
        with ONE_AT_A_TIME:
            lock = LOCKS.setdefault(key, threading.Lock())
        with lock:                                   # two threads with the same question: the second waits for the first
            if key not in KEPT:
                KEPT[key] = json.dumps(plain(self, *args, **named))      # a bad question raises its error as before
        return json.loads(KEPT[key])
    return answer


for _name in lookups.NAMES:
    setattr(Lookups, _name, keep(_name))
lookups.Lookups = Lookups

if __name__ == "__main__":
    run.main()

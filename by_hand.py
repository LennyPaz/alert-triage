#!/usr/bin/env python3
"""by_hand.py: play the analyst yourself, with the same look-ups the agent has.

  python3 by_hand.py                      list the cases
  python3 by_hand.py case-017             show the alarm and what you can ask
  python3 by_hand.py case-017 about_server
  python3 by_hand.py case-017 calls pc-07 --how_many 5
  python3 by_hand.py case-017 around pc-07 "2026-11-30 14:05:00" 10
  python3 by_hand.py case-017 --truth     only now it says what the case really is

Without more words, a look-up asks about the server, the port and the first
computer of the alarm.
"""
import json
import os
import sys

import analyst
import lookups

HERE = os.path.dirname(os.path.abspath(__file__))


def main(words):
    with open(os.path.join(HERE, "build", "cases.json"), encoding="utf-8") as f:
        cases = {c["id"]: c for c in json.load(f)}
    if not words:
        for case in cases.values():
            print(f"{case['id']}  {case['split']}  {case['server']} port {case['port']}, "
                  f"{len(case['alarms'])} alarm(s)")
        return
    case = cases.get(words[0]) or sys.exit(f"by_hand.py: no case {words[0]!r}")
    if "--truth" in words:
        # The only place outside score.py and tricks.py that opens the truth, and only when asked.
        with open(os.path.join(HERE, "build", "truth", "truth.json"), encoding="utf-8") as f:
            print(json.dumps(json.load(f)[case["id"]], indent=1))
        return
    book = lookups.Lookups(case["recording_file"])
    if len(words) == 1:
        print(analyst.describe(case, book))
        print("\nYou can ask:")
        for tool in lookups.TOOLS:
            print(f"  {tool['name']}({', '.join(tool['input_schema']['properties'])})")
            print(f"      {tool['description']}")
        return
    name, given = words[1], words[2:]
    tool = next((t for t in lookups.TOOLS if t["name"] == name), None) or sys.exit(f"by_hand.py: no look-up {name!r}")
    usual = {"pc": case["alarms"][0]["computer"], "server": case["server"], "port": case["port"],
             "who": case["server"], "start": "", "how_many": 10, "minutes": 5,
             "time": lookups.say_time(book.first)}
    arguments, free = {}, []
    while given:                                    # --name value, or values in the order of the look-up
        word = given.pop(0)
        if word.startswith("--") and given:
            arguments[word[2:]] = given.pop(0)
        else:
            free.append(word)
    for parameter, kind in tool["input_schema"]["properties"].items():
        if parameter not in arguments:
            arguments[parameter] = free.pop(0) if free else usual[parameter]
        if kind["type"] == "integer":
            arguments[parameter] = int(arguments[parameter])
    print(json.dumps(book.run(name, arguments), indent=1))


if __name__ == "__main__":
    main(sys.argv[1:])

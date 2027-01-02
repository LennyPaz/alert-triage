# Every answer

One row for each case, with the answer of every model in every pass. “closed” means the AI called it harmless, “left” means a person should look closer. The last column is what the large model wrote that the traffic is, word for word. Names like `pc-01` and `server-0016` stand in for real addresses, and some domain names are replaced, too. `python3 cases.py` makes the same cases again, and `build/truth/truth.json` then says which addresses they are.

| File | What it holds |
|---|---|
| [first-test.csv](first-test.csv) | The first version on 11 recordings: 118 cases, 216 alerts |
| [lab-day-second-version.csv](lab-day-second-version.csv) | The second version on one of those 11, the day in the lab: 80 cases, 178 alerts |
| [second-test.csv](second-test.csv) | The second version on nine new recordings: 203 alerts, each a case of its own |
| [third-test.csv](third-test.csv) | The second version on five recordings of a Czech university’s network: 390 cases, 590 alerts, and how sure it was |

A pass is one time through all of them. The models go by their size here: large, midsize, small and largest. Their names stand in that order in the price list of [`analyst.py`](../analyst.py).

## First test, first version (cases)

| | Dangerous, left | Harmless, closed | Not marked, closed |
|---|---:|---:|---:|
| Large, three passes | 24, 24, 24 of 24 | 10, 9, 9 of 12 | 78, 79, 77 of 82 |
| Midsize, three passes | 24, 24, 24 of 24 | 10, 10, 9 of 12 | 76, 77, 76 of 82 |
| Largest, one pass | 24 of 24 | 9 of 12 | 78 of 82 |
| Small, three passes | 24, 24, 24 of 24 | 1, 0, 0 of 12 | 19, 21, 20 of 82 |
| Simple rules, no AI | 24 of 24 | 10 of 12 | 61 of 82 |

- **Dangerous** are the cases the authors marked: 6 are calls to the attacker’s server, 18 are other calls of an infected computer.
- **These numbers don’t show the mistake.** The two missed alerts are case-029. Nobody had marked it, so closing it counts neither as right nor as wrong. The large model closed it in two of three passes, the largest model closed it, and so did the rules. The midsize and the small one left it for a person every time.
- One of the small model’s looks ended in an error and has no answer.

## The day in the lab, second version (alerts)

| | Staged attacks, left | The two that lead to one, left | Others, left |
|---|---:|---:|---:|
| Large, two passes | 2, 2 of 2 | 2, 2 of 2 | 2, 3 of 174 |

This is the day on which I had found the mistake, so it only shows that the change does what it should. What it’s worth elsewhere is for the next table to say.

## Second test, second version (alerts)

| | Infected computers, left | Harmless, closed | BitTorrent, closed | Not marked, closed |
|---|---:|---:|---:|---:|
| Large, three passes | 35, 35, 35 of 35 | 13, 13, 13 of 14 | 151, 151, 151 of 151 | 3, 3, 3 of 3 |
| Midsize, one pass | 35 of 35 | 11 of 14 | 150 of 151 | 3 of 3 |
| Small, one pass | 35 of 35 | 5 of 14 | 0 of 151 | 0 of 3 |
| Simple rules, no AI | 35 of 35 | 7 of 14 | 0 of 151 | 3 of 3 |

- **Leaving an alert open is easy.** The small model and the rules left all 35, too. The difference is how many of the others they closed.
- **The authors didn’t mark the BitTorrent alerts.** That day’s web log shows uTorrent, one of its programs.
- **Few attacks.** The 35 come from three computers, and 29 of them from one.

## Third test, second version (alerts)

| | Infected computers, left | Clean computers, closed | Not marked, closed |
|---|---:|---:|---:|
| Large, one pass | 119 of 119 | 20 of 34 | 310 of 437 |
| Simple rules, no AI | 33 of 119 | 19 of 34 | 302 of 437 |

More about it is in [`network`](../network).

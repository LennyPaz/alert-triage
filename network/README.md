# A whole network

The first two tests used recordings of one or a few computers. Here, the agent sorts alerts from a Czech university’s network with 359 to 416 computers. The recordings are part of [CTU-13](https://www.stratosphereips.org/datasets-ctu13) from 2011. The Stratosphere Laboratory infected one computer in that network on purpose, or ten in one of the recordings, and marked every flow. Their paper is García and others, “An empirical comparison of botnet detection methods”, Computers & Security, 2014.

## The rules, set before the first answer

- **Recordings.** The five of the 13 in which the malware tool raises an alert for the attacker’s server: 42, 43, 49, 50 and 54. In the others there’s nothing for the agent to keep.
- **The tool.** Its newest version is in this folder. By now it skips timers that stop early, and `--inside` tells it which network is its own.
- **The agent.** The second version with the large model and the same instructions, one pass. Nothing was changed for this network.
- **Cases.** As before, one server and port is one case, with every computer that has an alert for it. To save money, the agent gets every case with an infected computer, every case with a computer that the authors know to be clean, and 60 others from each recording, drawn at random.
- **What counts.** How many alerts from infected computers stay open. The goal is all of them. And how many of the others it closes.
- **Stop.** At 45 dollars.

## What came out

The tool raised 2,137 alerts in 52 hours. The agent looked at 590 of them, in 390 cases.

| Alerts left open | Raised | The agent | Simple rules, without an AI |
|---|---:|---:|---:|
| Infected computer, attacker’s server | 23 | 23 | 5 |
| Infected computer, other server | 96 | 96 | 28 |
| Clean computer | 34 | 14 | 15 |
| Nobody marked it | 437 | 127 | 135 |

- **The estimate for all 2,137.** With the agent, about 650 would stay open, which is 13 an hour instead of 41. The random part allows for anything from 570 to 760. The rules would leave about as many, but they lose 86 of the 119 alerts from infected computers.
- **Where the rules lose them.** All 86 go through one rule: a server that several computers call is harmless. In recording 50, the ten infected computers call the same servers.
- **How sure the agent was.** At least 90 percent for 106 of the 119, and for none of the 141 others that it left open. In the second test it was the same: all 35, and not the one other. So the surest alerts are a good place to start. I noticed that only afterward, so it still needs a test of its own.
- **What it cost.** 35.61 dollars, which is six cents an alert. Everything took five minutes, with 20 cases at a time.

Every answer is in [`answers/third-test.csv`](../answers/third-test.csv).

## What to keep in mind

- **These infected computers are loud.** They also send spam or scan other computers, and that’s what the agent went by. Quiet malware would be harder.
- **Nobody marked most of the others.** A wrong “harmless” among those 437 wouldn’t show.
- **There are no names.** I used the flow records of CTU-13, and they have no DNS, TLS or web logs. Two thirds of the other alerts that the agent left open are web traffic, and it couldn’t find out whose.
- **The owners are from 2026.** The table that says who runs a network is 15 years younger than the traffic.
- **One lookup was wrong.** `calls` said “not recognised” about the service of every call, although flows don’t have that field. The agent took it as one of its reasons in about 110 cases, and all of those stayed open. It’s fixed now, and the answers here are from before.
- **It ran once.** The second test gave the same result three times, but here nobody knows.

## Run it again

You need a computer with 8 GB of memory, 2 GB on the disk, and [zstd](https://github.com/facebook/zstd) if the files are packed.

1. Get the `.binetflow` file of each recording. It’s in `https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-42/detailed-bidirectional-flow-labels/`, and the same for the other four numbers. The folders next to it hold the malware itself. You don’t need them, so leave them alone.
2. Put the number in front of each name, like `42-capture20110810.binetflow`, and all five in one folder.
3. Then:

```
python3 fetch.py                          # for the table of owners
python3 network/make_cases.py FOLDER      # make the cases
python3 network/run_cases.py --plan       # how many cases, and what they may cost
python3 network/run_cases.py              # let the AI look at them
python3 network/count.py                  # count
python3 -m unittest discover network      # the tests, without the recordings
```

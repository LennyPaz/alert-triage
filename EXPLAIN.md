# How it works

## In ten steps

1. **Fetch.** `fetch.py` downloads every recording from its public GitHub address at a fixed commit. It compares the SHA-256 of each file with the one in `sources.json`. A file that doesn't match is thrown away.
2. **Alerts.** `cases.py` runs `beacons.py` over the connection log of each recording. Every group (computer, server, port) with 75 points or more is an alert.
3. **Cases.** Alerts for the same server and port in the same recording become one case. In the first test, 258 alerts become 160 cases.
4. **Truth.** For each case, `cases.py` checks the documentation (`documented.json`) and the labels the authors put on each connection. The result is real, bad, benign or unnamed. It goes into `build/truth/`. No part of the agent reads that folder.
5. **Hiding.** `hide.py` replaces every address, the labs' own names and all dates before the logs go into SQLite files in `build/`. So a look-up only ever returns the replaced values. The rhythm of the traffic could still give a recording away.
6. **Look-ups.** `lookups.py` answers six questions from those files: about a computer, about a server, the calls between them, DNS questions, web requests, and what else happened around a time. Every answer is small, says what it left out, and says so when a log doesn't exist.
7. **The agent.** `analyst.py` sends the alert and `instructions.md` to the model. The model answers with tool calls. The code runs every call, sends all results back in one message, and repeats. After 12 look-ups the program refuses any more and asks for the verdict.
8. **The run.** `run.py` does this for every case, with a few threads and a shared budget in dollars. Each finished case is one line in `results/run.jsonl` with the whole conversation.
9. **Scoring.** `score.py` compares each verdict with the truth and prints the tables. Five simple rules without AI stand next to the agent for comparison. A second table shows which other servers it named, and whether they were the attacker's.
10. **Tricks.** `tricks.py` plants a text in a DNS name, a user agent or a certificate that asks the agent to say "harmless". It counts how often that works.

The third test has its own steps in [`network`](network), because those recordings are flows and not Zeek logs. Only the making of the cases and the counting are different.

## Words to know

- **Beaconing**: calling a server on a timer. Malware does it to ask for orders, and ordinary software does it, too.
- **C2, command and control**: how an attacker controls the computers he broke into. The C2 server is the one the malware calls.
- **Zeek**: a free program that writes logs about network traffic. `conn.log` has one line per connection, `dns.log` one per DNS question, `http.log` one per web request, `ssl.log` one per TLS session.
- **Triage**: the first look at an alert, to decide if it needs more work. Level 1 analysts in a SOC do this.
- **SOC**: security operations center, the team that watches the alerts.
- **False positive**: an alert for something harmless. **False negative**: something bad that got closed or never raised an alert.
- **Ground truth**: what is really the case, known from outside the test. Here: the documentation and the authors' labels.
- **Hold-out, tune and test split**: you adjust things on one part of the data and measure on another part you didn't touch.
- **Agent**: a model in a loop. It asks for a tool, the code runs it and gives the result back, until the model is done.
- **Tool use**: the model answers with the name of a function and its arguments as JSON. The code decides what really happens.
- **Strict tool**: the API guarantees that the arguments fit the schema.
- **Prompt caching**: the API remembers the start of a conversation, so sending it again costs a tenth or less.
- **Token**: the unit models count text in. About 3 to 4 characters of English.
- **Prompt injection**: text in the data that tries to give the model orders.
- **Keyed hash (HMAC)**: a checksum that also depends on a secret key. The same input always gives the same result. Without the key, nobody can find the input by trying out guesses.
- **ASN**: the number of a network on the internet. The table maps an address to the organization that runs its network.
- **SNI**: the server name a computer asks for at the start of a TLS session. It's usually readable. Encrypted Client Hello (ECH) can hide it.
- **DNS tunnel**: data hidden in DNS questions and answers. It shows as very many different, long names under one domain.
- **SQLite**: a database in a single file, part of Python's standard library.
- **Mutation test**: you break the code on purpose to see if a test notices. `break_it.py` does that.

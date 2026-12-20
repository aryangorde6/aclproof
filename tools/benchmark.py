"""Time whole `aclproof check` runs, start-up included, on lists of growing size.

Run from the repository root: python3 tools/benchmark.py
This is a measurement, not a test: nothing here can pass or fail.

Every line covers a different source host, so every line can decide a packet. The
one change is the last TCP host, which the new list permits and the ticket asks for.
"""

import os
import statistics
import subprocess
import sys
import tempfile
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIZES = (100, 500, 1000, 2000, 4000)
RUNS = 5


def host(index):
    """The consecutive addresses that start at 10.20.0.1."""
    number = index + 1
    return f"10.20.{number // 256}.{number % 256}"


def policy(size, last_tcp_action):
    """Half the hosts use TCP 443, a quarter UDP 53 and the rest ICMP."""
    lines = ["ip access-list extended WEB"]
    for i in range(size - 1):
        rule = f"host {host(i)} host 192.0.2.10"
        if i < size // 2:
            action = last_tcp_action if i == size // 2 - 1 else "permit"
            text = f"{action} tcp {rule} eq 443"
        elif i < size * 3 // 4:
            text = f"permit udp {rule} eq 53"
        else:
            text = f"permit icmp {rule}"
        lines.append(f"{10 * (i + 1)} {text}")
    lines.append(f"{10 * size} deny ip any any")
    return "\n".join(lines) + "\n"


def measure(size, folder):
    ticket = f"permit tcp host {host(size // 2 - 1)} host 192.0.2.10 eq 443\n"
    texts = {"old": policy(size, "deny"), "new": policy(size, "permit"), "ticket": ticket}
    for name, text in texts.items():
        with open(os.path.join(folder, name), "w", newline="\n") as stream:
            stream.write(text)
    command = [sys.executable, "-m", "aclproof", "check"]
    command += [os.path.join(folder, name) for name in texts]
    seconds, answers = [], set()
    for _ in range(RUNS):
        start = time.perf_counter()
        result = subprocess.run(command, cwd=REPO_ROOT, capture_output=True, text=True)
        seconds.append(time.perf_counter() - start)
        answers.add((result.stdout or result.stderr).split(":")[0])
    return statistics.median(seconds), max(seconds), " or ".join(sorted(answers))


def main():
    print(f"Python {sys.version.split()[0]}, {RUNS} runs per size")
    print(f"{'lines':>6} {'median':>8} {'slowest':>8}  answer")
    with tempfile.TemporaryDirectory() as folder:
        for size in SIZES:
            median, slowest, answer = measure(size, folder)
            print(f"{size:>6} {median:>6.2f} s {slowest:>6.2f} s  {answer}")


if __name__ == "__main__":
    main()

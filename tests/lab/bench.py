"""Measures the budgets of docs/brief.md with the installed program, inside the lab."""

import resource
import subprocess
import sys
import time
from pathlib import Path

from tests.lab.world import MANY, OWNER, start

STARTS = 100
BUDGETS = {"start in ms": 200.0, "1000 names at one service in s": 90.0, "memory in MB": 150.0}


def run(*given: str) -> float:
    begin = time.perf_counter()
    subprocess.run(["strayrecord", *given], check=False, stdout=subprocess.DEVNULL)
    return time.perf_counter() - begin


def measure() -> dict[str, float]:
    starts = sorted(run("--version") for _ in range(STARTS))
    lines = [f"e{number} CNAME n{number}.azurewebsites.net." for number in range(MANY)]
    lines += [f"g{number} CNAME gone{number}.azurewebsites.net." for number in range(1000 - MANY)]
    zone = Path("many.zone")
    zone.write_text(start("winkel.nl.", OWNER) + "\n".join(lines) + "\n")
    took = run("check", str(zone), "--mine", "52.29.0.0/16")
    memory = 0.0
    if sys.platform != "win32":
        memory = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
    return dict(zip(BUDGETS, (starts[STARTS * 95 // 100] * 1000, took, memory), strict=True))


if __name__ == "__main__":
    measured = measure()
    for what, limit in BUDGETS.items():
        sys.stdout.write(f"{what}: {measured[what]:.0f}, at most {limit:.0f}\n")
    sys.exit(any(measured[what] > limit for what, limit in BUDGETS.items()))

#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Run python/README.md's examples as a PyPI user would.

    python python/scripts/check_readme_examples.py <wheel>

Installs the wheel in a temporary environment outside the checkout, runs each
``$ `` line of the Quickstart's bash blocks there, and compares what the README
shows below it with what the command printed. A line of ``...`` stands for any
lines, and ``# exit code N`` gives the exit code (0 when not stated). Every
``python`` block of the README must run without an error, the Producer Envelope
one with the ``envelope`` extra its text names and the others without extras.
The Quickstart downloads its inputs, so this needs the network.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

README = Path(__file__).resolve().parents[1] / "README.md"


def examples(text: str) -> list[tuple[str, list[str], int]]:
    """Each Quickstart command, the output lines shown and the exit code."""
    section = re.search(r"^## Quickstart.*?(?=^## |\Z)", text, re.M | re.S)
    found: list[tuple[str, list[str], int]] = []
    for block in re.findall(r"^```bash\n(.*?)^```$", section.group() if section else "", re.M | re.S):
        inside = False
        for line in block.splitlines():
            code = re.match(r"# exit code (\d+)", line)
            if line.startswith("$ "):
                found.append((line[2:], [], 0))
                inside = True
            elif inside and code:
                found[-1] = (*found[-1][:2], int(code.group(1)))
            elif inside:
                found[-1][1].append(line)
    return found


def python_blocks(text: str) -> list[str]:
    return re.findall(r"^```python\n(.*?)^```$", text, re.M | re.S)


def matches(shown: list[str], printed: list[str]) -> bool:
    """Whether ``printed`` is ``shown``, where ``...`` stands for any lines."""
    if not shown:
        return not printed
    if shown[0].strip() == "...":
        return any(matches(shown[1:], printed[i:]) for i in range(len(printed) + 1))
    return bool(printed) and shown[0] == printed[0] and matches(shown[1:], printed[1:])


def check(text: str, cwd: str, env: dict[str, str]) -> list[str]:
    """The problems found; one that names no example when there is none."""
    problems = []
    commands = examples(text)
    if not any("agent-action-capsule" in command.split()[0] for command, _, _ in commands):
        problems.append("the Quickstart has no agent-action-capsule example")
    for command, shown, code in commands:
        ran = subprocess.run(command, shell=True, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8")
        if ran.returncode != code:
            problems.append(f"$ {command}\nexit code {ran.returncode}, the README says {code}\n{ran.stderr}")
        elif not matches(shown, ran.stdout.splitlines()):
            problems.append(f"$ {command}\nprinted:\n{ran.stdout}the README shows:\n" + "\n".join(shown))
    return problems


def check_python(blocks: list[str], cwd: str, env: dict[str, str]) -> list[str]:
    problems = []
    for block in blocks:
        ran = subprocess.run(["python", "-"], input=block, cwd=cwd, env=env, capture_output=True, text=True, encoding="utf-8")
        if ran.returncode:
            problems.append(f"python example:\n{block}{ran.stderr}")
    return problems


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print(__doc__, file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        venv.create(root / "env", with_pip=True)
        bin_dir = root / "env" / "bin"
        wheel = Path(argv[0]).resolve()
        pip = [bin_dir / "python", "-m", "pip", "install", "-q", "--disable-pip-version-check"]
        subprocess.run([*pip, wheel], check=True)
        work = root / "work"
        work.mkdir()
        env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
        env.update(PATH=f"{bin_dir}{os.pathsep}{env.get('PATH', '')}", PYTHONUTF8="1")
        text = README.read_text(encoding="utf-8")
        problems = check(text, str(work), env)
        envelope = [b for b in python_blocks(text) if "producer_envelope" in b]
        problems += check_python([b for b in python_blocks(text) if b not in envelope], str(work), env)
        subprocess.run([*pip, f"{wheel}[envelope]"], check=True)
        problems += check_python(envelope, str(work), env)
    print("\n\n".join(problems) or "README examples: all ran as written")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

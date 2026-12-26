# SPDX-License-Identifier: BSD-3-Clause
"""scripts/check_readme_examples.py reports an example that does not run as
written. The commands here are a stand-in; CI runs the README's own."""
import importlib.util
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("check_readme_examples", ROOT / "scripts" / "check_readme_examples.py")
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

README = """## Quickstart

```bash
pip install agent-action-capsule
```

```bash
$ agent-action-capsule verify a.json
first
  ...
last
# exit code 1  (1 = not ok)
```

## Next

```bash
$ exit 9
```
"""


def _run(tmp_path, text, output="first\nx\ny\nlast", code=1):
    command = tmp_path / "agent-action-capsule"
    command.write_text(f"#!/bin/sh\nprintf '{output}\\n'\nexit {code}\n")
    command.chmod(0o755)
    return tool.check(text, str(tmp_path), {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"})


def test_an_example_that_runs_as_written_passes(tmp_path):
    assert _run(tmp_path, README) == []


@pytest.mark.parametrize("change", [{"code": 0}, {"output": "first\nx"}, {"output": "other\nlast"}, {"output": "first\nlast\nmore"}])
def test_another_exit_code_or_output_is_reported(tmp_path, change):
    assert len(_run(tmp_path, README, **change)) == 1


def test_a_python_example_that_fails_is_reported(tmp_path):
    (tmp_path / "python").symlink_to(sys.executable)
    env = {**os.environ, "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"}
    blocks = tool.python_blocks("```python\nassert True\n```\n\n```python\nimport json\njson.dumps({...})\n```\n")
    assert len(blocks) == 2 and tool.check_python(blocks[:1], str(tmp_path), env) == []
    (problem,) = tool.check_python(blocks, str(tmp_path), env)
    assert "TypeError" in problem


def test_a_readme_with_no_example_is_reported(tmp_path):
    assert _run(tmp_path, "## Quickstart\n\nNothing.\n") == ["the Quickstart has no agent-action-capsule example"]


def test_the_readme_shows_two_verify_examples():
    commands = tool.examples((ROOT / "README.md").read_text(encoding="utf-8"))
    assert [code for command, _, code in commands if command.startswith("agent-action-capsule verify")] == [0, 1]

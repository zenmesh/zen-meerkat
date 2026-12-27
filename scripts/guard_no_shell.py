# Copyright 2026 Zen Mesh
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""guard_no_shell.py — this repository carries no shell scripts, without
exception.

Python is the scripting surface for everything a contributor or an AI
writes here: fail-closed by construction, unit-testable, stdlib-only
where it touches verification, and consistent across platforms. A
shell script that lands anywhere in the tree refuses the build — the
release verifier, the doc guards, and every future helper are Python.

Exit 0 when no .sh file is tracked; exit 1 with the offending list.
There is no exemption marker: the rule is absolute.
"""

import subprocess
import sys


def tracked_shell_scripts() -> list[str]:
    out = subprocess.run(
        ["git", "ls-files", "*.sh"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return [line.strip() for line in out.splitlines() if line.strip()]


def main() -> int:
    offenders = tracked_shell_scripts()
    if not offenders:
        print("GUARD PASS: no .sh file in the repository (Python is the scripting surface)")
        return 0
    print("GUARD REFUSED: shell scripts are not part of this repository's surface.")
    print("  Everything scripted here is Python (fail-closed, testable, stdlib).")
    for path in offenders:
        print(f"  - {path}")
    print("  Move the logic to Python — scripts/verify_release.py is the pattern.")
    return 1


if __name__ == "__main__":
    sys.exit(main())

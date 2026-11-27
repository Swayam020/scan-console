"""L98 as code (pen, 27 Nov): every shipped JS module parses. ui-3's reports.js once held a duplicate `const` that passed the
whole suite, because the static pins read JS as text and never parse it; the browser threw a SyntaxError on load. Here each .js
under app/static/ and app/static_analyst/ is copied to a temp dir as .mjs (so import/export parse as a module) and run through
`node --check` (parse only: nothing runs, no import is followed). node: the one on PATH, else Playwright's bundled driver node
(the UI render tools on the VM). No node: skipped with the reason, so a machine without one stays green."""
import os
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

APP = Path(__file__).resolve().parent.parent / "app"
ROOTS = (APP / "static", APP / "static_analyst")
TOOLS = Path("/data/agentic/ui-rework-tools")
PLAYWRIGHT_NODE = TOOLS / ".venv" / "lib" / "python3.13" / "site-packages" / "playwright" / "driver" / "node"
WORKERS = 8
TIMEOUT = 30          # s for one file's check


def _node() -> tuple[str, dict] | None:
    """(node path, env) for the first node that answers --version: PATH first, then Playwright's (it needs the tools' libs)."""
    tries = []
    if shutil.which("node"):
        tries.append((shutil.which("node"), dict(os.environ)))
    if PLAYWRIGHT_NODE.is_file():
        env = dict(os.environ)
        env["LD_LIBRARY_PATH"] = ":".join(p for p in (str(TOOLS / "lib"), env.get("LD_LIBRARY_PATH", "")) if p)
        tries.append((str(PLAYWRIGHT_NODE), env))
    for path, env in tries:
        try:
            if subprocess.run([path, "--version"], env=env, capture_output=True, timeout=TIMEOUT).returncode == 0:
                return path, env
        except (OSError, subprocess.SubprocessError):
            continue
    return None


NODE = _node()
needs_node = pytest.mark.skipif(NODE is None, reason="no node found (not on PATH, no Playwright driver node at "
                                                     f"{PLAYWRIGHT_NODE}): the JS parse check needs one")


def _modules() -> list[Path]:
    return sorted(p for root in ROOTS for p in root.rglob("*.js"))


def _check(src: Path, tmp: Path, i: int) -> tuple[Path, int, str]:
    """`node --check` on a copy of src named .mjs; (src, returncode, the error text)."""
    copy = tmp / f"{i:04d}-{src.stem}.mjs"
    shutil.copyfile(src, copy)
    path, env = NODE
    r = subprocess.run([path, "--check", str(copy)], env=env, capture_output=True, text=True, timeout=TIMEOUT)
    return src, r.returncode, (r.stderr or r.stdout).strip()


def _check_all(files: list[Path], tmp: Path) -> list[tuple[Path, int, str]]:
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        return list(pool.map(lambda a: _check(a[1], tmp, a[0]), enumerate(files)))


def test_l98_the_module_list_is_the_shipped_js():
    files = _modules()
    names = {p.relative_to(APP).as_posix() for p in files}
    # the glob reaches both bundles and the pages (a moved root would leave the parse test checking nothing)
    for must in ("static/ui/frame.js", "static/ui/pages/unconfirmed.js", "static/ui/pages/where.js",
                 "static_analyst/scan/stopslot.js", "static_analyst/pipeline/main.js"):
        assert must in names, must
    assert len(files) >= 30


@needs_node
def test_l98_every_shipped_js_module_parses(tmp_path):
    bad = [f"{src.relative_to(APP)}: {err.splitlines()[-1] if err else f'rc {rc}'}"
           for src, rc, err in _check_all(_modules(), tmp_path) if rc != 0]
    assert not bad, "JS modules that do not parse (a browser load would throw):\n" + "\n".join(bad)


@needs_node
def test_l98_the_check_catches_a_duplicate_const_and_passes_a_good_module(tmp_path):
    # control: the check must fail on the reports.js shape (a duplicate const in one scope) and pass a plain ESM module
    (tmp_path / "src").mkdir()
    dup = tmp_path / "src" / "dup.js"
    dup.write_text("export function render() {\n  const hn = 1;\n  const hn = 2;\n  return hn;\n}\n")
    good = tmp_path / "src" / "good.js"
    good.write_text("import { x } from '/static/ui/none.js';\nexport const y = () => x;\n")   # imports are not followed
    (tmp_path / "out").mkdir()
    results = {src.name: (rc, err) for src, rc, err in _check_all([dup, good], tmp_path / "out")}
    assert results["dup.js"][0] != 0 and "SyntaxError" in results["dup.js"][1]
    assert results["good.js"][0] == 0, results["good.js"][1]

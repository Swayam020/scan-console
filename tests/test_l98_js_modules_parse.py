"""L98 as code (pen, 27 Nov): every shipped JS module parses. ui-3's reports.js once held a duplicate `const` that passed the
whole suite, because the static pins read JS as text and never parse it; the browser threw a SyntaxError on load. Here each .js
under app/static/ and app/static_analyst/ is copied to a temp dir as .mjs (so import/export parse as a module) and run through
`node --check` (parse only: nothing runs, no import is followed). node: the one on PATH, else Playwright's bundled driver node
(the UI render tools on the VM). No node file at all: skipped with the reason, so a machine without one stays green. A node file
that is there but does not answer --version fails the tests with its stderr, never a skip (L98 b, fix-reader on 7a303508)."""
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT

APP = Path(__file__).resolve().parent.parent / "app"
ROOTS = (APP / "static", APP / "static_analyst")
TOOLS = Path("/data/agentic/ui-rework-tools")
PLAYWRIGHT_NODE = TOOLS / ".venv" / "lib" / "python3.13" / "site-packages" / "playwright" / "driver" / "node"
WORKERS = 8


def _node() -> tuple[tuple[str, dict] | None, str | None]:
    """((node path, env), None) for the first node that answers --version: PATH first, then Playwright's (it needs the tools'
    libs); (None, None) when no node file exists; (None, why) when one exists but none answers (its stderr, for the failure)."""
    tries = []
    if shutil.which("node"):
        tries.append((shutil.which("node"), dict(os.environ)))
    if PLAYWRIGHT_NODE.is_file():
        env = dict(os.environ)
        env["LD_LIBRARY_PATH"] = ":".join(p for p in (str(TOOLS / "lib"), env.get("LD_LIBRARY_PATH", "")) if p)
        tries.append((str(PLAYWRIGHT_NODE), env))
    why = []
    for path, env in tries:
        try:
            r = subprocess.run([path, "--version"], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
        except (OSError, subprocess.SubprocessError) as exc:
            why.append(f"{path}: {exc!r}")
            continue
        if r.returncode == 0:
            return (path, env), None
        why.append(f"{path} --version: rc {r.returncode}: {(r.stderr or r.stdout).strip()}")
    return None, ("\n".join(why) or None)


NODE, NODE_BROKEN = _node()
needs_node = pytest.mark.skipif(NODE is None and NODE_BROKEN is None,
                                reason=f"no node found (not on PATH, no Playwright driver node at {PLAYWRIGHT_NODE}): "
                                       "the JS parse check needs one")


def _node_ok():
    """a node file that is there but does not run is a failure, never a skip"""
    if NODE is None:
        pytest.fail(f"a node was found but does not run, so no JS module was checked:\n{NODE_BROKEN}")


def _modules() -> list[Path]:
    return sorted(p for root in ROOTS for p in root.rglob("*.js"))


def _check(src: Path, tmp: Path, i: int) -> tuple[Path, int, str]:
    """`node --check` on a copy of src named .mjs; (src, returncode, the error text)."""
    copy = tmp / f"{i:04d}-{src.stem}.mjs"
    shutil.copyfile(src, copy)
    path, env = NODE
    r = subprocess.run([path, "--check", str(copy)], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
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


def test_l98_a_node_that_does_not_run_fails_and_only_no_node_skips(tmp_path, monkeypatch):
    # L98 b: a broken node (a file there that cannot run) is a failure with its stderr; only no node file at all is a skip
    broken = tmp_path / "node"
    broken.write_text("#!/bin/sh\necho 'node: cannot load libnode' >&2\nexit 127\n")
    broken.chmod(0o755)
    monkeypatch.setattr(shutil, "which", lambda name: None)
    monkeypatch.setattr(sys.modules[__name__], "PLAYWRIGHT_NODE", broken)
    node, why = _node()
    assert node is None and why and "cannot load libnode" in why and "rc 127" in why
    monkeypatch.setattr(sys.modules[__name__], "NODE", None)
    monkeypatch.setattr(sys.modules[__name__], "NODE_BROKEN", why)
    with pytest.raises(pytest.fail.Exception, match="does not run"):
        _node_ok()
    monkeypatch.setattr(sys.modules[__name__], "PLAYWRIGHT_NODE", tmp_path / "missing")
    assert _node() == (None, None)                                   # nothing there: the skip case


@needs_node
def test_l98_every_shipped_js_module_parses(tmp_path):
    _node_ok()
    # the whole stderr (file:line, the source line, the caret and the SyntaxError), not its last line (node's version)
    bad = [f"{src.relative_to(APP)}:\n{err or f'rc {rc}'}" for src, rc, err in _check_all(_modules(), tmp_path) if rc != 0]
    assert not bad, "JS modules that do not parse (a browser load would throw):\n" + "\n".join(bad)


@needs_node
def test_l98_the_check_catches_a_duplicate_const_and_passes_a_good_module(tmp_path):
    # control: the check must fail on the reports.js shape (a duplicate const in one scope) and pass a plain ESM module
    _node_ok()
    (tmp_path / "src").mkdir()
    dup = tmp_path / "src" / "dup.js"
    dup.write_text("export function render() {\n  const hn = 1;\n  const hn = 2;\n  return hn;\n}\n")
    good = tmp_path / "src" / "good.js"
    good.write_text("import { x } from '/static/ui/none.js';\nexport const y = () => x;\n")   # imports are not followed
    (tmp_path / "out").mkdir()
    results = {src.name: (rc, err) for src, rc, err in _check_all([dup, good], tmp_path / "out")}
    assert results["dup.js"][0] != 0 and "SyntaxError: Identifier 'hn' has already been declared" in results["dup.js"][1]
    assert results["good.js"][0] == 0, results["good.js"][1]

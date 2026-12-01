"""NEXT 319 fix round (review 9f8e272a SHOULD-1, pen 1 Dec): pages/map.js declared its search as a local `words`, which hid the
`words` it imports from unconfirmed.js, so the Map's heldWhy and its not-checked tags passed the search text's `.why` (undefined):
a held Stop's reason never reached the Map (since 76627d30). The search is `hay` now. Pins: the Map's real heldWhy line, run in
node inside map.js's real local declarations, returns unconfirmed's why; and no UI module declares again a name it imports."""
import json
import re
import subprocess
from pathlib import Path

import pytest

from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"


def _imported(src: str) -> set[str]:
    names = set()
    for m in re.finditer(r"^import\s*\{([^}]*)\}\s*from", src, re.M):
        names |= {p.split(" as ")[-1].strip() for p in m.group(1).split(",") if p.strip()}
    for m in re.finditer(r"^import\s+(\w+)\s+from|^import\s*\*\s*as\s+(\w+)", src, re.M):
        names.add(m.group(1) or m.group(2))
    return names


def test_no_ui_module_declares_again_a_name_it_imports():
    hits = []
    for p in sorted(UI.rglob("*.js")):
        src = p.read_text()
        for n in _imported(src):
            for d in re.finditer(rf"\b(?:const|let|var|function|class)\s+{re.escape(n)}\b", src):
                hits.append(f"{p.relative_to(UI).as_posix()}:{src[:d.start()].count(chr(10)) + 1} {n}")
    assert not hits, hits


@needs_node
def test_the_maps_held_why_is_unconfirmeds_why():
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    js = (UI / "pages" / "map.js").read_text()
    imports = "\n".join(x.replace("'./", f"'{(UI / 'pages').as_uri()}/").replace("'../", f"'{UI.as_uri()}/")
                        for x in js.splitlines() if x.startswith("import ") and "unconfirmed.js" in x)
    # every local arrow declared in mount() at the search's indent (the search among them), then the Map's own two held-why reads
    code = lambda x: x.split(" // ")[0]                                                       # noqa: E731
    whole = lambda x: all(code(x).count(a) == code(x).count(b) for a, b in ("()", "[]", "{}"))  # noqa: E731
    local = "\n".join(code(x) for x in js.splitlines() if re.match(r"  const \w+ = \(\w*\) =>", x) and whole(x))
    assert re.search(r"const (words|hay) = \(v\) =>", local), "the search line is not among the declarations run"
    held = re.search(r"heldWhy: (\(\) => [^,]+),", js).group(1)
    tag = re.search(r"M\.notCheckedWord\(v, s, ([^)]*\)\?\.why)\)", js).group(1)
    path, env = NODE
    src = f"""globalThis.document = {{ querySelector: () => null, querySelectorAll: () => [] }};
{imports}
const U = await import({json.dumps((UI / "pages" / "unconfirmed.js").as_uri())});
const M = await import({json.dumps((UI / "model.js").as_uri())});
const ctx = {{ stopFailed: () => true, stopping: () => false, slotRead: () => true }};
function mount() {{
{local}
  return {{ held: ({held})() ?? null, tag: ({tag}) ?? null }}; }}
console.log(JSON.stringify({{ ...mount(), want: U.words(ctx)?.why ?? null }}));"""
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["want"] and out["held"] == out["want"] and out["tag"] == out["want"], out

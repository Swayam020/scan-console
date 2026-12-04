"""NEXT 319 fix round (review 9f8e272a SHOULD-1, pen 1 Dec): pages/map.js declared its search as a local `words`, which hid the
`words` it imports from unconfirmed.js, so the Map's heldWhy and its not-checked tags passed the search text's `.why` (undefined):
a held Stop's reason never reached the Map (since 76627d30). The search is `hay` now. Pins: the Map's real heldWhy line, run in
node inside map.js's real local declarations, returns unconfirmed's why; and no UI module declares again a name it imports."""
import json
import re
import subprocess
from pathlib import Path

import pytest

from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node

UI = Path(__file__).resolve().parents[1] / "app" / "static" / "ui"


ID = r"[\w$]+"


def _imported(src: str) -> set[str]:
    """Every name the module's import statements bind: default, {named, x as y}, * as ns, and `import x, {y}` / `import x, * as y`
    (NEXT 323 B); a name may hold `$`; a statement may span lines."""
    names = set()
    for m in re.finditer(r"^import\s+([^'\"]*?)\s*from\s*['\"]", src, re.M):
        clause = m.group(1)
        for braces in re.findall(r"\{([^}]*)\}", clause):
            names |= {p.split(" as ")[-1].strip() for p in braces.split(",") if p.strip()}
        rest = re.sub(r"\{[^}]*\}", "", clause)
        for part in rest.split(","):
            part = part.strip()
            if part:
                names.add(part.split(" as ")[-1].replace("*", "").strip() if "*" in part else part)
    return {n for n in names if re.fullmatch(ID, n)}


def _param_names(plist: str) -> set[str]:
    out = set()
    for seg in plist.split(","):
        seg = seg.split("=")[0].replace("...", "").strip(" {}[]\n")
        if ":" in seg:
            seg = seg.split(":")[-1].strip(" {}[]")
        if re.fullmatch(ID, seg):
            out.add(seg)
    return out


def _declared(src: str) -> list[tuple[int, str]]:
    """(offset, name) of every local binding: const/let/var/function/class, destructuring (`const { a, b: c } =`, `const [d] =`),
    function and arrow parameters, a catch parameter (NEXT 323 A)."""
    found = []
    for m in re.finditer(rf"(?<![\w$])(?:const|let|var|function\*?|class)\s+({ID})", src):
        found.append((m.start(1), m.group(1)))
    for m in re.finditer(r"(?<![\w$])(?:const|let|var)\s*[{\[]([^=;]*?)[}\]]\s*=", src):
        found += [(m.start(1), n) for n in _param_names(m.group(1))]
    for m in re.finditer(r"(?<![\w$])function\*?\s*[\w$]*\s*\(([^)]*)\)|(?<![\w$])catch\s*\(([^)]*)\)", src):
        g = 1 if m.group(1) is not None else 2
        found += [(m.start(g), n) for n in _param_names(m.group(g))]
    for m in re.finditer(r"\(([^()]*)\)\s*=>", src):
        found += [(m.start(1), n) for n in _param_names(m.group(1))]
    for m in re.finditer(rf"(?<![\w$.)])({ID})\s*=>", src):
        found.append((m.start(1), m.group(1)))
    return found


# a parameter that hides an import but never reads it: reviewed harmless (NEXT 323 A), pinned by file and line text
HARMLESS = {("pages/history.js", "words", "const big = (n, words, hl) =>"), ("pages/history.js", "words", "const dashBig = (words) =>")}


def _shadows(rel: str, src: str) -> list[str]:
    hits = []
    imported = _imported(src)
    for off, n in _declared(src):
        if n in imported:
            line = src[:off].count("\n") + 1
            text = src.splitlines()[line - 1].strip()
            if not any(rel == f and n == w and text.startswith(t) for f, w, t in HARMLESS):
                hits.append(f"{rel}:{line} {n}")
    return hits


def test_no_ui_module_declares_again_a_name_it_imports():
    hits = []
    for p in sorted(UI.rglob("*.js")):
        hits += _shadows(p.relative_to(UI).as_posix(), p.read_text())
    assert not hits, hits


def test_the_pin_sees_what_the_old_one_missed():
    """NEXT 323 A + B: parameters and destructuring hide an import; `import x, {y}` and `$` names are read."""
    assert _imported("import a, { b, c as d } from './m.js';\nimport $x, * as ns from './n.js';\nimport {\n  e,\n} from './o.js';") == \
        {"a", "b", "d", "$x", "ns", "e"}
    imp = "import { words, $ } from './u.js';\n"
    for body in ("const f = (words) => 1;", "const f = (n, words = 2) => 1;", "function g(a, words) {}", "const { words } = o;",
                 "const { x: words } = o;", "const [a, words] = o;", "const f = words => 1;", "try {} catch (words) {}",
                 "const $ = 1;", "const f = ($) => 1;"):
        assert _shadows("t.js", imp + body), body
    assert _shadows("t.js", "import q, { words } from './u.js';\nconst words2 = 1; let words = 1;")
    assert not _shadows("t.js", imp + "const f = (n) => words(n); const { a } = o;")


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
    r = subprocess.run([path, "--input-type=module", "-e", src], env=env, capture_output=True, text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out["want"] and out["held"] == out["want"] and out["tag"] == out["want"], out


def test_the_maps_not_checked_tag_escapes_its_words():
    """NEXT 323 C: the tag's words (a held Stop's why, a device's reason) reach the card's HTML through esc(), as devices.js and changes.js do."""
    js = (UI / "pages" / "map.js").read_text()
    assert js.count("M.notCheckedWord(") == 1
    assert ": esc(M.notCheckedWord(v, s, words(ctx)?.why))}" in js

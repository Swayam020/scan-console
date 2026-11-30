"""NEXT 239 (pen 30 Nov): tests/render_kit.py's main() left its tempfile.mkdtemp root (/data/tmp/p3-render-kit-*) behind at
every stop; 450+ piled up. The kit now removes its own root at a normal stop (the finally after kit.close()) and at interpreter
exit (atexit, for a SystemExit raised before the finally), and only a `p3-render-kit-*` folder directly inside the temp dir,
never a symlink. `--keep-root` keeps it (for reading requests.log afterwards). Old roots are not swept in code (the pen does
that by hand). Fakes only: uvicorn's server is a stub whose serve() raises KeyboardInterrupt, as a Ctrl-C/SIGINT stop does."""
import atexit
import tempfile

import pytest


@pytest.fixture
def kit(tmp_path, monkeypatch):
    import render_kit
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    monkeypatch.setenv("SCAN_RUNS_DIR", str(tmp_path / "unused-runs"))      # main() sets both: restored at teardown
    monkeypatch.setenv("SCAN_SITES_DIR", str(tmp_path / "unused-sites"))
    served = []

    class StubServer:
        def __init__(self, config):
            served.append(config.port)

        async def serve(self):
            raise KeyboardInterrupt                                         # the kit's normal stop (kit-stop.sh sends SIGINT)

    monkeypatch.setattr(render_kit.uvicorn, "Server", StubServer)
    import conftest                                                         # review 3314cbbc NIT: the suite's guard is already
    guards = []                                                             # in force; main() would stack one more, never undone:
    monkeypatch.setattr(conftest, "_fakes_only_install", guards.append)     # recorded, so the call itself stays pinned
    monkeypatch.setattr(render_kit, "guards", guards, raising=False)
    registered = []
    monkeypatch.setattr(atexit, "register", lambda fn, *a, **k: registered.append((fn, a)))
    return render_kit, tmp_path, served, registered


def _roots(tmp_path):
    return sorted(p for p in tmp_path.iterdir() if p.name.startswith("p3-render-kit-"))


def test_a_normal_stop_removes_the_kits_root(kit, capsys):
    render_kit, tmp_path, served, registered = kit
    assert render_kit.main(["--port", "18790", "--fixture", "none"]) == 0
    assert served == [18790]
    assert _roots(tmp_path) == [], "the kit's root outlived its stop"
    out = capsys.readouterr().out
    assert "render kit: root " in out and "removed" in out
    assert len(registered) == 1 and registered[0][0] is render_kit.remove_root   # the exit path is registered too
    assert len(render_kit.guards) == 1          # re-review 11ed6a05 NIT-1: main() still installs the fakes-only guard, once


def test_keep_root_keeps_it(kit):
    render_kit, tmp_path, served, registered = kit
    assert render_kit.main(["--port", "18790", "--fixture", "none", "--keep-root"]) == 0
    (root,) = _roots(tmp_path)
    assert (root / "requests.log").is_file()
    assert registered == []


def test_the_atexit_path_removes_the_root_after_an_early_exit(kit, monkeypatch):
    """A boot-check exit (SystemExit 2) still leaves no root: the finally runs; the registered atexit call is idempotent."""
    render_kit, tmp_path, served, registered = kit
    monkeypatch.setattr(render_kit, "check_fakes", lambda *a: (_ for _ in ()).throw(SystemExit(2)))
    with pytest.raises(SystemExit):
        render_kit.main(["--port", "18790", "--fixture", "none"])
    assert _roots(tmp_path) == []
    fn, args = registered[0]
    fn(*args)                                                               # at exit: already gone, no error
    assert _roots(tmp_path) == []


def test_remove_root_touches_only_a_kit_root_in_the_temp_dir(tmp_path, monkeypatch):
    import render_kit
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path))
    other = tmp_path / "not-a-kit"
    other.mkdir()
    nested = tmp_path / "x" / "p3-render-kit-abc"
    nested.mkdir(parents=True)
    target = tmp_path / "keepme"
    target.mkdir()
    link = tmp_path / "p3-render-kit-link"
    link.symlink_to(target)
    for p in (other, nested, link):
        assert render_kit.remove_root(p) is False
    assert other.is_dir() and nested.is_dir() and link.is_symlink() and target.is_dir()
    own = tmp_path / "p3-render-kit-own"
    (own / "runs").mkdir(parents=True)
    assert render_kit.remove_root(own) is True and not own.exists()
    assert render_kit.remove_root(own) is False                             # gone already: nothing to do

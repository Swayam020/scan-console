"""Whole-branch review pins (NEXT 66 n1-n4, [R:S2] one read): each kills a mutant the per-task tests
let through (own-address exclusion, probing the allow's own ends, the doctor's no-authority row, one
address on two links, a second scope read)."""
from scanengine import authority, cli, scopeprop
from test_authorisation import texts
from test_cli import SITE, said, stub_pipeline
from test_run_free_mode import A, acked, free_args, no_run, on_host, on_link, tmp_path_of  # noqa: F401


def test_n1_own_address_only_allow_refused(acked, monkeypatch, capsys):
    """scope.allow narrowed to this machine's own /32: no probe end exists and the gate passes, so the
    run itself must refuse (no in-scope address once its own address is excluded), no run folder."""
    monkeypatch.setattr(cli, "local_ips", lambda: {"192.0.2.10"})
    (acked.dir / "scope.allow").write_text("192.0.2.10/32\n")
    asked = on_host(monkeypatch, texts(**A))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "no in-scope addresses in that range" in capsys.readouterr().err
    assert seen == {} and asked == [] and no_run(tmp_path_of(acked))


def test_n2_narrowed_allow_probes_every_address_of_the_narrowed_allow(acked, monkeypatch):
    """NEXT 66b r1: every address of the narrowed allow (not the wider scope it sits in), its own
    network and broadcast addresses included: when the allow is narrower than the link, .0 and .63
    are ordinary hosts on the /24 (the link's edges are .0/.255, and .0 is the one skipped here);
    never this machine's own .10."""
    (acked.dir / "scope.allow").write_text("192.0.2.0/26\n")
    asked = on_host(monkeypatch, texts(**A))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 0 and seen
    assert asked == [f"192.0.2.{i}" for i in range(1, 64) if i != 10]


def test_n3_doctor_row_when_no_authority_and_no_reason(acked, monkeypatch, capsys):
    monkeypatch.setattr(authority, "free_authority", lambda *a, **k: (None, []))
    capsys.readouterr()
    assert cli.main(["doctor", "--site", SITE]) == 1
    out = capsys.readouterr()
    (row,) = said(out.out, "authorisation")
    assert row.startswith("[MISS]") and "not judged" in row and "Traceback" not in out.err


def _same_address_twice(first, second):
    a1 = f"2: {first}    inet 192.0.2.10/24 brd 192.0.2.255 scope global {first}\\       valid_lft forever\n"
    a2 = f"3: {second}    inet 192.0.2.10/24 brd 192.0.2.255 scope global {second}\\       valid_lft forever\n"
    _, route, neigh = texts(**A)
    return a1 + a2, route, neigh


def test_n4_one_address_on_two_links_routed_on_the_second_refused_twice(acked, monkeypatch, capsys):
    on_host(monkeypatch, _same_address_twice("eth0", "wlan0"), route=lambda ip: on_link(ip, dev="wlan0"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2 and seen == {}
    err = capsys.readouterr().err
    assert "twice (eth0, wlan0): disconnect one" in err and "narrow scope.allow" not in err


def test_n4_one_address_on_two_links_routed_on_the_first_refused_twice(acked, monkeypatch, capsys):
    on_host(monkeypatch, _same_address_twice("eth0", "wlan0"))
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2 and seen == {}
    assert "twice (eth0, wlan0): disconnect one" in capsys.readouterr().err


def test_n4_one_address_on_two_links_noted_by_propose():
    notes = scopeprop.propose(*_same_address_twice("eth0", "wlan0")).notes
    assert scopeprop.TWICE.format(net="192.0.2.0/24", ifaces="eth0, wlan0") in notes


def test_the_check_judges_the_runs_own_read_not_a_second_one(acked, monkeypatch, capsys):
    """[R:S2] The run's Scope lacks an acknowledged deny line (widened); the file is put back only after
    cmd_run read it. A check that re-read the files would pass while the guard held the widened Scope.
    One read: refused."""
    deny = acked.dir / "scope.deny"
    full = deny.read_text()
    deny.write_text("".join(l for l in full.splitlines(keepends=True) if "192.0.2.250" not in l))

    def restore():                       # cmd_run asks this right after its one site.scope()
        deny.write_text(full)
        return set()
    monkeypatch.setattr(cli, "local_ips", restore)
    seen = stub_pipeline(monkeypatch)
    assert cli.main(free_args()) == 2
    assert "192.0.2.250/32 was in scope.deny" in capsys.readouterr().err
    assert seen == {}

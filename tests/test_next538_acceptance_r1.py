"""NEXT 538 r1 acceptance (reviewer-written: safety review 0fc10bf5 MF1; the builder adds this file byte-identical as
tests/test_next538_acceptance_r1.py and never edits it). A prompt engine in the real pipeline's shape after a Stop
(vulns and analyse start and end inside stop_grace) with an on-time stop thread shows only `signalled`, never
`finishing_report`, and is never killed. Kills mutant M1 (the stop_grace clause dropped from the finishing check)."""
from app import manager as manager_module  # noqa: F401
from test_manager_stop_own import KINDS, Own, killpgs, qs, record_phases, runs_root, sent  # noqa: F401
from test_manager import harness  # noqa: F401


@KINDS
def test_a_prompt_engine_whose_post_scan_started_shows_only_signalled(kind, qs, runs_root, sent, monkeypatch):
    o = Own(qs, kind, stop_grace=5)
    seen = record_phases(o.m, monkeypatch)
    run = o.start({"FAKE_POST_STAGE": "vulns:0,analyse:0"})
    seen.clear()
    assert o.m.stop_own(run.run_id) == "stopped"
    assert seen == ["signalled"]
    assert killpgs(sent) == []
    o.finished()

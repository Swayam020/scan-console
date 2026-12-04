"""NEXT 275 in node, from the shipped feed.js and model.js (spec SPEC-4315224d-APPROVED.md): RED 8's client half (the record clears
a mid-scan hint), RED 11 (a live run walked stage by stage), RED 15 (the Python class word is the district node gives the same
device) and §6 "Likely other (n)" (REDs 25-28, Swayam 30 Nov "go with A"), with the landed districtsOf (feat/ui-tonight 3e1823e6,
verbatim below) as the reference for every case §6 must leave byte-identical. RFC 5737 addresses only."""
import json
import subprocess

import pytest

from scanengine import likely_roles, rules
from node_timeout import NODE_TIMEOUT
from test_l98_js_modules_parse import NODE, NODE_BROKEN, needs_node
from test_next275_gradual_roles import (CONFIG, NO_SMB, OUI, dev, oui, plant, snap, upto)  # noqa: F401 (oui: autouse)
from test_safety_next201_history_rereads_on_stop_node import UI
from helpers import make_scope
from scanengine.analyse import analyse

# model.js districtsOf as landed (feat/ui-tonight 3e1823e6), renamed: the byte-identical reference of REDs 28 and 26's collapse;
# NEXT 299 C (pen 1 Dec): a guessed group's name is model.guessShort's plain name, "(a guess)" in its label, guess: true
LANDED = r"""
function landedDistrictsOf(meta, state) {
  const nets = networksOf(meta, state), known = new Set(CLASSES.map((c) => c.id));
  const split = (n) => {
    const groups = CLASSES.map((c) => ({ c, devices: n.devices.filter((v) => (known.has(classOf(v)) ? classOf(v) : 'unknown') === c.id) })).filter((g) => g.devices.length);
    const out = [];
    for (const { c, devices } of groups) {
      if (c.id === 'unknown') {
        const by = new Map(); for (const v of devices) { const k = v.role_likely?.label || ''; if (!by.has(k)) by.set(k, []); by.get(k).push(v); }
        for (const [k, ds] of [...by].filter(([k]) => k).sort((a, b) => b[1].length - a[1].length || a[0].localeCompare(b[0]))) {
          const nm = guessShort(k);
          out.push({ id: `${n.id}|likely|${k}`, cidr: n.cidr, name: nm, label: `${nm} (a guess), ${n.label}`, cls: 'unknown', likely: k, guess: true, net: n.id, devices: ds });
        }
        if (by.has('')) out.push({ id: `${n.id}|unknown`, cidr: n.cidr, name: c.label, label: `${c.label}, ${n.label}`, cls: c.id, net: n.id, devices: by.get('') });
      } else out.push({ id: `${n.id}|${c.id}`, cidr: n.cidr, name: c.label, label: `${c.label}, ${n.label}`, cls: c.id, net: n.id, devices });
    }
    return out;
  };
  const whole = (n) => ({ id: n.id, cidr: n.cidr, name: n.cidr ? 'Network' : n.label, label: n.label, cls: null, net: n.id, devices: n.devices });
  const parts = nets.map((n) => (n.cidr ? split(n) : [whole(n)]));
  return parts.flat().length <= MAX_DISTRICTS ? parts.flat() : nets.map(whole);
}
"""

DISTRICTS = r"""
const [, , root, inPath] = process.argv;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const { readFileSync } = await import('node:fs');
const M = await import(root + '/model.js');
const { networksOf, classOf, CLASSES, MAX_DISTRICTS, guessShort } = M;
@@LANDED@@
const cases = JSON.parse(readFileSync(inPath, 'utf8'));
const show = (ds) => ds.map((d) => ({ ...d, devices: d.devices.map((v) => v.ip) }));
console.log(JSON.stringify(cases.map(({ meta, state }) => {
  const st = { ...state, devices: new Map(state.devices.map((v) => [v.ip, v])) };
  return { now: show(M.districtsOf(meta, st)), landed: show(landedDistrictsOf(meta, st)) };
})));
""".replace("@@LANDED@@", LANDED)

FEED = r"""
const [, , root, inPath] = process.argv;
globalThis.document = { querySelector: () => null, querySelectorAll: () => [] };
const { readFileSync } = await import('node:fs');
const { createFeed } = await import(root + '/feed.js');
const M = await import(root + '/model.js');
const { networksOf, classOf, CLASSES, MAX_DISTRICTS, guessShort } = M;
@@LANDED@@
const cases = JSON.parse(readFileSync(inPath, 'utf8'));
console.log(JSON.stringify(cases.map(({ meta, snapshot }) => {
  const f = createFeed({ snapshot });
  const devs = Object.fromEntries([...f.state.devices.values()].map((v) => [v.id, {
    role: v.role, label: M.roleLabel(v), likely: v.role_likely, prov: v.role_provisional, cls: classOf(v),
    one: (CLASSES.find((c) => c.id === classOf(v)) || {}).one ?? null, guess: v.role_likely ? M.guessWords(v.role_likely) : null }]));
  const names = (ds) => ds.map((d) => [d.name, d.devices.map((v) => v.id)]);
  return { devs, ds: names(M.districtsOf(meta, f.state)), landed: names(landedDistrictsOf(meta, f.state)) };
})));
""".replace("@@LANDED@@", LANDED)


def _node(tmp_path, script, cases):
    if NODE is None:
        pytest.fail(f"a node was found but does not run:\n{NODE_BROKEN}")
    (tmp_path / "h.mjs").write_text(script)
    (tmp_path / "in.json").write_text(json.dumps(cases))
    path, env = NODE
    r = subprocess.run([path, str(tmp_path / "h.mjs"), UI.as_uri(), str(tmp_path / "in.json")], env=env, capture_output=True,
                       text=True, timeout=NODE_TIMEOUT)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


# == §6 "Likely other (n)" ==========================================================================================================

MID = {"shape": "analyst", "phase": {"live": True}, "stages": [{"name": "analyse", "state": "queued"}]}


def v(ip, cls="unknown", likely=None, **kw):
    out = {"ip": ip, "asset_class": cls, "role": "unknown", **kw}
    if likely:
        out["role_likely"] = {"label": likely}
    return out


def one_net(groups, unguessed=3, base="192.0.2", start=1):
    """Devices of one network: each (label, count) group, then `unguessed` with no label."""
    out, i = [], start
    for label, n in groups:
        for _ in range(n):
            out.append(v(f"{base}.{i}", likely=label))
            i += 1
    for _ in range(unguessed):
        out.append(v(f"{base}.{i}"))
        i += 1
    return out


def case(devices, allow=("192.0.2.0/24",), **state):
    return {"meta": {"scope": {"allow": list(allow)}}, "state": {**MID, **state, "devices": devices}}


TWENTY = [(f"Group {chr(65 + k)}", 20 - k) for k in range(20)]                    # counts 20..1, labels Group A..Group T


@needs_node
def test_red25_one_network_keeps_the_14_biggest_then_likely_other_then_not_identified(tmp_path):
    devices = one_net(TWENTY)
    out = _node(tmp_path, DISTRICTS, [case(devices)])[0]["now"]
    assert len(out) == 16
    assert [d["name"] for d in out[:14]] == [f"Group {chr(65 + k)}" for k in range(14)]
    other, rest = out[14], out[15]
    assert other == {"id": "192.0.2.0/24|likely|*other", "cidr": "192.0.2.0/24", "name": "Other types (21)",
                     "label": "Other types (21) (a guess), Network 192.0.2.0/24", "cls": "unknown", "likely": None, "guess": True, "net": "192.0.2.0/24",
                     "devices": [d["ip"] for d in devices if d.get("role_likely", {}).get("label") in
                                 {f"Group {chr(65 + k)}" for k in range(14, 20)}]}
    assert rest["name"] == "Not identified yet" and len(rest["devices"]) == 3
    ips = [ip for d in out for ip in d["devices"]]
    assert sorted(ips) == sorted(d["ip"] for d in devices) and len(ips) == len(set(ips))
    assert all(d["net"] == "192.0.2.0/24" and d["cidr"] == "192.0.2.0/24" and d["label"].endswith("Network 192.0.2.0/24")
               for d in out)
    assert "folded" not in other


@needs_node
def test_red26_two_networks_rank_globally_and_only_the_network_that_loses_groups_folds(tmp_path):
    a = one_net([(f"A{k}", 50 - k) for k in range(5)], unguessed=0)                                  # all in the global top K0
    b = one_net([(f"B{k:02d}", 14 - k) for k in range(14)], unguessed=0, base="198.51.100")
    out = _node(tmp_path, DISTRICTS, [case(a + b, allow=("192.0.2.0/24", "198.51.100.0/24"))])[0]["now"]
    assert len(out) == 16
    likely = [d for d in out if d["likely"]]
    assert len(likely) == 15                                                         # K = K0 + 1 = 15 (naive: 16 - 2 networks = 14)
    assert [d["name"] for d in out if d["net"] == "192.0.2.0/24"] == [f"A{k}" for k in range(5)]   # no "other" on A
    on_b = [d["name"] for d in out if d["net"] == "198.51.100.0/24"]
    assert on_b == [f"B{k:02d}" for k in range(10)] + ["Other types (10)"]


@needs_node
def test_red26_so_many_networks_that_no_group_can_stay_is_the_landed_collapse(tmp_path):
    allow = [f"198.51.100.{16 * k}/28" for k in range(15)]
    devices = []
    for k in range(15):
        devices += [v(f"198.51.100.{16 * k + 1}", "server"), v(f"198.51.100.{16 * k + 2}", likely="X"),
                    v(f"198.51.100.{16 * k + 3}", likely="Y")]
    got = _node(tmp_path, DISTRICTS, [case(devices, allow=allow)])[0]
    assert got["now"] == got["landed"] and all(d["name"] == "Network" for d in got["now"])


@needs_node
def test_red27_the_count_and_the_ties_break_by_label_then_network_order(tmp_path):
    groups = [(f"Tie {chr(90 - k)}", 2) for k in range(16)]                          # sixteen groups of 2: label order decides
    devices = one_net(groups, unguessed=1)
    shuffled = list(reversed(devices))
    both = _node(tmp_path, DISTRICTS, [case(devices), case(shuffled)])
    names = [[d["name"] for d in r["now"]] for r in both]
    assert names[0] == names[1]
    kept = sorted(f"Tie {chr(90 - k)}" for k in range(16))[:14]
    assert names[0] == list(kept) + ["Other types (4)", "Not identified yet"]
    assert len(both[0]["now"][14]["devices"]) == 4
    a = one_net([("Same", 3)] + [(f"A{k:02d}", 1) for k in range(10)], unguessed=0)
    b = one_net([("Same", 3)] + [(f"B{k:02d}", 1) for k in range(10)], unguessed=0, base="198.51.100")
    out = _node(tmp_path, DISTRICTS, [case(a + b, allow=("192.0.2.0/24", "198.51.100.0/24"))])[0]["now"]
    assert [d["id"] for d in out if d["likely"] == "Same"] == ["192.0.2.0/24|likely|Same", "198.51.100.0/24|likely|Same"]


@needs_node
def test_red28_after_the_record_or_on_lan_or_below_the_limit_it_is_the_landed_function(tmp_path):
    devices = one_net(TWENTY)
    cases = [
        case(devices, stages=[{"name": "analyse", "state": "done"}]),
        case(devices, stages=[{"name": "analyse", "state": "failed"}]),
        case(devices, phase={"live": False}),                                       # done, stopped, partial, imported
        case(devices, shape="lan", stages=[]),                                      # LAN, live, past the limit, labels forced in
        case(one_net(TWENTY[:5])),                                                  # mid-scan below the limit
        case(one_net(TWENTY[:5]), shape="lan", stages=[]),
    ]
    out = _node(tmp_path, DISTRICTS, cases)
    for i, r in enumerate(out):
        assert r["now"] == r["landed"], i
    assert all(d["name"] == "Network" for d in out[0]["now"])                        # the collapse, as today


# == RED 8, 11, 15 through feed.js ==================================================================================================

@needs_node
def test_red11_a_live_run_walked_stage_by_stage(tmp_path):
    hosts = {"192.0.2.25": ("00:1b:21:00:00:25", [445], None, None)}
    meta = {"scope": {"allow": ["192.0.2.0/24"]}}
    snaps = [snap(tmp_path, plant(tmp_path, upto(stage, NO_SMB), hosts=hosts, order=NO_SMB)) for stage in ("ports", "versions", "vulns")]
    run_dir = plant(tmp_path, {n: "done" for n in NO_SMB}, hosts=hosts, order=NO_SMB)
    analyse(run_dir, CONFIG, make_scope(["192.0.2.0/24"]), OUI, "192.0.2.0/24", "standard")
    snaps.append(snap(tmp_path, run_dir, status=_done_status(run_dir)))
    out = _node(tmp_path, FEED, [{"meta": meta, "snapshot": s} for s in snaps])
    d = [o["devs"]["192.0.2.25"] for o in out]
    assert [o["ds"][0][0] for o in out] == ["Not identified yet", "PCs, laptops or servers", "Endpoint", "Endpoints"]
    assert [x["label"] for x in d] == ["Not identified yet", "Likely PC, laptop or server", "Likely Endpoint", "Windows computer"]
    assert [x["guess"] for x in d] == [None, "A guess so far (after the port check)", "A guess so far (after the service check)", None]
    assert [x["prov"] for x in d] == [True, True, True, False]
    assert all(x["role"] == "unknown" for x in d[:3]) and d[3]["role"] == "windows"


def _done_status(run_dir):
    from app.manager import ScanManager
    return {**ScanManager(run_dir.parents[1]).status(run_dir.parent.name, run_dir.name), "state": "done", "running": False}


def _synthetic(records, extra_events=()):
    events = [{"t": 0.0, "type": "run", "state": "done", "finished": None}]
    for i, (did, rec) in enumerate(records):
        events.append({"t": 0.0, "type": "device", "id": did, "record": {"id": did, "ips": [did], "macs": [], "vendor": "",
                                                                          "fragile": False, "service": "lan", "seen_by": None}})
        events.append({"t": 1.0, "type": "update", "id": did, "what": "role", "port": None, "patch": rec})
    events += list(extra_events)
    events.append({"t": 9.0, "type": "done"})
    return {"id": "lab/x", "label": "x", "shape": "analyst", "run": {"id": "x", "state": "done", "stage_order": []},
            "events": events, "duration": 9.0}


@needs_node
def test_red8_node_a_stale_hint_is_cleared_by_the_record(tmp_path):
    hint = {"t": 0.5, "type": "update", "id": "192.0.2.25", "what": "role_hint", "port": None,
            "patch": {"role_likely": {"rule": "role:linux", "label": "Server", "why": "w", "source": "s", "stage": "versions"}}}
    s = _synthetic([], [{"t": 0.0, "type": "device", "id": "192.0.2.25", "record": {"id": "192.0.2.25", "ips": ["192.0.2.25"],
                        "macs": [], "vendor": "", "fragile": False, "service": "lan", "seen_by": None}}, hint,
                        {"t": 1.0, "type": "update", "id": "192.0.2.25", "what": "role", "port": None,
                         "patch": {"role": "unknown", "role_provisional": False, "role_likely": None}}])
    held = _synthetic([], s["events"][1:3])
    out = _node(tmp_path, FEED, [{"meta": {"scope": {"allow": ["192.0.2.0/24"]}}, "snapshot": x} for x in (held, s)])
    assert out[0]["devs"]["192.0.2.25"]["label"] == "Likely Server"
    assert out[1]["devs"]["192.0.2.25"]["likely"] is None and out[1]["devs"]["192.0.2.25"]["label"] == "Not identified yet"


@needs_node
def test_red15_the_python_class_word_is_the_district_node_gives_the_same_device(tmp_path):
    roles = sorted({r.role for r in rules.load_layers(CONFIG / "rules.yml", None).roles})
    cases = [(r, "") for r in roles if r != "windows"]
    cases += [("windows", "Windows Server 2022 Standard"), ("windows", "Windows 11 Pro 22631"), ("windows", "Windows 7 Professional"),
              # NEXT 497: 19041 is a client build, not shared; the shared strings (2016/2019/2025) are the neutral word
              ("windows", "Windows 10 Pro 19041"),
              ("windows", "Windows 10 / Server 2016 Build 14393"), ("windows", "Windows 10 / Server 2019 Build 17763"),
              ("windows", "Windows 10 / Server 2025 Build 26100"), ("windows", ""), ("kiosk", "")]
    records = [(f"192.0.2.{i + 1}", {"role": role, "role_provisional": False, "smb": {"os": os_} if os_ else None})
               for i, (role, os_) in enumerate(cases)]
    out = _node(tmp_path, FEED, [{"meta": {"scope": {"allow": ["192.0.2.0/24"]}}, "snapshot": _synthetic(records)}])[0]["devs"]
    for (did, rec), (role, os_) in zip(records, cases):
        py = likely_roles.class_word(role, dev(did, smb=rec["smb"]))
        node = out[did]
        assert py == (node["one"] if node["cls"] != "unknown" else None), (role, os_, py, node)
    assert out[records[-1][0]]["cls"] == "unknown" and likely_roles.class_word("kiosk", dev("192.0.2.9")) is None

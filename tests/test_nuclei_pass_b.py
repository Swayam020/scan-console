"""Pass B selection from httpx tech (Task 10): a fixture templates tree, no real nuclei tree."""
from pathlib import Path

from scanengine.nuclei_pass_b import (PASS_B_RULE, PASS_B_TAG_MAX, load_tag_map, normalise_tech,
                                      select_pass_b)


def tpl(root: Path, rel: str, tags: str, severity: str = "info") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"id: {path.stem}\ninfo:\n  name: x\n  severity: {severity}\n  tags: {tags}\n")


def tree(tmp_path: Path) -> Path:
    tpl(tmp_path, "http/cves/nginx-a.yaml", "cve,nginx")
    tpl(tmp_path, "http/misconfiguration/nginx-b.yaml", "misconfig,nginx", "low")
    tpl(tmp_path, "http/technologies/php-c.yaml", "tech,php")
    tpl(tmp_path, "http/technologies/apache-d.yaml", "tech,apache")
    return tmp_path


def test_tech_maps_to_tags(tmp_path):
    got = select_pass_b(["Nginx", "PHP"], tree(tmp_path))
    assert got.paths == ["http/cves/nginx-a.yaml", "http/misconfiguration/nginx-b.yaml",
                         "http/technologies/php-c.yaml"]
    assert got.dropped_tags == {}
    assert got.rule == PASS_B_RULE == "B-tech/v3"


def test_version_suffix_and_case_do_not_matter(tmp_path):
    got = select_pass_b(["nginx:1.25", "Apache HTTP Server"], tree(tmp_path))
    assert "http/technologies/apache-d.yaml" in got.paths
    assert "http/cves/nginx-a.yaml" in got.paths


def test_generic_tag_over_max_dropped_and_logged(tmp_path):
    root = tree(tmp_path)
    for n in range(5):
        tpl(root, f"http/technologies/more-{n}.yaml", "nginx")
    got = select_pass_b(["Nginx", "PHP"], root, tag_max=6)
    assert got.dropped_tags == {"nginx": 7}
    assert got.paths == ["http/technologies/php-c.yaml"]
    assert PASS_B_TAG_MAX == 300


def test_normalise_tech_one_helper():
    for raw, want in (("Apache Tomcat:9.0", "apache-tomcat"), ("  Foo_Bar  Baz ", "foo-bar-baz"),
                      ("nginx:1.25", "nginx"), ("jQuery", "jquery"), ("", ""), (":1", "")):
        assert normalise_tech(raw) == want


def test_unmapped_tech_is_tried_as_a_tag_and_recorded(tmp_path):
    root = tree(tmp_path)
    tpl(root, "http/technologies/apache-tomcat-a.yaml", "tech,apache-tomcat")
    tpl(root, "http/technologies/apache-tomcat-b.yaml", "tech,apache-tomcat")
    got = select_pass_b(["Apache Tomcat:9.0", "Nginx"], root, tag_map={"nginx": ["nginx"]})
    assert got.paths == ["http/cves/nginx-a.yaml", "http/misconfiguration/nginx-b.yaml",
                         "http/technologies/apache-tomcat-a.yaml",
                         "http/technologies/apache-tomcat-b.yaml"]
    assert got.unmapped == {"apache-tomcat": 2}      # a mapped name is not unmapped


def test_unmapped_tech_with_no_templates_selects_nothing_and_is_recorded(tmp_path):
    got = select_pass_b(["Mystery Box"], tree(tmp_path), tag_map={"nginx": ["nginx"]})
    assert got.paths == [] and got.dropped_tags == {} and got.unmapped == {"mystery-box": 0}


def test_unmapped_tech_over_max_is_dropped_like_a_mapped_tag(tmp_path):
    root = tmp_path
    for n in range(4):
        tpl(root, f"http/technologies/odd-{n}.yaml", "odd")
    got = select_pass_b(["Odd"], root, tag_max=3, tag_map={"nginx": ["nginx"]})
    assert got.paths == [] and got.dropped_tags == {"odd": 4} and got.unmapped == {"odd": 4}


def test_a_mapped_name_keeps_its_mapped_tags_even_when_its_own_name_is_a_tag(tmp_path):
    root = tree(tmp_path)
    got = select_pass_b(["Apache HTTP Server"], root, tag_map={"apache http server": ["apache"]})
    assert got.paths == ["http/technologies/apache-d.yaml"] and got.unmapped == {}


def test_no_tech_no_pass_b_call(tmp_path):
    root = tree(tmp_path)
    for tech in ([], ["HSTS"], ["Ubuntu"], ["Unknown Thing"]):
        got = select_pass_b(tech, root)
        assert got.paths == [] and got.dropped_tags == {}


def test_all_severities_kept(tmp_path):
    root = tmp_path
    for sev in ("info", "low", "medium", "high", "critical"):
        tpl(root, f"http/cves/php-{sev}.yaml", "php", sev)
    assert len(select_pass_b(["PHP"], root).paths) == 5


def test_selected_paths_exist_in_tree(tmp_path):
    root = tree(tmp_path)
    tpl(root, "http/cves/php-bad.yaml", "php,rce")        # a forced -etags tag: never selected
    got = select_pass_b(["Nginx", "PHP", "Apache HTTP Server"], root)
    assert got.paths and all((root / p).is_file() for p in got.paths)
    assert "http/cves/php-bad.yaml" not in got.paths


def test_no_templates_dir_selects_nothing():
    assert select_pass_b(["Nginx"], None).paths == []


def test_load_tag_map_returns_the_error_instead_of_an_empty_map(tmp_path):
    got, err = load_tag_map(tmp_path / "missing.yml")
    assert got == {} and err and err.startswith("cannot read")
    bad = tmp_path / "bad.yml"
    bad.write_text("tags: [unclosed\n")
    assert load_tag_map(bad)[0] == {} and load_tag_map(bad)[1]
    shaped = tmp_path / "shaped.yml"
    shaped.write_text("tags: 3\n")
    assert load_tag_map(shaped) == ({}, "no tags")
    ok = tmp_path / "ok.yml"
    ok.write_text("tags:\n  Nginx: [NGINX]\n")
    assert load_tag_map(ok) == ({"nginx": ["nginx"]}, None)


def test_shipped_map_covers_the_seen_tech_and_header_facts_have_no_tag():
    tags, err = load_tag_map()
    assert err is None
    assert tags["nginx"] == ["nginx"] and tags["hsts"] == []
    assert {"iis", "jquery", "php", "lighttpd", "apache http server"} <= set(tags)


# --- the web stage: Pass B from httpx's tech ------------------------------------------------
import json                                                                # noqa: E402

from helpers import NGINX_TEMPLATE, FakeGuard, make_ctx, make_scope, pass_tree, tool_infos, nuclei_pass_b  # noqa: E402
from scanengine.intensity import SCALE, TODAY                              # noqa: E402
from scanengine.stages import web                                          # noqa: E402

IP_A, IP_B = "192.0.2.4", "192.0.2.7"


def run_web(tmp_path, tech_by_ip, intensity=SCALE, tree=None, tools=("nuclei", "httpx"), on_b=None):
    (tmp_path / "ports.json").write_text(json.dumps({ip: [{"port": 80}] for ip in tech_by_ip}))

    def handler(tool, args, log):
        if tool == "httpx":
            (tmp_path / "httpx.json").write_text("".join(json.dumps(
                {"url": f"http://{ip}:80", "host": ip, "port": "80", "scheme": "http",
                 "tech": tech}) + "\n" for ip, tech in tech_by_ip.items()))
        elif tool == "nuclei" and nuclei_pass_b(args) and on_b:
            on_b(args)
        return 0

    guard = FakeGuard(tmp_path, handler=handler)
    ctx = make_ctx(tmp_path, guard, scope=make_scope(["192.0.2.0/24"]), profile={"nuclei": True},
                   tools=tool_infos(*tools), intensity=intensity,
                   templates_dir=tree if tree is not None else pass_tree(tmp_path / "tpl"))
    return guard, web.run(ctx)


def b_calls(guard):
    return [a for t, a in guard.calls if t == "nuclei" and nuclei_pass_b(a)]


def test_stage_runs_pass_b_with_the_selected_templates_and_no_as(tmp_path):
    guard, result = run_web(tmp_path, {IP_A: ["Nginx", "HSTS"]})
    (args,) = b_calls(guard)
    assert "-as" not in args
    assert args == ["-u", f"http://{IP_A}:80", "-t", NGINX_TEMPLATE,
                    "-jle", f"nuclei/{IP_A}-b.jsonl", "-stats", "-si", "30", "-nc"]
    c = result.counts
    assert c["pass_b_rule"] == "B-tech/v3" and c["pass_b_templates_selected"] == 1
    assert c["pass_b_dropped_tags"] == {} and c["pass_b_services_without_tags"] == 0
    assert result.state == "done"


def test_no_mapped_tech_means_no_pass_b_call_and_the_service_is_counted(tmp_path):
    guard, result = run_web(tmp_path, {IP_A: ["HSTS", "Ubuntu"], IP_B: []})
    assert b_calls(guard) == []
    assert result.counts["pass_b_templates_selected"] == 0
    assert result.counts["pass_b_services_without_tags"] == 2


def test_per_device_scale_each_device_gets_its_own_tech_union(tmp_path):
    tree = pass_tree(tmp_path / "tpl")
    (tree / "http/technologies/php-x.yaml").write_text(
        "id: php-x\ninfo:\n  name: x\n  severity: low\n  tags: php\n")
    guard, result = run_web(tmp_path, {IP_A: ["Nginx"], IP_B: ["PHP"]}, intensity=SCALE, tree=tree)
    by_ip = {a[1]: [a[i + 1] for i, x in enumerate(a) if x == "-t"] for a in b_calls(guard)}
    assert by_ip == {f"http://{IP_A}:80": [NGINX_TEMPLATE],
                     f"http://{IP_B}:80": ["http/technologies/php-x.yaml"]}
    assert result.counts["pass_b_templates_selected"] == 2


def test_generic_tag_over_max_is_dropped_in_the_stage_and_logged(tmp_path):
    tree = pass_tree(tmp_path / "tpl", nginx_templates=[
        f"http/technologies/nginx-{n}.yaml" for n in range(PASS_B_TAG_MAX + 1)])
    guard, result = run_web(tmp_path, {IP_A: ["Nginx"]}, tree=tree)
    assert b_calls(guard) == []
    assert result.counts["pass_b_dropped_tags"] == {"nginx": PASS_B_TAG_MAX + 1}
    assert result.counts["pass_b_templates_selected"] == 0


def test_today_keeps_mains_as_and_never_reads_the_tech_list(tmp_path):
    guard, result = run_web(tmp_path, {IP_A: ["Nginx"], IP_B: []}, intensity=TODAY)
    (args,) = b_calls(guard)
    assert "-as" in args and "-t" not in args
    assert result.counts["pass_b_rule"] == "as/v1"
    assert result.counts["pass_b_templates_selected"] == "not available"
    assert "pass_b_dropped_tags" not in result.counts


def test_today_pass_b_unchanged(tmp_path):
    """Golden (R18): under today Pass B is main's -as call exactly, whatever the tools are, and no
    fallback is recorded (today is not a fallback, it is the rule)."""
    guard, result = run_web(tmp_path, {IP_A: ["Nginx"]}, intensity=TODAY, tools=("nuclei",))
    (args,) = b_calls(guard)
    assert args == ["-u", f"http://{IP_A}:80", "-as", "-jle", "nuclei-pass-b.jsonl", "-nc"]
    assert "pass_b_fallback" not in result.counts and result.counts["pass_b_rule"] == "as/v1"


def test_no_httpx_falls_back_to_as_under_scale(tmp_path):
    def on_b(args):      # main's -as logs one skip for a service nuclei found no tech tags on
        if args[1] == f"http://{IP_A}:80":
            (tmp_path / "nuclei").mkdir(exist_ok=True)
            (tmp_path / "nuclei" / f"{IP_A}-b.log").write_text(
                "[INF] Skipping automatic scan since no tags were found\n")

    guard, result = run_web(tmp_path, {IP_A: ["Nginx"], IP_B: []}, tools=("nuclei",), on_b=on_b)
    assert sorted(a[1] for a in b_calls(guard)) == [f"http://{IP_A}:80", f"http://{IP_B}:80"]
    assert all("-as" in a and "-t" not in a and "-stats" not in a for a in b_calls(guard))   # R2
    c = result.counts
    assert c["pass_b_fallback"] == "httpx unusable" and c["pass_b_rule"] == "B-as/fallback"
    assert c["pass_b_total_requests"] == "not available"   # -as calls sent requests: never a false 0
    assert c["pass_b_services_without_tags"] == 1     # read from the -as logs, not a made-up 0
    assert result.state == "done"


def test_httpx_rejected_by_the_identity_check_falls_back_too(tmp_path):
    (tmp_path / "ports.json").write_text(json.dumps({IP_A: [{"port": 80}]}))
    guard = FakeGuard(tmp_path)
    ctx = make_ctx(tmp_path, guard, scope=make_scope(["192.0.2.0/24"]), profile={"nuclei": True},
                   tools=tool_infos("nuclei", rejected=("httpx",)), intensity=SCALE,
                   templates_dir=pass_tree(tmp_path / "tpl"))
    result = web.run(ctx)
    assert result.counts["pass_b_fallback"] == "httpx unusable"
    assert all("-as" in a for a in b_calls(guard))


def test_unreadable_tag_map_falls_back_and_reports(tmp_path, monkeypatch):
    bad = tmp_path / "no-such-tags.yml"
    monkeypatch.setattr(web, "PASS_B_TAGS_FILE", bad)
    guard, result = run_web(tmp_path, {IP_A: ["Nginx"]})
    (args,) = b_calls(guard)
    assert "-as" in args and "-t" not in args and "-stats" not in args               # R2
    assert result.counts["pass_b_fallback"].startswith("tag map unreadable: ")
    assert result.counts["pass_b_total_requests"] == "not available"
    assert result.counts["pass_b_rule"] == "B-as/fallback"


def test_empty_tag_map_falls_back(tmp_path, monkeypatch):
    empty = tmp_path / "empty.yml"
    empty.write_text("tags: {}\n")
    monkeypatch.setattr(web, "PASS_B_TAGS_FILE", empty)
    guard, result = run_web(tmp_path, {IP_A: ["Nginx"]})
    assert all("-as" in a for a in b_calls(guard)) and b_calls(guard)
    assert result.counts["pass_b_fallback"] == "tag map unreadable: no tags"


def test_no_templates_dir_falls_back(tmp_path):
    guard, result = run_web(tmp_path, {IP_A: ["Nginx"]}, tree=tmp_path / "missing-tree")
    (args,) = b_calls(guard)
    assert "-as" in args and "-t" not in args and "-stats" not in args               # R2
    assert result.counts["pass_b_fallback"] == "no templates dir"
    assert result.counts["pass_b_total_requests"] == "not available"


def test_empty_tech_with_httpx_makes_no_pass_b(tmp_path):
    guard, result = run_web(tmp_path, {IP_A: [], IP_B: ["HSTS"]})
    assert b_calls(guard) == []
    assert "pass_b_fallback" not in result.counts
    assert result.counts["pass_b_rule"] == "B-tech/v3"
    assert result.counts["pass_b_total_requests"] == 0      # no B1 call: nothing sent, a true 0


def test_a_failing_pass_b_call_is_not_pass_b_done(tmp_path):
    """b_done under scale respects failures_b: the services-without-tags count stays NOT_RUN."""
    (tmp_path / "ports.json").write_text(json.dumps({IP_A: [{"port": 80}]}))

    def handler(tool, args, log):
        if tool == "httpx":
            (tmp_path / "httpx.json").write_text(json.dumps(
                {"url": f"http://{IP_A}:80", "host": IP_A, "port": "80", "scheme": "http",
                 "tech": ["Nginx"]}) + "\n")
            return 0
        return 2 if nuclei_pass_b(args) else 0

    ctx = make_ctx(tmp_path, FakeGuard(tmp_path, handler=handler),
                   scope=make_scope(["192.0.2.0/24"]), profile={"nuclei": True},
                   tools=tool_infos("nuclei", "httpx"), intensity=SCALE,
                   templates_dir=pass_tree(tmp_path / "tpl"))
    result = web.run(ctx)
    assert result.state == "failed"
    assert result.counts["pass_b_services_without_tags"] != 0


def test_scale_records_the_rule_and_the_tag_map_digest(tmp_path):
    from scanengine.nuclei_pass_b import load_tag_map, tag_map_sha256
    _guard, result = run_web(tmp_path, {IP_A: ["Nginx"]})
    assert result.counts["pass_b_map_sha256"] == tag_map_sha256(load_tag_map()[0])


# --- unmapped tech (PASSB-2) --------------------------------------------------------------------

def odd_tree(tmp_path, n=2, tags="odd-thing"):
    tree = pass_tree(tmp_path / "tpl")
    for i in range(n):
        (tree / f"http/technologies/odd-{i}.yaml").write_text(
            f"id: odd-{i}\ninfo:\n  name: x\n  severity: low\n  tags: {tags}\n")
    return tree


def test_stage_unmapped_tech_gets_its_templates_and_is_recorded(tmp_path):
    guard, result = run_web(tmp_path, {IP_A: ["Odd Thing:2.1"]}, tree=odd_tree(tmp_path))
    (args,) = b_calls(guard)
    assert [args[i + 1] for i, x in enumerate(args) if x == "-t"] == [
        "http/technologies/odd-0.yaml", "http/technologies/odd-1.yaml"]
    c = result.counts
    assert c["pass_b_unmapped_tech"] == {"odd-thing": 1}
    assert c["pass_b_unmapped_templates"] == {"odd-thing": 2}
    assert c["pass_b_services_without_tags"] == 0 and c["pass_b_templates_selected"] == 2


def test_stage_unmapped_tech_without_templates_makes_no_call_and_is_recorded(tmp_path):
    guard, result = run_web(tmp_path, {IP_A: ["Mystery Box"], IP_B: ["mystery_box", "HSTS"]})
    assert b_calls(guard) == []
    c = result.counts
    assert c["pass_b_unmapped_tech"] == {"mystery-box": 2}
    assert c["pass_b_unmapped_templates"] == {"mystery-box": 0}
    assert c["pass_b_services_without_tags"] == 2


def test_stage_unmapped_tech_over_max_runs_as_and_is_recorded(tmp_path):
    # PASSB-3 (was: dropped, no call): the over-cap unrecognised tag is still reported as before
    tree = odd_tree(tmp_path, n=PASS_B_TAG_MAX + 1)
    guard, result = run_web(tmp_path, {IP_A: ["Odd Thing"]}, tree=tree)
    (args,) = b_calls(guard)
    assert "-as" in args and "-t" not in args
    c = result.counts
    assert c["pass_b_dropped_tags"] == {"odd-thing": PASS_B_TAG_MAX + 1}
    assert c["pass_b_unmapped_templates"] == {"odd-thing": PASS_B_TAG_MAX + 1}
    assert c["pass_b_as_fallback"] == {"odd-thing": 1}
    assert c["pass_b_services_without_tags"] == 0


def test_stage_mapped_tech_is_not_recorded_as_unmapped(tmp_path):
    guard, result = run_web(tmp_path, {IP_A: ["Nginx", "HSTS"]})
    assert result.counts["pass_b_unmapped_tech"] == {}
    assert result.counts["pass_b_unmapped_templates"] == {}


def test_unmapped_keys_say_not_run_until_pass_b_has_run(tmp_path):
    (tmp_path / "ports.json").write_text(json.dumps({IP_A: [{"port": 80}]}))

    def handler(tool, args, log):
        if tool == "httpx":
            (tmp_path / "httpx.json").write_text(json.dumps(
                {"url": f"http://{IP_A}:80", "host": IP_A, "port": "80", "scheme": "http",
                 "tech": ["Odd Thing"]}) + "\n")
            return 0
        return 2 if nuclei_pass_b(args) else 0          # pass B fails

    guard = FakeGuard(tmp_path, handler=handler)
    ctx = make_ctx(tmp_path, guard, scope=make_scope(["192.0.2.0/24"]), profile={"nuclei": True},
                   tools=tool_infos("nuclei", "httpx"), intensity=SCALE,
                   templates_dir=odd_tree(tmp_path))
    c = web.run(ctx).counts
    assert c["pass_b_unmapped_tech"] == c["pass_b_unmapped_templates"] == web.NOT_RUN


def test_today_and_the_fallback_add_no_unmapped_keys(tmp_path):
    for kw in ({"intensity": TODAY}, {"tools": ("nuclei",)}):
        _, result = run_web(tmp_path, {IP_A: ["Odd Thing"]}, tree=odd_tree(tmp_path), **kw)
        assert "pass_b_unmapped_tech" not in result.counts, kw


def test_stage_unmapped_tag_with_only_flag_templates_makes_no_call(tmp_path):
    tree = pass_tree(tmp_path / "tpl")
    (tree / "code/privesc").mkdir(parents=True)
    (tree / "code/privesc/u-0.yaml").write_text(
        "id: u-0\ninfo:\n  name: x\n  severity: low\n  tags: ubuntu\ncode:\n  - engine: [sh]\n")
    (tree / "http/technologies/u-1.yaml").write_text(
        "id: u-1\ninfo:\n  name: x\n  severity: low\n  tags: ubuntu\nfile:\n  - extensions: [all]\n")
    guard, result = run_web(tmp_path, {IP_A: ["Ubuntu", "HSTS"]}, tree=tree)
    assert b_calls(guard) == []
    c = result.counts
    assert c["pass_b_unmapped_templates"] == {"ubuntu": 0}
    assert c["pass_b_services_without_tags"] == 1 and c["pass_b_templates_selected"] == 0


def test_tag_index_parses_each_template_once(tmp_path, monkeypatch):
    """Review round 2: the index reads ~14k templates on the critical path, so each file is parsed
    once (tags and the protocol-flag check come from the same parse); flag-dir files not at all."""
    import yaml

    from scanengine import nuclei_pass_b
    tpl(tmp_path, "http/cves/nginx-a.yaml", "cve,nginx")
    tpl(tmp_path, "http/technologies/php-c.yaml", "tech,php")
    tpl(tmp_path, "code/privesc/u-0.yaml", "ubuntu")
    calls = []
    real = yaml.safe_load

    def counting(stream):
        calls.append(stream)
        return real(stream)

    monkeypatch.setattr(yaml, "safe_load", counting)
    index = nuclei_pass_b.tag_index(tmp_path)
    assert len(calls) == 2
    assert index == {"cve": ["http/cves/nginx-a.yaml"], "nginx": ["http/cves/nginx-a.yaml"],
                     "tech": ["http/technologies/php-c.yaml"], "php": ["http/technologies/php-c.yaml"]}


# --- PASSB-3: an unrecognised name whose own tag is too broad gets main's -as ------------------

def broad_tree(tmp_path, tag="zebra", n=PASS_B_TAG_MAX + 1, small=("quokka", 2)):
    root = pass_tree(tmp_path / "tpl")
    for i in range(n):
        p = root / f"http/technologies/{tag}-{i}.yaml"
        p.write_text(f"id: {tag}-{i}\ninfo:\n  name: x\n  severity: info\n  tags: {tag}\n")
    for i in range(small[1]):
        p = root / f"http/technologies/{small[0]}-{i}.yaml"
        p.write_text(f"id: {small[0]}-{i}\ninfo:\n  name: x\n  severity: info\n  tags: {small[0]}\n")
    return root


def test_unrecognised_over_cap_name_runs_as_for_that_device_only(tmp_path):
    # the B1 device's log carries its stats line: the -as device's requests are still uncounted,
    # so the total must say "not available", never the B1 device's count alone
    guard, result = run_web(tmp_path, {IP_A: ["Zebra", "Nginx"], IP_B: ["Nginx"]},
                            tree=broad_tree(tmp_path), on_b=_stats_writer(tmp_path, {IP_B: 40}))
    by_ip = {a[1]: a for a in b_calls(guard)}
    assert "-as" in by_ip[f"http://{IP_A}:80"] and "-t" not in by_ip[f"http://{IP_A}:80"]
    assert "-stats" not in by_ip[f"http://{IP_A}:80"] and "-stats" in by_ip[f"http://{IP_B}:80"]
    assert by_ip[f"http://{IP_B}:80"][2:4] == ["-t", NGINX_TEMPLATE]
    c = result.counts
    assert c["pass_b_as_fallback"] == {"zebra": 1}
    assert c["pass_b_total_requests"] == "not available"
    assert c["pass_b_templates_selected"] == 1      # only the -t device's list
    assert c["pass_b_services_without_tags"] == 0
    assert c["pass_b_unmapped_tech"] == {"zebra": 1}
    assert result.state == "done"


def test_as_call_keeps_the_same_shape_as_mains_pass_b(tmp_path):
    guard, _ = run_web(tmp_path, {IP_A: ["Zebra"]}, tree=broad_tree(tmp_path))
    (args,) = b_calls(guard)
    assert args == ["-u", f"http://{IP_A}:80", "-as", "-jle", f"nuclei/{IP_A}-b.jsonl", "-nc"]


def test_a_mapped_over_cap_tag_is_still_dropped_not_as(tmp_path):
    tree = pass_tree(tmp_path / "tpl", nginx_templates=[
        f"http/technologies/nginx-{n}.yaml" for n in range(PASS_B_TAG_MAX + 1)])
    guard, result = run_web(tmp_path, {IP_A: ["Nginx"]}, tree=tree)
    assert b_calls(guard) == []
    assert result.counts["pass_b_as_fallback"] == {}
    assert result.counts["pass_b_dropped_tags"] == {"nginx": PASS_B_TAG_MAX + 1}


def test_in_cap_unrecognised_name_keeps_its_t_list(tmp_path):
    guard, result = run_web(tmp_path, {IP_A: ["Quokka"]}, tree=broad_tree(tmp_path))
    (args,) = b_calls(guard)
    assert "-as" not in args and args.count("-t") == 2
    assert result.counts["pass_b_as_fallback"] == {}


def test_as_fallback_counts_devices_per_name_sorted(tmp_path):
    tree = broad_tree(tmp_path)
    for i in range(PASS_B_TAG_MAX + 1):
        (tree / f"http/technologies/yak-{i}.yaml").write_text(
            f"id: yak-{i}\ninfo:\n  name: x\n  severity: info\n  tags: yak\n")
    _, result = run_web(tmp_path, {IP_A: ["Zebra", "Yak"], IP_B: ["Zebra"]}, tree=tree)
    assert list(result.counts["pass_b_as_fallback"].items()) == [("yak", 1), ("zebra", 2)]


def test_as_fallback_says_not_run_when_pass_b_fails(tmp_path):
    (tmp_path / "ports.json").write_text(json.dumps({IP_A: [{"port": 80}]}))

    def handler(tool, args, log):
        if tool == "httpx":
            (tmp_path / "httpx.json").write_text(json.dumps(
                {"url": f"http://{IP_A}:80", "host": IP_A, "port": "80", "scheme": "http",
                 "tech": ["Zebra"]}) + "\n")
            return 0
        return 2 if nuclei_pass_b(args) else 0

    ctx = make_ctx(tmp_path, FakeGuard(tmp_path, handler=handler),
                   scope=make_scope(["192.0.2.0/24"]), profile={"nuclei": True},
                   tools=tool_infos("nuclei", "httpx"), intensity=SCALE,
                   templates_dir=broad_tree(tmp_path))
    assert web.run(ctx).counts["pass_b_as_fallback"] == web.NOT_RUN


def test_today_and_the_fallback_add_no_as_fallback_key(tmp_path):
    for kw in ({"intensity": TODAY}, {"tools": ("nuclei",)}):
        _, result = run_web(tmp_path, {IP_A: ["Zebra"]}, tree=broad_tree(tmp_path), **kw)
        assert "pass_b_as_fallback" not in result.counts, kw


def test_as_device_nuclei_skip_is_counted_as_without_tags(tmp_path):
    """PASSB-3 recorded like PASSB-1's fallback: a service nuclei -as skips is not covered."""
    def on_b(args):
        if "-as" in args:
            (tmp_path / "nuclei").mkdir(exist_ok=True)
            (tmp_path / "nuclei" / f"{IP_A}-b.log").write_text(
                "[INF] Skipping automatic scan since no tags were found\n")

    guard, result = run_web(tmp_path, {IP_A: ["Zebra", "Nginx"], IP_B: ["Nginx"]},
                            tree=broad_tree(tmp_path), on_b=on_b)
    assert result.counts["pass_b_as_fallback"] == {"zebra": 1}
    assert result.counts["pass_b_services_without_tags"] == 1



# --- NEXT 58 e: Pass B's request total, from each B1 -t call's own -stats line -------------------
def _stats_writer(tmp_path, totals):
    """on_b: write nuclei's exit stats line into the call's log (nuclei/<ip>-b.log), per address."""
    def on_b(args):
        jle = args[args.index("-jle") + 1]
        ip = jle.rsplit("/", 1)[-1].rsplit("-", 1)[0]
        if ip in totals:
            (tmp_path / jle.replace(".jsonl", ".log")).write_text(
                f"[0:00:09] | Templates: 1 | Hosts: 1 | RPS: 9 | Matched: 0 | Errors: 0 | "
                f"Requests: {totals[ip]}/{totals[ip]} (100%)\n")
    return on_b


def test_pass_b_total_requests_sums_every_b1_calls_stats_line(tmp_path):
    _g, result = run_web(tmp_path, {IP_A: ["Nginx"], IP_B: ["Nginx"]},
                         on_b=_stats_writer(tmp_path, {IP_A: 40, IP_B: 2}))
    assert result.counts["pass_b_total_requests"] == 42


def test_a_b1_call_without_its_stats_line_leaves_the_total_not_available(tmp_path):
    _g, result = run_web(tmp_path, {IP_A: ["Nginx"], IP_B: ["Nginx"]},
                         on_b=_stats_writer(tmp_path, {IP_A: 40}))
    assert result.counts["pass_b_total_requests"] == "not available"      # never an undercount


def test_today_pass_b_has_no_stats_flag_and_no_total(tmp_path):
    def on_b(args):          # a stats line in today's own Pass B log: the total must still not read it
        (tmp_path / web.PASS_B_LOG).write_text("[0:00:09] | Requests: 40/40 (100%)\n")
    guard, result = run_web(tmp_path, {IP_A: ["Nginx"]}, intensity=TODAY, on_b=on_b)
    assert all("-stats" not in a for a in b_calls(guard))                 # R2: main's -as argv
    assert result.counts["pass_b_total_requests"] == "not available"

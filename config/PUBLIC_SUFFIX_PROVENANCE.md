# public_suffix_list.dat: provenance (NEXT 90(b), NEXT90B-RULINGS-26N, NEXT90B-PSL-26N)

- What: the Public Suffix List, MPL-2.0 header intact (file-level licence: the file stays under MPL-2.0; we only read it).
- Source, on this VM, 26 Nov 2026:
  `/usr/share/logstash/vendor/bundle/jruby/3.1.0/gems/domain_name-0.6.20240107/data/public_suffix_list.dat`
- Owned by the rpm package `logstash-oss-8.17.3-1.x86_64` (`rpm -qf` on that path); `rpm -V logstash-oss` reports it unchanged.
  (The CPython-bundled copy under /data/agentic/tools is owned by no package and was not used; the JDK copies are zip archives.)
- Original: 304,626 bytes, sha256 `8a99ee709c83a545413c0ad81033681696fddd3ed2b7296d9a88a11235fe5c6f`, 9,564 rules (126 `*.` wildcard rules, 8 `!` exceptions), ICANN and PRIVATE sections,
  no VERSION/COMMIT header line.
- Change: one Submitted-by comment line removed (line 14513), no rule changed (the office-identifier hook and publish.sh refuse it).
- Vendored: 304,580 bytes, sha256 `b5eeff68fd7ad11f9951b4b35b4dbc019642851dbc2517b5ed1a1e5eafaab7ee`, the same 9,564 rules. This is the value PSL_SHA256 pins in scanengine/publicsuffix.py; a
  discovery block or a scope.hosts wildcard refuses to load if the file's sha differs.
- Check (on this VM): `diff /usr/share/logstash/vendor/bundle/jruby/3.1.0/gems/domain_name-0.6.20240107/data/public_suffix_list.dat config/public_suffix_list.dat`
  prints exactly one deletion, `14513d14512`, of a `//` comment line. tests/test_publicsuffix.py also parses every non-comment line
  with the strict one-rule-per-line pattern (publicsuffix.RULE_LINE) and pins the rule counts (9,564 rules, 126 wildcards, 8 exceptions).
- Snapshot date: 2024-01-07 (domain_name gem 0.6.20240107; the newest dated comment in the file is 2024-01-06). It is roughly two
  years old, so a suffix added since is not refused (it never allows more than before the check). `PSL_DATE` in publicsuffix.py says
  the same, and the scope.hosts refusal names it when the list cannot be used. A refresh is a known later item, not part of this
  change: an outside fetch through Swayam (see "Refresh" below).
- Refresh: a newer list is an OUTSIDE fetch, so it goes through Swayam (the engine never fetches it). A new file replaces this one
  in one commit with PSL_SHA256 and this note updated; a rule-count diff goes in the commit message. If the new file has a line the
  office-identifier hook refuses, remove only that comment line and record it here the same way.

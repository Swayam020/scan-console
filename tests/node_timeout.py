"""One named timeout for the node subprocesses the tests start (NEXT 547).

A test's node call is a hang guard, not a speed bound: a fixed 30 s in
tests/test_b10_feed_step_counts_node.py hit subprocess.TimeoutExpired in the 69013ac1 departure
suite while the same test passed 3/3 alone, because a loaded VM deschedules the child. The
value is generous; the assertion around the call is what checks the work.

NEXT 547 used it in tests/test_b10_feed_step_counts_node.py; NEXT 553 moved the inline 30 s / 60 s
node timeouts listed in the 547 build notes here (test_l98_js_modules_parse's TIMEOUT included);
NEXT 556 and 557 moved the remaining inline node timeouts.
tests/test_stable_ids.py and tests/test_next265_guard_unchanged.py keep their own 120 s: each child
is a nested pytest run, not node.
"""

NODE_TIMEOUT = 120  # s for one node run: a hang guard, never a speed bound

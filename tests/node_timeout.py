"""One named timeout for the node subprocesses the tests start (NEXT 547).

A test's node call is a hang guard, not a speed bound: a fixed 30 s in
tests/test_b10_feed_step_counts_node.py hit subprocess.TimeoutExpired in the 69013ac1 departure
suite while the same test passed 3/3 alone, because a loaded VM deschedules the child. The
value is generous; the assertion around the call is what checks the work.

NEXT 547 uses it in tests/test_b10_feed_step_counts_node.py only. The other node subprocess
timeouts (30 s / 60 s / 120 s, inline) are listed in the build notes for a later shared item.
"""

NODE_TIMEOUT = 120  # s for one node run: a hang guard, never a speed bound

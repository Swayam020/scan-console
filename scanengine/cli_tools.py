"""`scan tools`: which tools are installed / privileged.

Moved verbatim from scanengine/cli.py (NEXT 520, move only).
"""


from scanengine import tools


def cmd_tools(args) -> int:
    """Probes each found tool (version + identity): run by a person, never by the console."""
    for name, info in tools.inventory(probe=True).items():
        status = ("MISSING" if not info.path else "BUSY" if info.rejected and info.timed_out
                  else "REJECTED" if info.rejected else "yes")
        # NEXT 393 r2: a busy row's rejection names no path (it is report text); the operator reading
        # this line gets the hand check that tells a busy machine from a hung binary
        hand = (f"; {tools.HAND_CHECK.format(check=tools.hand_check(name, info.path))}"
                if status == "BUSY" else "")
        print(f"{name:<10} {status:<8} {info.version or '':<8} "
              f"{'privileged' if info.privileged else '':<11} {info.path or ''}"
              + (f"  ({info.rejected}{hand})" if info.rejected else ""))
    return 0

"""An offline stand-in for impacket 0.14, for the reader's transport tests only.

Nothing here is on the product path: `tests/test_winreg_inv_transport.py` puts `tests/fakes` first
on `sys.path`, imports this package and checks the `STUB` mark, so a real impacket (or a network, or
a host) can never be what answers. The shapes are copied from the installed source the safety review
read: `dcerpc/v5/rrp.py`, `scmr.py`, `transport.py` and `smbconnection.py` in
impacket-0.14.0.dev0+20261123. `_stub.py` holds the state and the fault knobs.
"""
STUB = True
VERSION = "stub-0.14"

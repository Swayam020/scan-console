"""The DCE/RPC transport, shaped as `impacket/dcerpc/v5/transport.py` 0.14: the factory returns a
transport, `get_dce_rpc()` a connection, `connect()` returns 1 (never the connection), `bind()`
takes the interface UUID, and the connection rides the SMB session it was given."""
from impacket import _stub


class _DCE:
    def __init__(self, pipe):
        self.pipe = pipe
        self.uuid = None

    def connect(self):
        _stub.record(("dce.connect", self.pipe))
        return 1

    def bind(self, uuid):
        self.uuid = uuid
        _stub.record(("dce.bind", self.pipe, uuid))


class _Transport:
    def __init__(self, binding):
        self.binding = binding
        self.smb = None
        self._dce = _DCE(binding)

    def set_smb_connection(self, smb):
        self.smb = smb
        _stub.record(("set_smb_connection", self.binding))

    def get_dce_rpc(self):
        return self._dce


def DCERPCTransportFactory(binding):
    _stub.record(("factory", binding))
    return _Transport(binding)

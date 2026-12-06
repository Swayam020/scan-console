"""The SMB session, shaped as `impacket/smbconnection.py` 0.14: one login whose signature carries
`ntlmFallback`, a settable socket timeout, and a close."""
from impacket import _stub


class SMBConnection:
    def __init__(self, remoteName, remoteHost, timeout=60):
        self.timeout = timeout
        _stub.record(("SMBConnection", remoteName, remoteHost, timeout))

    def login(self, user, password, domain="", ntlmFallback=True):
        _stub.record(("login", user, domain, ntlmFallback))

    def setTimeout(self, seconds):
        self.timeout = seconds
        _stub.record(("setTimeout", seconds))

    def close(self):
        _stub.record(("smb.close",))

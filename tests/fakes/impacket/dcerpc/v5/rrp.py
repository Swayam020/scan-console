"""Remote Registry Protocol, shaped as `impacket/dcerpc/v5/rrp.py` 0.14: the response field names
(`phKey`, `phkResult`, `lpNameOut`), `hBaseRegQueryValue` returning `(type, data)`, REG_SZ values
NUL-terminated, and a `DCERPCSessionError` whose `str()` names the status the way impacket's does."""
import time

from impacket import _stub

MSRPC_UUID_RRP = b"338CD001-2244-31F1-AAAA-900038001003|1.0"

ERROR_MESSAGES = {2: "ERROR_FILE_NOT_FOUND", 5: "ERROR_ACCESS_DENIED",
                  259: "ERROR_NO_MORE_ITEMS"}


class DCERPCSessionError(Exception):
    def __init__(self, error_code, service="RRP"):
        super().__init__(error_code)
        self.error_code = error_code
        self.service = service

    def __str__(self):
        name = ERROR_MESSAGES.get(self.error_code, "UNKNOWN")
        return f"{self.service} SessionError: code: 0x{self.error_code:x} - {name} - stub host"


def _entry_key(path: str) -> bool:
    low = path.lower()
    return ("\\uninstall\\" in low)


def hOpenLocalMachine(dce, samDesired=0x02000000):
    _stub.record(("open_hklm", samDesired))
    return {"phKey": ""}


def hBaseRegOpenKey(dce, hKey, lpSubKey, dwOptions=0x00000001, samDesired=0x02000000):
    full = f"{hKey}\\{lpSubKey}" if hKey else lpSubKey
    _stub.record(("open", full, samDesired))
    if _stub.find(full) is None:
        raise DCERPCSessionError(2)                 # ERROR_FILE_NOT_FOUND, as Windows answers
    return {"phkResult": full}


def hBaseRegEnumKey(dce, hKey, dwIndex, lpftLastWriteTime=None):
    names = _stub.subkeys(hKey)
    if dwIndex >= len(names):
        raise DCERPCSessionError(259)               # ERROR_NO_MORE_ITEMS ends the enumeration
    _stub.record(("enum", hKey, dwIndex))
    return {"lpNameOut": names[dwIndex] + "\x00"}   # key names are NUL-terminated on the wire


def hBaseRegQueryValue(dce, hKey, lpValueName, dataLen=512):
    fault = _stub.QUERY_ERROR
    if fault is not None and fault[1] == lpValueName and fault[0].lower() in hKey.lower():
        raise fault[2]
    if _entry_key(hKey) and lpValueName == "DisplayName" and _stub.STALL:
        try:
            time.sleep(_stub.STALL)                 # the signal lands here, mid-call
        except BaseException:
            if not _stub.SWALLOW:                   # impacket has bare `except:` blocks
                raise
    answer = _stub.value(hKey, lpValueName)
    if answer is None:
        raise DCERPCSessionError(2)                 # a value the host does not hold
    _stub.record(("query", hKey, lpValueName))
    return answer                                   # (type, data), never a response object


def hBaseRegCloseKey(dce, hKey):
    _stub.record(("close_key", hKey))
    return {}

"""Service Control Manager, shaped as `impacket/dcerpc/v5/scmr.py` 0.14: the response field names
(`lpScHandle`, `lpServiceHandle`), `hROpenServiceW`'s `dwDesiredAccess`, and the exact positional
order of `hRChangeServiceConfigW` (service type, start type, error control, ...)."""
from impacket import _stub

MSRPC_UUID_SCMR = b"367ABB81-9844-35F1-AD32-98F038001003|2.0"
SERVICE_ALL_ACCESS = 0xF01FF
SERVICE_NO_CHANGE = 0xFFFFFFFF
SERVICE_CONTROL_STOP = 0x1


def hROpenSCManagerW(dce, lpMachineName="DUMMY\x00", lpDatabaseName="ServicesActive\x00",
                     dwDesiredAccess=0xF003F):
    _stub.record(("open_scm", dwDesiredAccess))
    return {"lpScHandle": "scm:1"}


def hROpenServiceW(dce, hSCManager, lpServiceName, dwDesiredAccess=SERVICE_ALL_ACCESS):
    _stub.record(("open_service", lpServiceName, dwDesiredAccess))
    return {"lpServiceHandle": f"svc:{lpServiceName}"}


def hRQueryServiceStatus(dce, hService):
    return {"lpServiceStatus": {"dwCurrentState": _stub.SERVICE["state"]}}


def hRQueryServiceConfigW(dce, hService):
    return {"lpServiceConfig": {"dwStartType": _stub.SERVICE["start"]}}


def hRChangeServiceConfigW(dce, hService, dwServiceType=SERVICE_NO_CHANGE,
                           dwStartType=SERVICE_NO_CHANGE, dwErrorControl=SERVICE_NO_CHANGE,
                           lpBinaryPathName=None, lpLoadOrderGroup=None, lpdwTagId=None,
                           lpDependencies=None, dwDependSize=0, lpServiceStartName=None,
                           lpPassword=None, dwPwSize=0, lpDisplayName=None):
    _stub.record(("change", hService, dwServiceType, dwStartType, dwErrorControl,
                  lpBinaryPathName))
    if dwStartType != SERVICE_NO_CHANGE:
        _stub.SERVICE["start"] = dwStartType
    return {}


def hRStartServiceW(dce, hService, argc=0, argv=None):
    _stub.record(("start", hService))
    _stub.SERVICE["state"] = 4                      # SERVICE_RUNNING
    return {}


def hRControlService(dce, hService, dwControl):
    _stub.record(("control", hService, dwControl))
    if dwControl == SERVICE_CONTROL_STOP:
        _stub.SERVICE["state"] = 1                  # SERVICE_STOPPED
    return {}


def hRCloseServiceHandle(dce, hService):
    _stub.record(("close_service", hService))
    return {}

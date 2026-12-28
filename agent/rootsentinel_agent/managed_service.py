"""Windows SCM runner for the existing verified pickup and journal."""

import json
import os
from pathlib import Path

from .fsutil import DirHandle, InstanceLock, ensure_dir, fsync_dir, rename_between
from .managed_pickup import _read, pickup, report, signed_policy


def process_slot(root, *, deliver=pickup, tell=report):
    root = ensure_dir(root, "managed service control directory", private=True)
    inbox = ensure_dir(root / "inbox", "managed service inbox", private=True)
    with InstanceLock(root / "service.lock"):
        directory = DirHandle(inbox)
        try:
            if directory.exists("held.json"):
                return "HELD"
            if not directory.exists("processing.json"):
                if not directory.exists("pickup.json"):
                    return "IDLE"
                rename_between(directory, "pickup.json", directory, "processing.json")
                fsync_dir(inbox)
            try:
                policy = signed_policy(json.loads(_read(root / "policy.json", 8192)),
                                       bytes.fromhex(_read(root / "public-key.hex", 128).decode().strip()))
                request = json.loads(_read(inbox / "processing.json", 4096))
                key_file = root / "observation-key.hex"
                key = bytes.fromhex(_read(key_file, 128).decode().strip()) if key_file.exists() else None
                deliver(policy, request)
            except Exception:
                rename_between(directory, "processing.json", directory, "held.json")
                fsync_dir(inbox)
                return "HELD"
            reported = key is None or tell(policy, request, key)
            (inbox / "processing.json").unlink()
            fsync_dir(inbox)
            return "DELIVERED" if reported else "DELIVERED_UNREPORTED"
        finally:
            directory.close()


if os.name == "nt":
    try:
        import servicemanager
        import win32api
        import win32con
        import win32event
        import win32security
        import win32service
        import win32serviceutil
    except ImportError:
        win32serviceutil = None
else:
    win32serviceutil = None


if win32serviceutil is not None:
    class RootSentinelManagedService(win32serviceutil.ServiceFramework):
        _svc_name_ = "RootSentinelManagedPickup"
        _svc_display_name_ = "RootSentinel Managed Pickup"

        def __init__(self, args):
            super().__init__(args)
            self.stop = win32event.CreateEvent(None, 0, 0, None)

        def SvcStop(self):
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING, waitHint=30000)
            win32event.SetEvent(self.stop)

        def SvcDoRun(self):
            token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
            user, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
            if win32security.ConvertSidToStringSid(user) != "S-1-5-19":
                raise RuntimeError("Use the enrolled LocalService identity")
            root = Path(win32serviceutil.GetServiceCustomOption(self._svc_name_, "ControlRoot", ""))
            if not root.is_absolute():
                raise RuntimeError("Use a private, absolute ControlRoot")
            self.ReportServiceStatus(win32service.SERVICE_RUNNING)
            held = False
            while win32event.WaitForSingleObject(self.stop, 2000) == win32event.WAIT_TIMEOUT:
                state = process_slot(root)
                if state == "HELD" and not held:
                    servicemanager.LogWarningMsg("Managed pickup held for authorized reconciliation.")
                held = state == "HELD"
                if state == "DELIVERED_UNREPORTED":
                    servicemanager.LogWarningMsg("A managed pickup was placed, and the service did not accept its report.")


def main():
    if win32serviceutil is None:
        raise SystemExit("Install the Windows service extra on an enrolled Windows device.")
    win32serviceutil.HandleCommandLine(RootSentinelManagedService,
                                       serviceClassString=__name__ + ".RootSentinelManagedService")

"""Pause this project's machines before their growing disks can fill the host drive.

Pausing writes nothing. Suspending would first save the machine's memory, for which a full drive has no room.
"""
import shutil
import sys
import time

import vm

LIMIT = 2 * 2**30

while (free := shutil.disk_usage(vm.LAB).free) >= LIMIT:
    time.sleep(3)
listed = vm.run("list").lower()
report = [f"Only {free / 2**30:.1f} GB was free on {vm.LAB.drive}."]
for name in vm.MACHINES:
    if str(vm.vmx(name)).lower() in listed:
        try:
            vm.run("pause", str(vm.vmx(name)))
            report.append(f"{name} is paused; `vmrun unpause` continues it.")
        except RuntimeError as e:
            report.append(f"{name} IS STILL RUNNING: {e}")
sys.exit(" ".join(report))

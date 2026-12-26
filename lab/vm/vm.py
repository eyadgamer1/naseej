"""Create and drive this project's virtual machines with VMware's own vmcli and vmrun.

python lab/vm/vm.py create|start|stop|shot|type ...   (see main)
Everything lives in D:/NaseejLab/vms. No other virtual machine is touched.
"""
import argparse
import subprocess
import sys
import time
from pathlib import Path

LAB = Path("D:/NaseejLab")
VMS = LAB / "vms"
BIN = Path("C:/Program Files/VMware/VMware Workstation")
SEGMENT = "52 4e 41 53 45 45 4a 01-10 77 00 00 24 00 00 01"  # the isolated LAN segment; no host adapter, no route out

COMMON = {
    ".encoding": "UTF-8", "config.version": "8", "virtualHW.version": "21", "firmware": "bios",
    "pciBridge0.present": "TRUE", "vmci0.present": "TRUE", "hpet0.present": "TRUE",
    **{f"pciBridge{n}.{k}": v for n in (4, 5, 6, 7)  # one root port is too few for the seven cards of `targets`
       for k, v in {"present": "TRUE", "virtualDev": "pcieRootPort", "functions": "8"}.items()},
    "scsi0.present": "TRUE", "scsi0.virtualDev": "pvscsi", "scsi0:0.present": "TRUE",
    "usb.present": "FALSE", "sound.present": "FALSE", "floppy0.present": "FALSE", "svga.vramSize": "8388608",
    "isolation.tools.hgfs.disable": "TRUE", "mainMem.useNamedFile": "FALSE", "sched.mem.pshare.enable": "TRUE",
    "rtc.diffFromUTC": "0", "msg.autoAnswer": "TRUE", "answer.msg.uuid.altered": "I Copied It",
}


def nic(n: int, mac: str, kind: str) -> dict:
    d = {"present": "TRUE", "virtualDev": "vmxnet3", "addressType": "static", "address": mac, "startConnected": "TRUE"}
    d |= {"segment": {"connectionType": "pvn", "pvnID": SEGMENT, "noPromisc": "FALSE"},
          "hostonly": {"connectionType": "hostonly"}, "nat": {"connectionType": "nat"}}[kind]
    return {f"ethernet{n}.{k}": v for k, v in d.items()}


MACHINES = {
    "so": {"guestOS": "oraclelinux9-64", "memsize": "8192", "numvcpus": "4", "cpuid.coresPerSocket": "4",
           "disk": "200GB", "cd": str(LAB / "iso/so.iso"),
           **nic(0, "00:50:56:27:70:10", "hostonly"), **nic(1, "00:50:56:27:70:11", "segment")},
    "attacker": {"guestOS": "other6xlinux-64", "memsize": "512", "numvcpus": "1", "cd": str(VMS / "attacker/seed.iso"),
                 **nic(0, "00:50:56:27:70:20", "hostonly"), **nic(1, "00:50:56:27:70:21", "segment")},
    "targets": {"guestOS": "other6xlinux-64", "memsize": "768", "numvcpus": "2", "cd": str(VMS / "targets/seed.iso"),
                **nic(0, "00:50:56:27:70:30", "hostonly"),
                **{k: v for i in range(1, 7) for k, v in nic(i, f"00:50:56:27:70:3{i}", "segment").items()}},
}


def vmx(name: str) -> Path:
    if name not in MACHINES:
        sys.exit(f"{name} is not one of this project's machines")
    return VMS / name / f"{name}.vmx"


def cli(name: str, *args: str) -> str:
    r = subprocess.run([BIN / "vmcli.exe", str(vmx(name)), *args], capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(f"vmcli {args[:2]}: {r.stdout}{r.stderr}")
    return r.stdout


def run(*args: str, check: bool = True) -> str:
    r = subprocess.run([BIN / "vmrun.exe", "-T", "ws", *args], capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"vmrun {args[0]}: {r.stdout}{r.stderr}")
    return r.stdout


def create(name: str) -> None:
    f = vmx(name)
    if f.exists():
        sys.exit(f"{f} already exists")
    f.parent.mkdir(parents=True, exist_ok=True)
    m = dict(MACHINES[name])
    disk, cd = m.pop("disk", None), m.pop("cd", None)
    if disk:
        subprocess.run([BIN / "vmware-vdiskmanager.exe", "-c", "-s", disk, "-a", "lsilogic", "-t", "0",
                        str(f.parent / f"{name}.vmdk")], check=True, stdout=subprocess.DEVNULL)
    conf = COMMON | {"displayName": f"Naseej {name}", "scsi0:0.fileName": f"{name}.vmdk"} | m
    if cd:
        conf |= {"sata0.present": "TRUE", "sata0:1.present": "TRUE", "sata0:1.deviceType": "cdrom-image",
                 "sata0:1.fileName": cd}
    f.write_text("".join(f'{k} = "{v}"\n' for k, v in conf.items()), encoding="utf-8")
    print("created", f)


def shot(name: str, out: str) -> None:
    cli(name, "MKS", "captureScreenshot", str(Path(out).resolve()))


HID = {c: i + 4 for i, c in enumerate("abcdefghijklmnopqrstuvwxyz")} | {c: i + 30 for i, c in enumerate("1234567890")} | {
    "\n": 40, " ": 44, "-": 45, ".": 55, "/": 56}
NAMED = {"enter": 40, "esc": 41, "back": 42, "tab": 43, "space": 44, "right": 79, "left": 80, "down": 81, "up": 82}


def press(name: str, code: int, modifier: int = 0) -> None:
    cli(name, "MKS", "sendKeyEvent", hex(code << 16 | 7), str(modifier))  # 7 is the USB keyboard page


def type_text(name: str, text: str) -> None:
    """Only the characters above, so that a keyboard layout cannot change what is typed."""
    for c in text:
        code, shift = (31, True) if c == "@" else (HID[c.lower()], c.isupper())  # the installer sets a US layout
        press(name, code, 2 if shift else 0)
        time.sleep(0.03)


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("action", choices=["create", "start", "stop", "shot", "type", "key", "list"])
    p.add_argument("name", choices=MACHINES)
    p.add_argument("rest", nargs="*")
    a = p.parse_args()
    if a.action == "create":
        create(a.name)
    elif a.action == "start":
        run("start", str(vmx(a.name)), "nogui")
    elif a.action == "stop":
        if a.name == "so":
            run("stop", str(vmx(a.name)), "soft")
        else:  # the small machines have no VMware Tools; the delay lets ssh end before the machine does
            subprocess.run(["ssh", "-F", str(Path(__file__).with_name("ssh_config")), "-o", "BatchMode=yes", a.name,
                            "(sleep 1; poweroff) >/dev/null 2>&1 &"], check=True, timeout=30)
    elif a.action == "shot":
        shot(a.name, a.rest[0])
    elif a.action == "type":  # `env:NAME` types a value from .env without showing it
        for t in a.rest:
            if t.startswith("env:"):
                sys.path.insert(0, str(Path(__file__).parents[2] / "backend"))
                from naseej.config import read_env
                t = read_env()[t[4:]]
            type_text(a.name, t)
    elif a.action == "key":
        for k in a.rest:
            press(a.name, NAMED[k])
            time.sleep(0.1)
    elif a.action == "list":
        print(run("list"))


if __name__ == "__main__":
    main()

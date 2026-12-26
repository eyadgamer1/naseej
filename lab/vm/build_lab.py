"""Build the attacker and targets machines from Alpine's official cloud image.

uv run --with pycdlib python lab/vm/build_lab.py disks     convert the image, write the first-boot settings
uv run --with pycdlib python lab/vm/build_lab.py seeds     only write the first-boot settings again
uv run python lab/vm/build_lab.py provision attacker|targets    install Docker over a temporary NAT card
uv run python lab/vm/build_lab.py image                         build the lab image and copy it to both
uv run python lab/vm/build_lab.py isolate attacker|targets      remove the NAT card and restart
"""
import io
import json
import struct
import subprocess
import sys
import tarfile
import time
import zlib
from pathlib import Path

import vm
from naseej.config import inventory, read_env

BASE = vm.LAB / "base"
KEYS = vm.LAB / "keys"
HERE = Path(__file__).resolve().parent
ROLES = {"web-01": "web", "ssh-01": "ssh", "dns-01": "dns", "files-01": "files"}  # the others only start connections
IPS = {"attacker": "192.168.18.20", "targets": "192.168.18.30"}


def qcow2_to_raw(src: Path, out: Path) -> int:
    """Only what these images use: version 2 or 3, no backing file, no encryption."""
    data = src.read_bytes()
    magic, version, backing, _, bits, size, crypt, l1_size, l1_offset = struct.unpack(">4sIQIIQIIQ", data[:48])
    if magic != b"QFI\xfb" or version not in (2, 3) or backing or crypt:
        raise ValueError(f"{src.name} is not a plain qcow2 image")
    cluster = 1 << bits
    mask = 0x00FFFFFFFFFFFE00
    with open(out, "wb") as f:
        f.truncate(size)
        for i in range(l1_size):
            l2 = struct.unpack_from(">Q", data, l1_offset + 8 * i)[0] & mask
            if not l2:
                continue
            for j, entry in enumerate(struct.unpack_from(f">{cluster // 8}Q", data, l2)):
                at = (i * (cluster // 8) + j) * cluster
                if entry >> 62 & 1:  # compressed cluster
                    x = 62 - (bits - 8)
                    offset, sectors = entry & ((1 << x) - 1), (entry >> x & ((1 << (bits - 8)) - 1)) + 1
                    block = zlib.decompressobj(-15).decompress(data[offset:offset + sectors * 512], cluster)
                elif entry & mask and not entry & 1:
                    block = data[entry & mask:(entry & mask) + cluster]
                else:
                    continue
                f.seek(at)
                f.write(block[:max(0, size - at)])
    return size


def disk(name: str, raw: Path, size: int) -> None:
    folder = vm.VMS / name
    folder.mkdir(parents=True, exist_ok=True)
    flat = raw.with_suffix(".vmdk")
    flat.write_text(f'# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType="monolithicFlat"\n'
                    f'RW {size // 512} FLAT "{raw.name}" 0\nddb.virtualHWVersion = "21"\n'
                    f'ddb.adapterType = "lsilogic"\nddb.geometry.sectors = "63"\nddb.geometry.heads = "255"\n'
                    f'ddb.geometry.cylinders = "{size // 512 // 255 // 63}"\n')
    tool, target = vm.BIN / "vmware-vdiskmanager.exe", folder / f"{name}.vmdk"
    subprocess.run([tool, "-r", str(flat), "-t", "0", str(target)], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([tool, "-x", "6GB", str(target)], check=True, stdout=subprocess.DEVNULL)


def seed(name: str) -> None:
    """First-boot settings: our key, a fixed management address, Docker. No password is set anywhere."""
    import pycdlib
    key = (KEYS / "lab.pub").read_text().strip()
    user = "#cloud-config\n" + json.dumps({
        "disable_root": False, "ssh_pwauth": False, "hostname": f"naseej-{name}",
        "users": [{"name": "root", "ssh_authorized_keys": [key]}],
        # "*" means no password can ever match; the default "!" also locks out our key.
        "runcmd": [["sed", "-i", "s/^root:[^:]*:/root:*:/", "/etc/shadow"]],
        "growpart": {"mode": "auto", "devices": ["/"]}, "resize_rootfs": True})
    network = json.dumps({"version": 1, "config": [
        {"type": "physical", "name": "eth0", "subnets": [{"type": "static", "address": f"{IPS[name]}/24"}]}]})
    iso = pycdlib.PyCdlib()
    iso.new(interchange_level=3, joliet=3, rock_ridge="1.09", vol_ident="cidata")
    for file, text in (("meta-data", f"instance-id: naseej-{name}-2\nlocal-hostname: naseej-{name}\n"),
                       ("user-data", user), ("network-config", network)):
        body = text.encode()
        iso.add_fp(io.BytesIO(body), len(body), f"/{file.upper().replace('-', '')}.;1", rr_name=file,
                   joliet_path=f"/{file}")
    iso.write(str(vm.VMS / name / "seed.iso"))
    iso.close()


def disks() -> None:
    KEYS.mkdir(exist_ok=True)
    if not (KEYS / "lab").exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "naseej-lab", "-f", str(KEYS / "lab")],
                       check=True)
    source = next(BASE.glob("nocloud_alpine-*.qcow2"))
    raw = BASE / "alpine.raw"
    size = qcow2_to_raw(source, raw)
    for name in IPS:
        disk(name, raw, size)
        seed(name)
        vm.create(name)
    raw.unlink()


def ssh(name: str, command: str, stdin: bytes = b"", timeout: float = 600) -> str:
    r = subprocess.run(["ssh", "-F", str(HERE / "ssh_config"), name, command], input=stdin, capture_output=True,
                       timeout=timeout)
    out, err = (b.decode("utf-8", "replace") for b in (r.stdout, r.stderr))
    if r.returncode:
        raise RuntimeError(f"{name}: exit {r.returncode}: {out[-3000:]}{err[-3000:]}")
    return out


def put(name: str, text: str, path: str, mode: str = "644") -> None:
    ssh(name, f"mkdir -p {Path(path).parent.as_posix()} && umask 077 && cat > {path} && chmod {mode} {path}",
        text.encode())


def hosts_of(name: str) -> list[tuple[str, str, str, str]]:
    inv = inventory()
    if name == "attacker":
        return [("attacker", inv["others"]["attacker"]["ip"], "00:50:56:27:70:21", "attacker")]
    return [(h, d["ip"], f"00:50:56:27:70:3{i}", ROLES.get(h, "idle")) for i, (h, d) in
            enumerate(inv["hosts"].items(), 1)]


def provision(name: str) -> None:
    """Install Docker over the temporary NAT card. `isolate` removes that card afterwards."""
    ssh(name, f"date -u -s @{int(time.time())}")
    ssh(name, "card=$(ip -o link | grep -i '00:50:56:27:70:.f' | cut -d: -f2 | tr -d ' '); ip link set $card up; "
              "udhcpc -q -n -i $card")
    ssh(name, "apk add --no-cache docker util-linux-misc iproute2 && rc-update add docker default && "
              "rc-update add local default && service docker start")
    put(name, "".join(" ".join(h) + "\n" for h in hosts_of(name)), "/etc/naseej/hosts")
    put(name, f"export LAB_PASSWORD='{read_env()['LAB_PASSWORD']}'\n", "/etc/naseej/env", "600")
    put(name, (HERE / "start-lab.sh").read_text(), "/etc/local.d/naseej.start", "755")


def image() -> None:
    """Build the lab image once on the attacker machine, then copy it to the other over the management network."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        tar.add(HERE.parent / "image", ".")
    ssh("attacker", "docker build --network host -t naseej-lab:1 -", buf.getvalue())
    # Held in memory (about 80 MB): two ssh processes joined by a pipe hang on Windows.
    packed = subprocess.run(["ssh", "-F", str(HERE / "ssh_config"), "attacker", "docker save naseej-lab:1 | gzip -1"],
                            stdout=subprocess.PIPE, check=True).stdout
    ssh("targets", "gunzip | docker load", packed)


def isolate(name: str) -> None:
    """Take the NAT card away for good. After this the machine has no route out."""
    ssh(name, "(sleep 1; poweroff) >/dev/null 2>&1 &")
    f = vm.vmx(name)
    deadline = time.time() + 60
    while str(f).lower() in vm.run("list").lower():
        if time.time() > deadline:
            raise RuntimeError(f"{name} did not power off, so its settings were not changed")
        time.sleep(1)
    time.sleep(2)
    lines = f.read_text().replace('useNamedFile = "TRUE"', 'useNamedFile = "FALSE"').splitlines()
    nat = {line.split(".")[0] for line in lines if line.endswith('connectionType = "nat"')}
    f.write_text("\n".join(line for line in lines if line.split(".")[0] not in nat) + "\n")
    vm.run("start", str(f), "nogui")


if __name__ == "__main__":
    {"disks": disks, "seeds": lambda: [seed(n) for n in IPS], "image": image,
     "provision": lambda: provision(sys.argv[2]), "isolate": lambda: isolate(sys.argv[2])}[sys.argv[1]]()

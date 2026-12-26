"""Fetch a pinned copy of the public verifier. This script never executes it."""

from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

REV = "f1af5a76edaec3dc7330bad2a237c08b0f78fc1b"
URL = (
    "https://raw.githubusercontent.com/SHRINCS/shrincs-bip/" + REV + "/impl/shrincs.py"
)
DIGEST = "ce6c9188bf1dd2fd936decb1246c77a4548afecea51758f30126c6ed7596bead"


def fetch():
    dest = Path(__file__).resolve().with_name("shrincs.py")
    if dest.exists():
        data = dest.read_bytes()
    else:
        with urlopen(URL, timeout=30) as reply:
            data = reply.read(100000)
    if sha256(data).hexdigest() != DIGEST:
        raise SystemExit("SHA-256 mismatch. No file written.")
    if not dest.exists():
        with dest.open("xb") as f:
            f.write(data)
    print("Reference source matches the pinned SHA-256.")


if __name__ == "__main__":
    fetch()

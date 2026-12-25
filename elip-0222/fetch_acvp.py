"""Fetch NIST's ACVP test vectors for ML-KEM-768 (FIPS 203) and for P-521 into `acvp/`.

Source: usnistgov/ACVP-Server, `gen-val/json-files/<name>/internalProjection.json`,
pinned to `ACVP_COMMIT`. Only the test groups for the functions HKE uses are
kept; the test cases themselves are copied unmodified:

- ML-KEM-768: `KeyGen_internal`, `Encaps_internal`, `Decaps` and the encapsulation key check.
- P-521: the shared secret `Z`, the x coordinate of `d*Q`, of KAS-ECC (SP 800-56A);
  public keys `d*G` of ECDSA key generation; and public key validation of ECDSA.

    .venv/bin/python fetch_acvp.py
"""

import json
import urllib.request
from pathlib import Path

ACVP_COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"
URL = "https://raw.githubusercontent.com/usnistgov/ACVP-Server/{commit}/gen-val/json-files/{name}/internalProjection.json"
OUT = Path(__file__).with_name("acvp")

ML_KEM_FUNCTIONS = {None, "encapsulation", "decapsulation", "encapsulationKeyCheck"}

# ACVP file -> (output file, test groups to keep)
FILES = {
    "ML-KEM-keyGen-FIPS203": (
        "ML-KEM-768-keyGen.json",
        lambda g: g["parameterSet"] == "ML-KEM-768" and g.get("function") in ML_KEM_FUNCTIONS,
    ),
    "ML-KEM-encapDecap-FIPS203": (
        "ML-KEM-768-encapDecap.json",
        lambda g: g["parameterSet"] == "ML-KEM-768" and g.get("function") in ML_KEM_FUNCTIONS,
    ),
    "KAS-ECC-1.0": ("P-521-kas-ecc.json", lambda g: g.get("curve") == "P-521"),
    "ECDSA-KeyGen-FIPS186-5": ("P-521-keyGen.json", lambda g: g.get("curve") == "P-521"),
    "ECDSA-KeyVer-FIPS186-5": ("P-521-keyVer.json", lambda g: g.get("curve") == "P-521"),
}


def fetch(name: str) -> dict:
    with urllib.request.urlopen(URL.format(commit=ACVP_COMMIT, name=name)) as r:
        return json.load(r)


def main():
    OUT.mkdir(exist_ok=True)
    for name, (filename, keep) in FILES.items():
        data = fetch(name)
        data["testGroups"] = [g for g in data["testGroups"] if keep(g)]
        data["source"] = URL.format(commit=ACVP_COMMIT, name=name)
        path = OUT / filename
        path.write_text(json.dumps(data, indent=2) + "\n")
        print(f"wrote {path}: {sum(len(g['tests']) for g in data['testGroups'])} tests")


if __name__ == "__main__":
    main()

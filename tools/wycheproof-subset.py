#!/usr/bin/env python3
"""Extract the Wycheproof P-256 ECDH (ecpoint) and ECDSA SHA-256 verify cases
that fit one short APDU of the local crypto probe.

Input: a directory holding ecdh_secp256r1_ecpoint_test.json and
ecdsa_secp256r1_sha256_test.json from C2SP/wycheproof testvectors_v1 at the
given revision. Output: one JSON file with the source SHA-256 of each input,
the kept cases, and the count of cases dropped for APDU size.
"""
import argparse
import hashlib
import json
import pathlib

ECDH = "ecdh_secp256r1_ecpoint_test.json"
ECDSA = "ecdsa_secp256r1_sha256_test.json"
MAX_DATA = 250  # probe data bytes in one short APDU


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=pathlib.Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("-o", "--output", type=pathlib.Path, required=True)
    args = parser.parse_args()
    raw = {name: (args.source / name).read_bytes() for name in (ECDH, ECDSA)}
    ecdh_doc, ecdsa_doc = (json.loads(raw[name]) for name in (ECDH, ECDSA))
    ecdh = [{"tcId": t["tcId"], "comment": t["comment"], "public": t["public"],
             "private": t["private"], "shared": t["shared"], "result": t["result"]}
            for g in ecdh_doc["testGroups"] for t in g["tests"]]
    ecdsa, dropped = [], 0
    for group in ecdsa_doc["testGroups"]:
        w = group["publicKey"]["uncompressed"]
        for t in group["tests"]:
            size = len(w) // 2 + 1 + len(t["msg"]) // 2 + len(t["sig"]) // 2
            if size > MAX_DATA:
                dropped += 1
                continue
            ecdsa.append({"tcId": t["tcId"], "comment": t["comment"], "public": w,
                          "msg": t["msg"], "sig": t["sig"], "result": t["result"]})
    out = {
        "source": "https://github.com/C2SP/wycheproof/tree/" + args.revision + "/testvectors_v1",
        "revision": args.revision,
        "source_sha256": {name: hashlib.sha256(raw[name]).hexdigest() for name in raw},
        "ecdh_secp256r1_ecpoint": ecdh,
        "ecdsa_secp256r1_sha256": ecdsa,
        "ecdsa_dropped_for_apdu_size": dropped,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(out, indent=1) + "\n")
    print(f"WYCHEPROOF:SUBSET ecdh={len(ecdh)} ecdsa={len(ecdsa)} dropped={dropped} out={args.output}")


if __name__ == "__main__":
    main()

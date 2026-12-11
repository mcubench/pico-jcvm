#!/usr/bin/env python3
"""Extract Wycheproof ECDH (ecpoint) and ECDSA verify cases that fit the
short APDUs of the local crypto probe.

--set p256 (default): ecdh_secp256r1_ecpoint_test.json and
ecdsa_secp256r1_sha256_test.json; W travels in every ECDSA APDU.
--set p384-p521: the secp384r1/sha384 and secp521r1/sha512 files; ECDSA
cases are grouped by public key, which the probe receives once per group.
--set aes-gcm: aes_gcm_test.json; key, IV, AAD and ciphertext with tag
travel in one APDU.
Input is a directory holding those C2SP/wycheproof testvectors_v1 files at
the given revision. Output: one JSON file with the source SHA-256 of each
input, the kept cases, and the count of cases dropped for APDU size.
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
    parser.add_argument("--set", choices=("p256", "p384-p521", "aes-gcm"), default="p256")
    args = parser.parse_args()
    if args.set == "p384-p521":
        return large_curves(args)
    if args.set == "aes-gcm":
        return aes_gcm(args)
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


def aes_gcm(args):
    name = "aes_gcm_test.json"
    raw = (args.source / name).read_bytes()
    cases, dropped = [], 0
    for group in json.loads(raw)["testGroups"]:
        for t in group["tests"]:
            size = 3 + sum(len(t[f]) // 2 for f in ("key", "iv", "aad", "ct", "tag"))
            if size > MAX_DATA:
                dropped += 1
                continue
            cases.append({f: t[f] for f in ("tcId", "comment", "key", "iv", "aad", "msg",
                                             "ct", "tag", "result")})
    out = {
        "source": "https://github.com/C2SP/wycheproof/tree/" + args.revision + "/testvectors_v1",
        "revision": args.revision,
        "source_sha256": {name: hashlib.sha256(raw).hexdigest()},
        "aes_gcm": cases,
        "aes_gcm_dropped_for_apdu_size": dropped,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(out, indent=1) + "\n")
    print(f"WYCHEPROOF:SUBSET aes_gcm={len(cases)} dropped={dropped} out={args.output}")


def large_curves(args):
    curves = (("secp384r1", "sha384"), ("secp521r1", "sha512"))
    names = [f"ecdh_{c}_ecpoint_test.json" for c, _ in curves] + \
        [f"ecdsa_{c}_{h}_test.json" for c, h in curves]
    raw = {name: (args.source / name).read_bytes() for name in names}
    out = {
        "source": "https://github.com/C2SP/wycheproof/tree/" + args.revision + "/testvectors_v1",
        "revision": args.revision,
        "source_sha256": {name: hashlib.sha256(raw[name]).hexdigest() for name in names},
    }
    summary = []
    for curve, digest in curves:
        doc = json.loads(raw[f"ecdh_{curve}_ecpoint_test.json"])
        ecdh = [{"tcId": t["tcId"], "comment": t["comment"], "public": t["public"],
                 "private": t["private"], "shared": t["shared"], "result": t["result"]}
                for g in doc["testGroups"] for t in g["tests"]]
        doc = json.loads(raw[f"ecdsa_{curve}_{digest}_test.json"])
        groups, dropped = [], 0
        for group in doc["testGroups"]:
            tests = []
            for t in group["tests"]:
                if 2 + len(t["msg"]) // 2 + len(t["sig"]) // 2 > MAX_DATA:
                    dropped += 1
                    continue
                tests.append({"tcId": t["tcId"], "comment": t["comment"],
                              "msg": t["msg"], "sig": t["sig"], "result": t["result"]})
            if tests:
                groups.append({"public": group["publicKey"]["uncompressed"], "tests": tests})
        out[f"ecdh_{curve}_ecpoint"] = ecdh
        out[f"ecdsa_{curve}_{digest}"] = groups
        out[f"ecdsa_{curve}_dropped_for_apdu_size"] = dropped
        summary.append(f"{curve}: ecdh={len(ecdh)} ecdsa={sum(len(g['tests']) for g in groups)} "
                       f"groups={len(groups)} dropped={dropped}")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(out, indent=1) + "\n")
    print("WYCHEPROOF:SUBSET " + "; ".join(summary) + f" out={args.output}")


if __name__ == "__main__":
    main()

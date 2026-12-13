#!/usr/bin/env python3
"""Physical acceptance must match the on-card build identity and mode."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
READER = "Pico 2 CHOUPI CCID [JCVM CCID] (0123456789ABCDEF) 00 00"
SOURCE_ID = "88EDEF26DBD39CC9"
IMAGE_ID = "00112233445566778899AABBCCDDEEFF"


def run_case(root: Path, reply: str, mode: str = "normal",
             source_id: str = SOURCE_ID,
             actual_source_id: str | None = None,
             recorded_image: bytes = b"test image") -> subprocess.CompletedProcess[str]:
    fake = root / "fake"
    (fake / "tools").mkdir(parents=True, exist_ok=True)
    (fake / "build/arm").mkdir(parents=True, exist_ok=True)
    (fake / "build/apdu-timer").mkdir(parents=True, exist_ok=True)
    uf2 = fake / "build/arm/pico2_choupi.uf2"
    uf2.write_bytes(b"test image")
    recorded_hash = hashlib.sha256(recorded_image).hexdigest()
    (fake / "build/arm/build-provenance.txt").write_text(
        f"cplc_source_id=0x{source_id}\nprofile=max_crypto\n"
        f"image_build_id={IMAGE_ID}\nmode={mode}\n"
        f"{recorded_hash}  {uf2}\n")
    cplc = bytearray(42)
    cplc_hex = cplc.hex().upper()
    actual_source_id = actual_source_id or source_id
    cplc_hex = (cplc_hex[:60] + actual_source_id[8:] + cplc_hex[68:76] +
                actual_source_id[:8] + cplc_hex[84:])
    env_script = fake / "tools/env"
    env_script.write_text(f'''#!/usr/bin/env bash
set -eu
[[ "$1" == javac ]] && exit 0
[[ "$1" == java ]]
printf 'APDU:RESULT label=CPLC round=0 sw=9000 data=9F7F2A{cplc_hex} elapsed_ms=1\\n'
case "${{MOCK_IMAGE_REPLY}}" in
  missing) ;;
  *) printf 'APDU:RESULT label=IMAGE_IDENTITY round=0 sw=9000 data=DF7F1201%s%s elapsed_ms=1\\n' \\
       "${{MOCK_IMAGE_ID}}" "${{MOCK_IMAGE_MODE}}" ;;
esac
''')
    env_script.chmod(0o755)
    env = os.environ.copy()
    env.update(MOCK_IMAGE_REPLY=reply, MOCK_IMAGE_ID=IMAGE_ID,
               MOCK_IMAGE_MODE="01" if mode == "diagnostic" else "00")
    if reply == "wrong-id":
        env["MOCK_IMAGE_ID"] = "FF" * 16
    elif reply == "wrong-mode":
        env["MOCK_IMAGE_MODE"] = "01" if mode == "normal" else "00"
    script = f'''
source "{ROOT / "tools/common.sh"}"
repo_root="{fake}"
physical_identity "{READER}" "{root / "identity.log"}"
'''
    return subprocess.run(["bash", "-c", script], text=True,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          env=env)


def main() -> int:
    checks = 0
    (ROOT / "build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as temporary:
        root = Path(temporary)
        result = run_case(root, "missing")
        assert result.returncode != 0, f"CPLC-only response accepted:\n{result.stdout}"
        checks += 1
        result = run_case(root, "match")
        assert result.returncode == 0 and f"image_build_id={IMAGE_ID}" in result.stdout, result.stdout
        checks += 1
        result = run_case(root, "diagnostic", "diagnostic")
        assert result.returncode == 0 and "mode=diagnostic" in result.stdout, result.stdout
        checks += 1
        for reply in ("wrong-id", "wrong-mode"):
            result = run_case(root, reply)
            assert result.returncode != 0, f"{reply} accepted:\n{result.stdout}"
            checks += 1
        result = run_case(root, "match", actual_source_id="0000000000000000")
        assert result.returncode != 0 and "token image" in result.stdout, result.stdout
        checks += 1
        result = run_case(root, "match", recorded_image=b"different image")
        assert result.returncode != 0 and "UF2 hash does not match" in result.stdout, result.stdout
        checks += 1
    print(f"TEST:SUMMARY pass={checks} fail=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

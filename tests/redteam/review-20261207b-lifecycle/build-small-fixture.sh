#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${here}/../../.." && pwd)"
out="${repo_root}/build/review-20261207b-lifecycle/small"
source_root="${here}/small-src"
build_dir="${out}/fixture"
api_classes="${SIO_REVIEW_API_CLASSES:-${repo_root}/build/review-20261207-semantics/pc-b25e7ded/javacard-api}"
kit="$("${repo_root}/tools/fixture-path" toolchain.jc305)"
java8_home="${JAVA8_HOME:-${repo_root}/.local-toolchain/java8}"
rm -rf "${build_dir}"
mkdir -p "${build_dir}"/{contract-classes,contract-cap,contract-exp,service-classes,service-cap,client-classes,client-cap}
"${repo_root}/tools/env" "${java8_home}/bin/javac" -source 1.7 -target 1.7 -Xlint:-options \
  -classpath "${kit}/lib/api_classic.jar" -d "${build_dir}/contract-classes" \
  "${source_root}/contract"/*.java
converter=(env "JAVA_HOME=${java8_home}" "PATH=${java8_home}/bin:${PATH}"
  "${repo_root}/tools/env" java "-Duser.home=${build_dir}" "-Djc.home=${kit}"
  -cp "${kit}/lib/tools.jar" com.sun.javacard.converter.Main -nobanner -i
  -exportpath "${kit}/api_export_files:${build_dir}/contract-exp")
"${converter[@]}" -classdir "${build_dir}/contract-classes" -d "${build_dir}/contract-cap" -out CAP \
  sio.contract 0xA0:0x00:0x00:0x01:0x51:0x00:0x00:0x02 1.0
"${converter[@]}" -classdir "${build_dir}/contract-classes" -d "${build_dir}/contract-exp" -out EXP \
  sio.contract 0xA0:0x00:0x00:0x01:0x51:0x00:0x00:0x02 1.0
"${repo_root}/tools/env" "${java8_home}/bin/javac" -source 1.7 -target 1.7 -Xlint:-options \
  -classpath "${kit}/lib/api_classic.jar:${api_classes}:${build_dir}/contract-classes" \
  -d "${build_dir}/service-classes" "${source_root}/service"/*.java
"${converter[@]}" -classdir "${build_dir}/service-classes" \
  -exportpath "${kit}/api_export_files:${api_classes}:${build_dir}/contract-exp" \
  -d "${build_dir}/service-cap" -out CAP \
  -applet 0xA0:0x00:0x00:0x01:0x51:0x00:0x00:0x03:0x01 \
  sio.service.ServiceApplet sio.service 0xA0:0x00:0x00:0x01:0x51:0x00:0x00:0x03 1.0
"${repo_root}/tools/env" "${java8_home}/bin/javac" -source 1.7 -target 1.7 -Xlint:-options \
  -classpath "${kit}/lib/api_classic.jar:${build_dir}/contract-classes" \
  -d "${build_dir}/client-classes" "${source_root}/client"/*.java
"${converter[@]}" -classdir "${build_dir}/client-classes" \
  -exportpath "${kit}/api_export_files:${build_dir}/contract-exp" \
  -d "${build_dir}/client-cap" -out CAP \
  -applet 0xA0:0x00:0x00:0x01:0x51:0x00:0x00:0x04:0x01 \
  sio.client.ClientApplet sio.client 0xA0:0x00:0x00:0x01:0x51:0x00:0x00:0x04 1.0
python3 -I - "${build_dir}" <<'PY'
from pathlib import Path
from zipfile import ZipFile
import sys
root = Path(sys.argv[1])
caps = [root / "contract-cap/sio/contract/javacard/contract.cap",
        root / "service-cap/sio/service/javacard/service.cap",
        root / "client-cap/sio/client/javacard/client.cap"]
for path in caps:
    with ZipFile(path) as cap:
        assert any(n.endswith("/Descriptor.cap") for n in cap.namelist()), path
print("FIXTURE:PASS " + " ".join(str(p) for p in caps))
PY

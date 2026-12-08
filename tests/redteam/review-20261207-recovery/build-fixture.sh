#!/usr/bin/env bash
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${here}/../../.." && pwd)"
base="${repo_root}/build/review-20261207-recovery"
kit="$("${repo_root}/tools/fixture-path" toolchain.jc305)"
java8_home="${JAVA8_HOME:-${repo_root}/.local-toolchain/java8}"
rm -rf "${base}/classes" "${base}/cap" "${base}/jca"
mkdir -p "${base}/classes" "${base}/cap" "${base}/jca"
"${repo_root}/tools/env" "${java8_home}/bin/javac" \
  -source 1.7 -target 1.7 -Xlint:-options \
  -classpath "${kit}/lib/api_classic.jar" \
  -d "${base}/classes" "${here}/source/recoveryprobe"/*.java
convert=(
  env "JAVA_HOME=${java8_home}" "PATH=${java8_home}/bin:${PATH}"
  "${repo_root}/tools/env" java "-Duser.home=${base}" "-Djc.home=${kit}"
  -cp "${kit}/lib/tools.jar" com.sun.javacard.converter.Main -nobanner -i
)
"${convert[@]}" -classdir "${base}/classes" \
  -exportpath "${kit}/api_export_files" \
  -d "${base}/cap" -out CAP JCA \
  -applet 0xA0:0x00:0x00:0x62:0x03:0xF1:0x01:0x01 \
  recoveryprobe.RecoveryProbe recoveryprobe \
  0xA0:0x00:0x00:0x62:0x03:0xF1:0x01 1.0
mv "${base}/cap/recoveryprobe/javacard/recoveryprobe.jca" "${base}/jca/recoveryprobe.jca"
sha256sum "${here}/source/recoveryprobe/RecoveryProbe.java" \
  "${base}/cap/recoveryprobe/javacard/recoveryprobe.cap"

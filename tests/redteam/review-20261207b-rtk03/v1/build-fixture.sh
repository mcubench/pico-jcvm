#!/usr/bin/env bash
set -euxo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "${here}/../../../.." && pwd)"
base="${repo_root}/build/review-20261207b-rtk03/v1"
kit="$("${repo_root}/tools/fixture-path" toolchain.jc305)"
java8_home="${JAVA8_HOME:-${repo_root}/.local-toolchain/java8}"
rm -rf "${base}/classes" "${base}/cap" "${base}/jca" "${base}/exp"
mkdir -p "${base}"/{classes,cap,jca,exp}/{lib,attack,control} "${base}/classes/export"
convert=(env "JAVA_HOME=${java8_home}" "PATH=${java8_home}/bin:${PATH}"
  "${repo_root}/tools/env" java "-Duser.home=${base}" "-Djc.home=${kit}"
  -cp "${kit}/lib/tools.jar" com.sun.javacard.converter.Main -nobanner -i)
"${repo_root}/tools/env" "${java8_home}/bin/javac" -source 1.7 -target 1.7 -Xlint:-options \
  -classpath "${kit}/lib/api_classic.jar" -d "${base}/classes/export" \
  "${here}/source/rtklib/ArrayFactory.java" "${here}/source/rtklib/T.java"
"${convert[@]}" -classdir "${base}/classes/export" -exportpath "${kit}/api_export_files" \
  -d "${base}/exp" -out EXP rtklib 0xA0:0x00:0x00:0x01:0x53:0x00:0x00:0x01 1.0
"${repo_root}/tools/env" "${java8_home}/bin/javac" -source 1.7 -target 1.7 -Xlint:-options \
  -classpath "${kit}/lib/api_classic.jar" -d "${base}/classes/lib" "${here}/source/rtklib"/*.java
"${convert[@]}" -classdir "${base}/classes/export" -exportpath "${kit}/api_export_files" \
  -d "${base}/cap/purelib" -out CAP rtklib 0xA0:0x00:0x00:0x01:0x53:0x00:0x00:0x01 1.0
"${convert[@]}" -classdir "${base}/classes/lib" -exportpath "${kit}/api_export_files" \
  -d "${base}/cap/appletlib" -out CAP JCA \
  -applet 0xA0:0x00:0x00:0x01:0x53:0x00:0x00:0x01:0x01 \
  rtklib.LibraryApplet rtklib 0xA0:0x00:0x00:0x01:0x53:0x00:0x00:0x01 1.0
mv "${base}/cap/appletlib/rtklib/javacard/rtklib.jca" "${base}/jca/lib.jca"
python3 -I "${base}/compose_library.py"
"${repo_root}/tools/env" "${java8_home}/bin/javac" -source 1.7 -target 1.7 -Xlint:-options \
  -classpath "${kit}/lib/api_classic.jar:${base}/classes/lib" \
  -d "${base}/classes/attack" "${here}/source/rtkattack"/*.java
"${convert[@]}" -classdir "${base}/classes/attack" -exportpath "${kit}/api_export_files:${base}/exp" \
  -d "${base}/cap/attack" -out CAP JCA \
  -applet 0xA0:0x00:0x00:0x01:0x53:0x00:0x00:0x02:0x01 \
  rtkattack.AttackApplet rtkattack 0xA0:0x00:0x00:0x01:0x53:0x00:0x00:0x02 1.0
mv "${base}/cap/attack/rtkattack/javacard/rtkattack.jca" "${base}/jca/attack.jca"
"${repo_root}/tools/env" "${java8_home}/bin/javac" -source 1.7 -target 1.7 -Xlint:-options \
  -classpath "${kit}/lib/api_classic.jar:${base}/classes/lib" \
  -d "${base}/classes/control" "${here}/source/rtkcontrol"/*.java
"${convert[@]}" -classdir "${base}/classes/control" -exportpath "${kit}/api_export_files:${base}/exp" \
  -d "${base}/cap/control" -out CAP JCA \
  -applet 0xA0:0x00:0x00:0x01:0x53:0x00:0x00:0x03:0x01 \
  rtkcontrol.ControlApplet rtkcontrol 0xA0:0x00:0x00:0x01:0x53:0x00:0x00:0x03 1.0
mv "${base}/cap/control/rtkcontrol/javacard/rtkcontrol.jca" "${base}/jca/control.jca"
sha256sum "${base}/cap/lib/rtklib/javacard/rtklib.cap" \
  "${base}/cap/attack/rtkattack/javacard/rtkattack.cap" \
  "${base}/cap/control/rtkcontrol/javacard/rtkcontrol.cap"

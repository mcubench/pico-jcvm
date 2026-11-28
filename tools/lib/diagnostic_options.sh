# Shared by the ARM and PC build wrappers.
diagnostic_cmake_args=()
for feature in TELEMETRY PROFILING TEST_HOOKS; do
  option="CHOUPI_ENABLE_${feature}"
  value="${!option:-OFF}"
  case "${value}" in
    ON|OFF) ;;
    *) die "${option} must be ON or OFF" ;;
  esac
  printf -v "${option}" '%s' "${value}"
  diagnostic_cmake_args+=("-D${option}=${value}")
done

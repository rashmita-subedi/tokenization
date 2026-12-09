#!/usr/bin/env bash
# Runs EVERYTHING, from a clean checkout to a verdict:
#
#   1. prerequisites   Java 21, Docker (running), openssl, keytool
#   2. build + tests   all four modules (token-broker-java, bank-vault, tokenization-agent, pi-validation) with their
#                      unit tests, through the parent pom.xml
#   3. end to end      e2e/run-e2e.sh            single-broker mode (one neutral broker holds the whole key)
#                      e2e/run-e2e.sh --threshold the production design: three banks generate the key by DKG, share
#                                                  services (any 2 of 3), a token registry with NO key
#   4. summary         one line per stage; exit code 0 only if every stage passed
#
# If a module's jar is in use by a running process (for example a vault or broker you started by hand), Windows will
# not let Maven replace it. The script then builds a copy of the sources in .build/ and tests those jars, so your
# running services and their jars are never touched.
#
# Usage:  ./run-all.sh                      everything
#         ./run-all.sh --no-unit            skip the unit tests (build only, then end to end)
#         ./run-all.sh --no-e2e             build and unit tests only
#         ./run-all.sh --mode=single        only one end-to-end mode (single | threshold | both, default both)
#         ./run-all.sh --separate-build     always build in .build/ (never touch */target)
#
# Logs: run-all-logs/<date-time>/ (build.log, e2e-single.log, e2e-threshold.log, and each run's service logs).
set -uo pipefail

UNIT=1 E2E=1 MODE=both SEPARATE=0
for a in "$@"; do
  case "$a" in
    --no-unit) UNIT=0 ;;
    --no-e2e) E2E=0 ;;
    --mode=single|--mode=threshold|--mode=both) MODE=${a#--mode=} ;;
    --separate-build) SEPARATE=1 ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "Unknown option $a (see ./run-all.sh --help)"; exit 2 ;;
  esac
done

mixed() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }
ROOT=$(mixed "$(cd "$(dirname "$0")" && pwd)")
cd "$ROOT" || exit 2
MODULES=(token-broker-java bank-vault tokenization-agent pi-validation)
STAMP=$(date +%Y%m%d-%H%M%S)
LOGS="$ROOT/run-all-logs/$STAMP"
mkdir -p "$LOGS"
START=$(date +%s)
declare -a SUMMARY=()
FAILED=0

say()  { printf '\n\033[1m=== %s\033[0m\n' "$*"; }
ok()   { SUMMARY+=("PASS  $1"); echo "PASS  $1"; }
bad()  { SUMMARY+=("FAIL  $1"); echo "FAIL  $1"; FAILED=$((FAILED + 1)); }
finish() {
  say "Summary  ($(( ($(date +%s) - START) / 60 )) min, logs in run-all-logs/$STAMP)"
  printf '%s\n' "${SUMMARY[@]}"
  if [ "$FAILED" -eq 0 ]; then echo; echo "ALL STAGES PASSED"; exit 0; fi
  echo; echo "$FAILED STAGE(S) FAILED"; exit 1
}

# ------------------------------------------------------------------ 1. prerequisites
say "1. Prerequisites"
need() { if command -v "$1" >/dev/null 2>&1; then echo "  $1: $(command -v "$1")"; else bad "prerequisite: $1 not found ($2)"; fi; }
need java "Java 21 JDK"
need keytool "comes with the JDK"
need openssl "Git for Windows includes it"
if [ "$E2E" -eq 1 ]; then
  need docker "Docker Desktop"
  if command -v docker >/dev/null 2>&1 && ! docker info >/dev/null 2>&1; then bad "prerequisite: Docker is installed but not running"; fi
fi
JV=$(java -version 2>&1 | sed -n 's/.*version "\([0-9]*\).*/\1/p' | head -1)
if [ -n "$JV" ] && [ "$JV" -lt 21 ]; then bad "prerequisite: Java $JV found, 21 or newer needed"; else echo "  Java $JV"; fi
[ "$FAILED" -eq 0 ] && ok "prerequisites" || finish

# ------------------------------------------------------------------ 2. build + unit tests
say "2. Build$([ "$UNIT" -eq 1 ] && echo " and unit tests") (all modules)"
# Command lines of running java processes, to see whether any of our jars is in use.
running_java() {
  if command -v powershell.exe >/dev/null 2>&1; then
    powershell.exe -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='java.exe'\" | ForEach-Object { \$_.CommandLine }" 2>/dev/null
  else
    ps -eo args 2>/dev/null | grep -i '[j]ava'
  fi
}
if [ "$SEPARATE" -eq 0 ]; then
  IN_USE=$(running_java | tr '\\' '/' | grep -ioE "($(IFS='|'; echo "${MODULES[*]}"))/target/[^ \"]*\.jar" | sort -u)
  if [ -n "$IN_USE" ]; then
    echo "  In use by running processes (left alone):"; echo "$IN_USE" | sed 's/^/    /'
    echo "  -> building a copy in .build/ instead"
    SEPARATE=1
  fi
fi
BUILD_ROOT=$ROOT
if [ "$SEPARATE" -eq 1 ]; then
  BUILD_ROOT=$ROOT/.build
  rm -rf "$BUILD_ROOT" && mkdir -p "$BUILD_ROOT"
  tar --exclude='*/target' --exclude='*/data' -cf - pom.xml "${MODULES[@]}" | (cd "$BUILD_ROOT" && tar -xf -)
fi
MVN_ARGS=(-f "$BUILD_ROOT/pom.xml" -B package)
[ "$UNIT" -eq 0 ] && MVN_ARGS+=(-DskipTests)
echo "  mvnw ${MVN_ARGS[*]}   (log: build.log)"
if (cd "$BUILD_ROOT/token-broker-java" && ./mvnw "${MVN_ARGS[@]}") > "$LOGS/build.log" 2>&1; then
  if [ "$UNIT" -eq 1 ]; then
    for m in "${MODULES[@]}"; do
      totals=$(cat "$BUILD_ROOT/$m"/target/surefire-reports/*.txt 2>/dev/null \
        | sed -n 's/^Tests run: \([0-9]*\), Failures: \([0-9]*\), Errors: \([0-9]*\), Skipped: \([0-9]*\).*/\1 \2 \3 \4/p' \
        | awk '{r+=$1; f+=$2+$3; s+=$4} END {printf "%d run, %d failed, %d skipped", r, f, s}')
      ok "unit tests $m: $totals"
    done
  else
    ok "build (unit tests skipped)"
  fi
else
  grep -E "Tests run:.*(Failures: [1-9]|Errors: [1-9])|<<< FAIL|\[ERROR\]" "$LOGS/build.log" | head -25
  bad "build / unit tests (see run-all-logs/$STAMP/build.log)"
  finish
fi
export BROKER_JAR="$BUILD_ROOT/token-broker-java/target/token-broker.jar" \
       VAULT_JAR="$BUILD_ROOT/bank-vault/target/bank-vault-0.1.0.jar" \
       AGENT_JAR="$BUILD_ROOT/tokenization-agent/target/tokenization-agent-0.1.0.jar" \
       VALIDATION_JAR="$BUILD_ROOT/pi-validation/target/pi-validation-0.1.0.jar"

# ------------------------------------------------------------------ 3. end to end
e2e() {     # name, extra args
  local name=$1; shift
  say "3. End to end: $name   (log: e2e-$name.log)"
  local out="$LOGS/e2e-$name.log"
  E2E_WORK="$LOGS/work-$name" bash "$ROOT/e2e/run-e2e.sh" "$@" > "$out" 2>&1
  local rc=$? passed failed
  passed=$(grep -cE '^PASS' "$out"); failed=$(grep -cE '^FAIL' "$out")
  grep -E '^FAIL' "$out" | head -20
  if [ "$rc" -eq 0 ] && grep -q "END-TO-END: ALL PASSED" "$out"; then
    ok "end to end, $name: $passed checks passed"
  else
    tail -15 "$out"
    bad "end to end, $name: $passed passed, $failed failed, exit $rc"
  fi
}
if [ "$E2E" -eq 1 ]; then
  [ "$MODE" != threshold ] && e2e single
  [ "$MODE" != single ] && e2e threshold --threshold
fi

finish

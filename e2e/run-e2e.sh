#!/usr/bin/env bash
# End-to-end test of the WHOLE system in PRODUCTION mode, on one machine:
#
#   client module --mTLS--> [pi-validation] --mTLS--> SCB agent --mTLS--> SCB bank vault (PostgreSQL, keys in OpenBao)
#                                                        |  \--mTLS--> token broker (OPRF key in OpenBao, pinned certs)
#   client module --mTLS--> NIC agent --mTLS--> NIC bank vault                 /
#                              \--------------------mTLS------------------------
#   both agents --TLS--> central (a recording stand-in)
#
# Every service runs with its production checks ON (BROKER_PRODUCTION, the vault's prod profile, the agent's prod
# profile, PI_VALIDATION_PRODUCTION), so a configuration that is not fit for production fails here too.
#
# Needs: Docker (OpenBao and PostgreSQL containers), Java 21, openssl, keytool, and the four jars built:
#   token-broker-java/mvnw -f pom.xml package -DskipTests        (from the Tokenization folder)
#
# Usage: e2e/run-e2e.sh            (leaves nothing running; logs stay in e2e/work)
#        e2e/run-e2e.sh --keep     (manual testing: starts everything, runs no checks, writes e2e/work/manual.env
#                                   and keeps running until Ctrl+C; see e2e/MANUAL_TESTING.md)
#        e2e/run-e2e.sh --threshold [--keep]
#                                  (threshold OPRF: the 3 banks generate key shares by DKG, any 2 of 3 needed.     Three
#                                   share services (SCB, NIC, B3) and a token registry that holds no key replace the single
#                                   broker; see e2e/THRESHOLD_TESTING.md)
set -euo pipefail
KEEP=0 THRESHOLD=0
for a in "$@"; do
  case "$a" in
    --keep) KEEP=1 ;;
    --threshold) THRESHOLD=1 ;;
    *) echo "Unknown option $a (use --keep and/or --threshold)"; exit 2 ;;
  esac
done

mixed() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }
ROOT=$(mixed "$(cd "$(dirname "$0")/.." && pwd)")
WORK=$(mixed "${E2E_WORK:-$ROOT/e2e/work}")
export MSYS_NO_PATHCONV=1            # Git Bash: do not rewrite "/CN=..." or container paths
PW=changeit

BROKER_JAR=${BROKER_JAR:-$ROOT/token-broker-java/target/token-broker.jar}   # overridable, e.g. while a manual broker runs from it
VAULT_JAR=${VAULT_JAR:-$ROOT/bank-vault/target/bank-vault-0.1.0.jar}
AGENT_JAR=${AGENT_JAR:-$ROOT/tokenization-agent/target/tokenization-agent-0.1.0.jar}
VALIDATION_JAR=${VALIDATION_JAR:-$ROOT/pi-validation/target/pi-validation-0.1.0.jar}
for j in "$BROKER_JAR" "$VAULT_JAR" "$AGENT_JAR" "$VALIDATION_JAR"; do
  [ -f "$j" ] || { echo "Missing $j: build first (token-broker-java/mvnw -f pom.xml package -DskipTests)"; exit 2; }
done

export BROKER_PORT=18095 CENTRAL_PORT=18081 VAULT_SCB_PORT=18093 VAULT_NIC_PORT=18193 \
       AGENT_SCB_PORT=18091 AGENT_NIC_PORT=18191 VALIDATION_PORT=18092
BAO_PORT=18200 PG_PORT=15432
SHARE_SCB_PORT=18096 SHARE_NIC_PORT=18196 SHARE_B3_PORT=18296     # threshold mode: the banks' share services
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  docker rm -f e2e-bao e2e-pg >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap "exit 130" INT TERM HUP     # Ctrl+C or kill also runs cleanup (via EXIT)

step() { printf '\n=== %s\n' "$*"; }

# Starts a background process with a log file and waits for Spring's "Started" line (or the given pattern).
start() {
  local name=$1 pattern=$2; shift 2
  "$@" > "$WORK/logs/$name.log" 2>&1 &
  PIDS+=($!)
  local pid=$! i
  for i in $(seq 1 90); do
    if grep -qE "$pattern" "$WORK/logs/$name.log"; then echo "  $name up"; return 0; fi
    if ! kill -0 "$pid" 2>/dev/null; then echo "  $name FAILED to start:"; tail -30 "$WORK/logs/$name.log"; exit 1; fi
    sleep 1
  done
  echo "  $name did not start in 90s"; tail -30 "$WORK/logs/$name.log"; exit 1
}

key() { openssl rand -hex 24; }
sha() { printf '%s' "$1" | sha256sum | cut -c1-64; }

rm -rf "$WORK"; mkdir -p "$WORK/pki" "$WORK/logs" "$WORK/broker/config" "$WORK/broker/data"
cd "$WORK"

# ---------------------------------------------------------------------------------------------------------- PKI
step "Certificates (one test CA; every service gets a server+client certificate for localhost)"
cd pki
openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.pem -days 2 -subj "/CN=E2E Test CA" 2>/dev/null
cert() {
  local n=$1 ca=${2:-ca}
  openssl req -newkey rsa:2048 -nodes -keyout "$n.key" -out "$n.csr" -subj "/CN=$n" 2>/dev/null
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' > "$n.ext"
  openssl x509 -req -in "$n.csr" -CA "$ca.pem" -CAkey "$ca.key" -CAcreateserial -out "$n.pem" -days 2 -extfile "$n.ext" 2>/dev/null
  openssl pkcs12 -export -in "$n.pem" -inkey "$n.key" -certfile "$ca.pem" -name "$n" -out "$n.p12" -passout "pass:$PW"
}
for n in broker central vault-scb vault-nic agent-scb agent-nic client-module validation; do cert "$n"; done
[ "$THRESHOLD" -eq 1 ] && for n in share-scb share-nic share-b3; do cert "$n"; done
openssl req -x509 -newkey rsa:2048 -nodes -keyout rogue-ca.key -out rogue-ca.pem -days 2 -subj "/CN=Rogue CA" 2>/dev/null
cert rogue rogue-ca
keytool -importcert -noprompt -alias ca -file ca.pem -keystore trust.p12 -storetype PKCS12 -storepass "$PW" >/dev/null
cd ..
echo "  done"

# ------------------------------------------------------------------------------------------- OpenBao + PostgreSQL
step "OpenBao (TLS) and PostgreSQL in Docker"
docker rm -f e2e-bao e2e-pg >/dev/null 2>&1 || true
docker run -d --name e2e-bao -p $BAO_PORT:8200 openbao/openbao:2 \
  server -dev -dev-tls -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200 >/dev/null
docker run -d --name e2e-pg -e POSTGRES_PASSWORD=pg -p $PG_PORT:5432 postgres:16-alpine >/dev/null
for i in $(seq 1 60); do
  BAO_CA=$(docker logs e2e-bao 2>&1 | grep -o "/tmp/vault-tls[0-9]*/vault-ca.pem" | head -1 || true)
  [ -n "$BAO_CA" ] && docker exec e2e-pg pg_isready -U postgres >/dev/null 2>&1 && break
  sleep 1
done
docker cp "e2e-bao:$BAO_CA" pki/bao-ca.pem
for i in $(seq 1 30); do docker exec e2e-pg psql -U postgres -c "CREATE DATABASE vault_scb" >/dev/null 2>&1 && break; sleep 1; done
docker exec e2e-pg psql -U postgres -c "CREATE DATABASE vault_nic" >/dev/null
BAO="https://localhost:$BAO_PORT"
echo "  OpenBao at $BAO, PostgreSQL databases vault_scb and vault_nic"

# --------------------------------------------------------------------------------------------------------- broker
bao() { docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT="$BAO_CA" -e BAO_TOKEN=root e2e-bao bao "$@"; }
add_bank() { java -jar "$BROKER_JAR" add-bank "$1" --cert="$WORK/pki/agent-$(echo "$1" | tr A-Z a-z).pem" | sed -n "s/^API key for $1.*: //p"; }
cd broker
BROKER_KEY_SCB=$(add_bank SCB)
BROKER_KEY_NIC=$(add_bank NIC)
if [ "$THRESHOLD" -eq 0 ]; then
  HEX=$(java -jar "$BROKER_JAR" init-key --print-openbao | grep -o "kv put .*" | sed 's/.*=//')
  bao kv put secret/token-broker oprf_private_key_hex="$HEX" >/dev/null
  unset HEX
  step "Token broker: OPRF key in OpenBao, two banks with pinned certificates, production mode"
  start broker "production mode checks passed" env BROKER_PRODUCTION=true PORT=$BROKER_PORT TLS_ENABLED=true TLS_CLIENT_AUTH=need \
    TLS_KEYSTORE="$WORK/pki/broker.p12" TLS_KEYSTORE_PASSWORD=$PW TLS_TRUSTSTORE="$WORK/pki/trust.p12" TLS_TRUSTSTORE_PASSWORD=$PW \
    KEY_PROVIDER=openbao BAO_ADDR=$BAO BAO_CACERT="$WORK/pki/bao-ca.pem" BAO_TOKEN=root \
    java -jar "$BROKER_JAR"
  cd ..
else
  step "Key ceremony: distributed key generation (DKG) by SCB, NIC and B3, any 2 of 3 needed; nobody ever holds the key"
  # In production every bank runs its own steps on its own machine with its own PRIVATE folder, and the public
  # ceremony files are copied between the banks. Here one folder plays the shared ceremony folder.
  CEREMONY=$WORK/ceremony
  dkg() { java -jar "$BROKER_JAR" dkg "$@"; }
  dkg init --dir="$CEREMONY" --threshold=2 --member=SCB=https://localhost:$SHARE_SCB_PORT \
    --member=NIC=https://localhost:$SHARE_NIC_PORT --member=B3=https://localhost:$SHARE_B3_PORT > "$WORK/logs/dkg.log"
  for b in SCB NIC B3; do dkg keys --dir="$CEREMONY" --bank=$b --state="$WORK/dkg-private-$(echo $b | tr A-Z a-z)" >> "$WORK/logs/dkg.log"; done
  # Without --confirm, round1 only prints the key-set fingerprint the banks compare over a separate channel.
  DKG_FP=$(dkg round1 --dir="$CEREMONY" --bank=SCB --state="$WORK/dkg-private-scb" 2>&1 | sed -n 's/.*--confirm=//p' || true)
  echo "  key-set fingerprint confirmed by all three banks: $DKG_FP"
  for r in round1 round2 round3; do
    for b in SCB NIC B3; do
      dkg $r --dir="$CEREMONY" --bank=$b --state="$WORK/dkg-private-$(echo $b | tr A-Z a-z)" \
        $([ $r = round1 ] && echo "--confirm=$DKG_FP") >> "$WORK/logs/dkg.log" 2>&1
    done
    echo "  $r: done by SCB, NIC and B3"
  done
  dkg finish --dir="$CEREMONY" | tee -a "$WORK/logs/dkg.log" | sed 's/^/  /'
  SHARES_FILE=$CEREMONY/shares.json
  KEY_FINGERPRINT=$(sed -n 's/^Key fingerprint: //p' "$WORK/logs/dkg.log" | tail -1)
  # Each bank loads only its own share into its OpenBao (here: one OpenBao container, one path per bank), then deletes
  # the share file. The whole key was never computed, so there is nothing else to destroy.
  i=1
  for b in SCB NIC B3; do
    lb=$(echo "$b" | tr A-Z a-z)
    bao kv put "secret/token-broker-share-$lb" oprf_private_key_hex="$(cat "$WORK/dkg-private-$lb/share-$i-$b.hex")" >/dev/null
    rm "$WORK/dkg-private-$lb/share-$i-$b.hex"
    i=$((i + 1))
  done
  echo "  each bank loaded its own share into its OpenBao path (secret/token-broker-share-<bank>) and deleted the file"

  step "Token registry (BROKER_MODE=registry): issues global customer IDs, holds NO key"
  start registry "Started TokenBrokerApplication" env BROKER_PRODUCTION=true BROKER_MODE=registry SHARES_FILE="$SHARES_FILE" \
    PORT=$BROKER_PORT TLS_ENABLED=true TLS_CLIENT_AUTH=need TLS_KEYSTORE="$WORK/pki/broker.p12" TLS_KEYSTORE_PASSWORD=$PW \
    TLS_TRUSTSTORE="$WORK/pki/trust.p12" TLS_TRUSTSTORE_PASSWORD=$PW java -jar "$BROKER_JAR" --spring.application.name=token-registry
  cd ..

  step "Share services (BROKER_MODE=share), one per bank: each holds only its own key share, from its own OpenBao path"
  i=1
  for b in SCB NIC B3; do
    lb=$(echo "$b" | tr A-Z a-z)
    port_var=SHARE_${b}_PORT
    mkdir -p "$WORK/share-$lb"
    # Every member bank's agent (here SCB and NIC; B3 has no agent in this test) is registered at every share service.
    for client in SCB NIC; do
      eval "SHARE_KEY_${b}_${client}=\$(cd \"\$WORK/share-\$lb\" && add_bank $client)"
    done
    # The exact start command, kept as a script so it can be restarted by hand (manual testing).
    cat > "$WORK/share-$lb.sh" <<EOF
cd "$WORK/share-$lb"
exec env BROKER_PRODUCTION=true BROKER_MODE=share SHARE_INDEX=$i SHARES_FILE="$SHARES_FILE" PORT=${!port_var} \\
  TLS_ENABLED=true TLS_CLIENT_AUTH=need TLS_KEYSTORE="$WORK/pki/share-$lb.p12" TLS_KEYSTORE_PASSWORD=$PW \\
  TLS_TRUSTSTORE="$WORK/pki/trust.p12" TLS_TRUSTSTORE_PASSWORD=$PW \\
  KEY_PROVIDER=openbao BAO_ADDR=$BAO BAO_CACERT="$WORK/pki/bao-ca.pem" BAO_TOKEN=root BAO_PATH=token-broker-share-$lb \\
  java -jar "$BROKER_JAR" --spring.application.name=share-$lb "\$@"
EOF
    start "share-$lb" "Started TokenBrokerApplication" bash "$WORK/share-$lb.sh"
    eval "SHARE_PID_$b=\${PIDS[-1]}"
    i=$((i + 1))
  done
fi

# --------------------------------------------------------------------------------------------------------- central
step "Central stand-in (HTTPS)"
start central "listening" java "$ROOT/e2e/FakeCentral.java" $CENTRAL_PORT "$WORK/pki/central.p12" $PW

# ---------------------------------------------------------------------------------------------------- bank vaults
step "Bank vaults (prod profile): keys created in OpenBao by init-keys, PostgreSQL, mTLS"
VAULT_AGENT_KEY_SCB=$(key); VAULT_ADMIN_KEY_SCB=$(key); VAULT_AGENT_KEY_NIC=$(key); VAULT_ADMIN_KEY_NIC=$(key)
vault_clients() {   # bank, agent key, admin key
  cat > "$WORK/vault-$1-clients.yml" <<EOF
vault:
  clients:
    - id: agent
      key-sha256: $(sha "$2")
      roles: [TOKENIZE, REVEAL]
    - id: admin
      key-sha256: $(sha "$3")
      roles: [ADMIN]
  purposes:
    OTP:
      types: [MOBILE]
      clients: [agent]
      max-per-token: 10
      window: 1h
EOF
}
vault_clients scb "$VAULT_AGENT_KEY_SCB" "$VAULT_ADMIN_KEY_SCB"
vault_clients nic "$VAULT_AGENT_KEY_NIC" "$VAULT_ADMIN_KEY_NIC"
for b in SCB NIC; do
  env OPENBAO_ADDR=$BAO OPENBAO_TOKEN=root OPENBAO_CACERT="$WORK/pki/bao-ca.pem" BANK_CODE=$b java -jar "$VAULT_JAR" init-keys
done
run_vault() {   # bank, lower-case bank, port
  start "vault-$2" "Started VaultApplication" env SPRING_PROFILES_ACTIVE=prod PORT=$3 BANK_CODE=$1 \
    DB_URL="jdbc:postgresql://localhost:$PG_PORT/vault_$2" DB_USER=postgres DB_PASSWORD=pg \
    OPENBAO_ADDR=$BAO OPENBAO_TOKEN=root OPENBAO_CACERT="$WORK/pki/bao-ca.pem" \
    TLS_ENABLED=true TLS_CLIENT_AUTH=need TLS_KEYSTORE="$WORK/pki/vault-$2.p12" TLS_KEYSTORE_PASSWORD=$PW \
    TLS_TRUSTSTORE="$WORK/pki/trust.p12" TLS_TRUSTSTORE_PASSWORD=$PW \
    java -jar "$VAULT_JAR" --spring.config.additional-location="file:$WORK/vault-$2-clients.yml"
}
run_vault SCB scb $VAULT_SCB_PORT
run_vault NIC nic $VAULT_NIC_PORT

# --------------------------------------------------------------------------------------------------------- agents
step "Tokenization agents (prod profile): remote vault, broker$([ "$THRESHOLD" -eq 1 ] && echo " (threshold: share services + registry)"), mTLS everywhere"
export AGENT_TOKENIZE_KEY=$(key) AGENT_REVEAL_KEY=$(key)
AGENT_ADMIN_KEY=$(key)
cat > "$WORK/agent-clients.yml" <<EOF
agent:
  clients:
    - id: client-module
      key-sha256: $(sha "$AGENT_TOKENIZE_KEY")
      roles: [TOKENIZE]
    - id: sms-sender
      key-sha256: $(sha "$AGENT_REVEAL_KEY")
      roles: [REVEAL]
    - id: operator
      key-sha256: $(sha "$AGENT_ADMIN_KEY")
      roles: [ADMIN]
EOF
agent_env() {   # lower-case bank, port, vault port, vault agent key, vault admin key, broker key
  echo SPRING_PROFILES_ACTIVE=prod PORT=$2 \
    TLS_ENABLED=true TLS_CLIENT_AUTH=need TLS_KEYSTORE="$WORK/pki/agent-$1.p12" TLS_KEYSTORE_PASSWORD=$PW \
    TLS_TRUSTSTORE="$WORK/pki/trust.p12" TLS_TRUSTSTORE_PASSWORD=$PW \
    CENTRAL_URL=https://localhost:$CENTRAL_PORT CENTRAL_SSL_BUNDLE=central \
    VAULT_URL=https://localhost:$3 VAULT_API_KEY=$4 VAULT_ADMIN_API_KEY=$5 \
    VAULT_TLS_KEYSTORE="$WORK/pki/agent-$1.p12" VAULT_TLS_KEYSTORE_PASSWORD=$PW VAULT_TLS_TRUSTSTORE="$WORK/pki/ca.pem" \
    BROKER_URL=https://localhost:$BROKER_PORT BROKER_API_KEY=$6 \
    BROKER_TLS_KEYSTORE="$WORK/pki/agent-$1.p12" BROKER_TLS_KEYSTORE_PASSWORD=$PW BROKER_TLS_TRUSTSTORE="$WORK/pki/ca.pem" \
    $(threshold_env "$(echo "$1" | tr a-z A-Z)") $([ "$THRESHOLD" -eq 0 ] && echo BROKER_ALLOW_SINGLE=true)
}
threshold_env() {   # upper-case bank: in threshold mode, the share directory and this bank's key at each share service
  [ "$THRESHOLD" -eq 1 ] || return 0
  local keys="" b v
  for b in SCB NIC B3; do v=SHARE_KEY_${b}_$1; keys="$keys${keys:+,}$b=${!v}"; done
  echo "BROKER_SHARES_FILE=$SHARES_FILE BROKER_SHARE_API_KEYS=$keys"
}
AGENT_ARGS=(--spring.config.additional-location="file:$WORK/agent-clients.yml"
  --spring.ssl.bundle.jks.central.truststore.location="file:$WORK/pki/trust.p12"
  --spring.ssl.bundle.jks.central.truststore.password=$PW --spring.ssl.bundle.jks.central.truststore.type=PKCS12)
SCB_ENV=$(agent_env scb $AGENT_SCB_PORT $VAULT_SCB_PORT "$VAULT_AGENT_KEY_SCB" "$VAULT_ADMIN_KEY_SCB" "$BROKER_KEY_SCB")
NIC_ENV=$(agent_env nic $AGENT_NIC_PORT $VAULT_NIC_PORT "$VAULT_AGENT_KEY_NIC" "$VAULT_ADMIN_KEY_NIC" "$BROKER_KEY_NIC")
start agent-scb "Started TokenizationAgentApplication" env $SCB_ENV java -jar "$AGENT_JAR" "${AGENT_ARGS[@]}"
start agent-nic "Started TokenizationAgentApplication" env $NIC_ENV java -jar "$AGENT_JAR" "${AGENT_ARGS[@]}"

# ------------------------------------------------------------------------------------------------- pi-validation
step "PI validation proxy (production), in front of SCB's agent"
start validation "Started PiValidationApplication" env PI_VALIDATION_PRODUCTION=true UPSTREAM=AGENT PORT=$VALIDATION_PORT \
  TLS_ENABLED=true TLS_CLIENT_AUTH=need TLS_KEYSTORE="$WORK/pki/validation.p12" TLS_KEYSTORE_PASSWORD=$PW \
  TLS_TRUSTSTORE="$WORK/pki/trust.p12" TLS_TRUSTSTORE_PASSWORD=$PW \
  CENTRAL_BASE_URL=https://localhost:$AGENT_SCB_PORT CENTRAL_SSL_BUNDLE=agent \
  java -jar "$VALIDATION_JAR" \
  --spring.ssl.bundle.jks.agent.keystore.location="file:$WORK/pki/validation.p12" --spring.ssl.bundle.jks.agent.keystore.password=$PW \
  --spring.ssl.bundle.jks.agent.keystore.type=PKCS12 \
  --spring.ssl.bundle.jks.agent.truststore.location="file:$WORK/pki/trust.p12" --spring.ssl.bundle.jks.agent.truststore.password=$PW \
  --spring.ssl.bundle.jks.agent.truststore.type=PKCS12

# ------------------------------------------------------------------------------------------------- manual mode
if [ "$KEEP" -eq 1 ]; then
  step "Manual mode: everything is running"
  {
    echo "# Written by run-e2e.sh --keep. Load with:  source e2e/work/manual.env"
    for v in WORK ROOT PW AGENT_JAR BROKER_JAR VAULT_JAR VALIDATION_JAR BROKER_PORT CENTRAL_PORT VAULT_SCB_PORT VAULT_NIC_PORT \
             AGENT_SCB_PORT AGENT_NIC_PORT VALIDATION_PORT PG_PORT BAO_PORT AGENT_TOKENIZE_KEY AGENT_REVEAL_KEY AGENT_ADMIN_KEY \
             VAULT_AGENT_KEY_SCB VAULT_ADMIN_KEY_SCB VAULT_AGENT_KEY_NIC VAULT_ADMIN_KEY_NIC BROKER_KEY_SCB BROKER_KEY_NIC SCB_ENV NIC_ENV; do
      printf 'export %s=%q\n' "$v" "${!v}"
    done
    declare -p AGENT_ARGS
    if [ "$THRESHOLD" -eq 1 ]; then
      for v in THRESHOLD SHARES_FILE KEY_FINGERPRINT SHARE_SCB_PORT SHARE_NIC_PORT SHARE_B3_PORT SHARE_PID_SCB SHARE_PID_NIC SHARE_PID_B3 \
               SHARE_KEY_SCB_SCB SHARE_KEY_SCB_NIC SHARE_KEY_NIC_SCB SHARE_KEY_NIC_NIC SHARE_KEY_B3_SCB SHARE_KEY_B3_NIC BAO BAO_CA; do
        printf 'export %s=%q\n' "$v" "${!v}"
      done
      echo "SHARE_SCB=https://localhost:$SHARE_SCB_PORT SHARE_NIC=https://localhost:$SHARE_NIC_PORT SHARE_B3=https://localhost:$SHARE_B3_PORT"
      echo "REGISTRY=https://localhost:$BROKER_PORT"
      echo "# bao ...  = the OpenBao CLI inside the test container (as root)"
      echo "bao() { docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=\"\$BAO_CA\" -e BAO_TOKEN=root e2e-bao bao \"\$@\"; }"
    fi
    echo 'export MSYS_NO_PATHCONV=1'
    echo "SCB=https://localhost:$AGENT_SCB_PORT NIC=https://localhost:$AGENT_NIC_PORT VALIDATION=https://localhost:$VALIDATION_PORT"
    echo "CENTRAL=https://localhost:$CENTRAL_PORT VAULT_SCB=https://localhost:$VAULT_SCB_PORT VAULT_NIC=https://localhost:$VAULT_NIC_PORT"
    echo "BROKER=https://localhost:$BROKER_PORT"
    echo "# c URL [json] ['Header: value']...  = a request with mTLS as the bank's client module (e2e/Call.java; Windows curl"
    echo "# cannot present these client certificates). Other identity: AS=agent-nic c ... / AS=rogue c ... / AS=none c ..."
    echo "c() { java \"\$ROOT/e2e/Call.java\" \"\$WORK\" \"\${AS:-client-module}\" \"\$@\"; }"
    echo "reg() { printf '{\"customerNumber\":\"%s\",\"bankCode\":\"NARBNPKA\",\"firstName\":\"Ram\",\"lastName\":\"Sharma\",\"accountNumber\":\"22334455436\",\"email\":\"ram@example.com\",\"channel\":\"MOBILE_BANKING\"}' \"\$1\"; }"
  } > "$WORK/manual.env"
  echo "  Services:  SCB agent :$AGENT_SCB_PORT  NIC agent :$AGENT_NIC_PORT  validation :$VALIDATION_PORT  $([ "$THRESHOLD" -eq 1 ] && echo registry || echo broker) :$BROKER_PORT"
  echo "             SCB vault :$VAULT_SCB_PORT  NIC vault :$VAULT_NIC_PORT  central :$CENTRAL_PORT  PostgreSQL :$PG_PORT"
  [ "$THRESHOLD" -eq 1 ] && echo "             share services: SCB :$SHARE_SCB_PORT  NIC :$SHARE_NIC_PORT  B3 :$SHARE_B3_PORT  (any 2 of 3)"
  echo "  In another Git Bash window:  source e2e/work/manual.env   then follow e2e/$([ "$THRESHOLD" -eq 1 ] && echo THRESHOLD_TESTING.md || echo MANUAL_TESTING.md)"
  echo "  Logs: $WORK/logs.   Press Ctrl+C here to stop everything."
  while true; do sleep 3600 & wait $!; done      # "wait" lets Ctrl+C or kill stop it at once
fi

# --------------------------------------------------------------------------------------------------------- checks
FAILED=0
step "Checks"
java "$ROOT/e2e/E2eChecks.java" "$WORK" main || FAILED=$((FAILED + $?))

step "Backfill: a NIC customer stored before cross-bank matching gets its globalCustomerId (bank token unchanged)"
java "$ROOT/e2e/E2eChecks.java" "$WORK" seed 9600000123 9849999999 "$VAULT_AGENT_KEY_NIC" || FAILED=$((FAILED + $?))
env $NIC_ENV java -jar "$AGENT_JAR" backfill --out="$WORK/nic-mapping.csv" "${AGENT_ARGS[@]}" 2>&1 | grep -vE "^\s*$|INFO|WARN" | tee "$WORK/logs/backfill.log"
java "$ROOT/e2e/E2eChecks.java" "$WORK" backfill 9600000123 9849999999 || FAILED=$((FAILED + $?))

if [ "$THRESHOLD" -eq 1 ]; then
  step "Threshold OPRF: nobody holds the key, and a new customer needs 2 of the 3 banks' share services"
  tcheck() { if eval "$2"; then echo "PASS  $1"; else echo "FAIL  $1"; FAILED=$((FAILED + 1)); fi; }
  tcheck "the token registry loaded no OPRF key" 'grep -q "registry mode, no OPRF key loaded" "$WORK/logs/registry.log"'
  tcheck "the registry is bound to the key fingerprint the DKG ceremony produced" \
    'grep -q "bound to OPRF key fingerprint ${KEY_FINGERPRINT:0:16}" "$WORK/logs/registry.log"'
  tcheck "each share service checked at start-up that it loaded its own share" \
    '[ "$(grep -l "matches the share directory" "$WORK"/logs/share-*.log | wc -l)" -eq 3 ]'
  tcheck "no whole OPRF key was ever stored in OpenBao" '! bao kv get secret/token-broker >/dev/null 2>&1'
  tcheck "anyone can re-verify the ceremony from its public, signed files (dkg finish)" \
    'java -jar "$BROKER_JAR" dkg finish --dir="$WORK/ceremony" 2>/dev/null | grep -q "matches the ceremony transcript"'
  tcheck "the ceremony folder holds no secret (no polynomial, share or private key)" \
    '! grep -rlE "\"a\"|\"encryptionKey\" : \"[0-9a-f]{64}\"|\"signingKey\" : \"[0-9a-f]{64}\"|transportPrivateKey" "$WORK/ceremony" >/dev/null'
  tcheck "the secret share files were deleted after loading" '! ls "$WORK"/dkg-private-*/share-*.hex >/dev/null 2>&1'

  kill "$SHARE_PID_B3"; sleep 2
  java "$ROOT/e2e/E2eChecks.java" "$WORK" register SCB 9861000001 200 "B3's share service down: a new customer still registers (2 of 3)" || FAILED=$((FAILED + $?))
  java "$ROOT/e2e/E2eChecks.java" "$WORK" register NIC "+977 986-100-0001" 200 "B3 still down: the same person at NIC registers too" || FAILED=$((FAILED + $?))
  kill "$SHARE_PID_NIC"; sleep 2
  java "$ROOT/e2e/E2eChecks.java" "$WORK" register SCB 9861000002 503 "NIC's and B3's share services down: a new customer is refused" || FAILED=$((FAILED + $?))
  java "$ROOT/e2e/E2eChecks.java" "$WORK" register SCB 9841234567 200 "NIC's and B3's share services down: a known customer still works" || FAILED=$((FAILED + $?))
  tcheck "the SCB agent logged which share services failed" 'grep -q "Token broker shares: 1 of the 2 needed" "$WORK/logs/agent-scb.log"'
fi

step "Production guards refuse unsafe configurations"
guard() {   # name, expected text, command...
  local name=$1 want=$2; shift 2
  if "$@" > "$WORK/logs/guard.log" 2>&1; then echo "FAIL  $name: it started"; FAILED=$((FAILED + 1)); return; fi
  if grep -q "$want" "$WORK/logs/guard.log"; then echo "PASS  $name"; else echo "FAIL  $name"; tail -5 "$WORK/logs/guard.log"; FAILED=$((FAILED + 1)); fi
}
guard "agent without TLS" "TLS_ENABLED=true" env $SCB_ENV PORT=18999 TLS_ENABLED=false java -jar "$AGENT_JAR" "${AGENT_ARGS[@]}"
guard "agent with the embedded vault" "VAULT_MODE=remote" env $SCB_ENV PORT=18999 java -jar "$AGENT_JAR" "${AGENT_ARGS[@]}" --agent.vault.mode=embedded
guard "vault with the published development keys" "published development key" env SPRING_PROFILES_ACTIVE=prod PORT=18999 BANK_CODE=SCB \
  DB_URL="jdbc:postgresql://localhost:$PG_PORT/vault_scb" DB_USER=postgres DB_PASSWORD=pg OPENBAO_ADDR=$BAO OPENBAO_TOKEN=root \
  OPENBAO_CACERT="$WORK/pki/bao-ca.pem" TLS_ENABLED=true TLS_CLIENT_AUTH=need TLS_KEYSTORE="$WORK/pki/vault-scb.p12" \
  TLS_KEYSTORE_PASSWORD=$PW TLS_TRUSTSTORE="$WORK/pki/trust.p12" TLS_TRUSTSTORE_PASSWORD=$PW java -jar "$VAULT_JAR"
guard "validation proxy straight to central" "bypassing tokenization" env PI_VALIDATION_PRODUCTION=true UPSTREAM=CENTRAL PORT=18999 \
  TLS_ENABLED=true TLS_KEYSTORE="$WORK/pki/validation.p12" TLS_KEYSTORE_PASSWORD=$PW CENTRAL_BASE_URL=https://localhost:$CENTRAL_PORT \
  java -jar "$VALIDATION_JAR"
if [ "$THRESHOLD" -eq 1 ]; then
  guard "share service loading SCB's share as share 2" "is not share 2" \
    bash "$WORK/share-scb.sh" --broker.share-index=2 --server.port=18999 --broker.db-file="$WORK/guard.db"
  guard "registry without the share directory" "needs SHARES_FILE" env BROKER_MODE=registry PORT=18999 DB_FILE="$WORK/guard.db" \
    BANKS_FILE="$WORK/broker/config/banks.json" java -jar "$BROKER_JAR"
fi

step "Result"
if [ "$FAILED" -eq 0 ]; then echo "END-TO-END: ALL PASSED"; else echo "END-TO-END: $FAILED FAILURE(S) (logs in $WORK/logs)"; fi
exit "$FAILED"

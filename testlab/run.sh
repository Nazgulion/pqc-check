#!/usr/bin/env bash
# Starts the lab, scans every container with pqc-check and checks the
# expected outcome. Requires Docker and python3. Stop it with: make lab-down
set -euo pipefail
cd "$(dirname "$0")"
BIN=../bin/pqc-check
[ -x "$BIN" ] || (cd .. && go build -o bin/pqc-check ./cmd/pqc-check)

mkdir -p certs
if [ ! -f certs/rsa.crt ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=lab.example.com" \
    -addext "subjectAltName=DNS:lab.example.com" -keyout certs/rsa.key -out certs/rsa.crt 2>/dev/null
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj "/CN=lab.example.com" \
    -addext "subjectAltName=DNS:lab.example.com" -keyout certs/ecdsa.key -out certs/ecdsa.crt 2>/dev/null
  chmod 644 certs/*
fi

docker compose up -d --build --wait >/dev/null
ip() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "pqc-check-lab-$1-1"; }

pass=0; fail=0
check() { # name description python-expression json
  if echo "$4" | python3 -c "import sys,json; d=json.load(sys.stdin); sys.exit(0 if ($3) else 1)"; then
    printf '  \033[32mPASS\033[0m %-18s %s\n' "$1" "$2"; pass=$((pass+1))
  else
    printf '  \033[31mFAIL\033[0m %-18s %s\n' "$1" "$2"; fail=$((fail+1))
    echo "$4" | python3 -c "import sys,json; d=json.load(sys.stdin); [print('       ', e['port'], e['status'], e.get('grade'), [f['id'] for f in e['findings']]) for e in d['endpoints']]"
  fi
}
tls() { "$BIN" -q -f json --no-ssh --tls-ports 443 "$(ip "$1")" || true; }
ssh() { "$BIN" -q -f json --tls-ports none "$(ip "$1")" || true; }
ids='[f["id"] for e in d["endpoints"] for f in e["findings"]]'
t='d["endpoints"][0]["tls"]'
s='d["endpoints"][0]["ssh"]'

echo "pqc-check test lab"
j=$(tls pqc-positive);      check pqc-positive "hybrid preferred, grade A" "$t['negotiated_group']=='X25519MLKEM768' and d['grade']=='A'" "$j"
j=$(tls pqc-not-preferred); check pqc-not-preferred "TLS_PQC_NOT_PREFERRED" "'TLS_PQC_NOT_PREFERRED' in $ids" "$j"
j=$(tls pqc-negative);      check pqc-negative "TLS_NO_PQC_KEX" "not $t['pqc_hybrid'] and 'TLS_NO_PQC_KEX' in $ids" "$j"
j=$(tls rsa-kex);           check rsa-kex "TLS_RSA_KEX, grade F" "$t['rsa_kex'] and 'TLS_RSA_KEX' in $ids and d['grade']=='F'" "$j"
j=$(tls old-tls);           check old-tls "TLS_LEGACY_VERSIONS" "'1.0' in $t['versions'] and 'TLS_LEGACY_VERSIONS' in $ids" "$j"
j=$(ssh ssh-new);           check ssh-new "SSH_PQC_KEX" "len($s['pqc_kex'])>0 and 'SSH_PQC_KEX' in $ids" "$j"
j=$(ssh ssh-old);           check ssh-old "SSH_TOO_OLD_FOR_PQC" "len($s['pqc_kex'])==0 and 'SSH_TOO_OLD_FOR_PQC' in $ids" "$j"
check ssh-old "RSA host key is 3072 bits" "$s.get('hostkey_bits')==3072" "$j"

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]

#!/bin/bash

# checks which of the hostnames seen in captures publish ECH keys in DNS (an HTTPS record containing "ech=")

set -e
RES="${1:-results}"
OUT="$RES/ech_capable.csv"
[ -f "$RES/hellos.csv" ] || { echo "Run analyze.py --csv $RES first."; exit 1; }
docker exec netpriv true 2>/dev/null || { echo "Start container first: ./run.sh E1 echscan"; exit 1; }

# every distinct hostname from TLS handshakes and DNS queries
NAMES=$(python3 - "$RES" <<'EOF'
import csv, sys, os
res = sys.argv[1]
names = set()
for fn, col in (("hellos.csv", "sni"), ("dns.csv", "name")):
    with open(os.path.join(res, fn)) as f:
        for row in csv.DictReader(f):
            n = (row.get(col) or "").strip().lower().rstrip(".")
            if n and "." in n and not n.endswith(".arpa"):
                names.add(n)
names -= {"cloudflare-ech.com", "public.tls-ech.dev", "cover.defo.ie"}
print("\n".join(sorted(names)))
EOF
)
TOTAL=$(echo "$NAMES" | grep -c . || true)
echo "Checking $TOTAL hostnames for ECH keys."

echo "name,has_ech,record" > "$OUT"
i=0
for n in $NAMES; do
  i=$((i+1))
  rec=$(docker exec netpriv dig +short +time=3 +tries=1 HTTPS "$n" 2>/dev/null | grep -v '^;' | tr '\n' ' ' | tr ',' ';')
  if echo "$rec" | grep -q 'ech='; then has=true; else has=false; fi
  echo "$n,$has,\"${rec:0:200}\"" >> "$OUT"
  printf "\r  %d/%d" "$i" "$TOTAL"
done
echo
echo "ECH-capable: $(grep -c ',true,' "$OUT" || true) of $TOTAL hostnames; written to $OUT"
grep ',true,' "$OUT" | cut -d, -f1 | sed 's/^/  /'
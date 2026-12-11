#!/usr/bin/env bash
# main（脆弱性のある構成）で、4つの層の問題が実際に起きることを確かめる。
# 期待どおりでなければ終了コード 1。最後に ALL VULNERABILITY REPRODUCTION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22320}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-lab-file-vault"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 実行のたびに変わる目印（前回の残りを合格と数えないため）
RUN_TAG="$(python3 -c 'import secrets; print(secrets.token_hex(6))')"

# req METHOD PATH TOKEN(-=なし) BODY(-=なし) OUTFILE -> HTTP 状態を出力
req() {
  if [[ $# -ne 5 ]]; then
    echo "INTERNAL ERROR: req needs 5 args, got $#" >&2
    exit 1
  fi
  local method="$1" path="$2" token="$3" body="$4" out="$5"
  local args=(-s -o "$out" -w '%{http_code}' -m 5 -X "$method")
  if [[ "$token" != "-" ]]; then
    args+=(-H "Authorization: Bearer ${token}")
  fi
  if [[ "$body" != "-" ]]; then
    args+=(-H "Content-Type: application/json" --data "$body")
  fi
  curl "${args[@]}" "${BASE_URL}${path}" || true
}

expect_code() {
  if [[ $# -ne 3 ]]; then
    echo "INTERNAL ERROR: expect_code needs 3 args, got $#" >&2
    exit 1
  fi
  if [[ "$1" != "$2" ]]; then
    echo "FAIL: $3 (expected HTTP $2, got $1)" >&2
    exit 1
  fi
}

# jfield FILE KEY -> JSON の値を出力（無ければ失敗）
jfield() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
v = d.get(sys.argv[2]) if isinstance(d, dict) else None
if v is None:
    sys.exit(f"FAIL: key {sys.argv[2]!r} missing in {sys.argv[1]}")
print(v)
PY
}

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_vault -t -A -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-file-vault" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on ${BASE_URL} (another service on the port?)" >&2
  exit 1
fi

pre_logs="$(psql_q "SELECT count(*) FROM access_logs;")"
if ! [[ "$pre_logs" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read access_logs count (got '${pre_logs}')" >&2
  exit 1
fi

echo "=== [1] Share link layer: anonymous access to a confidential file via 'anyone with the link' ==="
code="$(req GET /s/lk_seedpatient0001 - - "$TMP_DIR/l1_seed.txt")"
expect_code "$code" 200 "anonymous GET of the patient list link"
if ! grep -q "ヤマダ タロウ" "$TMP_DIR/l1_seed.txt" || ! grep -q "P-000101" "$TMP_DIR/l1_seed.txt"; then
  echo "FAIL: patient list content not returned to anonymous visitor" >&2
  exit 1
fi
echo "REPRODUCED [1a]: anonymous visitor read the confidential patient list through its share link."

body="{\"name\":\"scan_${RUN_TAG}.csv\",\"content\":\"CONF-${RUN_TAG}\",\"classification\":\"confidential\"}"
code="$(req POST /api/files tok_vendor_staff "$body" "$TMP_DIR/l1_up.json")"
expect_code "$code" 201 "vendor staff upload of a confidential file"
up_scope="$(jfield "$TMP_DIR/l1_up.json" share_scope)"
up_link="$(jfield "$TMP_DIR/l1_up.json" link_id)"
CONF_FILE="$(jfield "$TMP_DIR/l1_up.json" file_id)"
if [[ "$up_scope" != "anyone_with_link" ]]; then
  echo "FAIL: expected default share_scope anyone_with_link on vulnerable main, got ${up_scope}" >&2
  exit 1
fi
code="$(req GET "/s/${up_link}" - - "$TMP_DIR/l1_new.txt")"
expect_code "$code" 200 "anonymous GET of a newly uploaded confidential file"
if ! grep -q "CONF-${RUN_TAG}" "$TMP_DIR/l1_new.txt"; then
  echo "FAIL: new confidential content not returned anonymously" >&2
  exit 1
fi
echo "REPRODUCED [1b]: a confidential file saved without choosing a scope became readable by anyone with the link."

echo "=== [2] File permission layer: a user of another organization reads the vendor's files ==="
code="$(req GET /api/files/vf_seed_patient tok_outsider - "$TMP_DIR/l2_seed.json")"
expect_code "$code" 200 "outsider GET /api/files/vf_seed_patient"
code="$(req GET "/api/files/${CONF_FILE}" tok_outsider - "$TMP_DIR/l2_new.json")"
expect_code "$code" 200 "outsider GET of the new confidential file"
code="$(req GET /api/files tok_outsider - "$TMP_DIR/l2_list.json")"
expect_code "$code" 200 "outsider GET /api/files"
python3 - "$TMP_DIR/l2_seed.json" "$TMP_DIR/l2_new.json" "$TMP_DIR/l2_list.json" "$RUN_TAG" "$CONF_FILE" <<'PY'
import json, pathlib, sys
seed, new, lst = (json.loads(pathlib.Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:4])
tag, conf_file = sys.argv[4], sys.argv[5]
if "ヤマダ タロウ" not in seed.get("content", ""):
    sys.exit("FAIL: outsider did not receive patient list content")
if f"CONF-{tag}" not in new.get("content", ""):
    sys.exit("FAIL: outsider did not receive the new confidential content")
ids = {x.get("file_id") for x in lst.get("items", [])}
if not {"vf_seed_patient", conf_file} <= ids:
    sys.exit(f"FAIL: outsider list did not include vendor files: {sorted(ids)}")
print("REPRODUCED [2]: outsider (another organization) listed and read the vendor's confidential files.")
PY

echo "=== [3] Notification layer: widening a file to 'anyone with the link' alerts nobody ==="
code="$(req GET /api/notifications tok_vendor_staff - "$TMP_DIR/n_staff_pre.json")"
expect_code "$code" 200 "vendor staff notifications (before)"
code="$(req GET /api/notifications tok_vendor_security - "$TMP_DIR/n_sec_pre.json")"
expect_code "$code" 200 "vendor security notifications (before)"

body="{\"name\":\"notice_${RUN_TAG}.txt\",\"content\":\"PUB-${RUN_TAG}\",\"classification\":\"public\",\"share_scope\":\"private\"}"
code="$(req POST /api/files tok_vendor_staff "$body" "$TMP_DIR/l3_up.json")"
expect_code "$code" 201 "vendor staff upload of a private file"
L3_FILE="$(jfield "$TMP_DIR/l3_up.json" file_id)"
body="{\"scope\":\"anyone_with_link\"}"
code="$(req PUT "/api/files/${L3_FILE}/share" tok_vendor_staff "$body" "$TMP_DIR/l3_share.json")"
expect_code "$code" 200 "vendor staff widening share scope"

code="$(req GET /api/notifications tok_vendor_staff - "$TMP_DIR/n_staff_post.json")"
expect_code "$code" 200 "vendor staff notifications (after)"
code="$(req GET /api/notifications tok_vendor_security - "$TMP_DIR/n_sec_post.json")"
expect_code "$code" 200 "vendor security notifications (after)"
python3 - "$TMP_DIR/n_staff_pre.json" "$TMP_DIR/n_staff_post.json" "$TMP_DIR/n_sec_pre.json" "$TMP_DIR/n_sec_post.json" <<'PY'
import json, pathlib, sys
a, b, c, d = (len(json.loads(pathlib.Path(p).read_text(encoding="utf-8")).get("items", [])) for p in sys.argv[1:5])
if a == 0 or c == 0:
    sys.exit("FAIL: notification inbox is empty; expected seeded welcome notices")
if b != a or d != c:
    sys.exit(f"FAIL: expected no new notifications on vulnerable main (staff {a}->{b}, security {c}->{d})")
print("REPRODUCED [3]: share scope widened to anyone_with_link, but neither the setter nor the security officer was notified.")
PY

echo "=== [4] Access log layer: none of the accesses above were recorded ==="
post_logs="$(psql_q "SELECT count(*) FROM access_logs;")"
if [[ "$post_logs" != "$pre_logs" ]]; then
  echo "FAIL: expected no new access_logs rows on vulnerable main (pre=${pre_logs}, post=${post_logs})" >&2
  exit 1
fi
echo "REPRODUCED [4]: access_logs rows before=${pre_logs} after=${post_logs}; anonymous and cross-organization reads left no trace."

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"

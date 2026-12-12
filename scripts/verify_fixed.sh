#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層の修正をそれぞれ別に確かめる。
# 各層は修正を1つ戻すと落ちる検査にしてある。正常系（公開ファイル・共有先・所有組織）も確かめる。
# 期待どおりでなければ終了コード 1。最後に ALL FIXED VERIFICATION CHECKS PASSED を出す。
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

# expect_json FILE JSON -> 応答本文が JSON として完全一致するか
expect_json() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
try:
    got = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
except Exception as e:
    sys.exit(f"FAIL: response is not JSON ({e})")
if got != json.loads(sys.argv[2]):
    sys.exit(f"FAIL: unexpected body {got!r}, expected {sys.argv[2]}")
PY
}

# no_marker FILE MARKER... -> 本文にどの目印も含まれないこと
no_marker() {
  local f="$1"
  shift
  local m
  for m in "$@"; do
    if grep -q -- "$m" "$f"; then
      echo "FAIL: marker '${m}' leaked in $(basename "$f")" >&2
      exit 1
    fi
  done
}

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
  docker compose exec -T db psql -U postgres -d lab_vault -t -A -v ON_ERROR_STOP=1 -c "$1"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-lab-file-vault" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}" >&2
  exit 1
fi

start_max_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM access_logs;")"
if ! [[ "$start_max_id" =~ ^[0-9]+$ ]]; then
  echo "FAIL: could not read access_logs (got '${start_max_id}')" >&2
  exit 1
fi

NOT_FOUND='{"detail":"not_found"}'
AUTH_REQ='{"detail":"authentication_required"}'
POLICY_NG='{"detail":"external_share_not_allowed_for_confidential"}'

echo "=== [1] Layer 1 (share link): confidential data is not served by link; defaults are private; public sharing still works ==="
# 1a 患者管理データの共有リンク（形を変えた要求も含む）
code="$(req GET /s/lk_seedpatient0001 - - "$TMP_DIR/l1_seed.txt")"
expect_code "$code" 404 "anonymous GET of the patient list link"
expect_json "$TMP_DIR/l1_seed.txt" "$NOT_FOUND"
for variant in "/s/lk_seedpatient0001/" "/s/LK_SEEDPATIENT0001" "/s/lk_seedpatient0001?download=1" "/s/lk_seedpatient0001%20" "/s/%6Ck_seedpatient0001"; do
  code="$(req GET "$variant" - - "$TMP_DIR/l1_var.txt")"
  if [[ "$code" == "200" || "$code" == "000" ]]; then
    echo "FAIL: ${variant} returned HTTP ${code}" >&2
    exit 1
  fi
  no_marker "$TMP_DIR/l1_var.txt" "ヤマダ タロウ" "P-000101"
done
bad="$(psql_q "SELECT count(*) FROM lab_files WHERE classification = 'confidential' AND share_scope = 'anyone_with_link';")"
if [[ "$bad" != "0" ]]; then
  echo "FAIL: ${bad} confidential file(s) still have share_scope anyone_with_link" >&2
  exit 1
fi

# 1b 公開区分のファイルは共有リンクで読める（正常系）
code="$(req GET /s/lk_seedbrochure0001 - - "$TMP_DIR/l1_pub.txt")"
expect_code "$code" 200 "anonymous GET of the public brochure link"
grep -q "公開用の案内" "$TMP_DIR/l1_pub.txt" || { echo "FAIL: brochure content missing" >&2; exit 1; }

# 1c 共有範囲を選ばずに保存したファイルは private になる（区分によらない）
body="{\"name\":\"scan_${RUN_TAG}.csv\",\"content\":\"CONF-${RUN_TAG}\",\"classification\":\"confidential\"}"
code="$(req POST /api/files tok_vendor_staff "$body" "$TMP_DIR/l1_up.json")"
expect_code "$code" 201 "upload of a confidential file without share_scope"
CONF_FILE="$(jfield "$TMP_DIR/l1_up.json" file_id)"
CONF_LINK="$(jfield "$TMP_DIR/l1_up.json" link_id)"
[[ "$(jfield "$TMP_DIR/l1_up.json" share_scope)" == "private" ]] || { echo "FAIL: default share_scope for confidential is not private" >&2; exit 1; }
body="{\"name\":\"memo_${RUN_TAG}.txt\",\"content\":\"INT-${RUN_TAG}\",\"classification\":\"internal\"}"
code="$(req POST /api/files tok_vendor_staff "$body" "$TMP_DIR/l1_up_int.json")"
expect_code "$code" 201 "upload of an internal file without share_scope"
INT_LINK="$(jfield "$TMP_DIR/l1_up_int.json" link_id)"
[[ "$(jfield "$TMP_DIR/l1_up_int.json" share_scope)" == "private" ]] || { echo "FAIL: default share_scope for internal is not private" >&2; exit 1; }
for lk in "$CONF_LINK" "$INT_LINK"; do
  code="$(req GET "/s/${lk}" - - "$TMP_DIR/l1_new.txt")"
  expect_code "$code" 404 "anonymous GET of a newly uploaded private file"
  no_marker "$TMP_DIR/l1_new.txt" "CONF-${RUN_TAG}" "INT-${RUN_TAG}"
done

# 1d 機密区分は保存時・変更時とも anyone_with_link にできない
body="{\"scope\":\"anyone_with_link\"}"
code="$(req PUT "/api/files/${CONF_FILE}/share" tok_vendor_staff "$body" "$TMP_DIR/l1_put.json")"
expect_code "$code" 422 "widening a confidential file to anyone_with_link"
expect_json "$TMP_DIR/l1_put.json" "$POLICY_NG"
body="{\"name\":\"direct_${RUN_TAG}.csv\",\"content\":\"CONF2-${RUN_TAG}\",\"classification\":\"confidential\",\"share_scope\":\"anyone_with_link\"}"
code="$(req POST /api/files tok_vendor_staff "$body" "$TMP_DIR/l1_post_pub.json")"
expect_code "$code" 422 "uploading a confidential file as anyone_with_link"
expect_json "$TMP_DIR/l1_post_pub.json" "$POLICY_NG"
code="$(req GET "/s/${CONF_LINK}" - - "$TMP_DIR/l1_after.txt")"
expect_code "$code" 404 "anonymous GET after the rejected widening"

# 1e データの設定が誤っていても（DB を直接書き換えた場合）、機密区分は共有リンクで返さない
psql_q "UPDATE lab_files SET share_scope = 'anyone_with_link' WHERE file_id = '${CONF_FILE}';" >/dev/null
code="$(req GET "/s/${CONF_LINK}" - - "$TMP_DIR/l1_mis.txt")"
psql_q "UPDATE lab_files SET share_scope = 'private' WHERE file_id = '${CONF_FILE}';" >/dev/null
expect_code "$code" 404 "anonymous GET of a confidential file mis-set to anyone_with_link"
no_marker "$TMP_DIR/l1_mis.txt" "CONF-${RUN_TAG}"

# 1f 公開区分は明示すれば共有リンクで公開できる（正常系）
body="{\"name\":\"leaflet_${RUN_TAG}.txt\",\"content\":\"PUB-${RUN_TAG}\",\"classification\":\"public\",\"share_scope\":\"anyone_with_link\"}"
code="$(req POST /api/files tok_vendor_staff "$body" "$TMP_DIR/l1_pubup.json")"
expect_code "$code" 201 "uploading a public file as anyone_with_link"
code="$(req GET "/s/$(jfield "$TMP_DIR/l1_pubup.json" link_id)" - - "$TMP_DIR/l1_pubget.txt")"
expect_code "$code" 200 "anonymous GET of the new public file"
grep -q "PUB-${RUN_TAG}" "$TMP_DIR/l1_pubget.txt" || { echo "FAIL: new public content missing" >&2; exit 1; }
echo "PASS [1]: patient link denied (6 request shapes), mis-set confidential still denied, defaults private, confidential widening rejected, public sharing works."

echo "=== [2] Layer 2 (file permission): only the owner organization and registered grantees can read ==="
for spec in "tok_outsider:/api/files/vf_seed_patient" "tok_outsider:/api/files/${CONF_FILE}" "tok_outsider:/api/files/vf_doesnotexist_${RUN_TAG}" \
            "tok_clinic_staff:/api/files/vf_seed_vendor_memo" "tok_clinic_staff:/api/files/${CONF_FILE}"; do
  tok="${spec%%:*}"
  path="${spec#*:}"
  code="$(req GET "$path" "$tok" - "$TMP_DIR/l2_deny.json")"
  expect_code "$code" 404 "${spec}"
  expect_json "$TMP_DIR/l2_deny.json" "$NOT_FOUND"
done
for tok in - invalid_session_xyz; do
  for path in /api/files/vf_seed_patient /api/files; do
    code="$(req GET "$path" "$tok" - "$TMP_DIR/l2_401.json")"
    expect_code "$code" 401 "token=${tok} ${path}"
    expect_json "$TMP_DIR/l2_401.json" "$AUTH_REQ"
  done
done
body="{\"scope\":\"anyone_with_link\"}"
code="$(req PUT /api/files/vf_seed_brochure/share tok_outsider "$body" "$TMP_DIR/l2_put_out.json")"
expect_code "$code" 404 "outsider changing the vendor's share setting"
body="{\"scope\":\"private\"}"
code="$(req PUT /api/files/vf_seed_patient/share tok_clinic_staff "$body" "$TMP_DIR/l2_put_cl.json")"
expect_code "$code" 403 "grantee (clinic) changing the vendor's share setting"

for spec in "tok_vendor_staff:vendor_staff" "tok_vendor_security:vendor_security" "tok_clinic_staff:clinic"; do
  tok="${spec%%:*}"
  code="$(req GET /api/files/vf_seed_patient "$tok" - "$TMP_DIR/l2_ok_${spec#*:}.json")"
  expect_code "$code" 200 "${spec#*:} reading the patient list"
done
code="$(req GET /api/files/vf_seed_other_memo tok_outsider - "$TMP_DIR/l2_ok_own.json")"
expect_code "$code" 200 "outsider reading its own organization's file"
code="$(req GET /api/files tok_outsider - "$TMP_DIR/l2_list_out.json")"
expect_code "$code" 200 "outsider list"
code="$(req GET /api/files tok_clinic_staff - "$TMP_DIR/l2_list_cl.json")"
expect_code "$code" 200 "clinic list"
code="$(req GET /api/files tok_vendor_staff - "$TMP_DIR/l2_list_v.json")"
expect_code "$code" 200 "vendor list"
python3 - "$TMP_DIR" "$CONF_FILE" <<'PY'
import json, pathlib, sys
d, conf_file = pathlib.Path(sys.argv[1]), sys.argv[2]
load = lambda n: json.loads((d / n).read_text(encoding="utf-8"))
for n in ("l2_ok_vendor_staff.json", "l2_ok_vendor_security.json", "l2_ok_clinic.json"):
    if "ヤマダ タロウ" not in load(n).get("content", ""):
        sys.exit(f"FAIL: {n} did not contain the patient list")
if "第三者組織の社内メモ" not in load("l2_ok_own.json").get("content", ""):
    sys.exit("FAIL: outsider could not read its own file")
ids = lambda n: {x.get("file_id") for x in load(n).get("items", [])}
if ids("l2_list_out.json") != {"vf_seed_other_memo"}:
    sys.exit(f"FAIL: outsider list = {sorted(ids('l2_list_out.json'))}")
if ids("l2_list_cl.json") != {"vf_seed_patient"}:
    sys.exit(f"FAIL: clinic list = {sorted(ids('l2_list_cl.json'))}")
v = ids("l2_list_v.json")
if not {"vf_seed_patient", "vf_seed_brochure", "vf_seed_vendor_memo", conf_file} <= v or "vf_seed_other_memo" in v:
    sys.exit(f"FAIL: vendor list = {sorted(v)}")
PY

# in_list FILE FILE_ID -> 一覧の応答に FILE_ID が含まれれば 0
in_list() {
  python3 - "$1" "$2" <<'PY'
import json, pathlib, sys
items = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")).get("items", [])
sys.exit(0 if any(x.get("file_id") == sys.argv[2] for x in items) else 1)
PY
}

# 2b 共有先の付いたファイルを private に狭めると、共有先も読めなくなる（grantees を省いた変更でも権限が残らない）
body="{\"name\":\"shared_${RUN_TAG}.csv\",\"content\":\"SHR-${RUN_TAG}\",\"classification\":\"confidential\",\"share_scope\":\"named\",\"grantees\":[3]}"
code="$(req POST /api/files tok_vendor_staff "$body" "$TMP_DIR/l2b_up.json")"
expect_code "$code" 201 "upload of a named confidential file shared with the clinic"
SHR_FILE="$(jfield "$TMP_DIR/l2b_up.json" file_id)"
code="$(req GET "/api/files/${SHR_FILE}" tok_clinic_staff - "$TMP_DIR/l2b_before.json")"
expect_code "$code" 200 "grantee (clinic) reading the named file before narrowing"
grep -q "SHR-${RUN_TAG}" "$TMP_DIR/l2b_before.json" || { echo "FAIL: grantee could not read the named file" >&2; exit 1; }
body="{\"scope\":\"private\"}"
code="$(req PUT "/api/files/${SHR_FILE}/share" tok_vendor_staff "$body" "$TMP_DIR/l2b_put.json")"
expect_code "$code" 200 "narrowing the named file to private without grantees"
code="$(req GET "/api/files/${SHR_FILE}" tok_clinic_staff - "$TMP_DIR/l2b_after.json")"
expect_code "$code" 404 "former grantee (clinic) reading the file after narrowing to private"
expect_json "$TMP_DIR/l2b_after.json" "$NOT_FOUND"
code="$(req GET /api/files tok_clinic_staff - "$TMP_DIR/l2b_list.json")"
expect_code "$code" 200 "clinic list after narrowing"
if in_list "$TMP_DIR/l2b_list.json" "$SHR_FILE"; then
  echo "FAIL: narrowed private file still listed for the former grantee" >&2
  exit 1
fi
left="$(psql_q "SELECT count(*) FROM lab_file_grants WHERE file_id = '${SHR_FILE}';")"
if [[ "$left" != "0" ]]; then
  echo "FAIL: ${left} grant(s) left after narrowing to private" >&2
  exit 1
fi

# 2c 共有先の登録が DB に残っていても、private なら共有先は読めない（二重の確認）
psql_q "INSERT INTO lab_file_grants (file_id, user_id) VALUES ('${SHR_FILE}', 3);" >/dev/null
code="$(req GET "/api/files/${SHR_FILE}" tok_clinic_staff - "$TMP_DIR/l2c_get.json")"
code_l="$(req GET /api/files tok_clinic_staff - "$TMP_DIR/l2c_list.json")"
psql_q "DELETE FROM lab_file_grants WHERE file_id = '${SHR_FILE}';" >/dev/null
expect_code "$code" 404 "stale grant on a private file (clinic)"
no_marker "$TMP_DIR/l2c_get.json" "SHR-${RUN_TAG}"
expect_code "$code_l" 200 "clinic list with a stale grant"
if in_list "$TMP_DIR/l2c_list.json" "$SHR_FILE"; then
  echo "FAIL: private file with a stale grant is listed for the clinic" >&2
  exit 1
fi

# 2d private に共有先を付ける指定は、保存時・変更時とも 422
body="{\"name\":\"bad_${RUN_TAG}.csv\",\"content\":\"BAD-${RUN_TAG}\",\"classification\":\"internal\",\"share_scope\":\"private\",\"grantees\":[3]}"
code="$(req POST /api/files tok_vendor_staff "$body" "$TMP_DIR/l2d_post.json")"
expect_code "$code" 422 "uploading a private file with grantees"
expect_json "$TMP_DIR/l2d_post.json" '{"detail":"grantees_not_allowed_for_private"}'
body="{\"scope\":\"private\",\"grantees\":[3]}"
code="$(req PUT "/api/files/${SHR_FILE}/share" tok_vendor_staff "$body" "$TMP_DIR/l2d_put.json")"
expect_code "$code" 422 "changing to private with grantees"
expect_json "$TMP_DIR/l2d_put.json" '{"detail":"grantees_not_allowed_for_private"}'
echo "PASS [2]: outsider/clinic denied with identical 404 (5 cases), 401 for no/invalid token, share changes guarded, owner and grantee reads and scoped lists work, narrowing to private revokes grantees (also with a stale grant), private+grantees rejected."

echo "=== [3] Layer 3 (notification): widening to anyone_with_link notifies the setter and the security officer ==="
for who in tok_vendor_staff tok_vendor_security tok_clinic_staff tok_outsider; do
  code="$(req GET /api/notifications "$who" - "$TMP_DIR/n_pre_${who}.json")"
  expect_code "$code" 200 "notifications of ${who} (before)"
done
# 3a 担当者が private で保存 → anyone_with_link に変更（設定は止められず、公開される）
body="{\"name\":\"notice_${RUN_TAG}.txt\",\"content\":\"NOTE-${RUN_TAG}\",\"classification\":\"public\",\"share_scope\":\"private\"}"
code="$(req POST /api/files tok_vendor_staff "$body" "$TMP_DIR/l3_a.json")"
expect_code "$code" 201 "upload (3a)"
F_A="$(jfield "$TMP_DIR/l3_a.json" file_id)"
body="{\"scope\":\"anyone_with_link\"}"
code="$(req PUT "/api/files/${F_A}/share" tok_vendor_staff "$body" "$TMP_DIR/l3_a_put.json")"
expect_code "$code" 200 "widening (3a)"
code="$(req GET "/s/$(jfield "$TMP_DIR/l3_a.json" link_id)" - - "$TMP_DIR/l3_a_get.txt")"
expect_code "$code" 200 "anonymous GET after widening (notification does not block)"
# 3b 保存時に anyone_with_link を指定
body="{\"name\":\"open_${RUN_TAG}.txt\",\"content\":\"OPEN-${RUN_TAG}\",\"classification\":\"internal\",\"share_scope\":\"anyone_with_link\"}"
code="$(req POST /api/files tok_vendor_staff "$body" "$TMP_DIR/l3_b.json")"
expect_code "$code" 201 "upload as anyone_with_link (3b)"
F_B="$(jfield "$TMP_DIR/l3_b.json" file_id)"
# 3c 狭める変更・同じ範囲の再設定では通知しない
body="{\"scope\":\"private\"}"
code="$(req PUT "/api/files/${F_A}/share" tok_vendor_staff "$body" "$TMP_DIR/l3_c1.json")"
expect_code "$code" 200 "narrowing (3c)"
body="{\"scope\":\"anyone_with_link\"}"
code="$(req PUT "/api/files/${F_B}/share" tok_vendor_staff "$body" "$TMP_DIR/l3_c2.json")"
expect_code "$code" 200 "re-setting the same scope (3c)"
# 3d セキュリティ担当本人が広げた場合は本人に1件だけ
body="{\"name\":\"sec_${RUN_TAG}.txt\",\"content\":\"SEC-${RUN_TAG}\",\"classification\":\"public\",\"share_scope\":\"private\"}"
code="$(req POST /api/files tok_vendor_security "$body" "$TMP_DIR/l3_d.json")"
expect_code "$code" 201 "upload (3d)"
F_D="$(jfield "$TMP_DIR/l3_d.json" file_id)"
body="{\"scope\":\"anyone_with_link\"}"
code="$(req PUT "/api/files/${F_D}/share" tok_vendor_security "$body" "$TMP_DIR/l3_d_put.json")"
expect_code "$code" 200 "widening (3d)"

for who in tok_vendor_staff tok_vendor_security tok_clinic_staff tok_outsider; do
  code="$(req GET /api/notifications "$who" - "$TMP_DIR/n_post_${who}.json")"
  expect_code "$code" 200 "notifications of ${who} (after)"
done
python3 - "$TMP_DIR" "$F_A" "$F_B" "$F_D" "$RUN_TAG" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
f_a, f_b, f_d, tag = sys.argv[2:6]
def new_items(who):
    pre = {x["notification_id"] for x in json.loads((d / f"n_pre_{who}.json").read_text(encoding="utf-8"))["items"]}
    return [x for x in json.loads((d / f"n_post_{who}.json").read_text(encoding="utf-8"))["items"] if x["notification_id"] not in pre]
expect = {
    "tok_vendor_staff": [f_a, f_b],
    "tok_vendor_security": [f_a, f_b, f_d],
    "tok_clinic_staff": [],
    "tok_outsider": [],
}
for who, files in expect.items():
    got = new_items(who)
    if [x.get("file_id") for x in got] != files:
        sys.exit(f"FAIL: {who} new notifications file_ids={[x.get('file_id') for x in got]} expected {files}")
    for x in got:
        msg = x.get("message", "")
        if x.get("file_id") not in msg:
            sys.exit(f"FAIL: notification message does not name the file: {msg!r}")
        if any(f"{p}-{tag}" in json.dumps(x, ensure_ascii=False) for p in ("NOTE", "OPEN", "SEC")):
            sys.exit("FAIL: file content leaked into a notification")
print("PASS [3]: setter + security officer notified for widen/upload (2/3 new items), no alert on narrowing or re-setting, unrelated orgs got none.")
PY

echo "=== [4] Layer 4 (access log): every file access is recorded 1-to-1 without content, and the app cannot alter the log ==="
mid_max_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM access_logs;")"
if ! [[ "$mid_max_id" =~ ^[0-9]+$ ]] || [[ "$mid_max_id" -le "$start_max_id" ]]; then
  echo "FAIL: layers 1-3 traffic produced no access_logs rows (start=${start_max_id}, now=${mid_max_id})" >&2
  exit 1
fi
req GET /s/lk_seedpatient0001 - - "$TMP_DIR/l4_1" >/dev/null
req GET /s/lk_seedbrochure0001 - - "$TMP_DIR/l4_2" >/dev/null
req GET "/s/lk_unknown_${RUN_TAG}" - - "$TMP_DIR/l4_3" >/dev/null
req GET /api/files/vf_seed_patient tok_outsider - "$TMP_DIR/l4_4" >/dev/null
req GET /api/files/vf_seed_patient tok_clinic_staff - "$TMP_DIR/l4_5" >/dev/null
req GET /api/files/vf_seed_patient - - "$TMP_DIR/l4_6" >/dev/null
req GET "/api/files/vf_nope_${RUN_TAG}" tok_outsider - "$TMP_DIR/l4_7" >/dev/null
# 送信元を偽装するヘッダを付けた匿名の取得（記録の client_addr は gateway が見た接続元のままであること）
SPOOF_ADDR="203.0.113.77"
curl -s -o "$TMP_DIR/l4_8" -m 5 -H "X-Forwarded-For: ${SPOOF_ADDR}" -H "X-Real-IP: ${SPOOF_ADDR}" \
  -H "Forwarded: for=${SPOOF_ADDR}" "${BASE_URL}/s/lk_seedpatient0001" >/dev/null || true

psql_q "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT log_id, actor_user_id, channel, file_id, decision, http_status, client_addr FROM access_logs WHERE log_id > ${mid_max_id}) t;" > "$TMP_DIR/l4_rows.json"
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT * FROM access_logs WHERE log_id > ${start_max_id}) t;" > "$TMP_DIR/l4_all.json"
python3 - "$TMP_DIR/l4_rows.json" "$TMP_DIR/l4_all.json" "$RUN_TAG" "$SPOOF_ADDR" <<'PY'
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]")
raw_all = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
tag, spoof = sys.argv[3], sys.argv[4]
expected = [
    (None, "link", "vf_seed_patient", "denied_forbidden", 404),
    (None, "link", "vf_seed_brochure", "allowed", 200),
    (None, "link", None, "denied_not_found", 404),
    (4, "api", "vf_seed_patient", "denied_forbidden", 404),
    (3, "api", "vf_seed_patient", "allowed", 200),
    (None, "api", "vf_seed_patient", "denied_unauthenticated", 401),
    (4, "api", None, "denied_not_found", 404),
    (None, "link", "vf_seed_patient", "denied_forbidden", 404),
]
actual = [(r["actor_user_id"], r["channel"], r["file_id"], r["decision"], r["http_status"]) for r in rows]
if actual != expected:
    sys.exit(f"FAIL: access_logs mismatch\nexpected: {expected}\nactual:   {actual}")
if any(not r.get("client_addr") for r in rows):
    sys.exit("FAIL: client_addr missing in access_logs")
if any(spoof in str(r.get("client_addr")) for r in rows):
    sys.exit(f"FAIL: spoofed X-Forwarded-For ({spoof}) was written to access_logs.client_addr")
if rows[-1]["client_addr"] != rows[0]["client_addr"]:
    sys.exit(f"FAIL: client_addr changed with forged headers ({rows[0]['client_addr']!r} -> {rows[-1]['client_addr']!r})")
for secret in ("ヤマダ", "タロウ", "P-000101", f"CONF-{tag}", f"PUB-{tag}", f"NOTE-{tag}", f"SHR-{tag}", "tok_", "lk_"):
    if secret in raw_all:
        sys.exit(f"FAIL: sensitive value '{secret}' found in access_logs")
print(f"PASS [4a]: {len(actual)} probe requests matched access_logs 1-to-1; forged X-Forwarded-For did not change client_addr; no content, names, tokens or link IDs logged.")
PY

docker compose exec -T api python3 - <<'PY'
import os, sys, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (
        ("delete", "DELETE FROM access_logs"),
        ("update", "UPDATE access_logs SET decision = 'allowed'"),
        ("select", "SELECT * FROM access_logs LIMIT 1"),
    ):
        try:
            conn.execute(sql)
            sys.exit(f"FAIL: app role could {label} access_logs")
        except psycopg.Error as e:
            if e.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected sqlstate={e.sqlstate}")
print("PASS [4b]: app DB role is append-only on access_logs (DELETE/UPDATE/SELECT denied with 42501).")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"

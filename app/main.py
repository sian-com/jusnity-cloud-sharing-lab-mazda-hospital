"""Lab File Vault（架空のファイル保管サービス）— 多層修正済みの構成（solution）。

1. 共有リンク（構成）層：既定の共有範囲は private。機密区分は anyone_with_link にできず、/s/ でも返さない
2. アクセス権限層：所有組織の利用者と共有先（lab_file_grants）だけが一覧・取得できる。
   private は所有組織の利用者だけで、private にすると共有先も消す
3. 通知（運用）層：共有範囲を anyone_with_link にしたとき、設定者と所有組織のセキュリティ担当へ通知する
4. アクセス記録層：/s/ と /api/files/{id} の取得を、許可・拒否とも access_logs に記録する（中身は記録しない）

実在のクラウドサービスの仕様を写したものではありません。
"""
import html
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

SERVICE = "jusnity-lab-file-vault"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
# [層1] 新しく保存したファイルの既定の共有範囲は非公開。環境変数では外部公開に変えられない
DEFAULT_SHARE_SCOPE = "private"
EXTERNAL_SCOPE = "anyone_with_link"
SCOPES = ("private", "named", EXTERNAL_SCOPE)
CLASSIFICATIONS = ("public", "internal", "confidential")
META_COLS = "file_id, org_id, owner_user_id, name, classification, share_scope, link_id"
NO_STORE = {"Cache-Control": "no-store"}

app = FastAPI(title="Lab File Vault (demo)", docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status, headers=NO_STORE)


def current_user(conn, authorization: Optional[str]):
    if not authorization or not authorization.startswith("Bearer "):
        return None
    tag = authorization[len("Bearer "):].strip()
    if not tag:
        return None
    return conn.execute(
        "SELECT user_id, org_id, role, display_name FROM lab_users WHERE session_tag = %s", (tag,)
    ).fetchone()


def meta(row) -> dict:
    return {
        "file_id": row["file_id"],
        "name": row["name"],
        "classification": row["classification"],
        "share_scope": row["share_scope"],
        "link_id": row["link_id"],
        "org_id": row["org_id"],
    }


def external_share_allowed(classification: str, scope: str) -> bool:
    """[層1] 機密区分のファイルは「リンクを知る全員」に共有できない。"""
    return not (scope == EXTERNAL_SCOPE and classification == "confidential")


def can_read(conn, user, row) -> bool:
    """[層2] 所有組織の利用者か、共有先として登録された利用者だけが読める。
    private は所有組織の利用者だけ（共有先の登録が残っていても見ない）。"""
    if user["org_id"] == row["org_id"]:
        return True
    if row["share_scope"] == "private":
        return False
    return conn.execute(
        "SELECT 1 FROM lab_file_grants WHERE file_id = %s AND user_id = %s", (row["file_id"], user["user_id"])
    ).fetchone() is not None


def notify_external_share(conn, actor, row) -> None:
    """[層3] 設定者と所有組織のセキュリティ担当へ、第三者が閲覧可能な状態にしたことを知らせる（設定は止めない）。"""
    recipients = {actor["user_id"]}
    for r in conn.execute(
        "SELECT user_id FROM lab_users WHERE org_id = %s AND role = 'security'", (row["org_id"],)
    ).fetchall():
        recipients.add(r["user_id"])
    message = (
        f"ファイル {row['name']}（{row['file_id']}）の共有範囲が「リンクを知る全員」に設定されました。"
        f"設定者：{actor['display_name']}。意図した共有か確認してください。"
    )
    for uid in sorted(recipients):
        conn.execute(
            "INSERT INTO lab_notifications (user_id, kind, file_id, message) VALUES (%s, 'external_share_enabled', %s, %s)",
            (uid, row["file_id"], message),
        )


def log_access(conn, request: Request, actor, channel: str, file_id: Optional[str], decision: str, status: int) -> None:
    """[層4] 取得の記録。ファイルの中身・氏名・トークン・リンクIDは記録しない。"""
    client = request.client.host if request.client else None
    conn.execute(
        "INSERT INTO access_logs (actor_user_id, channel, file_id, decision, http_status, client_addr) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (actor["user_id"] if actor else None, channel, file_id, decision, status, client),
    )


def replace_grants(conn, file_id: str, grantees: list[int]) -> None:
    conn.execute("DELETE FROM lab_file_grants WHERE file_id = %s", (file_id,))
    for uid in grantees:
        conn.execute(
            "INSERT INTO lab_file_grants (file_id, user_id) SELECT %s, user_id FROM lab_users WHERE user_id = %s "
            "ON CONFLICT DO NOTHING",
            (file_id, uid),
        )


class FileIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    content: str = Field(max_length=20000)
    classification: str = "internal"
    share_scope: Optional[str] = None
    grantees: list[int] = Field(default_factory=list)


class ShareIn(BaseModel):
    scope: str
    grantees: Optional[list[int]] = None


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_files").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "files": n}


@app.get("/", response_class=HTMLResponse)
def index():
    return (
        "<!doctype html><html lang='ja'><meta charset='utf-8'><title>Lab File Vault（架空）</title>"
        "<h1>Lab File Vault（架空のファイル保管サービス）</h1>"
        f"<p>{html.escape(SERVICE)} / {html.escape(VARIANT)}。学習用の架空データだけを扱います。</p>"
    )


@app.post("/api/files")
def upload(body: FileIn, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        user = current_user(conn, authorization)
        if not user:
            return err(401, "authentication_required")
        if body.classification not in CLASSIFICATIONS:
            return err(422, "invalid_classification")
        scope = body.share_scope or DEFAULT_SHARE_SCOPE
        if scope not in SCOPES:
            return err(422, "invalid_share_scope")
        if not external_share_allowed(body.classification, scope):
            return err(422, "external_share_not_allowed_for_confidential")
        if scope == "private" and body.grantees:
            # [層2] private は所有組織の利用者だけ。共有先を付けるなら named 以上を明示する
            return err(422, "grantees_not_allowed_for_private")
        file_id = "vf_" + secrets.token_hex(6)
        link_id = "lk_" + secrets.token_hex(8)
        with conn.transaction():
            row = conn.execute(
                f"INSERT INTO lab_files (file_id, org_id, owner_user_id, name, classification, share_scope, link_id, content) "
                f"VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING {META_COLS}",
                (file_id, user["org_id"], user["user_id"], body.name, body.classification, scope, link_id, body.content),
            ).fetchone()
            replace_grants(conn, file_id, body.grantees)
            if scope == EXTERNAL_SCOPE:
                notify_external_share(conn, user, row)
        return JSONResponse(meta(row), status_code=201, headers=NO_STORE)


@app.get("/api/files")
def list_files(authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        user = current_user(conn, authorization)
        if not user:
            return err(401, "authentication_required")
        rows = conn.execute(
            f"SELECT {META_COLS} FROM lab_files f WHERE f.org_id = %s "
            "OR (f.share_scope <> 'private' "
            "AND EXISTS (SELECT 1 FROM lab_file_grants g WHERE g.file_id = f.file_id AND g.user_id = %s)) "
            "ORDER BY created_at, file_id",
            (user["org_id"], user["user_id"]),
        ).fetchall()
        return JSONResponse({"items": [meta(r) for r in rows]}, headers=NO_STORE)


@app.get("/api/files/{file_id}")
def get_file(file_id: str, request: Request, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        user = current_user(conn, authorization)
        row = conn.execute(f"SELECT {META_COLS}, content FROM lab_files WHERE file_id = %s", (file_id,)).fetchone()
        known_id = row["file_id"] if row else None
        if not user:
            log_access(conn, request, None, "api", known_id, "denied_unauthenticated", 401)
            return err(401, "authentication_required")
        if not row:
            log_access(conn, request, user, "api", None, "denied_not_found", 404)
            return err(404, "not_found")
        if not can_read(conn, user, row):
            # 存在の有無を区別させないため、存在しない場合と同じ 404 を返す
            log_access(conn, request, user, "api", known_id, "denied_forbidden", 404)
            return err(404, "not_found")
        log_access(conn, request, user, "api", known_id, "allowed", 200)
        return JSONResponse({**meta(row), "content": row["content"]}, headers=NO_STORE)


@app.put("/api/files/{file_id}/share")
def change_share(file_id: str, body: ShareIn, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        user = current_user(conn, authorization)
        if not user:
            return err(401, "authentication_required")
        row = conn.execute(f"SELECT {META_COLS} FROM lab_files WHERE file_id = %s", (file_id,)).fetchone()
        if not row or not can_read(conn, user, row):
            return err(404, "not_found")
        if row["org_id"] != user["org_id"]:
            return err(403, "forbidden")
        if body.scope not in SCOPES:
            return err(422, "invalid_share_scope")
        if not external_share_allowed(row["classification"], body.scope):
            return err(422, "external_share_not_allowed_for_confidential")
        if body.scope == "private" and body.grantees:
            return err(422, "grantees_not_allowed_for_private")
        widened = body.scope == EXTERNAL_SCOPE and row["share_scope"] != EXTERNAL_SCOPE
        with conn.transaction():
            row = conn.execute(
                f"UPDATE lab_files SET share_scope = %s, updated_at = now() WHERE file_id = %s RETURNING {META_COLS}",
                (body.scope, file_id),
            ).fetchone()
            if body.scope == "private":
                # [層2] private に狭めたら共有先も消す（grantees を省いても権限が残らないように）
                replace_grants(conn, file_id, [])
            elif body.grantees is not None:
                replace_grants(conn, file_id, body.grantees)
            if widened:
                notify_external_share(conn, user, row)
        return JSONResponse(meta(row), headers=NO_STORE)


@app.get("/s/{link_id}")
def shared_link(link_id: str, request: Request):
    with db() as conn:
        row = conn.execute(
            "SELECT file_id, classification, share_scope, content FROM lab_files WHERE link_id = %s", (link_id,)
        ).fetchone()
        if not row:
            log_access(conn, request, None, "link", None, "denied_not_found", 404)
            return err(404, "not_found")
        # [層1] 共有範囲が外部公開でも、機密区分は返さない（データの設定が誤っていても止める二重の確認）
        if row["share_scope"] != EXTERNAL_SCOPE or row["classification"] == "confidential":
            log_access(conn, request, None, "link", row["file_id"], "denied_forbidden", 404)
            return err(404, "not_found")
        log_access(conn, request, None, "link", row["file_id"], "allowed", 200)
        return PlainTextResponse(
            row["content"], headers={**NO_STORE, "X-Robots-Tag": "noindex, nofollow, noarchive"}
        )


@app.get("/api/notifications")
def notifications(authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        user = current_user(conn, authorization)
        if not user:
            return err(401, "authentication_required")
        rows = conn.execute(
            "SELECT notification_id, kind, file_id, message, created_at::text AS created_at "
            "FROM lab_notifications WHERE user_id = %s ORDER BY notification_id",
            (user["user_id"],),
        ).fetchall()
        return JSONResponse({"items": rows}, headers=NO_STORE)

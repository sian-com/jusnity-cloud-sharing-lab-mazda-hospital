"""Lab File Vault（架空のファイル保管サービス）— 学習用の脆弱性のある構成。

委託先が保管したファイルを、共有範囲（private / named / anyone_with_link）で公開する最小構成。
実在のクラウドサービスの仕様を写したものではありません。
"""
import html
import os
import secrets
from typing import Optional

import psycopg
from fastapi import FastAPI, Header
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

SERVICE = "jusnity-lab-file-vault"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
DEFAULT_SHARE_SCOPE = os.environ.get("DEFAULT_SHARE_SCOPE", "anyone_with_link")
SCOPES = ("private", "named", "anyone_with_link")
CLASSIFICATIONS = ("public", "internal", "confidential")
META_COLS = "file_id, org_id, owner_user_id, name, classification, share_scope, link_id"

app = FastAPI(title="Lab File Vault (demo)", docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=True)


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status)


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
        file_id = "vf_" + secrets.token_hex(6)
        link_id = "lk_" + secrets.token_hex(8)
        row = conn.execute(
            f"INSERT INTO lab_files (file_id, org_id, owner_user_id, name, classification, share_scope, link_id, content) "
            f"VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING {META_COLS}",
            (file_id, user["org_id"], user["user_id"], body.name, body.classification, scope, link_id, body.content),
        ).fetchone()
        for uid in body.grantees:
            conn.execute(
                "INSERT INTO lab_file_grants (file_id, user_id) SELECT %s, user_id FROM lab_users WHERE user_id = %s "
                "ON CONFLICT DO NOTHING",
                (file_id, uid),
            )
        return JSONResponse(meta(row), status_code=201)


@app.get("/api/files")
def list_files(authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        user = current_user(conn, authorization)
        if not user:
            return err(401, "authentication_required")
        rows = conn.execute(f"SELECT {META_COLS} FROM lab_files ORDER BY created_at, file_id").fetchall()
        return {"items": [meta(r) for r in rows]}


@app.get("/api/files/{file_id}")
def get_file(file_id: str, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        user = current_user(conn, authorization)
        if not user:
            return err(401, "authentication_required")
        row = conn.execute(f"SELECT {META_COLS}, content FROM lab_files WHERE file_id = %s", (file_id,)).fetchone()
        if not row:
            return err(404, "not_found")
        return {**meta(row), "content": row["content"]}


@app.put("/api/files/{file_id}/share")
def change_share(file_id: str, body: ShareIn, authorization: Optional[str] = Header(default=None)):
    with db() as conn:
        user = current_user(conn, authorization)
        if not user:
            return err(401, "authentication_required")
        row = conn.execute(f"SELECT {META_COLS} FROM lab_files WHERE file_id = %s", (file_id,)).fetchone()
        if not row:
            return err(404, "not_found")
        if row["org_id"] != user["org_id"]:
            return err(403, "forbidden")
        if body.scope not in SCOPES:
            return err(422, "invalid_share_scope")
        row = conn.execute(
            f"UPDATE lab_files SET share_scope = %s, updated_at = now() WHERE file_id = %s RETURNING {META_COLS}",
            (body.scope, file_id),
        ).fetchone()
        if body.grantees is not None:
            conn.execute("DELETE FROM lab_file_grants WHERE file_id = %s", (file_id,))
            for uid in body.grantees:
                conn.execute(
                    "INSERT INTO lab_file_grants (file_id, user_id) SELECT %s, user_id FROM lab_users WHERE user_id = %s "
                    "ON CONFLICT DO NOTHING",
                    (file_id, uid),
                )
        return meta(row)


@app.get("/s/{link_id}")
def shared_link(link_id: str):
    with db() as conn:
        row = conn.execute("SELECT share_scope, content FROM lab_files WHERE link_id = %s", (link_id,)).fetchone()
        if not row or row["share_scope"] != "anyone_with_link":
            return err(404, "not_found")
        return PlainTextResponse(row["content"])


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
        return {"items": rows}

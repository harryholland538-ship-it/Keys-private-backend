from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel

APP_NAME = "OpenXBL Private Backend"
DB_PATH = Path("./openxbl_private.db")

SITE_URL = os.getenv("SITE_URL", "https://your-netlify-site.netlify.app")
FRONTEND_LOGIN_SUCCESS = f"{SITE_URL}#/dashboard"
FRONTEND_LOGIN_FAILURE = f"{SITE_URL}#/login"

MICROSOFT_CLIENT_ID = os.getenv("MICROSOFT_CLIENT_ID", "")
MICROSOFT_CLIENT_SECRET = os.getenv("MICROSOFT_CLIENT_SECRET", "")
MICROSOFT_REDIRECT_URI = os.getenv(
    "MICROSOFT_REDIRECT_URI",
    "https://keys-private-backend.onrender.com/auth/microsoft/callback",
)
MICROSOFT_TENANT = os.getenv("MICROSOFT_TENANT", "common")

BASE_HOURLY_LIMIT = int(os.getenv("BASE_HOURLY_LIMIT", "5000"))
UPSTREAM_API_KEY = os.getenv("UPSTREAM_API_KEY", "")

app = FastAPI(title=APP_NAME)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with closing(db()) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                microsoft_oid TEXT UNIQUE,
                email TEXT,
                display_name TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_token TEXT UNIQUE NOT NULL,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS api_keys (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                key_hash TEXT UNIQUE NOT NULL,
                key_preview TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS request_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                api_key_preview TEXT,
                endpoint TEXT NOT NULL,
                tag TEXT,
                result TEXT,
                status_code INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.commit()


@app.on_event("startup")
def startup() -> None:
    init_db()


class HourlyLimiter:
    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.events: dict[str, deque[float]] = defaultdict(deque)

    def check_and_consume(self, bucket_key: str) -> tuple[int, int, int]:
        now = time.time()
        cutoff = now - 3600
        q = self.events[bucket_key]

        while q and q[0] < cutoff:
            q.popleft()

        used = len(q)
        if used >= self.limit:
            retry_after = int(max(1, 3600 - (now - q[0]))) if q else 3600
            raise HTTPException(
                status_code=429,
                detail={
                    "error": "hourly_limit_reached",
                    "limit": self.limit,
                    "used": used,
                    "remaining": 0,
                    "retry_after_seconds": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )

        q.append(now)
        used += 1
        remaining = max(0, self.limit - used)
        return self.limit, used, remaining


limiter = HourlyLimiter(BASE_HOURLY_LIMIT)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def mask_preview(raw_key: str) -> str:
    if len(raw_key) < 8:
        return raw_key
    return raw_key[:4] + "_" + raw_key[-4:]


def create_api_key_string() -> str:
    return "priv_" + secrets.token_urlsafe(24)


def log_request(
    user_id: int | None,
    api_key_preview: str | None,
    endpoint: str,
    tag: str | None,
    result: str,
    status_code: int,
) -> None:
    with closing(db()) as conn:
        conn.execute(
            """
            INSERT INTO request_logs
            (user_id, api_key_preview, endpoint, tag, result, status_code, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (user_id, api_key_preview, endpoint, tag, result, status_code, now_iso()),
        )
        conn.commit()


def require_session(x_session_token: str | None = Header(default=None)) -> sqlite3.Row:
    if not x_session_token:
        raise HTTPException(status_code=401, detail="missing_session")

    with closing(db()) as conn:
        row = conn.execute(
            """
            SELECT users.*
            FROM sessions
            JOIN users ON users.id = sessions.user_id
            WHERE sessions.session_token = ?
            """,
            (x_session_token,),
        ).fetchone()

    if not row:
        raise HTTPException(status_code=401, detail="invalid_session")
    return row


def require_api_key(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing_bearer_key")

    raw_key = authorization.removeprefix("Bearer ").strip()
    key_h = hash_key(raw_key)

    with closing(db()) as conn:
        row = conn.execute(
            "SELECT * FROM api_keys WHERE key_hash = ? AND is_active = 1",
            (key_h,),
        ).fetchone()

    if not row:
        raise HTTPException(status_code=401, detail="invalid_api_key")
    return dict(row)


class KeyCreateBody(BaseModel):
    name: str


class MicrosoftUserInfo(BaseModel):
    oid: str
    email: str | None = None
    display_name: str | None = None


@app.get("/")
def root() -> dict[str, Any]:
    return {"status": "backend working", "service": APP_NAME}


@app.get("/api/status")
def status() -> dict[str, Any]:
    return {
        "service": APP_NAME,
        "ok": True,
        "microsoft_login_configured": bool(
            MICROSOFT_CLIENT_ID and MICROSOFT_CLIENT_SECRET
        ),
        "base_hourly_limit": BASE_HOURLY_LIMIT,
    }


@app.get("/auth/microsoft/login")
def microsoft_login() -> RedirectResponse:
    if not MICROSOFT_CLIENT_ID:
        raise HTTPException(status_code=500, detail="missing_microsoft_client_id")

    state = secrets.token_urlsafe(24)
    auth_url = (
        f"https://login.microsoftonline.com/{MICROSOFT_TENANT}/oauth2/v2.0/authorize"
        f"?client_id={MICROSOFT_CLIENT_ID}"
        f"&response_type=code"
        f"&redirect_uri={MICROSOFT_REDIRECT_URI}"
        f"&response_mode=query"
        f"&scope=openid%20profile%20email"
        f"&state={state}"
    )
    return RedirectResponse(auth_url)


@app.get("/auth/microsoft/callback")
def microsoft_callback(code: str | None = None, state: str | None = None) -> RedirectResponse:
    if not code:
        return RedirectResponse(FRONTEND_LOGIN_FAILURE)

    # Placeholder user until you wire the real Microsoft token exchange.
    user = MicrosoftUserInfo(
        oid="placeholder-oid",
        email="owner@example.com",
        display_name="Private Owner",
    )

    with closing(db()) as conn:
        existing = conn.execute(
            "SELECT * FROM users WHERE microsoft_oid = ?",
            (user.oid,),
        ).fetchone()

        if existing:
            user_id = existing["id"]
        else:
            cur = conn.execute(
                """
                INSERT INTO users (microsoft_oid, email, display_name, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (user.oid, user.email, user.display_name, now_iso()),
            )
            user_id = cur.lastrowid
            conn.commit()

        session_token = secrets.token_urlsafe(32)
        conn.execute(
            """
            INSERT INTO sessions (session_token, user_id, created_at)
            VALUES (?, ?, ?)
            """,
            (session_token, user_id, now_iso()),
        )
        conn.commit()

    response = RedirectResponse(FRONTEND_LOGIN_SUCCESS)
    response.set_cookie("session_token", session_token, httponly=True, samesite="lax")
    return response


@app.get("/api/me")
def me(user: sqlite3.Row = Depends(require_session)) -> dict[str, Any]:
    return {
        "id": user["id"],
        "email": user["email"],
        "display_name": user["display_name"],
    }


@app.post("/api/keys")
def create_key(body: KeyCreateBody, user: sqlite3.Row = Depends(require_session)) -> dict[str, Any]:
    raw_key = create_api_key_string()
    key_preview = mask_preview(raw_key)

    with closing(db()) as conn:
        conn.execute(
            """
            INSERT INTO api_keys (user_id, name, key_hash, key_preview, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (user["id"], body.name, hash_key(raw_key), key_preview, now_iso()),
        )
        conn.commit()

    return {
        "name": body.name,
        "key": raw_key,
        "key_preview": key_preview,
        "warning": "Store this key now. It is only returned once.",
    }


@app.get("/api/keys")
def list_keys(user: sqlite3.Row = Depends(require_session)) -> dict[str, Any]:
    with closing(db()) as conn:
        rows = conn.execute(
            """
            SELECT name, key_preview, is_active, created_at
            FROM api_keys
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (user["id"],),
        ).fetchall()

    return {"items": [dict(r) for r in rows]}


@app.get("/api/check/{tag}")
def check_tag(tag: str, api_key: dict[str, Any] = Depends(require_api_key)) -> JSONResponse:
    limit, used, remaining = limiter.check_and_consume(api_key["key_preview"])

    # Placeholder result until you wire the approved upstream/Xbox-connected lookup.
    result = {
        "tag": tag,
        "status": "queued",
        "classification": "unknown",
        "source": "backend_placeholder",
        "hourly_limit": limit,
        "used_this_hour": used,
        "remaining_this_hour": remaining,
    }

    log_request(
        user_id=api_key["user_id"],
        api_key_preview=api_key["key_preview"],
        endpoint="/api/check/{tag}",
        tag=tag,
        result=result["classification"],
        status_code=200,
    )
    return JSONResponse(result)


@app.get("/api/usage")
def usage(api_key: dict[str, Any] = Depends(require_api_key)) -> dict[str, Any]:
    bucket_key = api_key["key_preview"]
    q = limiter.events[bucket_key]
    now = time.time()
    cutoff = now - 3600

    while q and q[0] < cutoff:
        q.popleft()

    used = len(q)
    return {
        "hourly_limit": limiter.limit,
        "used_this_hour": used,
        "remaining_this_hour": max(0, limiter.limit - used),
    }


@app.get("/api/logs")
def logs(api_key: dict[str, Any] = Depends(require_api_key)) -> dict[str, Any]:
    with closing(db()) as conn:
        rows = conn.execute(
            """
            SELECT endpoint, tag, result, status_code, created_at
            FROM request_logs
            WHERE api_key_preview = ?
            ORDER BY id DESC
            LIMIT 100
            """,
            (api_key["key_preview"],),
        ).fetchall()

    return {"items": [dict(r) for r in rows]}


@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
    detail = exc.detail if isinstance(exc.detail, dict) else {"error": exc.detail}
    return JSONResponse(
        status_code=exc.status_code,
        content=detail,
        headers=exc.headers or {},
    )

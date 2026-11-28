from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any

from fastapi import Cookie, Depends, FastAPI, File, HTTPException, Response, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

import local_store
from analyzer import ALLOWED_EXTENSIONS, MAX_UPLOAD_BYTES, analyze_upload

app = FastAPI(
    title="Red Owl API",
    version="0.2.0",
    description="Análise de evidências EML e JSON com armazenamento SQLite local ou PostgreSQL configurável.",
)
configured_origins = os.environ.get("CORS_ORIGINS", "")
allowed_origins = (
    [origin.strip() for origin in configured_origins.split(",") if origin.strip()]
    if configured_origins
    else (
        []
        if os.environ.get("APP_ENV", "development").lower() == "production"
        else ["http://localhost:5173", "http://127.0.0.1:5173"]
    )
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def disable_api_caching(request: Any, call_next: Any) -> Any:
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    if os.environ.get("APP_ENV", "development").lower() == "production":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response

SESSION_COOKIE = "redowl_session"
COOKIE_SECURE = os.environ.get("APP_ENV", "development").lower() == "production"
if COOKIE_SECURE:
    SESSION_COOKIE = "__Host-redowl_session"

class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=48, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=128)


class LocalRegistration(Credentials):
    terms_accepted: bool


class PasswordRecovery(BaseModel):
    username: str = Field(min_length=3, max_length=48, pattern=r"^[A-Za-z0-9_.-]+$")
    recovery_code: str = Field(pattern=r"^[A-Fa-f0-9]{32}$")
    new_password: str = Field(min_length=12, max_length=128)


class SavedCase(BaseModel):
    result: dict[str, Any]
    current_stage: int = Field(default=0, ge=0, le=7)


class GoogleCredential(BaseModel):
    credential: str = Field(min_length=20, max_length=8192)


class GoogleRegistration(GoogleCredential):
    terms_accepted: bool


class SavedCaseUpdate(SavedCase):
    pass


class StageUpdate(BaseModel):
    current_stage: int = Field(ge=0, le=7)


class AccountDeletionConfirmation(BaseModel):
    confirmation: str = Field(pattern=r"^EXCLUIR$")


@app.on_event("startup")
def startup() -> None:
    local_store.initialize()


def current_user_id(
    redowl_session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
) -> int | None:
    return local_store.session_user(redowl_session)


def require_user(user_id: int | None = Depends(current_user_id)) -> int:
    if user_id is None:
        raise HTTPException(status_code=401, detail="Faça login para continuar.")
    return user_id


def verified_google_identity(credential: str) -> dict[str, str]:
    client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    if not client_id:
        raise HTTPException(status_code=503, detail="Login Google não configurado. Defina GOOGLE_CLIENT_ID no arquivo .env.")
    try:
        from google.auth.transport.requests import Request as GoogleRequest
        from google.oauth2 import id_token

        claims = id_token.verify_oauth2_token(credential, GoogleRequest(), client_id)
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Credencial Google inválida ou expirada.") from exc
    if not claims.get("sub") or not claims.get("email") or not claims.get("email_verified"):
        raise HTTPException(status_code=401, detail="A conta Google não forneceu um e-mail verificado.")
    return {"sub": str(claims["sub"]), "email": str(claims["email"]), "name": str(claims.get("name") or claims["email"])}


def start_session(response: Response, user_id: int) -> None:
    token, max_age = local_store.create_session(user_id)
    response.set_cookie(
        key=SESSION_COOKIE,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
        path="/",
    )


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "storage": "postgres" if os.environ.get("DATABASE_URL") else "local-sqlite",
        "deployment": os.environ.get("RED_OWL_DEPLOYMENT", "local"),
        "external_queries": False,
    }


@app.get("/api/auth/status")
def auth_status(user_id: int | None = Depends(current_user_id)) -> dict[str, bool]:
    return {
        "configured": local_store.has_local_account(),
        "authenticated": user_id is not None,
        "recovery_configured": bool(
            user_id is not None and local_store.recovery_configured(user_id)
        ),
        "google_linked": bool(user_id is not None and local_store.google_linked(user_id)),
    }


@app.get("/api/auth/config")
def auth_config() -> dict[str, str | bool]:
    client_id = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
    return {
        "google_enabled": bool(client_id),
        "google_client_id": client_id,
        "hosted_demo": os.environ.get("RED_OWL_DEPLOYMENT") == "hosted-demo",
    }


@app.post("/api/auth/google/login")
def google_login(body: GoogleCredential, response: Response) -> dict[str, str]:
    identity = verified_google_identity(body.credential)
    user_id = local_store.google_login_account(identity["sub"], identity["email"], identity["name"])
    if user_id is None:
        raise HTTPException(status_code=404, detail="Essa conta Google ainda não está cadastrada. Escolha Criar conta.")
    start_session(response, user_id)
    return {"email": identity["email"], "display_name": identity["name"]}


@app.post("/api/auth/google/register")
def google_register(body: GoogleRegistration, response: Response) -> dict[str, str]:
    if not body.terms_accepted:
        raise HTTPException(status_code=400, detail="Você precisa aceitar os Termos de Uso para criar a conta.")
    identity = verified_google_identity(body.credential)
    if local_store.google_login_account(identity["sub"], identity["email"], identity["name"]) is not None:
        raise HTTPException(status_code=409, detail="Essa conta Google já está cadastrada. Escolha Entrar.")
    try:
        user_id = local_store.create_google_account(identity["sub"], identity["email"], identity["name"])
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Essa conta Google já está cadastrada. Escolha Entrar.") from exc
    start_session(response, user_id)
    return {"email": identity["email"], "display_name": identity["name"]}


@app.post("/api/auth/google/link")
def google_link(body: GoogleCredential, user_id: int = Depends(require_user)) -> dict[str, str]:
    identity = verified_google_identity(body.credential)
    if not local_store.link_google_account(user_id, identity["sub"], identity["email"], identity["name"]):
        raise HTTPException(status_code=409, detail="Esta conta Google já está vinculada a outro usuário local.")
    return {"email": identity["email"], "display_name": identity["name"]}


@app.post("/api/auth/setup")
def setup_account(
    credentials: LocalRegistration,
    response: Response,
) -> dict[str, str]:
    if not credentials.terms_accepted:
        raise HTTPException(status_code=400, detail="Você precisa aceitar os Termos de Uso para criar a conta.")
    try:
        user_id, recovery_code = local_store.create_account(
            credentials.username, credentials.password
        )
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Esse usuário já existe.") from exc
    start_session(response, user_id)
    return {
        "username": credentials.username.strip(),
        "recovery_code": recovery_code,
    }


@app.post("/api/auth/recovery-code")
def create_recovery_code(user_id: int = Depends(require_user)) -> dict[str, str]:
    recovery_code = local_store.rotate_recovery_code(user_id)
    if recovery_code is None:
        raise HTTPException(status_code=404, detail="Conta local não encontrada.")
    return {"recovery_code": recovery_code}


@app.post("/api/auth/recover")
def recover_password(body: PasswordRecovery, response: Response) -> dict[str, str]:
    if not local_store.recover_account(body.username, body.recovery_code, body.new_password):
        raise HTTPException(
            status_code=400,
            detail="Usuário ou código inválido, ou código já utilizado.",
        )
    response.delete_cookie(
        key=SESSION_COOKIE,
        path="/",
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
    )
    return {"status": "password_reset", "message": "Senha redefinida. Entre com a nova senha."}


@app.post("/api/auth/login")
def login(credentials: Credentials, response: Response) -> dict[str, str]:
    user_id = local_store.authenticate(credentials.username, credentials.password)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Usuário ou senha inválidos.")
    start_session(response, user_id)
    return {"username": credentials.username.strip()}


@app.post("/api/auth/logout")
def logout(
    response: Response,
    redowl_session: str | None = Cookie(default=None, alias=SESSION_COOKIE),
) -> dict[str, str]:
    local_store.delete_session(redowl_session)
    response.delete_cookie(
        key=SESSION_COOKIE,
        path="/",
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
    )
    return {"status": "logged_out"}


@app.delete("/api/auth/account")
def delete_account(
    confirmation: AccountDeletionConfirmation,
    response: Response,
    user_id: int = Depends(require_user),
) -> dict[str, str]:
    if not local_store.delete_account(user_id):
        raise HTTPException(status_code=404, detail="Conta não encontrada.")
    response.delete_cookie(
        key=SESSION_COOKIE,
        path="/",
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
    )
    return {"status": "account_deleted"}


@app.post("/api/analyze")
async def analyze(
    file: UploadFile = File(...),
    _user_id: int = Depends(require_user),
) -> dict[str, Any]:
    filename = file.filename or "evidence"
    suffix = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if suffix not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=415,
            detail="Formato não permitido. Envie apenas .eml ou .json.",
        )
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    await file.close()
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Arquivo acima do limite de {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.",
        )
    try:
        return analyze_upload(filename, raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/cases")
def cases(user_id: int = Depends(require_user)) -> list[dict[str, Any]]:
    return local_store.list_cases(user_id)


@app.post("/api/cases")
def save_case(
    body: SavedCase,
    user_id: int = Depends(require_user),
) -> dict[str, Any]:
    serialized_size = len(
        json.dumps(body.result, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )
    if serialized_size > 20 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="O resultado excede 20 MB.")
    evidence = body.result.get("evidence")
    required_evidence_fields = {
        "filename", "format", "size_bytes", "sha256", "processed_at_utc"
    }
    if not isinstance(evidence, dict) or not required_evidence_fields.issubset(evidence):
        raise HTTPException(status_code=400, detail="Resultado de análise inválido.")
    case = local_store.create_case(user_id, body.result)
    if body.current_stage:
        local_store.update_case_stage(user_id, case["id"], body.current_stage)
        case = local_store.get_case(user_id, case["id"]) or case
    return case


@app.put("/api/cases/{case_id}")
def overwrite_saved_case(
    case_id: str,
    body: SavedCaseUpdate,
    user_id: int = Depends(require_user),
) -> dict[str, Any]:
    serialized_size = len(json.dumps(body.result, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    if serialized_size > 20 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="O resultado excede 20 MB.")
    evidence = body.result.get("evidence")
    required = {"filename", "format", "size_bytes", "sha256", "processed_at_utc"}
    if not isinstance(evidence, dict) or not required.issubset(evidence):
        raise HTTPException(status_code=400, detail="Resultado de análise inválido.")
    case = local_store.overwrite_case(user_id, case_id, body.result, body.current_stage)
    if case is None:
        raise HTTPException(status_code=404, detail="Caso não encontrado.")
    return case


@app.get("/api/cases/{case_id}")
def get_case(case_id: str, user_id: int = Depends(require_user)) -> dict[str, Any]:
    case = local_store.get_case(user_id, case_id)
    if case is None:
        raise HTTPException(status_code=404, detail="Caso não encontrado.")
    return case


@app.patch("/api/cases/{case_id}")
def update_case(
    case_id: str,
    body: StageUpdate,
    user_id: int = Depends(require_user),
) -> dict[str, int]:
    if not local_store.update_case_stage(user_id, case_id, body.current_stage):
        raise HTTPException(status_code=404, detail="Caso não encontrado.")
    return {"current_stage": body.current_stage}


@app.delete("/api/cases/{case_id}")
def delete_case(case_id: str, user_id: int = Depends(require_user)) -> dict[str, str]:
    if not local_store.delete_case(user_id, case_id):
        raise HTTPException(status_code=404, detail="Caso não encontrado.")
    return {"status": "deleted"}


frontend_build = Path(__file__).resolve().parents[1] / "frontend" / "dist"
if frontend_build.is_dir():
    app.mount("/", StaticFiles(directory=frontend_build, html=True), name="frontend")

"""单用户本地持久化 OAuth 2.1 Authorization Server Provider。

特点：
- 预注册 `config.oauth_client_id` / `config.oauth_client_secret`，供 Gemini 自定义连接器直接填写。
- 同时兼容 `client_secret_post` 与 `client_secret_basic` 两种令牌端点认证方式。
- 同时支持动态客户端注册（DCR `/register`），兼容不填固定密钥的客户端流程。
- 网页授权页 `/oauth/approve` 需要用户输入本机 `approval_passcode`，并明文展示回调域名，防止未授权接入。
- 客户端与令牌持久化至 `state/oauth_store.json`，服务重启后无需重新授权。
"""

from __future__ import annotations

import contextvars
import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import (
    InvalidRedirectUriError,
    OAuthClientInformationFull,
    OAuthToken,
)
from pydantic import AnyUrl, Field
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from agy_mcp_bridge.config import STATE_DIR, BridgeConfig
from agy_mcp_bridge.security_audit import SecurityAuditLogger, current_request_meta

OAUTH_STORE_PATH = STATE_DIR / "oauth_store.json"
TOKEN_HASH_PREFIX = "sha256:"
DEFAULT_SCOPES = ["agy:tools"]
MAX_DCR_CLIENTS = 20
MAX_PENDING_AUTH = 30
MAX_APPROVE_FAILURES = 5
CSRF_COOKIE_NAME = "agy_oauth_csrf"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_REPLACE_RETRY_DELAYS = (0.05, 0.10, 0.15, 0.20, 0.25)

_logger = logging.getLogger("agy.oauth")

# 由 ASGI 中间件在 /token 请求时设置，用于无缝兼容 Basic 与 Post 两种 client_secret 传递方式
token_auth_method_hint: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "token_auth_method_hint", default=None
)


def _hash_token(raw: str) -> str:
    """将明文令牌单向哈希为 `sha256:<hex>`；若已带 `sha256:` 前缀则幂等返回。"""
    if raw.startswith(TOKEN_HASH_PREFIX):
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return f"{TOKEN_HASH_PREFIX}{digest}"


def _match_allowed_host(host: str, allowed_hosts: list[str]) -> bool:
    """检查规范化后的主机名是否命中白名单（以 '.' 开头匹配子域，其余精确匹配）。"""
    for raw_rule in allowed_hosts:
        rule = (raw_rule or "").strip().lower()
        if not rule:
            continue
        if rule.startswith("."):
            if host.endswith(rule) and len(host) > len(rule):
                return True
        else:
            if host == rule.rstrip("."):
                return True
    return False


def _is_allowed_redirect_uri(uri_str: str, allowed_hosts: list[str]) -> bool:
    """严格校验回调地址的协议与主机白名单（非回环必须 HTTPS，且禁止 userinfo 混淆）。"""
    parsed = urlparse(uri_str)
    if not parsed.hostname:
        return False
    # 拒绝含 userinfo 的 URI，防止 https://google.com@evil.com 混淆绕过
    if parsed.username is not None or parsed.password is not None:
        return False
    host = parsed.hostname.lower().rstrip(".")
    if host in LOOPBACK_HOSTS:
        if parsed.scheme not in {"http", "https"}:
            return False
    else:
        if parsed.scheme != "https":
            return False
    return _match_allowed_host(host, allowed_hosts)


class PreRegisteredOAuthClient(OAuthClientInformationFull):
    """预注册客户端：严格按白名单校验回调域名与 HTTPS 协议，并兼容默认 scope。

    注：真正签发授权码前，仍需用户在 `/oauth/approve` 核对回调域名并输入本地授权口令。
    """

    allowed_redirect_hosts: list[str] = Field(default_factory=list, exclude=True)
    on_invalid_redirect: Callable[[str], None] | None = Field(default=None, exclude=True)

    def validate_redirect_uri(self, redirect_uri: AnyUrl | None) -> AnyUrl:
        if redirect_uri is None:
            if self.on_invalid_redirect:
                self.on_invalid_redirect("missing")
            raise InvalidRedirectUriError("必须提供 redirect_uri")
        if not _is_allowed_redirect_uri(str(redirect_uri), self.allowed_redirect_hosts):
            if self.on_invalid_redirect:
                host = urlparse(str(redirect_uri)).hostname or "invalid"
                self.on_invalid_redirect(host)
            raise InvalidRedirectUriError(f"回调地址不在允许的白名单中: {redirect_uri}")
        return redirect_uri

    def validate_scope(self, requested_scope: str | None) -> list[str] | None:
        if not requested_scope:
            return list(DEFAULT_SCOPES)
        return requested_scope.split()


@dataclass
class PendingAuthRequest:
    """等待用户在浏览器授权页输入口令确认的挂起请求。"""

    req_id: str
    client_id: str
    client_name: str
    params: AuthorizationParams
    expires_at: float
    csrf_token: str
    failed_attempts: int = 0


class LocalOAuthProvider(
    OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]
):
    """基于本地 JSON 持久化的单用户 OAuth 2.1 Provider。"""

    def __init__(
        self,
        cfg: BridgeConfig,
        store_path: Path | None = None,
        on_auth_failure: Callable[[str], int] | None = None,
        on_auth_success: Callable[[str], None] | None = None,
        audit_logger: SecurityAuditLogger | None = None,
    ) -> None:
        self.cfg = cfg
        self._store_path = store_path or OAUTH_STORE_PATH
        self._on_auth_failure = on_auth_failure
        self._on_auth_success = on_auth_success
        self._audit_logger = audit_logger
        self._lock = threading.Lock()
        self._clients: dict[str, dict[str, Any]] = {}
        self._pending: dict[str, PendingAuthRequest] = {}
        self._auth_codes: dict[str, AuthorizationCode] = {}
        self._access_tokens: dict[str, AccessToken] = {}
        self._refresh_tokens: dict[str, RefreshToken] = {}
        # 双向关联，方便 revoke_token 时同时撤销配套的 access/refresh token
        self._access_to_refresh: dict[str, str] = {}
        self._refresh_to_access: dict[str, str] = {}
        self._load_store()

    def _load_store(self) -> None:
        self._store_path.parent.mkdir(parents=True, exist_ok=True)
        if not self._store_path.exists():
            return
        try:
            data = json.loads(self._store_path.read_text(encoding="utf-8"))
            self._clients = data.get("clients", {})
            now = time.time()
            migrated = False

            for tok_str, raw in data.get("access_tokens", {}).items():
                key_hash = _hash_token(tok_str)
                if not tok_str.startswith(TOKEN_HASH_PREFIX):
                    migrated = True
                tok = AccessToken.model_validate(raw)
                if not tok.token.startswith(TOKEN_HASH_PREFIX) or tok.token != key_hash:
                    migrated = True
                if tok.expires_at is None or tok.expires_at > now:
                    self._access_tokens[key_hash] = tok.model_copy(
                        update={"token": key_hash}
                    )

            for tok_str, raw in data.get("refresh_tokens", {}).items():
                key_hash = _hash_token(tok_str)
                if not tok_str.startswith(TOKEN_HASH_PREFIX):
                    migrated = True
                tok = RefreshToken.model_validate(raw)
                if not tok.token.startswith(TOKEN_HASH_PREFIX) or tok.token != key_hash:
                    migrated = True
                if tok.expires_at is None or tok.expires_at > now:
                    self._refresh_tokens[key_hash] = tok.model_copy(
                        update={"token": key_hash}
                    )

            self._access_to_refresh = {}
            for k, v in data.get("access_to_refresh", {}).items():
                kh = _hash_token(k)
                vh = _hash_token(v)
                if not k.startswith(TOKEN_HASH_PREFIX) or not v.startswith(TOKEN_HASH_PREFIX):
                    migrated = True
                if kh in self._access_tokens and vh in self._refresh_tokens:
                    self._access_to_refresh[kh] = vh

            self._refresh_to_access = {}
            for k, v in data.get("refresh_to_access", {}).items():
                kh = _hash_token(k)
                vh = _hash_token(v)
                if not k.startswith(TOKEN_HASH_PREFIX) or not v.startswith(TOKEN_HASH_PREFIX):
                    migrated = True
                if kh in self._refresh_tokens and vh in self._access_tokens:
                    self._refresh_to_access[kh] = vh

            # 若检测到旧版明文令牌键/字段，原地无损转换为 sha256 哈希并原子写回
            if migrated:
                _logger.info(
                    "检测到旧格式明文 OAuth 令牌存储，已自动转换为 SHA-256 哈希并原子写回 %s",
                    self._store_path,
                )
                self._save_store_locked()
        except Exception:
            # 损坏时从空状态启动，不影响服务可用性
            self._clients = {}
            self._access_tokens = {}
            self._refresh_tokens = {}
            self._access_to_refresh = {}
            self._refresh_to_access = {}

    def _save_store_locked(self) -> None:
        self._store_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "clients": self._clients,
            "access_tokens": {
                k: v.model_dump(mode="json") for k, v in self._access_tokens.items()
            },
            "refresh_tokens": {
                k: v.model_dump(mode="json") for k, v in self._refresh_tokens.items()
            },
            "access_to_refresh": self._access_to_refresh,
            "refresh_to_access": self._refresh_to_access,
        }
        tmp_path = self._store_path.with_name(
            f"{self._store_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            tmp_path.write_text(
                json.dumps(payload, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            last_err: OSError | None = None
            for attempt, delay in enumerate(_REPLACE_RETRY_DELAYS, start=1):
                try:
                    os.replace(tmp_path, self._store_path)
                    return
                except OSError as exc:
                    last_err = exc
                    if attempt < len(_REPLACE_RETRY_DELAYS):
                        time.sleep(delay)
            _logger.warning(
                "持久化 %s 失败（已重试 %d 次）: %s",
                self._store_path,
                len(_REPLACE_RETRY_DELAYS),
                last_err,
            )
        except OSError as exc:
            _logger.warning("写入临时文件 %s 失败: %s", tmp_path, exc)
        finally:
            try:
                if tmp_path.exists():
                    tmp_path.unlink()
            except OSError:
                pass

    def _cleanup_expired_locked(self) -> None:
        now = time.time()
        self._pending = {k: v for k, v in self._pending.items() if v.expires_at > now}
        self._auth_codes = {
            k: v for k, v in self._auth_codes.items() if v.expires_at > now
        }
        expired_access = [
            k
            for k, v in self._access_tokens.items()
            if v.expires_at is not None and v.expires_at <= now
        ]
        for k in expired_access:
            self._access_tokens.pop(k, None)
            self._access_to_refresh.pop(k, None)
        expired_refresh = [
            k
            for k, v in self._refresh_tokens.items()
            if v.expires_at is not None and v.expires_at <= now
        ]
        for k in expired_refresh:
            self._refresh_tokens.pop(k, None)
            self._refresh_to_access.pop(k, None)

    def _audit(
        self,
        event: str,
        *,
        status: int | None = None,
        reason: str = "",
        ip: str | None = None,
        method: str | None = None,
        path: str | None = None,
        user_agent: str | None = None,
        mark_logged: bool = True,
    ) -> None:
        """写入 OAuth 安全审计事件并标记当前请求已由精细审计层处理。"""
        if mark_logged:
            meta = current_request_meta.get()
            if meta is not None:
                meta["audit_logged"] = True
        if self._audit_logger is not None:
            self._audit_logger.log_event(
                event,
                ip=ip,
                method=method,
                path=path,
                status=status,
                user_agent=user_agent,
                reason=reason,
            )

    def _build_preregistered_client(self) -> PreRegisteredOAuthClient:
        hint = token_auth_method_hint.get()
        auth_method = (
            "client_secret_basic"
            if hint == "client_secret_basic"
            else "client_secret_post"
        )
        return PreRegisteredOAuthClient(
            client_id=self.cfg.oauth_client_id,
            client_secret=self.cfg.oauth_client_secret,
            client_name="Gemini Custom Connector (预注册)",
            token_endpoint_auth_method=auth_method,
            grant_types=["authorization_code", "refresh_token"],
            response_types=["code"],
            scope=" ".join(DEFAULT_SCOPES),
            allowed_redirect_hosts=list(self.cfg.allowed_redirect_hosts),
            on_invalid_redirect=lambda host: self._audit(
                "oauth_invalid_redirect_uri",
                status=400,
                reason=f"host={host}",
            ),
        )

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        if client_id == self.cfg.oauth_client_id:
            return self._build_preregistered_client()
        with self._lock:
            raw = self._clients.get(client_id)
        if not raw:
            return None
        client = OAuthClientInformationFull.model_validate(raw)
        # 若 DCR 客户端注册了 secret，也根据 /token 实际认证头动态兼容 Basic / Post
        hint = token_auth_method_hint.get()
        if client.client_secret and hint in {"client_secret_basic", "client_secret_post"}:
            client = client.model_copy(update={"token_endpoint_auth_method": hint})
        return client

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        if not self.cfg.enable_dcr:
            self._audit("dcr_rejected", status=400, reason="dcr_disabled")
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description="动态客户端注册（DCR）已禁用",
            )
        if client_info.client_id == self.cfg.oauth_client_id:
            self._audit("dcr_rejected", status=400, reason="reserved_client_id")
            raise RegistrationError(
                error="invalid_client_metadata",
                error_description="该 client_id 为系统保留预注册 ID",
            )
        if client_info.redirect_uris:
            for uri in client_info.redirect_uris:
                if not _is_allowed_redirect_uri(
                    str(uri), self.cfg.allowed_redirect_hosts
                ):
                    host = urlparse(str(uri)).hostname or "invalid"
                    self._audit(
                        "oauth_invalid_redirect_uri",
                        status=400,
                        reason=f"dcr_host={host}",
                    )
                    raise RegistrationError(
                        error="invalid_redirect_uri",
                        error_description=f"回调地址不在允许的白名单中: {uri}",
                    )
        # 若客户端未指定 scope，赋予默认工具 scope
        if not client_info.scope:
            client_info = client_info.model_copy(
                update={"scope": " ".join(DEFAULT_SCOPES)}
            )
        with self._lock:
            if (
                client_info.client_id not in self._clients
                and len(self._clients) >= MAX_DCR_CLIENTS
            ):
                self._audit(
                    "dcr_rejected",
                    status=400,
                    reason=f"max_clients={MAX_DCR_CLIENTS}",
                )
                raise RegistrationError(
                    error="invalid_client_metadata",
                    error_description=f"动态注册客户端数量已达上限 ({MAX_DCR_CLIENTS})",
                )
            self._clients[client_info.client_id] = client_info.model_dump(mode="json")
            self._save_store_locked()

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        req_id = secrets.token_urlsafe(24)
        pending = PendingAuthRequest(
            req_id=req_id,
            client_id=client.client_id,
            client_name=client.client_name or client.client_id,
            params=params,
            expires_at=time.time() + 600,
            csrf_token=secrets.token_urlsafe(24),
        )
        with self._lock:
            self._cleanup_expired_locked()
            if len(self._pending) >= MAX_PENDING_AUTH:
                self._audit(
                    "oauth_pending_overflow",
                    status=503,
                    reason=f"max_pending={MAX_PENDING_AUTH}",
                )
                raise AuthorizeError(
                    error="temporarily_unavailable",
                    error_description="当前待确认授权请求过多，请稍后重试",
                )
            self._pending[req_id] = pending

        base = self.cfg.public_base_url.rstrip("/")
        return f"{base}/oauth/approve?req_id={req_id}"

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        with self._lock:
            self._cleanup_expired_locked()
            code = self._auth_codes.get(authorization_code)
            if not code or code.client_id != client.client_id:
                return None
            return code

    def _issue_tokens_locked(
        self,
        client_id: str,
        scopes: list[str],
        resource: str | None,
        subject: str,
    ) -> OAuthToken:
        now = int(time.time())
        access_str = f"agy_at_{secrets.token_urlsafe(32)}"
        refresh_str = f"agy_rt_{secrets.token_urlsafe(32)}"
        access_hash = _hash_token(access_str)
        refresh_hash = _hash_token(refresh_str)

        # 持久化字典与对象内 token 字段一律只存 SHA-256 哈希，绝不落盘明文
        access_tok = AccessToken(
            token=access_hash,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + self.cfg.access_token_ttl_sec,
            resource=resource,
            subject=subject,
        )
        refresh_tok = RefreshToken(
            token=refresh_hash,
            client_id=client_id,
            scopes=scopes,
            expires_at=now + self.cfg.refresh_token_ttl_sec,
            resource=resource,
            subject=subject,
        )
        self._access_tokens[access_hash] = access_tok
        self._refresh_tokens[refresh_hash] = refresh_tok
        self._access_to_refresh[access_hash] = refresh_hash
        self._refresh_to_access[refresh_hash] = access_hash
        self._save_store_locked()

        return OAuthToken(
            access_token=access_str,
            token_type="Bearer",
            expires_in=self.cfg.access_token_ttl_sec,
            scope=" ".join(scopes) if scopes else None,
            refresh_token=refresh_str,
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        with self._lock:
            # 授权码一次性使用
            stored = self._auth_codes.pop(authorization_code.code, None)
            if not stored or stored.client_id != client.client_id:
                raise TokenError(
                    error="invalid_grant", error_description="授权码无效或已使用"
                )
            if stored.expires_at <= time.time():
                raise TokenError(
                    error="invalid_grant", error_description="授权码已过期"
                )
            return self._issue_tokens_locked(
                client_id=client.client_id,
                scopes=stored.scopes,
                resource=stored.resource,
                subject=stored.subject or "owner",
            )

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        if not refresh_token or refresh_token.startswith(TOKEN_HASH_PREFIX):
            return None
        tok_hash = _hash_token(refresh_token)
        with self._lock:
            self._cleanup_expired_locked()
            tok = self._refresh_tokens.get(tok_hash)
            if not tok or tok.client_id != client.client_id:
                return None
            # 返回携带原始 token 的内存副本以兼容 mcp==2.4.0，绝不污染持久化字典
            return tok.model_copy(update={"token": refresh_token})

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        rt_hash = _hash_token(refresh_token.token)
        with self._lock:
            self._cleanup_expired_locked()
            stored = self._refresh_tokens.get(rt_hash)
            if not stored or stored.client_id != client.client_id:
                raise TokenError(
                    error="invalid_grant", error_description="刷新令牌无效或已过期"
                )
            # 严格校验新请求 scope 必须为原授权 scope 的子集（校验失败前不销毁原令牌）
            if scopes and not set(scopes).issubset(set(stored.scopes)):
                self._audit(
                    "oauth_refresh_invalid_scope",
                    status=400,
                    reason=f"client_id={client.client_id}",
                )
                raise TokenError(
                    error="invalid_scope",
                    error_description="请求的 scope 超出原刷新令牌授权范围",
                )

            self._refresh_tokens.pop(rt_hash, None)
            old_access = self._refresh_to_access.pop(rt_hash, None)
            if old_access:
                self._access_tokens.pop(old_access, None)
                self._access_to_refresh.pop(old_access, None)

            new_scopes = scopes or stored.scopes
            return self._issue_tokens_locked(
                client_id=client.client_id,
                scopes=new_scopes,
                resource=stored.resource,
                subject=stored.subject or "owner",
            )

    async def load_access_token(self, token: str) -> AccessToken | None:
        if not token or token.startswith(TOKEN_HASH_PREFIX):
            return None
        tok_hash = _hash_token(token)
        with self._lock:
            self._cleanup_expired_locked()
            tok = self._access_tokens.get(tok_hash)
            if not tok:
                return None
            # 返回携带原始 token 的内存副本以兼容 mcp==2.4.0，绝不污染持久化字典
            return tok.model_copy(update={"token": token})

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        tok_hash = _hash_token(token.token)
        with self._lock:
            if isinstance(token, AccessToken):
                self._access_tokens.pop(tok_hash, None)
                rt = self._access_to_refresh.pop(tok_hash, None)
                if rt:
                    self._refresh_tokens.pop(rt, None)
                    self._refresh_to_access.pop(rt, None)
            elif isinstance(token, RefreshToken):
                self._refresh_tokens.pop(tok_hash, None)
                at = self._refresh_to_access.pop(tok_hash, None)
                if at:
                    self._access_tokens.pop(at, None)
                    self._access_to_refresh.pop(at, None)
            self._save_store_locked()

    def _render_approval_page(
        self,
        pending: PendingAuthRequest,
        error_msg: str = "",
        status_code: int = 200,
        secure_cookie: bool = False,
    ) -> HTMLResponse:
        redirect_str = str(pending.params.redirect_uri)
        parsed = urlparse(redirect_str)
        host = parsed.hostname or redirect_str
        is_google = host.endswith(".google.com") or host.endswith(".googleusercontent.com") or host == "google.com"
        badge_html = (
            '<span class="badge ok">Google 域名</span>'
            if is_google
            else '<span class="badge warn">非 Google 域名，请务必核对！</span>'
        )
        error_html = (
            f'<div class="error">{html.escape(error_msg)}</div>' if error_msg else ""
        )
        scopes_str = ", ".join(pending.params.scopes or DEFAULT_SCOPES)
        body = f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>授权连接到 AGY MCP Bridge</title>
  <style>
    body {{
      margin: 0; font-family: "Segoe UI", "Microsoft YaHei", sans-serif;
      background: #0f172a; color: #e2e8f0;
      display: flex; align-items: center; justify-content: center; min-height: 100vh;
    }}
    .card {{
      width: min(460px, 92vw); background: #1e293b; border: 1px solid #334155;
      border-radius: 14px; padding: 28px; box-shadow: 0 20px 50px rgba(0,0,0,.45);
    }}
    h1 {{ font-size: 20px; margin: 0 0 8px; color: #f8fafc; }}
    p.sub {{ margin: 0 0 18px; color: #94a3b8; font-size: 13px; line-height: 1.5; }}
    .meta {{
      background: #0f172a; border: 1px solid #334155; border-radius: 10px;
      padding: 12px 14px; font-size: 13px; margin-bottom: 18px; word-break: break-all;
    }}
    .meta div {{ margin: 6px 0; }}
    .label {{ color: #94a3b8; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; margin-left: 6px; }}
    .badge.ok {{ background: #064e3b; color: #6ee7b7; }}
    .badge.warn {{ background: #7f1d1d; color: #fca5a5; }}
    label {{ display: block; font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }}
    input[type=password] {{
      width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px;
      border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 14px;
    }}
    .error {{
      background: #7f1d1d; color: #fecaca; border-radius: 8px;
      padding: 8px 12px; font-size: 13px; margin-bottom: 14px;
    }}
    .actions {{ display: flex; gap: 10px; margin-top: 18px; }}
    button {{
      flex: 1; padding: 10px 14px; border: none; border-radius: 8px;
      font-size: 14px; font-weight: 600; cursor: pointer;
    }}
    button.approve {{ background: #2563eb; color: #fff; }}
    button.approve:hover {{ background: #1d4ed8; }}
    button.deny {{ background: #334155; color: #e2e8f0; }}
  </style>
</head>
<body>
  <div class="card">
    <h1>授权连接到本机 Antigravity</h1>
    <p class="sub">输入本机 <code>config.json</code> 中的授权口令（<code>approval_passcode</code>），允许对方通过默认 Agent（1x 倍率）调用本机 <code>agy</code>。</p>
    {error_html}
    <div class="meta">
      <div><span class="label">客户端：</span>{html.escape(pending.client_name)}</div>
      <div><span class="label">客户端 ID：</span><code>{html.escape(pending.client_id)}</code></div>
      <div><span class="label">权限范围：</span><code>{html.escape(scopes_str)}</code></div>
      <div><span class="label">回调地址：</span><code>{html.escape(redirect_str)}</code> {badge_html}</div>
    </div>
    <form method="post" action="/oauth/approve">
      <input type="hidden" name="req_id" value="{html.escape(pending.req_id)}" />
      <input type="hidden" name="csrf_token" value="{html.escape(pending.csrf_token)}" />
      <label for="passcode">本机授权口令</label>
      <input id="passcode" name="passcode" type="password" placeholder="请输入 approval_passcode" required autofocus />
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny" formnovalidate>拒绝</button>
        <button class="approve" type="submit" name="decision" value="approve">确认授权</button>
      </div>
    </form>
  </div>
</body>
</html>"""
        resp = HTMLResponse(
            content=body,
            status_code=status_code,
            headers={"Cache-Control": "no-store"},
        )
        resp.set_cookie(
            key=CSRF_COOKIE_NAME,
            value=pending.csrf_token,
            max_age=600,
            path="/oauth/approve",
            httponly=True,
            samesite="lax",
            secure=secure_cookie,
        )
        return resp

    @staticmethod
    def _is_https_request(request: Request) -> bool:
        """判断当前请求是否经由 HTTPS 访问，用于决定 Cookie 的 Secure 属性。"""
        if request.url.scheme == "https":
            return True
        forwarded_proto = request.headers.get("x-forwarded-proto", "")
        return forwarded_proto.split(",")[0].strip().lower() == "https"

    async def handle_approve_page(self, request: Request) -> Response:
        """处理 `/oauth/approve` 的 GET（展示授权页）与 POST（校验 CSRF 与口令并签发授权码）。"""
        secure_cookie = self._is_https_request(request)
        if request.method == "GET":
            req_id = request.query_params.get("req_id", "")
            with self._lock:
                self._cleanup_expired_locked()
                pending = self._pending.get(req_id)
            if not pending:
                return HTMLResponse(
                    "<h3>授权请求不存在或已过期，请回到 Gemini 重新发起连接。</h3>",
                    status_code=400,
                    headers={"Cache-Control": "no-store"},
                )
            return self._render_approval_page(pending, secure_cookie=secure_cookie)

        form = await request.form()
        req_id = str(form.get("req_id", ""))
        decision = str(form.get("decision", "deny"))
        passcode = str(form.get("passcode", ""))
        form_csrf = str(form.get("csrf_token", ""))
        cookie_csrf = request.cookies.get(CSRF_COOKIE_NAME, "")

        # 先校验请求携带的 CSRF Cookie 与表单字段非空且一致
        if (
            not form_csrf
            or not cookie_csrf
            or not hmac.compare_digest(
                form_csrf.encode("utf-8"), cookie_csrf.encode("utf-8")
            )
        ):
            self._audit(
                "oauth_csrf_failed",
                status=403,
                reason="missing_or_mismatch_cookie_csrf",
                method="POST",
                path="/oauth/approve",
                user_agent=request.headers.get("user-agent"),
            )
            return HTMLResponse(
                "<h3>CSRF 校验失败，请重新打开授权页面提交。</h3>",
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )

        with self._lock:
            self._cleanup_expired_locked()
            pending = self._pending.get(req_id)

        if not pending:
            return HTMLResponse(
                "<h3>授权请求不存在或已过期，请回到 Gemini 重新发起连接。</h3>",
                status_code=400,
                headers={"Cache-Control": "no-store"},
            )

        # 再核对 CSRF Token 与当前挂起请求绑定的一致性
        if not hmac.compare_digest(
            form_csrf.encode("utf-8"), pending.csrf_token.encode("utf-8")
        ):
            self._audit(
                "oauth_csrf_failed",
                status=403,
                reason="csrf_pending_mismatch",
                method="POST",
                path="/oauth/approve",
                user_agent=request.headers.get("user-agent"),
            )
            return HTMLResponse(
                "<h3>CSRF 令牌与当前授权请求不匹配，请重新发起授权。</h3>",
                status_code=403,
                headers={"Cache-Control": "no-store"},
            )

        if decision != "approve":
            with self._lock:
                self._pending.pop(req_id, None)
            self._audit(
                "oauth_denied",
                status=302,
                reason=f"client_id={pending.client_id}",
                method="POST",
                path="/oauth/approve",
                user_agent=request.headers.get("user-agent"),
            )
            target = construct_redirect_uri(
                str(pending.params.redirect_uri),
                error="access_denied",
                error_description="用户拒绝了授权请求",
                state=pending.params.state,
            )
            resp = RedirectResponse(
                url=target, status_code=302, headers={"Cache-Control": "no-store"}
            )
            resp.delete_cookie(CSRF_COOKIE_NAME, path="/oauth/approve")
            return resp

        client_ip = getattr(request.state, "client_ip", None) or (
            request.client.host if request.client else "unknown"
        )

        if not hmac.compare_digest(
            passcode.strip().encode("utf-8"),
            self.cfg.approval_passcode.encode("utf-8"),
        ):
            lockout_sec = (
                self._on_auth_failure(client_ip) if self._on_auth_failure else 0
            )
            with self._lock:
                current = self._pending.get(req_id)
                if current is not None:
                    current.failed_attempts += 1
                    attempts = current.failed_attempts
                    if attempts >= MAX_APPROVE_FAILURES:
                        self._pending.pop(req_id, None)
                else:
                    attempts = MAX_APPROVE_FAILURES

            if attempts >= MAX_APPROVE_FAILURES or lockout_sec > 0:
                retry_after = max(lockout_sec, self.cfg.oauth_fail_lockout_sec)
                self._audit(
                    "oauth_passcode_lockout",
                    status=429,
                    reason=f"attempts={attempts}/{MAX_APPROVE_FAILURES},lockout_sec={retry_after}",
                    ip=client_ip,
                    method="POST",
                    path="/oauth/approve",
                    user_agent=request.headers.get("user-agent"),
                )
                resp = HTMLResponse(
                    "<h3>口令连续错误次数过多，本次授权请求已作废并触发临时限流，请稍后重新发起连接。</h3>",
                    status_code=429,
                    headers={
                        "Cache-Control": "no-store",
                        "Retry-After": str(retry_after),
                    },
                )
                resp.delete_cookie(CSRF_COOKIE_NAME, path="/oauth/approve")
                return resp

            remaining = MAX_APPROVE_FAILURES - attempts
            self._audit(
                "oauth_passcode_failed",
                status=401,
                reason=f"attempt={attempts}/{MAX_APPROVE_FAILURES}",
                ip=client_ip,
                method="POST",
                path="/oauth/approve",
                user_agent=request.headers.get("user-agent"),
            )
            return self._render_approval_page(
                pending,
                error_msg=f"授权口令错误（还剩 {remaining} 次机会），请检查 config.json。",
                status_code=401,
                secure_cookie=secure_cookie,
            )

        if self._on_auth_success:
            self._on_auth_success(client_ip)

        self._audit(
            "oauth_approved",
            status=302,
            reason=f"client_id={pending.client_id}",
            ip=client_ip,
            method="POST",
            path="/oauth/approve",
            user_agent=request.headers.get("user-agent"),
        )

        code_str = f"agy_code_{secrets.token_urlsafe(32)}"
        auth_code = AuthorizationCode(
            code=code_str,
            scopes=pending.params.scopes or list(DEFAULT_SCOPES),
            expires_at=time.time() + 300,
            client_id=pending.client_id,
            code_challenge=pending.params.code_challenge,
            redirect_uri=pending.params.redirect_uri,
            redirect_uri_provided_explicitly=pending.params.redirect_uri_provided_explicitly,
            resource=pending.params.resource,
            subject="owner",
        )
        with self._lock:
            self._pending.pop(req_id, None)
            self._auth_codes[code_str] = auth_code

        target = construct_redirect_uri(
            str(pending.params.redirect_uri),
            code=code_str,
            state=pending.params.state,
        )
        resp = RedirectResponse(
            url=target, status_code=302, headers={"Cache-Control": "no-store"}
        )
        resp.delete_cookie(CSRF_COOKIE_NAME, path="/oauth/approve")
        return resp

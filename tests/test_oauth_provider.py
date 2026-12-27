"""OAuth 2.1 Provider 安全加固测试：DCR、回调白名单、CSRF/锁定、Scope 子集、SHA-256 落盘与无损迁移。"""

from __future__ import annotations

import asyncio
import json
import re
import time
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest
from mcp.server.auth.provider import AuthorizationParams, RegistrationError, TokenError
from mcp.shared.auth import InvalidRedirectUriError, OAuthClientInformationFull
from pydantic import AnyUrl
from starlette.applications import Starlette
from starlette.routing import Route
from starlette.testclient import TestClient

from agy_mcp_bridge.config import BridgeConfig
from agy_mcp_bridge.oauth_provider import (
    CSRF_COOKIE_NAME,
    MAX_APPROVE_FAILURES,
    TOKEN_HASH_PREFIX,
    LocalOAuthProvider,
    _hash_token,
    _is_allowed_redirect_uri,
)
from agy_mcp_bridge.security_audit import SecurityAuditLogger


def _make_cfg(tmp_path: Path, **overrides: object) -> BridgeConfig:
    base = dict(
        default_workspace=str(tmp_path),
        allowed_roots=[str(tmp_path)],
        oauth_client_id="test-client",
        oauth_client_secret="test-secret-value",
        approval_passcode="TestPass9988",
        enable_dcr=False,
        oauth_fail_lockout_sec=60,
    )
    base.update(overrides)
    return BridgeConfig(**base)


def test_hash_token_is_sha256_and_idempotent() -> None:
    """_hash_token 应输出标准 sha256:<hex> 且对已哈希值幂等。"""
    raw = "agy_at_example_plaintext_token"
    hashed = _hash_token(raw)
    assert hashed.startswith(TOKEN_HASH_PREFIX)
    assert len(hashed) == len(TOKEN_HASH_PREFIX) + 64
    assert _hash_token(hashed) == hashed
    assert raw not in hashed


def test_redirect_uri_whitelist() -> None:
    """redirect_uri 白名单应强制非回环 HTTPS、拒绝 userinfo 混淆与非白名单域名。"""
    allowed = [
        "google.com",
        ".google.com",
        ".googleusercontent.com",
        "localhost",
        "127.0.0.1",
        "::1",
    ]
    assert _is_allowed_redirect_uri("https://gemini.google.com/oauth/cb", allowed) is True
    assert _is_allowed_redirect_uri("https://google.com/cb", allowed) is True
    assert _is_allowed_redirect_uri("https://a.googleusercontent.com/cb", allowed) is True
    assert _is_allowed_redirect_uri("http://127.0.0.1:9999/cb", allowed) is True
    assert _is_allowed_redirect_uri("http://localhost/cb", allowed) is True

    # 违规地址均应拒绝
    assert _is_allowed_redirect_uri("http://gemini.google.com/cb", allowed) is False
    assert _is_allowed_redirect_uri("https://evil.example.com/cb", allowed) is False
    assert _is_allowed_redirect_uri("https://google.com@evil.com/cb", allowed) is False
    assert _is_allowed_redirect_uri("https://notgoogle.com/cb", allowed) is False
    assert _is_allowed_redirect_uri("javascript://google.com/cb", allowed) is False


def test_dcr_disabled_by_default_and_preregistered_redirect_check(tmp_path: Path) -> None:
    """默认禁用 DCR，且预注册客户端校验回调域名白名单。"""
    cfg = _make_cfg(tmp_path, enable_dcr=False)
    audit = SecurityAuditLogger(log_path=tmp_path / "security.log", mirror_to_server_log=False)
    provider = LocalOAuthProvider(cfg, store_path=tmp_path / "oauth.json", audit_logger=audit)

    async def _run() -> None:
        dcr_client = OAuthClientInformationFull(
            client_id="dynamic-1",
            redirect_uris=[AnyUrl("https://gemini.google.com/cb")],
        )
        with pytest.raises(RegistrationError):
            await provider.register_client(dcr_client)

        client = await provider.get_client(cfg.oauth_client_id)
        assert client is not None
        assert str(client.validate_redirect_uri(AnyUrl("https://gemini.google.com/cb"))).startswith(
            "https://gemini.google.com"
        )
        with pytest.raises(InvalidRedirectUriError):
            client.validate_redirect_uri(AnyUrl("https://evil.example.com/cb"))

    try:
        asyncio.run(_run())
    finally:
        audit.close()


def test_approve_csrf_and_lockout_and_full_hash_persistence(tmp_path: Path) -> None:
    """验证授权页 CSRF 校验、连续输错口令锁定、SHA-256 零明文落盘与 Refresh Scope 子集校验。"""
    cfg = _make_cfg(tmp_path)
    store_path = tmp_path / "oauth_store.json"
    audit = SecurityAuditLogger(log_path=tmp_path / "security.log", mirror_to_server_log=False)
    failures: list[str] = []

    def _on_fail(ip: str) -> int:
        failures.append(ip)
        return cfg.oauth_fail_lockout_sec if len(failures) >= MAX_APPROVE_FAILURES else 0

    provider = LocalOAuthProvider(
        cfg,
        store_path=store_path,
        on_auth_failure=_on_fail,
        audit_logger=audit,
    )
    app = Starlette(routes=[Route("/oauth/approve", provider.handle_approve_page, methods=["GET", "POST"])])

    async def _start_auth(state: str) -> tuple[str, OAuthClientInformationFull]:
        client = await provider.get_client(cfg.oauth_client_id)
        assert client is not None
        params = AuthorizationParams(
            state=state,
            scopes=["agy:tools"],
            code_challenge="challenge-123",
            redirect_uri=AnyUrl("https://gemini.google.com/cb"),
            redirect_uri_provided_explicitly=True,
        )
        url = await provider.authorize(client, params)
        req_id = parse_qs(urlparse(url).query)["req_id"][0]
        return req_id, client

    try:
        with TestClient(app) as tc:
            # 1. CSRF 缺失/不匹配应返回 403
            req_id_1, client = asyncio.run(_start_auth("st1"))
            get_resp = tc.get(f"/oauth/approve?req_id={req_id_1}")
            assert get_resp.status_code == 200
            assert CSRF_COOKIE_NAME in get_resp.cookies
            m = re.search(r'name="csrf_token"\s+value="([^"]+)"', get_resp.text)
            assert m is not None
            csrf_tok = m.group(1)

            bad_csrf = tc.post(
                "/oauth/approve",
                data={
                    "req_id": req_id_1,
                    "csrf_token": "wrong-csrf",
                    "passcode": cfg.approval_passcode,
                    "decision": "approve",
                },
            )
            assert bad_csrf.status_code == 403

            # 2. 连续输错口令应在第 MAX_APPROVE_FAILURES 次触发 429 锁定并作废请求
            for attempt in range(1, MAX_APPROVE_FAILURES + 1):
                r = tc.post(
                    "/oauth/approve",
                    data={
                        "req_id": req_id_1,
                        "csrf_token": csrf_tok,
                        "passcode": "WrongPass000",
                        "decision": "approve",
                    },
                )
                if attempt < MAX_APPROVE_FAILURES:
                    assert r.status_code == 401
                else:
                    assert r.status_code == 429
                    assert "Retry-After" in r.headers

            # 作废后的 req_id 再次 GET 应返回 400
            assert tc.get(f"/oauth/approve?req_id={req_id_1}").status_code == 400

            # 3. 正确 CSRF + 正确口令应签发授权码并重定向
            req_id_2, client = asyncio.run(_start_auth("st2"))
            get_resp_2 = tc.get(f"/oauth/approve?req_id={req_id_2}")
            assert get_resp_2.status_code == 200
            csrf_tok_2 = re.search(r'name="csrf_token"\s+value="([^"]+)"', get_resp_2.text).group(1)
            ok_resp = tc.post(
                "/oauth/approve",
                data={
                    "req_id": req_id_2,
                    "csrf_token": csrf_tok_2,
                    "passcode": cfg.approval_passcode,
                    "decision": "approve",
                },
                follow_redirects=False,
            )
            assert ok_resp.status_code == 302
            loc = urlparse(ok_resp.headers["location"])
            code_str = parse_qs(loc.query)["code"][0]

        async def _verify_tokens() -> None:
            auth_code = await provider.load_authorization_code(client, code_str)
            assert auth_code is not None
            token_pair = await provider.exchange_authorization_code(client, auth_code)
            raw_at = token_pair.access_token
            raw_rt = token_pair.refresh_token
            assert raw_rt is not None

            # 校验落盘 JSON 中绝不含明文 token，全部键/字段/映射均为 sha256: 哈希
            raw_disk = store_path.read_text(encoding="utf-8")
            assert raw_at not in raw_disk
            assert raw_rt not in raw_disk
            disk_data = json.loads(raw_disk)
            at_hash = _hash_token(raw_at)
            rt_hash = _hash_token(raw_rt)
            assert list(disk_data["access_tokens"].keys()) == [at_hash]
            assert disk_data["access_tokens"][at_hash]["token"] == at_hash
            assert list(disk_data["refresh_tokens"].keys()) == [rt_hash]
            assert disk_data["refresh_tokens"][rt_hash]["token"] == rt_hash
            assert disk_data["access_to_refresh"] == {at_hash: rt_hash}
            assert disk_data["refresh_to_access"] == {rt_hash: at_hash}

            # load_access_token / load_refresh_token 返回带原始明文的副本，且不污染内存/落盘字典
            loaded_at = await provider.load_access_token(raw_at)
            assert loaded_at is not None and loaded_at.token == raw_at
            assert provider._access_tokens[at_hash].token == at_hash

            loaded_rt = await provider.load_refresh_token(client, raw_rt)
            assert loaded_rt is not None and loaded_rt.token == raw_rt
            assert provider._refresh_tokens[rt_hash].token == rt_hash

            # 直接拿着落盘哈希本身重放鉴权必须被拒绝
            assert await provider.load_access_token(at_hash) is None
            assert await provider.load_refresh_token(client, rt_hash) is None

            # Refresh 请求超范围 scope 必须拒绝且不销毁原刷新令牌
            with pytest.raises(TokenError) as exc_info:
                await provider.exchange_refresh_token(client, loaded_rt, ["agy:tools", "admin:root"])
            assert exc_info.value.error == "invalid_scope"
            assert await provider.load_refresh_token(client, raw_rt) is not None

            # 合法子集 scope 刷新成功并轮换旧令牌
            rotated = await provider.exchange_refresh_token(client, loaded_rt, ["agy:tools"])
            assert rotated.access_token != raw_at
            assert rotated.refresh_token is not None and rotated.refresh_token != raw_rt
            assert await provider.load_access_token(raw_at) is None
            assert await provider.load_refresh_token(client, raw_rt) is None

            # 撤销新令牌应双向清理
            new_loaded_at = await provider.load_access_token(rotated.access_token)
            assert new_loaded_at is not None
            await provider.revoke_token(new_loaded_at)
            assert await provider.load_access_token(rotated.access_token) is None
            assert await provider.load_refresh_token(client, rotated.refresh_token) is None

        asyncio.run(_verify_tokens())
    finally:
        audit.close()


def test_legacy_plaintext_store_auto_migrates_losslessly(tmp_path: Path) -> None:
    """旧格式明文 oauth_store.json 加载时应原地无损转换为 sha256 哈希并原子写回，且旧令牌无缝续用。"""
    cfg = _make_cfg(tmp_path)
    store_path = tmp_path / "oauth_store.json"
    now = int(time.time())
    legacy_at = "agy_at_legacy_plain_12345"
    legacy_rt = "agy_rt_legacy_plain_67890"
    expired_at = "agy_at_expired_plain_00000"

    legacy_payload = {
        "clients": {},
        "access_tokens": {
            legacy_at: {
                "token": legacy_at,
                "client_id": cfg.oauth_client_id,
                "scopes": ["agy:tools"],
                "expires_at": now + 3600,
                "resource": None,
                "subject": "owner",
            },
            expired_at: {
                "token": expired_at,
                "client_id": cfg.oauth_client_id,
                "scopes": ["agy:tools"],
                "expires_at": now - 10,
                "resource": None,
                "subject": "owner",
            },
        },
        "refresh_tokens": {
            legacy_rt: {
                "token": legacy_rt,
                "client_id": cfg.oauth_client_id,
                "scopes": ["agy:tools"],
                "expires_at": now + 86400,
                "resource": None,
                "subject": "owner",
            }
        },
        "access_to_refresh": {legacy_at: legacy_rt},
        "refresh_to_access": {legacy_rt: legacy_at},
    }
    store_path.write_text(json.dumps(legacy_payload, indent=2), encoding="utf-8")

    # 实例化时自动原地迁移并写回
    provider = LocalOAuthProvider(cfg, store_path=store_path)

    migrated_raw = store_path.read_text(encoding="utf-8")
    assert legacy_at not in migrated_raw
    assert legacy_rt not in migrated_raw
    assert expired_at not in migrated_raw

    migrated_data = json.loads(migrated_raw)
    at_hash = _hash_token(legacy_at)
    rt_hash = _hash_token(legacy_rt)
    assert list(migrated_data["access_tokens"].keys()) == [at_hash]
    assert migrated_data["access_tokens"][at_hash]["token"] == at_hash
    assert list(migrated_data["refresh_tokens"].keys()) == [rt_hash]
    assert migrated_data["refresh_tokens"][rt_hash]["token"] == rt_hash
    assert migrated_data["access_to_refresh"] == {at_hash: rt_hash}
    assert migrated_data["refresh_to_access"] == {rt_hash: at_hash}

    # 旧明文令牌仍可无缝加载并刷新
    async def _verify_seamless() -> None:
        client = await provider.get_client(cfg.oauth_client_id)
        assert client is not None
        loaded_at = await provider.load_access_token(legacy_at)
        assert loaded_at is not None and loaded_at.token == legacy_at
        loaded_rt = await provider.load_refresh_token(client, legacy_rt)
        assert loaded_rt is not None and loaded_rt.token == legacy_rt
        refreshed = await provider.exchange_refresh_token(client, loaded_rt, ["agy:tools"])
        assert refreshed.access_token.startswith("agy_at_")

    asyncio.run(_verify_seamless())

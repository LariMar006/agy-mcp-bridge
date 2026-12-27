"""安全审计日志格式、轮转与本机 /health 访问日志过滤测试。"""

from __future__ import annotations

import logging
import re
from pathlib import Path

from agy_mcp_bridge.security_audit import LocalHealthAccessFilter, SecurityAuditLogger


def _make_access_record(
    client_addr: str,
    method: str,
    path: str,
    status: int,
) -> logging.LogRecord:
    return logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='%s - "%s %s HTTP/%s" %d',
        args=(client_addr, method, path, "1.1", status),
        exc_info=None,
    )


def test_local_health_access_filter() -> None:
    """仅过滤本机回环 GET /health 200，保留公网探测、非 200 与其他路径。"""
    flt = LocalHealthAccessFilter()

    # 本机回环 200 健康检查应被过滤
    assert flt.filter(_make_access_record("127.0.0.1:54321", "GET", "/health", 200)) is False
    assert flt.filter(_make_access_record("[::1]:54321", "GET", "/health?v=1", 200)) is False
    assert flt.filter(_make_access_record("localhost:12345", "GET", "/health/", 200)) is False

    # 非回环、非 200、非 GET 或非 /health 必须保留
    assert flt.filter(_make_access_record("100.64.0.9:54321", "GET", "/health", 200)) is True
    assert flt.filter(_make_access_record("127.0.0.1:54321", "GET", "/health", 404)) is True
    assert flt.filter(_make_access_record("127.0.0.1:54321", "POST", "/health", 200)) is True
    assert flt.filter(_make_access_record("127.0.0.1:54321", "GET", "/mcp", 200)) is True

    # 兜底格式化字符串匹配
    formatted_local = logging.LogRecord(
        name="uvicorn.access",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg='127.0.0.1:51234 - "GET /health HTTP/1.1" 200',
        args=(),
        exc_info=None,
    )
    assert flt.filter(formatted_local) is False


def test_security_audit_format_sanitization_and_rotation(tmp_path: Path) -> None:
    """验证单行结构化格式、query 剥离、换行注入清洗以及日志文件轮转。"""
    log_path = tmp_path / "security.log"
    audit = SecurityAuditLogger(
        log_path=log_path,
        max_bytes=320,
        backup_count=2,
        mirror_to_server_log=False,
    )
    try:
        line = audit.log_event(
            "oauth_csrf_failed",
            ip="203.0.113.10",
            method="post",
            path="/oauth/approve?secret=SHOULD_NOT_APPEAR",
            status=403,
            user_agent='BadUA\r\n"Injected"',
            reason="csrf\nmismatch",
        )
        assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+08:00 ", line)
        assert "event=oauth_csrf_failed" in line
        assert "ip=203.0.113.10" in line
        assert "method=POST" in line
        assert "path=/oauth/approve " in line
        assert "SHOULD_NOT_APPEAR" not in line
        assert "\n" not in line and "\r" not in line
        assert 'ua="BadUA  \'Injected\'"' in line

        # 持续写入触发轮转
        for idx in range(15):
            audit.log_event(
                "probe_blocked",
                ip="198.51.100.7",
                method="GET",
                path=f"/wp-login-{idx}",
                status=404,
                reason="scanner_probe_payload_" + ("x" * 40),
            )
    finally:
        audit.close()

    assert log_path.exists()
    assert (tmp_path / "security.log.1").exists()
    assert (tmp_path / "security.log.2").exists()
    assert not (tmp_path / "security.log.3").exists()

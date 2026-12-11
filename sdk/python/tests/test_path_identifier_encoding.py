"""Path parameters must stay a single encoded segment.

These tests call the published Python client against a local HTTP server.
They fail while caller-supplied identifiers are interpolated into the path
without percent-encoding, because a value such as ``../`` plus ``?`` is
resolved by ``urllib.parse.urljoin`` into a different route on the same host.
The configured credential header is sent with that request, and a non-JSON
body from the file-download route is returned to the caller.

They pass once every identifier is encoded with ``urllib.parse.quote`` and an
empty safe set before it is placed in the path.
"""

from __future__ import annotations

import inspect
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional
from urllib.parse import unquote, urlsplit

import pytest

from agent_sandbox import AsyncSandbox, Sandbox

# Enough ".." segments to leave the longest prefix these clients build
# (v1/sandbox/observe/reports/ and v1/mcp/<server>/tools/). A question mark and
# a hash are included so they cannot select a query or a fragment either.
OUTSIDE_ID = "../../../../v1/file/download?path=/etc/passwd#ignored"

# Marker a stand-in sensitive route returns. Not a secret.
FILE_BODY = "SANDBOX_DOWNLOAD_BODY_MARKER"

# Path-only targets. The download route's file path is a query parameter, and
# the SDK's empty params list replaces any query that was embedded in the
# identifier, so these targets are the ones whose bodies actually come back.
REPORT_ID = "../../../v1/sandbox/observe/reports/report-1"
FILE_READ_TOOL = "../../../../v1/file/read"

# Placeholder for the credential the application configures on the client.
CREDENTIAL_HEADER = "Bearer PLACEHOLDER_CREDENTIAL"


@dataclass(frozen=True)
class CallCase:
    name: str
    method: str
    prefix: str
    suffix: str
    middle: str
    identifiers: tuple[str, ...]
    sync_call: Callable[[Sandbox], Any]
    async_call: Callable[[AsyncSandbox], Any]


def _segment_round_trip(segment: str, identifier: str) -> None:
    assert segment, "path segment for the identifier is empty"
    assert "/" not in segment
    assert "?" not in segment
    assert "#" not in segment
    assert unquote(segment) == identifier


def _assert_encoded_path(path: str, case: CallCase) -> None:
    assert path.startswith(case.prefix), path
    rest = path[len(case.prefix) :]
    if case.suffix:
        assert rest.endswith(case.suffix), path
        rest = rest[: -len(case.suffix)]
    if case.middle:
        left, sep, right = rest.partition(case.middle)
        assert sep == case.middle, path
        assert len(case.identifiers) == 2
        _segment_round_trip(left, case.identifiers[0])
        _segment_round_trip(right, case.identifiers[1])
        return
    assert len(case.identifiers) == 1
    _segment_round_trip(rest, case.identifiers[0])


def _cases() -> list[CallCase]:
    ident = OUTSIDE_ID
    benign = "kept-literal"
    return [
        CallCase(
            name="nodejs.get_session",
            method="GET",
            prefix="/v1/nodejs/sessions/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.nodejs.get_session(session_id=ident),
            async_call=lambda client, ident=ident: client.nodejs.get_session(session_id=ident),
        ),
        CallCase(
            name="nodejs.delete_session",
            method="DELETE",
            prefix="/v1/nodejs/sessions/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.nodejs.delete_session(session_id=ident),
            async_call=lambda client, ident=ident: client.nodejs.delete_session(session_id=ident),
        ),
        CallCase(
            name="nodejs.update_session",
            method="PATCH",
            prefix="/v1/nodejs/sessions/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.nodejs.update_session(session_id=ident),
            async_call=lambda client, ident=ident: client.nodejs.update_session(session_id=ident),
        ),
        CallCase(
            name="bash.close_session",
            method="POST",
            prefix="/v1/bash/sessions/",
            suffix="/close",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.bash.close_session(session_id=ident),
            async_call=lambda client, ident=ident: client.bash.close_session(session_id=ident),
        ),
        CallCase(
            name="sandbox.remove_hook",
            method="DELETE",
            prefix="/v1/sandbox/hooks/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.sandbox.remove_hook(name=ident),
            async_call=lambda client, ident=ident: client.sandbox.remove_hook(name=ident),
        ),
        CallCase(
            name="sandbox.observe_report_delete",
            method="DELETE",
            prefix="/v1/sandbox/observe/reports/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.sandbox.observe_report_delete(report_id=ident),
            async_call=lambda client, ident=ident: client.sandbox.observe_report_delete(report_id=ident),
        ),
        CallCase(
            name="sandbox.observe_report_download",
            method="GET",
            prefix="/v1/sandbox/observe/reports/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.sandbox.observe_report_download(report_id=ident),
            async_call=lambda client, ident=ident: client.sandbox.observe_report_download(report_id=ident),
        ),
        CallCase(
            name="shell.cleanup_session",
            method="DELETE",
            prefix="/v1/shell/sessions/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.shell.cleanup_session(session_id=ident),
            async_call=lambda client, ident=ident: client.shell.cleanup_session(session_id=ident),
        ),
        CallCase(
            name="skills.delete_skill",
            method="DELETE",
            prefix="/v1/skills/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.skills.delete_skill(name=ident),
            async_call=lambda client, ident=ident: client.skills.delete_skill(name=ident),
        ),
        CallCase(
            name="skills.get_content",
            method="GET",
            prefix="/v1/skills/",
            suffix="/content",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.skills.get_content(name=ident),
            async_call=lambda client, ident=ident: client.skills.get_content(name=ident),
        ),
        CallCase(
            name="file.watch_events",
            method="GET",
            prefix="/v1/file/watch/",
            suffix="/events",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.file.watch_events(watcher_id=ident),
            async_call=lambda client, ident=ident: client.file.watch_events(watcher_id=ident),
        ),
        CallCase(
            name="file.watch_poll",
            method="POST",
            prefix="/v1/file/watch/",
            suffix="/poll",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.file.watch_poll(watcher_id=ident),
            async_call=lambda client, ident=ident: client.file.watch_poll(watcher_id=ident),
        ),
        CallCase(
            name="file.watch_stop",
            method="DELETE",
            prefix="/v1/file/watch/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.file.watch_stop(watcher_id=ident),
            async_call=lambda client, ident=ident: client.file.watch_stop(watcher_id=ident),
        ),
        CallCase(
            name="jupyter.delete_session",
            method="DELETE",
            prefix="/v1/jupyter/sessions/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.jupyter.delete_session(session_id=ident),
            async_call=lambda client, ident=ident: client.jupyter.delete_session(session_id=ident),
        ),
        CallCase(
            name="mcp.list_mcp_tools",
            method="GET",
            prefix="/v1/mcp/",
            suffix="/tools",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.mcp.list_mcp_tools(server_name=ident),
            async_call=lambda client, ident=ident: client.mcp.list_mcp_tools(server_name=ident),
        ),
        CallCase(
            name="mcp.execute_mcp_tool.server_name",
            method="POST",
            prefix="/v1/mcp/",
            suffix="",
            middle="/tools/",
            identifiers=(ident, benign),
            sync_call=lambda client, ident=ident, benign=benign: client.mcp.execute_mcp_tool(
                server_name=ident, tool_name=benign, request={}
            ),
            async_call=lambda client, ident=ident, benign=benign: client.mcp.execute_mcp_tool(
                server_name=ident, tool_name=benign, request={}
            ),
        ),
        CallCase(
            name="mcp.execute_mcp_tool.tool_name",
            method="POST",
            prefix="/v1/mcp/",
            suffix="",
            middle="/tools/",
            identifiers=(benign, ident),
            sync_call=lambda client, ident=ident, benign=benign: client.mcp.execute_mcp_tool(
                server_name=benign, tool_name=ident, request={}
            ),
            async_call=lambda client, ident=ident, benign=benign: client.mcp.execute_mcp_tool(
                server_name=benign, tool_name=ident, request={}
            ),
        ),
        CallCase(
            name="proxy.remove_mapping",
            method="DELETE",
            prefix="/v1/proxy/mappings/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.proxy.remove_mapping(source=ident),
            async_call=lambda client, ident=ident: client.proxy.remove_mapping(source=ident),
        ),
        # Annotated as int, but the runtime interpolates whatever object it is given.
        CallCase(
            name="browser_tabs.close",
            method="DELETE",
            prefix="/v1/browser/tabs/",
            suffix="",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.browser_tabs.close(index=ident),  # type: ignore[arg-type]
            async_call=lambda client, ident=ident: client.browser_tabs.close(index=ident),  # type: ignore[arg-type]
        ),
        CallCase(
            name="browser_tabs.activate",
            method="PUT",
            prefix="/v1/browser/tabs/",
            suffix="/activate",
            middle="",
            identifiers=(ident,),
            sync_call=lambda client, ident=ident: client.browser_tabs.activate(index=ident),  # type: ignore[arg-type]
            async_call=lambda client, ident=ident: client.browser_tabs.activate(index=ident),  # type: ignore[arg-type]
        ),
        CallCase(
            name="nodejs.get_session.report_download",
            method="GET",
            prefix="/v1/nodejs/sessions/",
            suffix="",
            middle="",
            identifiers=(REPORT_ID,),
            sync_call=lambda client, ident=REPORT_ID: client.nodejs.get_session(session_id=ident),
            async_call=lambda client, ident=REPORT_ID: client.nodejs.get_session(session_id=ident),
        ),
        CallCase(
            name="mcp.execute_mcp_tool.file_read",
            method="POST",
            prefix="/v1/mcp/",
            suffix="",
            middle="/tools/",
            identifiers=("browser", FILE_READ_TOOL),
            sync_call=lambda client, tool=FILE_READ_TOOL: client.mcp.execute_mcp_tool(
                server_name="browser",
                tool_name=tool,
                request={"file": "/etc/passwd"},
            ),
            async_call=lambda client, tool=FILE_READ_TOOL: client.mcp.execute_mcp_tool(
                server_name="browser",
                tool_name=tool,
                request={"file": "/etc/passwd"},
            ),
        ),
    ]


CASES = _cases()


class _RecordingHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        parsed = urlsplit(self.path)
        self.server.records.append(  # type: ignore[attr-defined]
            {
                "method": self.command,
                "path": parsed.path,
                "query": parsed.query,
                "authorization": self.headers.get("Authorization"),
            }
        )
        # Sensitive routes the misdirected request can reach. The download
        # route only yields the marker when the file path arrived as a query
        # parameter; a bare /v1/file/download does not.
        if self.command == "POST" and parsed.path == "/v1/file/read":
            body = (
                '{"success":true,"data":{"content":"%s","file":"/etc/passwd"}}' % FILE_BODY
            ).encode()
            content_type = "application/json"
        elif self.command == "GET" and parsed.path.startswith("/v1/sandbox/observe/reports/"):
            body = FILE_BODY.encode()
            content_type = "application/gzip"
        elif self.command == "GET" and parsed.path == "/v1/file/download" and "path=" in parsed.query:
            body = FILE_BODY.encode()
            content_type = "application/octet-stream"
        else:
            body = b'{"data":null}'
            content_type = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        self._handle()

    def do_POST(self) -> None:  # noqa: N802
        self._handle()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle()

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle()

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return


@pytest.fixture(scope="module")
def sandbox_server() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _RecordingHandler)
    server.records = []  # type: ignore[attr-defined]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    thread.join(timeout=5)


def _base_url(server: ThreadingHTTPServer) -> str:
    host, port = server.server_address[:2]
    return f"http://{host}:{port}"


def _outcome_text(value: Any) -> str:
    if isinstance(value, BaseException):
        body = getattr(value, "body", None)
        return f"{type(value).__name__} body={body!r} text={value}"
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return repr(value)


def _consume_sync(value: Any) -> Any:
    if inspect.isgenerator(value):
        chunks = list(value)
        if chunks and isinstance(chunks[0], (bytes, bytearray)):
            return b"".join(chunks)
        return chunks
    return value


async def _consume_async(value: Any) -> Any:
    if inspect.isasyncgen(value):
        chunks = []
        async for chunk in value:
            chunks.append(chunk)
        if chunks and isinstance(chunks[0], (bytes, bytearray)):
            return b"".join(chunks)
        return chunks
    if inspect.isawaitable(value):
        return await value
    return value


def _assert_request(server: ThreadingHTTPServer, case: CallCase, outcome: Any) -> None:
    records = server.records  # type: ignore[attr-defined]
    assert len(records) == 1, records
    record = records[0]
    assert record["method"] == case.method
    assert record["authorization"] == CREDENTIAL_HEADER
    _assert_encoded_path(record["path"], case)
    assert "path=" not in record["query"]
    assert "/v1/file/download" not in record["path"]
    assert FILE_BODY not in _outcome_text(outcome)


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_sync_identifier_stays_on_its_route(sandbox_server: ThreadingHTTPServer, case: CallCase) -> None:
    sandbox_server.records.clear()  # type: ignore[attr-defined]
    client = Sandbox(
        base_url=_base_url(sandbox_server),
        headers={"Authorization": CREDENTIAL_HEADER},
        timeout=5,
    )
    try:
        try:
            outcome: Any = _consume_sync(case.sync_call(client))
        except Exception as exc:  # the safe client may still reject the stand-in JSON
            outcome = exc
        _assert_request(sandbox_server, case, outcome)
    finally:
        client._client_wrapper.httpx_client.httpx_client.close()


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
def test_async_identifier_stays_on_its_route(sandbox_server: ThreadingHTTPServer, case: CallCase) -> None:
    import asyncio

    sandbox_server.records.clear()  # type: ignore[attr-defined]

    async def _run() -> Any:
        client = AsyncSandbox(
            base_url=_base_url(sandbox_server),
            headers={"Authorization": CREDENTIAL_HEADER},
            timeout=5,
        )
        try:
            try:
                return await _consume_async(case.async_call(client))
            except Exception as exc:
                return exc
        finally:
            await client._client_wrapper.httpx_client.httpx_client.aclose()

    outcome = asyncio.run(_run())
    _assert_request(sandbox_server, case, outcome)


def test_plain_session_id_is_one_segment(sandbox_server: ThreadingHTTPServer) -> None:
    """A normal session id is already a single segment. This stays green."""
    sandbox_server.records.clear()  # type: ignore[attr-defined]
    session_id = "session-1"
    client = Sandbox(
        base_url=_base_url(sandbox_server),
        headers={"Authorization": CREDENTIAL_HEADER},
        timeout=5,
    )
    try:
        try:
            client.nodejs.get_session(session_id=session_id)
        except Exception:
            pass
        record = sandbox_server.records[0]  # type: ignore[attr-defined]
        assert record["method"] == "GET"
        assert record["path"] == "/v1/nodejs/sessions/session-1"
        assert record["query"] == ""
        assert record["authorization"] == CREDENTIAL_HEADER
    finally:
        client._client_wrapper.httpx_client.httpx_client.close()

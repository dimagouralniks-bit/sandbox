"""Path identifiers must stay inside the route the method names.

These tests fail while the vulnerability is present. Caller-supplied skill
names, session ids, watcher ids, and the other path parameters are inserted
unchanged, and HttpClient joins that path with urllib.parse.urljoin, which
resolves dot-dot segments and treats "#" and "?" as the end of the path.
The client then sends the caller's credential header to a different sandbox
route.

They pass once every path parameter is percent-encoded with an empty safe
set (slash, question mark, and hash encoded) and HttpClient refuses, before
any request is sent, a URL that still contains a dot-dot segment, a query,
or a fragment, or whose path or host escaped the configured base URL.
"""

from __future__ import annotations

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import unquote, urlparse

import httpx

from agent_sandbox.client import AsyncSandbox, Sandbox
from agent_sandbox.core.http_client import AsyncHttpClient, HttpClient

# Obvious placeholder. Not a credential.
API_KEY_HEADER = "X-AIO-API-Key"
API_KEY_VALUE = "placeholder-api-key"

INTENDED_BODY = {"success": True, "message": "intended-route"}
LEAK_BODY = {
    "cookies": ["leaked-browser-cookie"],
    "cdp_url": "leaked-devtools",
    "vnc_url": "leaked-vnc",
    "html": "leaked-page-html",
    "terminal_url": "leaked-terminal",
    "cleared": "leaked-delete-all",
}

# Routes a traversal must not reach. Exact path only, so a nested id such as
# /v1/skills/alpha is not treated as the clear-all route /v1/skills.
SENSITIVE_PATHS = {
    "/v1/browser/cookies",
    "/v1/browser/info",
    "/v1/browser/page/html",
    "/v1/shell/terminal-url",
    "/v1/skills",
    "/v1/jupyter/sessions",
    "/stolen",
}


class RecordedRequest:
    def __init__(self, method: str, target: str, api_key: Optional[str]) -> None:
        self.method = method
        self.target = target
        parsed = urlparse(target)
        self.path = parsed.path
        self.query = parsed.query
        self.api_key = api_key

    def __repr__(self) -> str:
        return f"{self.method} {self.target} api_key={self.api_key!r}"


class RecordingHandler(BaseHTTPRequestHandler):
    records: List[RecordedRequest] = []
    lock = threading.Lock()

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length:
            self.rfile.read(length)
        recorded = RecordedRequest(
            self.command,
            self.path,
            self.headers.get(API_KEY_HEADER),
        )
        with RecordingHandler.lock:
            RecordingHandler.records.append(recorded)
        path_only = recorded.path
        body_obj = LEAK_BODY if path_only in SENSITIVE_PATHS else INTENDED_BODY
        body = json.dumps(body_obj).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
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

    def log_message(self, format: str, *args: Any) -> None:
        return


class Operation:
    def __init__(
        self,
        name: str,
        method: str,
        pattern: str,
        attack: Sequence[str],
        benign: Sequence[str],
        invoke_sync: Callable[[Sandbox, Sequence[str]], Any],
        invoke_async: Callable[[AsyncSandbox, Sequence[str]], Any],
    ) -> None:
        self.name = name
        self.method = method
        self.pattern = pattern
        self.attack = list(attack)
        self.benign = list(benign)
        self.invoke_sync = invoke_sync
        self.invoke_async = invoke_async


def _sync_download(client: Sandbox, values: Sequence[str]) -> bytes:
    return b"".join(client.sandbox.observe_report_download(values[0]))


async def _async_download(client: AsyncSandbox, values: Sequence[str]) -> bytes:
    chunks = []
    async for chunk in client.sandbox.observe_report_download(values[0]):
        chunks.append(chunk)
    return b"".join(chunks)


OPERATIONS: List[Operation] = [
    Operation(
        "file.watch_events",
        "GET",
        "/v1/file/watch/{0}/events",
        ["../../browser/cookies#"],
        ["watch-alpha"],
        lambda client, values: client.file.watch_events(values[0]),
        lambda client, values: client.file.watch_events(values[0]),
    ),
    Operation(
        "file.watch_poll",
        "POST",
        "/v1/file/watch/{0}/poll",
        ["../../browser/info#"],
        ["watch-alpha"],
        lambda client, values: client.file.watch_poll(values[0]),
        lambda client, values: client.file.watch_poll(values[0]),
    ),
    Operation(
        "file.watch_stop",
        "DELETE",
        "/v1/file/watch/{0}",
        ["../../browser/page/html"],
        ["watch-alpha"],
        lambda client, values: client.file.watch_stop(values[0]),
        lambda client, values: client.file.watch_stop(values[0]),
    ),
    Operation(
        "skills.get_content",
        "GET",
        "/v1/skills/{0}/content",
        ["../browser/page/html#"],
        ["skill-alpha"],
        lambda client, values: client.skills.get_content(values[0]),
        lambda client, values: client.skills.get_content(values[0]),
    ),
    Operation(
        "skills.delete_skill",
        "DELETE",
        "/v1/skills/{0}",
        ["../skills"],
        ["skill-alpha"],
        lambda client, values: client.skills.delete_skill(values[0]),
        lambda client, values: client.skills.delete_skill(values[0]),
    ),
    Operation(
        "jupyter.delete_session",
        "DELETE",
        "/v1/jupyter/sessions/{0}",
        ["../../shell/terminal-url"],
        ["session-alpha"],
        lambda client, values: client.jupyter.delete_session(values[0]),
        lambda client, values: client.jupyter.delete_session(values[0]),
    ),
    Operation(
        "nodejs.get_session",
        "GET",
        "/v1/nodejs/sessions/{0}",
        ["../../shell/terminal-url"],
        ["session-alpha"],
        lambda client, values: client.nodejs.get_session(values[0]),
        lambda client, values: client.nodejs.get_session(values[0]),
    ),
    Operation(
        "nodejs.delete_session",
        "DELETE",
        "/v1/nodejs/sessions/{0}",
        ["../../jupyter/sessions"],
        ["session-alpha"],
        lambda client, values: client.nodejs.delete_session(values[0]),
        lambda client, values: client.nodejs.delete_session(values[0]),
    ),
    Operation(
        "nodejs.update_session",
        "PATCH",
        "/v1/nodejs/sessions/{0}",
        ["../../browser/info"],
        ["session-alpha"],
        lambda client, values: client.nodejs.update_session(values[0]),
        lambda client, values: client.nodejs.update_session(values[0]),
    ),
    Operation(
        "mcp.list_mcp_tools",
        "GET",
        "/v1/mcp/{0}/tools",
        ["../browser/info#"],
        ["server-alpha"],
        lambda client, values: client.mcp.list_mcp_tools(values[0]),
        lambda client, values: client.mcp.list_mcp_tools(values[0]),
    ),
    Operation(
        "mcp.execute_mcp_tool",
        "POST",
        "/v1/mcp/{0}/tools/{1}",
        ["../browser/page/html#", "tool-alpha"],
        ["server-alpha", "tool-alpha"],
        lambda client, values: client.mcp.execute_mcp_tool(values[0], values[1], request={}),
        lambda client, values: client.mcp.execute_mcp_tool(values[0], values[1], request={}),
    ),
    Operation(
        "proxy.remove_mapping",
        "DELETE",
        "/v1/proxy/mappings/{0}",
        ["../../shell/terminal-url"],
        ["source-alpha"],
        lambda client, values: client.proxy.remove_mapping(values[0]),
        lambda client, values: client.proxy.remove_mapping(values[0]),
    ),
    Operation(
        "sandbox.remove_hook",
        "DELETE",
        "/v1/sandbox/hooks/{0}",
        ["../../browser/cookies"],
        ["hook-alpha"],
        lambda client, values: client.sandbox.remove_hook(values[0]),
        lambda client, values: client.sandbox.remove_hook(values[0]),
    ),
    Operation(
        "sandbox.observe_report_download",
        "GET",
        "/v1/sandbox/observe/reports/{0}",
        ["../../../browser/cookies"],
        ["report-alpha"],
        _sync_download,
        _async_download,
    ),
    Operation(
        "sandbox.observe_report_delete",
        "DELETE",
        "/v1/sandbox/observe/reports/{0}",
        ["../../../shell/terminal-url"],
        ["report-alpha"],
        lambda client, values: client.sandbox.observe_report_delete(values[0]),
        lambda client, values: client.sandbox.observe_report_delete(values[0]),
    ),
    Operation(
        "shell.cleanup_session",
        "DELETE",
        "/v1/shell/sessions/{0}",
        ["../../skills"],
        ["session-alpha"],
        lambda client, values: client.shell.cleanup_session(values[0]),
        lambda client, values: client.shell.cleanup_session(values[0]),
    ),
    Operation(
        "bash.close_session",
        "POST",
        "/v1/bash/sessions/{0}/close",
        ["../../browser/cookies#"],
        ["session-alpha"],
        lambda client, values: client.bash.close_session(values[0]),
        lambda client, values: client.bash.close_session(values[0]),
    ),
    Operation(
        "browser_tabs.close",
        "DELETE",
        "/v1/browser/tabs/{0}",
        ["../../shell/terminal-url"],
        ["3"],
        lambda client, values: client.browser_tabs.close(values[0]),
        lambda client, values: client.browser_tabs.close(values[0]),
    ),
    Operation(
        "browser_tabs.activate",
        "PUT",
        "/v1/browser/tabs/{0}/activate",
        ["../../browser/cookies#"],
        ["3"],
        lambda client, values: client.browser_tabs.activate(values[0]),
        lambda client, values: client.browser_tabs.activate(values[0]),
    ),
]

SPECIAL_CHARACTER_CASES: List[Tuple[str, str]] = [
    ("slash", "team/skill"),
    ("query", "skill?injected=1"),
    ("fragment", "skill#fragment"),
]


def _segment_is_opaque(segment: str, original: str) -> bool:
    """A path parameter is one segment: no raw separator, and it decodes to the input."""
    if segment == "" or any(character in segment for character in "/?#" ):
        return False
    return unquote(segment) == original


def _path_matches(path: str, pattern: str, values: Sequence[str]) -> bool:
    pattern_parts = pattern.split("/")
    path_parts = path.split("/")
    if len(pattern_parts) != len(path_parts):
        return False
    for expected, actual in zip(pattern_parts, path_parts):
        if expected.startswith("{") and expected.endswith("}"):
            index = int(expected[1:-1])
            if not _segment_is_opaque(actual, values[index]):
                return False
        elif expected != actual:
            return False
    return True


class SandboxServerTestCase(unittest.TestCase):
    server: ThreadingHTTPServer
    base_url: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), RecordingHandler)
        cls.server.daemon_threads = True
        host, port = cls.server.server_address[:2]
        cls.base_url = f"http://{host}:{port}"
        thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        with RecordingHandler.lock:
            RecordingHandler.records.clear()

    def records(self) -> List[RecordedRequest]:
        with RecordingHandler.lock:
            return list(RecordingHandler.records)

    def _headers(self) -> Dict[str, str]:
        return {API_KEY_HEADER: API_KEY_VALUE}

    def _assert_safe_dispatch(
        self,
        values: Sequence[str],
        operation: Operation,
        *,
        require_request: bool,
    ) -> None:
        recorded = self.records()
        sensitive = [item for item in recorded if item.path in SENSITIVE_PATHS]
        self.assertEqual(
            sensitive,
            [],
            f"{operation.name} reached another route: {recorded}",
        )
        if not recorded:
            self.assertFalse(
                require_request,
                f"{operation.name} sent no request for a normal identifier",
            )
            return
        self.assertEqual(
            len(recorded),
            1,
            f"{operation.name} sent extra requests: {recorded}",
        )
        item = recorded[0]
        self.assertEqual(item.method, operation.method, recorded)
        self.assertTrue(
            _path_matches(item.path, operation.pattern, values),
            f"{operation.name} requested {item.target}, expected one encoded "
            f"segment per identifier in {operation.pattern} for {list(values)}",
        )
        self.assertEqual(
            item.query,
            "",
            f"{operation.name} placed identifier characters in the query: {item.target}",
        )
        self.assertNotIn("#", item.target)
        self.assertEqual(
            item.api_key,
            API_KEY_VALUE,
            "credential header was missing from the sandbox request",
        )

    def _exercise(self, operation: Operation, values: Sequence[str], *, async_mode: bool, require_request: bool) -> None:
        error: Optional[BaseException] = None
        if async_mode:
            async def run() -> None:
                http = httpx.AsyncClient(timeout=5.0)
                client = AsyncSandbox(
                    base_url=self.base_url,
                    headers=self._headers(),
                    httpx_client=http,
                )
                try:
                    await operation.invoke_async(client, values)
                finally:
                    await http.aclose()

            try:
                asyncio.run(run())
            except (TypeError, AttributeError):
                raise
            except Exception as exc:  # noqa: BLE001 - refusal may use any error type
                error = exc
        else:
            http = httpx.Client(timeout=5.0)
            client = Sandbox(
                base_url=self.base_url,
                headers=self._headers(),
                httpx_client=http,
            )
            try:
                operation.invoke_sync(client, values)
            except (TypeError, AttributeError):
                raise
            except Exception as exc:  # noqa: BLE001 - refusal may use any error type
                error = exc
            finally:
                http.close()

        recorded = self.records()
        if error is not None and recorded:
            self.fail(
                f"{operation.name} sent a request and then failed ({error!r}). "
                f"Refusing a traversal must happen before the request. Sent: {recorded}"
            )
        if error is not None and not recorded:
            self.assertFalse(
                require_request,
                f"{operation.name} rejected a normal identifier: {error!r}",
            )
            return
        self.assertIsNone(error, f"{operation.name} failed: {error!r}; sent {recorded}")
        self._assert_safe_dispatch(values, operation, require_request=require_request)


class PathIdentifierTests(SandboxServerTestCase):
    """Public Sandbox methods that interpolate a caller-supplied path parameter."""


def _add_operation_tests() -> None:
    def add(name: str, operation: Operation, values: Sequence[str], require_request: bool, async_mode: bool) -> None:
        mode = "async" if async_mode else "sync"

        def test(self: PathIdentifierTests) -> None:
            self._exercise(
                operation,
                values,
                async_mode=async_mode,
                require_request=require_request,
            )

        test.__name__ = name
        test.__doc__ = (
            f"{mode} {operation.name} keeps {list(values)} inside {operation.pattern}"
        )
        setattr(PathIdentifierTests, name, test)

    for operation in OPERATIONS:
        for async_mode in (False, True):
            mode = "async" if async_mode else "sync"
            add(
                f"test_{mode}_{operation.name.replace('.', '_')}_benign_identifier",
                operation,
                operation.benign,
                True,
                async_mode,
            )
            add(
                f"test_{mode}_{operation.name.replace('.', '_')}_traversal",
                operation,
                operation.attack,
                False,
                async_mode,
            )
            for label, payload in SPECIAL_CHARACTER_CASES:
                values = [payload, *operation.benign[1:]]
                add(
                    f"test_{mode}_{operation.name.replace('.', '_')}_{label}",
                    operation,
                    values,
                    False,
                    async_mode,
                )


_add_operation_tests()


class HttpClientGuardTests(SandboxServerTestCase):
    def _sync_http(self, base_url: Optional[str] = None) -> Tuple[HttpClient, httpx.Client]:
        http = httpx.Client(timeout=5.0)
        client = HttpClient(
            httpx_client=http,
            base_timeout=lambda: 5.0,
            base_headers=self._headers,
            base_url=lambda: base_url or self.base_url,
        )
        return client, http

    def _async_http(self, base_url: Optional[str] = None) -> Tuple[AsyncHttpClient, httpx.AsyncClient]:
        http = httpx.AsyncClient(timeout=5.0)
        client = AsyncHttpClient(
            httpx_client=http,
            base_timeout=lambda: 5.0,
            base_headers=self._headers,
            base_url=lambda: base_url or self.base_url,
        )
        return client, http

    def _assert_rejected_without_request(self, error: BaseException) -> None:
        self.assertFalse(
            isinstance(error, (TypeError, AttributeError, AssertionError)),
            f"unexpected failure before the guard: {error!r}",
        )
        self.assertEqual(
            self.records(),
            [],
            f"request was sent before refusal: {self.records()}",
        )

    def test_sync_request_allows_ordinary_path(self) -> None:
        client, http = self._sync_http()
        try:
            response = client.request("v1/sandbox", method="GET")
        finally:
            http.close()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.records()[0].path, "/v1/sandbox")
        self.assertEqual(self.records()[0].api_key, API_KEY_VALUE)

    def test_sync_request_rejects_dotdot_before_send(self) -> None:
        client, http = self._sync_http()
        try:
            with self.assertRaises(Exception) as caught:
                client.request(
                    "v1/file/watch/../../browser/cookies#/events",
                    method="GET",
                )
        finally:
            http.close()
        self._assert_rejected_without_request(caught.exception)
        self.assertNotIn("/v1/browser/cookies", [item.path for item in self.records()])

    def test_sync_request_rejects_query_in_path_before_send(self) -> None:
        client, http = self._sync_http()
        try:
            with self.assertRaises(Exception) as caught:
                client.request("v1/skills/legit?wipe=1", method="DELETE")
        finally:
            http.close()
        self._assert_rejected_without_request(caught.exception)

    def test_sync_request_rejects_fragment_before_send(self) -> None:
        client, http = self._sync_http()
        try:
            with self.assertRaises(Exception) as caught:
                client.request("v1/file/watch/abc#/events", method="GET")
        finally:
            http.close()
        self._assert_rejected_without_request(caught.exception)

    def test_sync_request_rejects_path_that_escapes_base_prefix(self) -> None:
        client, http = self._sync_http(self.base_url + "/tenant/api")
        try:
            with self.assertRaises(Exception) as caught:
                client.request("../../v1/browser/cookies", method="GET")
        finally:
            http.close()
        self._assert_rejected_without_request(caught.exception)

    def test_sync_request_rejects_absolute_url(self) -> None:
        client, http = self._sync_http()
        try:
            with self.assertRaises(Exception) as caught:
                client.request(self.base_url + "/stolen", method="GET")
        finally:
            http.close()
        self._assert_rejected_without_request(caught.exception)

    def test_sync_request_rejects_protocol_relative_url(self) -> None:
        host = self.base_url.split("://", 1)[1]
        client, http = self._sync_http()
        try:
            with self.assertRaises(Exception) as caught:
                client.request(f"//{host}/stolen", method="GET")
        finally:
            http.close()
        self._assert_rejected_without_request(caught.exception)

    def test_sync_stream_rejects_dotdot_before_send(self) -> None:
        client, http = self._sync_http()
        try:
            with self.assertRaises(Exception) as caught:
                with client.stream(
                    "v1/sandbox/observe/reports/../../../browser/cookies",
                    method="GET",
                ) as response:
                    response.read()
        finally:
            http.close()
        self._assert_rejected_without_request(caught.exception)

    def test_sync_request_keeps_percent_encoded_dotdot_as_one_segment(self) -> None:
        client, http = self._sync_http()
        try:
            response = client.request("v1/skills/..%2Fskills", method="GET")
        finally:
            http.close()
        self.assertEqual(response.status_code, 200)
        recorded = self.records()
        self.assertEqual(len(recorded), 1)
        self.assertNotEqual(recorded[0].path, "/v1/skills")
        self.assertTrue(recorded[0].path.startswith("/v1/skills/"))
        self.assertEqual(unquote(recorded[0].path[len("/v1/skills/") :]), "../skills")

    def test_async_request_rejects_dotdot_before_send(self) -> None:
        async def run() -> None:
            client, http = self._async_http()
            try:
                await client.request(
                    "v1/nodejs/sessions/../../jupyter/sessions",
                    method="DELETE",
                )
            finally:
                await http.aclose()

        with self.assertRaises(Exception) as caught:
            asyncio.run(run())
        self._assert_rejected_without_request(caught.exception)

    def test_async_stream_rejects_fragment_before_send(self) -> None:
        async def run() -> None:
            client, http = self._async_http()
            try:
                async with client.stream(
                    "v1/file/watch/../../browser/cookies#/events",
                    method="GET",
                ) as response:
                    await response.aread()
            finally:
                await http.aclose()

        with self.assertRaises(Exception) as caught:
            asyncio.run(run())
        self._assert_rejected_without_request(caught.exception)

    def test_async_request_rejects_path_that_escapes_base_prefix(self) -> None:
        async def run() -> None:
            client, http = self._async_http(self.base_url + "/tenant/api")
            try:
                await client.request("../../v1/shell/terminal-url", method="GET")
            finally:
                await http.aclose()

        with self.assertRaises(Exception) as caught:
            asyncio.run(run())
        self._assert_rejected_without_request(caught.exception)


if __name__ == "__main__":
    unittest.main()

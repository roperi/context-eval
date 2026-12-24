"""Real default Daytona boundary behind the injected primitive seam (F1).

The internal lifecycle speaks provider/native/raw primitive descriptors. This
module maps those descriptors onto the *documented, inspected* Daytona routes
recorded in the retained primary-source evidence:

- control plane ``{control_endpoint}``: ``POST /sandbox``, ``GET``/``DELETE
  /sandbox/{id}`` (evidence/stopped-files-probe-20261009/REPORT.md and
  evidence/provider-web-research-20261009/report.md).
- toolbox proxy ``{toolbox_endpoint}/toolbox/{id}``: ``POST /files/upload-v2``
  and ``GET /files/download?path=...`` for raw single-file transfer.

Native channels require an explicitly resolved source-bound bridge/runtime
recipe. Local compatibility with the pinned OpenCode binary is recorded in
evidence/native-preparation; it establishes neither a hosted snapshot nor proxy,
provider or containment qualification. Missing runtime identity refuses before
outbound calls with ``unresolved-native-transport``.
"""
from __future__ import annotations

import http.client
import json
import math
import re
import secrets
import shlex
import time
import urllib.error
import urllib.parse
import urllib.request
from functools import partial

from context_eval.contained.bridge_framing import FrameError
from context_eval.contained.bridge_framing import decode as decode_frames
from context_eval.contained.bridge_framing import encode as encode_frame
from context_eval.contained.errors import BoundaryError

UNRESOLVED_NATIVE = "unresolved-native-transport"
DELETE_SETTLE_SECONDS = 6.0
# The provider's ``networkBlockAll`` was observed (2026-10-25, R-10) to stop name
# resolution only. The grading step therefore runs inside its own network
# namespace (loopback only); ``networkBlockAll`` stays as the provider-side
# second layer. A missing/failed namespace leaves the observation unobserved and
# the attempt unqualified rather than silently grading.
VERIFIER_NETNS_COMMAND = "bwrap --unshare-net --dev-bind / / --chdir /"
VERIFIER_NETNS_ENV = "CE29_NETNS_OBSERVATION"
VERIFIER_NETNS_PATH = "/tmp/ce29-netns.json"
VERIFIER_NETNS_TARGET = "1.1.1.1:443"
VERIFIER_NETNS_PROBE = (
    "import json,socket\n"
    "try:\n"
    " socket.create_connection(('1.1.1.1',443),timeout=2).close()\n"
    " print(json.dumps({'target':'1.1.1.1:443','result':'reachable',"
    "'enforced_by':'bwrap --unshare-net','source':'in-namespace-probe'}))\n"
    "except OSError as exc:\n"
    " print(json.dumps({'target':'1.1.1.1:443','result':'blocked',"
    "'enforced_by':'bwrap --unshare-net','source':'in-namespace-probe',"
    "'error':type(exc).__name__+': '+str(exc)}))\n"
)

def _require_2xx(reply) -> None:
    """Reject a non-2xx provider response before it is decoded as success (R10)."""
    status = reply.get("status") if isinstance(reply, dict) else None
    if isinstance(status, int) and not (200 <= status < 300):
        raise BoundaryError("provider-status-error",
                            "unexpected provider status %s%s" % (status, _error_excerpt(reply)))


# Credential-shaped text a provider error could echo: managed-secret and API-key
# prefixes, bearer/basic authorization values, key=value pairs and long opaque tokens.
_SECRET_SHAPES = re.compile(
    r"(?:dtn_|sk-|ghp_|gho_|xox[bap]-|AKIA)[A-Za-z0-9_\-.]+"
    r"|(?:Bearer|Basic)\s+[A-Za-z0-9_\-.=+/]+"
    r"|(?i:(?:api[_-]?key|token|secret|password|passwd|authorization)\s*[=:]\s*)[^\s,;\"']+"
    r"|[A-Za-z0-9_\-]{32,}={0,2}")


def _error_excerpt(reply, limit=300) -> str:
    """Bounded provider error text for diagnosis; never echoes secret-shaped values."""
    body = reply.get("body") if isinstance(reply, dict) else None
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    if not isinstance(body, str) or not body:
        return ""
    try:
        parsed = json.loads(body)
        if isinstance(parsed, dict) and isinstance(parsed.get("message"), str):
            body = parsed["message"]
    except ValueError:
        pass
    body = _SECRET_SHAPES.sub("<redacted>", body)
    body = " ".join(body.split())[:limit]
    return ": " + body

# Descriptor prefixes that are resolvable today, derived from inspected sources.
CONTROL_HOSTS = ("app.daytona.io",)
TOOLBOX_HOSTS = ("proxy.app.daytona.io",)


class UnresolvedRuntimeError(BoundaryError):
    """A required runtime/route/protocol pin has not been inspected and locked."""


def _identity_request(request) -> None:
    """Require a resolved, admitted runtime recipe before any outbound call."""
    runtime = request.get("runtime") or {}
    missing = [key for key in ("snapshot_id", "source_image", "platform", "identity_kind")
               if not runtime.get(key) or str(runtime.get(key)).startswith("unresolved")]
    if runtime.get("admitted") is not True:
        missing.append("admitted")
    if missing:
        raise UnresolvedRuntimeError(UNRESOLVED_NATIVE,
                                     "runtime recipe unresolved: " + ", ".join(sorted(missing)))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


class _HeaderBudget:
    """Bound each header-line read and the entire header block before parsing."""

    def __init__(self, source, capacity):
        self.source = source
        self.remaining = capacity

    def readline(self, size=-1):
        maximum = self.remaining + 1
        if size >= 0:
            maximum = min(maximum, size)
        data = self.source.readline(maximum)
        self.remaining -= len(data)
        if self.remaining < 0:
            raise BoundaryError("response-headers-oversize", "HTTP header block exceeds bound")
        return data

    def __getattr__(self, name):
        return getattr(self.source, name)


class _HeaderBoundedResponse(http.client.HTTPResponse):
    def __init__(self, *args, max_header_bytes, **kwargs):
        super().__init__(*args, **kwargs)
        self._header_capacity = max_header_bytes

    def begin(self):
        source = self.fp
        self.fp = _HeaderBudget(source, self._header_capacity)
        try:
            return super().begin()
        finally:
            if self.fp is not None:
                self.fp = source


class _HeaderBoundedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, capacity):
        super().__init__()
        self.capacity = capacity

    def https_open(self, request):
        def connect(host, **kwargs):
            connection = http.client.HTTPSConnection(host, **kwargs)
            connection.response_class = partial(_HeaderBoundedResponse,
                                                max_header_bytes=self.capacity)
            return connection
        return self.do_open(connect, request, context=self._context,
                            check_hostname=self._check_hostname)


class HttpConnection:
    """Bounded stdlib HTTP client: no redirects, no retries, capped bodies."""

    def __init__(self, *, token: str | None, timeout: float,
                 max_body_bytes: int, opener=None):
        self.token = token
        self.timeout = timeout
        self.max_body_bytes = max_body_bytes
        self._opener = opener

    def request(self, method: str, url: str, *, body: bytes | None = None,
                headers: dict | None = None, timeout: float | None = None,
                max_header_bytes: int | None = None,
                max_error_bytes: int | None = None,
                max_body_bytes: int | None = None):
        body_cap = self.max_body_bytes if max_body_bytes is None else min(self.max_body_bytes, max_body_bytes)
        if type(body_cap) is not int or body_cap <= 0:
            raise BoundaryError("invalid-response-cap", "positive finite response cap required")
        request_headers = {"Accept-Encoding": "identity"}
        if self.token:
            request_headers["Authorization"] = "Bearer " + self.token
        request_headers.update(headers or {})
        request = urllib.request.Request(url, data=body, method=method,
                                         headers=request_headers)
        def _check_headers(items):
            if max_header_bytes is None:
                return
            total = sum(len(str(name)) + len(str(value)) + 4 for name, value in items)
            if total > max_header_bytes:
                raise BoundaryError("response-headers-oversize",
                                    "response header bytes exceed bound")
        try:
            opener = self._opener or urllib.request.build_opener(
                _NoRedirect, _HeaderBoundedHTTPSHandler(max_header_bytes or 65536))
            with opener.open(request, timeout=timeout or self.timeout) as response:
                status = getattr(response, "status", None) or getattr(response, "code", 200)
                response_headers = list(response.getheaders())
                # Validate the declared header budget *before* allocating or
                # reading the body (B3).
                _check_headers(response_headers)
                payload = response.read(body_cap + 1)
                if len(payload) > body_cap:
                    raise BoundaryError("response-oversize", "downloaded body exceeds bound")
        except urllib.error.HTTPError as exc:  # includes non-2xx
            status = exc.code
            response_headers = list(exc.headers.items()) if exc.headers else []
            _check_headers(response_headers)
            error_limit = min(body_cap, max_error_bytes if max_error_bytes is not None else 65536)
            payload = exc.read(error_limit + 1)
            if len(payload) > error_limit:
                raise BoundaryError("response-error-oversize",
                                    "error body exceeds bound")
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise BoundaryError("provider-unavailable", type(exc).__name__) from exc
        return {"status": status, "headers": response_headers, "body": payload}

    @staticmethod
    def receive_bounded(source, *, max_header_bytes: int, max_body_bytes: int,
                        max_error_bytes: int, on_buffer, max_header_fields: int = 16):
        """Consume one raw HTTP wire source within caller-selected byte bounds.

        The parser reads only through the segmented ``source.read`` seam, emits
        the buffer it actually observed through ``on_buffer(kind, data)``, and
        refuses as soon as a selected dimension would exceed its bound. At most
        one probe byte beyond the selected cap is consumed, so an oversized
        header can never be fully buffered before refusal. The source is always
        closed, including on refusal.

        The same seam refuses the HTTP-profile faults the live ``request`` path
        refuses through urllib: redirects, a transfer or content encoding other
        than identity, a repeated ``Content-Length``, more header
        fields than ``max_header_fields`` and bytes beyond the declared length.
        An absent ``Content-Length`` reads to end of stream within the cap, and a
        non-2xx status other than a redirect is returned for the caller to
        classify, within the error cap.
        """
        caps = {"header": max_header_bytes, "body": max_body_bytes,
                "error": max_error_bytes}
        kind_code = {"header": "raw-headers-oversize",
                     "body": "raw-body-oversize",
                     "error": "raw-error-oversize"}

        def emit(kind, data):
            if data:
                on_buffer(kind, bytes(data))

        def read(count):
            chunk = source.read(count)
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise BoundaryError("raw-segment-invalid",
                                    "wire source returned a non-bytes segment")
            return chunk

        try:
            for name, cap in caps.items():
                if type(cap) is not int or cap <= 0:
                    raise BoundaryError("raw-cap-invalid",
                                        "positive finite %s cap required" % name)

            header = bytearray()
            terminator = -1
            while True:
                terminator = header.find(b"\r\n\r\n")
                if terminator >= 0:
                    break
                remaining = max_header_bytes + 1 - len(header)
                if remaining <= 0:
                    emit("header", header)
                    raise BoundaryError(kind_code["header"],
                                        "response headers exceed bound")
                # A returned segment may contain the terminator plus body
                # bytes. Keep the delimiter search read small enough that the
                # last read can overrun the selected body/error cap by at most
                # one probe byte. The terminator may complete after any number
                # of its four bytes were already buffered by earlier reads, so
                # completion consumes at least one byte of this read. A chunk
                # of ``min(body, error) + 2`` therefore carries at most
                # ``min(body, error) + 1`` body/error bytes, which is the
                # selected cap plus one probe whenever that minimum is the
                # selected cap. Short reads cannot increase the bound, and the
                # later body reads reuse the remaining selected allowance.
                probe = min(max_body_bytes, max_error_bytes) + 2
                chunk = read(min(remaining, probe))
                if not chunk:
                    emit("header", header)
                    raise BoundaryError("raw-truncated",
                                        "response headers incomplete")
                header.extend(chunk)

            header_end = terminator + 4
            if header_end > max_header_bytes:
                emit("header", header[:max_header_bytes + 1])
                raise BoundaryError(kind_code["header"],
                                    "response headers exceed bound")
            head = bytes(header[:header_end])
            carry = bytes(header[header_end:])
            emit("header", head)

            lines = head.split(b"\r\n")
            status_parts = lines[0].split()
            if len(status_parts) < 2:
                raise BoundaryError("raw-status-malformed",
                                    "response has no status code")
            try:
                status = int(status_parts[1])
            except ValueError as exc:
                raise BoundaryError("raw-status-malformed",
                                    "response status is not an integer") from exc

            if 300 <= status < 400:
                raise BoundaryError("raw-redirect", "redirects are refused")
            fields = [line for line in lines[1:] if line]
            if len(fields) > max_header_fields:
                raise BoundaryError("raw-header-fields", "too many response header fields")
            declared = None
            for line in fields:
                name, separator, value = line.partition(b":")
                if not separator:
                    raise BoundaryError("raw-header-malformed", "header field without a colon")
                lowered = name.strip().lower()
                if lowered == b"transfer-encoding":
                    raise BoundaryError("raw-encoding", "transfer encoding is refused")
                if lowered == b"content-encoding" and value.strip().lower() not in (b"", b"identity"):
                    raise BoundaryError("raw-encoding", "content encoding must be identity")
                if lowered != b"content-length":
                    continue
                if declared is not None:
                    raise BoundaryError("raw-length-malformed",
                                        "content-length is repeated")
                try:
                    declared = int(value.strip())
                except ValueError as exc:
                    raise BoundaryError("raw-length-malformed",
                                        "content-length is not a decimal integer") from exc
                if declared < 0:
                    raise BoundaryError("raw-length-malformed",
                                        "content-length is negative")
            kind = "error" if status >= 400 else "body"
            cap = caps[kind]
            if declared is not None and declared <= cap:
                payload = bytearray(carry[:declared])
            else:
                # Never retain more than the one probe byte beyond the bound,
                # even when the header probe also delivered body bytes.
                payload = bytearray(carry[:cap + 1])
            if len(payload) > cap:
                emit(kind, payload)
                raise BoundaryError(kind_code[kind],
                                    "response %s exceeds bound" % kind)

            if declared is not None and declared > cap:
                # Reach the selected limit with one probe byte, then refuse.
                target = cap + 1
                while len(payload) < target:
                    chunk = read(target - len(payload))
                    if not chunk:
                        break
                    payload.extend(chunk)
                emit(kind, payload)
                raise BoundaryError(kind_code[kind],
                                    "response %s exceeds bound" % kind)

            if declared is not None:
                while len(payload) < declared:
                    chunk = read(declared - len(payload))
                    if not chunk:
                        emit(kind, payload)
                        raise BoundaryError("raw-truncated",
                                            "response %s incomplete" % kind)
                    payload.extend(chunk)
                # Nothing may follow the declared length: one probe byte.
                if len(carry) > declared or read(1):
                    emit(kind, payload)
                    raise BoundaryError("raw-trailing-bytes",
                                        "bytes follow the declared content-length")
            else:
                while len(payload) <= cap:
                    chunk = read(cap + 1 - len(payload))
                    if not chunk:
                        break
                    payload.extend(chunk)
                if len(payload) > cap:
                    emit(kind, payload)
                    raise BoundaryError(kind_code[kind],
                                        "response %s exceeds bound" % kind)

            emit(kind, payload)
            return {"status": status, "headers": [line for line in lines[1:] if line],
                    "body": bytes(payload), "wire_bytes": source.offset}
        finally:
            source.close()

    @staticmethod
    def decode(reply):
        if reply["body"]:
            try:
                return json.loads(reply["body"].decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise BoundaryError("provider-malformed", "non-json provider reply") from exc
        return {}


class RawResponse:
    """A bounded raw single-file response exposing status/headers/iter_raw."""

    def __init__(self, status, headers, data: bytes):
        self.status_code = status
        self.status = status
        self.headers = headers
        self._data = data
        self.closed = False

    def iter_raw(self, max_chunk_bytes: int):
        for start in range(0, len(self._data), max_chunk_bytes):
            yield self._data[start:start + max_chunk_bytes]

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class DaytonaBoundary:
    """Maps the primitive seam to documented Daytona control/toolbox routes."""

    # Explicit internal capability: this real remote boundary never owns local
    # controller duties (host supervision, candidate writer exclusion, durable
    # retention). The controller performs those locally and must not delegate
    # them to this adapter. Injected offline boundary doubles do not carry this
    # capability and may still supply the observation seam as a veto/diagnostic.
    local_controller_duties = True

    def __init__(self, *, control_endpoint: str, toolbox_endpoint: str,
                 token: str | None, request, connection: HttpConnection | None = None,
                 clock=None, sleep=None):
        # The clock and sleep are injectable so the post-delete settle is testable
        # without real waiting; production uses the monotonic clock and time.sleep.
        self._clock = clock or time.monotonic
        self._sleep = sleep or time.sleep
        self.control_endpoint = control_endpoint.rstrip("/")
        self.toolbox_endpoint = toolbox_endpoint.rstrip("/")
        self.request = request
        self.http = connection or HttpConnection(
            token=token, timeout=30.0,
            max_body_bytes=int(request.get("limits", {}).get("stream_bytes", 65536)))
        self._start = 0.0
        runtime = request.get("runtime") or {}
        # Ownership learned during launch is adapter state, not a mutation of
        # the admitted, hash-bound request shared with the controller.
        self.native_lock = json.loads(json.dumps(runtime.get("native_lock") or {}))
        self.timeout = float((runtime.get("timeouts") or {}).get("call_seconds", 30.0))
        self._sessions: dict = {}
        self._commands: dict = {}
        self._deleted_at: dict = {}
        self._wire_transport = None
        self._injected_http = connection is not None

    @classmethod
    def from_request(cls, request):
        _identity_request(request)
        runtime = request.get("runtime") or {}
        control = runtime.get("control_endpoint")
        toolbox = runtime.get("toolbox_endpoint")
        if not control or not toolbox:
            raise UnresolvedRuntimeError(UNRESOLVED_NATIVE,
                                         "control/toolbox endpoints unresolved")
        token = (request.get("provider_secret") or {}).get("runtime_token")
        return cls(control_endpoint=control, toolbox_endpoint=toolbox,
                   token=token, request=request)

    def bind_wire_transport(self, exchange):
        """Bind actual HTTP exchanges to the attempt's durable budget owner."""
        self._wire_transport = exchange

    def _http_request(self, method, url, **kwargs):
        if self._wire_transport is not None:
            return self._wire_transport(self.http.request, method, url, **kwargs)
        if not self._injected_http:
            raise BoundaryError("wire-accounting-unbound", "actual HTTP budget owner required")
        return self.http.request(method, url, **kwargs)

    # -- primitive seam ---------------------------------------------------- #
    def monotonic(self):
        return self._clock()

    def provider_request(self, method, path, *, json=None, body=None, timeout):
        if path.startswith("/sandbox"):
            url = self.control_endpoint + path
            payload = provider_create_body(json) if (method == "POST" and path == "/sandbox") else json
            if method == "GET":
                # The provider deletes asynchronously (``destroying`` for a few seconds).
                # The cleanup observation is a single, separately budgeted request, so the
                # boundary waits out the remaining settle window before it instead of
                # spending extra requests on a poll.
                deleted = self._deleted_at.get(path.rstrip("/").rsplit("/", 1)[-1])
                if deleted is not None:
                    self._sleep(max(0.0, min(DELETE_SETTLE_SECONDS,
                                             DELETE_SETTLE_SECONDS - (self.monotonic() - deleted))))
            reply = self._http_request(method, url, body=json_body(payload),
                                      headers={"Content-Type": "application/json"},
                                      timeout=timeout)
            status = reply.get("status") if isinstance(reply, dict) else None
            if method == "DELETE":
                self._deleted_at[path.rstrip("/").rsplit("/", 1)[-1]] = self.monotonic()
            if method == "GET" and status == 404:
                # An owned absence is an ordinary observation, not a boundary
                # error: normalize the documented 404 to the owned identity so
                # cleanup/reconciliation can observe it (B9).
                owned = path.rstrip("/").rsplit("/", 1)[-1]
                return {"status": 404, "id": owned, "absent": True,
                        "source": "control-plane"}
            _require_2xx(reply)
            decoded = HttpConnection.decode(reply)
            if method == "POST" and path == "/sandbox" and isinstance(decoded, dict):
                # Record what this create actually enforces, which is not always what
                # the request asked for (see ``effective_controls``).
                decoded["effective_controls"] = effective_controls(json)
            return decoded
        if method == "GET" and "/files?" in path and path.startswith("/toolbox/"):
            return self._list_directory(path, timeout)
        if "/process/execute-session" in path:
            role = (json or {}).get("role")
            sandbox = self._sandbox_of(path)
            # Thread the caller's (already lifetime-clamped) timeout into every
            # primitive this route issues so a bounded native start/helper cannot
            # silently use the fixed default (C3).
            if role == "native":
                return self._start_native_session(sandbox, timeout)
            # Inspection/verifier helpers are ordinary trusted one-shot
            # commands on the resolved toolbox process route. They are refused
            # only when the maintained helper entrypoint has not been pinned.
            return self._run_helper(sandbox, role, json or {}, timeout)
        if "/files/upload-v2" in path:
            sandbox, query = self._toolbox_parts(path)
            url = "%s/toolbox/%s/files/upload-v2?%s" % (self.toolbox_endpoint, sandbox, query)
            reply = self._http_request(method, url, body=_multipart(body or b""),
                                      headers={"Content-Type": "multipart/form-data; boundary=%s"
                                               % _BOUNDARY}, timeout=timeout)
            _require_2xx(reply)
            return HttpConnection.decode(reply)
        raise BoundaryError("provider-route-unknown", "no mapping for " + path)

    def _list_directory(self, path, timeout):
        """One directory listing of an owned sandbox, normalized to ``entries``.

        The controller derives the model's patch from the final workspace tree, so
        it must enumerate it without running anything inside the sandbox. Each
        entry carries only name, kind and size; a link or special file is flagged so
        the caller can refuse it instead of following it.
        """
        sandbox, query = self._toolbox_parts(path)
        url = "%s/toolbox/%s/files?%s" % (self.toolbox_endpoint, sandbox, query)
        reply = self._http_request("GET", url, timeout=timeout)
        _require_2xx(reply)
        decoded = HttpConnection.decode(reply)
        rows = decoded if isinstance(decoded, list) else (decoded or {}).get("entries")
        if not isinstance(rows, list):
            raise BoundaryError("provider-malformed", "directory listing is not a list")
        entries = []
        for row in rows:
            name = row.get("name") if isinstance(row, dict) else None
            if not isinstance(name, str) or not name or "/" in name or name in (".", ".."):
                raise BoundaryError("provider-malformed", "directory entry name invalid")
            size = row.get("size")
            mode = row.get("mode") if isinstance(row.get("mode"), str) else ""
            entries.append({"name": name, "is_dir": row.get("isDir") is True,
                            "size": size if type(size) is int and size >= 0 else None,
                            # Go's FileMode string: 'L' symlink, 'D' device, 'p' pipe, 'S' socket.
                            "special": bool(mode[:1] in ("L", "D", "p", "S", "c", "b", "l"))})
        return {"status": 200, "entries": entries}

    def recovery_request(self, method, path, *, timeout, max_response_bytes):
        """One separately reserved recovery GET/DELETE; no native replay or retries.

        RecoveryTransport owns the durable allowance. Bypass the old attempt's
        wire callback so this distinct reservation never replenishes or spends it.
        """
        if (method not in ("GET", "DELETE") or not isinstance(path, str)
                or re.fullmatch(r"/sandbox/[A-Za-z0-9_-]+", path) is None
                or type(max_response_bytes) is not int or max_response_bytes <= 0
                or type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0):
            raise BoundaryError("recovery-route-invalid", "bounded owned control request required")
        limits = self.request.get("limits") or {}
        return self.http.request(method, self.control_endpoint + path, timeout=timeout,
                                 max_body_bytes=max_response_bytes,
                                 max_header_bytes=int(limits.get("header_bytes", 65536)),
                                 max_error_bytes=min(max_response_bytes, int(limits.get("error_body_bytes", 65536))))

    def open_raw(self, resource_id, source_path, *, timeout, max_header_bytes, max_error_bytes):
        query = urllib.parse.urlencode({"path": source_path})
        url = "%s/toolbox/%s/files/download?%s" % (self.toolbox_endpoint, resource_id, query)
        reply = self._http_request("GET", url, timeout=timeout,
                                  max_header_bytes=max_header_bytes,
                                  max_error_bytes=max_error_bytes)
        data = reply["body"]
        headers = reply["headers"]
        # Bound the response header bytes (not the header count) before the
        # consumer inspects the head (R10/B3).
        total_header_bytes = sum(len(str(name)) + len(str(value)) + 4 for name, value in headers)
        if total_header_bytes > max_header_bytes:
            raise BoundaryError("raw-headers-oversize", "response header bytes exceed bound")
        return RawResponse(reply["status"], headers, data)

    # -- toolbox JSON helper ---------------------------------------------- #
    @staticmethod
    def _sandbox_of(path):
        base = path.split("?", 1)[0]
        parts = base.split("/")
        # "/toolbox/{id}/process/execute-session"
        return parts[2] if len(parts) > 2 else ""

    def _toolbox_json(self, method, sandbox, path, body, *, timeout=None):
        url = "%s/toolbox/%s%s" % (self.toolbox_endpoint, sandbox, path)
        reply = self._http_request(method, url, body=json_body(body),
                                  headers={"Content-Type": "application/json"},
                                  timeout=timeout or self.timeout)
        _require_2xx(reply)
        return HttpConnection.decode(reply)

    def _start_native_session(self, sandbox, timeout):
        # The native process channel must launch the controller-frame *bridge*,
        # which in turn starts the pinned OpenCode server. Launching the raw
        # server command would bypass the framing/identity contract, so an
        # unresolved bridge command fails closed rather than approximating it
        # (C2).
        command = self._bridge_command()
        # Bind the workload sandbox for later discovery/supervision observations
        # on this owned identity (B1).
        self.native_lock["sandbox"] = sandbox
        session_id = self.native_lock.get("session_id") or ("ce29-" + secrets.token_hex(8))
        # One native-start allowance covers both sequential calls: the second
        # call receives only the remaining deadline, never a fresh full one
        # (C3).
        deadline = self.monotonic() + float(timeout)
        first = self._remaining_timeout(deadline)
        self._toolbox_json("POST", sandbox, "/process/session",
                           {"sessionId": session_id}, timeout=first)
        second = self._remaining_timeout(deadline)
        reply = self._toolbox_json("POST", sandbox,
                                   "/process/session/%s/exec" % session_id,
                                   {"command": command, "runAsync": True,
                                    "suppressInputEcho": True}, timeout=second)
        command_id = reply.get("cmdId") or reply.get("command_id") or reply.get("id")
        if not command_id:
            raise BoundaryError("native-start-ambiguous", "session exec returned no command id")
        self._sessions[sandbox] = session_id
        self._commands[command_id] = {"sandbox": sandbox, "session_id": session_id,
                                      "stream": b"", "log_offset": 0, "frames": []}
        return {"status": 202, "command_id": command_id, "session_id": session_id}

    def _bridge_command(self):
        """Resolve the maintained bridge launch as a shell-safe command string.

        The runtime recipe supplies either a resolved ``bridge.command`` (the
        controller-frame bridge) or ``bridge_command``; the retained process
        route takes a shell command string, so an argv spelling is joined with
        shell quoting to preserve argument boundaries (C2).
        """
        bridge = self.native_lock.get("bridge") or {}
        command = self.native_lock.get("bridge_command") or bridge.get("command")
        if not command:
            raise UnresolvedRuntimeError(UNRESOLVED_NATIVE,
                                         "native bridge command unresolved")
        if isinstance(command, (list, tuple)):
            return shlex.join(str(part) for part in command)
        return str(command)

    def _remaining_timeout(self, deadline):
        remaining = deadline - self.monotonic()
        if remaining <= 0:
            raise TimeoutError("native start allowance exhausted")
        return remaining

    def _run_helper(self, sandbox, role, payload, timeout):
        """Run one trusted inspection/verifier helper on the resolved route.

        The retained ``/process/execute`` route accepts the shell command plus
        environment/timeout and supplies the command itself as the process
        stdin; it has no separate ``stdin`` field. The request object therefore
        travels as bounded environment, and the real ``{exitCode, result}``
        reply is normalized to the ``{status, stdout}`` shape the consumer
        expects. An unpinned helper entrypoint fails closed (C2).
        """
        helper = (self.native_lock.get("helper_commands") or {}).get(role)
        if not helper:
            raise UnresolvedRuntimeError(UNRESOLVED_NATIVE,
                                         "helper route unresolved: " + str(role))
        if isinstance(helper, list):
            helper = shlex.join(str(part) for part in helper)
        # The retained route's timer is whole seconds and is enforced only when
        # it is positive; a subsecond allowance cannot be represented and must
        # fail closed rather than degrade to a zero (no) remote timer (C2/C3).
        if float(timeout) < 1.0:
            raise BoundaryError("helper-timeout-unrepresentable",
                                "helper deadline below the one-second route resolution")
        # Unwrap the precise leaf request the boundary received: the workflow
        # sends a role envelope whose request is the whole descriptor
        # (``inspection_request``/``pack_request``), while the trusted helper
        # consumes only that leaf request. Passing the wrapper directly would
        # make the helper inspect an empty inventory (C2).
        leaf = payload
        if isinstance(payload, dict):
            if role == "inspection":
                leaf = payload.get("inspection_request", payload)
            elif role == "verifier":
                leaf = payload.get("pack_request", payload)
        url = "%s/toolbox/%s/process/execute" % (self.toolbox_endpoint, sandbox)
        request_json = json.dumps({"role": role, "request": leaf}, sort_keys=True)
        command = helper
        if role == "verifier":
            # The one probe and the grading helper run in the same network
            # namespace. The probe writes its observation to a file in the
            # sandbox; the helper echoes it into the reply, so a missing or
            # reachable namespace is visible in the envelope and unqualified.
            script = ("python3 -c %s > %s; %s=\"$(cat %s)\" %s"
                      % (shlex.quote(VERIFIER_NETNS_PROBE), VERIFIER_NETNS_PATH,
                         VERIFIER_NETNS_ENV, VERIFIER_NETNS_PATH, helper))
            command = VERIFIER_NETNS_COMMAND + " sh -c " + shlex.quote(script)
        reply = self._http_request(
            "POST", url,
            body=json_body({"command": command, "envs": {"CE29_HELPER_REQUEST": request_json},
                            "timeout": int(math.ceil(timeout))}),
            headers={"Content-Type": "application/json"}, timeout=timeout)
        _require_2xx(reply)
        value = HttpConnection.decode(reply)
        return _normalize_helper_reply(value)

    def native_write(self, command_id, data, *, timeout):
        info = self._commands.get(command_id)
        if info is None:
            raise BoundaryError("native-unknown-command", "no owned command identity")
        path = "/process/session/%s/command/%s/input" % (info["session_id"], command_id)
        # The framed bytes are ASCII; carry them as a latin-1 string so the
        # daemon writes identical bytes into the bridge's stdin.
        payload = {"data": data.decode("latin-1")}
        self._toolbox_json("POST", info["sandbox"], path, payload, timeout=timeout)
        return len(data)

    def _poll_logs(self, info, command_id, timeout):
        path = "/process/session/%s/command/%s/logs?follow=false" % (
            info["session_id"], command_id)
        url = "%s/toolbox/%s%s" % (self.toolbox_endpoint, info["sandbox"], path)
        reply = self._http_request("GET", url, headers={"Accept-Encoding": "identity"},
                                  timeout=timeout)
        _require_2xx(reply)
        body = reply["body"]
        if not isinstance(body, bytes):
            body = str(body).encode("latin-1", errors="replace")
        body = _demux_logs(body)
        # The non-follow endpoint returns the whole command log; only bytes
        # beyond the consumed cursor are new, so an earlier frame is not
        # returned again (B2).
        offset = int(info.get("log_offset", 0))
        if len(body) <= offset:
            return b""
        info["log_offset"] = len(body)
        return body[offset:]

    def native_read(self, command_id, *, max_bytes, timeout):
        info = self._commands.get(command_id)
        if info is None:
            raise BoundaryError("native-unknown-command", "no owned command identity")
        deadline = self.monotonic() + float(timeout)
        while not info["frames"]:
            if self.monotonic() > deadline:
                raise TimeoutError("native log follow timed out")
            # Each poll must use only the *remaining* deadline, never the
            # original allowance, or a bounded read can run past the whole-read
            # bound through repeated full-length polls (C3).
            remaining = deadline - self.monotonic()
            if remaining <= 0:
                raise TimeoutError("native log follow timed out")
            chunk = self._poll_logs(info, command_id, remaining)
            info["stream"] += chunk
            try:
                frames, info["stream"] = decode_frames(info["stream"])
            except FrameError as exc:
                raise BoundaryError("native-frame-malformed", str(exc)) from exc
            info["frames"].extend(frames)
            if not info["frames"]:
                time.sleep(min(0.05, max(deadline - self.monotonic(), 0.0)))
        frame = info["frames"].pop(0)
        encoded = encode_frame(frame)
        if len(encoded) > max_bytes:
            raise BoundaryError("native-frame-oversize", "frame exceeds requested bound")
        return encoded

    def observe(self, kind, context, timeout=None):
        lock = self.native_lock
        effective = float(timeout) if timeout is not None else self.timeout
        if kind == "native-discovery":
            if (lock.get("helper_commands") or {}).get(kind):
                sandbox = lock.get("sandbox")
                if not sandbox:
                    raise BoundaryError("native-discovery-unbound", "no owned workload for discovery")
                reply = self._run_helper(sandbox, kind, context, effective)
                if type(reply.get("exitCode")) is not int or reply["exitCode"] != 0:
                    raise BoundaryError("native-discovery-incomplete",
                                        "capture helper did not exit zero" + _error_excerpt(
                                            {"body": reply.get("stdout") or ""}, limit=400))
                try:
                    return json.loads(reply.get("stdout") or "")
                except (TypeError, ValueError) as exc:
                    raise BoundaryError("native-discovery-malformed", "capture helper output not JSON") from exc
            command = lock.get("discovery_command")
            if not command:
                raise UnresolvedRuntimeError(UNRESOLVED_NATIVE,
                                             "native discovery command unresolved")
            sandbox = lock.get("sandbox")
            if not sandbox:
                raise BoundaryError("native-discovery-unbound", "no workload sandbox for discovery")
            reply = self._toolbox_json("POST", sandbox, "/process/execute",
                                       {"command": command}, timeout=effective)
            value = reply.get("result") or reply.get("stdout") or "{}"
            try:
                return json.loads(value)
            except (TypeError, ValueError) as exc:
                raise BoundaryError("native-discovery-malformed", "discovery output not json") from exc
        if kind in ("writer-exclusion", "retention", "supervision", "harness-identity"):
            # These required observations are trusted helper checks on the owned
            # sandbox. An unpinned helper fails closed rather than being
            # reported as an unobserved success (B1). The caller's bounded
            # timeout must be threaded through so the route cannot block
            # unbounded (C2/C3).
            sandbox = lock.get("sandbox")
            if kind == "harness-identity" and not sandbox and isinstance(context, dict):
                # The identity is observed as soon as the workload sandbox is
                # owned, before a native session binds the lock to it.
                candidate = context.get("sandbox")
                if isinstance(candidate, str) and candidate:
                    sandbox = candidate
            if not sandbox:
                raise UnresolvedRuntimeError(UNRESOLVED_NATIVE,
                                             kind + " observation unbound")
            reply = self._run_helper(sandbox, kind, context, effective)
            # The trusted helper returns its observation as a JSON result; expose
            # the parsed object so callers consume the observation itself rather
            # than the raw normalized transport envelope (C2).
            raw = reply.get("stdout") if isinstance(reply, dict) else None
            if isinstance(raw, str):
                try:
                    return json.loads(raw)
                except (TypeError, ValueError):
                    pass
            return reply
        raise UnresolvedRuntimeError(UNRESOLVED_NATIVE,
                                     "observation route unresolved: " + kind)

    def barrier(self, name, context):
        return None

    def resolve(self, host, port):
        raise UnresolvedRuntimeError(UNRESOLVED_NATIVE, "resolution route unresolved")

    @staticmethod
    def _toolbox_parts(path):
        query = ""
        base = path
        if "?" in path:
            base, query = path.split("?", 1)
        parts = base.split("/")
        # "/toolbox/{id}/files/upload-v2"
        sandbox = parts[2] if len(parts) > 2 else ""
        return sandbox, query


def json_body(value):
    if value is None:
        return None
    return json.dumps(value, sort_keys=True).encode()


def effective_controls(payload):
    """Truthful record of the controls a sandbox create enforces.

    A request can name an egress allow-list and per-role resources, but the live
    API refuses ``domainAllowList`` below Daytona Tier 3 and refuses cpu/memory/disk
    when a snapshot is given (both HTTP 400). The create body therefore omits them,
    which would leave the record saying ``egress_hosts: [...]`` for an open sandbox.
    This states what is enforced: an allowed-host request is open, and the
    provider's deny-all control stops name resolution only. The R-10 probe
    (evidence/verifier-network-probe-01) reached opencode.ai, github.com, npm and
    PyPI over TLS at literal IPs from a ``networkBlockAll`` sandbox, so a deny-all
    allocation is recorded ``dns-only`` and is never containment. Verifier
    containment comes only from the observed in-namespace ``network_isolation``.
    Resources come from the snapshot and are confirmed only by the provider's own
    observation of the created sandbox.
    """
    payload = payload if isinstance(payload, dict) else {}
    requested = [h for h in (payload.get("egress_hosts") or []) if isinstance(h, str)]
    if payload.get("network") == "deny-all":
        egress = {"effective": "dns-only", "enforced_by": "provider-network-block-all",
                  "requested_hosts": requested,
                  "reason": "the provider block-all control stops name resolution only; "
                            "literal-IP egress remained reachable in "
                            "evidence/verifier-network-probe-01, so this is not containment"}
    else:
        egress = {"effective": "open", "enforced_by": "none", "requested_hosts": requested,
                  "reason": "domainAllowList is not sent; the provider accepts it only on Tier 3"}
    return {"egress": egress,
            "resources": {"enforced_by": "snapshot", "confirmed_by": "provider-observation"}}


def provider_create_body(payload):
    """Translate the internal allocation descriptor to the documented create schema (B1).

    The pinned control-plane create schema takes a snapshot/image reference,
    cpu/memory/disk resources, the admitted region (``target``), environment,
    network settings, labels, a TTL and (for API-key auth) a managed-secret
    reference populated into an env var; the internal role/resource/auth object
    is not itself that schema. A control the
    schema cannot represent exactly (a non-whole-GiB resource, a missing TTL, or
    an auth reference with no bound env var) fails closed rather than being
    rounded, omitted, or silently dropped (C2).
    """
    if not isinstance(payload, dict):
        return payload
    resources = payload.get("resources") or {}
    labels = {"role": payload.get("role")} if payload.get("role") else {}
    # The live API refuses cpu/memory/disk (400) when a snapshot is given, and
    # refuses domainAllowList on Tier 1/2 organizations (400). Both are omitted;
    # the admitted resources are still validated here and are bound by the snapshot.
    _gigabytes(resources.get("memory_bytes"), "memory_bytes")
    _gigabytes(resources.get("disk_bytes"), "disk_bytes")
    ttl_minutes = payload.get("ttl_minutes")
    if not isinstance(ttl_minutes, (int, float)) or float(ttl_minutes) <= 0:
        raise BoundaryError("allocation-ttl-unset",
                            "allocation requires an admitted positive ttl_minutes")
    auth = payload.get("auth")
    secrets = None
    if auth is not None:
        if not isinstance(auth, dict):
            raise BoundaryError("allocation-auth-malformed", "auth must be an object")
        env_var = auth.get("env_var")
        reference = auth.get("reference")
        if not (isinstance(env_var, str) and env_var
                and isinstance(reference, str) and reference):
            raise BoundaryError("allocation-auth-unresolved",
                                "auth reference has no bound env var")
        secrets = [{env_var: reference}]
    body = {
        "snapshot": payload.get("snapshot_id"),
        "env": payload.get("environment") or {},
        "labels": labels,
        "networkBlockAll": payload.get("network") == "deny-all",
        "ttlMinutes": int(ttl_minutes),
    }
    # The admitted region must reach the raw create call; otherwise placement
    # silently falls back to the organization default. An absent or unresolved
    # region is not replaced by an invented default target.
    region = payload.get("region")
    if isinstance(region, str) and region and not region.startswith("unresolved"):
        body["target"] = region
    if secrets is not None:
        body["secrets"] = secrets
    return body


def _gigabytes(value, field="resource"):
    """Convert a byte budget to the whole-GB field the create schema takes.

    A byte budget that is not a positive whole number of GiB cannot be
    represented without exceeding the admitted cap or inventing a value, so it
    fails closed (C2).
    """
    if value is None:
        return None
    if not isinstance(value, (int, float)) or value <= 0:
        raise BoundaryError("allocation-unrepresentable", "invalid " + field)
    if value % (1024 ** 3) != 0:
        raise BoundaryError("allocation-unrepresentable",
                            field + " is not a whole number of GiB")
    return int(value // (1024 ** 3))


def _normalize_helper_reply(value):
    """Normalize the retained helper ``{exitCode, result}`` reply (C2).

    The toolbox ``/process/execute`` route reports a process exit code and a
    result payload; the consumer validates a transport ``status`` and reads
    ``stdout``. Map the documented reply onto that shape without inventing an
    exit code: a missing exit code is an unsuccessful helper call.
    """
    if not isinstance(value, dict):
        return value
    normalized = dict(value)
    exit_code = value.get("exitCode", value.get("exit_code"))
    if "stdout" not in normalized and isinstance(value.get("result"), str):
        normalized["stdout"] = value["result"]
    if "status" not in normalized:
        normalized["status"] = 200 if exit_code == 0 else 502
    return normalized


def _demux_logs(body: bytes) -> bytes:
    """Normalize the documented toolbox log response to raw log bytes (B2).

    The inspected handler returns ``{output, stdout, stderr}``; ``output`` is the
    combined log, so a JSON-document reply is unwrapped to that field while a
    plain-text reply is returned unchanged.
    """
    stripped = body.lstrip()
    if not stripped.startswith(b"{"):
        return body
    try:
        value = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return body
    if isinstance(value, dict) and "output" in value:
        output = value.get("output")
        if isinstance(output, str):
            return output.encode("utf-8")
    return body


_BOUNDARY = "----context-eval-boundary"


def _multipart(data: bytes) -> bytes:
    head = ("--%s\r\nContent-Disposition: form-data; name=\"file\"; "
            "filename=\"blob\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            % _BOUNDARY).encode()
    tail = ("\r\n--%s--\r\n" % _BOUNDARY).encode()
    return head + data + tail

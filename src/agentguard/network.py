"""Bounded mutual-TLS transport for mediated workloads and detector workers."""

from __future__ import annotations

import logging
import socket
import ssl
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib import error, parse, request

from .detection import NoRedirect, RemoteScores, Scores
from .domain import Conflict, Forbidden, Invalid, Unavailable, canonical, parse_json, probability
from .mediator import Mediator
from .policy import boolean, bounded_int, object_fields

LOG = logging.getLogger("agentguard.network")


def server_tls(ca: str | Path, cert: str | Path, key: str | Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca))
    context.load_cert_chain(str(cert), str(key))
    return context


def client_tls(ca: str | Path, cert: str | Path, key: str | Path) -> ssl.SSLContext:
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(ca))
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(str(cert), str(key))
    return context


def peer_identity(connection: ssl.SSLSocket) -> str:
    certificate = connection.getpeercert()
    identities = [value for kind, value in certificate.get("subjectAltName", ()) if kind == "URI"]
    if len(identities) != 1:
        raise Forbidden("one certificate URI identity is required")
    return identities[0]


class TlsServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128

    def __init__(self, bind, context, handler, *, workers: int, timeout: float, max_body: int):
        self.context, self.timeout, self.max_body = context, timeout, max_body
        self.slots = threading.BoundedSemaphore(workers)
        super().__init__(bind, handler)

    def process_request(self, request_socket, address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request_socket)
            return
        try:
            super().process_request(request_socket, address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request_socket, address):
        connection = None
        try:
            request_socket.settimeout(self.timeout)
            connection = self.context.wrap_socket(request_socket, server_side=True)
            self.finish_request(connection, address)
        except (ssl.SSLError, TimeoutError, ConnectionError):
            return
        except Exception:
            LOG.exception("server request handler failed")
        finally:
            self.shutdown_request(connection or request_socket)
            self.slots.release()


class JsonHandler(BaseHTTPRequestHandler):
    server_version = "AgentGuard"
    sys_version = ""

    def log_message(self, format, *args):
        return

    def do_POST(self):
        try:
            actor = peer_identity(self.connection)
            data = self._read()
            result = self.dispatch(actor, self.path, data)
            self._respond(HTTPStatus.OK, result)
        except Invalid as exc:
            self._respond(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Forbidden as exc:
            self._respond(HTTPStatus.FORBIDDEN, {"error": str(exc)})
        except Conflict as exc:
            self._respond(HTTPStatus.CONFLICT, {"error": str(exc)})
        except Unavailable as exc:
            self._respond(HTTPStatus.SERVICE_UNAVAILABLE, {"error": str(exc)})
        except (TimeoutError, ConnectionError):
            return
        except Exception:
            LOG.exception("trusted plane operation failed")
            self._respond(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": "trusted plane operation failed"})

    def _read(self):
        if self.headers.get("Transfer-Encoding") is not None:
            raise Invalid("transfer encoding is unsupported")
        lengths = self.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal()
                or len(lengths[0]) > 10):
            raise Invalid("a single Content-Length is required")
        size = int(lengths[0])
        if not 0 < size <= self.server.max_body:
            raise Invalid("request body exceeds limit or is empty")
        if self.headers.get_content_type() != "application/json":
            raise Invalid("Content-Type must be application/json")
        raw = self.rfile.read(size)
        if len(raw) != size:
            raise Invalid("truncated request body")
        return parse_json(raw)

    def _respond(self, status, result):
        encoded = canonical(result)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(encoded)


def gateway_server(mediator: Mediator, bind, context, *, workers: int = 64, timeout: float = 30):
    identities = mediator.policy.identities

    class GatewayHandler(JsonHandler):
        def dispatch(self, identity: str, route: str, data):
            actor = identities.get(identity)
            if actor is None:
                raise Forbidden("certificate identity is absent from policy")
            if route == "/v1/flows/open":
                fields = object_fields(data, {"request"}, set(), "open flow")
                return mediator.open_flow(actor, fields["request"])
            if route == "/v1/flows/close":
                fields = object_fields(data, {"flow"}, set(), "close flow")
                return mediator.close_flow(actor, fields["flow"])
            if route == "/v1/messages/send":
                fields = object_fields(data, {"flow", "edge", "request", "body"}, set(), "send message")
                return mediator.emit(actor, fields["flow"], fields["edge"], fields["request"], fields["body"])
            if route == "/v1/memory/reply":
                fields = object_fields(data, {"message", "edge", "request"}, set(), "memory reply")
                return mediator.memory_reply(actor, fields["message"], fields["edge"], fields["request"])
            if route in ("/v1/messages/inbox", "/v1/reviews/list"):
                fields = object_fields(data, set(), {"limit"}, "list messages")
                limit = bounded_int(fields.get("limit", 32), "list limit", 1, 128)
                items = mediator.inbox(actor, limit) if route.endswith("inbox") else mediator.list_reviews(actor, limit)
                return {"items": items}
            if route in ("/v1/messages/receive", "/v1/reviews/inspect"):
                fields = object_fields(data, {"message"}, set(), "receive message")
                if route.endswith("receive"):
                    return mediator.receive(actor, fields["message"])
                return mediator.inspect_review(actor, fields["message"])
            if route == "/v1/reviews/decide":
                fields = object_fields(data, {"message", "body_hash", "approve"}, set(), "submit review")
                return mediator.review(actor, fields["message"], fields["body_hash"],
                                       boolean(fields["approve"], "review approval"))
            if route == "/v1/flows/replay":
                fields = object_fields(data, {"checkpoint", "request"}, set(), "replay checkpoint")
                return mediator.replay(actor, fields["checkpoint"], fields["request"])
            if route == "/v1/nodes/thaw":
                fields = object_fields(data, {"node"}, set(), "thaw workload")
                return mediator.thaw(actor, fields["node"])
            if route == "/v1/health":
                object_fields(data, set(), set(), "health check")
                return {"status": "ready",
                        "inspection": "remote" if isinstance(mediator.detector.scores, RemoteScores) else "in-process"}
            raise Invalid("unknown gateway endpoint")

    return TlsServer(bind, context, GatewayHandler, workers=workers, timeout=timeout,
                     max_body=mediator.policy.max_message_bytes + 4096)


def detector_server(scores: Scores, bind, context, identity: str, *, workers=8, timeout=20,
                    max_chars=65536, backend="fixture"):
    class DetectorHandler(JsonHandler):
        def dispatch(self, actor, route, data):
            if actor != identity:
                raise Forbidden("certificate identity is not the detector client")
            if route == "/ready":
                object_fields(data, set(), set(), "detector readiness")
                return {"backend": backend, "status": "ready"}
            if route != "/score":
                raise Invalid("unknown detector endpoint")
            body = object_fields(data, {"stage", "text"}, set(), "detector request")
            stage, text = body["stage"], body["text"]
            if stage not in ("fast", "judge") or not isinstance(text, str) or len(text) > max_chars:
                raise Invalid("invalid detector stage or input length")
            return {"score": probability(scores.score(stage, text), "detector model score")}

    return TlsServer(bind, context, DetectorHandler, workers=workers, timeout=timeout,
                     max_body=max_chars * 12 + 1024)


class GatewayClient:
    """Thin workload SDK. Transport identity comes from the certificate."""

    def __init__(self, endpoint: str, tls: ssl.SSLContext, timeout: float = 30):
        parts = parse.urlsplit(endpoint)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment or parts.path not in {"", "/"}):
            raise Invalid("gateway client requires an HTTPS origin")
        self.endpoint, self.timeout = endpoint.rstrip("/"), timeout
        self.opener = request.build_opener(
            request.ProxyHandler({}), NoRedirect(), request.HTTPSHandler(context=tls),
        )

    def call(self, route: str, payload: dict):
        if not route.startswith("/v1/") or "?" in route or "#" in route:
            raise Invalid("invalid client route")
        query = request.Request(self.endpoint + route, canonical(payload),
                                {"Content-Type": "application/json"}, method="POST")
        try:
            with self.opener.open(query, timeout=self.timeout) as response:
                return parse_json(response.read(2_000_000))
        except error.HTTPError as exc:
            try:
                details = parse_json(exc.read(4096))
            finally:
                exc.close()
            failure = {400: Invalid, 403: Forbidden, 409: Conflict}.get(exc.code, Unavailable)
            raise failure(details.get("error", "gateway request failed")) from exc
        except (OSError, socket.timeout) as exc:
            raise Unavailable("gateway connection failed") from exc

    def open(self, request_id: str) -> str:
        return self.call("/v1/flows/open", {"request": request_id})["flow"]

    def send(self, flow: str, edge: str, request_id: str, body: dict):
        return self.call("/v1/messages/send", {"flow": flow, "edge": edge, "request": request_id, "body": body})

    def receive(self, message: str):
        return self.call("/v1/messages/receive", {"message": message})

    def memory_reply(self, message: str, edge: str, request_id: str):
        return self.call("/v1/memory/reply", {"message": message, "edge": edge, "request": request_id})

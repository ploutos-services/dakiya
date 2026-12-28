"""ONE TRACE ID ON EVERY REQUEST: in its answer, and on every line it logs.

    trace.install(app)            once, after the web server has set up its logging
    trace.headers()               {'traceparent': ...} for a call to one of our own services
    trace.environ()               {'TRACEPARENT': ...} for a child process
    trace.thread(target=...)      a thread that keeps the request's ID

A request that brings a valid W3C `traceparent` keeps its trace ID; any other gets a new one. The answer
carries it in X-Request-ID. A log line carries it with the region, the host, the process and the thread,
so one search on the ID shows who served it. Those four go to the log and nowhere else: never put them
in an answer.

Region and host come from OpenTelemetry's own setting,
OTEL_RESOURCE_ATTRIBUTES=cloud.region=<region>,host.name=<host>. Without it the host is what the machine
calls itself and the region is `-`. There is no exporter: nothing is sent anywhere.

This file exists in two services and a test holds the copies equal: change both.
"""
from __future__ import annotations

import contextvars
import logging
import socket
import threading
from collections.abc import Callable
from typing import Any

from opentelemetry import context as otel_context
from opentelemetry import trace as otel_trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator

HEADER = 'X-Request-ID'

_resource = Resource.create()
# Private, never set as the global provider: a web framework that finds a global one opens a second
# span of its own for the same request.
_tracer = TracerProvider(resource=_resource).get_tracer(__name__)
_w3c = TraceContextTextMapPropagator()


def _word(value: Any) -> str:
    """One token of the prefix: no spaces, so a line can be split on them."""
    return '_'.join(str(value or '').split()) or '-'


_REGION = _word(_resource.attributes.get('cloud.region'))
_HOST = _word(_resource.attributes.get('host.name') or socket.gethostname())


def _span() -> otel_trace.SpanContext:
    return otel_trace.get_current_span().get_span_context()


def current() -> str | None:
    """The trace ID of the request being served, or None outside one."""
    span = _span()
    return otel_trace.format_trace_id(span.trace_id) if span.is_valid else None


def headers() -> dict[str, str]:
    """What a call to one of our own services carries. Empty outside a request."""
    carrier: dict[str, str] = {}
    _w3c.inject(carrier)
    return {'traceparent': carrier['traceparent']} if 'traceparent' in carrier else {}


def environ() -> dict[str, str]:
    """The same for a child process, under OpenTelemetry's name for it."""
    return {name.upper(): value for name, value in headers().items()}


def thread(target: Callable[..., Any], **kwargs: Any) -> threading.Thread:
    """threading.Thread, whose lines carry the ID of the request that started it."""
    return threading.Thread(target=contextvars.copy_context().run, args=(target, *kwargs.pop('args', ())),
                            **kwargs)


class _Traced:
    """The outermost layer. It wraps the finished middleware stack and is not added to it: the framework
    answers an unhandled error from outside every middleware that was added."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope['type'] != 'http':
            await self.app(scope, receive, send)
            return
        # Two traceparent headers are no traceparent.
        given = [v.decode('latin-1') for k, v in scope['headers'] if k == b'traceparent']
        parent = _w3c.extract({'traceparent': given[0]} if len(given) == 1 else {},
                              context=otel_context.Context())
        span = _tracer.start_span(scope['method'], context=parent, kind=otel_trace.SpanKind.SERVER)
        # Attached and never detached: the server logs an unhandled error after this returns, in the
        # same task. Every request is a task of its own, so nothing leaks into the next.
        otel_context.attach(otel_trace.set_span_in_context(span, parent))
        name = HEADER.lower().encode()
        value = otel_trace.format_trace_id(span.get_span_context().trace_id).encode()

        async def stamped(message: Any) -> None:
            if message['type'] == 'http.response.start':
                kept = [(k, v) for k, v in message.get('headers', ()) if k.lower() != name]
                message = {**message, 'headers': [*kept, (name, value)]}
            await send(message)

        try:
            await self.app(scope, receive, stamped)
        finally:
            span.end()


class _Prefixed(logging.Formatter):
    """The handler's own format, with the prefix in front of every line of it: a stack trace is filed
    line by line, and each must be found by the ID."""

    def __init__(self, inner: logging.Formatter) -> None:
        super().__init__()
        self.inner = inner

    def format(self, record: logging.LogRecord) -> str:
        span = _span()
        trace_id = otel_trace.format_trace_id(span.trace_id) if span.is_valid else '-'
        span_id = otel_trace.format_span_id(span.span_id) if span.is_valid else '-'
        prefix = (f'trace={trace_id} span={span_id} region={_REGION} host={_HOST} '
                  f'pid={record.process} thread={_word(record.threadName)} ')
        return '\n'.join(prefix + line for line in self.inner.format(record).splitlines() or [''])


def install(app: Any) -> None:
    """Trace every request to `app`, and prefix every line this process logs. Safe to call twice."""
    root = logging.getLogger()
    if not root.handlers:
        # With no handler the root's lines go out bare, or through one added later that nobody wrapped.
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(name)s: %(message)s',
                                               '%Y-%m-%d %H:%M:%S'))
        root.addHandler(handler)
    for name in (None, 'uvicorn', 'uvicorn.error', 'uvicorn.access'):
        for handler in logging.getLogger(name).handlers:
            if not isinstance(handler.formatter, _Prefixed):
                handler.setFormatter(_Prefixed(handler.formatter or logging.Formatter()))
    build = app.build_middleware_stack
    if not getattr(build, 'traced', False):
        def traced() -> _Traced:
            return _Traced(build())
        traced.traced = True  # type: ignore[attr-defined]
        app.build_middleware_stack = traced

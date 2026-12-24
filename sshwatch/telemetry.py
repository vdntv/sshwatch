"""One in-process registry, one loopback listener, and opt-in OTLP traces."""

import os
import sqlite3
from contextlib import asynccontextmanager, closing, contextmanager
from time import perf_counter, time

from opentelemetry import trace
from prometheus_client import (
    CollectorRegistry,
    Counter,
    Histogram,
    ProcessCollector,
    start_http_server,
)
from prometheus_client.core import CounterMetricFamily, GaugeMetricFamily

from sshwatch import pipeline

registry = CollectorRegistry()
ProcessCollector(registry=registry)
requests = Counter(
    "sshwatch_http_requests",
    "API requests by route and response class.",
    ["route", "status"],
    registry=registry,
)
latency = Histogram(
    "sshwatch_http_request_duration_seconds",
    "API time through the last response byte.",
    ["route"],
    registry=registry,
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 12),
)
queries = Histogram(
    "sshwatch_sqlite_execute_duration_seconds",
    "Time spent in SQLite execute, excluding cursor iteration.",
    registry=registry,
    buckets=(0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1),
)
tracer = trace.get_tracer("sshwatch")

# A client cannot create a metric series or span name with a URL or query parameter.
ROUTES = {
    "/api/" + name
    for name in (
        "health",
        "pipeline",
        "report",
        "log",
        "incident",
        "summary",
        "events",
        "export/csv",
        "export/json",
    )
}


def span(name, kind=trace.SpanKind.INTERNAL, **attrs):
    return tracer.start_as_current_span(
        name, kind=kind, attributes=attrs, record_exception=False, set_status_on_exception=False
    )


def exemplar():
    context = trace.get_current_span().get_span_context()
    return (
        {"trace_id": trace.format_trace_id(context.trace_id)}
        if context.trace_flags.sampled
        else None
    )


class Requests:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        route = scope["path"] if scope["type"] == "http" else None
        if route not in ROUTES:
            return await self.app(scope, receive, send)
        method = scope["method"] if scope["method"] in ("GET", "HEAD") else "OTHER"
        code = 500

        async def respond(message):
            nonlocal code
            if message["type"] == "http.response.start":
                code = message["status"]
            await send(message)

        started = perf_counter()
        with span(
            f"{method} {route}",
            trace.SpanKind.SERVER,
            **{"http.route": route, "http.request.method": method},
        ) as request:
            try:
                await self.app(scope, receive, respond)
            except Exception:
                code = 500
                raise
            finally:
                request.set_attribute("http.response.status_code", code)
                if code >= 500:
                    request.set_status(trace.StatusCode.ERROR)
                requests.labels(route, f"{code // 100}xx").inc()
                latency.labels(route).observe(perf_counter() - started, exemplar=exemplar())


class Connection(sqlite3.Connection):
    def execute(self, sql, parameters=()):
        # Log neither SQL nor bound parameters. Only approved DB operation names leave the API.
        op = "SELECT" if sql.lstrip().upper().startswith("SELECT") else "READ"
        with span(
            "sqlite " + op,
            trace.SpanKind.CLIENT,
            **{"db.system.name": "sqlite", "db.operation.name": op},
        ) as query:
            start = perf_counter()
            try:
                return super().execute(sql, parameters)
            except sqlite3.Error:
                query.set_status(trace.StatusCode.ERROR)
                raise
            finally:
                queries.observe(perf_counter() - start, exemplar=exemplar())


class Reader:
    """A scrape still succeeds when the database does not."""

    def __init__(self, path):
        self.path = path

    def collect(self):
        def gauge(key, help_text, value):
            return GaugeMetricFamily("sshwatch_" + key, help_text, value=value)

        now = int(time())
        try:
            with closing(sqlite3.connect(self.path, uri=True, timeout=0.5)) as db:
                db.execute("BEGIN")
                state = pipeline.measurements(db, now)
                meta = dict(db.execute("SELECT name,value FROM metadata"))
                activity = pipeline.traffic(db, now, meta.get("coverage", now))[-1]
        except sqlite3.Error:
            yield gauge("database_up", "Whether the reporting database can be read.", 0)
            return
        yield gauge("database_up", "Whether the reporting database can be read.", 1)
        yield gauge(
            "database_bytes",
            "Logical SQLite database size, including free pages.",
            state["database_bytes"],
        )
        yield gauge(
            "collector_live", "Heartbeat is less than 40 seconds old.", int(state["live"])
        )
        yield gauge(
            "collector_heartbeat_timestamp_seconds",
            "Last committed reader heartbeat.",
            state["heartbeat"] or 0,
        )
        yield gauge(
            "fail2ban_read_timestamp_seconds",
            "Last successful SSH jail log read, or zero.",
            state["jail_read"] or 0,
        )
        yield CounterMetricFamily(
            "sshwatch_ingested",
            "Rejection records inserted since monitoring began.",
            value=meta.get("ingested_total", 0),
        )
        if "reader_cpu_ms" in meta:
            yield CounterMetricFamily(
                "sshwatch_collector_cpu_seconds",
                "Collector process CPU time.",
                value=meta["reader_cpu_ms"] / 1000,
            )
            yield gauge(
                "collector_resident_memory_bytes",
                "Resident collector memory.",
                meta["reader_rss"],
            )
        if state["ingested_at"] is not None:
            yield gauge(
                "ingestion_delay_seconds",
                "Journal to insertion delay at the last new rejection.",
                state["delay"],
            )
            yield gauge(
                "ingested_timestamp_seconds",
                "Last new rejection insertion.",
                state["ingested_at"],
            )
        if activity["count"] is not None:
            yield gauge(
                "rejections_last_hour",
                "Rejections in the last completed UTC hour.",
                activity["count"],
            )
        if activity["threshold"] is not None:
            yield gauge(
                "rejections_threshold",
                "Unusual hourly volume threshold.",
                activity["threshold"],
            )


def trace_provider(endpoint, ratio):
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor
    from opentelemetry.sdk.trace.sampling import TraceIdRatioBased

    provider = TracerProvider(
        resource=Resource({"service.name": "sshwatch", "service.version": "3.1.0"}),
        sampler=TraceIdRatioBased(ratio),
        shutdown_on_exit=False,
    )
    provider.add_span_processor(
        BatchSpanProcessor(
            OTLPSpanExporter(endpoint=endpoint, timeout=2),
            max_queue_size=256,
            max_export_batch_size=32,
            schedule_delay_millis=1500,
        )
    )
    return provider


@contextmanager
def listeners(path):
    global tracer
    port = os.getenv("SSHWATCH_METRICS_PORT")
    endpoint = os.getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
    server = provider = None
    reader = Reader(path)
    try:
        if port:
            registry.register(reader)
            server, _ = start_http_server(int(port), addr="127.0.0.1", registry=registry)
        if endpoint:
            provider = trace_provider(endpoint, float(os.getenv("SSHWATCH_TRACE_RATIO", "0.1")))
            tracer = provider.get_tracer("sshwatch")
        yield
    finally:
        if server:
            server.shutdown()
            server.server_close()
        if port:
            registry.unregister(reader)
        if provider:
            provider.shutdown()
            tracer = trace.get_tracer("sshwatch")


@asynccontextmanager
async def lifespan(app):
    with listeners(app.state.database):
        yield

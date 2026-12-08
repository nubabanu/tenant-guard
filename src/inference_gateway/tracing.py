# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""OpenTelemetry tracing: off by default, OTLP/HTTP exporter when on."""

from __future__ import annotations

import httpx
from fastapi import FastAPI
from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.instrumentation.sqlalchemy import SQLAlchemyInstrumentor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SimpleSpanProcessor, SpanExporter
from sqlalchemy.ext.asyncio import AsyncEngine


def setup_tracing(
    app: FastAPI,
    *,
    service_name: str,
    engine: AsyncEngine,
    upstream_client: httpx.AsyncClient,
    exporter: SpanExporter | None = None,
) -> TracerProvider:
    """Instrument FastAPI, SQLAlchemy and the upstream httpx client.

    Without an explicit ``exporter`` it sends spans with OTLP over HTTP to
    ``OTEL_EXPORTER_OTLP_ENDPOINT`` (default ``http://localhost:4318``).
    """
    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    if exporter is None:
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    else:
        provider.add_span_processor(SimpleSpanProcessor(exporter))
    FastAPIInstrumentor.instrument_app(app, tracer_provider=provider, excluded_urls="healthz,readyz,metrics")
    SQLAlchemyInstrumentor().instrument(engine=engine.sync_engine, tracer_provider=provider)  # type: ignore[no-untyped-call]
    HTTPXClientInstrumentor.instrument_client(upstream_client, tracer_provider=provider)
    return provider


def tag_current_span(tenant_id: str | None, subject: str, client_id: str | None) -> None:
    span = trace.get_current_span()
    if not span.is_recording():
        return
    if tenant_id is not None:
        span.set_attribute("tenant.id", tenant_id)
    span.set_attribute("enduser.id", subject)
    if client_id is not None:
        span.set_attribute("oauth.client_id", client_id)

# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""A deterministic stand-in for an OpenAI-compatible inference server (vLLM, TGI, ...).

It counts tokens as whitespace-separated words, answers with an echo, can stream, and
can require a service token from the client-credentials grant, the way a real
internal inference server behind the gateway would.

    python -m inference_gateway.fake_upstream    # listens on :8001
"""

from __future__ import annotations

import json
import os
import time
import uuid
from collections.abc import AsyncIterator
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse, Response, StreamingResponse

from inference_gateway.schemas import ChatCompletionRequest
from tenant_guard.auth import JWKSCache, TokenPolicy, TokenValidator
from tenant_guard.errors import AuthenticationError


def count_tokens(text: str) -> int:
    return len(text.split())


def _text(content: str | list[dict[str, Any]] | None) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    return " ".join(str(part.get("text", "")) for part in content if isinstance(part, dict))


def completion_words(request: ChatCompletionRequest) -> list[str]:
    last_user = next((m for m in reversed(request.messages) if m.role == "user"), request.messages[-1])
    words = ["Echo:", *_text(last_user.content).split()]
    return words[: request.max_tokens or 16]


def create_fake_upstream(
    validator: TokenValidator | None = None, required_role: str = "upstream-invoke"
) -> FastAPI:
    app = FastAPI(title="fake upstream", docs_url=None, redoc_url=None)
    app.state.last_headers = {}

    async def check_service_token(authorization: Annotated[str | None, Header()] = None) -> None:
        if validator is None:
            return
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(401, "service token required")
        try:
            principal = await validator.validate(authorization[7:])
        except AuthenticationError as exc:
            raise HTTPException(401, f"service token rejected: {exc.reason.value}") from exc
        if required_role not in principal.roles:
            raise HTTPException(403, f"service token lacks role {required_role}")

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/v1/chat/completions", dependencies=[Depends(check_service_token)])
    async def chat(
        body: ChatCompletionRequest,
        x_tenant_id: Annotated[str | None, Header()] = None,
        x_request_id: Annotated[str | None, Header()] = None,
    ) -> Response:
        app.state.last_headers = {"x-tenant-id": x_tenant_id, "x-request-id": x_request_id}
        prompt_tokens = sum(count_tokens(_text(m.content)) for m in body.messages)
        words = completion_words(body)
        completion_id = f"chatcmpl-{uuid.uuid4().hex[:24]}"
        created = int(time.time())
        usage = {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": len(words),
            "total_tokens": prompt_tokens + len(words),
        }
        if not body.stream:
            return JSONResponse(
                {
                    "id": completion_id,
                    "object": "chat.completion",
                    "created": created,
                    "model": body.model,
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": " ".join(words)},
                            "finish_reason": "stop",
                        }
                    ],
                    "usage": usage,
                }
            )

        include_usage = bool(body.stream_options and body.stream_options.include_usage)

        async def events() -> AsyncIterator[str]:
            base = {
                "id": completion_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": body.model,
            }
            for i, word in enumerate(words):
                delta: dict[str, Any] = {"content": word if i == 0 else " " + word}
                if i == 0:
                    delta["role"] = "assistant"
                chunk = {**base, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}
                yield f"data: {json.dumps(chunk)}\n\n"
            stop = {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}
            yield f"data: {json.dumps(stop)}\n\n"
            if include_usage:
                yield f"data: {json.dumps({**base, 'choices': [], 'usage': usage})}\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(events(), media_type="text/event-stream")

    return app


def _app_from_env() -> FastAPI:
    issuer = os.environ.get("UPSTREAM_OIDC_ISSUER")
    if not issuer:
        return create_fake_upstream(None)
    policy = TokenPolicy(
        issuer=issuer,
        audience=os.environ.get("UPSTREAM_OIDC_AUDIENCE", "inference-upstream"),
        tenant_claim=None,
        require_tenant=False,
    )
    jwks_url = os.environ.get("UPSTREAM_OIDC_JWKS_URL", issuer.rstrip("/") + "/protocol/openid-connect/certs")
    return create_fake_upstream(
        TokenValidator(policy, JWKSCache(jwks_url)),
        os.environ.get("UPSTREAM_REQUIRED_ROLE", "upstream-invoke"),
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(_app_from_env(), host="0.0.0.0", port=int(os.environ.get("PORT", "8001")))  # noqa: S104

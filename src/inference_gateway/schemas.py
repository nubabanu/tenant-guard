# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""The subset of the OpenAI chat-completions schema the gateway needs to look at.

Unknown fields are kept (``extra="allow"``) and forwarded, so clients can use
parameters the gateway does not know about yet.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ChatMessage(BaseModel):
    model_config = ConfigDict(extra="allow")

    role: Literal["system", "developer", "user", "assistant", "tool"]
    content: str | list[dict[str, Any]] | None = None


class StreamOptions(BaseModel):
    model_config = ConfigDict(extra="allow")

    include_usage: bool = False


class ChatCompletionRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    model: str = Field(min_length=1, max_length=128)
    messages: list[ChatMessage] = Field(min_length=1)
    stream: bool = False
    stream_options: StreamOptions | None = None
    max_tokens: int | None = Field(default=None, ge=1, le=32768)
    temperature: float | None = Field(default=None, ge=0, le=2)
    user: str | None = None


class Usage(BaseModel):
    model_config = ConfigDict(extra="allow")

    prompt_tokens: int = Field(ge=0)
    completion_tokens: int = Field(ge=0)
    total_tokens: int = Field(ge=0)


class ModelCard(BaseModel):
    id: str
    object: Literal["model"] = "model"
    created: int = 0
    owned_by: str = "tenant-guard"


class ModelList(BaseModel):
    object: Literal["list"] = "list"
    data: list[ModelCard]


class UsageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    tenant_id: str
    request_id: str
    subject: str
    client_id: str | None
    model: str
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int
    streamed: bool
    estimated: bool
    cost_center: str | None
    created_at: datetime


class UsageList(BaseModel):
    object: Literal["list"] = "list"
    data: list[UsageOut]


class UsageSummaryRow(BaseModel):
    model: str
    requests: int
    prompt_tokens: int
    completion_tokens: int
    total_tokens: int


class UsageSummary(BaseModel):
    tenant_id: str
    data: list[UsageSummaryRow]


class UsagePatch(BaseModel):
    cost_center: str | None = Field(default=None, max_length=64, pattern=r"^[A-Za-z0-9._-]*$")

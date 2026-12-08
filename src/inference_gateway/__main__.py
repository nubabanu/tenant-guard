# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Zuhal Karadavut

"""``python -m inference_gateway`` serves the gateway on :8000."""

from __future__ import annotations

import os

import uvicorn

from inference_gateway.app import create_app

if __name__ == "__main__":
    uvicorn.run(
        create_app(),
        host=os.environ.get("HOST", "0.0.0.0"),  # noqa: S104 - inside a container
        port=int(os.environ.get("PORT", "8000")),
        proxy_headers=True,
        access_log=False,
    )

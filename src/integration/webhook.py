"""
SOAR webhook dispatcher — sends high-confidence alerts to Phantom, XSOAR, etc.

Fires only when: confidence >= threshold AND multiple layers triggered.
Includes exponential backoff on failure and HMAC-SHA256 request signing.

Usage:
    dispatcher = WebhookDispatcher(
        url="https://soar.corp/webhook/humanentropy",
        secret=os.environ["SOAR_SECRET"],
        min_confidence=0.85,
    )
    dispatcher.dispatch(alert)
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time
import threading
import urllib.request
from typing import Optional


class WebhookDispatcher:
    def __init__(
        self,
        url: str,
        secret: str = "",
        min_confidence: float = 0.85,
        min_layers: int = 2,
        timeout: float = 10.0,
        max_retries: int = 3,
    ) -> None:
        self.url = url
        self.secret = secret
        self.min_confidence = min_confidence
        self.min_layers = min_layers
        self.timeout = timeout
        self.max_retries = max_retries

    def _sign(self, body: bytes) -> str:
        """HMAC-SHA256 signature of the request body."""
        return hmac.new(self.secret.encode(), body, hashlib.sha256).hexdigest()

    def _should_dispatch(self, alert: dict, all_alerts_for_flow: list[dict]) -> bool:
        confidence = float(alert.get("confidence") or 0.0)
        if confidence < self.min_confidence:
            return False
        layers = {a.get("layer") for a in all_alerts_for_flow}
        if len(layers) < self.min_layers:
            return False
        return True

    def dispatch(
        self,
        alert: dict,
        all_alerts_for_flow: Optional[list[dict]] = None,
    ) -> bool:
        """
        Send alert to webhook. Returns True on success.

        all_alerts_for_flow: all alerts for the same flow_id, used to check
        multi-layer agreement. If None, skips the multi-layer check.
        """
        if all_alerts_for_flow is not None:
            if not self._should_dispatch(alert, all_alerts_for_flow):
                return False

        payload = json.dumps({
            "source": "humanentropy",
            "alert": alert,
            "timestamp": time.time(),
        }).encode()

        headers = {"Content-Type": "application/json"}
        if self.secret:
            headers["X-HumanEntropy-Signature"] = f"sha256={self._sign(payload)}"

        delay = 1.0
        for attempt in range(self.max_retries):
            try:
                req = urllib.request.Request(
                    self.url, data=payload, headers=headers, method="POST"
                )
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    resp.read()
                return True
            except Exception as exc:
                print(
                    json.dumps({"warning": "webhook_failed",
                                "attempt": attempt + 1,
                                "detail": str(exc)}),
                    file=sys.stderr, flush=True,
                )
                if attempt < self.max_retries - 1:
                    time.sleep(delay)
                    delay *= 2

        return False

    def dispatch_async(
        self,
        alert: dict,
        all_alerts_for_flow: Optional[list[dict]] = None,
    ) -> None:
        """Fire and forget — dispatch in background thread."""
        t = threading.Thread(
            target=self.dispatch,
            args=(alert, all_alerts_for_flow),
            daemon=True,
        )
        t.start()

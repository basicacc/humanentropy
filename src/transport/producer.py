"""
Flow event producer — publishes FlowEvents to Kafka or stdout (fallback).

Usage:
    producer = Producer.from_config(config)
    producer.send(flow_event)
    producer.flush()

When Kafka is not configured or not reachable, falls back silently to writing
newline-delimited JSON to stdout so the existing pipeline still works.
"""

from __future__ import annotations

import json
import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .schema import FlowEvent


class _KafkaProducer:
    def __init__(self, brokers: list[str], topic: str) -> None:
        from confluent_kafka import Producer as _P  # type: ignore
        self._topic = topic
        self._p = _P({"bootstrap.servers": ",".join(brokers)})

    def send(self, event: "FlowEvent") -> None:
        self._p.produce(self._topic, value=event.to_json().encode())

    def flush(self) -> None:
        self._p.flush(timeout=5)


class _StdoutProducer:
    """Fallback: write flow events as newline-delimited JSON to stdout."""

    def send(self, event: "FlowEvent") -> None:
        print(event.to_json(), flush=True)

    def flush(self) -> None:
        sys.stdout.flush()


class _LegacyStdoutProducer:
    """Compatibility: write in the old pipeline.py JSON format."""

    def send(self, event: "FlowEvent") -> None:
        print(json.dumps(event.to_legacy_dict()), flush=True)

    def flush(self) -> None:
        sys.stdout.flush()


class Producer:
    """Transport-agnostic flow event publisher."""

    def __init__(self, backend) -> None:
        self._backend = backend

    @classmethod
    def from_config(
        cls,
        mode: str = "stdout",
        brokers: list[str] | None = None,
        topic: str = "raw-flows",
        legacy_format: bool = True,
    ) -> "Producer":
        """
        mode: "kafka" | "stdout" | "legacy"
          kafka   — publish to Kafka (requires confluent-kafka)
          stdout  — newline-delimited JSON FlowEvent format
          legacy  — old pipeline.py format (default for backward compat)
        """
        if mode == "kafka" and brokers:
            try:
                backend = _KafkaProducer(brokers, topic)
                return cls(backend)
            except Exception as exc:
                print(
                    json.dumps({"warning": "kafka_producer_unavailable",
                                "detail": str(exc), "fallback": "stdout"}),
                    file=sys.stderr, flush=True,
                )

        if mode == "legacy" or legacy_format:
            return cls(_LegacyStdoutProducer())
        return cls(_StdoutProducer())

    def send(self, event: "FlowEvent") -> None:
        self._backend.send(event)

    def flush(self) -> None:
        self._backend.flush()

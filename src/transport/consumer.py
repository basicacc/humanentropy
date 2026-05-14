"""
Flow event consumer — reads FlowEvents from Kafka or stdin (fallback).

Usage:
    consumer = Consumer.from_config(config)
    for event in consumer:
        process(event)

The detection tier calls Consumer.from_config() and iterates — it never
knows whether the data is coming from Kafka or a piped stdin.
"""

from __future__ import annotations

import json
import sys
from typing import Iterator

from .schema import FlowEvent


class _KafkaConsumer:
    def __init__(self, brokers: list[str], topic: str, group_id: str) -> None:
        from confluent_kafka import Consumer as _C, KafkaError  # type: ignore
        self._KafkaError = KafkaError
        self._c = _C({
            "bootstrap.servers": ",".join(brokers),
            "group.id": group_id,
            "auto.offset.reset": "latest",
        })
        self._c.subscribe([topic])

    def __iter__(self) -> Iterator[FlowEvent]:
        while True:
            msg = self._c.poll(timeout=1.0)
            if msg is None:
                continue
            if msg.error():
                if msg.error().code() == self._KafkaError._PARTITION_EOF:
                    continue
                raise RuntimeError(f"Kafka consumer error: {msg.error()}")
            try:
                d = json.loads(msg.value().decode())
                yield FlowEvent.from_dict(d)
            except Exception as exc:
                print(
                    json.dumps({"warning": "kafka_parse_error", "detail": str(exc)}),
                    file=sys.stderr, flush=True,
                )

    def close(self) -> None:
        self._c.close()


class _StdinConsumer:
    """Read newline-delimited JSON from stdin, yield FlowEvents."""

    def __iter__(self) -> Iterator[FlowEvent]:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                d = json.loads(line)
            except json.JSONDecodeError as exc:
                print(
                    json.dumps({"warning": "stdin_parse_error",
                                "detail": str(exc), "raw": line[:200]}),
                    file=sys.stderr, flush=True,
                )
                continue

            # Support both native FlowEvent format and legacy pipeline format
            if "flow" in d or "flow_id" in d:
                yield FlowEvent.from_legacy(d)
            else:
                try:
                    yield FlowEvent.from_dict(d)
                except Exception:
                    yield FlowEvent.from_legacy(d)

    def close(self) -> None:
        pass


class _SocketConsumer:
    """Read newline-delimited JSON from a Unix socket."""

    def __init__(self, path: str) -> None:
        self._path = path

    def __iter__(self) -> Iterator[FlowEvent]:
        import socket as _socket
        with _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM) as sock:
            sock.connect(self._path)
            buf = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        d = json.loads(line.decode("utf-8", errors="replace"))
                        if "flow" in d or "flow_id" in d:
                            yield FlowEvent.from_legacy(d)
                        else:
                            yield FlowEvent.from_dict(d)
                    except Exception as exc:
                        print(
                            json.dumps({"warning": "socket_parse_error",
                                        "detail": str(exc)}),
                            file=sys.stderr, flush=True,
                        )

    def close(self) -> None:
        pass


class Consumer:
    """Transport-agnostic flow event reader."""

    def __init__(self, backend) -> None:
        self._backend = backend

    @classmethod
    def from_config(
        cls,
        mode: str = "stdin",
        brokers: list[str] | None = None,
        topic: str = "raw-flows",
        group_id: str = "humanentropy-detection",
        socket_path: str | None = None,
    ) -> "Consumer":
        """
        mode: "kafka" | "stdin" | "socket"
        """
        if mode == "kafka" and brokers:
            try:
                backend = _KafkaConsumer(brokers, topic, group_id)
                return cls(backend)
            except Exception as exc:
                print(
                    json.dumps({"warning": "kafka_consumer_unavailable",
                                "detail": str(exc), "fallback": "stdin"}),
                    file=sys.stderr, flush=True,
                )

        if mode == "socket" and socket_path:
            return cls(_SocketConsumer(socket_path))

        return cls(_StdinConsumer())

    def __iter__(self) -> Iterator[FlowEvent]:
        return iter(self._backend)

    def close(self) -> None:
        self._backend.close()

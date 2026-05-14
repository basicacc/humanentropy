import argparse
import asyncio
import base64
import os
import random
from random import gauss

import websockets


FAKE_COMMANDS = [
    "whoami", "ls /tmp", "id", "hostname", "ifconfig",
    "cat /etc/passwd", "ps aux", "netstat -an", "uname -a", "env",
]


def make_payload(frame_type: str, chunk_size: str) -> bytes | str:
    if chunk_size == "small":
        size = random.randint(8, 24)
    elif chunk_size == "large":
        size = random.randint(128, 512)
    elif chunk_size == "variable":
        size = random.randint(8, 512)
    else:  # medium
        size = random.randint(48, 96)

    raw = os.urandom(size)

    if frame_type == "binary":
        return raw  # raw bytes
    else:  # text (base64 encoded)
        return base64.b64encode(raw).decode()


async def send_beacon(ws, frame_type: str, chunk_size: str) -> None:
    payload = make_payload(frame_type, chunk_size)
    size = len(payload) if isinstance(payload, bytes) else len(payload.encode())

    if frame_type == "ping":
        # Abuse ping frames to carry data (payload max 125 bytes for ping)
        ping_data = os.urandom(min(size, 64))
        await ws.ping(ping_data)
        print(f"[WS] ping {len(ping_data)}B")
    else:
        await ws.send(payload)
        print(f"[WS] {frame_type} {size}B")


async def sleep_normal(interval):  await asyncio.sleep(interval)
async def sleep_jitter(interval):  await asyncio.sleep(max(0.1, interval + gauss(0, interval * 0.3)))
async def sleep_random(interval):
    delay = random.choice([
        random.uniform(0.1, interval * 0.8),
        random.uniform(interval * 0.8, interval * 2.5),
        random.uniform(interval * 2.5, interval * 6.0),
    ])
    await asyncio.sleep(max(0.1, delay))


async def run_burst(ws, interval, frame_type, chunk_size):
    count = random.randint(3, 6)
    for _ in range(count):
        await send_beacon(ws, frame_type, chunk_size)
        await asyncio.sleep(random.uniform(0.05, 0.35))
    await asyncio.sleep(interval * random.uniform(3, 7))


async def run_random(ws, interval, frame_type, chunk_size):
    if random.random() < 0.35:
        await run_burst(ws, max(0.5, interval * random.uniform(0.5, 1.5)), frame_type, chunk_size)
        return
    await send_beacon(ws, frame_type, chunk_size)
    await sleep_random(interval)


async def beacon_loop(target: str, interval: float, mode: str,
                      frame_type: str, chunk_size: str) -> None:
    print(f"[WS] target={target} mode={mode} frame={frame_type} chunk={chunk_size}")
    async with websockets.connect(target) as ws:
        print(f"[WS] connected")
        while True:
            try:
                if mode == "burst":
                    await run_burst(ws, interval, frame_type, chunk_size)
                elif mode == "random":
                    await run_random(ws, interval, frame_type, chunk_size)
                else:
                    await send_beacon(ws, frame_type, chunk_size)
                    if mode == "normal":
                        await sleep_normal(interval)
                    else:
                        await sleep_jitter(interval)
            except websockets.exceptions.ConnectionClosed:
                print("[WS] connection closed, reconnecting...")
                break


async def main_loop(target, interval, mode, frame_type, chunk_size):
    while True:
        try:
            await beacon_loop(target, interval, mode, frame_type, chunk_size)
        except Exception as e:
            print(f"[WS] error: {e}, retrying in 2s")
            await asyncio.sleep(2)


def main():
    parser = argparse.ArgumentParser(description="WebSocket covert channel (multi-variant)")
    parser.add_argument("--target", required=True)
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--mode", choices=["normal", "jitter", "burst", "random"], default="normal")
    parser.add_argument("--frame-type", choices=["text", "binary", "ping"],
                        default="text", help="WebSocket frame type (default: text)")
    parser.add_argument("--chunk-size", choices=["small", "medium", "large", "variable"],
                        default="medium", help="Payload size (default: medium ~64B)")
    args = parser.parse_args()

    asyncio.run(main_loop(args.target, args.interval, args.mode, args.frame_type, args.chunk_size))


if __name__ == "__main__":
    main()

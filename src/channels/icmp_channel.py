import argparse
import base64
import os
import random
import sys
import time
from random import gauss

from scapy.layers.inet import IP, ICMP
from scapy.packet import Raw
from scapy.sendrecv import send

FAKE_COMMANDS = [
    "whoami", "ls /tmp", "id", "hostname", "ifconfig",
    "cat /etc/passwd", "ps aux", "netstat -an", "uname -a", "env",
]


def make_payload(cmd: str, size: str) -> bytes:
    encoded = base64.b64encode(cmd.encode())
    if size == "small":
        target = 8
    elif size == "large":
        target = 128
    elif size == "variable":
        target = random.randint(8, 192)
    else:  # fixed / default
        target = 32

    if len(encoded) < target:
        encoded = encoded + b"\x00" * (target - len(encoded))
    return encoded[:target]


def send_icmp_packet(target: str, cmd: str, size: str, ttl_vary: bool, icmp_type: int) -> None:
    payload = make_payload(cmd, size)
    ttl = random.randint(48, 128) if ttl_vary else 64
    pkt = IP(dst=target, ttl=ttl) / ICMP(type=icmp_type) / Raw(load=payload)
    send(pkt, verbose=False)
    print(f"[ICMP] type={icmp_type} ttl={ttl} size={len(payload)} cmd='{cmd}'")


def sleep_normal(interval):  time.sleep(interval)
def sleep_jitter(interval):  time.sleep(max(0.1, interval + gauss(0, interval * 0.3)))
def sleep_random(interval):
    delay = random.choice([
        random.uniform(0.1, interval * 0.8),
        random.uniform(interval * 0.8, interval * 2.5),
        random.uniform(interval * 2.5, interval * 6.0),
    ])
    time.sleep(max(0.1, delay))


def run_burst(target, commands, cmd_index, interval, size, ttl_vary, icmp_type):
    count = random.randint(3, 6)
    for _ in range(count):
        cmd = commands[cmd_index % len(commands)]
        send_icmp_packet(target, cmd, size, ttl_vary, icmp_type)
        cmd_index += 1
        time.sleep(random.uniform(0.05, 0.3))
    time.sleep(interval * random.uniform(3, 7))
    return cmd_index


def run_random(target, commands, cmd_index, interval, size, ttl_vary, icmp_type):
    if random.random() < 0.35:
        return run_burst(target, commands, cmd_index,
                         max(0.5, interval * random.uniform(0.5, 1.5)),
                         size, ttl_vary, icmp_type)
    cmd = commands[cmd_index % len(commands)]
    send_icmp_packet(target, cmd, size, ttl_vary, icmp_type)
    cmd_index += 1
    sleep_random(interval)
    return cmd_index


def main():
    if os.geteuid() != 0:
        print("[ICMP] Error: root required for raw sockets.")
        sys.exit(1)

    parser = argparse.ArgumentParser(description="ICMP covert channel (multi-variant)")
    parser.add_argument("--target", required=True)
    parser.add_argument("--interval", type=float, default=5.0)
    parser.add_argument("--mode", choices=["normal", "jitter", "burst", "random"], default="normal")
    parser.add_argument("--payload-size", choices=["fixed", "small", "large", "variable"],
                        default="fixed", help="Payload size strategy (default: fixed=32B)")
    parser.add_argument("--ttl-vary", action="store_true",
                        help="Randomize TTL per packet (48-128)")
    parser.add_argument("--icmp-type", type=int, default=8, choices=[8, 13, 17],
                        help="ICMP type: 8=echo, 13=timestamp, 17=info (default: 8)")
    args = parser.parse_args()

    print(f"[ICMP] target={args.target} mode={args.mode} "
          f"size={args.payload_size} ttl_vary={args.ttl_vary} type={args.icmp_type}")

    cmd_index = 0
    while True:
        if args.mode == "burst":
            cmd_index = run_burst(args.target, FAKE_COMMANDS, cmd_index, args.interval,
                                  args.payload_size, args.ttl_vary, args.icmp_type)
        elif args.mode == "random":
            cmd_index = run_random(args.target, FAKE_COMMANDS, cmd_index, args.interval,
                                   args.payload_size, args.ttl_vary, args.icmp_type)
        else:
            cmd = FAKE_COMMANDS[cmd_index % len(FAKE_COMMANDS)]
            send_icmp_packet(args.target, cmd, args.payload_size, args.ttl_vary, args.icmp_type)
            cmd_index += 1
            if args.mode == "normal":
                sleep_normal(args.interval)
            else:
                sleep_jitter(args.interval)


if __name__ == "__main__":
    main()

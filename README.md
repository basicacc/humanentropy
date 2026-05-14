# humanentropy

NOTE: I TAKE ALL CREDIT FOR THE PROJECT AND SOURCE CODE

detect covert C2 channels on a live network without looking at packet contents. no signatures, no DPI, no protocol-specific rules. just timing, sizes, and destination patterns.

most detection tools inspect payloads or match known signatures. encrypted C2 over DoH, HTTPS, WebSocket, or ICMP tunnels breaks all of that. this system doesn't care what protocol the attacker uses — it watches *how* they communicate, not *what* they say.

## what it does

sniffs raw packets off a network interface. aggregates them into connection bursts. extracts 11 statistical features per sliding window. runs them through a four-layer detection pipeline:

- **L1** — heuristic rules. instant flag if timing variance is near-zero (robot-like regularity)
- **L2** — neural ensemble. feedforward + LSTM, weighted 65/35. scores each window 0.0–1.0
- **L3** — temporal monitor. if a flow keeps getting borderline-suspicious scores repeatedly, escalate
- **L4** — long-term tracker. records sessions to sqlite, checks for periodic beaconing over hours/days

alerts go to a web dashboard. analysts can mark false positives (fed back into training) or confirm real C2.

## the 11 features

all computed from metadata. never touches payload bytes.

| feature | what it measures |
|---|---|
| `iat_mean` | average time between bursts |
| `iat_var` | how spread out the timing is |
| `cv` | coefficient of variation — the single most important feature. near-zero = robot |
| `second_order_var` | variance of the differences between consecutive IATs. catches alternating patterns CV misses |
| `burst_coeff` | how clustered vs evenly-spaced the timing is |
| `payload_entropy` | shannon entropy of burst size distribution |
| `payload_var` | variance of burst sizes |
| `dir_ratio` | fraction of traffic going to the dominant destination |
| `destination_entropy` | how many different IPs, weighted by volume |
| `new_destination_ratio` | fraction of destinations not in the learned baseline |
| `per_dst_cv` | timing regularity computed per-destination then averaged |

## results

trained on synthetic + real captured traffic. evaluated on unseen test data.

| metric | feedforward | LSTM | ensemble |
|---|---|---|---|
| F1 | 0.969 | 0.971 | 0.973 |
| ROC-AUC | 0.997 | 0.995 | 0.997 |

evasion resilience (attacker actively trying to avoid detection):

| mode | F1 |
|---|---|
| normal (fixed interval) | 1.000 |
| jitter (randomized timing) | 0.995 |
| burst (irregular chunks) | 0.978 |
| random (fully random timing) | 0.982 |

## setup

```
cd humanentropy
python -m venv venv
source venv/bin/activate    # or activate.fish
pip install -r requirements.txt
```

## usage

start the dashboard:
```
python -m src.dashboard.app
```
open http://localhost:5000 — default login `admin` / `admin`.

start detection from the dashboard UI (Admin → Detection → pick interface → Start), or from the command line:
```
sudo bash scripts/run_detection.sh wlan0
```

## docker lab

test against real covert channels in an isolated network.

```
docker compose build
docker compose up -d victim
CHANNEL_FILTER=icmp MODE_FILTER=normal docker compose up attacker
```

channels: `doh`, `https`, `icmp`, `websocket`
modes: `normal`, `jitter`, `burst`, `random`

## training

generate synthetic data, build the dataset, train both models:
```
bash scripts/build_train_dataset.sh
python src/training/train.py --data data/processed/train/train_full.csv --out models/
bash scripts/build_sequence_dataset.sh
python src/training/train_lstm.py --data data/processed/train/train_full.csv --out models/
```

retrain with fresh synthetic data:
```
REBUILD_SYNTH=1 bash scripts/build_train_dataset.sh
```

## structure

```
src/
  engine/          detection pipeline, classifier, heuristics, L4 tracker
  channels/        covert channel implementations (doh, https, websocket, icmp, dns_txt)
  dashboard/       flask web UI, alert management, active learning
  training/        model training, evaluation, synthetic data generation
  capture/         C packet collector (optional, scapy works fine)
scripts/           dataset building, traffic capture, live feature extraction
docker/            attacker + victim + benign traffic containers
config/            pipeline configuration
models/            trained weights (gitignored, regenerate via training)
```

import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

RFC5737_PREFIXES = ["192.0.2.", "198.51.100.", "203.0.113."]
COUNTRIES = ["JO", "DE", "GB", "US", "AE", "TR", "FR", "CA"]
DISTANT_COUNTRIES = ["AU", "JP", "BR", "ZA"]


def _random_ip(rng: random.Random, prefix: str | None = None) -> str:
    chosen = prefix or rng.choice(RFC5737_PREFIXES)
    return f"{chosen}{rng.randint(1, 254)}"


def generate_logs(
    events_path: str | Path = "data/events.csv",
    ground_truth_path: str | Path = "data/ground_truth.csv",
    num_accounts: int = 50,
    num_days: int = 14,
    seed: int = 42,
) -> tuple[int, int]:
    """Generate 14 days of synthetic auth logs with 4 injected attack scenarios."""
    rng = random.Random(seed)
    start_date = datetime(2026, 11, 1, 0, 0, 0, tzinfo=timezone.utc)

    
    profiles = {}
    for i in range(1, num_accounts + 1):
        acc = f"user{i:03d}"
        home_country = rng.choice(COUNTRIES)
        alt_country = rng.choice([c for c in COUNTRIES if c != home_country])
        profiles[acc] = {
            "countries": [home_country] if rng.random() < 0.7 else [home_country, alt_country],
            "work_start": rng.randint(6, 9),
            "work_end": rng.randint(16, 19),
            "ip_prefix": rng.choice(RFC5737_PREFIXES),
        }

    events = []
    truth = []
    eid = 1

    def add_event(ts: datetime, acc: str, ip: str, country: str, outcome: str, scenario: str, is_attack: int):
        nonlocal eid
        event_id = f"evt-{eid:06d}"
        eid += 1
        events.append({
            "event_id": event_id,
            "timestamp_utc": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "account": acc,
            "source_ip": ip,
            "country": country,
            "outcome": outcome,
        })
        truth.append({
            "event_id": event_id,
            "scenario": scenario,
            "is_attack": is_attack,
        })

    
    for day in range(num_days):
        day_start = start_date + timedelta(days=day)
        for acc, prof in profiles.items():
            daily_logins = rng.randint(3, 8)
            for _ in range(daily_logins):
                hour = rng.randint(prof["work_start"], prof["work_end"])
                minute = rng.randint(0, 59)
                second = rng.randint(0, 59)
                ts = day_start + timedelta(hours=hour, minutes=minute, seconds=second)
                outcome = "failure" if rng.random() < 0.06 else "success"
                add_event(
                    ts,
                    acc,
                    _random_ip(rng, prof["ip_prefix"]),
                    rng.choice(prof["countries"]),
                    outcome,
                    "normal",
                    0,
                )

    
    attack_days = [7, 8, 9, 10, 11, 12, 13]
    for day in attack_days:
        day_start = start_date + timedelta(days=day)

        
        target_bf = f"user{rng.randint(1, 12):03d}"
        bf_ip = _random_ip(rng, "203.0.113.")
        bf_time = day_start + timedelta(hours=rng.randint(1, 4), minutes=rng.randint(0, 40))
        for k in range(rng.randint(15, 25)):
            add_event(bf_time + timedelta(seconds=k * 8), target_bf, bf_ip, "RU", "failure", "brute_force", 1)

        
        spray_ip = _random_ip(rng, "198.51.100.")
        spray_time = day_start + timedelta(hours=rng.randint(2, 5), minutes=rng.randint(0, 40))
        spray_targets = rng.sample(list(profiles.keys()), 18)
        for idx, acc in enumerate(spray_targets):
            add_event(spray_time + timedelta(seconds=idx * 10), acc, spray_ip, "CN", "failure", "password_spraying", 1)

        
        target_it = f"user{rng.randint(13, 25):03d}"
        it_time = day_start + timedelta(hours=rng.randint(10, 15), minutes=rng.randint(0, 45))
        home_c = profiles[target_it]["countries"][0]
        far_c = rng.choice(DISTANT_COUNTRIES)
        add_event(it_time, target_it, _random_ip(rng), home_c, "success", "impossible_travel", 1)
        add_event(it_time + timedelta(minutes=2), target_it, _random_ip(rng), far_c, "success", "impossible_travel", 1)
        add_event(it_time + timedelta(minutes=3), target_it, _random_ip(rng), rng.choice(DISTANT_COUNTRIES), "failure", "impossible_travel", 1)

        
        target_sf = f"user{rng.randint(26, 40):03d}"
        sf_ip = _random_ip(rng, "192.0.2.")
        sf_time = day_start + timedelta(hours=rng.randint(21, 23), minutes=rng.randint(0, 40))
        num_fails = rng.randint(7, 10)
        for k in range(num_fails):
            add_event(sf_time + timedelta(seconds=k * 12), target_sf, sf_ip, "BR", "failure", "success_after_failures", 1)
        add_event(sf_time + timedelta(seconds=num_fails * 12 + 5), target_sf, sf_ip, "BR", "success", "success_after_failures", 1)

    # Sort both lists by timestamp
    combined = sorted(zip(events, truth), key=lambda pair: pair[0]["timestamp_utc"])
    events, truth = zip(*combined)

    events_path = Path(events_path)
    ground_truth_path = Path(ground_truth_path)
    events_path.parent.mkdir(parents=True, exist_ok=True)
    ground_truth_path.parent.mkdir(parents=True, exist_ok=True)

    with events_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["event_id", "timestamp_utc", "account", "source_ip", "country", "outcome"])
        writer.writeheader()
        writer.writerows(events)

    with ground_truth_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["event_id", "scenario", "is_attack"])
        writer.writeheader()
        writer.writerows(truth)

    attack_count = sum(1 for row in truth if row["is_attack"] == 1)
    return len(events), attack_count


if __name__ == "__main__":
    total, attacks = generate_logs()
    print(f"Generated {total} events ({attacks} attack events) in data/events.csv")
import random, statistics
from datetime import datetime, timedelta


def generate_clean_traffic():
    entries = []
    base = datetime(2020, 12, 13, 8, 0, 0)
    domains = ['google.com', 'microsoft.com', 'office365.com', 'windowsupdate.com', 'azure.com']
    for i in range(40):
        offset = random.randint(10, 300)
        base += timedelta(seconds=offset)
        entries.append({
            'timestamp': base.strftime('%H:%M:%S'),
            'domain': random.choice(domains),
            'type': 'A',
            'interval': offset,
            'anomaly': False
        })
    return entries


def generate_attack_traffic():
    entries = []
    base = datetime(2020, 12, 13, 8, 0, 0)
    c2_domain = 'avsvmcloud.com'
    normal_domains = ['google.com', 'microsoft.com', 'office365.com']
    beacon_interval = 30

    for i in range(50):
        if i % 5 == 0:
            offset = beacon_interval + random.randint(-2, 2)
            base += timedelta(seconds=offset)
            subdomain = f"{_encode_hostname()}.{c2_domain}"
            entries.append({
                'timestamp': base.strftime('%H:%M:%S'),
                'domain': subdomain,
                'type': 'A',
                'interval': offset,
                'anomaly': True,
                'reason': 'C2 beaconing — encoded hostname in subdomain'
            })
        else:
            offset = random.randint(15, 200)
            base += timedelta(seconds=offset)
            entries.append({
                'timestamp': base.strftime('%H:%M:%S'),
                'domain': random.choice(normal_domains),
                'type': 'A',
                'interval': offset,
                'anomaly': False
            })
    return entries


def _encode_hostname():
    chars = 'abcdefghijklmnopqrstuvwxyz0123456789'
    return ''.join(random.choices(chars, k=20))


def analyze(entries):
    beacon_intervals = [e['interval'] for e in entries if e.get('anomaly')]
    all_intervals = [e['interval'] for e in entries]

    if len(beacon_intervals) < 2:
        beacon_score = 0
        verdict = 'CLEAN'
    else:
        stdev = statistics.stdev(beacon_intervals)
        beacon_score = max(0, 100 - int(stdev * 3))
        verdict = 'BEACONING DETECTED' if beacon_score > 60 else 'SUSPICIOUS' if beacon_score > 30 else 'CLEAN'

    c2_domains = list({e['domain'] for e in entries if e.get('anomaly')})

    return {
        'total_queries': len(entries),
        'anomalous_queries': len([e for e in entries if e.get('anomaly')]),
        'beacon_score': beacon_score,
        'verdict': verdict,
        'c2_domains': c2_domains,
        'entries': entries
    }

import hashlib, hmac, json, os, time
from datetime import datetime

BUILD_DIR = os.path.join(os.path.dirname(__file__), '..', 'data', 'build')
BASELINE_FILE = os.path.join(os.path.dirname(__file__), '..', 'data', 'integrity_baseline.json')
HMAC_SECRET = b'solarshield-secret-2024'

alerts = []


def _sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        h.update(f.read())
    return h.hexdigest()


def _hmac_sign(file_hash):
    return hmac.new(HMAC_SECRET, file_hash.encode(), hashlib.sha256).hexdigest()


def build_baseline():
    baseline = {}
    for fname in os.listdir(BUILD_DIR):
        path = os.path.join(BUILD_DIR, fname)
        if os.path.isfile(path):
            fhash = _sha256(path)
            baseline[fname] = {
                'hash': fhash,
                'hmac': _hmac_sign(fhash),
                'signed_at': datetime.utcnow().isoformat() + 'Z'
            }
    with open(BASELINE_FILE, 'w') as f:
        json.dump(baseline, f, indent=2)
    return baseline


def load_baseline():
    if not os.path.exists(BASELINE_FILE):
        return build_baseline()
    with open(BASELINE_FILE) as f:
        return json.load(f)


def scan_build():
    baseline = load_baseline()
    results = []
    for fname in os.listdir(BUILD_DIR):
        path = os.path.join(BUILD_DIR, fname)
        if not os.path.isfile(path):
            continue
        current_hash = _sha256(path)
        if fname not in baseline:
            results.append({'file': fname, 'status': 'NEW', 'hash': current_hash, 'expected': None})
            continue
        expected = baseline[fname]
        hmac_ok = hmac.compare_digest(_hmac_sign(current_hash), expected['hmac'])
        if current_hash != expected['hash'] or not hmac_ok:
            alert = {
                'file': fname,
                'status': 'COMPROMISED',
                'hash': current_hash,
                'expected': expected['hash'],
                'timestamp': datetime.utcnow().isoformat() + 'Z'
            }
            results.append(alert)
            alerts.append(alert)
        else:
            results.append({'file': fname, 'status': 'CLEAN', 'hash': current_hash, 'expected': expected['hash']})
    return results


def simulate_attack():
    target = os.path.join(BUILD_DIR, 'SolarWinds.Orion.Core.BusinessLayer.dll')
    with open(target, 'ab') as f:
        f.write(b'\x00SUNBURST_PAYLOAD_INJECTED\x00')
    return scan_build()


def reset_build():
    global alerts
    alerts = []
    for fname in os.listdir(BUILD_DIR):
        path = os.path.join(BUILD_DIR, fname)
        with open(path, 'w') as f:
            f.write(f'SolarWinds {fname} - CLEAN BUILD\n')
    build_baseline()

import json, os, hashlib

IOC_FILE = os.path.join(os.path.dirname(__file__), '..', 'data', 'iocs.json')

_iocs = None


def _load():
    global _iocs
    if _iocs is None:
        with open(IOC_FILE) as f:
            _iocs = json.load(f)
    return _iocs


def check(value):
    value = value.strip().lower()
    iocs = _load()

    for entry in iocs['domains']:
        if value == entry['value'] or value.endswith('.' + entry['value']):
            return _hit('domain', entry, value)

    for entry in iocs['ips']:
        if value == entry['value']:
            return _hit('ip', entry, value)

    for entry in iocs['hashes']:
        if value == entry['value'].lower():
            return _hit('hash', entry, value)

    return {
        'verdict': 'CLEAN',
        'severity': 'none',
        'value': value,
        'type': _detect_type(value),
        'description': 'No match found in SolarWinds IOC database',
        'source': None
    }


def _hit(ioc_type, entry, value):
    return {
        'verdict': 'MALICIOUS',
        'severity': entry['severity'],
        'value': value,
        'type': ioc_type,
        'description': entry['description'],
        'source': entry['source']
    }


def _detect_type(value):
    if len(value) in (32, 40, 64):
        return 'hash'
    if all(c.isdigit() or c == '.' for c in value):
        return 'ip'
    return 'domain'


def get_all():
    iocs = _load()
    return {
        'total': len(iocs['domains']) + len(iocs['ips']) + len(iocs['hashes']),
        'domains': len(iocs['domains']),
        'ips': len(iocs['ips']),
        'hashes': len(iocs['hashes']),
        'entries': iocs
    }

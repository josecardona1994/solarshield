from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
import threading, time, os, sys

sys.path.insert(0, os.path.dirname(__file__))
import integrity, dns_analyzer, ioc_engine

app = Flask(__name__, template_folder='../templates', static_folder='../static')
app.secret_key = 'solarshield-2024'
socketio = SocketIO(app, cors_allowed_origins='*')

# Background integrity watcher
def _watcher():
    while True:
        results = integrity.scan_build()
        compromised = [r for r in results if r['status'] == 'COMPROMISED']
        if compromised:
            socketio.emit('integrity_alert', {'alerts': compromised})
        time.sleep(4)

watcher_thread = threading.Thread(target=_watcher, daemon=True)
watcher_thread.start()
integrity.build_baseline()


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route('/')
def dashboard():
    scan = integrity.scan_build()
    ioc_summary = ioc_engine.get_all()
    compromised = sum(1 for r in scan if r['status'] == 'COMPROMISED')
    return render_template('dashboard.html', scan=scan, compromised=compromised, ioc_summary=ioc_summary)


@app.route('/integrity')
def integrity_page():
    scan = integrity.scan_build()
    return render_template('integrity.html', scan=scan, alerts=integrity.alerts)


@app.route('/api/integrity/scan')
def api_scan():
    return jsonify(integrity.scan_build())


@app.route('/api/integrity/attack', methods=['POST'])
def api_attack():
    results = integrity.simulate_attack()
    return jsonify(results)


@app.route('/api/integrity/reset', methods=['POST'])
def api_reset():
    integrity.reset_build()
    return jsonify({'status': 'reset'})


@app.route('/dns')
def dns_page():
    return render_template('dns.html')


@app.route('/api/dns/clean')
def api_dns_clean():
    entries = dns_analyzer.generate_clean_traffic()
    return jsonify(dns_analyzer.analyze(entries))


@app.route('/api/dns/attack')
def api_dns_attack():
    entries = dns_analyzer.generate_attack_traffic()
    return jsonify(dns_analyzer.analyze(entries))


@app.route('/ioc')
def ioc_page():
    summary = ioc_engine.get_all()
    return render_template('ioc.html', summary=summary)


@app.route('/api/ioc/check', methods=['POST'])
def api_ioc_check():
    value = request.json.get('value', '')
    if not value:
        return jsonify({'error': 'No value provided'}), 400
    return jsonify(ioc_engine.check(value))


if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5001, debug=False)

"""Run:  python app.py   then open http://127.0.0.1:5000"""
import json
from flask import Flask, jsonify, request, render_template
import predict

app = Flask(__name__)


@app.get('/')
def home():
    return render_template('index.html')


@app.post('/api/scan')
def api_scan():
    d = request.get_json(silent=True) or {}
    text = (d.get('text') or '').strip()
    if not text:
        return jsonify(error='Nothing to scan.'), 400
    if len(text) > 5000:
        return jsonify(error='Input too long (max 5000 characters).'), 400
    r = predict.scan(text, 'msg' if d.get('mode') == 'msg' else 'url')
    return (jsonify(r), 200) if 'error' not in r else (jsonify(r), 422)


@app.get('/api/metrics')
def api_metrics():
    return jsonify(json.load(open('metrics.json')))


if __name__ == '__main__':
    app.run(debug=False)

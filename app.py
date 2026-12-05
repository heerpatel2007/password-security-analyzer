import socket, threading, webbrowser
from flask import Flask, jsonify, render_template, request
import analyzer as az

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1_000_000
body = lambda: request.get_json(silent=True) or {}


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/analyze")
def api_analyze():
    return jsonify(az.analyze(body().get("password", "")[:128]))


@app.post("/api/breach")
def api_breach():
    pw = body().get("password", "")
    return jsonify({"count": az.breach_count(pw) if pw else None})


@app.post("/api/generate")
def api_generate():
    d, mode = body(), body().get("mode", "random")
    items = []
    for _ in range(min(max(int(d.get("count", 1)), 1), 10)):
        if mode == "passphrase": pw = az.generate_passphrase(min(max(int(d.get("words", 4)), 3), 8), d.get("sep", "-"))
        elif mode == "pin": pw = az.generate_pin(min(max(int(d.get("length", 6)), 4), 12))
        elif mode == "pronounce": pw = az.generate_pronounceable(min(max(int(d.get("length", 14)), 8), 32))
        else: pw = az.generate_password(min(max(int(d.get("length", 16)), 8), 64), d.get("upper", True), d.get("digits", True), d.get("symbols", True))
        a = az.analyze(pw)
        items.append({"password": pw, **{k: a[k] for k in ("score", "label", "entropy", "crack_time")}})
    return jsonify({"items": items})


@app.post("/api/improve")
def api_improve():
    return jsonify([{"password": p, "score": az.analyze(p)["score"]} for p in az.harden(body().get("password", ""))])


@app.post("/api/dataset")
def api_dataset():
    return jsonify(az.analyze_dataset(body().get("csv", "")))


@app.post("/api/batch")
def api_batch():
    lines = [l.strip() for l in body().get("text", "").splitlines() if l.strip()]
    return jsonify(az.batch(lines))


@app.post("/api/policy")
def api_policy():
    d = body()
    return jsonify(az.check_policy(d.get("password", ""), d.get("policy", {})))


@app.post("/api/hash")
def api_hash():
    return jsonify(az.hash_all(body().get("text", "")))


def free_port(start=5000):
    for p in range(start, start + 20):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", p)) != 0: return p
    return start


if __name__ == "__main__":
    port = free_port()
    url = f"http://127.0.0.1:{port}"
    print(f"\n  Password Security Analyzer running at {url}\n  Opening your browser... (Ctrl+C to stop)\n")
    threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    app.run(port=port, debug=False)

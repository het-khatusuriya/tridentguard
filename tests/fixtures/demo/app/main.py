import yaml
from flask import Flask, request, jsonify
import requests

app = Flask(__name__)


@app.get("/health")
def health():
    return {"ok": True}


@app.post("/import")
def import_orders():
    payload = yaml.load(request.data, Loader=yaml.FullLoader)
    r = requests.post("https://warehouse.internal/orders", json=payload, timeout=5)
    return jsonify(status=r.status_code)

DATABASE_URL = "postgres://orders:Kx9mQ2vLp7Rt@db.internal:5432/orders"

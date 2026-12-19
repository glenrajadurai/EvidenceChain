import base64
import csv
import hashlib
import hmac
import io
import json
import os
import random
from datetime import datetime, timedelta, timezone
from flask import Flask, jsonify, render_template, request

app = Flask(__name__)

VAULT_SECRET = os.environ.get("VAULT_SECRET", "dev-secret-key").encode("utf-8")


def canonical_json(data: dict) -> str:
    """Serialize a dictionary deterministically for HMAC signing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def sign_block(block_payload: dict) -> str:
    """Compute HMAC-SHA256 signature over a canonicalized block payload."""
    message = canonical_json(block_payload).encode("utf-8")
    return hmac.new(VAULT_SECRET, message, hashlib.sha256).hexdigest()


def verify_manifest_and_file(file_bytes: bytes, manifest: dict) -> tuple[bool, list[str], str]:
    """
    Verify file SHA-256 against manifest.initial_sha256 and validate every
    prev_hash link and HMAC-SHA256 signature in the audit chain.
    """
    reasons: list[str] = []
    computed_sha256 = hashlib.sha256(file_bytes).hexdigest()

    if not isinstance(manifest, dict):
        return False, ["Manifest must be a valid JSON object."], computed_sha256

    expected_sha256 = manifest.get("initial_sha256")
    if not expected_sha256:
        reasons.append("Manifest is missing 'initial_sha256'.")
    elif not hmac.compare_digest(computed_sha256, expected_sha256):
        reasons.append(
            f"File SHA-256 mismatch: expected {expected_sha256[:16]}..., got {computed_sha256[:16]}..."
        )

    chain = manifest.get("chain")
    if not isinstance(chain, list) or len(chain) == 0:
        reasons.append("Manifest 'chain' must be a non-empty list.")
        return False, reasons, computed_sha256

    prev_sig = "0" * 64
    for idx, block in enumerate(chain):
        if not isinstance(block, dict):
            reasons.append(f"Block #{idx} is not a valid object.")
            continue

        block_prev = block.get("prev_hash")
        if block_prev != prev_sig:
            reasons.append(
                f"Block #{idx} prev_hash mismatch (broken chain link)."
            )

        sig = block.get("signature")
        if not sig or not isinstance(sig, str):
            reasons.append(f"Block #{idx} is missing a valid signature.")
            prev_sig = ""
            continue

        payload = {k: v for k, v in block.items() if k != "signature"}
        expected_sig = sign_block(payload)
        if not hmac.compare_digest(sig, expected_sig):
            reasons.append(
                f"Block #{idx} ({block.get('action', 'UNKNOWN')}) HMAC signature is invalid."
            )

        prev_sig = sig

    return len(reasons) == 0, reasons, computed_sha256


def generate_synthetic_evidence(case_id: str, creator: str, data_type: str) -> tuple[str, bytes, str]:
    """Generate realistic mock JSON or CSV evidence bytes in memory."""
    now = datetime.now(timezone.utc)
    safe_case = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in case_id.strip()) or "CASE"
    timestamp_slug = now.strftime("%Y%m%dT%H%M%SZ")

    if data_type == "Network Access Log":
        filename = f"{safe_case}_network_log_{timestamp_slug}.json"
        events = []
        actions = ["ALLOW", "DENY", "AUTH_SUCCESS", "AUTH_FAIL", "TLS_HANDSHAKE"]
        ports = [22, 80, 443, 3306, 5432, 8080]
        for i in range(8):
            ts = (now - timedelta(minutes=15 - i * 2)).isoformat()
            events.append({
                "event_id": f"NET-{1000 + i}",
                "timestamp": ts,
                "src_ip": f"10.24.{random.randint(1, 254)}.{random.randint(10, 240)}",
                "dst_ip": f"172.16.0.{random.randint(2, 50)}",
                "dst_port": random.choice(ports),
                "protocol": "TCP",
                "action": random.choice(actions),
                "bytes_transferred": random.randint(256, 65536),
            })
        payload = {
            "case_id": case_id,
            "collected_by": creator,
            "data_type": data_type,
            "generated_at": now.isoformat(),
            "records": events,
        }
        return filename, json.dumps(payload, indent=2).encode("utf-8"), "application/json"

    if data_type == "Financial Transaction Record":
        filename = f"{safe_case}_financial_ledger_{timestamp_slug}.csv"
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["tx_id", "timestamp", "from_account", "to_account", "amount_usd", "currency", "status"])
        statuses = ["SETTLED", "FLAGGED", "PENDING_REVIEW", "SETTLED"]
        for i in range(8):
            ts = (now - timedelta(hours=8 - i)).isoformat()
            writer.writerow([
                f"TX-{90000 + i}",
                ts,
                f"ACCT-{random.randint(100000, 999999)}",
                f"ACCT-{random.randint(100000, 999999)}",
                f"{random.uniform(120.0, 24500.0):.2f}",
                "USD",
                random.choice(statuses),
            ])
        return filename, buf.getvalue().encode("utf-8"), "text/csv"

    # Default: Device Telemetry
    filename = f"{safe_case}_device_telemetry_{timestamp_slug}.json"
    readings = []
    for i in range(8):
        ts = (now - timedelta(minutes=40 - i * 5)).isoformat()
        readings.append({
            "seq": i + 1,
            "timestamp": ts,
            "device_id": f"DEV-{safe_case.upper()}-01",
            "cpu_temp_c": round(random.uniform(38.5, 72.4), 2),
            "battery_pct": max(5, 98 - i * 3),
            "gps_lat": round(37.7749 + random.uniform(-0.01, 0.01), 6),
            "gps_lon": round(-122.4194 + random.uniform(-0.01, 0.01), 6),
            "integrity_flag": "OK",
        })
    payload = {
        "case_id": case_id,
        "collected_by": creator,
        "data_type": data_type,
        "generated_at": now.isoformat(),
        "telemetry": readings,
    }
    return filename, json.dumps(payload, indent=2).encode("utf-8"), "application/json"


@app.route("/", methods=["GET"])
def index():
    return render_template("index.html")


@app.route("/api/generate", methods=["POST"])
def api_generate():
    data = request.get_json(silent=True) or request.form
    case_id = (data.get("case_id") or "").strip()
    creator = (data.get("creator") or "").strip()
    data_type = (data.get("data_type") or "Network Access Log").strip()

    if not case_id or not creator:
        return jsonify({"error": "Both 'case_id' and 'creator' are required."}), 400

    filename, file_bytes, mime_type = generate_synthetic_evidence(case_id, creator, data_type)
    file_sha256 = hashlib.sha256(file_bytes).hexdigest()
    now_iso = datetime.now(timezone.utc).isoformat()

    genesis_payload = {
        "index": 0,
        "action": "CREATED",
        "timestamp": now_iso,
        "actor": creator,
        "holder": creator,
        "notes": f"Synthetic {data_type} generated for case {case_id}.",
        "prev_hash": "0" * 64,
    }
    genesis_block = {**genesis_payload, "signature": sign_block(genesis_payload)}

    manifest = {
        "vault_version": "1.0",
        "case_id": case_id,
        "filename": filename,
        "data_type": data_type,
        "initial_sha256": file_sha256,
        "created_at": now_iso,
        "chain": [genesis_block],
    }

    return jsonify({
        "filename": filename,
        "mime_type": mime_type,
        "content_b64": base64.b64encode(file_bytes).decode("ascii"),
        "manifest_filename": f"{filename}.manifest.json",
        "manifest": manifest,
    })


@app.route("/api/transfer", methods=["POST"])
def api_transfer():
    evidence_file = request.files.get("evidence_file")
    manifest_file = request.files.get("manifest_file")
    current_holder = (request.form.get("current_holder") or "").strip()
    new_holder = (request.form.get("new_holder") or "").strip()

    if not evidence_file or not manifest_file:
        return jsonify({"error": "Both evidence_file and manifest_file are required."}), 400
    if not current_holder or not new_holder:
        return jsonify({"error": "Both current_holder and new_holder are required."}), 400

    file_bytes = evidence_file.read()
    try:
        manifest = json.loads(manifest_file.read().decode("utf-8"))
    except Exception:
        return jsonify({"error": "Invalid manifest.json: could not parse JSON."}), 400

    is_valid, reasons, _ = verify_manifest_and_file(file_bytes, manifest)
    if not is_valid:
        return jsonify({
            "error": "Tampering detected! Custody transfer rejected.",
            "reasons": reasons,
        }), 400

    last_block = manifest["chain"][-1]
    now_iso = datetime.now(timezone.utc).isoformat()
    transfer_payload = {
        "index": len(manifest["chain"]),
        "action": "TRANSFER",
        "timestamp": now_iso,
        "from_holder": current_holder,
        "holder": new_holder,
        "notes": f"Custody transferred from {current_holder} to {new_holder}.",
        "prev_hash": last_block["signature"],
    }
    transfer_block = {**transfer_payload, "signature": sign_block(transfer_payload)}

    updated_manifest = dict(manifest)
    updated_manifest["chain"] = [*manifest["chain"], transfer_block]

    base_name = manifest.get("filename") or evidence_file.filename or "evidence"
    return jsonify({
        "manifest_filename": f"{base_name}.manifest.json",
        "manifest": updated_manifest,
    })


@app.route("/api/verify", methods=["POST"])
def api_verify():
    evidence_file = request.files.get("evidence_file")
    manifest_file = request.files.get("manifest_file")

    if not evidence_file or not manifest_file:
        return jsonify({"error": "Both evidence_file and manifest_file are required."}), 400

    file_bytes = evidence_file.read()
    try:
        manifest = json.loads(manifest_file.read().decode("utf-8"))
    except Exception:
        return jsonify({
            "verified": False,
            "status": "TAMPERED",
            "reasons": ["Invalid manifest.json: could not parse JSON."],
            "computed_sha256": hashlib.sha256(file_bytes).hexdigest(),
            "expected_sha256": None,
            "manifest": None,
        })

    is_valid, reasons, computed_sha256 = verify_manifest_and_file(file_bytes, manifest)
    return jsonify({
        "verified": is_valid,
        "status": "VERIFIED" if is_valid else "TAMPERED",
        "reasons": reasons,
        "computed_sha256": computed_sha256,
        "expected_sha256": manifest.get("initial_sha256") if isinstance(manifest, dict) else None,
        "manifest": manifest,
    })


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)

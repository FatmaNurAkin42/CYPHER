import csv
import io
import ipaddress
import subprocess
from flask import Blueprint, request, jsonify, Response, current_app
from backend.models import AlertManager, BlacklistManager

api_bp = Blueprint("api", __name__)


def _detector():
    return getattr(current_app, "detector", None)


def _capture_engine():
    return getattr(current_app, "capture_engine", None)


def _valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


@api_bp.route("/api/alerts", methods=["GET"])
def get_alerts():
    limit = request.args.get("limit", 100, type=int)
    page = request.args.get("page", 1, type=int)
    alert_type = request.args.get("type")
    severity = request.args.get("severity")
    search = request.args.get("search")

    if any([alert_type, severity, search]):
        alerts, total = AlertManager.search_alerts(
            alert_type=alert_type,
            severity=severity,
            search=search,
            page=page,
            per_page=limit,
        )
        return jsonify({"alerts": alerts, "total": total, "page": page})
    else:
        alerts = AlertManager.get_recent_alerts(limit)
        return jsonify(alerts)


@api_bp.route("/api/alerts/types", methods=["GET"])
def alert_types():
    return jsonify(AlertManager.get_distinct_types())


@api_bp.route("/api/alerts/timeline", methods=["GET"])
def alert_timeline():
    minutes = request.args.get("minutes", 30, type=int)
    data = AlertManager.get_alert_timeline(minutes)
    return jsonify(data)


@api_bp.route("/api/alerts/export", methods=["GET"])
def export_alerts():
    alert_type = request.args.get("type")
    severity = request.args.get("severity")
    search = request.args.get("search")
    alerts, _ = AlertManager.search_alerts(
        alert_type=alert_type, severity=severity,
        search=search, page=1, per_page=10000,
    )

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID", "Type", "Severity", "Source IP", "Dest IP", "Dest Port", "Description", "Timestamp", "Read"])
    for a in alerts:
        writer.writerow([
            a["id"], a["type"], a["severity"], a["source_ip"],
            a["dest_ip"], a["dest_port"], a["description"],
            a["timestamp"], a["is_read"],
        ])
    csv_bytes = output.getvalue().encode("utf-8-sig")

    return Response(
        csv_bytes,
        mimetype="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": "attachment; filename=netshield_alerts.csv",
            "Content-Length": str(len(csv_bytes)),
        },
    )


@api_bp.route("/api/alerts/<int:alert_id>/read", methods=["PUT"])
def mark_alert_read(alert_id):
    AlertManager.mark_read(alert_id)
    return jsonify({"status": "ok"})


@api_bp.route("/api/alerts", methods=["DELETE"])
def clear_alerts():
    AlertManager.clear_all()
    return jsonify({"status": "ok"})

@api_bp.route("/api/alerts/count", methods=["GET"])
def alert_count():
    count = AlertManager.get_alert_count()
    return jsonify({"count": count})


@api_bp.route("/api/blacklist", methods=["GET"])
def get_blacklist():
    return jsonify(BlacklistManager.get_all())


@api_bp.route("/api/blacklist", methods=["POST"])
def add_blacklist():
    data = request.get_json()
    if not data or "ip" not in data:
        return jsonify({"error": "IP adresi gerekli"}), 400
    ip = data["ip"].strip()
    if not _valid_ip(ip):
        return jsonify({"error": "Gecerli bir IP adresi gerekli"}), 400
    desc = data.get("description", "")
    if BlacklistManager.add(ip, desc):
        return jsonify({"status": "ok", "ip": ip})
    return jsonify({"error": "IP zaten listede"}), 409


@api_bp.route("/api/blacklist/<int:ip_id>", methods=["DELETE"])
def remove_blacklist(ip_id):
    BlacklistManager.remove(ip_id)
    return jsonify({"status": "ok"})


@api_bp.route("/api/stats", methods=["GET"])
def get_stats():
    from backend.models import TrafficStatsManager
    stats = TrafficStatsManager.get_recent(120)
    return jsonify(stats)


@api_bp.route("/api/capture/status", methods=["GET"])
def capture_status():
    engine = _capture_engine()
    if not engine:
        return jsonify({"running": False, "capture_ready": False, "last_error": "Capture engine unavailable"}), 503
    return jsonify(engine.get_status())


@api_bp.route("/api/map/data", methods=["GET"])
def map_data():
    detector = _detector()
    if not detector:
        return jsonify({"flows": [], "geo_cache": {}})
    return jsonify(detector.get_map_data())

@api_bp.route("/api/devices", methods=["GET"])
def get_devices():
    detector = _detector()
    if not detector:
        return jsonify([])
    return jsonify(detector.get_devices())


@api_bp.route("/api/devices/<ip>/connections", methods=["GET"])
def get_device_connections(ip):
    detector = _detector()
    if not detector:
        return jsonify([])
    return jsonify(detector.get_device_connections(ip))


def _fw_rule_name(ip):
    return f"NetShield_Block_{ip.replace('.', '_')}"

def _add_fw_rule(ip):
    name = _fw_rule_name(ip)
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "add", "rule",
         f"name={name}", "dir=in", "action=block",
         f"remoteip={ip}", "enable=yes"],
        capture_output=True, text=True, timeout=10
    )
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "add", "rule",
         f"name={name}_out", "dir=out", "action=block",
         f"remoteip={ip}", "enable=yes"],
        capture_output=True, text=True, timeout=10
    )

def _remove_fw_rule(ip):
    name = _fw_rule_name(ip)
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule",
         f"name={name}"],
        capture_output=True, text=True, timeout=10
    )
    subprocess.run(
        ["netsh", "advfirewall", "firewall", "delete", "rule",
         f"name={name}_out"],
        capture_output=True, text=True, timeout=10
    )

@api_bp.route("/api/monitor/start", methods=["POST"])
def monitor_start():
    engine = _capture_engine()
    if engine and not engine.is_capture_ready():
        return jsonify({
            "status": "error",
            "error": "Packet capture is not ready",
            "capture": engine.get_status(),
        }), 409
    det = _detector()
    if det:
        det.start_monitor_all()
    return jsonify({"status": "ok"})

@api_bp.route("/api/monitor/stop", methods=["POST"])
def monitor_stop():
    det = _detector()
    if det:
        det.stop_monitor_all()
    return jsonify({"status": "ok"})

@api_bp.route("/api/monitor/status", methods=["GET"])
def monitor_status():
    det = _detector()
    if det:
        return jsonify({"monitoring": det._monitor_all})
    return jsonify({"monitoring": False})

@api_bp.route("/api/devices/<path:ip>/block", methods=["POST"])
def block_device(ip):
    if not _valid_ip(ip):
        return jsonify({"error": "Invalid IP address"}), 400
    BlacklistManager.add(ip, "Manually blocked from devices page")
    _add_fw_rule(ip)
    det = _detector()
    if det:
        det.start_arp_spoof(ip)
    return jsonify({"status": "ok", "ip": ip})


@api_bp.route("/api/devices/<path:ip>/unblock", methods=["POST"])
def unblock_device(ip):
    if not _valid_ip(ip):
        return jsonify({"error": "Invalid IP address"}), 400
    items = BlacklistManager.get_all()
    for item in items:
        if item["ip_address"] == ip:
            BlacklistManager.remove(item["id"])
            _remove_fw_rule(ip)
            det = _detector()
            if det:
                det.stop_arp_spoof(ip)
            return jsonify({"status": "ok", "ip": ip})
    return jsonify({"error": "IP not in blacklist"}), 404


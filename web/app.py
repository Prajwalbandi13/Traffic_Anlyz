"""
Web UI + API for live packet capture, incident triage, host inventory, and reporting.
"""

from flask import Flask, jsonify, render_template, request

from analysis.engine import analyze_current_flows, calculate_risk_from_alerts, risk_level_for_score
from capture.controller import get_status, restart_capture, start_capture, stop_capture
from detection.ml_based import MIN_TRAIN_SAMPLES
from preprocessing.feature_extractor import FEATURE_WINDOW
from preprocessing.flow_builder import TIME_WINDOW
from storage.database import (
    build_report_summary,
    clear_packets_and_alerts,
    fetch_alert_by_id,
    fetch_alert_status_breakdown,
    fetch_alert_timeline,
    fetch_alerts,
    fetch_dashboard_summary,
    fetch_host_details,
    fetch_host_inventory,
    fetch_protocol_mix,
    fetch_recent_packets,
    fetch_top_domains,
    fetch_traffic_timeline,
    initialize_database,
    update_alert,
    upsert_host_profile,
)


app = Flask(__name__, template_folder="templates", static_folder="static")
initialize_database()

LIVE_RISK_WINDOW_SECONDS = 3


def _range_seconds(default=3600):
    try:
        return max(int(request.args.get("range", default)), 300)
    except (TypeError, ValueError):
        return default


def _limit(default=50, maximum=10000):
    try:
        return min(max(int(request.args.get("limit", default)), 1), maximum)
    except (TypeError, ValueError):
        return default


def _bucket_for_range(range_seconds):
    if range_seconds <= 3600:
        return 60
    if range_seconds <= 6 * 3600:
        return 300
    if range_seconds <= 24 * 3600:
        return 900
    return 3600


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analysis")
def analysis_page():
    return render_template("analysis.html")


@app.route("/api/status")
def status():
    return jsonify(get_status())


@app.route("/api/start", methods=["POST"])
def api_start():
    started = start_capture()
    return jsonify({"started": started, "status": get_status()})


@app.route("/api/stop", methods=["POST"])
def api_stop():
    stopped = stop_capture()
    return jsonify({"stopped": stopped, "status": get_status()})


@app.route("/api/restart", methods=["POST"])
def api_restart():
    payload = request.get_json(silent=True) or {}
    running = restart_capture(clear_history=bool(payload.get("clear_history")))
    return jsonify({"running": running, "status": get_status()})


@app.route("/api/history/reset", methods=["POST"])
def api_reset_history():
    payload = request.get_json(silent=True) or {}
    clear_packets_and_alerts(clear_features=bool(payload.get("clear_features")))
    return jsonify({"cleared": True, "status": get_status()})


@app.route("/api/packets")
def packets():
    return jsonify(
        fetch_recent_packets(
            limit=_limit(default=60, maximum=60),
            range_seconds=_range_seconds(),
            query=request.args.get("query"),
            protocol=request.args.get("protocol"),
        )
    )


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    result = analyze_current_flows(store_alerts=True)
    result["parameters"] = [
        {"id": 1, "name": "Flow Time Window (seconds)", "value": TIME_WINDOW},
        {"id": 2, "name": "Feature Window (seconds)", "value": FEATURE_WINDOW},
        {"id": 3, "name": "ML Min Training Samples", "value": MIN_TRAIN_SAMPLES},
    ]
    result["capture_status"] = get_status()
    return jsonify(result)


@app.route("/api/dashboard")
def api_dashboard():
    range_seconds = _range_seconds()
    query = request.args.get("query")
    protocol = request.args.get("protocol")
    severity = request.args.get("severity")
    alert_status = request.args.get("alert_status")

    live_analysis = analyze_current_flows(
        store_alerts=False,
        persist_features_for_ml=False,
        auto_train_ml=False,
    )
    summary = fetch_dashboard_summary(range_seconds)
    live_risk_summary = fetch_dashboard_summary(LIVE_RISK_WINDOW_SECONDS)
    visible_alerts = fetch_alerts(
        limit=_limit(default=100, maximum=500),
        range_seconds=range_seconds,
        status=alert_status,
        severity=severity,
        query=query,
    )
    risk_alerts = _dedupe_risk_alerts(
        live_analysis["rule_alerts"] + live_analysis["stat_alerts"]
    )
    risk_score, risk_level, risk_breakdown = _calculate_live_dashboard_risk(
        live_risk_summary,
        LIVE_RISK_WINDOW_SECONDS,
        risk_alerts,
    )
    return jsonify(
        {
            "status": get_status(),
            "range_seconds": range_seconds,
            "summary": summary,
            "risk": {
                "score": risk_score,
                "level": risk_level,
                "detector_breakdown": risk_breakdown,
                "window_seconds": LIVE_RISK_WINDOW_SECONDS,
                "threat_insights": live_analysis["threat_insights"],
            },
            "alerts": visible_alerts[:20],
            "status_breakdown": fetch_alert_status_breakdown(range_seconds),
            "hosts": fetch_host_inventory(
                range_seconds=range_seconds,
                limit=_limit(default=12, maximum=100),
                query=query,
            ),
            "packets": fetch_recent_packets(
                limit=_limit(default=50, maximum=10000),
                range_seconds=range_seconds,
                query=query,
                protocol=protocol,
            ),
            "traffic_timeline": fetch_traffic_timeline(
                range_seconds=range_seconds, bucket_seconds=_bucket_for_range(range_seconds)
            ),
            "alert_timeline": fetch_alert_timeline(
                range_seconds=range_seconds, bucket_seconds=_bucket_for_range(range_seconds)
            ),
            "protocol_mix": fetch_protocol_mix(range_seconds),
            "top_domains": fetch_top_domains(range_seconds, limit=8),
        }
    )


def _dedupe_risk_alerts(alerts):
    seen = set()
    deduped = []
    for alert in alerts:
        key = (
            alert.get("type"),
            alert.get("src_ip"),
            alert.get("dst_ip"),
            alert.get("time_window") or alert.get("last_seen") or alert.get("timestamp"),
        )
        if key in seen:
            continue
        seen.add(key)
        deduped.append(alert)
    return deduped


def _calculate_live_dashboard_risk(summary, range_seconds, alerts):
    alert_score, _alert_level, breakdown = calculate_risk_from_alerts(alerts)
    traffic_score, traffic_breakdown = _traffic_risk_score(summary, range_seconds)

    score = traffic_score + (alert_score * 0.8)

    score = int(min(round(score), 100))
    breakdown["alert_score"] = int(round(alert_score))
    breakdown["traffic_score"] = int(round(traffic_score))
    breakdown.update(traffic_breakdown)
    return score, risk_level_for_score(score), breakdown


def _traffic_risk_score(summary, range_seconds):
    packet_count = float(summary.get("packet_count") or 0)
    total_bytes = float(summary.get("total_bytes") or 0)
    host_touch_count = float(summary.get("host_touch_count") or 0)
    unique_domains = float(summary.get("unique_domains") or 0)
    seconds = max(float(range_seconds or 1), 1.0)

    packet_rate = packet_count / seconds
    byte_rate = total_bytes / seconds

    packet_component = min(packet_rate * 9, 32)
    byte_component = min(byte_rate / 2048, 18)
    host_component = min(host_touch_count * 2, 12)
    domain_component = min(unique_domains * 2, 8)

    score = packet_component + byte_component + host_component + domain_component
    return min(score, 70), {
        "packet_rate": round(packet_rate, 3),
        "byte_rate": round(byte_rate, 1),
        "traffic_packet_score": int(round(packet_component)),
        "traffic_byte_score": int(round(byte_component)),
        "traffic_host_score": int(round(host_component)),
        "traffic_domain_score": int(round(domain_component)),
    }


@app.route("/api/alerts")
def api_alerts():
    return jsonify(
        fetch_alerts(
            limit=_limit(default=100, maximum=500),
            range_seconds=_range_seconds(default=24 * 3600),
            status=request.args.get("status"),
            severity=request.args.get("severity"),
            query=request.args.get("query"),
        )
    )


@app.route("/api/alerts/<int:alert_id>")
def api_alert_detail(alert_id):
    alert = fetch_alert_by_id(alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    return jsonify(alert)


@app.route("/api/alerts/<int:alert_id>", methods=["PATCH"])
def api_update_alert(alert_id):
    payload = request.get_json(silent=True) or {}
    alert = update_alert(
        alert_id,
        status=payload.get("status"),
        owner=payload.get("owner"),
        notes=payload.get("notes"),
        resolution=payload.get("resolution"),
    )
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    return jsonify(alert)


@app.route("/api/hosts")
def api_hosts():
    return jsonify(
        fetch_host_inventory(
            range_seconds=_range_seconds(default=24 * 3600),
            limit=_limit(default=100, maximum=500),
            query=request.args.get("query"),
        )
    )


@app.route("/api/hosts/<path:host_ip>")
def api_host_detail(host_ip):
    return jsonify(fetch_host_details(host_ip, range_seconds=_range_seconds(default=24 * 3600)))


@app.route("/api/hosts/<path:host_ip>", methods=["PATCH"])
def api_host_update(host_ip):
    payload = request.get_json(silent=True) or {}
    profile = upsert_host_profile(
        host_ip,
        display_name=payload.get("display_name", ""),
        role=payload.get("role", ""),
        owner=payload.get("owner", ""),
        notes=payload.get("notes", ""),
        is_allowlisted=bool(payload.get("is_allowlisted")),
    )
    return jsonify(profile)


@app.route("/api/trends")
def api_trends():
    range_seconds = _range_seconds(default=24 * 3600)
    bucket_seconds = _bucket_for_range(range_seconds)
    return jsonify(
        {
            "range_seconds": range_seconds,
            "traffic_timeline": fetch_traffic_timeline(range_seconds, bucket_seconds),
            "alert_timeline": fetch_alert_timeline(range_seconds, bucket_seconds),
            "protocol_mix": fetch_protocol_mix(range_seconds),
            "top_domains": fetch_top_domains(range_seconds, limit=10),
            "status_breakdown": fetch_alert_status_breakdown(range_seconds),
        }
    )


@app.route("/api/report/summary")
def api_report_summary():
    return jsonify(build_report_summary(range_seconds=_range_seconds(default=24 * 3600)))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)

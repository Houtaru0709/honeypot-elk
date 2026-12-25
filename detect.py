import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

ES = "http://localhost:9200"
TOKEN = os.getenv("TG_TOKEN")
CHAT = os.getenv("TG_CHAT")


def call(method, path, body):
    request = urllib.request.Request(
        ES + path, data=json.dumps(body).encode(), method=method,
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)


def search(condition, sub_aggs=None):
    ips = {"terms": {"field": "cowrie.src_ip.keyword", "size": 50}}
    if sub_aggs:
        ips["aggs"] = sub_aggs
    filters = [{"range": {"@timestamp": {"gte": "now-5m"}}}, condition]
    result = call("POST", "/cowrie-*/_search", {
        "size": 0, "query": {"bool": {"filter": filters}}, "aggs": {"ips": ips}})
    return result.get("aggregations", {}).get("ips", {}).get("buckets", [])


def notify(text):
    if not (TOKEN and CHAT):
        return
    body = urllib.parse.urlencode({"chat_id": CHAT, "text": text}).encode()
    try:
        urllib.request.urlopen(
            f"https://api.telegram.org/bot{TOKEN}/sendMessage", data=body, timeout=5)
    except OSError as error:
        print("Không gửi được Telegram:", error)


def alert(rule, severity, ip, count):
    key = f"{rule}-{ip}-{int(time.time() // 300)}"
    try:
        call("PUT", f"/honeypot-alerts/_create/{key}", {
            "@timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "rule": rule, "severity": severity, "ip": ip, "count": count})
    except urllib.error.HTTPError as error:
        if error.code == 409:  # đã báo rồi
            return
        raise
    message = f"[{severity}] {rule} từ {ip} ({count})"
    print(message)
    notify(message)


RULES = [
    ("BRUTE_FORCE", "Cao", 5, {"terms": {"cowrie.eventid.keyword": [
        "cowrie.login.failed", "cowrie.login.success", "web.login"]}}),
    ("LENH_NGUY_HIEM", "Cao", 1, {"query_string": {
        "default_field": "cowrie.input",
        "query": "wget OR curl OR chmod OR passwd OR shadow"}}),
    ("TAI_FILE", "Cao", 1, {"term": {
        "cowrie.eventid.keyword": "cowrie.session.file_download"}}),
    ("TAN_CONG_WEB", "Trung bình", 1, {"exists": {"field": "cowrie.attack"}}),
]

print("Đang theo dõi, nhấn Ctrl+C để dừng")
while True:
    try:
        for rule, severity, limit, condition in RULES:
            for bucket in search(condition):
                if bucket["doc_count"] >= limit:
                    alert(rule, severity, bucket["key"], bucket["doc_count"])
        services = {"services": {"cardinality": {"field": "cowrie.protocol.keyword"}}}
        for bucket in search({"exists": {"field": "cowrie.protocol"}}, services):
            count = bucket["services"]["value"]
            if count >= 3:
                alert("QUET_DICH_VU", "Trung bình", bucket["key"], count)
    except urllib.error.URLError as error:
        print("Lỗi khi gọi Elasticsearch:", error)
    time.sleep(30)

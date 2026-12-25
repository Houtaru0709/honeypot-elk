# Honeypot phát hiện tấn công

Cowrie + web giả, Filebeat, Logstash, Elasticsearch, Kibana và bộ phát hiện Python.

## Chạy
    docker compose up -d --build
    python detect.py

Dashboard: http://localhost:5601

**Chỉ dùng trong môi trường lab, không mở ra Internet.**
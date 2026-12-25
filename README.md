# Honeypot ELK — Hệ thống Thu thập và Phân tích Hành vi Tấn công

## Giới thiệu
Dự án **Honeypot ELK** được xây dựng nhằm triển khai một hệ thống bẫy (honeypot) hoàn chỉnh để thu thập, xử lý, phát hiện và trực quan hóa các hành vi tấn công mạng (đặc biệt là tấn công SSH/Telnet). Toàn bộ hệ thống được đóng gói và triển khai dễ dàng thông qua **Docker Compose**.

## Kiến trúc và Công nghệ sử dụng
- **Cowrie**: Honeypot mô phỏng dịch vụ SSH/Telnet để thu hút kẻ tấn công, ghi lại thông tin đăng nhập (brute-force) và các câu lệnh thực thi.
- **Filebeat**: Thu thập log từ Cowrie theo thời gian thực và chuyển tiếp về Logstash.
- **Logstash**: Xử lý, phân tích cú pháp (parse) và chuẩn hóa dữ liệu log trước khi đẩy vào Elasticsearch.
- **Elasticsearch & Kibana (ELK Stack)**: Lưu trữ, lập chỉ mục dữ liệu và trực quan hóa hành vi tấn công thông qua Dashboard.
- **Python (`detect.py`)**: Script hỗ trợ phân tích và phát hiện các hành vi/mẫu tấn công bất thường từ dữ liệu thu thập được.
- **Web Dashboard (`web/`)**: Giao diện web hỗ trợ theo dõi và quản lý hệ thống.
- **Docker & Docker Compose**: Container hóa toàn bộ các dịch vụ, đảm bảo tính đồng nhất khi triển khai.

## Cấu trúc thư mục
```text
honeypot-elk/
├── cowrie/                 # Cấu hình Cowrie (userdb.txt, ...)
├── filebeat/               # Cấu hình thu thập log (filebeat.yml)
├── logstash/
│   └── pipeline/           # Pipeline xử lý log (cowrie.conf)
├── web/                    # Mã nguồn giao diện web (app.py, Dockerfile)
├── detect.py               # Script phân tích & phát hiện hành vi tấn công
├── docker-compose.yml      # File khởi chạy toàn bộ hệ thống
└── README.md               # Tài liệu hướng dẫn

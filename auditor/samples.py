"""Curated defensive sample inputs for testing and demonstration."""

SAMPLES: list[dict[str, str]] = [
    {
        "id": "firewall-ufw",
        "mode": "firewall",
        "title_en": "UFW / iptables Firewall Rules",
        "title_ar": "قواعد جدار ناري (UFW / iptables)",
        "content": """# UFW Status Export
Status: active
Default: allow (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
23/tcp                     ALLOW IN    Anywhere
445/tcp                    ALLOW IN    0.0.0.0/0
3389/tcp                   ALLOW IN    Anywhere
443/tcp                    ALLOW IN    Anywhere
3306/tcp                   ALLOW IN    10.20.0.0/16
""",
    },
    {
        "id": "ports-ss",
        "mode": "ports",
        "title_en": "Open Ports (ss / netstat)",
        "title_ar": "المنافذ المفتوحة (ss / netstat)",
        "content": """Netid  State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process
tcp    LISTEN  0       128      0.0.0.0:22            0.0.0.0:*          users:(("sshd",pid=812,fd=3))
tcp    LISTEN  0       128      0.0.0.0:6379          0.0.0.0:*          users:(("redis-server",pid=901,fd=6))
tcp    LISTEN  0       128      0.0.0.0:2375          0.0.0.0:*          users:(("dockerd",pid=1120,fd=5))
tcp    LISTEN  0       128      127.0.0.1:5432        0.0.0.0:*          users:(("postgres",pid=1230,fd=4))
tcp    LISTEN  0       128      0.0.0.0:27017         0.0.0.0:*          users:(("mongod",pid=1412,fd=8))
tcp    LISTEN  0       128      0.0.0.0:80            0.0.0.0:*          users:(("nginx",pid=1500,fd=7))
""",
    },
    {
        "id": "config-hardening",
        "mode": "config",
        "title_en": "SSH & Router Config Audit",
        "title_ar": "تدقيق إعدادات SSH والموجه",
        "content": """# /etc/ssh/sshd_config snippet
Port 22
Protocol 1
PermitRootLogin yes
PasswordAuthentication yes
PermitEmptyPasswords yes

! Cisco IOS Router Snippet
hostname Edge-GW-01
enable password cisco123
ip http server
snmp-server community public RO
line vty 0 4
 transport input telnet ssh
""",
    },
    {
        "id": "logs-auth-ufw",
        "mode": "logs",
        "title_en": "Auth & Firewall Drop Logs",
        "title_ar": "سجلات الدخول والجدار الناري",
        "content": """Dec 07 14:11:02 gw sshd[4412]: Failed password for root from 203.0.113.45 port 51234 ssh2
Dec 07 14:11:04 gw sshd[4412]: Failed password for root from 203.0.113.45 port 51235 ssh2
Dec 07 14:11:06 gw sshd[4412]: Failed password for root from 203.0.113.45 port 51236 ssh2
Dec 07 14:11:09 gw sshd[4412]: Failed password for invalid user admin from 203.0.113.45 port 51239 ssh2
Dec 07 14:11:11 gw sshd[4412]: Failed password for invalid user deploy from 203.0.113.45 port 51240 ssh2
Dec 07 14:11:13 gw sshd[4412]: Failed password for invalid user test from 203.0.113.45 port 51241 ssh2
Dec 07 14:12:01 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.88 DST=10.0.0.5 PROTO=TCP SPT=44112 DPT=445
Dec 07 14:12:02 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.88 DST=10.0.0.5 PROTO=TCP SPT=44113 DPT=3389
Dec 07 14:12:04 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.88 DST=10.0.0.5 PROTO=TCP SPT=44114 DPT=23
Dec 07 14:12:06 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.88 DST=10.0.0.5 PROTO=TCP SPT=44115 DPT=6379
""",
    },
    {
        "id": "secure-baseline",
        "mode": "combined",
        "title_en": "Hardened Baseline (Passing Example)",
        "title_ar": "إعدادات محصّنة (نموذج سليم)",
        "content": """Status: active
Default: deny (incoming), allow (outgoing)
443/tcp ALLOW IN Anywhere
22/tcp ALLOW IN 10.10.0.0/24

tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=200,fd=5))
tcp LISTEN 0 128 127.0.0.1:6379 0.0.0.0:* users:(("redis-server",pid=201,fd=6))

PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
""",
    },
]

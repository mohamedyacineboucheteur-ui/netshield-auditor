"""Bilingual defensive knowledge base for ports, OS baselines, configs, and remediations."""

from dataclasses import dataclass


@dataclass(frozen=True)
class PortRisk:
    port: int
    protocol: str
    service: str
    severity: str
    title_en: str
    title_ar: str
    description_en: str
    description_ar: str
    remediation_en: str
    remediation_ar: str
    command_hint: str


@dataclass(frozen=True)
class BaselineService:
    port: int
    protocol: str
    service: str
    title_en: str
    title_ar: str
    note_en: str
    note_ar: str


PORT_RISKS: dict[int, PortRisk] = {
    21: PortRisk(
        port=21,
        protocol="TCP",
        service="FTP",
        severity="high",
        title_en="Cleartext FTP Service Exposed",
        title_ar="خدمة FTP غير مشفرة مكشوفة",
        description_en="FTP transmits credentials and file data in plaintext, exposing them to interception.",
        description_ar="بروتوكول FTP ينقل بيانات الدخول والملفات كنص واضح مما يعرضها للاعتراض.",
        remediation_en="Disable FTP and migrate to SFTP (SSH File Transfer) or FTPS over TLS.",
        remediation_ar="قم بتعطيل FTP والانتقال إلى SFTP أو FTPS المشفر عبر TLS.",
        command_hint="sudo systemctl disable --now vsftpd && sudo ufw deny 21/tcp",
    ),
    22: PortRisk(
        port=22,
        protocol="TCP",
        service="SSH",
        severity="medium",
        title_en="SSH Open to Unrestricted Source",
        title_ar="منفذ SSH مفتوح لجميع المصادر بدون تقييد",
        description_en="Exposing SSH (22/tcp) to 0.0.0.0/0 increases exposure to automated credential brute-force attacks.",
        description_ar="فتح منفذ SSH لجميع العناوين (0.0.0.0/0) يزيد خطر هجمات تخمين كلمات المرور الآلية.",
        remediation_en="Restrict SSH access to trusted management IPs/VPN, require key-based auth, and enable Fail2Ban.",
        remediation_ar="قيّد الوصول عبر SSH لعناوين الإدارة الموثوقة أو VPN، وفعّل المفاتيح بدلاً من كلمات المرور.",
        command_hint="sudo ufw delete allow 22/tcp && sudo ufw allow from 10.0.0.0/24 to any port 22 proto tcp",
    ),
    23: PortRisk(
        port=23,
        protocol="TCP",
        service="Telnet",
        severity="critical",
        title_en="Insecure Telnet Protocol Enabled",
        title_ar="تفعيل بروتوكول Telnet غير الآمن",
        description_en="Telnet sends all session traffic and passwords in plaintext without encryption.",
        description_ar="بروتوكول Telnet يرسل جميع الجلسات وكلمات المرور بدون تشفير.",
        remediation_en="Disable Telnet immediately and enforce SSHv2 for remote administration.",
        remediation_ar="عطّل Telnet فوراً واستخدم SSHv2 للإدارة عن بُعد.",
        command_hint="sudo ufw deny 23/tcp && sudo systemctl disable --now telnet.socket",
    ),
    80: PortRisk(
        port=80,
        protocol="TCP",
        service="HTTP",
        severity="low",
        title_en="Unencrypted HTTP Port Listening",
        title_ar="منفذ HTTP غير مشفر قيد الاستماع",
        description_en="Plain HTTP does not encrypt traffic in transit; ensure it only redirects to HTTPS.",
        description_ar="بروتوكول HTTP لا يشفر البيانات؛ تأكد من استخدامه فقط لإعادة التوجيه إلى HTTPS.",
        remediation_en="Configure permanent 301/308 redirect to HTTPS (443) with HSTS enabled.",
        remediation_ar="اضبط إعادة التوجيه الدائم إلى HTTPS (443) مع تفعيل HSTS.",
        command_hint="return 301 https://$host$request_uri;",
    ),
    161: PortRisk(
        port=161,
        protocol="UDP",
        service="SNMP",
        severity="high",
        title_en="SNMP Port Exposed",
        title_ar="منفذ SNMP مكشوف على الشبكة",
        description_en="SNMPv1/v2c uses plaintext community strings and can leak device configuration or aid amplification.",
        description_ar="إصدارات SNMPv1/v2c تستخدم سلاسل نصية غير مشفرة وقد تكشف إعدادات الأجهزة.",
        remediation_en="Upgrade to SNMPv3 with authPriv (SHA + AES) and restrict access to NMS management IPs.",
        remediation_ar="قم بالترقية إلى SNMPv3 مع التشفير والمصادقة وحصر الوصول لخادم المراقبة فقط.",
        command_hint="snmp-server group SEC_GRP v3 priv",
    ),
    445: PortRisk(
        port=445,
        protocol="TCP",
        service="SMB",
        severity="critical",
        title_en="SMB File Sharing Port Exposed",
        title_ar="منفذ مشاركة الملفات SMB (445) مكشوف",
        description_en="Exposed SMB services are a primary target for lateral movement, ransomware, and relay attacks.",
        description_ar="كشف منفذ SMB يشكل خطراً حرجاً لانتشار البرمجيات الخبيثة والحركة الجانبية في الشبكة.",
        remediation_en="Block port 445 at network boundaries, disable SMBv1, and require SMB signing.",
        remediation_ar="احجب المنفذ 445 عند حدود الشبكة، وعطّل SMBv1، وفعّل توقيع SMB.",
        command_hint="sudo ufw deny 445/tcp",
    ),
    1433: PortRisk(
        port=1433,
        protocol="TCP",
        service="MSSQL",
        severity="high",
        title_en="Microsoft SQL Server Port Exposed",
        title_ar="منفذ قاعدة بيانات MSSQL مكشوف",
        description_en="Database ports should not be exposed to untrusted networks or wildcard interfaces.",
        description_ar="لا ينبغي كشف منافذ قواعد البيانات للشبكات غير الموثوقة أو لجميع الواجهات.",
        remediation_en="Bind MSSQL to private VLAN/loopback and restrict firewall rules to application servers only.",
        remediation_ar="اربط قاعدة البيانات بالشبكة الداخلية فقط وقيّد الجدار الناري لخوادم التطبيقات.",
        command_hint="sudo ufw deny 1433/tcp",
    ),
    2375: PortRisk(
        port=2375,
        protocol="TCP",
        service="Docker API",
        severity="critical",
        title_en="Unencrypted Docker Daemon API Exposed",
        title_ar="واجهة Docker API غير المشفرة مكشوفة",
        description_en="Port 2375 exposes the unauthenticated Docker daemon socket over TCP, allowing full host control.",
        description_ar="المنفذ 2375 يكشف واجهة Docker بدون تشفير أو مصادقة مما يسمح بالتحكم الكامل في الخادم.",
        remediation_en="Disable TCP listener on 2375; use local Unix socket or TLS mutual auth on 2376.",
        remediation_ar="عطّل الاستماع على 2375 واستخدم المقبس المحلي أو TLS المتبادل على 2376.",
        command_hint="sudo ufw deny 2375/tcp",
    ),
    3306: PortRisk(
        port=3306,
        protocol="TCP",
        service="MySQL/MariaDB",
        severity="high",
        title_en="MySQL/MariaDB Listening Publicly",
        title_ar="قاعدة بيانات MySQL/MariaDB مكشوفة",
        description_en="Exposing MySQL outside localhost/private subnets increases risk of credential attacks and data exposure.",
        description_ar="كشف MySQL خارج المضيف المحلي أو الشبكة الخاصة يزيد خطر سرقة البيانات وتخمين كلمات المرور.",
        remediation_en="Set bind-address = 127.0.0.1 in my.cnf and restrict port 3306 via firewall.",
        remediation_ar="اضبط bind-address = 127.0.0.1 في إعدادات MySQL وقيّد المنفذ في الجدار الناري.",
        command_hint="sudo ufw deny 3306/tcp",
    ),
    3389: PortRisk(
        port=3389,
        protocol="TCP",
        service="RDP",
        severity="critical",
        title_en="Remote Desktop Protocol (RDP) Exposed",
        title_ar="بروتوكول سطح المكتب البعيد RDP مكشوف",
        description_en="Publicly reachable RDP is frequently targeted by brute-force and credential-stuffing attacks.",
        description_ar="منفذ RDP المكشوف للإنترنت يتعرض بكثافة لهجمات التخمين والاختراق.",
        remediation_en="Place RDP behind a VPN or RD Gateway, enforce Network Level Authentication (NLA) and MFA.",
        remediation_ar="ضع RDP خلف شبكة VPN وفعّل مصادقة مستوى الشبكة (NLA) والمصادقة الثنائية.",
        command_hint="New-NetFirewallRule -DisplayName 'Block Public RDP' -Direction Inbound -LocalPort 3389 -Protocol TCP -Action Block",
    ),
    5432: PortRisk(
        port=5432,
        protocol="TCP",
        service="PostgreSQL",
        severity="high",
        title_en="PostgreSQL Port Exposed",
        title_ar="منفذ قاعدة بيانات PostgreSQL مكشوف",
        description_en="PostgreSQL should listen only on localhost or isolated application subnets with TLS + scram-sha-256.",
        description_ar="يجب أن يستمع PostgreSQL محلياً أو ضمن شبكة التطبيق المعزولة مع تشفير TLS.",
        remediation_en="Configure listen_addresses = 'localhost' in postgresql.conf and enforce pg_hba.conf restrictions.",
        remediation_ar="اضبط listen_addresses = 'localhost' وقيّد الوصول في ملف pg_hba.conf.",
        command_hint="sudo ufw deny 5432/tcp",
    ),
    5900: PortRisk(
        port=5900,
        protocol="TCP",
        service="VNC",
        severity="high",
        title_en="VNC Remote Display Exposed",
        title_ar="منفذ التحكم عن بُعد VNC مكشوف",
        description_en="VNC typically lacks strong encryption and uses weak authentication by default.",
        description_ar="خدمة VNC غالباً ما تفتقر للتشفير القوي وتعتمد مصادقة ضعيفة افتراضياً.",
        remediation_en="Bind VNC to 127.0.0.1 and tunnel connections exclusively over SSH or VPN.",
        remediation_ar="اربط VNC بالعنوان المحلي 127.0.0.1 واستخدم نفق SSH أو VPN للوصول.",
        command_hint="sudo ufw deny 5900/tcp",
    ),
    6379: PortRisk(
        port=6379,
        protocol="TCP",
        service="Redis",
        severity="critical",
        title_en="Redis In-Memory Store Exposed",
        title_ar="خادم Redis مكشوف على الشبكة",
        description_en="Redis is designed for trusted private environments and often runs without authentication by default.",
        description_ar="خدمة Redis مصممة للشبكات الموثوقة وقد تعمل بدون كلمة مرور افتراضياً.",
        remediation_en="Set bind 127.0.0.1 ::1, enable protected-mode yes, and configure requirepass / Redis ACLs.",
        remediation_ar="اضبط bind 127.0.0.1 وفعّل protected-mode وكلمة مرور قوية عبر requirepass أو ACL.",
        command_hint="sudo ufw deny 6379/tcp",
    ),
    27017: PortRisk(
        port=27017,
        protocol="TCP",
        service="MongoDB",
        severity="critical",
        title_en="MongoDB Database Port Exposed",
        title_ar="منفذ قاعدة بيانات MongoDB مكشوف",
        description_en="Exposed MongoDB instances have historically suffered mass automated data ransom incidents.",
        description_ar="قواعد بيانات MongoDB المكشوفة عرضة للوصول غير المصرح به وفقدان البيانات.",
        remediation_en="Bind net.bindIp to 127.0.0.1, enable security.authorization: enabled, and enforce TLS.",
        remediation_ar="اربط net.bindIp بالعنوان 127.0.0.1 وفعّل المصادقة security.authorization والتشفير.",
        command_hint="sudo ufw deny 27017/tcp",
    ),
}

OS_BASELINE_PORTS: dict[int, BaselineService] = {
    123: BaselineService(
        port=123,
        protocol="UDP",
        service="NTP",
        title_en="OS Baseline Service: NTP (123/UDP)",
        title_ar="خدمة نظام أساسية: NTP (123/UDP)",
        note_en="Standard network time synchronization listener; ensure firewall limits inbound queries on servers.",
        note_ar="خدمة مزامنة الوقت القياسية؛ تأكد من تقييد الاستعلامات الواردة عبر الجدار الناري.",
    ),
    500: BaselineService(
        port=500,
        protocol="UDP",
        service="IKE/IPsec",
        title_en="OS Baseline Service: IPsec IKE (500/UDP)",
        title_ar="خدمة نظام أساسية: IPsec IKE (500/UDP)",
        note_en="Standard IPsec VPN key-exchange port; expected on hosts with VPN/IPsec enabled.",
        note_ar="منفذ تبادل مفاتيح IPsec VPN القياسي؛ متوقع عند تفعيل خدمات VPN/IPsec.",
    ),
    3702: BaselineService(
        port=3702,
        protocol="UDP",
        service="WS-Discovery",
        title_en="OS Baseline Service: WS-Discovery (3702/UDP)",
        title_ar="خدمة نظام أساسية: WS-Discovery (3702/UDP)",
        note_en="Local LAN device discovery protocol; keep blocked at external perimeter firewalls.",
        note_ar="بروتوكول اكتشاف الأجهزة في الشبكة المحلية؛ يُنصح بحجبه عند بوابة الشبكة الخارجية.",
    ),
    4500: BaselineService(
        port=4500,
        protocol="UDP",
        service="IPsec NAT-T",
        title_en="OS Baseline Service: IPsec NAT-T (4500/UDP)",
        title_ar="خدمة نظام أساسية: IPsec NAT-T (4500/UDP)",
        note_en="Standard IPsec NAT traversal port; expected when IPsec/IKEv2 is active.",
        note_ar="منفذ عبور NAT لبروتوكول IPsec؛ طبيعي عند تفعيل IPsec/IKEv2.",
    ),
    5353: BaselineService(
        port=5353,
        protocol="UDP",
        service="mDNS",
        title_en="OS Baseline Service: mDNS (5353/UDP)",
        title_ar="خدمة نظام أساسية: mDNS (5353/UDP)",
        note_en="Multicast DNS used by OS/browsers for local name discovery; safe on trusted LANs.",
        note_ar="بروتوكول mDNS لاكتشاف الأسماء محلياً؛ طبيعي في الشبكات المحلية الموثوقة.",
    ),
    5355: BaselineService(
        port=5355,
        protocol="UDP",
        service="LLMNR",
        title_en="OS Baseline Service: LLMNR (5355/UDP)",
        title_ar="خدمة نظام أساسية: LLMNR (5355/UDP)",
        note_en="Local-link name resolution; consider disabling via policy in enterprise Active Directory networks.",
        note_ar="بروتوكول تحليل الأسماء المحلي LLMNR؛ يُفضل تعطيله في شبكات Active Directory المؤسسية.",
    ),
}

DYNAMIC_RPC_PORT_RANGE = (49152, 65535)

NON_LISTENING_TCP_STATES = {
    "CLOSED",
    "FIN_WAIT_1",
    "FIN_WAIT1",
    "FIN_WAIT_2",
    "FIN_WAIT2",
    "TIME_WAIT",
    "SYN_SENT",
    "SYN_RECV",
    "CLOSE_WAIT",
    "LAST_ACK",
    "CLOSING",
    "ESTABLISHED",
    "ESTAB",
}

LISTENING_STATES = {"LISTEN", "LISTENING", "UNCONN"}

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 20,
    "high": 12,
    "medium": 6,
    "low": 2,
    "info": 0,
}

# Caps per severity tier so low/info findings cannot collapse the score to 0
SEVERITY_PENALTY_CAPS: dict[str, int] = {
    "critical": 80,
    "high": 48,
    "medium": 28,
    "low": 12,
    "info": 0,
}

WILDCARD_BINDINGS = {"0.0.0.0", "::", "*", "[::]", "0.0.0.0/0", "::/0", "anywhere", "any"}
LOCALHOST_BINDINGS = {"127.0.0.1", "::1", "localhost", "[::1]"}

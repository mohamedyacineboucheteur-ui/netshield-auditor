(function () {
  "use strict";

  const PORT_RISKS = {
    21: {
      port: 21, protocol: "TCP", service: "FTP", severity: "high",
      title_en: "Cleartext FTP Service Exposed", title_ar: "خدمة FTP غير مشفرة مكشوفة",
      description_en: "FTP transmits credentials and file data in plaintext, exposing them to interception.",
      description_ar: "بروتوكول FTP ينقل بيانات الدخول والملفات كنص واضح مما يعرضها للاعتراض.",
      remediation_en: "Disable FTP and migrate to SFTP (SSH File Transfer) or FTPS over TLS.",
      remediation_ar: "قم بتعطيل FTP والانتقال إلى SFTP أو FTPS المشفر عبر TLS.",
      command_hint: "sudo systemctl disable --now vsftpd && sudo ufw deny 21/tcp",
    },
    22: {
      port: 22, protocol: "TCP", service: "SSH", severity: "medium",
      title_en: "SSH Open to Unrestricted Source", title_ar: "منفذ SSH مفتوح لجميع المصادر بدون تقييد",
      description_en: "Exposing SSH (22/tcp) to 0.0.0.0/0 increases exposure to automated credential brute-force attacks.",
      description_ar: "فتح منفذ SSH لجميع العناوين (0.0.0.0/0) يزيد خطر هجمات تخمين كلمات المرور الآلية.",
      remediation_en: "Restrict SSH access to trusted management IPs/VPN, require key-based auth, and enable Fail2Ban.",
      remediation_ar: "قيّد الوصول عبر SSH لعناوين الإدارة الموثوقة أو VPN، وفعّل المفاتيح بدلاً من كلمات المرور.",
      command_hint: "sudo ufw delete allow 22/tcp && sudo ufw allow from 10.0.0.0/24 to any port 22 proto tcp",
    },
    23: {
      port: 23, protocol: "TCP", service: "Telnet", severity: "critical",
      title_en: "Insecure Telnet Protocol Enabled", title_ar: "تفعيل بروتوكول Telnet غير الآمن",
      description_en: "Telnet sends all session traffic and passwords in plaintext without encryption.",
      description_ar: "بروتوكول Telnet يرسل جميع الجلسات وكلمات المرور بدون تشفير.",
      remediation_en: "Disable Telnet immediately and enforce SSHv2 for remote administration.",
      remediation_ar: "عطّل Telnet فوراً واستخدم SSHv2 للإدارة عن بُعد.",
      command_hint: "sudo ufw deny 23/tcp && sudo systemctl disable --now telnet.socket",
    },
    80: {
      port: 80, protocol: "TCP", service: "HTTP", severity: "low",
      title_en: "Unencrypted HTTP Port Listening", title_ar: "منفذ HTTP غير مشفر قيد الاستماع",
      description_en: "Plain HTTP does not encrypt traffic in transit; ensure it only redirects to HTTPS.",
      description_ar: "بروتوكول HTTP لا يشفر البيانات؛ تأكد من استخدامه فقط لإعادة التوجيه إلى HTTPS.",
      remediation_en: "Configure permanent 301/308 redirect to HTTPS (443) with HSTS enabled.",
      remediation_ar: "اضبط إعادة التوجيه الدائم إلى HTTPS (443) مع تفعيل HSTS.",
      command_hint: "return 301 https://$host$request_uri;",
    },
    161: {
      port: 161, protocol: "UDP", service: "SNMP", severity: "high",
      title_en: "SNMP Port Exposed", title_ar: "منفذ SNMP مكشوف على الشبكة",
      description_en: "SNMPv1/v2c uses plaintext community strings and can leak device configuration or aid amplification.",
      description_ar: "إصدارات SNMPv1/v2c تستخدم سلاسل نصية غير مشفرة وقد تكشف إعدادات الأجهزة.",
      remediation_en: "Upgrade to SNMPv3 with authPriv (SHA + AES) and restrict access to NMS management IPs.",
      remediation_ar: "قم بالترقية إلى SNMPv3 مع التشفير والمصادقة وحصر الوصول لخادم المراقبة فقط.",
      command_hint: "snmp-server group SEC_GRP v3 priv",
    },
    445: {
      port: 445, protocol: "TCP", service: "SMB", severity: "critical",
      title_en: "SMB File Sharing Port Exposed", title_ar: "منفذ مشاركة الملفات SMB (445) مكشوف",
      description_en: "Exposed SMB services are a primary target for lateral movement, ransomware, and relay attacks.",
      description_ar: "كشف منفذ SMB يشكل خطراً حرجاً لانتشار البرمجيات الخبيثة والحركة الجانبية في الشبكة.",
      remediation_en: "Block port 445 at network boundaries, disable SMBv1, and require SMB signing.",
      remediation_ar: "احجب المنفذ 445 عند حدود الشبكة، وعطّل SMBv1، وفعّل توقيع SMB.",
      command_hint: "sudo ufw deny 445/tcp",
    },
    1433: {
      port: 1433, protocol: "TCP", service: "MSSQL", severity: "high",
      title_en: "Microsoft SQL Server Port Exposed", title_ar: "منفذ قاعدة بيانات MSSQL مكشوف",
      description_en: "Database ports should not be exposed to untrusted networks or wildcard interfaces.",
      description_ar: "لا ينبغي كشف منافذ قواعد البيانات للشبكات غير الموثوقة أو لجميع الواجهات.",
      remediation_en: "Bind MSSQL to private VLAN/loopback and restrict firewall rules to application servers only.",
      remediation_ar: "اربط قاعدة البيانات بالشبكة الداخلية فقط وقيّد الجدار الناري لخوادم التطبيقات.",
      command_hint: "sudo ufw deny 1433/tcp",
    },
    2375: {
      port: 2375, protocol: "TCP", service: "Docker API", severity: "critical",
      title_en: "Unencrypted Docker Daemon API Exposed", title_ar: "واجهة Docker API غير المشفرة مكشوفة",
      description_en: "Port 2375 exposes the unauthenticated Docker daemon socket over TCP, allowing full host control.",
      description_ar: "المنفذ 2375 يكشف واجهة Docker بدون تشفير أو مصادقة مما يسمح بالتحكم الكامل في الخادم.",
      remediation_en: "Disable TCP listener on 2375; use local Unix socket or TLS mutual auth on 2376.",
      remediation_ar: "عطّل الاستماع على 2375 واستخدم المقبس المحلي أو TLS المتبادل على 2376.",
      command_hint: "sudo ufw deny 2375/tcp",
    },
    3306: {
      port: 3306, protocol: "TCP", service: "MySQL/MariaDB", severity: "high",
      title_en: "MySQL/MariaDB Listening Publicly", title_ar: "قاعدة بيانات MySQL/MariaDB مكشوفة",
      description_en: "Exposing MySQL outside localhost/private subnets increases risk of credential attacks and data exposure.",
      description_ar: "كشف MySQL خارج المضيف المحلي أو الشبكة الخاصة يزيد خطر سرقة البيانات وتخمين كلمات المرور.",
      remediation_en: "Set bind-address = 127.0.0.1 in my.cnf and restrict port 3306 via firewall.",
      remediation_ar: "اضبط bind-address = 127.0.0.1 في إعدادات MySQL وقيّد المنفذ في الجدار الناري.",
      command_hint: "sudo ufw deny 3306/tcp",
    },
    3389: {
      port: 3389, protocol: "TCP", service: "RDP", severity: "critical",
      title_en: "Remote Desktop Protocol (RDP) Exposed", title_ar: "بروتوكول سطح المكتب البعيد RDP مكشوف",
      description_en: "Publicly reachable RDP is frequently targeted by brute-force and credential-stuffing attacks.",
      description_ar: "منفذ RDP المكشوف للإنترنت يتعرض بكثافة لهجمات التخمين والاختراق.",
      remediation_en: "Place RDP behind a VPN or RD Gateway, enforce Network Level Authentication (NLA) and MFA.",
      remediation_ar: "ضع RDP خلف شبكة VPN وفعّل مصادقة مستوى الشبكة (NLA) والمصادقة الثنائية.",
      command_hint: "New-NetFirewallRule -DisplayName 'Block Public RDP' -Direction Inbound -LocalPort 3389 -Protocol TCP -Action Block",
    },
    5432: {
      port: 5432, protocol: "TCP", service: "PostgreSQL", severity: "high",
      title_en: "PostgreSQL Port Exposed", title_ar: "منفذ قاعدة بيانات PostgreSQL مكشوف",
      description_en: "PostgreSQL should listen only on localhost or isolated application subnets with TLS + scram-sha-256.",
      description_ar: "يجب أن يستمع PostgreSQL محلياً أو ضمن شبكة التطبيق المعزولة مع تشفير TLS.",
      remediation_en: "Configure listen_addresses = 'localhost' in postgresql.conf and enforce pg_hba.conf restrictions.",
      remediation_ar: "اضبط listen_addresses = 'localhost' وقيّد الوصول في ملف pg_hba.conf.",
      command_hint: "sudo ufw deny 5432/tcp",
    },
    5900: {
      port: 5900, protocol: "TCP", service: "VNC", severity: "high",
      title_en: "VNC Remote Display Exposed", title_ar: "منفذ التحكم عن بُعد VNC مكشوف",
      description_en: "VNC typically lacks strong encryption and uses weak authentication by default.",
      description_ar: "خدمة VNC غالباً ما تفتقر للتشفير القوي وتعتمد مصادقة ضعيفة افتراضياً.",
      remediation_en: "Bind VNC to 127.0.0.1 and tunnel connections exclusively over SSH or VPN.",
      remediation_ar: "اربط VNC بالعنوان المحلي 127.0.0.1 واستخدم نفق SSH أو VPN للوصول.",
      command_hint: "sudo ufw deny 5900/tcp",
    },
    6379: {
      port: 6379, protocol: "TCP", service: "Redis", severity: "critical",
      title_en: "Redis In-Memory Store Exposed", title_ar: "خادم Redis مكشوف على الشبكة",
      description_en: "Redis is designed for trusted private environments and often runs without authentication by default.",
      description_ar: "خدمة Redis مصممة للشبكات الموثوقة وقد تعمل بدون كلمة مرور افتراضياً.",
      remediation_en: "Set bind 127.0.0.1 ::1, enable protected-mode yes, and configure requirepass / Redis ACLs.",
      remediation_ar: "اضبط bind 127.0.0.1 وفعّل protected-mode وكلمة مرور قوية عبر requirepass أو ACL.",
      command_hint: "sudo ufw deny 6379/tcp",
    },
    27017: {
      port: 27017, protocol: "TCP", service: "MongoDB", severity: "critical",
      title_en: "MongoDB Database Port Exposed", title_ar: "منفذ قاعدة بيانات MongoDB مكشوف",
      description_en: "Exposed MongoDB instances have historically suffered mass automated data ransom incidents.",
      description_ar: "قواعد بيانات MongoDB المكشوفة عرضة للوصول غير المصرح به وفقدان البيانات.",
      remediation_en: "Bind net.bindIp to 127.0.0.1, enable security.authorization: enabled, and enforce TLS.",
      remediation_ar: "اربط net.bindIp بالعنوان 127.0.0.1 وفعّل المصادقة security.authorization والتشفير.",
      command_hint: "sudo ufw deny 27017/tcp",
    },
  };

  const OS_BASELINE_PORTS = {
    123: {
      port: 123, protocol: "UDP", service: "NTP",
      title_en: "OS Baseline Service: NTP (123/UDP)", title_ar: "خدمة نظام أساسية: NTP (123/UDP)",
      note_en: "Standard network time synchronization listener; ensure firewall limits inbound queries on servers.",
      note_ar: "خدمة مزامنة الوقت القياسية؛ تأكد من تقييد الاستعلامات الواردة عبر الجدار الناري.",
    },
    500: {
      port: 500, protocol: "UDP", service: "IKE/IPsec",
      title_en: "OS Baseline Service: IPsec IKE (500/UDP)", title_ar: "خدمة نظام أساسية: IPsec IKE (500/UDP)",
      note_en: "Standard IPsec VPN key-exchange port; expected on hosts with VPN/IPsec enabled.",
      note_ar: "منفذ تبادل مفاتيح IPsec VPN القياسي؛ متوقع عند تفعيل خدمات VPN/IPsec.",
    },
    3702: {
      port: 3702, protocol: "UDP", service: "WS-Discovery",
      title_en: "OS Baseline Service: WS-Discovery (3702/UDP)", title_ar: "خدمة نظام أساسية: WS-Discovery (3702/UDP)",
      note_en: "Local LAN device discovery protocol; keep blocked at external perimeter firewalls.",
      note_ar: "بروتوكول اكتشاف الأجهزة في الشبكة المحلية؛ يُنصح بحجبه عند بوابة الشبكة الخارجية.",
    },
    4500: {
      port: 4500, protocol: "UDP", service: "IPsec NAT-T",
      title_en: "OS Baseline Service: IPsec NAT-T (4500/UDP)", title_ar: "خدمة نظام أساسية: IPsec NAT-T (4500/UDP)",
      note_en: "Standard IPsec NAT traversal port; expected when IPsec/IKEv2 is active.",
      note_ar: "منفذ عبور NAT لبروتوكول IPsec؛ طبيعي عند تفعيل IPsec/IKEv2.",
    },
    5353: {
      port: 5353, protocol: "UDP", service: "mDNS",
      title_en: "OS Baseline Service: mDNS (5353/UDP)", title_ar: "خدمة نظام أساسية: mDNS (5353/UDP)",
      note_en: "Multicast DNS used by OS/browsers for local name discovery; safe on trusted LANs.",
      note_ar: "بروتوكول mDNS لاكتشاف الأسماء محلياً؛ طبيعي في الشبكات المحلية الموثوقة.",
    },
    5355: {
      port: 5355, protocol: "UDP", service: "LLMNR",
      title_en: "OS Baseline Service: LLMNR (5355/UDP)", title_ar: "خدمة نظام أساسية: LLMNR (5355/UDP)",
      note_en: "Local-link name resolution; consider disabling via policy in enterprise Active Directory networks.",
      note_ar: "بروتوكول تحليل الأسماء المحلي LLMNR؛ يُفضل تعطيله في شبكات Active Directory المؤسسية.",
    },
  };

  const SEVERITY_WEIGHTS = { critical: 20, high: 12, medium: 6, low: 2, info: 0 };
  const SEVERITY_PENALTY_CAPS = { critical: 80, high: 48, medium: 28, low: 12, info: 0 };
  const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const WILDCARD_BINDINGS = new Set(["0.0.0.0", "::", "*", "[::]", "0.0.0.0/0", "::/0", "anywhere", "any"]);
  const LOCALHOST_BINDINGS = new Set(["127.0.0.1", "::1", "localhost", "[::1]"]);
  const LISTENING_STATES = new Set(["LISTEN", "LISTENING", "UNCONN"]);
  const NON_LISTENING_TCP_STATES = new Set([
    "CLOSED", "FIN_WAIT_1", "FIN_WAIT1", "FIN_WAIT_2", "FIN_WAIT2",
    "TIME_WAIT", "SYN_SENT", "SYN_RECV", "CLOSE_WAIT", "LAST_ACK",
    "CLOSING", "ESTABLISHED", "ESTAB",
  ]);

  const DEFAULT_POLICY = {
    trusted_ports: [80, 443, 53, 123, 5353],
    trusted_processes: ["python.exe", "python3", "sshd", "nginx", "svchost.exe", "System", "lsass.exe", "services.exe"],
    expected_bindings: [
      { port: 8765, protocol: "TCP", address: "127.0.0.1", process: "python.exe", note: "NetShield Auditor Local UI" },
    ],
  };

  const SAMPLES = [
    {
      id: "firewall-ufw",
      mode: "firewall",
      title_en: "UFW / iptables Firewall Rules",
      title_ar: "قواعد جدار ناري (UFW / iptables)",
      content: `# UFW Status Export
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
`,
    },
    {
      id: "ports-ss",
      mode: "ports",
      title_en: "Open Ports (ss / netstat)",
      title_ar: "المنافذ المفتوحة (ss / netstat)",
      content: `Netid  State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process
tcp    LISTEN  0       128      0.0.0.0:22            0.0.0.0:*          users:(("sshd",pid=812,fd=3))
tcp    LISTEN  0       128      0.0.0.0:6379          0.0.0.0:*          users:(("redis-server",pid=901,fd=6))
tcp    LISTEN  0       128      0.0.0.0:2375          0.0.0.0:*          users:(("dockerd",pid=1120,fd=5))
tcp    LISTEN  0       128      127.0.0.1:5432        0.0.0.0:*          users:(("postgres",pid=1230,fd=4))
tcp    LISTEN  0       128      0.0.0.0:27017         0.0.0.0:*          users:(("mongod",pid=1412,fd=8))
tcp    LISTEN  0       128      0.0.0.0:80            0.0.0.0:*          users:(("nginx",pid=1500,fd=7))
`,
    },
    {
      id: "config-hardening",
      mode: "config",
      title_en: "SSH & Router Config Audit",
      title_ar: "تدقيق إعدادات SSH والموجه",
      content: `# /etc/ssh/sshd_config snippet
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
`,
    },
    {
      id: "logs-auth-ufw",
      mode: "logs",
      title_en: "Auth & Firewall Drop Logs",
      title_ar: "سجلات الدخول والجدار الناري",
      content: `Dec 07 14:11:02 gw sshd[4412]: Failed password for root from 203.0.113.45 port 51234 ssh2
Dec 07 14:11:04 gw sshd[4412]: Failed password for root from 203.0.113.45 port 51235 ssh2
Dec 07 14:11:06 gw sshd[4412]: Failed password for root from 203.0.113.45 port 51236 ssh2
Dec 07 14:11:09 gw sshd[4412]: Failed password for invalid user admin from 203.0.113.45 port 51239 ssh2
Dec 07 14:11:11 gw sshd[4412]: Failed password for invalid user deploy from 203.0.113.45 port 51240 ssh2
Dec 07 14:11:13 gw sshd[4412]: Failed password for invalid user test from 203.0.113.45 port 51241 ssh2
Dec 07 14:12:01 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.88 DST=10.0.0.5 PROTO=TCP SPT=44112 DPT=445
Dec 07 14:12:02 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.88 DST=10.0.0.5 PROTO=TCP SPT=44113 DPT=3389
Dec 07 14:12:04 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.88 DST=10.0.0.5 PROTO=TCP SPT=44114 DPT=23
Dec 07 14:12:06 gw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.88 DST=10.0.0.5 PROTO=TCP SPT=44115 DPT=6379
`,
    },
    {
      id: "secure-baseline",
      mode: "combined",
      title_en: "Hardened Baseline (Passing Example)",
      title_ar: "إعدادات محصّنة (نموذج سليم)",
      content: `Status: active
Default: deny (incoming), allow (outgoing)
443/tcp ALLOW IN Anywhere
22/tcp ALLOW IN 10.10.0.0/24

tcp LISTEN 0 128 127.0.0.1:5432 0.0.0.0:* users:(("postgres",pid=200,fd=5))
tcp LISTEN 0 128 127.0.0.1:6379 0.0.0.0:* users:(("redis-server",pid=201,fd=6))

PermitRootLogin no
PasswordAuthentication no
PermitEmptyPasswords no
`,
    },
  ];

  function makeFinding(opts) {
    return {
      id: opts.id,
      category: opts.category,
      severity: opts.severity,
      title_en: opts.title_en,
      title_ar: opts.title_ar,
      description_en: opts.description_en,
      description_ar: opts.description_ar,
      remediation_en: opts.remediation_en,
      remediation_ar: opts.remediation_ar,
      evidence: String(opts.evidence || "").trim(),
      line_number: opts.line_number || null,
      command_hint: opts.command_hint || "",
      policy_status: opts.policy_status || "",
    };
  }

  function findingFromPortRisk(port, category, evidence, lineNumber, binding, sevOverride, policyStatus) {
    const risk = PORT_RISKS[port];
    const sev = sevOverride || risk.severity;
    const bEn = binding ? ` (exposed on ${binding})` : "";
    const bAr = binding ? ` (مكشوف على ${binding})` : "";
    return makeFinding({
      id: `${category}-port-${port}-${lineNumber || 0}`,
      category,
      severity: sev,
      title_en: `${risk.title_en} (Port ${port}/${risk.protocol})${bEn}`,
      title_ar: `${risk.title_ar} (المنفذ ${port}/${risk.protocol})${bAr}`,
      description_en: risk.description_en,
      description_ar: risk.description_ar,
      remediation_en: risk.remediation_en,
      remediation_ar: risk.remediation_ar,
      evidence,
      line_number: lineNumber,
      command_hint: risk.command_hint,
      policy_status: policyStatus || "",
    });
  }

  function matchPolicyForSocket(port, protocol, address, process, policy) {
    if (!policy) return { allowed: false, reason: "" };
    const normProto = String(protocol || "TCP").toUpperCase();
    const normAddr = String(address || "").toLowerCase();
    const normProc = String(process || "").toLowerCase();

    const bindings = Array.isArray(policy.expected_bindings) ? policy.expected_bindings : [];
    for (const b of bindings) {
      if (Number(b.port) !== port) continue;
      const bProto = String(b.protocol || "ANY").toUpperCase();
      if (bProto !== "ANY" && bProto !== normProto) continue;
      const bAddr = String(b.address || "*").toLowerCase();
      if (bAddr !== "*" && bAddr !== "any" && bAddr !== normAddr) continue;
      const bProc = String(b.process || "").toLowerCase();
      if (bProc && normProc && !normProc.includes(bProc)) continue;
      return { allowed: true, reason: b.note || "Expected binding in policy.json" };
    }

    const trustedPorts = new Set((policy.trusted_ports || []).map(Number));
    const trustedProcs = (policy.trusted_processes || []).map((p) => String(p).toLowerCase());
    if (trustedPorts.has(port)) {
      if (!trustedProcs.length || trustedProcs.some((tp) => normProc.includes(tp)) || normProc === "unknown") {
        return { allowed: true, reason: "Trusted port in policy.json" };
      }
    }
    if (normProc && trustedProcs.some((tp) => tp === normProc) && port >= 49152) {
      return { allowed: true, reason: `Trusted OS process '${process}' dynamic port` };
    }
    return { allowed: false, reason: "" };
  }

  function detectInputType(text) {
    const lower = text.toLowerCase();
    const scores = { firewall: 0, ports: 0, config: 0, logs: 0 };

    if (/(ufw|iptables|chain input|allow in|permit ip|netsh|firewall)/.test(lower)) scores.firewall += 3;
    if (/\b(anywhere|0\.0\.0\.0\/0)\b/.test(lower) && /\b(allow|accept|permit)\b/.test(lower)) scores.firewall += 2;

    if (/(netid|local address|foreign address|proto recv-q|active internet connections|active connections|listening|listen)/.test(lower)) {
      scores.ports += 3;
    }
    if (/\b\d+\/(tcp|udp)\s+open\b/.test(lower)) scores.ports += 3;
    if (/(?:0\.0\.0\.0|127\.0\.0\.1|\[::\]|\*):\d{1,5}\b/.test(lower)) scores.ports += 2;

    if (/(permitrootlogin|passwordauthentication|sshd_config|snmp-server|enable password|transport input|line vty|firmware|openssl)/.test(lower)) {
      scores.config += 3;
    }

    if (/(failed password|invalid user|authentication failure|\[ufw block\]|accepted password|sshd\[|dpt=)/.test(lower)) {
      scores.logs += 3;
    }

    const active = Object.keys(scores).filter((k) => scores[k] >= 2);
    if (active.length > 1) return "combined";
    const best = Object.keys(scores).sort((a, b) => scores[b] - scores[a])[0];
    return scores[best] > 0 ? best : "combined";
  }

  function auditFirewall(text) {
    const findings = [];
    text.split(/\r?\n/).forEach((rawLine, i) => {
      const idx = i + 1;
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) return;
      const lower = line.toLowerCase();

      if (lower.includes("default:") && lower.includes("allow (incoming)")) {
        findings.push(makeFinding({
          id: `fw-default-allow-${idx}`, category: "firewall", severity: "critical",
          title_en: "Firewall Default Incoming Policy is ALLOW",
          title_ar: "سياسة الجدار الناري الافتراضية للوارد هي السماح (ALLOW)",
          description_en: "A default-allow incoming policy exposes every listening service unless explicitly blocked.",
          description_ar: "السماح الافتراضي للاتصالات الواردة يعرّض جميع الخدمات ما لم يتم حجبها صراحةً.",
          remediation_en: "Set the default incoming policy to DENY/DROP and allow only required ports.",
          remediation_ar: "غيّر السياسة الافتراضية للوارد إلى المنع (DENY) واسمح فقط بالمنافذ الضرورية.",
          evidence: line, line_number: idx,
          command_hint: "sudo ufw default deny incoming && sudo ufw default allow outgoing",
        }));
        return;
      }

      if (/chain\s+(input|forward)\s+\(policy\s+accept\)/.test(lower)) {
        findings.push(makeFinding({
          id: `fw-iptables-accept-${idx}`, category: "firewall", severity: "high",
          title_en: "iptables Chain Defaults to ACCEPT",
          title_ar: "سلسلة iptables مضبوطة افتراضياً على ACCEPT",
          description_en: "INPUT or FORWARD chains with POLICY ACCEPT permit unmatched traffic by default.",
          description_ar: "سلاسل INPUT أو FORWARD بسياسة ACCEPT تسمح بمرور أي حركة غير مطابقة.",
          remediation_en: "Allow established connections and explicit services, then set chain policy to DROP.",
          remediation_ar: "اسمح بالاتصالات القائمة والخدمات المحددة ثم اضبط سياسة السلسلة على DROP.",
          evidence: line, line_number: idx,
          command_hint: "sudo iptables -P INPUT DROP && sudo iptables -P FORWARD DROP",
        }));
        return;
      }

      if (!/\b(allow|accept|permit)\b/.test(lower)) return;
      const isAnySource = /\b(anywhere|0\.0\.0\.0\/0|::\/0|any\s+any)\b/.test(lower) || /permit\s+(ip|tcp|udp)\s+any\b/.test(lower);

      if (/(?:^(?:anywhere|any)\s+allow\s+in\s+anywhere|accept\s+all|--\s+0\.0\.0\.0\/0\s+0\.0\.0\.0\/0|permit\s+ip\s+any\s+any)/.test(lower)) {
        findings.push(makeFinding({
          id: `fw-any-any-${idx}`, category: "firewall", severity: "critical",
          title_en: "Overly Permissive ANY-to-ANY Allow Rule",
          title_ar: "قاعدة سماح مفرطة (ANY إلى ANY)",
          description_en: "Rule permits unrestricted inbound traffic from any source to any destination port.",
          description_ar: "القاعدة تسمح بمرور كافة الاتصالات الواردة من أي مصدر إلى أي منفذ.",
          remediation_en: "Remove blanket allow rules and replace with least-privilege port and subnet rules.",
          remediation_ar: "احذف قاعدة السماح الشاملة واستبدلها بقواعد محددة للمنافذ والشبكات المسموح بها.",
          evidence: line, line_number: idx,
          command_hint: "sudo ufw status numbered",
        }));
        return;
      }

      const cleaned = lower.replace(/\b(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?\b/g, "");
      const ports = new Set();
      const portRegex = /(?:dpt:|--dport\s+|eq\s+|port\s+|to\s+any\s+port\s+|\b)(\d{1,5})(?:\/(?:tcp|udp))?\b/g;
      let m;
      while ((m = portRegex.exec(cleaned)) !== null) {
        const val = Number(m[1]);
        if (val >= 1 && val <= 65535) ports.add(val);
      }

      Array.from(ports).sort((a, b) => a - b).forEach((port) => {
        if (!PORT_RISKS[port]) return;
        if (port === 22 && !isAnySource) return;
        let sev = PORT_RISKS[port].severity;
        if (isAnySource && sev === "medium") sev = "high";
        findings.push(findingFromPortRisk(port, "firewall", line, idx, isAnySource ? "0.0.0.0/0" : "", sev));
      });
    });
    return findings;
  }

  function splitHostPort(endpoint) {
    const m = String(endpoint || "").trim().match(/^(\[[^\]]+\]|[^:\s]+):(\d{1,5})$/);
    if (!m) return null;
    const port = Number(m[2]);
    if (port < 1 || port > 65535) return null;
    return { address: m[1].replace(/^\[|\]$/g, ""), port };
  }

  function parsePortLine(line) {
    const stripped = line.trim();
    if (!stripped || stripped.startsWith("#")) return null;

    const nmap = stripped.match(/^(\d{1,5})\/(tcp|udp)\s+open\s+(\S+)/i);
    if (nmap) {
      return {
        protocol: nmap[2].toUpperCase(), address: "0.0.0.0", port: Number(nmap[1]),
        state: "LISTENING", listening: true, pid: null, service: nmap[3],
      };
    }

    const win = stripped.match(/^(TCP|UDP)\s+(\S+:\d{1,5})\s+(\S+)\s+(?:([A-Z_0-9]+)\s+)?(\d+)(?:\s+\[proc:\s*([^\]]+)\])?$/i);
    if (win) {
      const proto = win[1].toUpperCase();
      const hp = splitHostPort(win[2]);
      if (!hp) return null;
      const rawState = (win[4] || "").toUpperCase();
      const pid = Number(win[5]);
      const procName = (win[6] || "").trim();
      const state = proto === "UDP" && !rawState ? "LISTENING" : (rawState || "UNKNOWN");
      const listening = LISTENING_STATES.has(state);
      const fallback = PORT_RISKS[hp.port] ? PORT_RISKS[hp.port].service : (OS_BASELINE_PORTS[hp.port] ? OS_BASELINE_PORTS[hp.port].service : `pid:${pid}`);
      return {
        protocol: proto, address: hp.address, port: hp.port, state, listening, pid, service: procName || fallback,
      };
    }

    const ss = stripped.match(/\b(tcp6?|udp6?)\b\s+(?:(LISTEN|LISTENING|ESTAB|ESTABLISHED|TIME[-_]WAIT|CLOSE[-_]WAIT|FIN[-_]WAIT[-_]?\d|SYN[-_]SENT|SYN[-_]RECV|CLOSED|LAST[-_]ACK|UNCONN)\s+)?.*?\s(\S+:\d{1,5})\s+(\S+:\*|\S+:\d+|\*:\*)/i);
    if (ss) {
      const proto = ss[1].toUpperCase().replace("6", "");
      const rawState = (ss[2] || "").toUpperCase().replace(/-/g, "_");
      const hp = splitHostPort(ss[3]);
      if (!hp) return null;
      const procTag = stripped.match(/\[proc:\s*([^\]]+)\]/i);
      const ssProc = stripped.match(/\("([^"]+)"(?:,pid=(\d+))?/);
      const nsProc = stripped.match(/\b(\d+)\/([^\s,\[]+)/);
      let procName = "";
      let pidVal = null;
      if (procTag) procName = procTag[1].trim();
      else if (ssProc) {
        procName = ssProc[1].trim();
        if (ssProc[2]) pidVal = Number(ssProc[2]);
      } else if (nsProc) {
        pidVal = Number(nsProc[1]);
        procName = nsProc[2].trim();
      }
      const state = rawState || (proto === "UDP" || stripped.toLowerCase().includes("listen") ? "LISTENING" : "UNKNOWN");
      const listening = LISTENING_STATES.has(state) || (proto === "UDP" && !NON_LISTENING_TCP_STATES.has(state));
      const fallback = PORT_RISKS[hp.port] ? PORT_RISKS[hp.port].service : (OS_BASELINE_PORTS[hp.port] ? OS_BASELINE_PORTS[hp.port].service : "unknown");
      return {
        protocol: proto, address: hp.address, port: hp.port, state, listening, pid: pidVal, service: procName || fallback,
      };
    }

    const csv = stripped.toLowerCase().match(/^([^,\s]+)[,\s]+(\d{1,5})[,\s]+(tcp|udp)(?:[,\s]+([^\s,]+))?$/);
    if (csv) {
      return {
        protocol: csv[3].toUpperCase(), address: csv[1], port: Number(csv[2]),
        state: "LISTENING", listening: true, pid: null, service: csv[4] || "unknown",
      };
    }
    return null;
  }

  function hasActivePolicy(policy) {
    if (!policy) return false;
    return Boolean(
      (policy.trusted_ports && policy.trusted_ports.length) ||
      (policy.expected_bindings && policy.expected_bindings.length) ||
      (policy.trusted_processes && policy.trusted_processes.length)
    );
  }

  function auditPorts(text, policy) {
    const findings = [];
    const parsedPorts = [];
    const stats = {
      total_sockets: 0, listening_sockets: 0, ignored_non_listening: 0,
      baseline_allowed: 0, unexpected_services: 0,
    };
    const policyActive = hasActivePolicy(policy);

    text.split(/\r?\n/).forEach((rawLine, i) => {
      const idx = i + 1;
      const parsed = parsePortLine(rawLine);
      if (!parsed) return;

      stats.total_sockets += 1;
      parsed.line = idx;

      if (!parsed.listening) {
        parsed.policy_status = "ignored_transient";
        stats.ignored_non_listening += 1;
        parsedPorts.push(parsed);
        return;
      }

      stats.listening_sockets += 1;
      const port = parsed.port;
      const addr = parsed.address.toLowerCase();
      const isLocal = LOCALHOST_BINDINGS.has(addr);
      const isWild = WILDCARD_BINDINGS.has(addr);

      const polMatch = matchPolicyForSocket(port, parsed.protocol, parsed.address, parsed.service, policy);
      if (polMatch.allowed) {
        parsed.policy_status = "baseline";
        parsed.policy_reason = polMatch.reason;
        stats.baseline_allowed += 1;
        parsedPorts.push(parsed);
        findings.push(makeFinding({
          id: `ports-baseline-${port}-${idx}`, category: "ports", severity: "info",
          title_en: `BASELINE / ALLOWED: ${parsed.service} (${parsed.address}:${port}/${parsed.protocol})`,
          title_ar: `مصرّح به (BASELINE / ALLOWED): ${parsed.service} (${parsed.address}:${port}/${parsed.protocol})`,
          description_en: `Matches local allowlist policy: ${polMatch.reason}.`,
          description_ar: `يطابق سياسة السماح المحلية المعتمدة: ${polMatch.reason}.`,
          remediation_en: "No action needed unless this service is no longer required.",
          remediation_ar: "لا يلزم إجراء ما لم تعد هذه الخدمة مطلوبة.",
          evidence: rawLine.trim(), line_number: idx, policy_status: "baseline",
        }));
        return;
      }

      if (isLocal) {
        parsed.policy_status = "localhost";
        parsedPorts.push(parsed);
        return;
      }

      if (OS_BASELINE_PORTS[port]) {
        const base = OS_BASELINE_PORTS[port];
        parsed.policy_status = "os_baseline";
        stats.baseline_allowed += 1;
        parsedPorts.push(parsed);
        findings.push(makeFinding({
          id: `ports-os-baseline-${port}-${idx}`, category: "ports", severity: "info",
          title_en: `${base.title_en} (${parsed.address}:${port})`,
          title_ar: `${base.title_ar} (${parsed.address}:${port})`,
          description_en: base.note_en, description_ar: base.note_ar,
          remediation_en: "Verify perimeter firewall blocks external access; informational OS baseline.",
          remediation_ar: "تأكد من حجب المنفذ على بوابة الشبكة الخارجية؛ خدمة نظام قياسية (معلوماتي).",
          evidence: rawLine.trim(), line_number: idx, policy_status: "os_baseline",
        }));
        return;
      }

      if (port >= 49152 && port <= 65535) {
        parsed.policy_status = "os_baseline";
        stats.baseline_allowed += 1;
        parsedPorts.push(parsed);
        findings.push(makeFinding({
          id: `ports-dynamic-rpc-${port}-${idx}`, category: "ports", severity: "info",
          title_en: `OS Dynamic / Ephemeral RPC Port (${parsed.service} on ${parsed.address}:${port})`,
          title_ar: `منفذ RPC ديناميكي للنظام (${parsed.service} على ${parsed.address}:${port})`,
          description_en: "Ports 49152-65535 are standard OS dynamic/ephemeral RPC allocations.",
          description_ar: "المنافذ 49152-65535 تُستخدم ديناميكياً من نظام التشغيل لخدمات RPC والاتصالات المؤقتة.",
          remediation_en: "Ensure host/perimeter firewall restricts external inbound access to dynamic RPC ports.",
          remediation_ar: "تأكد من تقييد الوصول الخارجي لمنافذ RPC الديناميكية عبر الجدار الناري.",
          evidence: rawLine.trim(), line_number: idx, policy_status: "os_baseline",
        }));
        return;
      }

      if (PORT_RISKS[port]) {
        parsed.policy_status = "unexpected";
        stats.unexpected_services += 1;
        parsedPorts.push(parsed);
        let sev = PORT_RISKS[port].severity;
        if (isWild && sev === "low") sev = "medium";
        findings.push(findingFromPortRisk(port, "ports", rawLine.trim(), idx, parsed.address, sev, "unexpected"));
        return;
      }

      parsed.policy_status = policyActive ? "unexpected" : (isWild ? "wildcard" : "non_local");
      parsedPorts.push(parsed);
      if (policyActive) {
        stats.unexpected_services += 1;
        findings.push(makeFinding({
          id: `ports-unexpected-${port}-${idx}`, category: "ports", severity: isWild ? "high" : "medium",
          title_en: `Unexpected Listening Service '${parsed.service}' Outside Policy (${parsed.address}:${port}/${parsed.protocol})`,
          title_ar: `خدمة استماع غير متوقعة خارج السياسة '${parsed.service}' (${parsed.address}:${port}/${parsed.protocol})`,
          description_en: "Active listening port is not in policy.json allowlist or OS baseline.",
          description_ar: "منفذ الاستماع النشط غير مدرج في قائمة السماح (policy.json) ولا ضمن خدمات النظام الأساسية.",
          remediation_en: "Verify the owning process, stop unnecessary listeners, or add to policy.json if authorized.",
          remediation_ar: "تحقق من العملية المالكة للمنفذ، أو أوقف الخدمة غير الضرورية، أو أضفها لسياسة السماح إذا كانت مصرحاً بها.",
          evidence: rawLine.trim(), line_number: idx, policy_status: "unexpected",
        }));
      } else if (isWild) {
        findings.push(makeFinding({
          id: `ports-wildcard-${port}-${idx}`, category: "ports", severity: "low",
          title_en: `Service '${parsed.service}' Bound to Wildcard Interface (${parsed.address}:${port})`,
          title_ar: `الخدمة '${parsed.service}' تستمع على جميع الواجهات (${parsed.address}:${port})`,
          description_en: "Binding services to 0.0.0.0 or :: exposes them on all network interfaces.",
          description_ar: "الاستماع على 0.0.0.0 أو :: يجعل الخدمة متاحة عبر جميع واجهات الشبكة.",
          remediation_en: "Bind internal services to 127.0.0.1 or a dedicated management interface.",
          remediation_ar: "اربط الخدمات الداخلية بالعنوان 127.0.0.1 أو بواجهة الشبكة الداخلية المخصصة.",
          evidence: rawLine.trim(), line_number: idx,
        }));
      }
    });

    return { findings, parsed_ports: parsedPorts, socket_stats: stats };
  }

  const CONFIG_RULES = [
    {
      id: "cfg-ssh-root-login", pattern: /^\s*PermitRootLogin\s+yes\b/i, severity: "critical",
      title_en: "SSH Root Login Enabled (PermitRootLogin yes)", title_ar: "السماح بتسجيل دخول root عبر SSH مفعّل",
      description_en: "Allowing direct root login via SSH gives attackers a known high-privilege target.",
      description_ar: "السماح بالدخول المباشر بحساب root عبر SSH يمنح المهاجمين هدفاً ذا صلاحيات كاملة.",
      remediation_en: "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and use sudo from a standard account.",
      remediation_ar: "اضبط 'PermitRootLogin no' في /etc/ssh/sshd_config واستخدم sudo من حساب عادي.",
      command_hint: "PermitRootLogin no",
    },
    {
      id: "cfg-ssh-password-auth", pattern: /^\s*PasswordAuthentication\s+yes\b/i, severity: "medium",
      title_en: "SSH Password Authentication Enabled", title_ar: "المصادقة بكلمة المرور في SSH مفعّلة",
      description_en: "Password-based SSH authentication is vulnerable to brute-force and credential stuffing.",
      description_ar: "المصادقة بكلمات المرور في SSH عرضة لهجمات التخمين.",
      remediation_en: "Configure SSH key pairs and set 'PasswordAuthentication no' in sshd_config.",
      remediation_ar: "فعّل مفاتيح SSH واضبط 'PasswordAuthentication no' في sshd_config.",
      command_hint: "PasswordAuthentication no",
    },
    {
      id: "cfg-ssh-empty-passwords", pattern: /^\s*PermitEmptyPasswords\s+yes\b/i, severity: "critical",
      title_en: "SSH Permits Empty Passwords", title_ar: "SSH يسمح بكلمات مرور فارغة",
      description_en: "Accounts without passwords can authenticate remotely without credentials.",
      description_ar: "يمكن للحسابات التي لا تملك كلمة مرور تسجيل الدخول عن بُعد.",
      remediation_en: "Immediately set 'PermitEmptyPasswords no' and restart sshd.",
      remediation_ar: "اضبط 'PermitEmptyPasswords no' فوراً وأعد تشغيل خدمة SSH.",
      command_hint: "PermitEmptyPasswords no",
    },
    {
      id: "cfg-ssh-protocol-1", pattern: /^\s*Protocol\s+1\b/i, severity: "high",
      title_en: "Legacy SSH Protocol 1 Configured", title_ar: "استخدام بروتوكول SSH الإصدار 1 القديم",
      description_en: "SSHv1 has known cryptographic flaws and lacks modern integrity protections.",
      description_ar: "بروتوكول SSHv1 يعاني من ثغرات تشفير معروفة ويفتقر للحماية الحديثة.",
      remediation_en: "Enforce 'Protocol 2' or upgrade OpenSSH to a supported version.",
      remediation_ar: "افرض استخدام 'Protocol 2' وحدّث OpenSSH إلى إصدار مدعوم.",
      command_hint: "Protocol 2",
    },
    {
      id: "cfg-cisco-enable-password", pattern: /^\s*enable\s+password\b/i, severity: "high",
      title_en: "Weak 'enable password' Used Instead of 'enable secret'", title_ar: "استخدام 'enable password' الضعيف بدلاً من 'enable secret'",
      description_en: "'enable password' stores credentials in plaintext or reversible Type 7 obfuscation.",
      description_ar: "أمر 'enable password' يخزن كلمة المرور بشكل غير آمن أو بتشفير قابل للعكس.",
      remediation_en: "Remove 'enable password' and configure 'enable secret' (SHA-256/scrypt).",
      remediation_ar: "احذف 'enable password' واستخدم 'enable secret' مع تشفير قوي.",
      command_hint: "no enable password\nenable algorithm-type scrypt secret <STRONG_SECRET>",
    },
    {
      id: "cfg-snmp-default-community", pattern: /^\s*snmp-server\s+community\s+(public|private)\b/i, severity: "critical",
      title_en: "Default SNMPv1/v2 Community String ('public'/'private')", title_ar: "استخدام سلسلة SNMP الافتراضية ('public' أو 'private')",
      description_en: "Default SNMP community strings allow unauthorized device telemetry reads or config changes.",
      description_ar: "السلاسل الافتراضية تسمح بالوصول غير المصرح به لمعلومات الجهاز أو تعديل إعداداته.",
      remediation_en: "Remove default community strings and migrate to SNMPv3 with authPriv.",
      remediation_ar: "احذف السلاسل الافتراضية وانتقل إلى SNMPv3 مع المصادقة والتشفير.",
      command_hint: "no snmp-server community public\nno snmp-server community private",
    },
    {
      id: "cfg-router-http-server", pattern: /^\s*ip\s+http\s+server\b/i, severity: "high",
      title_en: "Unencrypted Router HTTP Management Enabled", title_ar: "تفعيل واجهة إدارة HTTP غير المشفرة على الموجه",
      description_en: "Unencrypted HTTP management exposes administrator sessions and device configs.",
      description_ar: "إدارة الموجه عبر HTTP غير المشفر تعرض جلسات المسؤول والإعدادات للاعتراض.",
      remediation_en: "Disable 'ip http server' and enable 'ip http secure-server' with TLS.",
      remediation_ar: "عطّل 'ip http server' وفعّل 'ip http secure-server' عبر TLS.",
      command_hint: "no ip http server\nip http secure-server",
    },
    {
      id: "cfg-vty-telnet", pattern: /^\s*transport\s+input\s+(?:.*\btelnet\b|all)\b/i, severity: "critical",
      title_en: "VTY Lines Permit Insecure Telnet Transport", title_ar: "خطوط الإدارة VTY تسمح ببروتوكول Telnet غير الآمن",
      description_en: "Permitting Telnet or 'all' on VTY lines exposes router CLI credentials in cleartext.",
      description_ar: "السماح بـ Telnet أو 'all' على خطوط VTY يعرّض بيانات دخول الموجه للخطر.",
      remediation_en: "Restrict VTY lines to SSH only using 'transport input ssh'.",
      remediation_ar: "اقصر خطوط VTY على SSH فقط عبر الأمر 'transport input ssh'.",
      command_hint: "line vty 0 4\n transport input ssh",
    },
  ];

  function parseVer(v) {
    return (String(v || "").match(/\d+/g) || []).slice(0, 3).map(Number);
  }

  function verLessThan(a, b) {
    for (let i = 0; i < 3; i += 1) {
      const av = a[i] || 0;
      const bv = b[i] || 0;
      if (av < bv) return true;
      if (av > bv) return false;
    }
    return false;
  }

  function auditConfig(text) {
    const findings = [];
    const stripped = text.trim();
    if (stripped.startsWith("{") || stripped.startsWith("[")) {
      try {
        const parsed = JSON.parse(stripped);
        const items = Array.isArray(parsed) ? parsed : (parsed.devices || []);
        items.forEach((item, i) => {
          if (!item || typeof item !== "object") return;
          const idx = i + 1;
          const dev = item.device || item.host || `Device #${idx}`;
          const soft = String(item.software || item.package || item.os || "").toLowerCase();
          const ver = String(item.version || "");
          const vt = parseVer(ver);
          if (soft.includes("openssl") && vt.length && verLessThan(vt, [3, 0, 0])) {
            findings.push(makeFinding({
              id: `cfg-inv-openssl-${idx}`, category: "config", severity: "high",
              title_en: `Outdated OpenSSL (${ver}) on ${dev}`, title_ar: `إصدار OpenSSL قديم (${ver}) على ${dev}`,
              description_en: "OpenSSL versions below 3.0 have reached End-of-Life for community support.",
              description_ar: "إصدارات OpenSSL الأقدم من 3.0 انتهى دعمها الأمني الرسمي.",
              remediation_en: "Upgrade OpenSSL to a supported 3.x LTS release.",
              remediation_ar: "قم بترقية OpenSSL إلى إصدار 3.x LTS مدعوم.",
              evidence: JSON.stringify(item),
            }));
          }
          if (item.smbv1 === true || String(item.features || "").toLowerCase().includes("smbv1")) {
            findings.push(makeFinding({
              id: `cfg-inv-smb-${idx}`, category: "config", severity: "critical",
              title_en: `SMBv1 Enabled on ${dev}`, title_ar: `بروتوكول SMBv1 مفعّل على ${dev}`,
              description_en: "Legacy SMBv1 increases lateral movement and ransomware exposure.",
              description_ar: "بروتوكول SMBv1 يزيد من مخاطر الحركة الجانبية والبرمجيات الضارة.",
              remediation_en: "Disable SMBv1 and enforce SMBv3 encryption.",
              remediation_ar: "عطّل SMBv1 وافرض استخدام SMBv3 المشفر.",
              evidence: JSON.stringify(item),
            }));
          }
        });
        return findings;
      } catch (_e) {
        // fallback
      }
    }

    const lowerAll = text.toLowerCase();
    const hasCisco = lowerAll.includes("hostname ") || lowerAll.includes("line vty");
    const hasPwEnc = lowerAll.includes("service password-encryption");

    text.split(/\r?\n/).forEach((rawLine, i) => {
      const idx = i + 1;
      const line = rawLine.trim();
      if (!line || line.startsWith("#") || line.startsWith("!")) return;
      CONFIG_RULES.forEach((rule) => {
        if (rule.pattern.test(line)) {
          findings.push(makeFinding({
            id: `${rule.id}-${idx}`, category: "config", severity: rule.severity,
            title_en: rule.title_en, title_ar: rule.title_ar,
            description_en: rule.description_en, description_ar: rule.description_ar,
            remediation_en: rule.remediation_en, remediation_ar: rule.remediation_ar,
            evidence: line, line_number: idx, command_hint: rule.command_hint,
          }));
        }
      });
    });

    if (hasCisco && !hasPwEnc) {
      findings.push(makeFinding({
        id: "cfg-cisco-no-pw-encryption", category: "config", severity: "medium",
        title_en: "Cisco 'service password-encryption' Not Detected",
        title_ar: "أمر تشفير كلمات المرور 'service password-encryption' غير مفعّل",
        description_en: "Without 'service password-encryption', line and user passwords appear in plaintext in configs.",
        description_ar: "بدون تفعيل هذا الأمر تظهر كلمات المرور كنص واضح داخل ملفات إعدادات الموجه.",
        remediation_en: "Enable 'service password-encryption' and prefer Type 8/9 secrets.",
        remediation_ar: "فعّل 'service password-encryption' واستخدم كلمات مرور سرية مشفرة.",
        evidence: "Router configuration missing 'service password-encryption'",
        command_hint: "service password-encryption",
      }));
    }
    return findings;
  }

  function inc(map, key) {
    map[key] = (map[key] || 0) + 1;
  }

  function topEntries(map, limit) {
    return Object.keys(map).map((k) => ({ key: k, count: map[k] })).sort((a, b) => b.count - a.count).slice(0, limit);
  }

  function auditLogs(text) {
    const findings = [];
    const failedIps = {};
    const targetedUsers = {};
    const blockedIps = {};
    const blockedPorts = {};
    let totalLines = 0;

    text.split(/\r?\n/).forEach((rawLine) => {
      const line = rawLine.trim();
      if (!line) return;
      totalLines += 1;
      const sshFail = line.match(/(?:Failed password|Invalid user|authentication failure).*?(?:for\s+(?:invalid user\s+)?(\S+)\s+)?from\s+(\d{1,3}(?:\.\d{1,3}){3})/i);
      if (sshFail) {
        inc(targetedUsers, sshFail[1] || "unknown");
        inc(failedIps, sshFail[2]);
        return;
      }
      if (line.includes("UFW BLOCK") || line.includes("DPT=")) {
        const src = line.match(/\bSRC=(\d{1,3}(?:\.\d{1,3}){3})/);
        const dpt = line.match(/\bDPT=(\d{1,5})/);
        if (src) inc(blockedIps, src[1]);
        if (dpt) inc(blockedPorts, dpt[1]);
      }
    });

    topEntries(failedIps, 10).forEach(({ key: ip, count }) => {
      if (count >= 5) {
        findings.push(makeFinding({
          id: `logs-bruteforce-${ip}`, category: "logs", severity: count >= 15 ? "critical" : "high",
          title_en: `Repeated Authentication Failures from ${ip} (${count} attempts)`,
          title_ar: `محاولات دخول فاشلة متكررة من ${ip} (${count} محاولة)`,
          description_en: "High-frequency failed logins from a single IP indicate automated credential brute-force activity.",
          description_ar: "تكرار فشل تسجيل الدخول من عنوان IP واحد يشير إلى محاولات تخمين آلية.",
          remediation_en: "Block or rate-limit the source IP via firewall/Fail2Ban and enforce SSH key authentication.",
          remediation_ar: "احجب أو قيّد معدل الطلبات لهذا العنوان عبر الجدار الناري أو Fail2Ban وفعّل مفاتيح SSH.",
          evidence: `Source IP ${ip}: ${count} failed authentication events`,
          command_hint: `sudo ufw insert 1 deny from ${ip} to any`,
        }));
      }
    });

    if ((targetedUsers.root || 0) >= 3) {
      findings.push(makeFinding({
        id: "logs-root-targeted", category: "logs", severity: "high",
        title_en: `Privileged 'root' Account Targeted (${targetedUsers.root} failed attempts)`,
        title_ar: `استهداف حساب 'root' ذي الصلاحيات العليا (${targetedUsers.root} محاولات)`,
        description_en: "Attackers frequently target default privileged accounts such as root or admin.",
        description_ar: "غالباً ما تستهدف المحاولات الآلية الحسابات الافتراضية ذات الصلاحيات العليا مثل root.",
        remediation_en: "Ensure PermitRootLogin is disabled and monitor privileged access logs.",
        remediation_ar: "تأكد من تعطيل PermitRootLogin وراقب سجلات الوصول للحسابات الإدارية.",
        evidence: `Targeted account 'root': ${targetedUsers.root} hits`,
        command_hint: "PermitRootLogin no",
      }));
    }

    topEntries(blockedIps, 5).forEach(({ key: ip, count }) => {
      if (count >= 4) {
        findings.push(makeFinding({
          id: `logs-port-probe-${ip}`, category: "logs", severity: "medium",
          title_en: `Repeated Blocked Connection Attempts from ${ip} (${count} drops)`,
          title_ar: `محاولات اتصال محجوبة متكررة من ${ip} (${count} حجب)`,
          description_en: "Firewall logs show repeated dropped packets from this source IP across closed ports.",
          description_ar: "تُظهر سجلات الجدار الناري تكرار حجب حزم واردة من هذا العنوان على منافذ مغلقة.",
          remediation_en: "Keep perimeter deny rules active and consider temporary blocklisting at the edge.",
          remediation_ar: "حافظ على تفعيل قواعد المنع وفكّر في حجب العنوان مؤقتاً على مستوى بوابة الشبكة.",
          evidence: `UFW/Firewall drops from ${ip}: ${count} events`,
          command_hint: `sudo ufw insert 1 deny from ${ip}`,
        }));
      }
    });

    const sumVals = (m) => Object.keys(m).reduce((acc, k) => acc + m[k], 0);
    return {
      findings,
      log_stats: {
        total_lines: totalLines,
        failed_auth_total: sumVals(failedIps),
        blocked_packets_total: sumVals(blockedIps),
        top_failed_ips: topEntries(failedIps, 5).map((x) => ({ ip: x.key, count: x.count })),
        top_targeted_users: topEntries(targetedUsers, 5).map((x) => ({ user: x.key, count: x.count })),
        top_blocked_ports: topEntries(blockedPorts, 5).map((x) => ({ port: Number(x.key), count: x.count })),
      },
    };
  }

  function calculateScore(findings) {
    const tierPenalties = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    findings.forEach((f) => {
      const sev = f.severity || "info";
      tierPenalties[sev] = (tierPenalties[sev] || 0) + (SEVERITY_WEIGHTS[sev] || 0);
    });
    let total = 0;
    Object.keys(tierPenalties).forEach((sev) => {
      total += Math.min(tierPenalties[sev], SEVERITY_PENALTY_CAPS[sev] ?? 100);
    });
    return Math.max(0, Math.min(100, 100 - total));
  }

  function socketKey(s) {
    return `${s.protocol || "TCP"}:${s.port}:${s.address || "*"}`;
  }

  function computeAuditDiff(currentReport, previousEntry) {
    if (!previousEntry || !previousEntry.report) return null;
    const prevReport = previousEntry.report;
    const currMap = {};
    const prevMap = {};

    (currentReport.parsed_ports || []).forEach((s) => {
      if (s.listening) currMap[socketKey(s)] = s;
    });
    (prevReport.parsed_ports || []).forEach((s) => {
      if (s.listening) prevMap[socketKey(s)] = s;
    });

    const newlyOpened = Object.keys(currMap).filter((k) => !prevMap[k]).sort().map((k) => currMap[k]);
    const closed = Object.keys(prevMap).filter((k) => !currMap[k]).sort().map((k) => prevMap[k]);

    const currTitles = new Set((currentReport.findings || []).filter((f) => f.severity !== "info").map((f) => f.title_en));
    const prevTitles = new Set((prevReport.findings || []).filter((f) => f.severity !== "info").map((f) => f.title_en));

    let newFindings = 0;
    currTitles.forEach((t) => { if (!prevTitles.has(t)) newFindings += 1; });
    let resolvedFindings = 0;
    prevTitles.forEach((t) => { if (!currTitles.has(t)) resolvedFindings += 1; });

    return {
      previous_audit_id: previousEntry.id || "",
      previous_audit_name: previousEntry.name || "",
      previous_timestamp: previousEntry.timestamp || "",
      previous_score: prevReport.score ?? 100,
      score_delta: (currentReport.score ?? 100) - (prevReport.score ?? 100),
      newly_opened_ports: newlyOpened,
      closed_ports: closed,
      new_findings_count: newFindings,
      resolved_findings_count: resolvedFindings,
    };
  }

  function runAudit(text, mode, policy) {
    const cleaned = String(text || "").trim();
    const requested = ["auto", "firewall", "ports", "config", "logs", "combined"].includes(mode) ? mode : "auto";
    const effective = requested === "auto" ? detectInputType(cleaned) : requested;

    if (!cleaned) {
      return {
        mode_requested: requested, mode_detected: effective, score: 100, grade: "A",
        summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        findings: [], parsed_ports: [], socket_stats: {}, log_stats: {},
      };
    }

    let findings = [];
    let parsedPorts = [];
    let socketStats = {};
    let logStats = {};

    if (effective === "firewall" || effective === "combined") findings = findings.concat(auditFirewall(cleaned));
    if (effective === "ports" || effective === "combined") {
      const pRes = auditPorts(cleaned, policy);
      findings = findings.concat(pRes.findings);
      parsedPorts = pRes.parsed_ports;
      socketStats = pRes.socket_stats;
    }
    if (effective === "config" || effective === "combined") findings = findings.concat(auditConfig(cleaned));
    if (effective === "logs" || effective === "combined") {
      const logRes = auditLogs(cleaned);
      findings = findings.concat(logRes.findings);
      logStats = logRes.log_stats;
    }

    findings.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));

    const summary = {
      total: findings.length,
      critical: findings.filter((f) => f.severity === "critical").length,
      high: findings.filter((f) => f.severity === "high").length,
      medium: findings.filter((f) => f.severity === "medium").length,
      low: findings.filter((f) => f.severity === "low").length,
      info: findings.filter((f) => f.severity === "info").length,
    };

    const score = calculateScore(findings);
    const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";

    return {
      mode_requested: requested, mode_detected: effective, score, grade,
      summary, findings, parsed_ports: parsedPorts, socket_stats: socketStats, log_stats: logStats,
    };
  }

  window.NetShieldOffline = { DEFAULT_POLICY, SAMPLES, computeAuditDiff, detectInputType, runAudit };
})();

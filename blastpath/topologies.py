"""Three realistic built-in attack-path lab topologies for BlastPath."""

from __future__ import annotations

from typing import Dict

from .graph import AttackGraph, Edge, Node


def build_hybrid_corp() -> AttackGraph:
    """17-node Hybrid Cloud + On-Prem Active Directory Enterprise."""
    g = AttackGraph(
        id="hybrid_corp",
        name="Hybrid Cloud + AD Enterprise",
        description="Public ingress through DMZ web/VPN/API into corporate Active Directory, AWS IAM roles, and 3 crown jewels.",
    )
    nodes = [
        # Tier 0: External Entry
        Node("inet", "Internet", "internet", 0, "external", 10, is_entry=True, os_or_tech="Untrusted WAN", x=65, y=260),
        # Tier 1: Perimeter / DMZ
        Node("api_gw", "Public API GW", "service", 1, "dmz", 40, os_or_tech="REST / Node.js", x=225, y=105),
        Node("web_app", "Portal Web App", "server", 1, "dmz", 45, os_or_tech="PHP 8.2 / Nginx", x=225, y=260),
        Node("vpn_gw", "SSL-VPN Edge", "waf", 1, "dmz", 50, os_or_tech="Edge Appliance", x=225, y=415),
        # Tier 2: Build / Jump / Corp Foothold
        Node("ci_run", "CI/CD Runner", "ci_runner", 2, "cloud", 60, os_or_tech="Linux Runner", x=405, y=85),
        Node("app_srv", "App Server", "server", 2, "corp", 55, os_or_tech="Ubuntu 24.04", x=405, y=205),
        Node("jump", "Bastion Jump", "host", 2, "corp", 60, os_or_tech="OpenSSH 9.6", x=405, y=330),
        Node("ws_dev", "Dev Workstation", "workstation", 2, "corp", 45, os_or_tech="Windows 11", x=405, y=440),
        # Tier 3: Identity, Secrets & Pivots
        Node("svc_acct", "svc_deploy", "identity", 3, "ad", 70, os_or_tech="AD Service Acct", x=595, y=105),
        Node("iam_role", "AWS IAM Role", "role", 3, "cloud", 78, os_or_tech="STS AssumeRole", x=595, y=220),
        Node("vault", "Secrets Vault", "secret", 3, "cloud", 82, os_or_tech="KMS / Vault", x=595, y=335),
        Node("ad_dc", "Domain Ctrl", "identity", 3, "ad", 92, os_or_tech="AD DS / Kerberos", x=595, y=445),
        # Tier 4: Admin Fabric
        Node("k8s_ctl", "Prod K8s Ctrl", "k8s", 4, "cloud", 90, os_or_tech="EKS Control Plane", x=775, y=165),
        Node("db_proxy", "DB Bastion", "service", 4, "corp", 80, os_or_tech="PgBouncer / TLS", x=775, y=345),
        # Tier 5: Crown Jewels
        Node("cj_k8s", "Prod Cluster", "crown_jewel", 5, "crown", 98, is_crown=True, os_or_tech="K8s Workloads", x=930, y=110),
        Node("cj_db", "Customer DB", "crown_jewel", 5, "crown", 100, is_crown=True, os_or_tech="PostgreSQL HA", x=930, y=260),
        Node("cj_wire", "Treasury API", "crown_jewel", 5, "crown", 100, is_crown=True, os_or_tech="Wire Settlement", x=930, y=410),
    ]
    for nd in nodes:
        g.add_node(nd)

    edges = [
        # Perimeter exposures
        Edge("e01", "inet", "api_gw", "exploit", "IDOR / Auth Bypass", 0.72, 4.0, "T1190", "Enforce OAuth2 scope checks + API rate limiting"),
        Edge("e02", "inet", "web_app", "exploit", "SQLi / Deserial.", 0.68, 5.0, "T1190", "Switch to parameterized PDO + patch framework"),
        Edge("e03", "inet", "vpn_gw", "cred_reuse", "No-MFA Cred Stuff", 0.62, 3.0, "T1078", "Enforce hardware/TOTP MFA on SSL-VPN"),
        # DMZ -> Corp/Cloud pivots
        Edge("e04", "api_gw", "ci_run", "supply_chain", "Webhook SSRF", 0.66, 3.5, "T1195", "Verify HMAC webhook signatures & block metadata IP"),
        Edge("e05", "api_gw", "app_srv", "lateral", "mTLS Missing", 0.58, 3.0, "T1021", "Enforce strict mTLS between API GW and App Server"),
        Edge("e06", "web_app", "app_srv", "exploit", "RCE File Upload", 0.76, 4.0, "T1505", "Block executable uploads & isolate PHP-FPM pool"),
        Edge("e07", "vpn_gw", "jump", "ssh_key", "Shared VPN Subnet", 0.70, 2.5, "T1021.004", "Segment VPN VLAN & require short-lived SSH certs"),
        Edge("e08", "vpn_gw", "ws_dev", "phish", "RDP Exposed", 0.54, 2.5, "T1021.001", "Close RDP to VPN; enforce ZTNA device posture"),
        # Internal lateral movement & AD escalation
        Edge("e09", "ci_run", "svc_acct", "read_secret", "Env Token Leak", 0.84, 2.0, "T1552", "Move CI secrets to OIDC ephemeral federation"),
        Edge("e10", "app_srv", "svc_acct", "cred_reuse", "Plaintext .env", 0.74, 2.0, "T1552.001", "Remove plaintext creds; inject via KMS sidecar"),
        Edge("e11", "app_srv", "vault", "read_secret", "Overbroad Token", 0.65, 3.5, "T1552.004", "Scope Vault policies to least-privilege paths"),
        Edge("e12", "jump", "vault", "ssh_key", "Unrotated Key", 0.52, 3.0, "T1552.004", "Enable SSH CA + 24h key TTL rotation"),
        Edge("e13", "jump", "ad_dc", "kerberoast", "Weak SPN Hash", 0.71, 3.5, "T1558.003", "Migrate SPNs to gMSA with 25-char AES passwords"),
        Edge("e14", "ws_dev", "ad_dc", "admin_to", "Local Admin Reuse", 0.78, 3.0, "T1078.002", "Deploy LAPS & remove shared local admin hashes"),
        # Identity -> Cloud Admin
        Edge("e15", "svc_acct", "iam_role", "assume_role", "Wildcard PassRole", 0.88, 2.5, "T1550", "Eliminate iam:PassRole * wildcard permission"),
        Edge("e16", "svc_acct", "k8s_ctl", "admin_to", "Cluster-Admin SA", 0.64, 4.0, "T1611", "Replace cluster-admin with namespace RBAC role"),
        Edge("e17", "iam_role", "k8s_ctl", "assume_role", "EKS Admin Map", 0.82, 3.0, "T1098", "Separate CI deploy role from EKS master RBAC"),
        Edge("e18", "iam_role", "vault", "read_secret", "KMS Decrypt *", 0.76, 3.0, "T1552", "Restrict kms:Decrypt to tagged prod keys"),
        Edge("e19", "vault", "db_proxy", "cred_reuse", "Static DB Cred", 0.81, 3.5, "T1078", "Enable dynamic short-lived PostgreSQL IAM auth"),
        Edge("e20", "ad_dc", "db_proxy", "admin_to", "DA -> DB Group", 0.79, 4.0, "T1484", "Break AD tiering: forbid DA logon on DB bastion"),
        Edge("e21", "ad_dc", "cj_wire", "admin_to", "Unsegregated Tier0", 0.56, 6.0, "T1078.002", "Require dual-control HSM approval for Treasury"),
        # Final approach -> Crown Jewels
        Edge("e22", "k8s_ctl", "cj_k8s", "admin_to", "Exec Prod Pods", 0.90, 5.0, "T1609", "Disable exec into prod ns; enforce admission OPA"),
        Edge("e23", "k8s_ctl", "cj_db", "lateral", "NetworkPolicy Off", 0.68, 3.5, "T1046", "Enforce strict K8s NetworkPolicy egress allowlist"),
        Edge("e24", "db_proxy", "cj_db", "exfil", "Unencrypted Dump", 0.86, 4.5, "T1041", "Enable row-level audit + egress DLP block"),
        Edge("e25", "db_proxy", "cj_wire", "lateral", "Shared Service Net", 0.60, 4.0, "T1021", "Micro-segment Treasury VLAN with firewall policy"),
        Edge("e26", "cj_k8s", "cj_db", "read_secret", "Mounted DB Env", 0.55, 3.0, "T1552", "Use read-only replicas + separate tenant creds"),
    ]
    for ed in edges:
        g.add_edge(ed)
    return g


def build_saas_k8s() -> AttackGraph:
    """10-node Cloud-Native Kubernetes & CI/CD Supply-Chain Attack Graph."""
    g = AttackGraph(
        id="saas_k8s",
        name="Cloud-Native K8s & CI/CD",
        description="Supply-chain path from public Pull Request through container registry & pod escape to cloud data lake.",
    )
    nodes = [
        Node("inet", "Public PR / Git", "internet", 0, "external", 10, is_entry=True, os_or_tech="External Fork", x=70, y=260),
        Node("gh_act", "CI Runner", "ci_runner", 1, "cloud", 50, os_or_tech="Ephemeral VM", x=255, y=150),
        Node("ingress", "K8s Ingress", "waf", 1, "dmz", 45, os_or_tech="Envoy / TLS", x=255, y=370),
        Node("reg", "Image Registry", "service", 2, "cloud", 65, os_or_tech="ECR / GHCR", x=450, y=150),
        Node("pod_api", "API Pod", "k8s", 2, "cloud", 60, os_or_tech="Distroless?", x=450, y=370),
        Node("node_ec2", "Worker Node", "server", 3, "cloud", 78, os_or_tech="Containerd", x=635, y=260),
        Node("imds", "IMDSv1 Meta", "secret", 3, "cloud", 82, os_or_tech="169.254.169.254", x=635, y=110),
        Node("iam_ops", "Ops IAM Role", "role", 4, "cloud", 90, os_or_tech="AWS IAM", x=800, y=180),
        Node("cj_s3", "S3 Data Lake", "crown_jewel", 5, "crown", 100, is_crown=True, os_or_tech="PII Buckets", x=930, y=140),
        Node("cj_rds", "Prod RDS DB", "crown_jewel", 5, "crown", 100, is_crown=True, os_or_tech="Aurora PG", x=930, y=360),
    ]
    for nd in nodes:
        g.add_node(nd)
    edges = [
        Edge("k01", "inet", "gh_act", "supply_chain", "Poisoned PR Action", 0.75, 3.0, "T1195.002", "Pin action SHAs & require maintainer approval"),
        Edge("k02", "inet", "ingress", "exploit", "RCE Deserial.", 0.55, 4.5, "T1190", "WAF rule + upgrade vulnerable dependency"),
        Edge("k03", "gh_act", "reg", "cred_reuse", "Broad Push Token", 0.85, 2.0, "T1552", "Use signed Cosign builds + short OIDC token"),
        Edge("k04", "gh_act", "imds", "read_secret", "SSRF to IMDSv1", 0.68, 2.0, "T1552.005", "Enforce IMDSv2 hop-limit=1"),
        Edge("k05", "reg", "node_ec2", "supply_chain", "Backdoored Image", 0.82, 4.0, "T1525", "Block unsigned images via admission controller"),
        Edge("k06", "ingress", "pod_api", "lateral", "Direct Pod Route", 0.72, 2.5, "T1021", "Tighten ingress path allowlist"),
        Edge("k07", "pod_api", "node_ec2", "exploit", "Privileged Pod", 0.78, 3.0, "T1611", "Enforce Pod Security Standards (Restricted)"),
        Edge("k08", "pod_api", "imds", "read_secret", "Pod IMDS Access", 0.70, 2.0, "T1552.005", "Block metadata route via CNI Policy; use IRSA"),
        Edge("k09", "imds", "iam_ops", "assume_role", "Instance Profile", 0.90, 2.5, "T1550", "Replace shared profile with scoped IRSA"),
        Edge("k10", "node_ec2", "iam_ops", "assume_role", "Host Role Pivot", 0.80, 3.5, "T1078.004", "Remove S3/RDS privileges from node IAM role"),
        Edge("k11", "iam_ops", "cj_s3", "exfil", "s3:GetObject *", 0.92, 3.0, "T1530", "Apply bucket policy + VPC endpoint lock"),
        Edge("k12", "iam_ops", "cj_rds", "admin_to", "IAM DB Auth *", 0.76, 4.0, "T1078", "Scope DB creds to read-only analyst role"),
        Edge("k13", "node_ec2", "cj_rds", "lateral", "Open SG 5432", 0.64, 2.5, "T1046", "Restrict RDS SG to app pods only"),
    ]
    for ed in edges:
        g.add_edge(ed)
    return g


def build_ot_convergence() -> AttackGraph:
    """9-node IT/OT Power Substation Convergence Attack Graph (pairs conceptually with GhostGrid!)."""
    g = AttackGraph(
        id="ot_convergence",
        name="IT/OT Substation Convergence",
        description="Lateral pivot from corporate phishing across Historian jump server into SCADA Master and Safety SIS relays.",
    )
    nodes = [
        Node("inet", "Phish / WAN", "internet", 0, "external", 10, is_entry=True, os_or_tech="Email / VPN", x=70, y=260),
        Node("ws_eng", "Corp Laptop", "workstation", 1, "corp", 35, os_or_tech="Windows 11", x=250, y=170),
        Node("mail_srv", "Vendor Portal", "service", 1, "dmz", 40, os_or_tech="HTTPS Edge", x=250, y=355),
        Node("corp_ad", "Corp Active Dir", "identity", 2, "ad", 70, os_or_tech="AD DS", x=440, y=260),
        Node("hist", "OT Historian", "server", 3, "dmz", 78, os_or_tech="Dual-NIC Bridge", x=620, y=155),
        Node("ews", "Eng. Workstation", "workstation", 3, "ot", 82, os_or_tech="Relay Config Tool", x=620, y=365),
        Node("scada", "SCADA Master", "server", 4, "ot", 94, os_or_tech="IEC-61850 / HMI", x=785, y=260),
        Node("cj_plc", "Substation PLC", "crown_jewel", 5, "crown", 100, is_crown=True, os_or_tech="Modbus/TCP 502", x=930, y=165),
        Node("cj_sis", "Safety SIS Relay", "crown_jewel", 5, "crown", 100, is_crown=True, os_or_tech="ANSI 50/51 Trip", x=930, y=360),
    ]
    for nd in nodes:
        g.add_node(nd)
    edges = [
        Edge("o01", "inet", "ws_eng", "phish", "Macro Attachment", 0.65, 3.0, "T1566", "Disable Office macros + deploy EDR"),
        Edge("o02", "inet", "mail_srv", "cred_reuse", "Vendor Cred Leak", 0.58, 2.5, "T1078", "Enforce FIDO2 MFA for vendor portal"),
        Edge("o03", "ws_eng", "corp_ad", "kerberoast", "Corp Password Spray", 0.72, 3.0, "T1558.003", "Apply tiering + gMSA + detection rules"),
        Edge("o04", "mail_srv", "corp_ad", "lateral", "Shared AD Auth", 0.60, 3.5, "T1078", "Isolate vendor auth into separate IdP"),
        Edge("o05", "corp_ad", "hist", "lateral", "Dual-NIC Forward", 0.80, 3.0, "T1021", "Insert unidirectional data diode on Historian"),
        Edge("o06", "corp_ad", "ews", "ssh_key", "RDP Over Jump", 0.66, 3.5, "T1021.001", "Mandate PAM + session recording for OT EWS"),
        Edge("o07", "hist", "scada", "exploit", "Legacy SMBv1", 0.76, 2.5, "T0886", "Disable SMBv1 + patch Historian firewall"),
        Edge("o08", "ews", "scada", "cred_reuse", "Shared HMI Pass", 0.82, 2.0, "T0859", "Unique role-based HMI credentials per bay"),
        Edge("o09", "scada", "cj_plc", "modbus", "Unauth Modbus 502", 0.90, 4.0, "T0855", "Enforce Modbus allowlist + read-only proxy"),
        Edge("o10", "scada", "cj_sis", "modbus", "No Safety Lockout", 0.72, 5.0, "T0831", "Hardwire physical RUN/PROGRAM key switch"),
        Edge("o11", "ews", "cj_plc", "modbus", "Direct Engineering", 0.68, 3.5, "T0836", "ACL PLC write access to maintenance window"),
    ]
    for ed in edges:
        g.add_edge(ed)
    return g


TOPOLOGY_BUILDERS = {
    "hybrid_corp": build_hybrid_corp,
    "saas_k8s": build_saas_k8s,
    "ot_convergence": build_ot_convergence,
}


def get_topology(key: str) -> AttackGraph:
    builder = TOPOLOGY_BUILDERS.get((key or "hybrid_corp").strip().lower(), build_hybrid_corp)
    return builder()


def list_topologies() -> list[Dict[str, str]]:
    out = []
    for k, fn in TOPOLOGY_BUILDERS.items():
        g = fn()
        out.append({"id": g.id, "name": g.name, "description": g.description, "nodes": len(g.nodes), "edges": len(g.edges)})
    return out

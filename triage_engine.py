import argparse
import json
import sys
from dataclasses import dataclass

CONTEXT_WEIGHTS = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_WEIGHTS = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_WEIGHTS = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

PRIORITIES = [
    (18, "P0", "🚨 P0", "< 24 Heures",
     "Blocage pipeline immédiat, WAF virtuel ou patch d'extrême urgence."),
    (12, "P1", "🔥 P1", "7 Jours",
     "Intégration obligatoire dans le sprint de dev en cours."),
    (6, "P2", "⚠️ P2", "30 Jours",
     "Remédiation lors de la prochaine release majeure."),
    (2, "P3", "💤 P3", "90 Jours",
     "Traitement lors d'un sprint d'assainissement de dette technique."),
    (0, "P4", "✅ P4", "Aucun (Clôturé)",
     "Faux positif ou code non atteignable : ticket archivé avec justification."),
]

WIDE_CHARS = {0x26A0, 0x2705, 0x1F6A8, 0x1F525, 0x1F4A4, 0x1F6E1}


@dataclass
class VulnerabilityAlert:
    cve_id: str
    package: str
    installed_version: str
    asset_name: str
    asset_context: str
    severity: str
    cvss_score: float
    exploitability: str


@dataclass
class TriageResult:
    alert: VulnerabilityAlert
    score: int
    priority: str
    label: str
    sla: str
    action: str


def severity_from_cvss(cvss_score):
    if cvss_score >= 9.0:
        return "CRITICAL"
    if cvss_score >= 7.0:
        return "HIGH"
    return "MEDIUM"


def evaluate_vulnerability(vuln):
    context = CONTEXT_WEIGHTS[vuln.asset_context]
    severity = SEVERITY_WEIGHTS[vuln.severity]
    exploit = EXPLOITABILITY_WEIGHTS[vuln.exploitability]
    score = context * severity * exploit
    for threshold, code, label, sla, action in PRIORITIES:
        if score >= threshold:
            return TriageResult(vuln, score, code, label, sla, action)
    raise ValueError(f"score invalide: {score}")


def display_width(text):
    width = 0
    for char in text:
        if char in "️‍":
            continue
        width += 2 if ord(char) in WIDE_CHARS else 1
    return width


def pad(text, width):
    return text + " " * max(0, width - display_width(text))


def run_triage_engine(alerts, out=sys.stdout):
    results = sorted((evaluate_vulnerability(a) for a in alerts),
                     key=lambda r: r.score, reverse=True)
    widths = (16, 27, 5, 8, 15)
    line = "=" * 130
    sep = "-" * 130
    print(line, file=out)
    print("🛡️  MOTEUR DE TRIAGE AUTOMATISÉ DEVSECOPS (SCA RISK ENGINE)", file=out)
    print(line, file=out)
    header = ["CVE", "PACKAGE", "SCORE", "PRIORITÉ", "SLA"]
    print(" | ".join(pad(h, w) for h, w in zip(header, widths)) + " | ACTION INDUSTRIELLE", file=out)
    print(sep, file=out)
    for r in results:
        a = r.alert
        cells = [a.cve_id, f"{a.package}@{a.installed_version}", str(r.score), r.label, r.sla]
        print(" | ".join(pad(c, w) for c, w in zip(cells, widths)) + f" | {r.action}", file=out)
    print(line, file=out)
    return results


def sample_alerts():
    return [
        VulnerabilityAlert("CVE-2021-44228", "log4j-core", "2.14.1", "payment-gateway",
                           "INTERNET_FACING_CRITICAL", "CRITICAL", 10.0, "CISA_KEV_EXPLOITED"),
        VulnerabilityAlert("CVE-2022-22965", "spring-beans", "5.3.17", "customer-portal",
                           "INTERNET_FACING_CRITICAL", "HIGH", 8.1, "PUBLIC_POC"),
        VulnerabilityAlert("CVE-2020-8203", "lodash", "4.17.15", "hr-dashboard",
                           "INTERNAL_SENSITIVE", "MEDIUM", 5.8, "CISA_KEV_EXPLOITED"),
        VulnerabilityAlert("CVE-2022-24999", "express", "4.17.1", "internal-wiki",
                           "INTERNAL_SENSITIVE", "MEDIUM", 5.3, "PUBLIC_POC"),
        VulnerabilityAlert("CVE-2023-45857", "axios", "1.5.0", "batch-reporting",
                           "INTERNAL_BATCH", "MEDIUM", 6.5, "NO_KNOWN_EXPLOIT"),
        VulnerabilityAlert("CVE-2023-35116", "jackson-databind", "2.14.0", "payment-gateway",
                           "INTERNET_FACING_CRITICAL", "CRITICAL", 9.8, "UNREACHABLE"),
    ]


def load_kev(path):
    if not path:
        return set()
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    return {item["cveID"] for item in data.get("vulnerabilities", [])}


def best_cvss(cvss_block):
    scores = []
    for entry in (cvss_block or {}).values():
        for key in ("V3Score", "V40Score"):
            if entry.get(key):
                scores.append(float(entry[key]))
    return max(scores) if scores else None


def exploitability_for(cve_id, kev, unreachable, poc):
    if cve_id in unreachable:
        return "UNREACHABLE"
    if cve_id in kev:
        return "CISA_KEV_EXPLOITED"
    if cve_id in poc:
        return "PUBLIC_POC"
    return "NO_KNOWN_EXPLOIT"


def parse_trivy_json(path, asset_name, asset_context, kev, unreachable, poc):
    with open(path, encoding="utf-8") as handle:
        report = json.load(handle)
    alerts = []
    for result in report.get("Results", []):
        for vuln in result.get("Vulnerabilities") or []:
            cvss = best_cvss(vuln.get("CVSS"))
            severity = vuln.get("Severity", "MEDIUM").upper()
            if cvss is not None:
                severity = severity_from_cvss(cvss)
            alerts.append(VulnerabilityAlert(
                vuln["VulnerabilityID"], vuln.get("PkgName", "?"),
                vuln.get("InstalledVersion", "?"), asset_name, asset_context,
                severity if severity in SEVERITY_WEIGHTS else "MEDIUM",
                cvss if cvss is not None else 0.0,
                exploitability_for(vuln["VulnerabilityID"], kev, unreachable, poc)))
    return alerts


def parse_trivy_sarif(path, asset_name, asset_context, kev, unreachable, poc):
    with open(path, encoding="utf-8") as handle:
        sarif = json.load(handle)
    alerts = []
    for run in sarif.get("runs", []):
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for result in run.get("results", []):
            cve_id = result.get("ruleId", "UNKNOWN")
            props = rules.get(cve_id, {}).get("properties", {})
            cvss = float(props.get("security-severity", 0) or 0)
            package, version = "?", "?"
            for row in result.get("message", {}).get("text", "").splitlines():
                if row.startswith("Package:"):
                    package = row.split(":", 1)[1].strip()
                elif row.startswith("Installed Version:"):
                    version = row.split(":", 1)[1].strip()
            alerts.append(VulnerabilityAlert(
                cve_id, package, version, asset_name, asset_context,
                severity_from_cvss(cvss), cvss,
                exploitability_for(cve_id, kev, unreachable, poc)))
    return alerts


def main():
    parser = argparse.ArgumentParser(description="Moteur de triage SCA P0 à P4")
    parser.add_argument("--json", help="rapport Trivy JSON natif")
    parser.add_argument("--sarif", help="rapport Trivy SARIF")
    parser.add_argument("--asset", default="application")
    parser.add_argument("--context", default="INTERNET_FACING_CRITICAL",
                        choices=sorted(CONTEXT_WEIGHTS))
    parser.add_argument("--kev", help="catalogue CISA KEV (known_exploited_vulnerabilities.json)")
    parser.add_argument("--unreachable", nargs="*", default=[])
    parser.add_argument("--poc", nargs="*", default=[])
    parser.add_argument("--fail-on", choices=["P0", "P1", "P2", "P3"],
                        help="code de sortie 1 si une alerte atteint cette priorité")
    args = parser.parse_args()

    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    if args.json or args.sarif:
        kev = load_kev(args.kev)
        parse = parse_trivy_json if args.json else parse_trivy_sarif
        alerts = parse(args.json or args.sarif, args.asset, args.context,
                       kev, set(args.unreachable), set(args.poc))
    else:
        alerts = sample_alerts()

    results = run_triage_engine(alerts)

    if args.fail_on:
        order = ["P0", "P1", "P2", "P3"]
        limit = order.index(args.fail_on)
        if any(r.priority in order and order.index(r.priority) <= limit for r in results):
            sys.exit(1)


if __name__ == "__main__":
    main()

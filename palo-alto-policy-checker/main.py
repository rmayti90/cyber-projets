#!/usr/bin/env python3
"""
Palo Alto Policy Quality Checker
Usage:
  python main.py offline --config running-config.xml
  python main.py online  --host 192.168.1.1 --username admin --password secret
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from checker.models import Severity
from checker.analyzer import PolicyAnalyzer
from checker.reporter import ReportGenerator


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pa-policy-checker",
        description="Audit qualité des security policies Palo Alto (BPA/CIS)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  # Analyser un fichier XML exporté depuis Panorama ou PAN-OS
  python main.py offline --config running-config.xml

  # Connexion directe au firewall (authentification par mdp)
  python main.py online --host 192.168.1.1 --username admin --password secret

  # Connexion par clé API, rapport HTML uniquement, sévérité minimum HIGH
  python main.py online --host fw.corp.lan --api-key XXXX --format html --severity high

  # Rapport texte uniquement
  python main.py offline --config config.xml --format text --output rapport
        """,
    )

    subparsers = parser.add_subparsers(dest="mode", metavar="MODE")
    subparsers.required = True

    # --- Mode offline ---
    off = subparsers.add_parser("offline", help="Analyser un fichier XML de configuration")
    off.add_argument(
        "--config", "-c", required=True, metavar="FILE",
        help="Chemin vers le fichier XML PAN-OS (running config, config export)"
    )

    # --- Mode online ---
    on = subparsers.add_parser("online", help="Se connecter au firewall via l'API XML PAN-OS")
    on.add_argument("--host", required=True, metavar="HOST",
                    help="Hostname ou IP du firewall")
    on.add_argument("--username", "-u", metavar="USER", help="Nom d'utilisateur")
    on.add_argument("--password", "-p", metavar="PASS", help="Mot de passe")
    on.add_argument("--api-key", metavar="KEY", help="Clé API PAN-OS (alternative au mdp)")
    on.add_argument("--port", type=int, default=443, metavar="PORT", help="Port HTTPS (défaut: 443)")
    on.add_argument("--no-verify-ssl", action="store_true",
                    help="Désactiver la vérification du certificat SSL")

    # --- Options communes ---
    for p in (off, on):
        p.add_argument(
            "--output", "-o", default="report", metavar="FILE",
            help="Nom de base des fichiers de sortie (sans extension, défaut: report)"
        )
        p.add_argument(
            "--format", "-f", choices=["html", "json", "text", "all"], default="all",
            help="Format du rapport (défaut: all)"
        )
        p.add_argument(
            "--severity", "-s",
            choices=["critical", "high", "medium", "low", "info"],
            default="info", metavar="LEVEL",
            help="Sévérité minimum à rapporter (défaut: info)"
        )
        p.add_argument(
            "--no-report", action="store_true",
            help="Afficher uniquement sur stdout, sans créer de fichiers"
        )

    return parser


def main() -> int:
    parser = _build_parser()
    args = parser.parse_args()

    min_sev = Severity[args.severity.upper()]

    # Récupération du XML de configuration
    xml_content: str

    if args.mode == "offline":
        config_path = Path(args.config)
        if not config_path.exists():
            print(f"[ERREUR] Fichier introuvable : {config_path}", file=sys.stderr)
            return 1
        try:
            xml_content = config_path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"[ERREUR] Lecture impossible : {exc}", file=sys.stderr)
            return 1
        print(f"[*] Fichier de configuration : {config_path}")

    else:  # online
        from checker.connector import PAConnector, PAConnectorError
        print(f"[*] Connexion à {args.host}:{args.port} ...")
        try:
            connector = PAConnector(
                host=args.host,
                username=getattr(args, "username", None),
                password=getattr(args, "password", None),
                api_key=getattr(args, "api_key", None),
                verify_ssl=not args.no_verify_ssl,
                port=args.port,
            )
            xml_content = connector.get_config()
            print("[+] Configuration récupérée avec succès.")
        except PAConnectorError as exc:
            print(f"[ERREUR] Connexion échouée : {exc}", file=sys.stderr)
            return 1

    # Analyse
    print("[*] Analyse des policies en cours ...")
    try:
        analyzer = PolicyAnalyzer(xml_content)
        report = analyzer.run_all_checks(min_severity=min_sev)
    except ValueError as exc:
        print(f"[ERREUR] Parsing XML échoué : {exc}", file=sys.stderr)
        return 1

    print(f"[+] {report.rule_count} règle(s) analysée(s) — Score : {report.score}/100")
    print(f"[+] {len(report.all_findings)} finding(s) détecté(s)\n")

    # Rapport
    reporter = ReportGenerator(report)

    if args.no_report:
        reporter.print_summary()
    else:
        reporter.generate(args.output, args.format)

    # Code de retour non-zéro si des findings critiques ou high existent
    by_sev = report.findings_by_severity
    if by_sev[Severity.CRITICAL] or by_sev[Severity.HIGH]:
        return 2  # permet l'intégration CI/CD
    return 0


if __name__ == "__main__":
    sys.exit(main())

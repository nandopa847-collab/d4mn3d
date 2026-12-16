#!/usr/bin/env python3
"""Genera y compara el baseline de fingerprint de un perfil de tlsforge.

Ejemplos:

    # Generar/regenerar un baseline
    python scripts/fingerprint_report.py --profile chrome_155 \
        --out tests/baselines/chrome_155.json

    # Ver si el perfil actual sigue coincidiendo con el baseline guardado
    python scripts/fingerprint_report.py --profile chrome_155 \
        --compare tests/baselines/chrome_155.json

    # Otro endpoint compatible con el formato de peet.ws
    python scripts/fingerprint_report.py --profile firefox_148 \
        --url https://tls.peet.ws/api/all --timeout 20

Salida: tabla legible por stdout y, con ``--out``, un JSON normalizado.

Códigos de salida:
    0  todo OK (o baseline generado)
    1  hay DIFF en algún campo crítico al comparar
    2  falta tlsforge, fallo de red o respuesta con formato inesperado
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Permite `python scripts/fingerprint_report.py` desde cualquier directorio.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import fingerprint_core as core  # noqa: E402


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="fingerprint_report.py",
        description=(
            "Extrae el fingerprint TLS/HTTP2 de un perfil de tlsforge desde "
            "tls.peet.ws, lo imprime y opcionalmente lo guarda o compara."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "ejemplo:\n"
            "  python scripts/fingerprint_report.py --profile chrome_155 \\\n"
            "      --url https://tls.peet.ws/api/all \\\n"
            "      --out tests/baselines/chrome_155.json\n"
        ),
    )
    parser.add_argument(
        "--profile",
        required=True,
        help="perfil de impersonación (chrome_155, firefox_155, safari_27_0, ...)",
    )
    parser.add_argument(
        "--url",
        default=core.PEET_ALL_URL,
        help="endpoint con formato peet.ws (por defecto: %(default)s)",
    )
    parser.add_argument(
        "--out",
        metavar="JSON",
        help="ruta donde guardar el JSON normalizado (crea directorios)",
    )
    parser.add_argument(
        "--compare",
        metavar="BASELINE.json",
        help="baseline contra el que comparar el resultado actual",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="timeout de la petición en segundos (por defecto: %(default)s)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="no imprimir la tabla de valores; solo errores y resultado de --compare",
    )
    return parser


def _fail(message: str, code: int = 2) -> int:
    print("error: %s" % message, file=sys.stderr)
    return code


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    baseline = None
    if args.compare:
        baseline_path = Path(args.compare)
        if not baseline_path.is_file():
            return _fail("no existe el baseline %s" % baseline_path)
        try:
            baseline = core.load_json(baseline_path)
        except (OSError, ValueError) as exc:
            return _fail("no se pudo leer %s: %s" % (baseline_path, exc))

    try:
        status, payload = core.fetch_peet(
            args.profile, url=args.url, timeout=args.timeout
        )
    except core.TlsforgeUnavailable as exc:
        print("error: %s" % exc, file=sys.stderr)
        print(core.tlsforge_hint(), file=sys.stderr)
        return 2
    except Exception as exc:  # red, TLS, timeout, .so roto...
        name = type(exc).__name__
        message = str(exc)
        print("error: la peticion fallo (%s): %s" % (name, message), file=sys.stderr)
        if core.looks_like_missing_library(message):
            if "build it with" not in message.lower():
                print(core.tlsforge_hint(), file=sys.stderr)
        else:
            print(
                "  comprueba que el perfil '%s' existe y que hay red hacia %s"
                % (args.profile, args.url),
                file=sys.stderr,
            )
        return 2

    if status is not None and int(status) != 200:
        print(
            "aviso: %s respondio HTTP %s; el JSON puede no ser valido"
            % (args.url, status),
            file=sys.stderr,
        )

    try:
        normalized = core.normalize_peet(
            payload, profile=args.profile, url=args.url
        )
    except ValueError as exc:
        return _fail("respuesta inesperada de %s: %s" % (args.url, exc))

    if not args.quiet:
        core.print_key_values(normalized)
        print()

    if args.out:
        try:
            core.dump_json(normalized, args.out)
        except OSError as exc:
            return _fail("no se pudo escribir %s: %s" % (args.out, exc))
        print("JSON guardado en %s" % args.out)

    if baseline is None:
        return 0

    rows = core.compare_fingerprints(normalized, baseline)
    print()
    print("comparacion contra %s" % args.compare)
    core.print_comparison(rows)

    critical_diffs = [
        row for row in rows if row["status"] == "DIFF" and row["level"] == "critical"
    ]
    missing = [row for row in rows if row["status"] == "MISSING"]
    if missing:
        print(
            "aviso: campos ausentes en alguno de los dos JSON: %s"
            % ", ".join(row["path"] for row in missing),
            file=sys.stderr,
        )
    if critical_diffs:
        print(
            "RESULTADO: DIFF en %d campo(s) critico(s): %s"
            % (
                len(critical_diffs),
                ", ".join(row["path"] for row in critical_diffs),
            ),
            file=sys.stderr,
        )
        return 1
    print("RESULTADO: OK (los campos criticos coinciden)")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("interrumpido", file=sys.stderr)
        sys.exit(130)

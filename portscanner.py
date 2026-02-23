#!/usr/bin/env python3
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

def normalize_ports(start_port: int, end_port: int) -> tuple[int, int]:
    if start_port < 1 or end_port > 65535 or start_port > end_port:
        raise ValueError("Ungültiger Portbereich (1-65535, Start <= Ende).")
    return start_port, end_port

def try_service_name(port: int) -> str:
    # socket.getservbyport kennt viele Standardports (nicht alle).
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "-"

def is_open_tcp(host: str, port: int, timeout: float) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            s.connect((host, port))
            return True
        except (socket.timeout, ConnectionRefusedError, OSError):
            return False

def scan_ports(host: str, start_port: int, end_port: int, timeout: float, workers: int):
    open_ports = []
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futures = {ex.submit(is_open_tcp, host, p, timeout): p for p in range(start_port, end_port + 1)}
        for fut in as_completed(futures):
            port = futures[fut]
            try:
                if fut.result():
                    open_ports.append(port)
            except Exception:
                # Falls etwas Unerwartetes passiert, ignorieren wir den Port.
                pass
    return sorted(open_ports)

def save_results(filename: str, host: str, start_port: int, end_port: int, open_ports: list[int]):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = []
    lines.append("=== Portscan Ergebnis ===")
    lines.append(f"Zeit: {ts}")
    lines.append(f"Ziel: {host}")
    lines.append(f"Bereich: {start_port}-{end_port}")
    lines.append("")
    if open_ports:
        lines.append("Offene Ports:")
        for p in open_ports:
            svc = try_service_name(p)
            lines.append(f"- {p}/tcp  service: {svc}")
    else:
        lines.append("Keine offenen Ports gefunden.")
    lines.append("")

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))

def main():
    print("=== Portscanner PRO (TCP) ===")
    print("Hinweis: Nur eigene Systeme/mit Erlaubnis scannen.\n")

    host = input("Ziel-IP/Hostname (z.B. 127.0.0.1): ").strip()

    try:
        start_port = int(input("Start-Port (z.B. 1): ").strip())
        end_port = int(input("End-Port (z.B. 1024): ").strip())
        start_port, end_port = normalize_ports(start_port, end_port)
    except ValueError as e:
        print("Fehler:", e)
        return

    # Speed/Quality Einstellungen:
    try:
        workers_in = input("Threads/Worker (z.B. 200): ").strip()
        workers = int(workers_in) if workers_in else 200
        if workers < 1 or workers > 2000:
            print("Threads müssen zwischen 1 und 2000 sein.")
            return
    except ValueError:
        print("Bitte eine Zahl für Threads eingeben.")
        return

    try:
        timeout_in = input("Timeout in Sekunden (z.B. 0.3): ").strip()
        timeout = float(timeout_in) if timeout_in else 0.3
        if timeout <= 0 or timeout > 10:
            print("Timeout muss > 0 und <= 10 sein.")
            return
    except ValueError:
        print("Bitte eine Zahl für Timeout eingeben.")
        return

    print(f"\nScanne {host} Ports {start_port}-{end_port} mit {workers} Threads (timeout={timeout}) ...\n")

    open_ports = scan_ports(host, start_port, end_port, timeout, workers)

    if open_ports:
        print("Offene Ports:")
        for p in open_ports:
            svc = try_service_name(p)
            print(f"- {p}/tcp  service: {svc}")
    else:
        print("Keine offenen Ports gefunden.")

    # Speichern
    save = input("\nErgebnis speichern? (j/n): ").strip().lower()
    if save == "j":
        default_name = f"scan_{host.replace(':','_').replace('/','_')}_{start_port}-{end_port}.txt"
        filename = input(f"Dateiname (Enter = {default_name}): ").strip()
        if not filename:
            filename = default_name

        # Im Shared Folder speichern, damit es sofort auf Windows sichtbar ist
        if not filename.startswith("/"):
            filename = "/media/sf_shared/" + filename

        save_results(filename, host, start_port, end_port, open_ports)
        print("Gespeichert als:", filename)

if __name__ == "__main__":
    main()

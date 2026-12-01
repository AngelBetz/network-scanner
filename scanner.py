#!/usr/bin/env python3
"""
Network Scanner - Laboratorio Casero
Autor: Luis Angel Benitez Guadarrama
Escanea tu red local, detecta hosts y puertos abiertos, genera reporte HTML.
Uso solo en redes propias o con autorización.
"""
import argparse, socket, subprocess, json, ipaddress, sys, os
from datetime import datetime

def ping_host(ip, timeout=1):
    try:
        r = subprocess.run(["ping","-c","1","-W",str(timeout),str(ip)], capture_output=True, timeout=timeout+1)
        return r.returncode==0
    except Exception:
        return False

def scan_port(ip, port, timeout=0.5):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            return s.connect_ex((str(ip), port))==0
    except Exception:
        return False

def get_service(port):
    try:
        return socket.getservbyport(port)
    except Exception:
        return "desconocido"

def expand_targets(target):
    try:
        net = ipaddress.ip_network(target, strict=False)
        return list(net.hosts()) if net.num_addresses>1 else [net.network_address]
    except ValueError:
        return [target]

def run_nmap(target, ports):
    try:
        cmd=["nmap","-sV","-Pn","-T4"]
        if ports:
            cmd+=["-p",ports]
        cmd+=[str(target)]
        out=subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return out.stdout
    except FileNotFoundError:
        return None
    except Exception as e:
        return f"Error nmap: {e}"

def scan_fallback(targets, ports_list):
    results=[]
    for ip in targets:
        alive = ping_host(ip) if len(targets)>1 else True
        # fallback: intentar puertos comunes si ping falla
        open_ports=[]
        for p in ports_list:
            if scan_port(ip,p):
                open_ports.append({"port":p,"service":get_service(p)})
        if alive or open_ports:
            results.append({"ip":str(ip),"alive":alive,"open_ports":open_ports})
    return results

def parse_nmap_output(text):
    results=[]
    current=None
    for line in text.splitlines():
        if line.startswith("Nmap scan report for"):
            ip=line.split()[-1].strip("()")
            current={"ip":ip,"alive":True,"open_ports":[]}
            results.append(current)
        elif current and "/tcp" in line and "open" in line:
            parts=line.split()
            port=int(parts[0].split("/")[0])
            svc=parts[2] if len(parts)>2 else ""
            current["open_ports"].append({"port":port,"service":svc})
    return results

def generate_html(results, filename):
    rows=""
    for r in results:
        ports=", ".join([f"{p['port']} ({p['service']})" for p in r["open_ports"]]) or "-"
        rows+=f"<tr><td>{r['ip']}</td><td>{'Sí' if r['alive'] else 'No'}</td><td>{ports}</td></tr>\n"
    html=f"""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><title>Reporte de Red</title>
<style>body{{font-family:system-ui;background:#0f172a;color:#e2e8f0;padding:2rem}}table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #334155;padding:.5rem;text-align:left}}th{{background:#1e293b}}</style></head>
<body><h1>Reporte de Red Local</h1><p>Generado: {datetime.now().isoformat(timespec='seconds')} | Hosts: {len(results)}</p>
<table><tr><th>IP</th><th>Activo</th><th>Puertos abiertos</th></tr>{rows}</table>
<p>Proyecto: Network Scanner - Luis Angel Benitez Guadarrama</p></body></html>"""
    with open(filename,"w",encoding="utf-8") as f:
        f.write(html)

def main():
    ap=argparse.ArgumentParser(description="Escáner de red local")
    ap.add_argument("--target",required=True,help="IP o rango CIDR, ej 192.168.1.0/24")
    ap.add_argument("--ports",default="22,80,443,3306,8080,53,21,23,25,110,143,993,995,1723,3389",help="Puertos separados por coma")
    ap.add_argument("--output",default="reporte.html")
    ap.add_argument("--json",default=None)
    args=ap.parse_args()
    targets=expand_targets(args.target)
    ports_list=[int(p) for p in args.ports.split(",") if p.strip().isdigit()]
    print(f"Escaneando {args.target} ({len(targets)} hosts)...")
    nmap_out=run_nmap(args.target, args.ports)
    if nmap_out:
        results=parse_nmap_output(nmap_out)
        print("Usando Nmap")
    else:
        print("Nmap no disponible, usando escaneo TCP básico...")
        results=scan_fallback(targets, ports_list)
    print(f"Hosts encontrados: {len(results)}")
    for r in results:
        print(f" - {r['ip']}: {[p['port'] for p in r['open_ports']]}")
    generate_html(results, args.output)
    print(f"Reporte HTML: {args.output}")
    if args.json:
        with open(args.json,"w") as f:
            json.dump(results,f,indent=2)
        print(f"JSON: {args.json}")

if __name__=="__main__":
    main()

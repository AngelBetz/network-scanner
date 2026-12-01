# Network Scanner - Laboratorio Casero

![Python](https://img.shields.io/badge/Python-3.x-3776AB?style=flat&logo=python&logoColor=white) ![Nmap](https://img.shields.io/badge/Nmap-LAN%20scan-4A90D9?style=flat) ![License](https://img.shields.io/badge/License-MIT-green?style=flat)


Escáner de red educativo en Python para auditoría de tu red local (LAN). Detecta hosts activos, puertos abiertos y servicios, y genera un reporte HTML.

Uso solo en redes propias o con autorización.

## Características
- Escaneo con Nmap si está instalado, o escaneo TCP básico con sockets como fallback
- Detección de hosts activos
- Reporte HTML con tabla de dispositivos, puertos y servicios
- Exportación a JSON
- CLI simple

## Uso
python scanner.py --target 192.168.1.0/24
python scanner.py --target 192.168.1.1 --ports 22,80,443,3306
python scanner.py --target 192.168.1.0/24 --output reporte.html --json reporte.json

## Tecnologías
Python 3, Nmap, sockets, HTML/CSS

## Autor
Luis Angel Benitez Guadarrama - Ingenieria en Gestion de TI, UVEG
Proyecto de laboratorio de ciberseguridad local (2025).

## Licencia
MIT
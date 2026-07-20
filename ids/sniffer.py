#!/usr/bin/env python3

import time
import os
import sys
import threading
from collections import defaultdict
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, ICMP

from config import *

INTERFACE_WAN = os.getenv("INTERFACE", "eth0")
INTERFACE_LAN = os.getenv("INTERFACE_LAN", "eth1")

LOG_FILE = "/app/logs/ids.log"
BLOCKED_IPS_FILE = "/app/logs/blocked_ips.txt"

print("=" * 70)
print("SEEKGUARD - MODO GATEWAY (Puente de red)")
print("=" * 70)
print(f"WAN (Internet):  {INTERFACE_WAN}")
print(f"LAN (Red Interna): {INTERFACE_LAN}")
print(f"Umbral: {PACKET_THRESHOLD} paquetes/{TIME_WINDOW}s")
print(f"Auto-bloqueo: {'ACTIVADO' if AUTO_BLOCK else 'DESACTIVADO'}")
print("=" * 70)
print("Presiona Ctrl+C para detener\n")

packet_count_wan = defaultdict(int)
port_scan_wan = defaultdict(set)
syn_count_wan = defaultdict(int)
icmp_count_wan = defaultdict(int)

packet_count_lan = defaultdict(int)
port_scan_lan = defaultdict(set)
syn_count_lan = defaultdict(int)
icmp_count_lan = defaultdict(int)

last_reset = time.time()
blocked_ips = set()
lock = threading.Lock()

def log(message, level="INFO"):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_line = f"[{timestamp}] [{level}] {message}"
    print(log_line)
    with open(LOG_FILE, "a") as f:
        f.write(log_line + "\n")

def load_blocked_ips():
    global blocked_ips
    if os.path.exists(BLOCKED_IPS_FILE):
        with open(BLOCKED_IPS_FILE, "r") as f:
            blocked_ips = set(line.strip() for line in f if line.strip())
        log(f"Cargadas {len(blocked_ips)} IPs bloqueadas previamente")
    else:
        log(f"Archivo {BLOCKED_IPS_FILE} no existe, se creará uno nuevo")

def save_blocked_ip(ip):
    with open(BLOCKED_IPS_FILE, "a") as f:
        f.write(ip + "\n")
    blocked_ips.add(ip)

def block_ip(ip, reason):
    if ip in blocked_ips:
        return
    
    try:
        os.system(f"iptables -A FORWARD -s {ip} -j DROP")
        os.system(f"iptables -A FORWARD -d {ip} -j DROP")
        save_blocked_ip(ip)
        log(f"IP BLOQUEADA (Gateway): {ip} - Motivo: {reason}", "ALERT")
    except Exception as e:
        log(f"Error bloqueando {ip}: {e}", "ERROR")

def create_alert(ip, attack_type, details, interface):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    alert_line = f"[{timestamp}] ALERTA: {attack_type} desde {ip} ({interface}) - {details}"
    print(f"\n {alert_line}")
    
    with open("/app/logs/alerts.log", "a") as f:
        f.write(alert_line + "\n")
    
    if AUTO_BLOCK:
        block_ip(ip, attack_type)

def evaluate_threats(packet_count, port_scan, syn_count, icmp_count, interface):
    
    for ip, count in packet_count.items():
        if count > PACKET_THRESHOLD:
            create_alert(ip, "ATAQUE DE FUERZA BRUTA", 
                        f"{count} paquetes en {TIME_WINDOW}s", interface)
    
    for ip, ports in port_scan.items():
        if len(ports) > PORT_SCAN_THRESHOLD:
            create_alert(ip, "ESCANEO DE PUERTOS", 
                        f"{len(ports)} puertos escaneados", interface)
    
    for ip, count in syn_count.items():
        if count > SYN_THRESHOLD:
            create_alert(ip, "SYN FLOOD", 
                        f"{count} paquetes SYN en {TIME_WINDOW}s", interface)
    
    for ip, count in icmp_count.items():
        if count > ICMP_THRESHOLD:
            create_alert(ip, "ICMP FLOOD", 
                        f"{count} paquetes ICMP en {TIME_WINDOW}s", interface)

def evaluate_all_threats():
    log("Evaluando amenazas...")
    
    evaluate_threats(packet_count_wan, port_scan_wan, syn_count_wan, icmp_count_wan, "WAN")
    
    evaluate_threats(packet_count_lan, port_scan_lan, syn_count_lan, icmp_count_lan, "LAN")
    
    packet_count_wan.clear()
    packet_count_lan.clear()
    port_scan_wan.clear()
    port_scan_lan.clear()
    syn_count_wan.clear()
    syn_count_lan.clear()
    icmp_count_wan.clear()
    icmp_count_lan.clear()

def process_packet(packet, interface):
    global last_reset
    
    with lock:
        now = time.time()
        
        if now - last_reset > TIME_WINDOW:
            evaluate_all_threats()
            last_reset = now
        
        if packet.haslayer(IP):
            src_ip = packet[IP].src
            
            if interface == INTERFACE_WAN:
                packet_count_wan[src_ip] += 1
                
                if packet.haslayer(TCP):
                    dst_port = packet[TCP].dport
                    port_scan_wan[src_ip].add(dst_port)
                    
                    if packet[TCP].flags == 2:
                        syn_count_wan[src_ip] += 1
                
                if packet.haslayer(ICMP):
                    icmp_count_wan[src_ip] += 1
            
            else:
                packet_count_lan[src_ip] += 1
                
                if packet.haslayer(TCP):
                    dst_port = packet[TCP].dport
                    port_scan_lan[src_ip].add(dst_port)
                    
                    if packet[TCP].flags == 2:
                        syn_count_lan[src_ip] += 1
                
                if packet.haslayer(ICMP):
                    icmp_count_lan[src_ip] += 1

def sniff_interface(interface_name):
    log(f"Iniciando captura en {interface_name}")
    sniff(iface=interface_name, prn=lambda p: process_packet(p, interface_name), store=0)

def main():
    
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    
    load_blocked_ips()
    
    interfaces_disponibles = os.listdir('/sys/class/net/')
    if INTERFACE_WAN not in interfaces_disponibles:
        log(f"Advertencia: Interfaz {INTERFACE_WAN} no encontrada", "WARNING")
        log(f"   Interfaces disponibles: {', '.join(interfaces_disponibles)}", "INFO")
    
    if INTERFACE_LAN not in interfaces_disponibles:
        log(f"Advertencia: Interfaz {INTERFACE_LAN} no encontrada", "WARNING")
        log(f"   Interfaces disponibles: {', '.join(interfaces_disponibles)}", "INFO")
    
    log("Iniciando SeekGuard en modo Gateway...")
    
    threads = [
        threading.Thread(target=sniff_interface, args=(INTERFACE_WAN,)),
        threading.Thread(target=sniff_interface, args=(INTERFACE_LAN,))
    ]
    
    for t in threads:
        t.daemon = True
        t.start()
    
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n\n Deteniendo SeekGuard...")
        log("SeekGuard detenido por el usuario")
        sys.exit(0)
    except Exception as e:
        log(f"Error crítico: {e}", "ERROR")
        sys.exit(1)

if __name__ == "__main__":
    main()

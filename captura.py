# captura.py · captura o tráfego do laboratório no loopback e salva o pcap
# Uso: python captura.py [segundos]
import sys
from datetime import datetime

from scapy.all import IP, TCP, UDP, sniff, wrpcap

from config import ARQUIVO, DURACAO, HOST, PORTA_HTTP, PORTA_TCP, PORTA_UDP

# Nome da interface de loopback em cada sistema
if sys.platform == "win32":
    INTERFACE = r"\Device\NPF_Loopback"  # adaptador de loopback do Npcap
elif sys.platform == "darwin":
    INTERFACE = "lo0"
else:
    INTERFACE = "lo"


def do_laboratorio(p):
    # Outros programas também usam o loopback: o tráfego deles fica fora do arquivo
    if IP not in p or p[IP].src != HOST or p[IP].dst != HOST:
        return False
    if TCP in p:
        return bool({p[TCP].sport, p[TCP].dport} & {PORTA_TCP, PORTA_HTTP})
    if UDP in p:
        return PORTA_UDP in (p[UDP].sport, p[UDP].dport)
    return False


def remover_copias(pacotes):
    # No Linux, o loopback pode entregar cada pacote duas vezes seguidas
    unicos = []
    for p in pacotes:
        if not unicos or bytes(p) != bytes(unicos[-1]):
            unicos.append(p)
    return unicos


def main():
    try:
        duracao = int(sys.argv[1]) if len(sys.argv) > 1 else DURACAO
    except ValueError:
        raise SystemExit("Uso: python captura.py [segundos]")
    if duracao <= 0:
        raise SystemExit("A duração deve ser maior que zero.")

    print(f"Início: {datetime.now():%d/%m/%Y %H:%M:%S} (duração: {duracao} s)")
    try:
        pacotes = sniff(iface=INTERFACE, timeout=duracao, lfilter=do_laboratorio,
                        started_callback=lambda: print("Capturando... rode o simulador agora."))
    except Exception as erro:
        raise SystemExit(f"Não foi possível capturar: {erro}\n"
                         "Windows: confira se o Npcap está instalado. Linux/macOS: use sudo.")
    print(f"Fim: {datetime.now():%d/%m/%Y %H:%M:%S}")

    pacotes = list(pacotes)
    if sys.platform.startswith("linux"):
        pacotes = remover_copias(pacotes)

    print("Interface:", INTERFACE)
    print("Pacotes capturados:", len(pacotes))
    if not pacotes:
        raise SystemExit("Nenhum pacote do laboratório: o arquivo não foi alterado.")
    wrpcap(ARQUIVO, pacotes)
    print("Arquivo salvo:", ARQUIVO)


if __name__ == "__main__":
    main()

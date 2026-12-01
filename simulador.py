# simulador.py · gera o tráfego de teste (somente dados fictícios)
import socket
import time
from datetime import datetime
from http.client import HTTPConnection

from config import HOST, MARCADOR, PORTA_HTTP, PORTA_TCP, PORTA_UDP


def enviar_tcp(mensagem):
    with socket.create_connection((HOST, PORTA_TCP), timeout=5) as s:
        s.sendall((mensagem + "\n").encode("utf-8"))
        print("  TCP resposta:", s.recv(1024).decode("utf-8").strip())


def enviar_udp(mensagem):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(mensagem.encode("utf-8"), (HOST, PORTA_UDP))


def pedir_http(metodo, caminho, corpo=None):
    conexao = HTTPConnection(HOST, PORTA_HTTP, timeout=5)
    cabecalhos = {"Content-Type": "application/x-www-form-urlencoded"} if corpo else {}
    conexao.request(metodo, caminho, body=corpo, headers=cabecalhos)
    resposta = conexao.getresponse()
    resposta.read()
    conexao.close()
    print(f"  HTTP {metodo} {caminho} -> {resposta.status} {resposta.reason}")


def comunicacao_normal():
    enviar_tcp("ola servidor")
    enviar_udp("ola via udp")
    # Um pedido para cada classe de status mostrada no dashboard
    for caminho in ("/", "/antigo", "/nao-existe", "/erro"):
        pedir_http("GET", caminho)


def marcador():
    enviar_tcp("mensagem de teste " + MARCADOR)


def rajada_udp():
    for i in range(12):  # 12 mensagens em cerca de 2,4 s
        enviar_udp(f"rajada {i + 1}")
        time.sleep(0.2)
    print("  UDP: 12 mensagens enviadas")


def recurso_restrito():
    for _ in range(3):
        pedir_http("GET", "/admin")


def login_de_teste():
    pedir_http("POST", "/login", "usuario=aluno&senha=teste123")


CENARIOS = [
    ("Comunicação normal", comunicacao_normal),
    ("Marcador", marcador),
    ("Rajada UDP", rajada_udp),
    ("Recurso restrito", recurso_restrito),
    ("Login de teste", login_de_teste),
]


def main():
    for numero, (nome, executar) in enumerate(CENARIOS, start=1):
        print(f"[{numero}] {nome}: início {datetime.now():%H:%M:%S}")
        executar()
        print(f"[{numero}] {nome}: fim {datetime.now():%H:%M:%S}\n")
        time.sleep(0.5)


if __name__ == "__main__":
    try:
        main()
    except OSError as erro:
        raise SystemExit(f"Falha na comunicação. O servidor.py está rodando? ({erro})")

# servidor.py · servidor de laboratório: recebe TCP, UDP e HTTP em 127.0.0.1
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from config import HOST, PORTA_HTTP, PORTA_TCP, PORTA_UDP

# Rotas de teste e o código que cada uma devolve (as demais: 404)
ROTAS = {"/": 200, "/antigo": 302, "/admin": 403, "/erro": 500}


def atender_tcp(conexao, cliente):
    # TCP é um fluxo de bytes: o \n marca o fim de cada mensagem
    with conexao, conexao.makefile("r", encoding="utf-8", errors="replace") as entrada:
        for linha in entrada:
            print("TCP", cliente, "->", linha.strip())
            conexao.sendall(b"recebido\n")


def servidor_tcp(servidor):
    while True:
        conexao, cliente = servidor.accept()
        threading.Thread(target=atender_tcp, args=(conexao, cliente), daemon=True).start()


def servidor_udp(servidor):
    # UDP: cada recvfrom() devolve uma mensagem inteira
    while True:
        dados, cliente = servidor.recvfrom(1024)
        print("UDP", cliente, "->", dados.decode("utf-8", errors="replace"))


class PaginaHTTP(BaseHTTPRequestHandler):
    def responder(self, codigo):
        corpo = f"codigo {codigo}\n".encode()
        self.send_response(codigo)
        if codigo == 302:
            self.send_header("Location", "/")
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(corpo)))
        self.end_headers()
        self.wfile.write(corpo)

    def do_GET(self):
        self.responder(ROTAS.get(self.path, 404))

    def do_POST(self):
        # O corpo é lido, mas não é mostrado: ele pode conter senha
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.responder(200 if self.path == "/login" else 404)


class ServidorHTTP(ThreadingHTTPServer):
    # No Windows, reutilizar a porta deixaria dois servidores abertos ao mesmo tempo
    allow_reuse_address = os.name != "nt"


def abrir_socket(tipo, porta):
    s = socket.socket(socket.AF_INET, tipo)
    if os.name != "nt":
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, porta))
    return s


def main():
    try:
        tcp = abrir_socket(socket.SOCK_STREAM, PORTA_TCP)
        udp = abrir_socket(socket.SOCK_DGRAM, PORTA_UDP)
        http = ServidorHTTP((HOST, PORTA_HTTP), PaginaHTTP)
    except OSError as erro:
        raise SystemExit(f"Não foi possível abrir as portas (já há um servidor rodando?): {erro}")

    tcp.listen()
    threading.Thread(target=servidor_tcp, args=(tcp,), daemon=True).start()
    threading.Thread(target=servidor_udp, args=(udp,), daemon=True).start()
    print(f"Servidor em {HOST}: TCP {PORTA_TCP} | UDP {PORTA_UDP} | HTTP {PORTA_HTTP}")
    print("Ctrl+C encerra.")
    try:
        http.serve_forever()
    except KeyboardInterrupt:
        print("Servidor encerrado.")


if __name__ == "__main__":
    main()

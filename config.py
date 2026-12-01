# config.py · valores usados por todo o projeto

# Servidor de laboratório (sempre no próprio computador)
HOST = "127.0.0.1"
PORTA_TCP = 9000
PORTA_UDP = 9001
PORTA_HTTP = 8080

# Captura e análise
ARQUIVO = "captura.pcap"
DURACAO = 30            # segundos de captura
INTERVALO_VOLUME = 10   # segundos de cada bloco do volume de pacotes

# O que procurar no tráfego legível
MARCADOR = "EVENTO_SUSPEITO"
CAMPOS_SENHA = ["senha", "password", "pass"]

# Limites das regras de alerta
LIMITE_UDP, JANELA_UDP = 10, 5    # 10 mensagens UDP em até 5 segundos
LIMITE_403, JANELA_403 = 3, 60    # 3 respostas HTTP 403 em até 1 minuto

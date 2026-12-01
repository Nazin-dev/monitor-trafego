import base64
import binascii
import re
import sys
from datetime import datetime
from urllib.parse import unquote_plus

from scapy.all import DNS, ICMP, IP, TCP, UDP, IPv6, Scapy_Exception, rdpcap
from scapy.layers.dns import dnstypes

from config import ARQUIVO, CAMPOS_SENHA, INTERVALO_VOLUME, MARCADOR


def hora(t):
    return datetime.fromtimestamp(t).strftime("%H:%M:%S")


def extrair(p):
    r = {
        "t": float(p.time),
        "horario": hora(float(p.time)),
        "origem": None,
        "destino": None,
        "protocolo": "outro",
        "porta_origem": None,
        "porta_destino": None,
        "flag": None,
        "status": None,
        "tamanho": len(p),
    }
    ip = IP if IP in p else IPv6 if IPv6 in p else None
    if ip:
        r["origem"], r["destino"] = p[ip].src, p[ip].dst

    transporte = TCP if TCP in p else UDP if UDP in p else None
    if transporte:
        r["protocolo"] = "TCP" if transporte is TCP else "UDP"
        r["porta_origem"], r["porta_destino"] = p[transporte].sport, p[transporte].dport
    elif ICMP in p:
        r["protocolo"] = "ICMP"
    if TCP in p:
        r["flag"] = str(p[TCP].flags)
    return r


def payload(p):
    camada = p[TCP] if TCP in p else p[UDP]
    dados = bytes(camada.payload)
    if IP in p and p[IP].len and TCP in p:
        tamanho = p[IP].len - (p[IP].ihl or 5) * 4 - (p[TCP].dataofs or 5) * 4
        dados = dados[:max(tamanho, 0)]
    return dados


def separar_fluxos(pacotes, registros):
    abertos, fluxos, sequencia_syn = {}, [], {}
    for p, r in zip(pacotes, registros):
        if TCP not in p:
            continue
        chave = (r["origem"], r["porta_origem"], r["destino"], r["porta_destino"])
        syn = "S" in r["flag"]
        syn_novo = syn and sequencia_syn.get(chave) != p[TCP].seq
        if chave not in abertos or syn_novo:
            abertos[chave] = []
            fluxos.append(abertos[chave])
        if syn:
            sequencia_syn[chave] = p[TCP].seq
        dados = payload(p)
        if dados:
            abertos[chave].append((p[TCP].seq, dados, r))
    return fluxos


def juntar_tcp(segmentos):
    if not segmentos:
        return []
    base = segmentos[0][0]
    # A sequência TCP tem 32 bits e volta a zero: usa a distância até o primeiro segmento
    relativos = [((seq - base + 2**31) % 2**32 - 2**31, dados, r) for seq, dados, r in segmentos]
    relativos.sort(key=lambda s: s[0])

    blocos, fim = [], None
    for seq, dados, r in relativos:
        if fim is None or seq > fim:
            blocos.append((bytearray(), []))
        else:
            dados = dados[fim - seq:]
            if not dados:
                continue
            seq = fim
        conteudo, partes = blocos[-1]
        partes.append((len(conteudo), r))
        conteudo.extend(dados)
        fim = seq + len(dados)
    # latin-1 tem um caractere por byte, então as posições continuam válidas
    return [(bytes(conteudo).decode("latin-1"), partes) for conteudo, partes in blocos]


def registro_em(partes, posicao):
    return [r for inicio, r in partes if inicio <= posicao][-1]


def marcar_status(blocos):
    for texto, partes in blocos:
        for inicio, r in partes:
            achado = re.compile(r"HTTP/\d\.\d (\d{3})\b").match(texto, inicio)
            if achado:
                r["status"] = int(achado.group(1))


def texto_dns(valor):
    if isinstance(valor, list):
        return " ".join(texto_dns(v) for v in valor)
    return valor.decode(errors="replace").rstrip(".") if isinstance(valor, bytes) else str(valor)


def tipo_dns(numero):
    return dnstypes.get(numero, str(numero))


def extrair_dns(pacotes, registros):
    encontrados = []
    for p, r in zip(pacotes, registros):
        if DNS not in p:
            continue
        dns = p[DNS]
        respostas = [{"nome": texto_dns(x.rrname), "registro": tipo_dns(x.type),
                      "valor": texto_dns(getattr(x, "rdata", ""))} for x in dns.an or []]
        for pergunta in dns.qd or []:
            encontrados.append({
                "horario": r["horario"],
                "origem": r["origem"],
                "destino": r["destino"],
                "tipo": "resposta" if dns.qr else "consulta",
                "nome": texto_dns(pergunta.qname),
                "registro": tipo_dns(pergunta.qtype),
                "respostas": respostas,
            })
    return {
        "mensagem": "" if encontrados else "Nenhuma consulta DNS observada",
        "registros": encontrados,
    }


PADRAO_SENHA = re.compile(r"(?<!\w)(" + "|".join(map(re.escape, CAMPOS_SENHA)) + r")=([^&\s\"'<>;]+)", re.I)
PADRAO_BASIC = re.compile(r"Authorization:[ \t]*Basic[ \t]+([^\s]+)", re.I)


def mascarar(valor):
    return valor[:2] + "****" + valor[-2:] if len(valor) >= 8 else "****"


def mascarar_basic(codificado):
    try:
        texto = base64.b64decode(codificado, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return "****"
    return mascarar(texto.partition(":")[2])


def ocorrencia(r, **extras):
    campos = ("t", "horario", "origem", "porta_origem", "destino", "porta_destino", "protocolo")
    return {**{c: r[c] for c in campos}, **extras}


def achar_credenciais(blocos):
    achadas = []
    for texto, partes in blocos:
        for m in PADRAO_SENHA.finditer(texto):
            achadas.append(ocorrencia(registro_em(partes, m.start()), campo=m[1].lower() + "=",
                                      valor=mascarar(unquote_plus(m[2]))))
        for m in PADRAO_BASIC.finditer(texto):
            achadas.append(ocorrencia(registro_em(partes, m.start()), campo="Authorization: Basic",
                                      valor=mascarar_basic(m[1])))
    return sorted(achadas, key=lambda c: c["t"])


def achar_marcadores(blocos):
    achados = []
    for texto, partes in blocos:
        for m in re.finditer(re.escape(MARCADOR), texto):
            achados.append(ocorrencia(registro_em(partes, m.start()), marcador=MARCADOR))
    return sorted(achados, key=lambda m: m["t"])


def resumir(registros):
    tempos = [r["t"] for r in registros]
    inicio, fim = (min(tempos), max(tempos)) if tempos else (None, None)
    volume = []
    if tempos:
        quantidades = [0] * (int((fim - inicio) // INTERVALO_VOLUME) + 1)
        for t in tempos:
            quantidades[int((t - inicio) // INTERVALO_VOLUME)] += 1
        volume = [{"inicio_s": i * INTERVALO_VOLUME, "pacotes": q} for i, q in enumerate(quantidades)]
    return {
        "total": len(registros),
        "tcp": len([r for r in registros if r["protocolo"] == "TCP"]),
        "udp": len([r for r in registros if r["protocolo"] == "UDP"]),
        "inicio": hora(inicio) if tempos else None,
        "fim": hora(fim) if tempos else None,
        "duracao_segundos": round(fim - inicio, 1) if tempos else 0,
        "volume": volume,
    }


def ler_pcap(caminho):
    try:
        return list(rdpcap(caminho))
    except (Scapy_Exception, EOFError) as erro:
        raise ValueError(f"{caminho} não é um pcap válido ou está vazio") from erro


def analisar(caminho=ARQUIVO):
    pacotes = ler_pcap(caminho)
    registros = [extrair(p) for p in pacotes]
    blocos = []
    for fluxo in separar_fluxos(pacotes, registros):
        blocos += juntar_tcp(fluxo)
    marcar_status(blocos)

    blocos_udp = [(payload(p).decode("latin-1"), [(0, r)])
                  for p, r in zip(pacotes, registros) if UDP in p]

    return {
        "resumo": resumir(registros),
        "pacotes": registros,
        "dns": extrair_dns(pacotes, registros),
        "credenciais": achar_credenciais(blocos),
        "marcadores": achar_marcadores(blocos + blocos_udp),
    }


def main():
    caminho = sys.argv[1] if len(sys.argv) > 1 else ARQUIVO
    try:
        dados = analisar(caminho)
    except FileNotFoundError:
        raise SystemExit(f"{caminho} não encontrado. Rode o captura.py primeiro.")
    except ValueError as erro:
        raise SystemExit(str(erro))

    r = dados["resumo"]
    print(f"Pacotes: {r['total']} (TCP {r['tcp']}, UDP {r['udp']})")
    print(f"Período: {r['inicio']} a {r['fim']} ({r['duracao_segundos']} s)")
    for v in r["volume"]:
        print(f"  a partir de {v['inicio_s']:>3} s: {v['pacotes']} pacotes")
    print("Status HTTP:", [p["status"] for p in dados["pacotes"] if p["status"]])
    print("DNS:", dados["dns"]["mensagem"] or f"{len(dados['dns']['registros'])} registros")

    for m in dados["marcadores"]:
        print(f"Marcador: {m['horario']} {m['origem']} -> {m['destino']}:{m['porta_destino']} {m['marcador']}")
    for c in dados["credenciais"]:
        print(f"Credencial: {c['horario']} {c['origem']} -> {c['destino']}:{c['porta_destino']} {c['campo']} {c['valor']}")


if __name__ == "__main__":
    main()

import sys
from collections import defaultdict

from config import ARQUIVO, JANELA_403, JANELA_UDP, LIMITE_403, LIMITE_UDP


def periodo(itens):
    horarios = [item["horario"] for item in itens if item.get("horario")]
    if not horarios:
        return ""
    return horarios[0] if horarios[0] == horarios[-1] else f"{horarios[0]} a {horarios[-1]}"


def ips_envolvidos(itens):
    vistos = []
    for item in itens:
        for campo in ("origem", "destino"):
            ip = item.get(campo)
            if ip and ip not in vistos:
                vistos.append(ip)
    return vistos


def buscar_janelas(eventos, limite, janela):
    ordenados = sorted(eventos, key=lambda e: e["t"])
    blocos = []
    i = 0
    total = len(ordenados)
    while i < total:
        fim = i
        while fim + 1 < total and ordenados[fim + 1]["t"] - ordenados[i]["t"] <= janela:
            fim += 1
        bloco = ordenados[i : fim + 1]
        if len(bloco) >= limite:
            blocos.append(bloco)
            i = fim + 1
        else:
            i += 1
    return blocos


def regra_marcador(dados):
    marcadores = dados.get("marcadores", [])
    if not marcadores:
        return []
    detalhes = [
        f"{m['marcador']} ({m['origem']} -> {m['destino']}:{m['porta_destino']}, {m['protocolo']})"
        for m in marcadores
    ]
    return [
        {
            "regra": "Marcador encontrado",
            "horario": periodo(marcadores),
            "ips": ips_envolvidos(marcadores),
            "ocorrencias": len(marcadores),
            "evidencia": "; ".join(detalhes),
            "observacao": "Marcador de teste identificado no tráfego legível; comportamento a investigar.",
        }
    ]


def regra_rajada_udp(dados, limite=LIMITE_UDP, janela=JANELA_UDP):
    por_destino = defaultdict(list)
    for p in dados.get("pacotes", []):
        if p.get("protocolo") == "UDP" and p.get("destino"):
            por_destino[p["destino"]].append(p)

    alertas = []
    for destino, eventos in por_destino.items():
        for bloco in buscar_janelas(eventos, limite, janela):
            duracao = round(bloco[-1]["t"] - bloco[0]["t"], 1)
            portas = sorted({p["porta_destino"] for p in bloco if p.get("porta_destino") is not None})
            porta_txt = f" (porta {', '.join(map(str, portas))})" if portas else ""
            alertas.append(
                {
                    "regra": "Rajada UDP",
                    "horario": periodo(bloco),
                    "ips": ips_envolvidos(bloco),
                    "ocorrencias": len(bloco),
                    "evidencia": f"{len(bloco)} mensagens UDP para {destino}{porta_txt} em {duracao} s (limite: {limite} em {janela} s).",
                    "observacao": "Volume concentrado de mensagens UDP; comportamento a investigar.",
                }
            )
    return alertas


def regra_tentativas_repetidas(dados, limite=LIMITE_403, janela=JANELA_403):
    por_cliente = defaultdict(list)
    for p in dados.get("pacotes", []):
        if p.get("status") == 403 and p.get("destino"):
            # Em uma resposta HTTP, o servidor (origem) envia o 403 para o cliente (destino)
            por_cliente[p["destino"]].append(p)

    alertas = []
    for cliente, eventos in por_cliente.items():
        for bloco in buscar_janelas(eventos, limite, janela):
            duracao = round(bloco[-1]["t"] - bloco[0]["t"], 1)
            alertas.append(
                {
                    "regra": "Tentativas repetidas",
                    "horario": periodo(bloco),
                    "ips": ips_envolvidos(bloco),
                    "ocorrencias": len(bloco),
                    "evidencia": f"{len(bloco)} respostas HTTP 403 para o cliente {cliente} em {duracao} s (limite: {limite} em {janela} s).",
                    "observacao": "Tentativas repetidas de acesso a recurso restrito; comportamento a investigar.",
                }
            )
    return alertas


def regra_credenciais(dados):
    credenciais = dados.get("credenciais", [])
    if not credenciais:
        return []
    detalhes = [
        f"{c['campo']}{c['valor']}" if c["campo"].endswith("=") else f"{c['campo']} {c['valor']}"
        for c in credenciais
    ]
    destinos = sorted(
        {f"{c['origem']} -> {c['destino']}:{c['porta_destino']}" for c in credenciais}
    )
    return [
        {
            "regra": "Credencial em texto claro",
            "horario": periodo(credenciais),
            "ips": ips_envolvidos(credenciais),
            "ocorrencias": len(credenciais),
            "evidencia": f"{'; '.join(detalhes)} em {', '.join(destinos)} (valor mascarado).",
            "observacao": "Possível credencial observada em tráfego sem criptografia; comportamento a investigar.",
        }
    ]


def gerar_alertas(
    dados,
    limite_udp=LIMITE_UDP,
    janela_udp=JANELA_UDP,
    limite_403=LIMITE_403,
    janela_403=JANELA_403,
):
    return (
        regra_marcador(dados)
        + regra_rajada_udp(dados, limite=limite_udp, janela=janela_udp)
        + regra_tentativas_repetidas(dados, limite=limite_403, janela=janela_403)
        + regra_credenciais(dados)
    )


def main():
    from analise import analisar

    caminho = sys.argv[1] if len(sys.argv) > 1 else ARQUIVO
    try:
        dados = analisar(caminho)
    except FileNotFoundError:
        raise SystemExit(f"{caminho} não encontrado. Rode o captura.py primeiro.")
    except ValueError as erro:
        raise SystemExit(str(erro))

    alertas = gerar_alertas(dados)
    if not alertas:
        print("Nenhum alerta gerado.")
        return
    for alerta in alertas:
        print(f"[{alerta['regra']}] {alerta['horario']} | IPs: {', '.join(alerta['ips'])} | ocorrências: {alerta['ocorrencias']}")
        print(f"  Evidência: {alerta['evidencia']}")
        print(f"  Observação: {alerta['observacao']}")


if __name__ == "__main__":
    main()

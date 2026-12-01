import base64
import json

import pytest
from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, IPv6, Raw, wrpcap

from analise import analisar, mascarar


@pytest.fixture
def rodar(tmp_path):
    def executar(*pacotes):
        for i, p in enumerate(pacotes):
            p.time = 1_700_000_000 + i
        caminho = str(tmp_path / "teste.pcap")
        wrpcap(caminho, list(pacotes))
        return analisar(caminho)
    return executar


def tcp(dados, seq=1000, sport=50000, dport=8080, flags="PA"):
    return IP(src="127.0.0.1", dst="127.0.0.1") / TCP(sport=sport, dport=dport, seq=seq, flags=flags) / Raw(dados)


def udp(dados):
    return IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=50000, dport=9001) / Raw(dados)


@pytest.mark.parametrize("senha, esperado", [
    ("teste123", "te****23"), ("abcd", "****"), ("a", "****"), ("senha-bem-longa", "se****ga"),
])
def test_mascara(senha, esperado):
    assert mascarar(senha) == esperado


def test_senha_nao_aparece_no_resultado(rodar):
    dados = rodar(tcp(b"usuario=aluno&senha=teste123 EVENTO_SUSPEITO"))
    assert dados["credenciais"][0]["valor"] == "te****23"
    assert "teste123" not in json.dumps(dados)


def test_senha_dividida_em_dois_pacotes(rodar):
    dados = rodar(tcp(b"usuario=aluno&sen", 1000), tcp(b"ha=teste123", 1017))
    assert [c["valor"] for c in dados["credenciais"]] == ["te****23"]


def test_pacotes_fora_de_ordem(rodar):
    dados = rodar(tcp(b"ha=teste123", 1003), tcp(b"sen", 1000))
    assert len(dados["credenciais"]) == 1


def test_sequencia_volta_a_zero(rodar):
    dados = rodar(tcp(b"senha=te", 2**32 - 8), tcp(b"ste123", 0))
    assert dados["credenciais"][0]["valor"] == "te****23"


def test_lacuna_nao_junta_conteudo(rodar):
    assert rodar(tcp(b"sen", 1000), tcp(b"ha=teste123", 1050))["credenciais"] == []


def test_porta_reutilizada_separa_conexoes(rodar):
    dados = rodar(tcp(b"senha=teste123", 1000), tcp(b"", 5000, flags="S"), tcp(b"senha=outra-senha", 5001))
    assert len(dados["credenciais"]) == 2


@pytest.mark.parametrize("texto, quantidade", [
    (b"password=abcdefgh", 1), (b"PASS=abcdefgh", 1), (b"senha=um&senha=dois", 2),
    (b"compass=norte", 0), (b"senha=", 0),
])
def test_campos_de_senha(rodar, texto, quantidade):
    assert len(rodar(tcp(texto))["credenciais"]) == quantidade


def test_authorization_basic(rodar):
    codigo = base64.b64encode(b"aluno:teste123")
    dados = rodar(tcp(b"GET / HTTP/1.1\r\nauthorization: Basic " + codigo + b"\r\n\r\n"))
    assert dados["credenciais"][0]["valor"] == "te****23"
    assert codigo.decode() not in json.dumps(dados)


def test_retransmissao_nao_conta_duas_vezes(rodar):
    resposta = b"HTTP/1.1 403 Forbidden\r\n\r\n"
    dados = rodar(tcp(resposta), tcp(resposta))
    assert [p["status"] for p in dados["pacotes"]] == [403, None]
    assert dados["resumo"]["total"] == 2


def test_marcador_em_tcp_e_udp(rodar):
    dados = rodar(tcp(b"x EVENTO_SUSPEITO"), udp(b"EVENTO_SUSPEITO"))
    assert [m["protocolo"] for m in dados["marcadores"]] == ["TCP", "UDP"]


def test_resumo_e_volume_com_intervalo_vazio(rodar, tmp_path):
    pacotes = [udp(b"a"), tcp(b"b"), udp(b"c")]
    for p, t in zip(pacotes, (0, 1, 25)):
        p.time = 1_700_000_000 + t
    caminho = str(tmp_path / "volume.pcap")
    wrpcap(caminho, pacotes)
    r = analisar(caminho)["resumo"]
    assert (r["total"], r["tcp"], r["udp"], r["duracao_segundos"]) == (3, 1, 2, 25.0)
    assert [v["pacotes"] for v in r["volume"]] == [2, 0, 1]


def test_ipv6(tmp_path):
    p = IPv6(src="::1", dst="::1") / TCP(sport=50000, dport=8080, flags="S")
    caminho = str(tmp_path / "v6.pcap")
    wrpcap(caminho, [p])
    registro = analisar(caminho)["pacotes"][0]
    assert (registro["origem"], registro["protocolo"], registro["flag"]) == ("::1", "TCP", "S")


def test_sem_dns(rodar):
    assert rodar(udp(b"ola"))["dns"] == {"mensagem": "Nenhuma consulta DNS observada", "registros": []}


def test_dns(rodar):
    nome = "api.exemplo.test"
    base = IP(src="127.0.0.1", dst="127.0.0.1")
    pergunta = base / UDP(sport=50000, dport=53) / DNS(qd=DNSQR(qname=nome))
    resposta = base / UDP(sport=53, dport=50000) / DNS(
        qr=1, qd=DNSQR(qname=nome),
        an=[DNSRR(rrname=nome, type="CNAME", rdata="www.exemplo.test"),
            DNSRR(rrname="www.exemplo.test", type="A", rdata="192.0.2.10")])
    registros = rodar(pergunta, resposta)["dns"]["registros"]
    assert [(d["tipo"], d["nome"], d["registro"]) for d in registros] == [("consulta", nome, "A"), ("resposta", nome, "A")]
    assert [x["valor"] for x in registros[1]["respostas"]] == ["www.exemplo.test", "192.0.2.10"]


def test_arquivo_invalido(tmp_path):
    caminho = tmp_path / "ruim.pcap"
    caminho.write_bytes(b"")
    with pytest.raises(ValueError):
        analisar(str(caminho))
    with pytest.raises(FileNotFoundError):
        analisar(str(tmp_path / "nao-existe.pcap"))

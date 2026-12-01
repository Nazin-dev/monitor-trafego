# Monitor de tráfego com alertas em Python

Projeto final de Redes de Computadores II (IFPI, Campus São Raimundo Nonato).

Fluxo: gerar → capturar → analisar → alertar → apresentar.

## Instalação

1. Python 3.10 ou mais novo.
2. Windows: instale o [Npcap](https://npcap.com) (se aparecer a opção de loopback, deixe marcada).
3. Na pasta do projeto:

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Linux/macOS: `source .venv/bin/activate`.

## Como executar

Use três terminais, nesta ordem, todos com o ambiente ativado:

| Terminal | Comando | O que faz |
|---|---|---|
| 1 | `python servidor.py` | servidor em 127.0.0.1 (TCP 9000, UDP 9001, HTTP 8080) |
| 2 | `python captura.py` | captura por 30 s (`python captura.py 60` muda a duração) |
| 3 | `python simulador.py` | gera os cinco cenários durante a captura |

Quando a captura terminar e salvar `captura.pcap`:

```powershell
python analise.py
```

No Linux e no macOS a captura exige administrador: `sudo .venv/bin/python captura.py`.

Se aparecer erro de interface, confira o Npcap. Se aparecer erro de permissão, abra o terminal como administrador.

## Testes

```powershell
pip install pytest
python -m pytest
```

## Dados da análise

`analise.analisar(caminho)` devolve um dicionário, usado pelas regras e pela API:

| Chave | Conteúdo |
|---|---|
| `resumo` | `total`, `tcp`, `udp`, `inicio`, `fim`, `duracao_segundos`, `volume` (lista de `inicio_s` e `pacotes`) |
| `pacotes` | lista de `t`, `horario`, `origem`, `destino`, `protocolo`, `porta_origem`, `porta_destino`, `flag`, `status`, `tamanho` |
| `dns` | `mensagem` e `registros` (`horario`, `origem`, `destino`, `tipo`, `nome`, `registro`, `respostas`) |
| `credenciais` | horário, origem, destino, portas, `campo` e `valor` já mascarado |
| `marcadores` | horário, origem, destino, portas, protocolo e `marcador` |

- Campo que não existe no pacote vem como `None`.
- `t` é o instante em segundos, para as janelas de tempo das regras.
- `status` é o número (200, 403...) e aparece só no pacote que inicia a resposta HTTP.
- Os limites das regras (`LIMITE_UDP`, `JANELA_403`...) estão em `config.py`.
- Sem arquivo: `FileNotFoundError`. Arquivo inválido ou vazio: `ValueError`.

## Limites da interpretação

- Um pacote não é uma requisição completa. A análise junta os segmentos TCP de cada sentido, mas não
  recupera pacotes que faltem na captura.
- Conteúdo criptografado (HTTPS) ou comprimido não é legível.
- A captura guarda só o tráfego do laboratório em 127.0.0.1. Por isso, "Nenhuma consulta DNS observada"
  não significa que o computador não usou DNS.
- O `captura.pcap` contém a senha fictícia em texto claro. A máscara vale para os resultados da análise.

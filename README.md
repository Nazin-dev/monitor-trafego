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

Quando a captura terminar e salvar `captura.pcap`, é possível conferir a análise e os alertas pelo terminal:

```powershell
python analise.py
python alertas.py
```

Para iniciar a API e o dashboard web:

```powershell
python api.py
```

(Alternativamente: `uvicorn api:app --reload`.)

Depois abra no navegador:

- Dashboard: `http://127.0.0.1:8000`
- Documentação interativa da API: `http://127.0.0.1:8000/docs`

### Rotas da API

| Rota | O que devolve |
|---|---|
| `GET /resumo` | Totais, duração, período e volume por intervalo de tempo |
| `GET /pacotes` | Registros extraídos dos pacotes (horário, IPs, portas, flags TCP e status HTTP) |
| `GET /dns` | Consultas e respostas DNS observadas (ou aviso de ausência) |
| `GET /alertas` | Alertas gerados pelas regras configuráveis em `alertas.py` |

### Regras de alerta (`alertas.py`)

Os limites ficam em `config.py` (`LIMITE_UDP`, `JANELA_UDP`, `LIMITE_403`, `JANELA_403` e `MARCADOR`):

- **Marcador encontrado:** detecta `EVENTO_SUSPEITO` no tráfego legível do laboratório.
- **Rajada UDP:** 10 ou mais mensagens UDP para o mesmo destino em até 5 segundos.
- **Tentativas repetidas:** 3 ou mais respostas HTTP 403 para o mesmo cliente em até 1 minuto.
- **Credencial em texto claro:** campo de senha (`senha=`, `password=`, `pass=`) ou `Authorization: Basic` sem criptografia, exibindo apenas o valor mascarado.

### Dashboard (`dashboard/`)

A interface web consome as quatro rotas da API e organiza os resultados em quatro seções:

1. **Visão geral:** total de pacotes, duração, TCP, UDP, alertas e volume por intervalo.
2. **Comunicações:** tabela filtrável por protocolo, flag TCP e respostas HTTP, destacando cada flag TCP (`S`, `SA`, `A`, `PA`, `FA`, `R`) e código de status HTTP (`200`, `301`/`302`, `403`, `404`, `500`) com classe e significado.
3. **DNS:** consultas e respostas observadas, sem inventar nomes quando não houver DNS.
4. **Alertas:** regra acionada, horário ou período, IPs envolvidos, quantidade de ocorrências, evidências e observação cautelosa.

No Linux e no macOS a captura exige administrador: `sudo .venv/bin/python captura.py`.

Se aparecer erro de interface, confira o Npcap. Se aparecer erro de permissão, abra o terminal como administrador.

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

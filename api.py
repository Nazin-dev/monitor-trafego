import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from alertas import gerar_alertas
from analise import analisar
from config import ARQUIVO

BASE_DIR = Path(__file__).resolve().parent
DASHBOARD_DIR = BASE_DIR / "dashboard"

app = FastAPI(title="Monitor de tráfego com alertas")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET"],
    allow_headers=["*"],
)

_cache = {"chave": None, "dados": None, "alertas": None}


def carregar_analise(caminho=ARQUIVO):
    caminho_arquivo = Path(caminho)
    if not caminho_arquivo.is_absolute():
        caminho_arquivo = BASE_DIR / caminho_arquivo

    try:
        info = os.stat(caminho_arquivo)
    except FileNotFoundError:
        raise HTTPException(
            status_code=404,
            detail=f"{caminho} não encontrado. Rode captura.py antes de consultar a API.",
        )

    chave = (str(caminho_arquivo), info.st_mtime_ns, info.st_size)
    if _cache["chave"] != chave:
        try:
            dados = analisar(str(caminho_arquivo))
        except ValueError as erro:
            raise HTTPException(status_code=400, detail=str(erro))
        _cache["chave"] = chave
        _cache["dados"] = dados
        _cache["alertas"] = gerar_alertas(dados)

    return _cache["dados"], _cache["alertas"]


@app.get("/resumo")
def get_resumo():
    dados, _ = carregar_analise()
    return dados["resumo"]


@app.get("/pacotes")
def get_pacotes():
    dados, _ = carregar_analise()
    return dados["pacotes"]


@app.get("/dns")
def get_dns():
    dados, _ = carregar_analise()
    return dados["dns"]


@app.get("/alertas")
def get_alertas():
    _, alertas = carregar_analise()
    return alertas


if DASHBOARD_DIR.is_dir():
    app.mount("/", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)

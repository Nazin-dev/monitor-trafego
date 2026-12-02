const API_BASE = window.location.protocol === "file:" ? "http://127.0.0.1:8000" : "";

const FLAGS_TCP = {
  S:  { nome: "SYN",       classe: "flag-s",  significado: "Pede para abrir uma conexão." },
  SA: { nome: "SYN + ACK", classe: "flag-sa", significado: "Aceita a conexão." },
  A:  { nome: "ACK",       classe: "flag-a",  significado: "Só confirma o que chegou; não leva dados." },
  PA: { nome: "PSH + ACK", classe: "flag-pa", significado: "Leva dados da aplicação (o payload)." },
  FA: { nome: "FIN + ACK", classe: "flag-fa", significado: "“Terminei de enviar”: encerra um sentido." },
  R:  { nome: "RST",       classe: "flag-r",  significado: "Corta a conexão de forma abrupta." },
  RA: { nome: "RST + ACK", classe: "flag-r",  significado: "Corta a conexão de forma abrupta." },
  F:  { nome: "FIN",       classe: "flag-fa", significado: "“Terminei de enviar”: encerra um sentido." },
};

const STATUS_HTTP = {
  200: { titulo: "200 OK",                    classe: "2xx · sucesso",         cor: "http-2xx", significado: "O recurso foi entregue." },
  301: { titulo: "301 Moved Permanently",     classe: "3xx · redirecionamento", cor: "http-3xx", significado: "O recurso está em outro endereço." },
  302: { titulo: "302 Found",                 classe: "3xx · redirecionamento", cor: "http-3xx", significado: "O recurso está em outro endereço." },
  403: { titulo: "403 Forbidden",             classe: "4xx · erro do cliente", cor: "http-4xx", significado: "Existe, mas o cliente não tem permissão." },
  404: { titulo: "404 Not Found",             classe: "4xx · erro do cliente", cor: "http-4xx", significado: "O recurso não existe." },
  500: { titulo: "500 Internal Server Error", classe: "5xx · erro do servidor", cor: "http-5xx", significado: "O servidor falhou ao processar." },
};

let todosPacotes = [];

function esc(valor) {
  return String(valor ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function descreverFlag(flag) {
  if (!flag) return '<span class="significado">—</span>';
  const info = FLAGS_TCP[flag] || {
    nome: flag,
    classe: "flag-outra",
    significado: "Combinação de flags TCP.",
  };
  return `
    <div class="detalhe-celula">
      <span><span class="etiqueta ${info.classe}">${esc(flag)} · ${esc(info.nome)}</span></span>
      <span class="significado">${esc(info.significado)}</span>
    </div>
  `;
}

function descreverStatus(codigo) {
  if (codigo === null || codigo === undefined) {
    return '<span class="significado">—</span>';
  }
  let info = STATUS_HTTP[codigo];
  if (!info) {
    const familia = Math.floor(codigo / 100);
    const mapa = {
      2: { classe: "2xx · sucesso",          cor: "http-2xx", significado: "Requisição concluída com sucesso." },
      3: { classe: "3xx · redirecionamento", cor: "http-3xx", significado: "O recurso está em outro endereço." },
      4: { classe: "4xx · erro do cliente",  cor: "http-4xx", significado: "Erro na requisição do cliente." },
      5: { classe: "5xx · erro do servidor", cor: "http-5xx", significado: "O servidor falhou ao processar." },
    };
    const generico = mapa[familia] || { classe: `${familia}xx`, cor: "proto-outro", significado: "Resposta HTTP." };
    info = { titulo: String(codigo), ...generico };
  }
  return `
    <div class="detalhe-celula">
      <span><span class="etiqueta ${info.cor}">${esc(info.titulo)}</span> <span class="significado">${esc(info.classe)}</span></span>
      <span class="significado">${esc(info.significado)}</span>
    </div>
  `;
}

function renderResumo(resumo, totalAlertas) {
  document.getElementById("total-pacotes").textContent = resumo.total ?? 0;
  document.getElementById("duracao-captura").textContent = `${resumo.duracao_segundos ?? 0} s`;
  document.getElementById("total-tcp").textContent = resumo.tcp ?? 0;
  document.getElementById("total-udp").textContent = resumo.udp ?? 0;
  document.getElementById("total-alertas").textContent = totalAlertas;

  const periodo = resumo.inicio && resumo.fim ? `Período: ${resumo.inicio} a ${resumo.fim}` : "Sem período registrado";
  document.getElementById("periodo-captura").textContent = periodo;

  const container = document.getElementById("grafico-volume");
  const volume = resumo.volume || [];
  if (!volume.length) {
    container.innerHTML = '<p class="estado-vazio">Sem dados de volume por intervalo.</p>';
    return;
  }

  const maximo = Math.max(...volume.map((v) => v.pacotes), 1);
  container.innerHTML = volume
    .map((v) => {
      const largura = Math.round((v.pacotes / maximo) * 100);
      return `
        <div class="barra-linha">
          <span class="mono">a partir de ${esc(v.inicio_s)} s</span>
          <div class="barra-trilha">
            <div class="barra-preenchimento" style="width: ${largura}%"></div>
          </div>
          <span class="mono">${esc(v.pacotes)} pac.</span>
        </div>
      `;
    })
    .join("");
}

function renderPacotes() {
  const filtroProto = document.getElementById("filtro-protocolo").value;
  const filtroFlag = document.getElementById("filtro-flag").value;
  const somenteHttp = document.getElementById("filtro-http").checked;

  const filtrados = todosPacotes.filter((p) => {
    if (filtroProto && p.protocolo !== filtroProto) return false;
    if (filtroFlag && p.flag !== filtroFlag) return false;
    if (somenteHttp && (p.status === null || p.status === undefined)) return false;
    return true;
  });

  document.getElementById("contador-pacotes").textContent =
    `Exibindo ${filtrados.length} de ${todosPacotes.length} pacotes`;

  const tbody = document.getElementById("tabela-pacotes");
  if (!filtrados.length) {
    tbody.innerHTML = '<tr><td colspan="8" class="vazio">Nenhum pacote encontrado com os filtros selecionados.</td></tr>';
    return;
  }

  tbody.innerHTML = filtrados
    .map((p) => {
      const classeProto =
        p.protocolo === "TCP" ? "proto-tcp" : p.protocolo === "UDP" ? "proto-udp" : "proto-outro";
      const portas =
        p.porta_origem !== null && p.porta_destino !== null
          ? `${p.porta_origem} → ${p.porta_destino}`
          : "—";
      return `
        <tr>
          <td class="mono">${esc(p.horario)}</td>
          <td class="mono">${esc(p.origem || "—")}</td>
          <td class="mono">${esc(p.destino || "—")}</td>
          <td><span class="etiqueta ${classeProto}">${esc(p.protocolo)}</span></td>
          <td class="mono">${esc(portas)}</td>
          <td>${descreverFlag(p.flag)}</td>
          <td>${descreverStatus(p.status)}</td>
          <td class="mono">${esc(p.tamanho)} B</td>
        </tr>
      `;
    })
    .join("");
}

function renderDns(dns) {
  const registros = dns.registros || [];
  document.getElementById("contador-dns").textContent = `${registros.length} registros`;

  const container = document.getElementById("conteudo-dns");
  if (!registros.length) {
    const msg = dns.mensagem || "Nenhuma consulta DNS observada";
    container.innerHTML = `<p class="estado-vazio">${esc(msg)}</p>`;
    return;
  }

  const linhas = registros
    .map((r) => {
      const respostas = (r.respostas || [])
        .map((x) => `${x.registro}: ${x.valor}`)
        .join(", ") || "—";
      return `
        <tr>
          <td class="mono">${esc(r.horario)}</td>
          <td>${esc(r.tipo)}</td>
          <td class="mono">${esc(r.origem)}</td>
          <td class="mono">${esc(r.destino)}</td>
          <td class="mono">${esc(r.nome)}</td>
          <td class="mono">${esc(r.registro)}</td>
          <td class="mono">${esc(respostas)}</td>
        </tr>
      `;
    })
    .join("");

  container.innerHTML = `
    <div class="tabela-wrapper">
      <table class="tabela">
        <thead>
          <tr>
            <th>Horário</th>
            <th>Tipo</th>
            <th>Origem</th>
            <th>Destino</th>
            <th>Nome</th>
            <th>Registro</th>
            <th>Respostas</th>
          </tr>
        </thead>
        <tbody>${linhas}</tbody>
      </table>
    </div>
  `;
}

function renderAlertas(alertas) {
  document.getElementById("contador-alertas").textContent = `${alertas.length} alertas`;
  const container = document.getElementById("lista-alertas");

  if (!alertas.length) {
    container.innerHTML = '<p class="estado-vazio">Nenhum alerta acionado para esta captura.</p>';
    return;
  }

  container.innerHTML = alertas
    .map(
      (a) => `
      <article class="alerta-card">
        <div class="alerta-topo">
          <h3 class="alerta-titulo">${esc(a.regra)}</h3>
          <span class="alerta-qtd">${esc(a.ocorrencias)} ocorrência${a.ocorrencias === 1 ? "" : "s"}</span>
        </div>
        <div class="alerta-meta">
          <strong>Horário:</strong> ${esc(a.horario)} · <strong>IPs:</strong> ${esc((a.ips || []).join(", "))}
        </div>
        <div class="alerta-evidencia">
          <strong>Evidência:</strong> ${esc(a.evidencia)}
        </div>
        ${a.observacao ? `<p class="alerta-obs">${esc(a.observacao)}</p>` : ""}
      </article>
    `
    )
    .join("");
}

async function consultar(rota) {
  const resposta = await fetch(`${API_BASE}${rota}`);
  if (!resposta.ok) {
    let detalhe = `HTTP ${resposta.status}`;
    try {
      const corpo = await resposta.json();
      if (corpo.detail) detalhe = corpo.detail;
    } catch (_) {}
    throw new Error(detalhe);
  }
  return resposta.json();
}

async function carregarTudo() {
  const banner = document.getElementById("mensagem-erro");
  banner.classList.add("oculto");
  banner.textContent = "";

  try {
    const [resumo, pacotes, dns, alertas] = await Promise.all([
      consultar("/resumo"),
      consultar("/pacotes"),
      consultar("/dns"),
      consultar("/alertas"),
    ]);

    todosPacotes = pacotes;
    renderResumo(resumo, alertas.length);
    renderPacotes();
    renderDns(dns);
    renderAlertas(alertas);
  } catch (erro) {
    banner.textContent = `Não foi possível carregar os dados da API: ${erro.message}`;
    banner.classList.remove("oculto");
  }
}

document.getElementById("btn-atualizar").addEventListener("click", carregarTudo);
document.getElementById("filtro-protocolo").addEventListener("change", renderPacotes);
document.getElementById("filtro-flag").addEventListener("change", renderPacotes);
document.getElementById("filtro-http").addEventListener("change", renderPacotes);

carregarTudo();

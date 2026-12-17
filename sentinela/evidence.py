"""Evidência estruturada de uma análise de arquivo: o mesmo que o relatório diz, em JSON versionado, para leitura por programa.

Fica em %APPDATA%\\Sentinela\\evidencias\\<id>.json, com o MESMO id e a mesma retenção do histórico: quem apaga é history._save,
que chama prune() com os ids que sobraram. Trechos de script vão para evidencias\\<id>\\trechos\\<id do arquivo>.txt.

Tudo que vem da amostra (nomes, caminhos, linhas de comando, trechos) é dado hostil: passa por clean_text + redact e tem teto.
Arquivo com texto dirigido a IA não tem trecho guardado (texto_retido)."""
from __future__ import annotations

import json
import os
import re
import shutil

from . import procscan as ps
from .config import DATA_DIR
from .scoring import Finding

SCHEMA = 1
MAX_FILES = 2000
MAX_EXCERPTS = 20
MAX_EXCERPT = 4096
MAX_TEXT = 600
_ID = re.compile(r"^([0-9a-f]{12})(?:\.|$)")

# Etiquetas (Finding.cap) que mexem no sistema, e como aparecem na seção "O que este arquivo exige do sistema".
SYSTEM_CAPS = {
    "desliga_assinatura_drivers": "Desligar a verificação de assinatura de drivers do Windows",
    "desliga_vbs": "Desligar a segurança baseada em virtualização (VBS/HVCI) ou o hipervisor",
    "instala_driver_kernel": "Instalar um driver de kernel",
    "desliga_defender": "Desligar ou contornar o Microsoft Defender",
    "exclusao_defender": "Criar exclusão no Microsoft Defender",
    "apaga_backups": "Apagar cópias de segurança do Windows",
    "cria_usuario": "Criar uma conta de usuário",
    "sequestro_ifeo": "Interceptar a abertura de outros programas (IFEO)",
    "altera_firewall": "Alterar o firewall",
    "edita_hosts": "Alterar o arquivo hosts",
    "para_servicos": "Parar ou desativar serviços do Windows",
    "persistencia": "Iniciar junto com o Windows",
}
SYSTEM_TITLE = "O que este arquivo exige do sistema"
NOT_ASSESSED = "Faz algo além do que declara? Não avaliado."


def _clean(x, limit: int = MAX_TEXT):
    if isinstance(x, str):
        return ps.redact(ps.clean_text(x, limit))
    if isinstance(x, dict):
        return {k: _clean(v, limit) for k, v in x.items()}
    if isinstance(x, (list, tuple)):
        return [_clean(v, limit) for v in x]
    return x


def system_requirements(findings: list[Finding]) -> list[str]:
    """Uma linha por capacidade de nível de sistema, dizendo se foi vista no conteúdo ou acontecendo no sandbox."""
    out = []
    for cap, text in SYSTEM_CAPS.items():
        stages = {f.stage for f in findings if f.cap == cap}
        if stages:
            seen = [w for w, on in (("comando presente no arquivo", stages - {"sandbox"}), ("observado no sandbox", "sandbox" in stages)) if on]
            out.append(f"{text} ({' e '.join(seen)})")
    return out


def requirement_lines(findings: list[Finding]) -> list[str]:
    """Seção pronta para o relatório e para a tela. Ausência de achado nunca é dita como segurança."""
    return (system_requirements(findings) or ["Nada encontrado no que foi observado."]) + [NOT_ASSESSED]


def build(sr, sbr, verdict, findings: list[Finding]) -> dict:
    by_path = {f["caminho"]: f["id"] for f in sr.tree}
    items = []
    for i, f in enumerate(findings, 1):
        items.append({"id": f"f{i:02d}", "etapa": f.stage, "etiqueta": f.cap, "severidade": f.severity, "pontos": f.points, "lacuna": f.gap,
                      "a_favor": f.trust, "arquivo": by_path.get(f.file, ""), "titulo": f.title, "detalhe": f.detail})
    caps = []
    for cap in dict.fromkeys(f["etiqueta"] for f in items if f["etiqueta"]):
        own = [f for f in items if f["etiqueta"] == cap]
        caps.append({"etiqueta": cap, "nivel_sistema": cap in SYSTEM_CAPS, "origem": sorted({f["etapa"] for f in own}), "achados": [f["id"] for f in own]})
    doc = {
        "esquema": SCHEMA,
        "amostra": {"nome": sr.path.name, "tamanho": sr.size, "tipo": sr.kind, "sha256": sr.hashes.get("sha256", ""), "instalador": sr.installer},
        "veredito": {"nivel": verdict.level, "titulo": verdict.headline, "nota": verdict.score, "resumo": verdict.summary},
        "achados": items,
        "capacidades": caps,
        "reputacao": sr.reputation,
        "arquivos": sr.tree,
        "arquivos_total": sr.tree_total,
        "sandbox": {"executou": bool(sbr and sbr.ran), "relatorio": sbr.outcome.report if sbr and sbr.outcome else None},
        "lacunas": [f["id"] for f in items if f["lacuna"]],
        "texto_retido": [f["id"] for f in sr.tree if f["texto_retido"]],
    }
    return _clean(doc)


def _root():
    return DATA_DIR / "evidencias"


def save(entry_id: str, doc: dict, excerpts: dict[str, str]) -> None:
    """Grava a evidência. excerpts: id do arquivo na árvore -> começo do script."""
    if not re.fullmatch(r"[0-9a-f]{12}", entry_id):
        raise ValueError("id inválido")
    root = _root()
    root.mkdir(parents=True, exist_ok=True)
    for fid, text in list(excerpts.items())[:MAX_EXCERPTS]:
        d = root / entry_id / "trechos"
        d.mkdir(parents=True, exist_ok=True)
        lines = "\n".join(_clean(line, 1000) for line in text[:MAX_EXCERPT].splitlines())
        (d / f"{fid}.txt").write_text(lines, encoding="utf-8")
    tmp = root / f"{entry_id}.tmp"
    tmp.write_text(json.dumps({"id": entry_id, **doc}, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, root / f"{entry_id}.json")


def load(entry_id: str) -> dict | None:
    if not re.fullmatch(r"[0-9a-f]{12}", entry_id):
        return None
    try:
        d = json.loads((_root() / f"{entry_id}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return d if isinstance(d, dict) and d.get("esquema") == SCHEMA else None


def prune(keep: set[str]) -> None:
    """Apaga a evidência de toda análise que saiu do histórico. Só toca em nomes no formato <id>… dentro de evidencias\\."""
    try:
        items = list(_root().iterdir())
    except OSError:
        return
    for p in items:
        m = _ID.match(p.name)
        if not m or m.group(1) in keep:
            continue
        if p.is_dir() and not p.is_symlink():
            shutil.rmtree(p, ignore_errors=True)
        else:
            p.unlink(missing_ok=True)

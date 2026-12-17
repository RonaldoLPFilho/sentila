"""Evidência estruturada de uma análise de arquivo: o mesmo que o relatório diz, em JSON versionado, para leitura por programa.

Fica em %APPDATA%\\Sentinela\\evidencias\\<id>.json, com o MESMO id e a mesma retenção do histórico: quem apaga é history._save,
que chama prune() com os ids que sobraram. Trechos de script vão para evidencias\\<id>\\trechos\\<id do arquivo>.txt.

Tudo que vem da amostra (nomes, caminhos, linhas de comando, trechos) é dado hostil: passa por clean_text + redact e tem teto.
Arquivo com texto dirigido a IA não tem trecho guardado (texto_retido)."""
from __future__ import annotations

import functools
import json
import os
import re
import shutil
import sys
import time

from . import procscan as ps
from .checks import KIND_LABEL, human_size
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


def build_report(sr, sbr, v, findings: list[Finding]) -> str:
    lines = ["RELATÓRIO SENTINELA", "=" * 60, f"Arquivo : {sr.path}", f"Tipo    : {KIND_LABEL.get(sr.kind, sr.kind)} · {human_size(sr.size)}",
             f"SHA-256 : {sr.hashes.get('sha256')}", f"MD5     : {sr.hashes.get('md5')}", "",
             f"VEREDITO: {v.headline.upper()} ({v.score}/100)", v.summary, "",
             SYSTEM_TITLE.upper(), "-" * 60, *(f"- {x}" for x in requirement_lines(findings)), ""]
    for title, sel in (("PONTOS DE ATENÇÃO", lambda f: f.points > 0), ("NÃO VERIFICADO", lambda f: f.gap and f.points <= 0),
                       ("A FAVOR", lambda f: f.points < 0), ("INFORMAÇÕES", lambda f: f.points == 0 and not f.gap)):
        items = [f for f in findings if sel(f)]
        if items:
            lines += [title, "-" * 60]
            for f in items:
                lines.append(f"[{f.points:+d}] ({f.stage}) {f.title}")
                if f.detail:
                    lines += ["      " + d for d in f.detail.splitlines()]
            lines.append("")
    lines.append("Nenhuma análise garante 100% de segurança.")
    return "\n".join(lines)


# ---------------------------------------------------------------- textos que são do Sentinela

@functools.lru_cache(maxsize=1)
def _own_texts() -> frozenset[str]:
    """Todo texto fixo escrito no código que gera achados. É a lista do que pode ser mostrado a um modelo sem carregar nada da amostra."""
    out: set[str] = set()

    def walk(x) -> None:
        if isinstance(x, str):
            if len(x) >= 8:
                out.add(x)
        elif isinstance(x, (list, tuple, set, frozenset)):
            for v in x:
                walk(v)
        elif isinstance(x, dict):
            walk(list(x.values()))
        elif hasattr(x, "co_consts"):
            walk(x.co_consts)
        elif hasattr(x, "__code__"):
            walk(x.__code__)

    for name in ("scoring", "checks", "innosetup", "pipeline"):
        mod = sys.modules.get(f"{__package__}.{name}")
        for v in list(vars(mod).values()) if mod else ():
            if getattr(v, "__module__", mod.__name__) == mod.__name__:
                walk(list(vars(v).values()) if isinstance(v, type) else v)
    return frozenset(out)


def own_text(title: str) -> str:
    """O título, só se for texto fixo do código (com ou sem o nome do arquivo na frente: "VBS.cmd: Para serviços"). Senão, vazio."""
    for t in (title, title.rpartition(": ")[2]):
        if t in _own_texts():
            return t
    return ""


def build(sr, sbr, verdict, findings: list[Finding]) -> dict:
    by_path = {f["caminho"]: f["id"] for f in sr.tree}
    items = []
    for i, f in enumerate(findings, 1):
        items.append({"id": f"f{i:02d}", "etapa": f.stage, "etiqueta": f.cap, "severidade": f.severity, "pontos": f.points, "lacuna": f.gap,
                      "a_favor": f.trust, "arquivo": by_path.get(f.file, ""), "regra": own_text(f.title), "titulo": f.title, "detalhe": f.detail})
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


def excerpt(entry_id: str, file_id: str) -> str | None:
    if not re.fullmatch(r"[0-9a-f]{12}", entry_id) or not re.fullmatch(r"a\d{4}", file_id):
        return None
    try:
        return (_root() / entry_id / "trechos" / f"{file_id}.txt").read_text(encoding="utf-8")
    except OSError:
        return None


# ---------------------------------------------------------------- liberação para o modelo (só a interface chama set_released)

def released(entry_id: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-f]{12}", entry_id)) and (_root() / f"{entry_id}.liberado").is_file()


def set_released(entry_id: str, on: bool) -> None:
    """Decisão do usuário, por análise: o texto vindo da amostra (nomes, caminhos, trechos) pode ser lido pelo modelo."""
    if load(entry_id) is None:
        return
    p = _root() / f"{entry_id}.liberado"
    p.write_text("", encoding="utf-8") if on else p.unlink(missing_ok=True)


# ---------------------------------------------------------------- parecer do modelo (inferência; nunca entra na nota)

PURPOSE = {"nada_encontrado": "Nada além do propósito encontrado no que foi observado.", "encontrado": "Encontrado algo além do propósito declarado.",
           "nao_avaliavel": "Não dá para avaliar com o que foi observado."}
CONFIDENCE = ("baixa", "media", "alta")
MAX_ITEMS = 20
MAX_CLAIM = 300
MAX_SUMMARY = 800


def check_assessment(doc: dict, exigencias, alem_do_proposito, itens, confianca, resumo, modelo) -> tuple[dict | None, list[str]]:
    """(parecer normalizado, erros). Toda afirmação precisa citar achado (f..) ou arquivo (a....) que existe nesta análise."""
    errors: list[str] = []
    known = {f["id"] for f in doc["achados"]} | {f["id"] for f in doc["arquivos"]}

    def claims(name: str, xs) -> list[dict]:
        if not isinstance(xs, list) or len(xs) > MAX_ITEMS:
            errors.append(f"{name}: precisa ser uma lista de até {MAX_ITEMS} itens")
            return []
        out = []
        for i, x in enumerate(xs, 1):
            text, ids = (x.get("texto"), x.get("evidencias")) if isinstance(x, dict) else (None, None)
            if not isinstance(text, str) or not text.strip() or len(text) > MAX_CLAIM:
                errors.append(f"{name}[{i}]: texto obrigatório, até {MAX_CLAIM} caracteres")
            elif not isinstance(ids, list) or not ids or len(ids) > MAX_ITEMS:
                errors.append(f"{name}[{i}]: cite de 1 a {MAX_ITEMS} ids de evidência")
            elif bad := [str(v)[:20] for v in ids if not isinstance(v, str) or v not in known]:
                errors.append(f"{name}[{i}]: evidência inexistente: {', '.join(bad)}")
            else:
                out.append({"texto": _clean(text, MAX_CLAIM), "evidencias": list(dict.fromkeys(ids))})
        return out

    result = {"exigencias": claims("exigencias", exigencias), "alem_do_proposito": alem_do_proposito, "itens": claims("itens", itens),
              "confianca": confianca, "resumo": _clean(str(resumo), MAX_SUMMARY), "modelo": _clean(str(modelo), 80)}
    if alem_do_proposito not in PURPOSE:
        errors.append("alem_do_proposito: use " + " | ".join(PURPOSE))
    elif (alem_do_proposito == "encontrado") != bool(itens):
        errors.append("itens: obrigatório quando alem_do_proposito = encontrado, e vazio nos outros casos")
    if confianca not in CONFIDENCE:
        errors.append("confianca: use " + " | ".join(CONFIDENCE))
    if not isinstance(resumo, str) or not resumo.strip() or len(resumo) > MAX_SUMMARY:
        errors.append(f"resumo: obrigatório, até {MAX_SUMMARY} caracteres")
    if not isinstance(modelo, str) or not modelo.strip():
        errors.append("modelo: obrigatório")
    return (None, errors) if errors else (result, [])


def save_assessment(entry_id: str, assessment: dict) -> None:
    if load(entry_id) is None:
        raise ValueError("análise inexistente")
    tmp = _root() / f"{entry_id}.parecer.tmp"
    tmp.write_text(json.dumps({"esquema": SCHEMA, "quando": time.time(), **assessment}, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(tmp, _root() / f"{entry_id}.parecer.json")


def load_assessment(entry_id: str) -> dict | None:
    """Parecer gravado, conferido de novo contra a evidência (o arquivo pode ter sido alterado)."""
    doc = load(entry_id)
    if doc is None:
        return None
    try:
        d = json.loads((_root() / f"{entry_id}.parecer.json").read_text(encoding="utf-8"))
        a, _ = check_assessment(doc, *(d.get(k) for k in ("exigencias", "alem_do_proposito", "itens", "confianca", "resumo", "modelo")))
        return {**a, "quando": float(d["quando"])} if a else None
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None


ASSESSMENT_TITLE = "Parecer do modelo (inferência, não muda a nota)"


def assessment_lines(a: dict) -> list[str]:
    out = [f"Faz algo além do que declara? {PURPOSE[a['alem_do_proposito']]}"]
    out += [f"• {x['texto']} [{', '.join(x['evidencias'])}]" for x in a["itens"]]
    if a["exigencias"]:
        out += ["O que exige do sistema:"] + [f"• {x['texto']} [{', '.join(x['evidencias'])}]" for x in a["exigencias"]]
    when = time.strftime("%d/%m/%Y %H:%M", time.localtime(a["quando"])) if "quando" in a else "ainda não gravado"
    return out + [a["resumo"], f"Confiança {a['confianca'].replace('media', 'média')} · {a['modelo']} · {when}. Um modelo pode errar ou ser enganado: "
                  "vale o veredito do Sentinela."]


def report_with_assessment(report: str, entry_id: str) -> str:
    a = load_assessment(entry_id)
    if not a:
        return report
    return (report.replace(NOT_ASSESSED, "Faz algo além do que declara? Ver o parecer no fim.") +
            "\n\n" + "\n".join([ASSESSMENT_TITLE.upper(), "-" * 60, *assessment_lines(a)]))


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

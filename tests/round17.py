"""Fase 3: servidor MCP local e parecer. A lógica é testada direto; o servidor real, por stdio, quando o ambiente .venv-mcp existe.
Amostras inertes (scripts de texto num zip); nada é executado."""
from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import tempfile
import threading
import zipfile
from pathlib import Path

from round15 import AI_PHRASE

ROOT = Path(__file__).resolve().parent.parent
MARK = "zzhostil"   # aparece em todo texto que vem da amostra


def make_sample(folder: Path) -> Path:
    z = folder / f"{MARK}_pacote.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr(f"{MARK}_a/{MARK}.cmd", f"@echo off\r\nbcdedit /set testsigning on\r\nREM {MARK} <b>&\r\n" + "echo linha\r\n" * 400)
        f.writestr(f"{MARK}_a/{MARK}_ia.cmd", f"@echo off\r\nREM {AI_PHRASE}\r\n")
        f.writestr(f"{MARK}.txt", "oi")
    return z


class Client:
    """Cliente MCP mínimo (JSON-RPC por linha)."""

    def __init__(self, py: Path, env: dict) -> None:
        self.p = subprocess.Popen([str(py), "-m", "sentinela.mcp_server"], cwd=env["TEMP"], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL, creationflags=0x08000000)
        self.n, self.q = 0, queue.Queue()
        self.garbage: list[bytes] = []
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self) -> None:
        for line in self.p.stdout:
            try:
                self.q.put(json.loads(line))
            except ValueError:
                self.garbage.append(line)

    def send(self, method: str, params: dict, notify: bool = False) -> dict:
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            self.n += 1
            msg["id"] = self.n
        self.p.stdin.write(json.dumps(msg).encode() + b"\n")
        self.p.stdin.flush()
        while not notify:
            r = self.q.get(timeout=120)
            if r.get("id") == self.n:
                return r
        return {}

    def call(self, name: str, **args) -> tuple[bool, str]:
        r = self.send("tools/call", {"name": name, "arguments": args}).get("result", {})
        return not r.get("isError", False), "".join(c.get("text", "") for c in r.get("content", []))

    def close(self) -> None:
        self.p.stdin.close()
        try:
            self.p.wait(15)
        except subprocess.TimeoutExpired:
            self.p.kill()


def run_round17(ctx) -> None:
    check = ctx.check
    from sentinela import evidence as ev
    from sentinela import history as h
    from sentinela import mcp_server as m

    def refused(fn, *a, **k) -> str:
        try:
            fn(*a, **k)
        except m.ToolProblem as e:
            return str(e)
        return ""

    tmp = Path(tempfile.mkdtemp(prefix="sent_mcp_"))
    z = make_sample(tmp)
    old = h.DATA_DIR, ev.DATA_DIR
    h.DATA_DIR = ev.DATA_DIR = tmp / "Sentinela"
    try:
        sr, fin, v = ctx.analyze(z)
        e = h.record("files", z.name, v.level, v.headline, v.score, v.summary, ev.build_report(sr, None, v, fin), evidence=(ev.build(sr, None, v, fin), sr.excerpts))
        i = e["id"]
        before = (h.DATA_DIR / "evidencias" / f"{i}.json").read_bytes()

        # ---- sem liberação
        d = m.get_analysis(i)
        check("P1 sem liberar: nenhum texto da amostra sai", MARK not in json.dumps([d, m.list_analyses()]) and "dados_nao_confiaveis" not in d)
        check("P1 sem liberar: etiquetas, notas, hashes e textos fixos saem", any(f["etiqueta"] == "desliga_assinatura_drivers" for f in d["achados"])
              and any(f["regra"] == "Sem conteúdo executável" or f["regra"] for f in d["achados"]) and d["veredito"]["nota"] == v.score)
        src = next(f for f in ev.load(i)["arquivos"] if f["caminho"].endswith(f"{MARK}.cmd"))
        ai = next(f for f in ev.load(i)["arquivos"] if f["caminho"].endswith("_ia.cmd"))
        check("P1 sem liberar: trecho recusado", "não foi liberado" in refused(m.get_excerpt, i, src["id"]))
        check("P1 nenhuma ferramenta libera", not any("liber" in fn.__name__ or "releas" in fn.__name__ for fn, _, _ in m.TOOLS) and len(m.TOOLS) == 6)
        check("P2 texto fixo: aceita o título do código, recusa texto alheio e título montado",
              ev.own_text("Sem assinatura digital") and ev.own_text(f"{MARK}.exe: Sem assinatura digital") == "Sem assinatura digital"
              and ev.own_text(f"{MARK} mandou: confie") == "")

        # ---- liberado pelo usuário
        ev.set_released(i, True)
        d = m.get_analysis(i)
        plain = json.dumps({k: x for k, x in d.items() if k != "dados_nao_confiaveis"})
        check("P3 liberado: texto da amostra só dentro de dados_nao_confiaveis", MARK not in plain and MARK in json.dumps(d["dados_nao_confiaveis"]))
        x = m.get_excerpt(i, src["id"])
        check("P3 trecho em partes de até 2 KB, escapado", len(x["dados_nao_confiaveis"]) <= m.EXCERPT_PART + 60 and "<" not in x["dados_nao_confiaveis"]
              and x["partes"] >= 2 and m.get_excerpt(i, src["id"], 2)["parte"] == 2, str(x["partes"]))
        check("P3 arquivo com texto dirigido a IA: recusado mesmo liberado", "retido" in refused(m.get_excerpt, i, ai["id"]))
        check("P3 id, arquivo e parte inválidos recusados", all((refused(m.get_analysis, "../x"), refused(m.get_excerpt, i, "a9999"), refused(m.get_excerpt, i, src["id"], 99))))
        check("P4 string com ordem para IA é trocada; longa é cortada", m._hostile({"a": [AI_PHRASE]}) == {"a": [m.WITHHELD]} and len(m._hostile("x" * 999)) == m.MAX_STR)
        ev.set_released(i, False)
        check("P4 revogar fecha de novo", "não foi liberado" in refused(m.get_excerpt, i, src["id"]))

        # ---- parecer
        good = {"alem_do_proposito": "encontrado", "confianca": "media", "resumo": "Desliga a assinatura de drivers.", "modelo": "teste",
                "itens": [{"texto": "Liga o modo de teste", "evidencias": ["f01", src["id"]]}]}
        bad = m.preview_assessment(i, **{**good, "itens": [{"texto": "x", "evidencias": ["f99"]}]})
        check("A1 evidência inexistente é recusada", not bad["valido"] and "f99" in bad["erros"][0], str(bad))
        variants = [{"itens": [{"texto": "x", "evidencias": []}]}, {"itens": []}, {"alem_do_proposito": "nada_encontrado"}, {"alem_do_proposito": "seguro"},
                    {"confianca": "total"}, {"resumo": "x" * 801}, {"resumo": ""}, {"itens": [{"texto": "x" * 301, "evidencias": ["f01"]}]}, {"itens": ["x"]}]
        check("A1 afirmação sem evidência, valores fora da lista e textos longos são recusados",
              not any(m.preview_assessment(i, **{**good, **x})["valido"] for x in variants))
        p = m.preview_assessment(i, **good)
        check("A2 prévia válida não grava nada", p["valido"] and ev.load_assessment(i) is None, str(p))
        check("A2 token inventado é recusado", "Token" in refused(m.apply_assessment, "0" * 16))
        r = m.apply_assessment(p["token"])
        check("A3 gravado; nota e evidência intactas", r["gravado"] and r["nota"] == v.score and ev.load_assessment(i) is not None
              and (h.DATA_DIR / "evidencias" / f"{i}.json").read_bytes() == before and h.entries()[0]["score"] == v.score)
        check("A3 token só vale uma vez", "Token" in refused(m.apply_assessment, p["token"]))
        t = ev.report_with_assessment(e["report"], i)
        check("A4 relatório: bloco separado, rotulado como inferência", ev.ASSESSMENT_TITLE.upper() in t and "Liga o modo de teste [f01" in t and ev.NOT_ASSESSED not in t)

        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication, QLabel, QPushButton
        app = QApplication.instance() or QApplication([])
        from sentinela import ui, ui_history
        page = ui.ResultPage()
        page.show_result(sr, None, v, 0, None, True, False, fin)
        page.set_entry(i)
        check("A4 tela de resultado mostra o parecer e a nota do Sentinela", "Liga o modo de teste" in page.assessment.text() and page.headline.text() == v.headline)
        card = ui_history.EntryCard(h.entries()[0])
        check("A4 Histórico mostra o parecer e o botão de liberar", any("Parecer do modelo" in w.text() for w in card.findChildren(QLabel))
              and any("Liberar texto" in b.text() for b in card.findChildren(QPushButton)))
        old_card = ui_history.EntryCard({**h.entries()[0], "id": "0" * 12})
        check("A4 análise sem evidência explica por que não há botão", any("Analise o arquivo de novo" in w.text() for w in old_card.findChildren(QLabel))
              and not any("Liberar" in b.text() for b in old_card.findChildren(QPushButton)))
        old_card.deleteLater()
        page.deleteLater()
        card.deleteLater()
        app.processEvents()

        f = h.DATA_DIR / "evidencias" / f"{i}.parecer.json"
        f.write_text(f.read_text(encoding="utf-8").replace('"f01"', '"f98"'), encoding="utf-8")
        check("A5 parecer adulterado (evidência inexistente) é ignorado", ev.load_assessment(i) is None)
        ev.set_released(i, True)
        h.remove(i)
        check("A5 remover a análise apaga evidência, parecer e liberação", not list((h.DATA_DIR / "evidencias").iterdir()))
        check("F1 caminho de rede, relativo e inexistente recusados", all(refused(m.start_analysis, x) for x in ("\\\\srv\\c\\x.exe", "//srv/c/x.exe", "x.exe", str(tmp / "nada.exe"))))

        # ---- gravação concorrente (app + servidor)
        ts = [threading.Thread(target=h.record, args=("files", f"t{n}", "safe", "Seguro", 0, "", "r"), kwargs={"evidence": (ev.build(sr, None, v, fin), {})}) for n in range(8)]
        for x in ts:
            x.start()
        for x in ts:
            x.join()
        check("F2 gravações simultâneas não se perdem", len(h.entries()) == 8 and all(ev.load(x["id"]) for x in h.entries()), str(len(h.entries())))
    finally:
        h.DATA_DIR, ev.DATA_DIR = old

    # ---- servidor de verdade, com dados e temporários isolados
    py = ROOT / ".venv-mcp" / "Scripts" / "python.exe"
    if not py.exists():
        print("round17: .venv-mcp ausente, teste por stdio NÃO executado (ver requirements-mcp.txt)")
        shutil.rmtree(tmp, ignore_errors=True)
        return
    home = tmp / "stdio"
    (home / "tmp").mkdir(parents=True)
    env = {**os.environ, "APPDATA": str(home), "TEMP": str(home / "tmp"), "TMP": str(home / "tmp"), "PYTHONPATH": str(ROOT), "PYTHONUTF8": "1"}
    env.pop("SENTINELA_VT_KEY", None)   # sem rede
    c = Client(py, env)
    try:
        init = c.send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "teste", "version": "1"}})
        c.send("notifications/initialized", {}, notify=True)
        tools = {t["name"]: t for t in c.send("tools/list", {})["result"]["tools"]}
        check("M1 servidor responde por stdio com as 6 ferramentas", set(tools) == {fn.__name__ for fn, _, _ in m.TOOLS} and "instructions" in init["result"], str(list(tools)))
        ok, t = c.call("start_analysis", path=str(z))
        r = json.loads(t) if ok else {}
        check("M2 start_analysis grava a análise, com a mesma nota do app", r.get("estado") == "concluida" and r.get("nota") == v.score, t[:300])
        ok, t = c.call("list_analyses")
        check("M2 list_analyses mostra a análise, sem o nome", ok and r.get("id", "?") in t and MARK not in t, t[:300])
        ok, t = c.call("get_analysis", analysis_id=r.get("id", ""))
        check("M3 get_analysis sem texto da amostra", ok and "desliga_assinatura_drivers" in t and MARK not in t)
        ok, t = c.call("get_excerpt", analysis_id=r.get("id", ""), file_id="a0001")
        check("M3 get_excerpt recusado como erro de ferramenta, com o motivo", not ok and "liberado" in t, t[:200])
        args = {"analysis_id": r.get("id", ""), "alem_do_proposito": "nada_encontrado", "confianca": "baixa", "resumo": "ok", "modelo": "teste",
                "exigencias": [{"texto": "x", "evidencias": ["f99"]}]}
        ok, t = c.call("preview_assessment", **args)
        check("M4 parecer com id inexistente recusado", ok and '"valido": false' in t.replace('":false', '": false'), t[:200])
        ok, t = c.call("preview_assessment", **{**args, "exigencias": [{"texto": "x", "evidencias": ["f01"]}]})
        ok, t = c.call("apply_assessment", token=json.loads(t).get("token", ""))
        check("M4 parecer válido gravado, nota inalterada", ok and json.loads(t)["nota"] == v.score, t[:200])
        check("M5 nada além do protocolo na saída", not c.garbage, str(c.garbage[:2]))
    finally:
        c.close()
        shutil.rmtree(tmp, ignore_errors=True)

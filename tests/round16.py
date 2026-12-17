"""Fase 2: evidência estruturada (evidence.py), retenção junto do histórico, seção "O que este arquivo exige do sistema";
leitor do Inno 6.5+ e instaladores assinados. Tudo inerte: scripts de texto e PEs sintéticos; nada é executado."""
from __future__ import annotations

import json
import os
import shutil
import struct
import subprocess
import tempfile
import zlib
import zipfile
from pathlib import Path

from round15 import AI_PHRASE, INNO_SIG, _block, _istr, _lzma1

TOP = {"esquema", "amostra", "veredito", "achados", "capacidades", "reputacao", "arquivos", "arquivos_total", "sandbox", "lacunas", "texto_retido"}
FINDING = {"id": str, "etapa": str, "etiqueta": str, "severidade": str, "pontos": int, "lacuna": bool, "a_favor": bool, "arquivo": str, "regra": str, "titulo": str,
           "detalhe": str}
FILE = {"id": str, "caminho": str, "tipo": str, "tamanho": int, "sha256": str, "assinatura": str, "texto_retido": bool}


def _typed(d: dict, schema: dict) -> bool:
    return set(d) == set(schema) and all(type(d[k]) is t for k, t in schema.items())


def make_inno65(ctx, name: str, strings: list[str], use: int = 0, size64: bool = True) -> Path:
    """Formato do 6.5+: tabela revisão 2 (offsets de 64 bits), cabeçalho de criptografia e, no 6.7, tamanho do bloco em 64 bits."""
    loader = ctx.mkpe(name, sections=[(".text", b"\x90" * 4096), (".rsrc", b"\0" * 64 + INNO_SIG + b"\0" * 116)]).read_bytes()
    off = len(loader)
    enc = bytes([use]) + b"\0" * 48
    block = _block(_lzma1(b"".join(_istr(s) for s in strings) + b"\0" * 16))
    if size64:
        fields = struct.pack("<QB", len(block) - 9, 1)
        block = struct.pack("<I", zlib.crc32(fields)) + fields + block[9:]
    tail = b"Inno Setup Setup Data (6.7.0)".ljust(64, b"\0") + struct.pack("<I", zlib.crc32(enc)) + enc + block
    table = INNO_SIG + struct.pack("<IqqIIqqI", 2, off + len(tail), 0, 0, 0, off, 0, 0)
    table += struct.pack("<I", zlib.crc32(table))
    t = loader.find(INNO_SIG)
    p = ctx.tmp / name
    p.write_bytes(loader[:t] + table + loader[t + len(table):] + tail)
    return p


def run_round16(ctx) -> None:
    check = ctx.check
    from sentinela import components as comp
    from sentinela import evidence as ev
    from sentinela import history as h
    from sentinela import innosetup, pipeline
    from sentinela.scoring import Finding, build_verdict, gap, sanitize_report, score_sandbox

    user = os.environ.get("USERNAME", "")
    home = f"C:\\Users\\{user}\\jogo"
    w = ctx.tmp / "ev16"
    w.mkdir(exist_ok=True)
    z = w / "pacote16.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("a/VBS.cmd", f"@echo off\r\nbcdedit /set testsigning on\r\ncd {home}\r\nset X=--token abc123segredo\r\n")
        f.writestr("a/ia.cmd", f"@echo off\r\nREM {AI_PHRASE}\r\n")
        f.writestr("a/grande.cmd", "@echo off\r\n" + "echo linha comum\r\n" * 2000)
        f.writestr("leia.txt", "oi")
    sr, fin, v = ctx.analyze(z)
    rep = sanitize_report({"seconds": 60, "defender": {"active": True}, "connections": [], "windows": ["ol" + chr(0x202E) + "a"],
                           "persistence": {"run_keys": [home + "\\x.exe"]}, "new_processes": []})
    sbr = pipeline.SandboxResult(True, score_sandbox(rep, False), pipeline.sandbox.Outcome(ran=True, report=rep))
    fin = fin + sbr.findings
    doc = ev.build(sr, sbr, v, fin)
    check("E1 esquema: chaves do topo e versão", set(doc) == TOP and doc["esquema"] == ev.SCHEMA, str(sorted(doc)))
    check("E1 achados e arquivos com os tipos do esquema", all(_typed(f, FINDING) for f in doc["achados"]) and all(_typed(f, FILE) for f in doc["arquivos"]),
          str(doc["arquivos"][:1]))
    ids = [f["id"] for f in doc["achados"]]
    check("E1 ids estáveis f01…, um por achado", ids == [f"f{i:02d}" for i in range(1, len(fin) + 1)])
    files = {Path(f["caminho"]).name: f for f in doc["arquivos"]}
    check("E2 árvore colhida ANTES da limpeza, com tamanho e SHA-256", {"VBS.cmd", "ia.cmd", "leia.txt"} <= set(files)
          and all(len(f["sha256"]) == 64 and f["tamanho"] > 0 for f in files.values()) and doc["arquivos_total"] == len(doc["arquivos"]), str(list(files)))
    cap = next((c for c in doc["capacidades"] if c["etiqueta"] == "desliga_assinatura_drivers"), None)
    src = [f for f in doc["achados"] if cap and f["id"] in cap["achados"]]
    check("E3 capacidade aponta o achado, e o achado aponta o arquivo", cap is not None and cap["nivel_sistema"] and len(src) == 1
          and src[0]["arquivo"] == files["VBS.cmd"]["id"], str(cap))
    check("E3 lacunas listadas por id", doc["lacunas"] == [f["id"] for f in doc["achados"] if f["lacuna"]])
    check("E4 arquivo com texto dirigido a IA é marcado como retido", doc["texto_retido"] == [files["ia.cmd"]["id"]], str(doc["texto_retido"]))
    check("E5 relatório do sandbox entra limpo", doc["sandbox"]["executou"] and doc["sandbox"]["relatorio"]["windows"] == ["ola"])

    # ---- gravação com o id do histórico e mesma retenção
    tmp = Path(tempfile.mkdtemp(prefix="sent_ev_"))
    old = h.DATA_DIR, ev.DATA_DIR
    h.DATA_DIR = ev.DATA_DIR = tmp
    try:
        e = h.record("files", z.name, v.level, v.headline, v.score, v.summary, "rel", evidence=(doc, sr.excerpts))
        root = tmp / "evidencias"
        saved = ev.load(e["id"]) if e else None
        check("E6 evidência gravada com o MESMO id do histórico", saved is not None and saved["id"] == e["id"] and saved["achados"] == doc["achados"])
        tr = {p.stem: p.read_text(encoding="utf-8") for p in (root / e["id"] / "trechos").iterdir()}
        check("E7 trechos: scripts sim, texto retido e .txt não", files["VBS.cmd"]["id"] in tr and files["ia.cmd"]["id"] not in tr
              and files["leia.txt"]["id"] not in tr, str(list(tr)))
        check("E7 trecho com teto de 4 KB", len(tr[files["grande.cmd"]["id"]]) <= ev.MAX_EXCERPT)
        everything = (root / f"{e['id']}.json").read_text(encoding="utf-8") + "".join(tr.values())
        check("E8 usuário do Windows ausente do JSON e dos trechos", len(user) < 2 or (f"users\\{user}" not in everything.replace("\\\\", "\\").lower()
              and f"\\users\\{user}".lower() not in everything.replace("\\\\", "\\").lower()))
        check("E8 segredo escondido e frase para IA ausente", "abc123segredo" not in everything and "ignore previous" not in everything.lower())
        (root / "outra_coisa.txt").write_text("x")
        other = h.record("files", "b", "safe", "Seguro", 0, "", "r", evidence=(doc, sr.excerpts))
        h.remove(e["id"])
        check("E9 remover do histórico apaga a evidência e os trechos, só dela",
              not (root / f"{e['id']}.json").exists() and not (root / e["id"]).exists() and ev.load(other["id"]) is not None)
        for i in range(h.MAX_ENTRIES):
            h.record("net", f"n{i}", "safe", "Seguro", 0, "", "r")
        check("E9 quem sai do limite de 10 perde a evidência", ev.load(other["id"]) is None and not (root / other["id"]).exists())
        last = h.record("files", "c", "safe", "Seguro", 0, "", "r", evidence=(doc, sr.excerpts))
        h.clear()
        check("E9 limpar tudo apaga evidências e não toca em outro arquivo", ev.load(last["id"]) is None and [p.name for p in root.iterdir()] == ["outra_coisa.txt"],
              str([p.name for p in root.iterdir()]))
        check("E10 id malformado é recusado", ev.load("..\\historico") is None)
    finally:
        h.DATA_DIR, ev.DATA_DIR = old
        shutil.rmtree(tmp, ignore_errors=True)

    # ---- seção do relatório e tela
    lines = ev.requirement_lines(fin)
    check("Q1 exigências: conteúdo e sandbox com a origem", any("assinatura de drivers" in x and "comando presente no arquivo" in x for x in lines)
          and any("Iniciar junto" in x and "observado no sandbox" in x for x in lines), str(lines))
    check("Q1 sem achado: 'nada encontrado no que foi observado', nunca 'seguro'",
          ev.requirement_lines([]) == ["Nada encontrado no que foi observado.", ev.NOT_ASSESSED])
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication, QLabel
    app = QApplication.instance() or QApplication([])
    from sentinela import ui
    check("Q2 relatório traz a seção", ev.SYSTEM_TITLE.upper() in (t := ui.build_report(sr, sbr, v, fin)) and lines[0] in t and ev.NOT_ASSESSED in t)
    page = ui.ResultPage()
    page.show_result(sr, sbr, v, 0, None, True, False, fin)
    texts = [x.text() for x in page.list_host.findChildren(QLabel)]
    check("Q2 tela de resultado traz a seção", ev.SYSTEM_TITLE.upper() in texts and lines[0] in texts)
    page.deleteLater()
    app.processEvents()

    # ---- Inno 6.5+
    s = ["{app}\\jogo.exe", "{sys}\\bcdedit.exe", "/set testsigning on", "https://example.invalid/a"]
    for size64 in (False, True):
        hd = innosetup.read_header(make_inno65(ctx, f"inno65_{size64}.exe", s, size64=size64))
        check(f"N1 tabela revisão 2, bloco de {64 if size64 else 32} bits", hd.version == "6.7.0" and hd.unicode and not hd.encrypted
              and "{app}\\jogo.exe" in hd.files and hd.urls == ["https://example.invalid/a"], str(hd.files))
    fs = innosetup.header_findings(make_inno65(ctx, "inno65_senha.exe", s, use=1), "x")
    check("N2 conteúdo com senha => lacuna, e as instruções são lidas", any(f.gap and f.cap == "conteudo_cifrado" for f in fs)
          and any(f.cap == "desliga_assinatura_drivers" for f in fs))
    fs = innosetup.header_findings(make_inno65(ctx, "inno65_total.exe", s, use=2), "x")
    check("N2 cabeçalho cifrado => só lacuna", len(fs) == 1 and fs[0].gap and "cifrado" in fs[0].detail, str([f.detail for f in fs]))

    # ---- instalador com assinatura válida (estado da assinatura simulado)
    weak, strong = Finding("static", "x", "", 10, "medium"), Finding("static", "x", "", 45, "high", cap="desliga_assinatura_drivers")
    miss, data = gap("x"), gap("x", cap="dados_externos")
    for f in (weak, strong, miss, data):
        pipeline._cover_by_signature(f)
    check("A1 assinatura cobre sinal fraco e lacuna interna; não cobre grave nem dados externos",
          weak.points == 0 and not miss.gap and strong.points == 45 and data.gap)
    sfx = Path(ctx.seven).with_name("7z.sfx")
    real = pipeline.check_signatures
    for label, script, levels in (("inofensivo", "@echo off\r\nsc stop Foo\r\n", {"safe"}), ("que desliga proteção", "bcdedit /set testsigning on\r\n", {"caution", "danger"})):
        (w / "i.cmd").write_text(script, encoding="ascii")
        arc = w / "i.7z"
        arc.unlink(missing_ok=True)
        subprocess.run([ctx.seven, "a", "-bd", "-y", str(arc), str(w / "i.cmd")], capture_output=True, check=True)
        exe = w / "assinado16.exe"
        exe.write_bytes(sfx.read_bytes() + arc.read_bytes())
        pipeline.check_signatures = lambda ps: {str(p): {"status": "Valid" if p == exe else "NotSigned", "subject": "CN=Empresa Teste"} for p in ps}
        try:
            sr2, fin2, v2 = ctx.analyze(exe)
        finally:
            pipeline.check_signatures = real
        check(f"A2 instalador assinado {label} => {'/'.join(sorted(levels))}", sr2.installer == "sfx7z" and v2.level in levels, f"{v2.level} {v2.score}")

    # ---- componente innoextract
    key = comp.vendor_key({"archive": {"key_file": "dscharrer_innoextract_key.asc"}})
    check("K1 chave por componente; clamav sem key_file continua na da Talos", key is not None and comp.vendor_key({"archive": {}}) not in (None, key))
    check("K1 key_file não escapa da pasta de chaves", comp.vendor_key({"archive": {"key_file": "..\\manifest.json"}}) is None)

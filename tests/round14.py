"""Fase 0: rede atribuída à árvore da amostra, classe do rótulo de reputação e texto do veredito só-antivírus."""
from __future__ import annotations


def _vt(spec: dict, total: int = 67) -> dict:
    return {"found": True, "stats": {"malicious": len(spec), "suspicious": 0, "harmless": 0, "undetected": total - len(spec)},
            "engines": {n: {"category": "malicious", "result": r} for n, r in spec.items()}, "link": "x"}


def _report(**over) -> dict:
    from sentinela.scoring import sanitize_report
    base = {"ok": True, "seconds": 60, "start_error": None, "new_processes": [], "connections": [], "dns": [],
            "defender": {"active": True}, "persistence": {}}
    base.update(over)
    return sanitize_report(base)


def run_round14(ctx) -> None:
    check = ctx.check
    from sentinela import checks
    from sentinela.scoring import Finding, build_verdict, gap, score_sandbox

    # ---- rede: caso dee67f125154 (amostra não iniciou + 3 conexões do Windows)
    ms = [{"pid": 4100, "proc": "svchost", "remote": "20.190.1.1", "port": 443},
          {"pid": 4100, "proc": "svchost", "remote": "23.45.6.7", "port": 443},
          {"pid": 4200, "proc": "smartscreen", "remote": "13.107.4.50", "port": 443}]
    r = _report(start_error="Este aplicativo não pode ser executado no seu PC", connections=ms,
                new_processes=[{"pid": 4100, "ppid": 700, "name": "svchost.exe", "descends": False}])
    fs = score_sandbox(r, True)
    net = [f for f in fs if f.points > 0]
    check("N1 amostra não iniciou + 3 conexões => 0 pontos de rede", not net, str([(f.title, f.points) for f in net]))
    check("N1 tráfego vira achado informativo do Windows", any("próprio Windows" in f.title and f.points == 0 for f in fs))
    check("N1 lacuna de execução continua", any(f.gap and "não executou" in f.title for f in fs))

    # amostra iniciou: conexão do filho pontua, a do svchost alheio não
    procs = [{"pid": 900, "ppid": 1, "name": "setup.exe", "descends": True},
             {"pid": 901, "ppid": 900, "name": "payload.exe", "descends": True},
             {"pid": 4100, "ppid": 700, "name": "svchost.exe", "descends": False}]
    conns = ms[:2] + [{"pid": 901, "proc": "payload", "remote": "203.0.113.9", "port": 4444}]
    fs = score_sandbox(_report(new_processes=procs, connections=conns), True)
    contact = [f for f in fs if f.title.startswith("Contatou")]
    check("N2 só a conexão da árvore da amostra pontua", len(contact) == 1 and "1 endereço" in contact[0].title and contact[0].points == 4,
          str([(f.title, f.points) for f in contact]))
    check("N2 porta suspeita do filho continua alta", any(f.title.startswith("Conexão em porta") and f.points == 25 for f in fs))
    check("N2 svchost alheio fica informativo", any("próprio Windows" in f.title and f.points == 0 for f in fs))
    fs = score_sandbox(_report(new_processes=procs, connections=ms[:2]), True)
    check("N3 só tráfego alheio => nenhum ponto de rede", not any(f.points > 0 for f in fs), str([(f.title, f.points) for f in fs if f.points]))
    fs = score_sandbox(_report(new_processes=procs, connections=[{"pid": 0, "proc": "", "remote": "1.2.3.4", "port": 80}]), True)
    check("N4 pid 0/ausente não é atribuído à amostra", not any(f.points > 0 for f in fs))

    # ---- classe do rótulo
    lc = checks.label_class
    check("L1 Crack/Repack/HackTool/KeyGen => ferramenta",
          all(lc(n) == "ferramenta" for n in ("Win32.Crack.A", "Repack.Game", "HackTool:Win32/Crack", "Trojan.KeyGen.X", "Riskware.Patcher")))
    check("L1 Generic/Heur/!rfn/!ml => genérico",
          all(lc(n) == "generico" for n in ("Trojan.Generic.123", "HEUR:Trojan.Win32.X", "Trojan:Win32/Pomal!rfn", "Trojan:Win32/Wacatac.B!ml")))
    check("L1 RedLine/AgentTesla => família", lc("Trojan-PSW.Win32.RedLine.gen") == "familia" and lc("AgentTesla-FDGH") == "familia")

    # 20/67, maioria Crack/Repack/Generic, com motores grandes dando nome não-genérico: crítico, 80 pontos, como antes
    spec = {"Microsoft": "HackTool:Win32/Crack", "Kaspersky": "HackTool.Win32.Crack.a", "ESET-NOD32": "Win32/HackTool.Crack.A",
            "Avast": "Win32:Crack-A [PUP]", "AVG": "Win32:Crack-A [PUP]", "Fortinet": "Riskware/Crack"}
    spec.update({f"Eng{i}": "Generic.Malware.Repack" for i in range(8)})
    spec.update({f"Gen{i}": "Trojan.Generic.D1" for i in range(6)})
    f, _ = checks.vt_findings(_vt(spec), "", True)
    check("L2 20/67 Crack/Generic: pontos iguais aos de hoje (crítico, 80)", f[0].severity == "critical" and f[0].points == 80, f"{f[0].severity} {f[0].points}")
    check("L2 título diz a categoria", "ferramenta" in f[0].title, f[0].title)
    check("L2 detalhe tem a contagem por classe", "14 ferramenta" in f[0].detail and "6 genérico" in f[0].detail, f[0].detail)
    f, _ = checks.vt_findings(_vt({"Kaspersky": "Trojan-PSW.Win32.RedLine.gen", "Microsoft": "Trojan:Win32/Lumma.GG!MTB"}), "", True)
    check("L3 famílias reais continuam críticas e nomeadas", f[0].points == 80 and "família" in f[0].title, f[0].title)

    # repack DODI: 1 família isolada (motor menor) entre genéricos/ML não muda a classe predominante
    f, _ = checks.vt_findings(_vt({"Zillya": "Virus.Win64.Neshta.ca", "Ikarus": "Trojan.Win64.Generic", "Cylance": "Unsafe",
                                   "SentinelOne (Static ML)": "Static AI - Suspicious PE", "Elastic": "malicious (high confidence)",
                                   "Microsoft": "Trojan:Win32/Wacatac.B!ml", "Bkav": "W32.AIDetectMalware"}), "", True)
    check("L4 1 família isolada entre genéricos: contagem mostra 1 família", "1 família de malware" in f[0].detail, f[0].detail)
    f, _ = checks.vt_findings(_vt({"Zillya": "W32.Riskware.Repack"}, 70), "", True)
    check("L4 1/70 'Riskware.Repack' => ferramenta, pontos de 'genérico de motor menor'", f[0].points == 6
          and "1 ferramenta" in f[0].detail, f"{f[0].points} {f[0].detail}")

    # texto_para_ia só com limite de palavra: nome de modelo no meio de bytes aleatórios não casa
    junk = "xQ9geMiniZ7 kclaudeR assistantX " * 3
    check("L5 'gemini/claude' grudado em lixo binário não vira texto_para_ia",
          not any(x.cap == "texto_para_ia" for x in checks.analyze_text(junk, "a.cmd", ".cmd")))

    # ---- veredito
    vt = Finding("vt", "Detectado por 20/67 antivírus", "", 80, "critical")
    de = Finding("defender", "Microsoft Defender detectou ameaça", "Trojan:Win32/Pomal!rfn", 90, "critical")
    sig = Finding("signature", "Sem assinatura digital", "", 10, "low")
    v = build_verdict([vt, de, sig, gap("O programa não executou normalmente no sandbox")], True)
    check("V1 só antivírus (+ sem assinatura) => texto de reputação", v.level == "danger" and "nenhum comportamento foi observado" in v.summary, v.summary)
    v = build_verdict([vt, Finding("sandbox", "Alterou o arquivo hosts", "", 40, "high")], True)
    check("V2 com comportamento observado => texto de comportamento", "sinais fortes de comportamento" in v.summary, v.summary)
    v = build_verdict([Finding("static", "Script desativa o Defender", "", 60, "critical")], False)
    check("V3 só estático crítico => texto de comportamento (não é só antivírus)", "sinais fortes" in v.summary)

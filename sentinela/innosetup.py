"""Instaladores Inno Setup: leitura do cabeçalho (só leitura, com tetos) e extração pelo componente innoextract.

O cabeçalho é lido aqui, sem ferramenta de terceiro, porque é ele que diz o que o instalador vai fazer: arquivos que grava,
comandos da seção [Run], chaves de registro, URLs e referências a dados externos ({src}). O CONTEÚDO dos arquivos só sai
pelo innoextract (componente assinado no manifesto). Nada do instalador é executado.

Formato (confirmado em instaladores reais 5.5.0, 6.1.0, 6.4.3, 6.6.1 e 6.7.0; nada é aceito sem os CRCs conferirem):
  * tabela de offsets nos recursos do carregador: assinatura INNO_TABLE_SIG e revisão. Revisão 1 = inteiros de 32 bits
    (tamanho total, offset/tamanho/CRC do setup.e32, offset do cabeçalho, offset dos dados, CRC da tabela); revisão 2
    (Inno 6.5+) = os mesmos campos com offsets de 64 bits;
  * no offset do cabeçalho: 64 bytes com "Inno Setup Setup Data (x.y.z)"; no 6.5+, CRC32 + 49 bytes de criptografia (o
    primeiro diz se há senha); em seguida, um bloco = CRC32 + tamanho (32 bits; 64 no 6.7) + flag de compressão, dividido
    em sub-blocos de até 4096 bytes, cada um com o próprio CRC32; conteúdo em LZMA1 (5 bytes de propriedades + fluxo cru).
"""
from __future__ import annotations

import fnmatch
import lzma
import re
import struct
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from . import components as comp
from .checks import INNO_TABLE_SIG, ExtractResult, analyze_text, human_size, run_extractor
from .scoring import Finding, gap

MAX_LOADER_SCAN = 8 << 20     # a tabela fica nos recursos do carregador, que é pequeno
MAX_HEADER_STORED = 16 << 20  # bloco do cabeçalho, comprimido
MAX_HEADER_BYTES = 8 << 20    # cabeçalho descomprimido (teto contra bomba)
MAX_STRINGS = 20000
MAX_LIST = 200
TESTED = ("5.5.", "6.1.", "6.4.", "6.6.", "6.7.")   # versões em que o formato foi conferido em instalador real
ENC_HEADER = 49               # TSetupEncryptionHeader (Inno 6.5+)

_ID = re.compile(rb"Inno Setup Setup Data \((\d+\.\d+\.\d+[a-z]?)\)( \(u\))?")
_URL = re.compile(r"(?i)\b(?:https?|ftp)://[^\s\"'<>{}|\\^`]{3,200}")
_CONST_PATH = re.compile(r"(?i)\{(app|tmp|src|sys|syswow64|win|pf|pf32|pf64|cf|commonappdata|localappdata|userappdata|"
                         r"userdocs|commonstartup|userstartup|group|commondesktop|userdesktop|autopf|autoappdata)\}\\[^\r\n\"|<>]{1,240}")
_REG_KEY = re.compile(r"(?i)^(software|system|hardware)\\[^\r\n]{2,240}$")
_SRC_REF = re.compile(r"(?i)\{src\}\\([^\\/:\"<>|\r\n]{1,120})")
_ACTIVE_EXT = (".exe", ".dll", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".reg", ".msi", ".scr", ".hta", ".lnk")


class InnoError(Exception):
    pass


@dataclass
class InnoHeader:
    version: str = ""
    unicode: bool = False
    tested: bool = False
    encrypted: bool = False      # conteúdo cifrado com senha (só o 6.5+ declara isso fora do bloco)
    strings: list[str] = field(default_factory=list)
    files: list[str] = field(default_factory=list)       # destinos ({app}\..., {tmp}\..., {sys}\...)
    registry: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    src_refs: list[str] = field(default_factory=list)    # nomes/padrões em {src}\ (dados ao lado do instalador)


def _lzma1(raw: bytes, limit: int) -> bytes:
    if len(raw) < 5:
        raise InnoError("bloco LZMA curto demais")
    p = raw[0]
    if p >= 9 * 5 * 5:
        raise InnoError("propriedades LZMA inválidas")
    lc, rem = p % 9, p // 9
    lp, pb = rem % 5, rem // 5
    dict_size = struct.unpack_from("<I", raw, 1)[0]
    if dict_size > 1 << 30:
        raise InnoError("dicionário LZMA fora do limite")
    d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[
        {"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": max(dict_size, 4096)}])
    try:
        out = d.decompress(raw[5:], max_length=limit + 1)  # max_length: a bomba para no teto, não depois
    except lzma.LZMAError as e:
        raise InnoError(f"LZMA inválido ({e})") from None
    if len(out) > limit:
        raise InnoError(f"cabeçalho descomprimido passa de {limit >> 20} MB")
    return out


def _read_block(f, off: int, file_size: int) -> bytes:
    """Bloco com CRC por sub-bloco. Qualquer CRC errado = arquivo corrompido ou formato que não é este: recusa."""
    f.seek(off)
    hdr = f.read(13)
    for fmt, n in (("<IB", 5), ("<QB", 9)):   # tamanho em 32 bits, ou 64 a partir do 6.7
        if len(hdr) >= 4 + n and zlib.crc32(hdr[4:4 + n]) == struct.unpack_from("<I", hdr)[0]:
            stored, compressed = struct.unpack_from(fmt, hdr, 4)
            start = off + 4 + n
            break
    else:
        raise InnoError("CRC do cabeçalho do bloco não confere")
    if stored > MAX_HEADER_STORED or start + stored > file_size or compressed > 1:
        raise InnoError("tamanho do bloco fora do limite")
    f.seek(start)
    body = f.read(stored)
    raw, pos = bytearray(), 0
    while pos < len(body):
        if pos + 4 > len(body):
            raise InnoError("sub-bloco truncado")
        crc = struct.unpack_from("<I", body, pos)[0]
        chunk = body[pos + 4:pos + 4 + min(4096, len(body) - pos - 4)]
        if zlib.crc32(chunk) & 0xFFFFFFFF != crc:
            raise InnoError("CRC de sub-bloco não confere")
        raw += chunk
        pos += 4 + len(chunk)
    if compressed:
        return _lzma1(bytes(raw), MAX_HEADER_BYTES)
    if len(raw) > MAX_HEADER_BYTES:
        raise InnoError("cabeçalho passa do limite")
    return bytes(raw)


def _strings(blob: bytes) -> list[str]:
    """Textos imprimíveis (UTF-16LE e ASCII/Latin-1), na ordem em que aparecem, sem repetição, com teto."""
    found: list[tuple[int, str]] = []

    def trimmed(start: int, raw: bytes, width: int) -> bytes:
        # Os campos são precedidos pelo tamanho (32 bits). Um byte de tamanho imprimível ("L\0\0\0") gruda no fim do texto
        # anterior; o prefixo do próprio texto diz onde ele termina de verdade. Só corta esse ÚNICO caractere: no script
        # compilado o prefixo conta caracteres, não bytes, e cortar por ele perderia metade do texto.
        if start >= 4 and struct.unpack_from("<I", blob, start - 4)[0] == len(raw) - width:
            return raw[:-width]
        return raw

    for m in re.finditer(rb"(?:[\x20-\x7e\xa0-\xff]\x00){4,}", blob):
        found.append((m.start(), trimmed(m.start(), m.group(), 2).decode("utf-16le", "replace")))
    for m in re.finditer(rb"[\x20-\x7e\xa0-\xff]{4,}", blob):
        found.append((m.start(), trimmed(m.start(), m.group(), 1).decode("latin-1")))
    found.sort()
    seen, out = set(), []
    for _, s in found:
        if s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= MAX_STRINGS:
                break
    return out


def read_header(path: Path) -> InnoHeader:
    """Lê e valida a tabela de offsets e o bloco do cabeçalho. Levanta InnoError se algo não confere."""
    size = path.stat().st_size
    with open(path, "rb") as f:
        head = f.read(MAX_LOADER_SCAN)
        t = head.find(INNO_TABLE_SIG)
        if t < 0 or t + 64 > len(head):
            raise InnoError("tabela de offsets do Inno Setup não encontrada")
        # (bytes cobertos pelo CRC, posição e formato do offset do cabeçalho) por revisão da tabela
        layout = {1: (40, 32, "<I"), 2: (60, 40, "<Q")}.get(struct.unpack_from("<I", head, t + 12)[0])
        if not layout:
            raise InnoError("revisão da tabela de offsets desconhecida")
        covered, pos, fmt = layout
        if zlib.crc32(head[t:t + covered]) != struct.unpack_from("<I", head, t + covered)[0]:
            raise InnoError("CRC da tabela de offsets não confere (arquivo alterado)")
        hdr_off = struct.unpack_from(fmt, head, t + pos)[0]
        if not 0 < hdr_off < size - 64:
            raise InnoError("offset do cabeçalho fora do arquivo")
        f.seek(hdr_off)
        ident = f.read(64)
        m = _ID.match(ident)
        if not m:
            raise InnoError("identificação do cabeçalho não reconhecida")
        h = InnoHeader(version=m.group(1).decode(), unicode=bool(m.group(2)) or int(m.group(1).split(b".")[0]) >= 6)
        h.tested = h.version.startswith(TESTED)
        off = hdr_off + 64
        enc = f.read(4 + ENC_HEADER)
        if len(enc) == 4 + ENC_HEADER and zlib.crc32(enc[4:]) == struct.unpack_from("<I", enc)[0]:
            h.encrypted = enc[4] != 0
            if enc[4] == 2:
                raise InnoError("cabeçalho cifrado com senha")
            off += len(enc)
        blob = _read_block(f, off, size)
    h.strings = _strings(blob)
    for s in h.strings:
        for u in _URL.findall(s):
            if u not in h.urls and len(h.urls) < MAX_LIST:
                h.urls.append(u)
        for mm in _CONST_PATH.finditer(s):
            p = mm.group(0)
            if p not in h.files and len(h.files) < MAX_LIST:
                h.files.append(p)
        if _REG_KEY.match(s) and s not in h.registry and len(h.registry) < MAX_LIST:
            h.registry.append(s)
        for mm in _SRC_REF.finditer(s):
            if mm.group(1) not in h.src_refs and len(h.src_refs) < MAX_LIST:
                h.src_refs.append(mm.group(1))
    return h


def command_text(h: InnoHeader) -> str:
    """Texto para as regras: cada linha junta um texto ao seguinte, porque o [Run] guarda programa e parâmetros em campos
    vizinhos ("{sys}\\bcdedit.exe" + "/set testsigning on"); chaves de registro viram "reg add <chave>" (o [Registry] grava)."""
    s = h.strings
    lines = [f"{a} {b}" for a, b in zip(s, s[1:])] or list(s)
    lines += [f"reg add {k}" for k in h.registry]
    return "\n".join(lines)


def external_data(installer: Path, h: InnoHeader) -> tuple[int, int]:
    """(n, bytes) de arquivos ao lado do instalador que o cabeçalho referencia por {src}\\ (ex.: data-*.bin)."""
    if not h.src_refs:
        return 0, 0
    n = total = 0
    try:
        for p in installer.parent.iterdir():
            if p == installer or not p.is_file():
                continue
            if any(fnmatch.fnmatch(p.name.lower(), pat.lower()) for pat in h.src_refs):
                n += 1
                total += p.stat().st_size
    except OSError:
        pass
    return n, total


def header_findings(path: Path, label: str) -> list[Finding]:
    """Achados do cabeçalho: regras de texto sobre os comandos, lista do que o instalador grava, dados externos."""
    name = f"{label} (cabeçalho do Inno Setup)"
    try:
        h = read_header(path)
    except (InnoError, OSError, struct.error) as e:
        return [gap(f"{label}: cabeçalho do Inno Setup não lido", f"{e}. O que o instalador faz não foi inspecionado.")]
    out = [Finding("archive", f"{label}: instalador Inno Setup {h.version}{' (Unicode)' if h.unicode else ''}",
                   ("" if h.tested else "Versão não testada no leitor de cabeçalho; os CRCs conferem, então o conteúdo lido é o "
                    "do arquivo, mas a lista pode estar incompleta. ") +
                   f"{len(h.files)} destino(s), {len(h.registry)} chave(s) de registro, {len(h.urls)} URL(s).", 0, "info")]
    rules = analyze_text(command_text(h), name, ".iss")
    for f in rules:   # número de linha de um texto remontado aqui não diz nada a quem lê
        f.detail = "Texto presente nas instruções do instalador; não dá para saber se a condição para executar é atendida."
    out += rules
    if h.encrypted:
        out.append(gap(f"{label}: conteúdo do instalador cifrado com senha", "Só o cabeçalho pôde ser lido.", cap="conteudo_cifrado"))
    active = [p for p in h.files if p.lower().endswith(_ACTIVE_EXT)]
    if active:
        out.append(Finding("archive", f"{label}: grava {len(active)} arquivo(s) executáveis/scripts",
                           "; ".join(active[:8])[:400], 0, "info"))
    if h.urls:
        out.append(Finding("archive", f"{label}: endereços de internet no cabeçalho", "; ".join(h.urls[:6])[:400], 0, "info"))
    n, total = external_data(path, h)
    if n:
        out.append(gap(f"{n} arquivo(s) ({human_size(total)}) em formato próprio do instalador não inspecionados",
                       "O instalador lê esses dados de fora dele ({src}). Só seriam vistos executando a instalação completa.", cap="dados_externos"))
    return out


# ---------------------------------------------------------------- extração (componente innoextract)

def extract(src: Path, dest: Path, cancelled=lambda: False) -> ExtractResult:
    r = ExtractResult(tool="innoextract")
    try:
        man = comp.load_bundled_manifest()
    except (comp.ComponentError, OSError, ValueError):
        r.missing_tool = "Lista de componentes inválida: innoextract não usado."
        return r
    spec = (man.get("components") or {}).get("innoextract")
    if not spec:
        r.missing_tool = "O componente innoextract ainda não faz parte desta versão do Sentinela."
        return r
    st = comp.detect("innoextract", spec, man)
    if st.state != comp.OK:
        r.missing_tool = f"Componente innoextract {st.detail.rstrip('.').lower()}. Instale pela aba Componentes."
        return r
    with comp.PinnedRun(st, spec) as run:
        exe = run.exe(spec["exes"]["extract"])
        failed, text = run_extractor([exe, "--extract", "--silent", "--no-extract-unknown", "--output-dir", str(dest), "--", str(src)], dest, cancelled, r)
    if failed:
        if any(k in text for k in ("not a supported inno setup", "could not determine setup data version", "unexpected setup data version")):
            r.missing_tool = "Versão do Inno Setup não suportada pelo innoextract."
        elif "password" in text or "encrypt" in text:
            r.encrypted = True
        else:
            r.error = "Falha ao extrair o instalador (corrompido ou formato não suportado)."
    return r

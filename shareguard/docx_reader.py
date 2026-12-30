"""极简 .docx 文本提取（纯标准库：zipfile + ElementTree，不依赖 python-docx）。

只读取 word/document.xml 中的段落与文本节点，保留换行与制表符，
不执行宏、不解压图片/嵌入对象，并对解压体积设上限以防 zip 炸弹。
"""
from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Union
from xml.etree import ElementTree as ET

MAX_XML_BYTES = 20 * 1024 * 1024  # document.xml 解压后上限 20MB
_W_NS = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"


def extract_docx_text(data: bytes) -> str:
    """从 .docx 字节流提取纯文本；格式不合法时抛 ValueError。"""
    if not data or not zipfile.is_zipfile(io.BytesIO(data)):
        raise ValueError("不是有效的 .docx 文件（应为 ZIP 容器）")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            try:
                info = z.getinfo("word/document.xml")
            except KeyError as exc:
                raise ValueError("缺少 word/document.xml，可能不是 Word 文档") from exc
            if info.file_size > MAX_XML_BYTES:
                raise ValueError("文档正文过大（解压后超过 20MB）")
            with z.open(info) as fh:
                xml_bytes = fh.read(MAX_XML_BYTES + 1)
        if len(xml_bytes) > MAX_XML_BYTES:
            raise ValueError("文档正文过大（解压后超过 20MB）")
        root = ET.fromstring(xml_bytes)
    except ValueError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ValueError(f"解析 .docx 失败：{type(exc).__name__}") from exc

    paragraphs = []
    for p in root.iter(_W_NS + "p"):
        parts = []
        for node in p.iter():
            tag = node.tag if isinstance(node.tag, str) else ""
            if tag == _W_NS + "t" and node.text:
                parts.append(node.text)
            elif tag == _W_NS + "tab":
                parts.append("\t")
            elif tag in (_W_NS + "br", _W_NS + "cr"):
                parts.append("\n")
        paragraphs.append("".join(parts))
    return "\n".join(paragraphs)


def load_any_text(path: Union[str, Path]) -> str:
    """按扩展名读取文本；.docx 走 ZIP 解析，其余按 UTF-8（坏字节替换）读取。"""
    p = Path(path)
    if p.suffix.lower() == ".docx":
        return extract_docx_text(p.read_bytes())
    return p.read_text(encoding="utf-8", errors="replace")

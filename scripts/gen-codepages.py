"""Rebuild the embedded double-byte tables with Python's standard codecs."""

from pathlib import Path


def generate(codec, leads, trails):
    table = bytearray()
    for lead in leads:
        for trail in trails:
            try:
                code = ord(bytes((lead, trail)).decode(codec))
            except UnicodeDecodeError:
                code = 0
            table.extend(code.to_bytes(2, "little"))
    return table


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1] / "internal/frontend"
    cp932 = generate(
        "cp932", (*range(0x81, 0xA0), *range(0xE0, 0xFD)), (*range(0x40, 0x7F), *range(0x80, 0xFD))
    )
    cp949 = generate("cp949", range(0x81, 0xFF), range(0x41, 0xFF))
    (root / "cp932.bin").write_bytes(cp932)
    (root / "cp949.bin").write_bytes(cp949)

"""Rebuild the embedded CP932 double-byte table with Python's standard codec."""

from pathlib import Path


def generate():
    table = bytearray()
    for lead in (*range(0x81, 0xA0), *range(0xE0, 0xFD)):
        for trail in (*range(0x40, 0x7F), *range(0x80, 0xFD)):
            try:
                code = ord(bytes((lead, trail)).decode("cp932"))
            except UnicodeDecodeError:
                code = 0
            table.extend(code.to_bytes(2, "little"))
    return table


if __name__ == "__main__":
    root = Path(__file__).resolve().parents[1]
    (root / "internal/frontend/cp932.bin").write_bytes(generate())

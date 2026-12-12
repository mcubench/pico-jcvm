#!/usr/bin/env python3
"""RV08: inspect restored Cipher array identities in a host flash image."""

from __future__ import annotations

import argparse
from pathlib import Path

HOST_FLASH_BYTES = 0x80000
# Host filesystem sectors; 0x60000 contains the uploaded CAP, not FS records.
FS_SECTORS = ((0x4000, 0x4000), (0x8000, 0x4000), (0xC000, 0x4000),
              (0x10000, 0x10000), (0x20000, 0x20000), (0x40000, 0x20000))
OBJECT_ALIAS = 0xFE
ARRAY_ALIAS = 0xFD
OBJECT = 0x04
TRANSIENT_BYTE_ARRAY = 0xC0
CLEAR_ON_RESET = 1
CRYPTO_PACKAGE = 0x11
# CipherLifecycleProbe retainedCipher, retainedRsaCipher, retainedSensitiveCipher.
CIPHER_STATIC_FIELDS = (2, 6, 10)
OPERATIONAL_FIELDS = {
    0: "key workspace",
    1: "IV",
    2: "saved IV",
    3: "CTR stream / RSA modulus / AEAD state",
    4: "RSA exponent / AEAD tag",
    5: "buffered input (including grown buffers)",
}


def crc8(first: int, rest: bytes) -> int:
    crc = 0
    for value in (first, *rest):
        crc ^= value
        for _ in range(8):
            crc = ((crc << 1) ^ (0xD5 if crc & 0x80 else 0)) & 0xFF
    return crc


def live_records(image: bytes) -> dict[bytes, bytes]:
    if len(image) != HOST_FLASH_BYTES:
        raise ValueError(f"host flash size {len(image)} != {HOST_FLASH_BYTES}")
    records: dict[bytes, bytes] = {}
    for sector_start, sector_size in FS_SECTORS:
        sector = image[sector_start:sector_start + sector_size]
        position = 0
        while position < len(sector):
            header = sector[position]
            if header == 0xFF:
                if any(value != 0xFF for value in sector[position:]):
                    raise ValueError(
                        f"non-erased bytes after sector terminator at "
                        f"0x{sector_start + position:x}")
                break
            if header == 0:
                position += 1
                continue
            start = position
            tag_code = (header >> 1) & 0x1F
            if tag_code in (0, 31):
                raise ValueError(f"invalid record header at 0x{sector_start + start:x}")
            position += 1
            length_size = 4 if header & 1 else 1
            if position + length_size > len(sector):
                raise ValueError(f"truncated record length at 0x{sector_start + start:x}")
            data_size = int.from_bytes(sector[position:position + length_size], "big")
            position += length_size
            if tag_code == 30:
                if position >= len(sector):
                    raise ValueError(f"truncated extended tag at 0x{sector_start + start:x}")
                tag_size = sector[position]
                position += 1
                if not 30 <= tag_size <= 128:
                    raise ValueError(f"invalid extended tag at 0x{sector_start + start:x}")
            else:
                tag_size = tag_code
            end = position + tag_size + data_size
            if end >= len(sector):
                raise ValueError(f"truncated record at 0x{sector_start + start:x}")
            tag = sector[position:position + tag_size]
            data = sector[position + tag_size:end]
            if sector[end] != crc8(header & 0x3F, sector[start + 1:end]):
                raise ValueError(f"record CRC mismatch at 0x{sector_start + start:x}")
            position = end + 1
            if header & 0xC0 != 0x40:  # not-yet-valid or superseded
                continue
            if tag in records:
                raise ValueError(f"duplicate live tag {tag.hex()} at 0x{sector_start + start:x}")
            records[tag] = data
    if not records:
        raise ValueError("no live filesystem records")
    return records


def resolve_alias(records: dict[bytes, bytes], tag: bytes, marker: int) -> bytes:
    for _ in range(32):
        data = records.get(tag)
        if data is None:
            raise ValueError(f"missing live tag {tag.hex()}")
        if not data:
            raise ValueError(f"empty record at tag {tag.hex()}")
        if data[0] != marker:
            return tag
        if len(data) < 2 or len(data) != 2 + data[1] or data[1] == 0:
            raise ValueError(f"malformed alias at tag {tag.hex()}")
        tag = data[2:]
    raise ValueError("alias depth exceeds 32")


def check_cipher(records: dict[bytes, bytes], static_tag: bytes) -> int:
    body_tag = resolve_alias(records, static_tag, OBJECT_ALIAS)
    body = records[body_tag]
    suffix = body_tag[len(static_tag):]
    if (not body_tag.startswith(static_tag) or len(suffix) != 6 or
            suffix[:2] not in (b"\xff\xfe", b"\xff\xfd")):
        raise ValueError(f"Cipher root {static_tag.hex()} lacks an identity body")
    if len(body) != 4 or body[0] != OBJECT or body[1] != CRYPTO_PACKAGE:
        raise ValueError(f"static tag {static_tag.hex()} is not a Cipher object")
    for field, name in OPERATIONAL_FIELDS.items():
        field_tag = body_tag + field.to_bytes(2, "big")
        array_tag = resolve_alias(records, field_tag, ARRAY_ALIAS)
        suffix = array_tag[len(field_tag):]
        if (not array_tag.startswith(field_tag) or len(suffix) != 6 or
                suffix[:2] != b"\xff\xff"):
            raise ValueError(f"{name} field {field_tag.hex()} lacks an array identity")
        array = records[array_tag]
        if len(array) != 4 or array[0] != TRANSIENT_BYTE_ARRAY:
            raise ValueError(
                f"{name} is an ordinary persistent payload or malformed transient "
                f"record at {array_tag.hex()} (type/length "
                f"{array[0] if array else 'empty'}/{len(array)})")
        if array[3] != CLEAR_ON_RESET:
            raise ValueError(f"{name} at {array_tag.hex()} is not CLEAR_ON_RESET")
        size = int.from_bytes(array[1:3], "big")
        print(f"TEST:PASS Cipher field={field} {name} "
              f"kind=transient_identity clear_on_reset=1 payload_bytes=0 size={size}")
    return len(OPERATIONAL_FIELDS)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("flash", type=Path)
    parser.add_argument("--package-id", type=int, default=56)
    args = parser.parse_args()
    if not 0 <= args.package_id <= 255:
        parser.error("--package-id must fit in one byte")
    try:
        records = live_records(args.flash.read_bytes())
        count = 0
        for field in CIPHER_STATIC_FIELDS:
            count += check_cipher(records, bytes((2, args.package_id, field)))
    except ValueError as error:
        raise SystemExit(f"TEST:FAIL restored Cipher tag inventory: {error}") from error
    print(f"TEST:PASS restored Cipher tag inventory "
          f"cipher_objects={len(CIPHER_STATIC_FIELDS)} operational_arrays={count} "
          f"persistent_operational_payloads=0 live_records={len(records)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

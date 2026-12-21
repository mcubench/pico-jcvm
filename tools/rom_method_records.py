"""INV-03 Phase 10: independent reader of the linked ROM method records.

Used by tools/rom-api-inventory.py --check and tools/test-rom-native-check-negative.
"""

from collections import Counter

# INV-03 Phase 10: read the method records of the linked ROM independently of
# the .jca sources. Each ROM filesystem record holds one package's CAP
# components; the Descriptor component gives every method's offset and
# bytecode count in the Method component (JCVM 3.0.5 section 6.14).
OPERAND_BYTES = {}
for opcodes, size in ((range(0x00, 0x10), 0), ((0x10, 0x12, 0x15, 0x16, 0x17), 1),
                      ((0x11, 0x13), 2), ((0x14,), 4), (range(0x18, 0x28), 0),
                      ((0x28, 0x29, 0x2A, 0x3F, 0x40, 0x72), 1), (range(0x2B, 0x3F), 0),
                      (range(0x41, 0x59), 0), ((0x59, 0x5A, 0x71), 2), (range(0x5B, 0x60), 0),
                      (range(0x60, 0x71), 1), (range(0x77, 0x7B), 0), (range(0x7B, 0x83), 2),
                      (range(0x83, 0x8B), 1), ((0x8B, 0x8C, 0x8D, 0x8F, 0x91), 2), ((0x8E,), 4),
                      ((0x90,), 1), ((0x92, 0x93), 0), ((0x94, 0x95, 0x96, 0x97), 3),
                      (range(0x98, 0xAD), 2), (range(0xAD, 0xB1), 1), (range(0xB1, 0xB5), 2),
                      (range(0xB5, 0xB9), 1)):
    for opcode in opcodes:
        OPERAND_BYTES[opcode] = size
LOAD_WITH_INDEX = {0x15, 0x16, 0x17}
LOAD_IMPLICIT = set(range(0x18, 0x24))
RETURNS = {0x77, 0x78, 0x79, 0x7A}
IMPDEP = {0xFE, 0xFF}


def instruction_opcodes(code):
    """Decode a Java body; raise ValueError on an unknown or truncated instruction."""
    position = 0
    while position < len(code):
        opcode = code[position]
        signed = lambda start, width: int.from_bytes(
            code[position + start:position + start + width], "big", signed=True)
        if opcode == 0x73:  # stableswitch
            size = 7 + 2 * (signed(5, 2) - signed(3, 2) + 1)
        elif opcode == 0x74:  # itableswitch
            size = 11 + 2 * (signed(7, 4) - signed(3, 4) + 1)
        elif opcode in (0x75, 0x76):  # slookupswitch, ilookupswitch
            size = 5 + (4 if opcode == 0x75 else 6) * signed(3, 2)
        elif opcode in OPERAND_BYTES:
            size = 1 + OPERAND_BYTES[opcode]
        else:
            raise ValueError(f"unknown opcode 0x{opcode:02x}")
        if size < 1 or position + size > len(code):
            raise ValueError(f"truncated opcode 0x{opcode:02x}")
        yield opcode
        position += size


def stub_native_index(code, nargs, max_stack, max_locals):
    """The native index if code is exactly a generated trampoline, else None:
    loads of every argument slot in order, SSPUSH index, IMPDEP1 and one
    return, with max_stack nargs + 1 and max_locals nargs."""
    position = slot = 0
    while position < len(code) and code[position] in LOAD_IMPLICIT | LOAD_WITH_INDEX:
        opcode = code[position]
        if opcode in LOAD_WITH_INDEX:
            index, kind = code[position + 1] if position + 1 < len(code) else -1, opcode - 0x15
            position += 2
        else:
            index, kind = (opcode - 0x18) % 4, (opcode - 0x18) // 4
            position += 1
        if index != slot:
            return None
        slot += 2 if kind == 2 else 1  # iload takes two slots
    tail = code[position:]
    if (len(tail) != 5 or tail[0] != 0x11 or tail[3] != 0xFE or tail[4] not in RETURNS
            or slot != nargs or max_stack != nargs + 1 or max_locals != nargs):
        return None
    return int.from_bytes(tail[1:3], "big")


def rom_records(rom):
    position = 0
    while rom[position]:
        header = rom[position]
        position += 1
        tag_length = (header >> 1) & 0x1F
        if header & 1:
            length = int.from_bytes(rom[position:position + 4], "big")
            position += 4
        else:
            length = rom[position]
            position += 1
        tag = rom[position:position + tag_length]
        position += tag_length
        yield tag, rom[position:position + length]
        position += length + 1  # CRC-8


def rom_method_check(rom):
    """Classify every ROM method from its bytes. Returns counts and errors."""
    stubs, errors = Counter(), []
    counts = Counter()
    for tag, cap in rom_records(rom):
        if tag[:1] != b"\x01":
            continue
        package = tag[1:].hex()
        parts, position = {}, 0
        while position < len(cap):
            size = int.from_bytes(cap[position + 1:position + 3], "big")
            parts[cap[position]] = cap[position + 3:position + 3 + size]
            position += 3 + size
        method, descriptor, pool = parts.get(7), parts.get(11), parts.get(5)
        if method is None or descriptor is None or pool is None:
            errors.append(f"package {package}: missing Method, Descriptor or ConstantPool")
            continue
        cursor = 1
        type_offsets = []
        for _ in range(descriptor[0]):
            record = descriptor[cursor:cursor + 9]
            if len(record) < 9:
                errors.append(f"package {package}: descriptor class record overruns")
                break
            this_ref = record[2:4]
            interfaces = record[4]
            fields = int.from_bytes(record[5:7], "big")
            methods = int.from_bytes(record[7:9], "big")
            cursor += 9
            for index in range(interfaces):
                if descriptor[cursor + 2 * index:cursor + 2 * index + 2] == this_ref:
                    errors.append(f"package {package} class {record[0]}: lists itself as an interface")
            cursor += 2 * interfaces + 7 * fields
            for _ in range(methods):
                entry = descriptor[cursor:cursor + 12]
                cursor += 12
                if len(entry) < 12:
                    errors.append(f"package {package}: descriptor method record overruns")
                    break
                label = f"package {package} class {record[0]} method {entry[0]}"
                type_offsets.append((label, int.from_bytes(entry[4:6], "big")))
                flags = entry[1]
                offset = int.from_bytes(entry[2:4], "big")
                bytecodes = int.from_bytes(entry[6:8], "big")
                if record[1] & 0x40:  # interface: abstract, no method_info
                    if not flags & 0x40 or offset or bytecodes:
                        errors.append(label + ": interface method is not abstract")
                    counts["abstract"] += 1
                    continue
                if offset >= len(method):
                    errors.append(label + ": method offset outside the Method component")
                    continue
                header = method[offset]
                header_size = 4 if header & 0x80 else 2
                code = method[offset + header_size:offset + header_size + bytecodes]
                if flags & 0x40:
                    if not header & 0x40 or bytecodes:
                        errors.append(label + ": abstract method has a body")
                    counts["abstract"] += 1
                    continue
                if header & 0x40 or len(code) != bytecodes:
                    errors.append(label + ": concrete method header or body is malformed")
                    continue
                if header & 0x80:
                    max_stack, nargs, max_locals = method[offset + 1:offset + 4]
                else:
                    max_stack = header & 0x0F
                    nargs, max_locals = method[offset + 1] >> 4, method[offset + 1] & 0x0F
                native_index = stub_native_index(code, nargs, max_stack, max_locals)
                if native_index is not None:
                    stubs[native_index] += 1
                    counts["native"] += 1
                    continue
                try:
                    opcodes = set(instruction_opcodes(code))
                except ValueError as error:
                    counts["unexpected"] += 1
                    errors.append(f"{label}: {error}")
                    continue
                if opcodes & IMPDEP:
                    counts["unexpected"] += 1
                    errors.append(label + ": IMPDEP outside the native trampoline form")
                    continue
                counts["java"] += 1
        # The class records must end exactly where the type descriptor starts:
        # its constant pool count equals the ConstantPool component's.
        if descriptor[cursor:cursor + 2] != pool[:2]:
            errors.append(f"package {package}: descriptor class records do not end at the type descriptor")
            continue
        # Type offsets count from the start of type_descriptor_info
        # (constant_pool_count included) and must name a type descriptor.
        types = descriptor[cursor:]
        pool_count = int.from_bytes(types[:2], "big")
        position, starts = 2 + 2 * pool_count, set()
        while position < len(types):
            starts.add(position)
            position += 1 + (types[position] + 1) // 2
        if position != len(types):
            errors.append(f"package {package}: type descriptors overrun the Descriptor")
        pool_offsets = [int.from_bytes(types[2 + 2 * i:4 + 2 * i], "big") for i in range(pool_count)]
        for label, offset in type_offsets + [(f"package {package} constant pool type", o)
                                             for o in pool_offsets if o != 0xFFFF]:
            if offset not in starts:
                errors.append(f"{label}: type offset {offset} is not a type descriptor")
    return counts, stubs, errors

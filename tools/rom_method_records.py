"""INV-03 Phase 10: independent reader of the linked ROM method records.

Used by tools/rom-api-inventory.py --check and tools/test-rom-native-check-negative.
"""

import re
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


ONESHOT_RECEIVER_CHECK = re.compile(
    r"runtime_RuntimeBridge_oneShotDelegate\(stack\.get_Pushed_Reference\(\d+\)\);")


def native_table(dispatch_header, rom_metadata_header):
    """Native index -> (ROM package index, Java signature,
    "Class.method(descriptor)") from the generated jni.hpp dispatch table and
    javacard-rom-metadata.h.

    The identity comes from the one native function the case calls; the
    case comment must name the same method (review INV03-REVIEW-20261221
    D6). The only other call allowed is a OneShot case's receiver check.
    Raises ValueError when a case calls anything else."""
    package_indices = {}
    for line in rom_metadata_header.splitlines():
        if line.startswith("#define ROM_PACKAGE_INDEX_"):
            name, value = line.split()[1:3]
            package_indices[name[len("ROM_PACKAGE_INDEX_"):]] = int(value, 16)
    lines = dispatch_header.splitlines()
    labels, natives, current, problems, cases = {}, {}, None, [], []
    for number, line in enumerate(lines):
        words = line.split()
        if line.startswith("#define ") and len(words) == 3 and words[2].startswith("0x"):
            labels[words[1]] = int(words[2], 16)
        elif words[:1] == ["case"] and words[1].rstrip(":") in labels:
            current = labels[words[1].rstrip(":")]
        elif "Calling the method " in line and current is not None:
            name, descriptor = words[-1].split("(", 1)
            package, class_name, method = name.rsplit(".", 2)[0], *name.rsplit(".", 2)[1:]
            prefix = "runtime" if package == "pico/jcvm/runtime" else package.replace("/", "_")
            expected = f"{prefix}_{class_name}_{'init' if method == '<init>' else method}"
            calls = []
            for body in lines[number + 1:]:
                if "break;" in body or body.lstrip().startswith("case "):
                    break
                # A OneShot case checks its open receiver before converting
                # array arguments (DR-14-NATIVE-PRECEDENCE); the check is not
                # the method's native.
                if "$OneShot." in name and ONESHOT_RECEIVER_CHECK.fullmatch(body.strip()):
                    continue
                calls += re.findall(r"\b([A-Za-z_][A-Za-z0-9_$]*)\(", body.split("//")[0])
            cases.append((current, name, prefix, expected, calls))
            natives[current] = (package_indices[package.replace("/", "_").upper()],
                                "(" + descriptor,
                                f"{class_name}.{method}({descriptor}")
            current = None
    # A native call starts with a package prefix; stack helpers do not.
    prefixes = tuple(prefix + "_" for _, _, prefix, _, _ in cases)
    for current, name, _, expected, calls in cases:
        called = [call for call in calls if call.startswith(prefixes)]
        if called != [expected]:
            problems.append(f"native {current} ({name}) calls {called}, not {expected}")
    if problems:
        raise ValueError("; ".join(problems))
    return natives


def jca_method_names(jca_texts, rom_metadata_header):
    """Method names from the converter's .jca files, keyed by (ROM package
    index, class position, static token space, constructor, method token).

    The class position is the declaration's place in the .jca, which the
    Descriptor's class records follow; the "classes" entry, keyed by
    (package, position), holds each class token (0xFF when the class has
    none) so the caller can check that order. A private method has no token
    (None). Constructors share the static token space."""
    package_indices = {}
    for line in rom_metadata_header.splitlines():
        if line.startswith("#define ROM_PACKAGE_INDEX_"):
            name, value = line.split()[1:3]
            package_indices[name[len("ROM_PACKAGE_INDEX_"):]] = int(value, 16)
    names, classes = {}, {}
    for text in jca_texts:
        package = class_name = None
        position = -1
        for line in text.splitlines():
            words = line.split("//")[0].split()
            if words[:1] == [".package"]:
                package = package_indices.get(words[1].replace("/", "_").upper())
            elif words[:1] in ([".class"], [".interface"]) and not line.startswith("\t\t"):
                # top-level declaration; a class's implemented-interface
                # table nests ".interface X {" one level deeper
                stop = [i for i, word in enumerate(words) if word in ("extends", "{")]
                head = words[1:stop[0] if stop else len(words)]
                token = int(head[-1]) if head[-1].isdigit() else 0xFF
                class_name = head[-2] if token != 0xFF else head[-1]
                position += 1
                classes[(package, position)] = token
            elif words[:1] == [".method"] and package is not None and class_name:
                body = [word for word in words[1:] if word != "{"]
                token = int(body[-1]) if body[-1].isdigit() else None
                method = (body[-2] if token is not None else body[-1]).split("(", 1)[0]
                init = method == "<init>"
                key = (package, position, "static" in body or init, init, token)
                signature = (body[-2] if token is not None else body[-1]).replace("/", ".")
                names.setdefault(key, set()).add(f"{class_name}.{signature}")
    names["classes"] = classes
    return names


TYPE_NIBBLES = {"V": 1, "Z": 2, "B": 3, "S": 4, "I": 5}
ARRAY_NIBBLES = {"Z": 0xA, "B": 0xB, "S": 0xC, "I": 0xD}


def signature_kinds(signature):
    """Type-descriptor kinds of a Java signature such as (Ljava.lang.Object;S)S,
    class references left out."""
    kinds, position, text = [], 0, signature.replace("(", "").replace(")", "")
    while position < len(text):
        array = text[position] == "["
        position += array
        char = text[position]
        if char == "L":
            position = text.index(";", position) + 1
            kinds.append(0xE if array else 6)
        else:
            position += 1
            kinds.append(ARRAY_NIBBLES[char] if array else TYPE_NIBBLES[char])
    # the return type is written last in both forms
    return kinds


def type_kinds(types, offset):
    """Kinds of the type descriptor at offset, and its internal class refs."""
    count = types[offset]
    nibbles = []
    for byte in types[offset + 1:offset + 1 + (count + 1) // 2]:
        nibbles += [byte >> 4, byte & 0x0F]
    nibbles = nibbles[:count]
    kinds, refs, position = [], [], 0
    while position < len(nibbles):
        kind = nibbles[position]
        kinds.append(kind)
        position += 1
        if kind in (6, 0xE):
            ref = nibbles[position:position + 4]
            value = (ref[0] << 12) | (ref[1] << 8) | (ref[2] << 4) | ref[3]
            if not ref[0] & 0x8:
                refs.append(value)
            position += 4
    return kinds, refs


def rom_method_check(rom, natives=None, method_names=None):
    """Classify every ROM method from its bytes. Returns counts and errors.

    natives, when given, maps each native index to (package index, signature)
    from the generated dispatch table; each trampoline must then belong to a
    method of that package with the same parameter and return types.
    method_names, when given (jca_method_names), must name exactly that
    native's method for the trampoline's class and method tokens."""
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
        classes = parts.get(6, b"")
        cursor = 1
        type_offsets = []
        class_records = {}  # this_class_ref -> is interface
        interface_refs = []
        spans = []
        stub_types = []
        for class_position in range(descriptor[0]):
            record = descriptor[cursor:cursor + 9]
            if len(record) < 9:
                errors.append(f"package {package}: descriptor class record overruns")
                break
            this_ref = record[2:4]
            if not record[2] & 0x80:
                class_records[int.from_bytes(this_ref, "big")] = bool(record[1] & 0x40)
            interfaces = record[4]
            fields = int.from_bytes(record[5:7], "big")
            methods = int.from_bytes(record[7:9], "big")
            cursor += 9
            for index in range(interfaces):
                ref = descriptor[cursor + 2 * index:cursor + 2 * index + 2]
                if ref == this_ref:
                    errors.append(f"package {package} class {record[0]}: lists itself as an interface")
                if not ref[0] & 0x80:
                    interface_refs.append((f"package {package} class {record[0]}", int.from_bytes(ref, "big")))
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
                spans.append((offset, header_size + bytecodes, label))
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
                    stub_types.append((label, native_index, int.from_bytes(entry[4:6], "big"), code[-1],
                                       (class_position, record[0], bool(entry[1] & 0x88), bool(entry[1] & 0x80), entry[0])))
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
        package_index = tag[1]
        # (b) every internal class record is a Class-component record of the
        # same kind (interface flag), and (d) internal interface references
        # name interface records.
        for ref, is_interface in class_records.items():
            if ref >= len(classes) or bool(classes[ref] & 0x80) != is_interface:
                errors.append(f"package {package}: class record {ref} disagrees with the Class component")
        for label, ref in interface_refs:
            if class_records.get(ref) is not True:
                errors.append(f"{label}: interface reference {ref} is not an interface record")
        # (f) internal class references in type descriptors name class records.
        for start in sorted(starts):
            for ref in type_kinds(types, start)[1]:
                if ref not in class_records:
                    errors.append(f"package {package}: type descriptor at {start} references class offset {ref}")
        # (a) the described method_info records tile the Method component.
        position = 1 + 8 * method[0]
        for offset, size, label in sorted(spans):
            if offset != position:
                errors.append(f"{label}: Method component bytes {position}..{offset} are not a described method")
            position = max(position, offset + size)
        if position != len(method):
            errors.append(f"package {package}: Method component tail {position}..{len(method)} is not described")
        # (e) each trampoline belongs to a native of this package with the
        # same parameter and return types.
        for label, index, type_offset, return_opcode, tokens in stub_types:
            if type_offset in starts:
                declared = type_kinds(types, type_offset)[0][-1]
                expected = (0x7A if declared == 1 else 0x78 if declared in (2, 3, 4)
                            else 0x79 if declared == 5 else 0x77)
                if return_opcode != expected:
                    errors.append(f"{label}: trampoline return 0x{return_opcode:02x} "
                                  f"does not match the declared return type")
            if natives is None:
                continue
            native = natives.get(index)
            if native is None:
                continue  # reported as out of range by the caller
            native_package, signature, native_name = native
            if method_names is not None:
                position, class_token, static, init, method_token = tokens
                if method_names["classes"].get((package_index, position)) != class_token:
                    errors.append(f"{label}: class record {position} has token {class_token}, "
                                  f"not the .jca's")
                candidates = method_names.get(
                    (package_index, position, static, init,
                     None if method_token == 0xFF else method_token), set())
                if native_name not in candidates:
                    errors.append(f"{label}: trampoline {index} calls {native_name}, "
                                  f"not {'/'.join(sorted(candidates)) or 'a method with these tokens'}")
                elif len(candidates) > 1:
                    # Tokens must name one method, or a swap between the
                    # candidates would go unnoticed.
                    errors.append(f"{label}: tokens name several methods "
                                  f"{'/'.join(sorted(candidates))}")
            if native_package != package_index:
                errors.append(f"{label}: trampoline {index} belongs to package {native_package}")
            elif type_offset in starts and type_kinds(types, type_offset)[0] != signature_kinds(signature):
                errors.append(f"{label}: trampoline {index} signature {signature} differs from the method")
    return counts, stubs, errors

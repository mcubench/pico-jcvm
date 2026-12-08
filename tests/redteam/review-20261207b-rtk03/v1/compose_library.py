#!/usr/bin/env python3
"""Combine converter components; relocate export offsets by exact emitted-byte matches."""
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

BASE = (Path(__file__).resolve().parents[4] / 'build/review-20261207b-rtk03/v1')
applet_cap = BASE / 'cap/appletlib/rtklib/javacard/rtklib.cap'
pure_cap = BASE / 'cap/purelib/rtklib/javacard/rtklib.cap'
output = BASE / 'cap/lib/rtklib/javacard/rtklib.cap'
output.parent.mkdir(parents=True, exist_ok=True)

def u16(data, offset):
    return int.from_bytes(data[offset:offset + 2], 'big')

def cp_masked(data):
    masked = bytearray(data)
    index = 0
    while index < len(masked):
        if masked[index] in (0x8b, 0x8c, 0x8d, 0x8f) and index + 2 < len(masked):
            masked[index + 1] = 0
            masked[index + 2] = 0
            index += 3
        else:
            index += 1
    return bytes(masked)

def unique_masked_offset(haystack, needle):
    masked_needle = cp_masked(needle)
    matches = [offset for offset in range(len(haystack) - len(needle) + 1)
               if cp_masked(haystack[offset:offset + len(needle)]) == masked_needle]
    assert len(matches) == 1, (needle.hex(), matches)
    return matches[0]

def read_members(archive):
    return {name: archive.read(name) for name in archive.namelist()}

def member(members, suffix):
    name = next(n for n in members if n.endswith('/' + suffix))
    return name, members[name]

def unique_offset(haystack, needle):
    matches = []
    start = 0
    while True:
        found = haystack.find(needle, start)
        if found < 0:
            break
        matches.append(found)
        start = found + 1
    assert len(matches) == 1, (needle.hex(), matches)
    return matches[0]

with ZipFile(applet_cap) as source:
    members = read_members(source)
with ZipFile(pure_cap) as pure_archive:
    pure = read_members(pure_archive)
export_name, pure_export = member(pure, 'Export.cap')
_, pure_class = member(pure, 'Class.cap')
_, full_class = member(members, 'Class.cap')
_, pure_method = member(pure, 'Method.cap')
_, full_method = member(members, 'Method.cap')
pure_methods = pure_method[3:]
full_methods = full_method[3:]
class_count = pure_export[3]
cursor = 4
relocated = bytearray(pure_export[:4])
for class_index in range(class_count):
    pure_class_offset = u16(pure_export, cursor)
    static_field_count = pure_export[cursor + 2]
    static_method_count = pure_export[cursor + 3]
    entry_size = 4 + 2 * (static_field_count + static_method_count)
    entry = pure_export[cursor:cursor + entry_size]
    next_class_offset = (u16(pure_export, cursor + entry_size)
                         if class_index + 1 < class_count else len(pure_class) - 3)
    class_bytes = pure_class[3 + pure_class_offset:3 + next_class_offset]
    full_class_offset = unique_offset(full_class[3:], class_bytes)
    relocated.extend(full_class_offset.to_bytes(2, 'big'))
    relocated.extend(entry[2:4])
    for index in range(static_field_count + static_method_count):
        pure_offset = u16(entry, 4 + index * 2)
        next_offsets = [u16(entry, 4 + j * 2)
                        for j in range(static_field_count + static_method_count)
                        if u16(entry, 4 + j * 2) > pure_offset]
        end = min(next_offsets) if next_offsets else len(pure_methods)
        needle = pure_methods[pure_offset:min(end, pure_offset + 24)]
        full_offset = (pure_offset if full_methods[pure_offset:pure_offset + len(needle)] == needle
                       else unique_masked_offset(full_methods, needle))
        relocated.extend(full_offset.to_bytes(2, 'big'))
        print(f'RELOCATE class={class_index} member={index} pure_method={pure_offset:04X} full_method={full_offset:04X}', flush=True)
    print(f'RELOCATE class={class_index} pure_class={pure_class_offset:04X} full_class={full_class_offset:04X}', flush=True)
    cursor += entry_size
assert cursor == len(pure_export)
assert len(relocated) == len(pure_export)
# Full Descriptor token 0 is ArrayFactory and token 1 is LibraryApplet. T is
# token 2 and is not imported by any dependent, so omit it from this Export.
class0_size = 4 + 2 * (pure_export[6] + pure_export[7])
compact = bytearray(pure_export[:4])
compact.extend(relocated[4:4 + class0_size])
library_install_pattern = bytes.fromhex('02308F00153D8C00163B7A')
library_install_offset = unique_offset(full_methods, library_install_pattern)
library_class_offset = 0x000A
compact.extend(library_class_offset.to_bytes(2, 'big'))
compact.extend(b'\x00\x01')
compact.extend(library_install_offset.to_bytes(2, 'big'))
exported = bytearray(compact)
exported[1:3] = (len(exported) - 3).to_bytes(2, 'big')
exported = bytes(exported)
print(f'EXPORT_LAYOUT class0=ArrayFactory class1=LibraryApplet class1_offset={library_class_offset:04X} install_offset={library_install_offset:04X} T_external_export=omitted', flush=True)
directory_name, raw_directory = member(members, 'Directory.cap')
directory = bytearray(raw_directory)
assert directory[0] == 2 and u16(directory, 1) == len(directory) - 3
export_size_offset = 3 + 9 * 2
old_declared = u16(directory, export_size_offset)
assert old_declared == 0  # Applet-only conversion omitted Export.cap.
new_declared = len(exported) - 3
assert u16(exported, 1) == new_declared
print(f'COMPOSE applet_cap_sha256={sha256(applet_cap.read_bytes()).hexdigest()} pure_cap_sha256={sha256(pure_cap.read_bytes()).hexdigest()} export_old_payload={old_declared} export_new_payload={new_declared}', flush=True)
members[export_name] = exported
directory[export_size_offset:export_size_offset + 2] = new_declared.to_bytes(2, 'big')
members[directory_name] = bytes(directory)
for suffix in ('ConstantPool.cap', 'Method.cap', 'Class.cap', 'StaticField.cap'):
    name, data = member(members, suffix)
    if suffix == 'Method.cap':
        assert data == full_method
    if suffix == 'Class.cap':
        assert data == full_class
with ZipFile(output, 'w', ZIP_DEFLATED) as result:
    for name, data in members.items():
        result.writestr(name, data)
with ZipFile(output) as check:
    checked = read_members(check)
assert checked[export_name] == exported
assert u16(checked[directory_name], export_size_offset) == new_declared
print(f'COMPOSE output={output} sha256={sha256(output.read_bytes()).hexdigest()} cp_method_class_static_unchanged=true export_offsets_relocated_by_exact_match=true directory_export_size={new_declared}', flush=True)

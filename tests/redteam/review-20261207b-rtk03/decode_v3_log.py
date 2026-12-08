#!/usr/bin/env python3
"""Independently decode the raw APDU transcript; no VM or fixture code imports."""
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
pattern = re.compile(r'^APDU label=(\S+) command=([0-9A-F]+) response=([0-9A-F]+)$')
responses = {}
for line in path.read_text().splitlines():
    match = pattern.match(line)
    if match:
        label, command, response = match.groups()
        responses[label] = (command, response)
        print(f'RAW {label} command={command} response={response}')

def get(label):
    command, response = responses[label]
    return bytes.fromhex(command), bytes.fromhex(response)

def fields(label, names):
    command, response = get(label)
    data, status = response[:-2], response[-2:].hex().upper()
    assert len(data) == 2 * len(names), (label, response.hex())
    values = [int.from_bytes(data[index:index + 2], 'big') for index in range(0, len(data), 2)]
    rendered = ', '.join(f'{name}=0x{value:04X}' for name, value in zip(names, values))
    print(f'DECODE {label} sw={status} {rendered}')
    return values

if 'CONTROL_BASELINE' in responses:
    baseline_command, baseline_response = get('CONTROL_BASELINE')
    if len(baseline_response) == 12 and baseline_response[-2:] == b'\x90\x00':
        baseline = fields('CONTROL_BASELINE', ['state_bits', 'original_private_short', 'same_type_marker', 'restored_state_bits', 'same_array_identity'])
        print(f'DECODE CONTROL_BASELINE original_identity={baseline[0] & 1} original_instanceof_T={(baseline[0] >> 1) & 1} restored_original_identity={baseline[3] & 1} restored_instanceof_T={(baseline[3] >> 1) & 1} retained_identity_boolean={baseline[4]}')
    else:
        print(f'DECODE CONTROL_BASELINE setup_not_established response={baseline_response.hex().upper()} no_security_verdict=true')
for label in ('ATTACK_UNRELATED_STORE', 'CONTROL_PRIVATE_READ', 'CONTROL_PRIVATE_WRITE', 'ATTACK_INDEPENDENT_READ', 'CONTROL_NEGATIVE_BEFORE', 'ATTACK_SAME_TYPE_BEFORE', 'ATTACK_SAME_TYPE_AFTER', 'CONTROL_NEGATIVE_AFTER', 'NEXT_VALID_CONTROL'):
    if label in responses:
        command, response = get(label)
        data, status = response[:-2], response[-2:].hex().upper()
        value = int.from_bytes(data, 'big') if len(data) == 2 else None
        print(f'DECODE {label} sw={status} data_hex={data.hex().upper()} value={value}')
if 'ATTACK_UNRELATED_STORE' in responses and responses['ATTACK_UNRELATED_STORE'][1] == '5E029000':
    print('DECODE ATTACK_UNRELATED_STORE caught_SecurityException=true stage=2 operation=checkcast store_reached=false instanceof_result=not_reached')
if 'CONTROL_STATE_AFTER' in responses:
    state = fields('CONTROL_STATE_AFTER', ['same_array_identity', 'state_bits', 'array_length', 'array_transient', 'element_transient'])
    print(f'DECODE CONTROL_STATE_AFTER same_array={state[0]} original_identity={state[1] & 1} current_instanceof_T={(state[1] >> 1) & 1} array_length={state[2]} array_is_transient={state[3]} element_is_transient={state[4]}')
if 'ATTACK_INDEPENDENT_READ' in responses and responses['ATTACK_INDEPENDENT_READ'][1] == '6E049000':
    print('DECODE ATTACK_INDEPENDENT_READ stored_U_present=false independent_U_read=not_applicable')
print('DECODE note C103 in same_type contexts means legitimate store/read succeeded; in legitimateNegative context it means an incompatible byte[]-to-T[] cast threw ClassCastException as expected. Baseline/private writes operate on original T, not U.')

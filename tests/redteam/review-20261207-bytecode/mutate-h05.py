#!/usr/bin/env python3
import re
import sys
from pathlib import Path

base = Path(sys.argv[1])

def replace_method(text, signature, body):
    pattern = re.compile(
        r"(?P<header>\.method[^\n]*" + re.escape(signature) + r"[^\n]*\{)(?P<body>.*?)(?P<close>^\s*\})",
        re.MULTILINE | re.DOTALL)
    updated, count = pattern.subn(lambda m: m.group("header") + body + m.group("close"), text)
    if count != 1:
        raise SystemExit(f"expected one {signature} method, found {count}")
    return updated

service = (base / "jca/service.jca").read_text()
short_ref = replace_method(service, "shortResult()S", "\n\t\t\t.stack 1;\n\t\t\t.locals 0;\n\n\t\t\t\tL0:\tgetfield_a_this 0;\n\t\t\t\t\tareturn;\n")
ref_short = replace_method(service, "referenceResult()[B", "\n\t\t\t.stack 1;\n\t\t\t.locals 0;\n\n\t\t\t\tL0:\tsspush 4660;\n\t\t\t\t\tsreturn;\n")
(base / "jca/service-short-ref.jca").write_text(short_ref)
reference_body = re.search(r"\.method public referenceResult\(\)\[B[^\n]*\{(?P<body>.*?)^\s*\}", service, re.MULTILINE | re.DOTALL)
if reference_body is None:
    raise SystemExit("missing global reference return body")
short_global = replace_method(service, "shortResult()S", reference_body.group("body"))
(base / "jca/service-short-global.jca").write_text(short_global)
(base / "jca/service-ref-short.jca").write_text(ref_short)

client = (base / "jca/client.jca").read_text()
def method_body(text, signature):
    pattern = re.compile(r"\.method[^\n]*" + re.escape(signature) + r"[^\n]*\{(?P<body>.*?)^\s*\}", re.MULTILINE | re.DOTALL)
    match = pattern.search(text)
    if not match:
        raise SystemExit(f"missing body {signature}")
    return match.group("body")

direct = method_body(client, "directReference(Lcontract/Probe;)S").replace(
    "invokeinterface 1 5 1;", "invokeinterface 1 5 0;")
native = method_body(client, "nativeReference(Lcontract/Probe;)S").replace(
    "invokeinterface 1 5 1;", "invokeinterface 1 5 0;")
client = replace_method(client, "directShortMismatch(Lcontract/Probe;)S", direct)
client = replace_method(client, "nativeShortMismatch(Lcontract/Probe;)S", native)
(base / "jca/client-exploit.jca").write_text(client)
print("H05_MUTATION:PASS short_declared_actual=server_secret_reference reference_declared_actual=0x1234_short typed_consumers=directRead,nativeRead")

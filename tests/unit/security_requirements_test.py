#!/usr/bin/env python3
"""Self-check for tools/security-requirements: the gate rejects bad entries."""
import importlib.machinery
import importlib.util
from pathlib import Path

path = Path(__file__).resolve().parents[2] / "tools/security-requirements"
loader = importlib.machinery.SourceFileLoader("secreq", str(path))
spec = importlib.util.spec_from_loader("secreq", loader)
m = importlib.util.module_from_spec(spec)
loader.exec_module(m)

ok = {"id": "X-01", "applicability": "applicable", "rationale": "", "status": "not-assessed",
      "evidence": []}
assert m.errors([ok], ["X-01"]) == []
assert m.errors([{**ok, "status": "pass"}], None)                  # pass without evidence
assert m.errors([{**ok, "status": "partial"}], None)               # partial without evidence
assert not m.errors([{**ok, "status": "pass", "evidence": ["t"]}], None)
assert m.errors([{**ok, "applicability": "residual-risk"}], None)  # no rationale
assert m.errors([{**ok, "applicability": "not-applicable", "rationale": "r",
                  "status": "pass", "evidence": ["t"]}], None)
assert m.errors([{**ok, "status": "done"}], None)                  # bad enum
assert m.errors([ok, ok], None)                                    # duplicate
assert m.errors([ok], ["X-01", "X-02"])                            # missing from YAML
assert m.errors(m.load(), m.parse_doc()) == []                     # committed YAML is valid
print("security_requirements_test: PASS")

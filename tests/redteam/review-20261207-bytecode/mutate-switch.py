#!/usr/bin/env python3
import sys
from pathlib import Path
base = Path(sys.argv[1])
text = (base / "original.jca").read_text()
old = "slookupswitch L4 3 -100 L1 0 L2 100 L3;"
if text.count(old) != 1:
    raise SystemExit("switch source table not unique")
(base / "unsorted.jca").write_text(text.replace(old, "slookupswitch L4 3 100 L3 -100 L1 0 L2;"))
(base / "duplicate.jca").write_text(text.replace(old, "slookupswitch L4 3 -100 L1 0 L2 0 L3;"))
(base / "normal.jca").write_text(text)
needle = "L0:\tsload_0;\n\t\t\t\t\tslookupswitch"
if text.count(needle) != 1:
    raise SystemExit("lookup instruction prefix not unique")
(base / "alignment.jca").write_text(text.replace(needle, "L0:\tsload_0;\n\t\t\t\t\tnop;\n\t\t\t\t\tnop;\n\t\t\t\t\tnop;\n\t\t\t\t\tslookupswitch"))
print("SWITCH_JCA:PASS variants=normal,unsorted,duplicate,three_nop_alignment duplicate_keys=0,0 unsorted_keys=100,-100,0")

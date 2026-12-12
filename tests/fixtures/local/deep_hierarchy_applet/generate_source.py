#!/usr/bin/env python3
"""Generate the deterministic 64-level RV-07 hierarchy fixture."""

from pathlib import Path
import sys

DEPTH = 16
output = Path(sys.argv[1])
parts = ["""package deep;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;

class DeepHierarchyBase extends Applet {
  private short base = (short)0x1000;

  short sum() {
    return base;
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    if (buffer[ISO7816.OFFSET_CLA] != (byte)0x80)
      ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
    if (buffer[ISO7816.OFFSET_INS] != (byte)0x01)
      ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
    Object object = this;
    DeepHierarchyBase base = (DeepHierarchyBase)object;
    short value = base.sum();
    buffer[0] = (byte)(value >> 8);
    buffer[1] = (byte)value;
    apdu.setOutgoingAndSend((short)0, (short)2);
  }
}

public class DeepHierarchyProbe extends DeepHierarchy64 {
  private DeepHierarchyProbe() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new DeepHierarchyProbe();
  }
}
"""]
# Move the public class after the generated hierarchy so its superclass exists.
public_class = parts[0][parts[0].index("public class DeepHierarchyProbe"):]
public_class = public_class.replace("DeepHierarchy64", f"DeepHierarchy{DEPTH:02d}")
parts[0] = parts[0][:parts[0].index("public class DeepHierarchyProbe")]
for depth in range(1, DEPTH + 1):
    parent = "Base" if depth == 1 else f"{depth - 1:02d}"
    parts.append(f"""class DeepHierarchy{depth:02d} extends DeepHierarchy{parent} {{
  private short field = (short){depth};

  short sum() {{
    return (short)(super.sum() + field);
  }}
}}

""")
parts.append(public_class)
output.parent.mkdir(parents=True, exist_ok=True)
output.write_text("".join(parts), encoding="utf-8", newline="\n")
expected = 0x1000 + DEPTH * (DEPTH + 1) // 2
print(f"DEEP_HIERARCHY:SOURCE depth={DEPTH} expected_sum=0x{expected:04X} path={output}")

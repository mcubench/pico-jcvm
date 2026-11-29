package deadbranch.fixture;

import javacard.framework.APDU;
import javacard.framework.Applet;

/**
 * Security regression fixture for gap G4 (docs/security/check-inventory.md).
 * tools/build-dead-branch-fixture replaces deadBranch() with:
 *   sconst_0; ifeq Lskip; goto Ltarget; Ltarget: sspush 0x7A7A; pop;
 *   Lskip: return;
 * The goto is never executed. With DEAD_BRANCH_PATCH=1 its displacement is
 * patched to land inside the sspush operand, which load-time control-flow
 * validation must reject; the unpatched CAP is the control.
 */
public final class DeadBranchApplet extends Applet {
  private DeadBranchApplet() {
    register();
  }

  public static void install(byte[] buffer, short offset, byte length) {
    new DeadBranchApplet();
  }

  private static void deadBranch() {
  }

  public void process(APDU apdu) {
    if (selectingApplet()) return;
    deadBranch();
  }
}

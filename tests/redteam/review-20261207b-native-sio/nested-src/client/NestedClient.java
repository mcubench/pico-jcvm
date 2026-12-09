package client;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacard.security.MessageDigest;
import nestedcontract.Nested;

public final class NestedClient extends Applet {
  private static final byte[] OWN_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,1,1
  };
  private static final byte[] FIRST_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,2,1
  };
  private static final byte[] SECOND_AID = {
    (byte)0xA0,0,0,1,0x57,0,0,3,1
  };
  private byte[] copy = new byte[2];
  private Object committedRoot;
  private byte committedKind;
  private boolean lastTransactionAborted;
  private NestedClient() { register(); }
  public static void install(byte[] b, short o, byte l) { new NestedClient(); }
  private boolean callerContext() {
    AID current = JCSystem.getAID();
    return current != null && JCSystem.getPreviousContextAID() == null &&
        current.equals(OWN_AID, (short)0, (byte)OWN_AID.length) &&
        JCSystem.isAppletActive(current);
  }
  private Nested query(byte[] bytes) {
    AID aid = JCSystem.lookupAID(bytes, (short)0, (byte)bytes.length);
    return aid == null ? null :
        (Nested)JCSystem.getAppletShareableInterfaceObject(aid, (byte)0x5A);
  }
  private void collectAndReplace() {
    try {
      JCSystem.requestObjectDeletion();
    } catch (SystemException unsupported) {
      if (unsupported.getReason() != SystemException.ILLEGAL_USE) throw unsupported;
    }
    Object[] replacements = new Object[24];
    for (short index = 0; index < (short)replacements.length; index++)
      replacements[index] = new byte[] {(byte)index, 0x5A};
  }
  private boolean clientRootMatches() {
    if (lastTransactionAborted) return committedRoot == null;
    if (committedRoot == null) return false;
    if (committedKind == 1)
      return ((MessageDigest)committedRoot).getAlgorithm() == MessageDigest.ALG_SHA_256;
    if (committedKind == 2)
      return ((Object[])committedRoot)[0] != null;
    if (committedKind == 3)
      return ((ISOException)committedRoot).getReason() == committedReason;
    return true;
  }
  private boolean rootsMatch(Nested nested) {
    short expected = lastTransactionAborted ? (short)1 : (short)0;
    if (nested.kept(lastRoot) != expected || !clientRootMatches()) return false;
    return committedKind != 2 || nested.kept((byte)4) == expected;
  }
  private byte lastRoot;
  private short committedReason;
  // Record the failing transaction phase without enabling VM tracing.
  private byte[] rootStage = JCSystem.makeTransientByteArray(
      (short)1, JCSystem.CLEAR_ON_RESET);
  private short rootCase(Nested nested, byte root, byte kind, boolean abort) {
    rootStage[0] = 1;
    Object[] global = root == 3
        ? (Object[])JCSystem.makeGlobalArray(JCSystem.ARRAY_TYPE_OBJECT, (short)1) : null;
    if (root != 3) nested.keep(root, null);
    rootStage[0] =2;
    if (kind == 2) nested.keep((byte)4, null);
    committedRoot = null;
    committedKind = kind;
    committedReason = 0;
    lastRoot = root;
    lastTransactionAborted = abort;
    rootStage[0] =10;
    JCSystem.beginTransaction();
    rootStage[0] =11;
    Object created;
    if (kind == 1) {
      created = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
    } else if (kind == 2) {
      Object[] graph = new Object[1];
      graph[0] = new byte[] {0x5A};
      created = graph;
    } else {
      created = new byte[] {0x5A};
    }
    rootStage[0] =12;
    committedRoot = created;
    rootStage[0] =3;
    if (root == 3) nested.keepInGlobal(global, created);
    else nested.keep(root, created);
    rootStage[0] =4;
    if (kind == 2) nested.keep((byte)4, ((Object[])created)[0]);
    if (abort) JCSystem.abortTransaction();
    else JCSystem.commitTransaction();
    if (abort && created != null) return 0x53F1;
    rootStage[0] =5;
    boolean matches = root == 3
        ? (global[0] == null) == abort && clientRootMatches() : rootsMatch(nested);
    if (!matches) return 0x53F0;
    return abort ? (short)0x5301 : (short)0x5310;
  }
  private short caughtCase(Nested nested, boolean abort) {
    JCSystem.beginTransaction();
    if (nested.call((byte)16, (short)0) != 0x3316) return 0x56F0;
    if (abort) JCSystem.abortTransaction();
    else JCSystem.commitTransaction();
    if (nested.caughtIsNull() != abort) return 0x56F1;
    return abort ? (short)0x5601 : (short)0x5610;
  }
  private short exceptionCase(Nested nested, byte operation, byte expectedClass,
                              short expectedReason, boolean abort) {
    RuntimeException kept = null;
    byte actualClass = 0;
    short reason = 0;
    committedRoot = null;
    committedKind = expectedClass == 1 ? (byte)3 : (byte)4;
    committedReason = expectedReason;
    lastTransactionAborted = abort;
    JCSystem.beginTransaction();
    try {
      nested.call(operation, (short)0);
    } catch (ISOException caught) {
      actualClass = 1; reason = caught.getReason(); kept = caught;
    } catch (SecurityException caught) {
      actualClass = 2; kept = caught;
    }
    if (expectedReason != 0x6A88) committedRoot = kept;
    if (abort) JCSystem.abortTransaction();
    else JCSystem.commitTransaction();
    if (actualClass != expectedClass) return 0x57F0;
    if (expectedClass == 1 && reason != expectedReason) return 0x57F1;
    if (abort && expectedClass != 1) return kept == null ? (short)0x5731 : (short)0x57F2;
    if (abort && expectedReason == 0x6A88)
      return kept != null && ((ISOException)kept).getReason() == expectedReason
          ? (short)0x5711 : (short)0x57F3;
    if (abort) return kept == null ? (short)0x5701 : (short)0x57F4;
    return kept != null && ((ISOException)kept).getReason() == expectedReason
        ? (short)0x5720 : (short)0x57F5;
  }
  public void process(APDU apdu) {
    if (selectingApplet()) return;
    byte[] buffer = apdu.getBuffer();
    short result;
    if (!callerContext()) {
      result = 0x6E10;
    } else if (buffer[1] == 0x0D) {
      result = query(SECOND_AID) == null && callerContext() && JCSystem.getAppletShareableInterfaceObject(null, (byte)0) == null
          ? (short)0x110D : (short)0x6E11;
    } else {
      Nested nested = query(FIRST_AID);
      if (nested == null) {
        result = 0x6E12;
      } else {
        try {
          if (buffer[1] == 0x48) {
            result = (short)(0x5800 | rootStage[0]);
          } else if (buffer[1] == 0x4A) {
            if (lastTransactionAborted || committedRoot == null) {
              result = 0x54F0;
            } else {
              committedRoot = null; result = 0x544A;
            }
          } else if (buffer[1] == 0x47) {
            collectAndReplace(); result = 0x5747;
          } else if (buffer[1] == 0x3F) {
            nested.clearKeeps(); committedRoot = null; result = 0x543F;
          } else if (buffer[1] == 0x40) {
            short kept = nested.kept(buffer[2]);
            result = kept == 1 ? (short)0x5401 : kept == 0 ? (short)0x5400 : (short)0x54EE;
          } else if (buffer[1] == 0x46) {
            result = nested.caughtIsNull() ? (short)0x5401 : (short)0x5400;
          } else if (buffer[1] == 0x41) {
            result = clientRootMatches() ? (short)0x5501 : (short)0x5500;
          } else if (buffer[1] >= 0x30 && buffer[1] <= 0x3B) {
            byte root = buffer[1] >= 0x32 && buffer[1] <= 0x37
                ? (byte)((buffer[1] - 0x30) / 2) : (byte)0;
            byte kind = buffer[1] == 0x38 || buffer[1] == 0x39 ? (byte)1
                : buffer[1] == 0x3A || buffer[1] == 0x3B ? (byte)2 : (byte)0;
            result = rootCase(nested, root, kind, (buffer[1] & 1) == 0);
          } else if (buffer[1] == 0x3C || buffer[1] == 0x3D) {
            result = caughtCase(nested, buffer[1] == 0x3C);
          } else if (buffer[1] >= 0x42 && buffer[1] <= 0x45) {
            result = buffer[1] == 0x45
                ? exceptionCase(nested, (byte)15, (byte)2, (short)0, true)
                : exceptionCase(nested, buffer[1] == 0x43 ? (byte)14 : (byte)8,
                    (byte)1, buffer[1] == 0x43 ? (short)0x6A88 : (short)0x6A8A,
                    buffer[1] != 0x44);
          } else if (buffer[1] == 0x20) {
            byte[] global = nested.globalResult((byte)0);
            if (global == null) {
              result = 0x6E13;
            } else {
              Util.arrayCopyNonAtomic(global, (short)0, copy, (short)0, (short)2);
              if (!callerContext() || copy[0] != (byte)0xA5 || copy[1] != 0x5A) {
                result = 0x6E14;
              } else {
                buffer[0] = 0x11; buffer[1] = 0x20; buffer[2] = copy[0]; buffer[3] = copy[1];
                apdu.setOutgoingAndSend((short)0, (short)4); return;
              }
            }
          } else {
            result = nested.call(buffer[1], (short)0);
          }
          if (!callerContext() && result != 0x1108 && result != 0x1109 &&
              result != 0x1110 && result != 0x1114) result = 0x6E15;
        } catch (ISOException expected) {
          if (buffer[1] == 8 && expected.getReason() == 0x6A8A && callerContext())
            result = 0x1108;
          else if (buffer[1] == 14 && expected.getReason() == 0x6A88 && callerContext())
            result = 0x1114;
          else
            result = buffer[1] == 9 && expected.getReason() == 0x6A89 && callerContext()
                ? (short)0x1109 : (short)0x6E16;
        } catch (SecurityException expected) {
          result = buffer[1] == 10 && callerContext() ? (short)0x1110 : (short)0x6E17;
        } catch (ArrayIndexOutOfBoundsException expected) {
          result = (buffer[1] == 0x11 || buffer[1] == 0x12) && callerContext()
              ? (short)(0x1100 | buffer[1]) : (short)0x6E18;
        } catch (SystemException unexpected) {
          result = (short)(0x6E20 | unexpected.getReason());
        } catch (NullPointerException unexpected) {
          result = 0x6E30;
        } catch (ClassCastException unexpected) {
          result = 0x6E31;
        } catch (RuntimeException unexpected) {
          result = 0x6E32;
        }
      }
    }
    buffer[0] = (byte)(result >> 8); buffer[1] = (byte)result;
    apdu.setOutgoingAndSend((short)0, (short)2);
  }
}

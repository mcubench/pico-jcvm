package pqcsio.contract;

import javacard.framework.Shareable;

/** FW-25: shareable probe for a PQC TRANSIENT_DESELECT key across contexts. */
public interface PqcProbe extends Shareable {
  /** 0x7501 when the service's deselect PQC key is refused, else 0x7500. */
  short usePqcDeselectKey();
}

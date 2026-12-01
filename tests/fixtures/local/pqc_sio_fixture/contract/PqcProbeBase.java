package pqcsio.contract;

/**
 * Gives the library a non-empty Method component: the VM's LOAD currently
 * rejects (6A80) a library CAP whose Method component has no methods.
 */
public abstract class PqcProbeBase implements PqcProbe {
  protected PqcProbeBase() {}
}

package ifonly;

import javacard.framework.Shareable;

/** LIBRARY-EMPTY-METHOD-LOAD: a library whose only member is an interface. */
public interface Marker extends Shareable {
  short probe();
}

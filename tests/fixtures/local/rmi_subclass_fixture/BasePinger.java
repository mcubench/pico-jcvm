package rmi.subclass;

import javacard.framework.service.CardRemoteObject;

// Inventory G25: the remote class is the same-package superclass of the
// exported object's class.
public class BasePinger extends CardRemoteObject implements Pinger {
  public short ping() {
    return (short) 0x1234;
  }
}

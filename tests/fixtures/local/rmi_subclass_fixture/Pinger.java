package rmi.subclass;

import java.rmi.Remote;
import java.rmi.RemoteException;

public interface Pinger extends Remote {
  short ping() throws RemoteException;
}

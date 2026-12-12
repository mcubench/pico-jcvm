package samecap;

final class ReturnedShareable implements Probe {
  public boolean isShared(byte[] candidate) {
    return true;
  }

  public Probe createNested() {
    return null;
  }
}

package rmi.contract;

public final class DependencyUse {
  private DependencyUse() {}

  public static short use() {
    return rmi.dependency.Dependency.value();
  }
}

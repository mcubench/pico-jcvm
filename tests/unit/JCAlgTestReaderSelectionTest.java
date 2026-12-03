import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javax.smartcardio.Card;
import javax.smartcardio.CardTerminal;

public final class JCAlgTestReaderSelectionTest {
  private static final class Reader extends CardTerminal {
    private final String name;

    Reader(String name) { this.name = name; }

    @Override public String getName() { return name; }
    @Override public Card connect(String protocol) { throw new AssertionError(); }
    @Override public boolean isCardPresent() { throw new AssertionError(); }
    @Override public boolean waitForCardPresent(long timeout) { throw new AssertionError(); }
    @Override public boolean waitForCardAbsent(long timeout) { throw new AssertionError(); }
  }

  private static void expectError(List<CardTerminal> readers, String name,
                                  String expected) {
    try {
      JCAlgTestApduProbe.selectReader(readers, name);
    } catch (IllegalStateException error) {
      if (error.getMessage().contains(expected)) {
        return;
      }
      throw new AssertionError(error);
    }
    throw new AssertionError("Expected reader selection error: " + expected);
  }

  public static void main(String[] args) {
    CardTerminal first = new Reader("Pico 2 CHOUPI CCID [JCVM CCID] (1111111111111111) 00 00");
    CardTerminal second = new Reader("Pico 2 CHOUPI CCID [JCVM CCID] (2222222222222222) 00 00");
    List<CardTerminal> both = Arrays.asList(second, first);
    if (JCAlgTestApduProbe.selectReader(both, first.getName()) != first ||
        JCAlgTestApduProbe.selectReader(Collections.singletonList(first), null) != first) {
      throw new AssertionError("Selected the wrong reader");
    }
    expectError(both, null, "ambiguous");
    expectError(Arrays.asList(first, new Reader(first.getName())), first.getName(), "ambiguous");
    expectError(both, "1111111111111111", "not found");
    System.out.println("TEST:PASS exact, unique and ambiguous Java reader selection");
  }
}

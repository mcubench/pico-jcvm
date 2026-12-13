import java.security.Provider;
import java.security.Security;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import javax.smartcardio.CardException;
import javax.smartcardio.CardTerminal;
import javax.smartcardio.CardTerminals;
import javax.smartcardio.TerminalFactory;
import javax.smartcardio.TerminalFactorySpi;

public class ExactReader {
    private static String reader;

    public static final class ExactFactory extends TerminalFactorySpi {
        private final CardTerminals readers;

        public ExactFactory(Object parameters) throws Exception {
            readers = TerminalFactory.getInstance("PC/SC", null).terminals();
        }

        @Override
        protected CardTerminals engineTerminals() {
            return new CardTerminals() {
                @Override
                public List<CardTerminal> list(State state) throws CardException {
                    for (CardTerminal candidate : readers.list(state)) {
                        if (reader.equals(candidate.getName())) {
                            return Collections.singletonList(candidate);
                        }
                    }
                    return Collections.emptyList();
                }

                @Override
                public boolean waitForChange(long timeout) throws CardException {
                    return readers.waitForChange(timeout);
                }
            };
        }
    }

    public static void main(String[] args) throws Exception {
        reader = args[0];
        Security.addProvider(new Provider("ExactReader", 1.0, "Select a PC/SC reader by name") {});
        Security.getProvider("ExactReader").put(
                "TerminalFactory.ExactPCSC", ExactFactory.class.getName());
        System.setProperty("javax.smartcardio.TerminalFactory.DefaultType", "ExactPCSC");
        if (!"ExactPCSC".equals(TerminalFactory.getDefault().getType())) {
            TerminalFactory.getInstance("ExactPCSC", null);
            throw new IllegalStateException("Could not limit PC/SC to the requested reader");
        }
        cz.crcs.ectester.reader.ECTesterReader.main(Arrays.copyOfRange(args, 1, args.length));
    }
}

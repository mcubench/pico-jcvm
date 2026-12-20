# INV-03 design prerequisites: native exception factories and re-entry

Step `20261220-1515-inv03-phase0`. Required by
[the INV-03 plan](plan_onlynative_inv03_20261220.md) Phases 1–3 and 7.

## 1. Native `throwIt` with the runtime-owned instance

Java Card requires `XException.throwIt(reason)` to throw a JCRE-owned
temporary entry point instance rather than allocate. The former ROM Java body
was `throw new X(reason)`. `bc_new` redirected that `new` to a shared root:
`Heap::addRuntimeException` for framework, service, util, TLV, string,
biometry and external exceptions (`isRuntime{Framework,Library}ExceptionFactoryAllocation`),
and `Heap::addRuntimeCryptoException` for `CryptoException`.

The native factory (`choupi/src/native_exceptions.cpp`) does the same
without bytecode:

1. Resolve the class index from the ROM package export table.
2. Take the same root from the heap of the active context (one instance
   per class, created without the Java allocation reserve).
3. Store the reason in the inherited `reason` field (field 0 of
   `CardRuntimeException` or `CardException`).
4. Raise `NativeJavaThrow{reference}` (`choupi/src/native_throw.hpp`).

The interpreter loop catches `NativeJavaThrow` and calls
`Bytecodes::doThrow(reference)`. The native runs inside the frame of the ROM
method whose body is the generated `impdep1` stub, so handler search starts
in the same frame as the former `athrow`. Uncaught results follow the
existing paths: `UncaughtJavaException` gives `6F00` and an uncaught
`ISOException` gives its status word. Firewall checks in `doThrow` are
unchanged because the reference belongs to the current heap.

Native code that already raises `Exceptions::X` with a pending reason keeps
doing so. `NativeJavaThrow` is only for natives that must throw a specific
existing object.

## 2. Native re-entry into overridable bytecode methods

`BasicService.fail`, `succeed` and `succeedWithStatusWord` call the
overridable `setProcessed(APDU)`. `Dispatcher.dispatch` and `process` call
`Service.processDataIn`, `processCommand` and `processDataOut`, and
`RMIService.processCommand` calls `APDU` members. A native implementation
must call an applet subclass override, which may be uploaded bytecode.

The VM already runs bytecode from native code. `RMIService` remote invocation
(`jni.cpp`, `invokeRemoteMethod`) and SIO calls (`bc_invoke.cpp`) start a
nested `Interpretor(context, method_offset, package, locals, count,
captureUncaughtExceptions=true)`. The re-entry helper follows the same pattern:

1. Resolve the virtual method by the receiver's class and the ROM method token,
   as `invokevirtual` does (`Method_Handler::callVirtualMethod`).
2. Run it with a nested `Interpretor` on the **caller's** context, so the
   firewall context, the transaction state and the APDU ownership stay the
   same as for an `invokevirtual` from ROM bytecode. No context switch occurs
   because the receiver belongs to the caller.
3. Marshal typed arguments through `InterpretorInitialLocal` and read the
   return value from the nested root frame.
4. Rethrow an uncaught Java exception from the nested run in the native's
   frame with `NativeJavaThrow`. A status word from an uncaught `ISOException`
   is rethrown as that same runtime-owned instance.
5. Bound nesting depth with the existing execution-budget and stack
   checks. The nested run shares the caller's stack and is limited by
   `Stack` frame bounds.

The service dispatch order, the return values and the exception
propagation must be identical to the Java bodies. Emulator Service and RMI
suites plus a fixture with an overriding subclass verify each converted method.

// INV-03 Phase 3: javacard.framework.service natives that call overridable
// methods (docs/plan_onlynative_inv03_20261220.md).
//
// BasicService.fail/succeed/succeedWithStatusWord, Dispatcher and
// RMIService.processCommand call methods that applets may override:
// BasicService virtuals of the receiver and the Service interface methods of
// registered services. Each call re-enters the resolved method through the
// interpreter (native_reentry.hpp) in the caller's context, in the order the
// former Java bodies used. When the receiver keeps the ROM method, the native
// method is called directly, which has the same effect.

#include "context.hpp"
#include "exceptions.hpp"
#include "heap.hpp"
#include "javacard-rom-metadata.h"
#include "jc_handlers/jc_class.hpp"
#include "jc_handlers/jc_cp.hpp"
#include "jc_handlers/jc_export.hpp"
#include "jc_handlers/package.hpp"
#include "jc_types/jc_array.hpp"
#include "jc_types/jc_instance.hpp"
#include "jc_utils.hpp"
#include "native_reentry.hpp"
#include "native_throw.hpp"
#include "types.hpp"

#include <memory>

namespace jcvm {

std::shared_ptr<JC_Array> javacard_framework_APDU_getBuffer(jref_t receiver);
jbyte_t javacard_framework_APDU_getCurrentState(jref_t);
void javacard_framework_APDU_setOutgoingLength(jref_t, jshort_t length);
void javacard_framework_APDU_sendBytes(jref_t, jshort_t offset, jshort_t length);
void javacard_framework_ISOException_throwIt(jshort_t reason);
jshort_t javacard_framework_Util_getShort(std::shared_ptr<JC_Array> bytes,
                                          jshort_t offset);
jshort_t javacard_framework_Util_setShort(std::shared_ptr<JC_Array> array,
                                          jshort_t offset, jshort_t value);
jshort_t javacard_framework_Util_arrayCopyNonAtomic(
    std::shared_ptr<JC_Array> source, jshort_t source_offset,
    std::shared_ptr<JC_Array> destination, jshort_t destination_offset,
    jshort_t length);
void javacard_framework_JCSystem_beginTransaction();
void javacard_framework_JCSystem_commitTransaction();
jbyte_t javacard_framework_JCSystem_getTransactionDepth();
std::shared_ptr<JC_Array> javacard_framework_JCSystem_makeTransientByteArray(
    jshort_t length, jbyte_t event);
void javacard_framework_service_BasicService_setProcessed(jref_t, jref_t apdu);
jshort_t javacard_framework_service_BasicService_receiveInData(jref_t,
                                                               jref_t apdu);
void javacard_framework_service_BasicService_setOutputLength(jref_t, jref_t apdu,
                                                             jshort_t length);
jbool_t javacard_framework_service_RMIService_beginSelectionSession(jref_t receiver);
jbool_t runtime_RuntimeBridge_isAppletSelecting();
jshort_t runtime_RuntimeBridge_getRemoteObjectId(jref_t object_reference);
jshort_t runtime_RuntimeBridge_encodeRemoteReference(
    jref_t object_reference, jbool_t with_interfaces,
    std::shared_ptr<JC_Array> output);
jshort_t runtime_RuntimeBridge_processRemoteInvoke(
    std::shared_ptr<JC_Array> apdu_buffer, jshort_t incoming_length,
    jbool_t with_interfaces);

jbool_t javacard_framework_service_BasicService_succeed(jref_t receiver,
                                                        jref_t apdu);
jref_t javacard_framework_service_Dispatcher_dispatch(jref_t receiver,
                                                      jref_t command,
                                                      jbyte_t phase);

namespace {

constexpr jpackage_ID_t kServicePackage = ROM_PACKAGE_INDEX_JAVACARD_FRAMEWORK_SERVICE;

// ServiceException reasons.
constexpr jshort_t kIllegalParam = 1;
constexpr jshort_t kDispatchTableFull = 2;
constexpr jshort_t kCannotAccessInCommand = 4;

// Dispatcher.PROCESS_* and APDU.STATE_*.
constexpr jbyte_t kProcessInputData = 1;
constexpr jbyte_t kProcessCommand = 2;
constexpr jbyte_t kProcessOutputData = 3;
constexpr jbyte_t kStateInitial = 0;
constexpr jbyte_t kStateFullIncoming = 2;
constexpr jbyte_t kStateOutgoing = 3;

constexpr uint16_t kServices =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_DISPATCHER_DISPATCHER_SERVICES;
constexpr uint16_t kServicePhases =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_DISPATCHER_DISPATCHER_SERVICEPHASES;
constexpr uint16_t kNumServices =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_DISPATCHER_DISPATCHER_NUMSERVICES;

constexpr uint16_t kInitialObject =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_RMISERVICE_RMISERVICE_INITIALOBJECT;
constexpr uint16_t kReferenceBuffer =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_RMISERVICE_RMISERVICE_REFERENCEBUFFER;
constexpr uint16_t kInvokeInstructionByte =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_RMISERVICE_RMISERVICE_INVOKEINSTRUCTIONBYTE;
constexpr uint16_t kNextInvokeInstructionByte =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_RMISERVICE_RMISERVICE_NEXTINVOKEINSTRUCTIONBYTE;
constexpr uint16_t kReferenceWithInterfaces =
    ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_SERVICE_RMISERVICE_RMISERVICE_REFERENCEWITHINTERFACES;

constexpr jbyte_t kDefaultRmiInvokeInstruction = 0x38;

// Component type of an array that accepts any reference (jc_array.cpp).
constexpr jc_cp_offset_t kAnyReferenceType = 0xFFFF;

[[noreturn]] void throwService(const jshort_t reason) {
  Context::getActiveContext().setPendingServiceExceptionReason(
      static_cast<uint16_t>(reason));
  throw Exceptions::ServiceException;
}

std::shared_ptr<JC_Instance> instanceOf(const jref_t receiver) {
  if (receiver.isNullPointer()) throw Exceptions::NullPointerException;
  if (receiver.isArray()) throw Exceptions::SecurityException;
  auto instance = Context::getActiveContext().getHeap().getInstance(receiver);
  if (!instance) throw Exceptions::NullPointerException;
  return instance;
}

// A reference field read as an array, as aaload/baload would: null -> NPE.
std::shared_ptr<JC_Array> arrayField(JC_Instance &instance,
                                     const uint16_t field) {
  const jref_t reference = instance.getField_Reference(field);
  if (reference.isNullPointer()) throw Exceptions::NullPointerException;
  return Context::getActiveContext().getHeap().getArray(reference);
}

std::shared_ptr<JC_Array> apduBuffer(const jref_t apdu) {
  if (apdu.isNullPointer()) throw Exceptions::NullPointerException;
  return javacard_framework_APDU_getBuffer(apdu);
}

jbyte_t apduState(const jref_t apdu) {
  if (apdu.isNullPointer()) throw Exceptions::NullPointerException;
  return javacard_framework_APDU_getCurrentState(apdu);
}

jclass_index_t exportedClass(const jpackage_ID_t package_id,
                             const uint8_t export_token) {
  return static_cast<jclass_index_t>(HTONS(
      Export_Handler(Package(package_id)).getExportedClassOffset(export_token)));
}

// this.<BasicService method token>(apdu[, value]) through the receiver's
// class. `rom_default` reports that the receiver keeps the ROM method.
struct BasicServiceCall {
  RomVirtualTarget target;
  bool romDefault() const { return target.rom_default; }
};

BasicServiceCall basicServiceMethod(const jref_t receiver, const uint8_t token) {
  return {resolveRomVirtual(
      Context::getActiveContext(), receiver, kServicePackage,
      exportedClass(kServicePackage,
                    ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_SERVICE_BASICSERVICE),
      token)};
}

uint32_t callBasicService(const jref_t receiver, const BasicServiceCall &call,
                          const jref_t apdu, const bool with_short,
                          const jshort_t value, const Stack::ReturnKind kind) {
  const InterpretorInitialLocal arguments[2] = {
      {InterpretorLocalType::Reference, apdu.compact()},
      {InterpretorLocalType::Short, static_cast<uint16_t>(value)}};
  return invokeRomVirtual(Context::getActiveContext(), receiver, call.target,
                          arguments, with_short ? 2 : 1, kind);
}

// this.setProcessed(apdu)
void setProcessed(const jref_t receiver, const jref_t apdu) {
  const auto call = basicServiceMethod(
      receiver,
      ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_SERVICE_BASICSERVICE_BASICSERVICE_SETPROCESSED_LJAVACARD_FRAMEWORK_APDU__V);
  if (call.romDefault()) {
    javacard_framework_service_BasicService_setProcessed(receiver, apdu);
    return;
  }
  (void)callBasicService(receiver, call, apdu, false, 0, Stack::ReturnKind::Void);
}

// this.receiveInData(apdu)
jshort_t receiveInData(const jref_t receiver, const jref_t apdu) {
  const auto call = basicServiceMethod(
      receiver,
      ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_SERVICE_BASICSERVICE_BASICSERVICE_RECEIVEINDATA_LJAVACARD_FRAMEWORK_APDU__S);
  if (call.romDefault()) {
    return javacard_framework_service_BasicService_receiveInData(receiver, apdu);
  }
  return static_cast<jshort_t>(callBasicService(receiver, call, apdu, false, 0,
                                                Stack::ReturnKind::Short));
}

// this.setOutputLength(apdu, length)
void setOutputLength(const jref_t receiver, const jref_t apdu,
                     const jshort_t length) {
  const auto call = basicServiceMethod(
      receiver,
      ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_SERVICE_BASICSERVICE_BASICSERVICE_SETOUTPUTLENGTH_LJAVACARD_FRAMEWORK_APDU_S_V);
  if (call.romDefault()) {
    javacard_framework_service_BasicService_setOutputLength(receiver, apdu, length);
    return;
  }
  (void)callBasicService(receiver, call, apdu, true, length,
                         Stack::ReturnKind::Void);
}

// this.succeed(apdu)
void succeed(const jref_t receiver, const jref_t apdu) {
  const auto call = basicServiceMethod(
      receiver,
      ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_SERVICE_BASICSERVICE_BASICSERVICE_SUCCEED_LJAVACARD_FRAMEWORK_APDU__Z);
  if (call.romDefault()) {
    (void)javacard_framework_service_BasicService_succeed(receiver, apdu);
    return;
  }
  (void)callBasicService(receiver, call, apdu, false, 0, Stack::ReturnKind::Short);
}

// True when a reference array entry belongs to the caller's context or is
// global, as aaload decides before pushing it. Any other entry belongs to a
// foreign context: invokeinterface on it fails the firewall, and it never
// equals a reference of the caller's context.
bool entryIsLocal(JC_Array &array, const uint16_t index) {
  if (array.getReferenceEntry(index).isNullPointer()) return true;
  const auto owner = array.getReferenceEntryOwner(index);
  return owner == 0xFF || owner == Stack::kGlobalReferenceOwner ||
         owner == Context::getActiveContext().getAppletPackageID();
}

bool entryEquals(JC_Array &array, const uint16_t index, const jref_t value) {
  return array.getReferenceEntry(index).compact() == value.compact() &&
         entryIsLocal(array, index);
}

// services[i].<Service method>(command), through invokeinterface semantics.
bool callService(const jref_t service, const uint8_t method_token,
                 const jref_t command) {
  Context &context = Context::getActiveContext();
  const auto target = resolveRomInterface(
      context, service, kServicePackage,
      ROM_INTERFACE_EXPORT_TOKEN_JAVACARD_FRAMEWORK_SERVICE_SERVICE, method_token);
  const InterpretorInitialLocal argument{InterpretorLocalType::Reference,
                                         command.compact()};
  return invokeRomVirtual(context, service, target, &argument, 1,
                          Stack::ReturnKind::Short) != 0;
}

// The loop of Dispatcher.dispatch for one phase. Like the Java loop, it reads
// the count and both arrays on every iteration, since a service may change
// the dispatch table.
void runPhase(JC_Instance &dispatcher, const jbyte_t phase,
              const uint8_t method_token, const jref_t command) {
  for (jshort_t index = 0; index < dispatcher.getField_Short(kNumServices);
       ++index) {
    if (arrayField(dispatcher, kServicePhases)->getByteEntry(index) != phase) {
      continue;
    }
    auto services = arrayField(dispatcher, kServices);
    if (!entryIsLocal(*services, index)) throw Exceptions::SecurityException;
    const jref_t service = services->getReferenceEntry(index);
    if (callService(service, method_token, command)) break;
  }
}

bool isRomInstanceOf(const jref_t object, const jpackage_ID_t package_id,
                     const uint8_t class_export_token) {
  auto instance = Context::getActiveContext().getHeap().getInstance(object);
  if (!instance) return false;
  const Package in_package(instance->getPackageID());
  const auto *in_class = ConstantPool_Handler(in_package)
                             .getClassFromClassIndex(instance->getClassIndex());
  const Package out_package(package_id);
  const auto *out_class =
      ConstantPool_Handler(out_package)
          .getClassFromClassIndex(exportedClass(package_id, class_export_token));
  return Class_Handler::docheckcast(
             {in_package, reinterpret_cast<const uint8_t *>(in_class)},
             {out_package, reinterpret_cast<const uint8_t *>(out_class)}) ==
         TRUE;
}

// ((CardRuntimeException) e).getReason(), through the receiver's class.
jshort_t cardRuntimeExceptionReason(const jref_t exception) {
  Context &context = Context::getActiveContext();
  constexpr jpackage_ID_t framework = ROM_PACKAGE_INDEX_JAVACARD_FRAMEWORK;
  const auto target = resolveRomVirtual(
      context, exception, framework,
      exportedClass(framework,
                    ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION),
      ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION_CARDRUNTIMEEXCEPTION_GETREASON__S);
  if (target.rom_default) {
    return context.getHeap().getInstance(exception)->getField_Short(
        ROM_FIELD_INDEX_JAVACARD_FRAMEWORK_CARDRUNTIMEEXCEPTION_CARDRUNTIMEEXCEPTION_REASON);
  }
  return static_cast<jshort_t>(invokeRomVirtual(context, exception, target,
                                                nullptr, 0,
                                                Stack::ReturnKind::Short));
}

} // namespace

// ---------------------------------------------------------------------------
// BasicService
// ---------------------------------------------------------------------------

// setProcessed(apdu); apdu.getBuffer()[4] = 0; Util.setShort(buffer, 2, sw)
jbool_t javacard_framework_service_BasicService_fail(jref_t receiver, jref_t apdu,
                                                     jshort_t sw) {
  setProcessed(receiver, apdu);
  apduBuffer(apdu)->setByteEntry(4, 0);
  (void)javacard_framework_Util_setShort(apduBuffer(apdu), 2, sw);
  return TRUE;
}

// setProcessed(apdu); Util.setShort(apdu.getBuffer(), 2, ISO7816.SW_NO_ERROR)
jbool_t javacard_framework_service_BasicService_succeed(jref_t receiver,
                                                        jref_t apdu) {
  setProcessed(receiver, apdu);
  (void)javacard_framework_Util_setShort(apduBuffer(apdu), 2,
                                         static_cast<jshort_t>(0x9000));
  return TRUE;
}

// setProcessed(apdu); Util.setShort(apdu.getBuffer(), 2, sw)
jbool_t javacard_framework_service_BasicService_succeedWithStatusWord(
    jref_t receiver, jref_t apdu, jshort_t sw) {
  setProcessed(receiver, apdu);
  (void)javacard_framework_Util_setShort(apduBuffer(apdu), 2, sw);
  return TRUE;
}

// ---------------------------------------------------------------------------
// Dispatcher
// ---------------------------------------------------------------------------

// services = new Service[max]; servicePhases = new byte[max]; numServices = 0.
// The service array is only reached through these natives, so it uses the
// wildcard component type of native-created Object[] arrays.
void javacard_framework_service_Dispatcher_init(jref_t receiver,
                                                jshort_t max_services) {
  if (max_services < 0) throwService(kIllegalParam);
  Context &context = Context::getActiveContext();
  Heap &heap = context.getHeap();
  auto dispatcher = instanceOf(receiver);
  // Arrays created in an aborted transaction become null (JCRE 7.6.3).
  // The component type must be given: Heap::addArray(size, type) is for
  // primitive arrays and fails for a reference array.
  const jref_t services = heap.addArray(static_cast<uint16_t>(max_services),
                                        JAVA_ARRAY_T_REFERENCE,
                                        kAnyReferenceType, kServicePackage);
  context.noteTransactionAllocation(services);
  dispatcher->setField_Reference(kServices, services);
  const jref_t phases = heap.addArray(static_cast<uint16_t>(max_services),
                                      JAVA_ARRAY_T_BYTE);
  context.noteTransactionAllocation(phases);
  dispatcher->setField_Reference(kServicePhases, phases);
  dispatcher->setField_Short(kNumServices, 0);
}

// Appends (service, phase) unless present. The phase, the service and the
// count are one table entry, so they change in one transaction, opened here
// when the caller has none, as the Java body did.
void javacard_framework_service_Dispatcher_addService(jref_t receiver,
                                                      jref_t service,
                                                      jbyte_t phase) {
  if (phase < kProcessInputData || phase > kProcessOutputData ||
      service.isNullPointer()) {
    throwService(kIllegalParam);
  }
  Context &context = Context::getActiveContext();
  auto dispatcher = instanceOf(receiver);
  auto services = arrayField(*dispatcher, kServices);
  auto phases = arrayField(*dispatcher, kServicePhases);
  const jshort_t count = dispatcher->getField_Short(kNumServices);
  for (jshort_t index = 0; index < count; ++index) {
    if (entryEquals(*services, index, service) &&
        phases->getByteEntry(index) == phase) {
      return;
    }
  }
  if (count >= static_cast<jshort_t>(services->size())) {
    throwService(kDispatchTableFull);
  }
  const bool own_transaction = javacard_framework_JCSystem_getTransactionDepth() == 0;
  if (own_transaction) javacard_framework_JCSystem_beginTransaction();
  phases->setByteEntry(count, phase);
  services->setReferenceEntry(count, service, context);
  dispatcher->setField_Short(kNumServices, static_cast<jshort_t>(count + 1));
  if (own_transaction) javacard_framework_JCSystem_commitTransaction();
}

// Removes (service, phase) and closes the gap, in one transaction as above.
void javacard_framework_service_Dispatcher_removeService(jref_t receiver,
                                                         jref_t service,
                                                         jbyte_t phase) {
  if (service.isNullPointer() || phase < kProcessInputData ||
      phase > kProcessOutputData) {
    throwService(kIllegalParam);
  }
  Context &context = Context::getActiveContext();
  auto dispatcher = instanceOf(receiver);
  auto services = arrayField(*dispatcher, kServices);
  auto phases = arrayField(*dispatcher, kServicePhases);
  const jshort_t count = dispatcher->getField_Short(kNumServices);
  for (jshort_t index = 0; index < count; ++index) {
    if (!entryEquals(*services, index, service) ||
        phases->getByteEntry(index) != phase) {
      continue;
    }
    const bool own_transaction =
        javacard_framework_JCSystem_getTransactionDepth() == 0;
    if (own_transaction) javacard_framework_JCSystem_beginTransaction();
    for (jshort_t next = index; next < count - 1; ++next) {
      // Move the entry with its owner, as aaload/aastore would.
      services->setReferenceEntry(next, services->getReferenceEntry(next + 1),
                                  context,
                                  services->getReferenceEntryOwner(next + 1));
      phases->setByteEntry(next, phases->getByteEntry(next + 1));
    }
    const jshort_t last = static_cast<jshort_t>(count - 1);
    dispatcher->setField_Short(kNumServices, last);
    services->setReferenceEntry(last, jref_t(), context);
    phases->setByteEntry(last, 0);
    if (own_transaction) javacard_framework_JCSystem_commitTransaction();
    return;
  }
}

// Runs the services of `phase` and the later phases, then sends the response
// and ends with the response status. Any exception after the parameter check
// is returned, not thrown, as the Java `catch (Exception e) { return e; }`.
jref_t javacard_framework_service_Dispatcher_dispatch(jref_t receiver,
                                                      jref_t command,
                                                      jbyte_t phase) {
  if (phase < kProcessInputData || phase > kProcessOutputData) {
    throwService(kIllegalParam);
  }
  Context &context = Context::getActiveContext();
  auto dispatcher = instanceOf(receiver);
  const auto buffer = apduBuffer(command);
  try {
    if (phase <= kProcessInputData) {
      runPhase(*dispatcher, kProcessInputData,
               ROM_INTERFACE_METHOD_TOKEN_JAVACARD_FRAMEWORK_SERVICE_SERVICE_SERVICE_PROCESSDATAIN_LJAVACARD_FRAMEWORK_APDU__Z,
               command);
    }
    if (phase <= kProcessCommand) {
      runPhase(*dispatcher, kProcessCommand,
               ROM_INTERFACE_METHOD_TOKEN_JAVACARD_FRAMEWORK_SERVICE_SERVICE_SERVICE_PROCESSCOMMAND_LJAVACARD_FRAMEWORK_APDU__Z,
               command);
    }
    if (apduState(command) < kStateOutgoing) return jref_t();
    runPhase(*dispatcher, kProcessOutputData,
             ROM_INTERFACE_METHOD_TOKEN_JAVACARD_FRAMEWORK_SERVICE_SERVICE_SERVICE_PROCESSDATAOUT_LJAVACARD_FRAMEWORK_APDU__Z,
             command);
    const auto length = static_cast<jshort_t>(
        static_cast<uint8_t>(buffer->getByteEntry(4)));
    javacard_framework_APDU_setOutgoingLength(command, length);
    javacard_framework_APDU_sendBytes(command, 5, length);
    javacard_framework_ISOException_throwIt(
        javacard_framework_Util_getShort(buffer, 2));
    return jref_t();
  } catch (const NativeJavaThrow &thrown) {
    // The generated stub pushes the result as a current-context reference.
    // A nested run reports the runtime-owned exception objects (JCRE
    // temporary entry points, in the caller's heap) with the global owner;
    // they stay unstorable when pushed as current, since
    // Heap::isUnstorableJcreReference recognises them by identity. Other
    // global references are marked in the reference itself. Anything else
    // cannot be returned faithfully, so it keeps propagating.
    if (thrown.owner == Stack::kGlobalReferenceOwner &&
        !thrown.reference.isGlobalInstance() && !thrown.reference.isGlobalArray() &&
        !context.getHeap().isRuntimeExceptionReference(thrown.reference)) {
      throw;
    }
    return thrown.reference;
  } catch (const Exceptions exception) {
    const jref_t reference = javaExceptionReference(context, exception);
    if (reference.isNullPointer()) throw;
    return reference;
  }
}

// e = this.dispatch(command, PROCESS_INPUT_DATA) and map e to the response.
void javacard_framework_service_Dispatcher_process(jref_t receiver,
                                                   jref_t command) {
  Context &context = Context::getActiveContext();
  const auto target = resolveRomVirtual(
      context, receiver, kServicePackage,
      exportedClass(kServicePackage,
                    ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_SERVICE_DISPATCHER),
      ROM_VIRTUAL_TOKEN_JAVACARD_FRAMEWORK_SERVICE_DISPATCHER_DISPATCHER_DISPATCH_LJAVACARD_FRAMEWORK_APDU_B_LJAVA_LANG_EXCEPTION_);
  jref_t exception;
  if (target.rom_default) {
    exception = javacard_framework_service_Dispatcher_dispatch(
        receiver, command, kProcessInputData);
  } else {
    const InterpretorInitialLocal arguments[2] = {
        {InterpretorLocalType::Reference, command.compact()},
        {InterpretorLocalType::Byte, static_cast<uint16_t>(kProcessInputData)}};
    exception = jref_t(static_cast<uint16_t>(invokeRomVirtual(
        context, receiver, target, arguments, 2, Stack::ReturnKind::Reference)));
  }
  if (exception.isNullPointer()) {
    javacard_framework_ISOException_throwIt(0x6D00); // SW_INS_NOT_SUPPORTED
  }
  if (!exception.isArray() &&
      isRomInstanceOf(exception, ROM_PACKAGE_INDEX_JAVACARD_FRAMEWORK,
                      ROM_CLASS_EXPORT_TOKEN_JAVACARD_FRAMEWORK_ISOEXCEPTION)) {
    const jshort_t status = cardRuntimeExceptionReason(exception);
    if (status == static_cast<jshort_t>(0x9000)) return; // SW_NO_ERROR
    javacard_framework_ISOException_throwIt(status);
  }
  javacard_framework_ISOException_throwIt(0x6F00); // SW_UNKNOWN
}

// ---------------------------------------------------------------------------
// RMIService
// ---------------------------------------------------------------------------

void javacard_framework_service_RMIService_init(jref_t receiver,
                                                jref_t initial_object) {
  if (initial_object.isNullPointer()) throw Exceptions::NullPointerException;
  Context &context = Context::getActiveContext();
  auto service = instanceOf(receiver);
  service->setField_Reference(kInitialObject, initial_object);
  // JCSystem.makeTransientByteArray((short)255, JCSystem.CLEAR_ON_DESELECT)
  const auto buffer = javacard_framework_JCSystem_makeTransientByteArray(255, 2);
  service->setField_Reference(kReferenceBuffer,
                              context.getHeap().addTransientArrayResult(*buffer));
  service->setField_Byte(kInvokeInstructionByte, kDefaultRmiInvokeInstruction);
  service->setField_Byte(kNextInvokeInstructionByte, kDefaultRmiInvokeInstruction);
}

void javacard_framework_service_RMIService_setInvokeInstructionByte(
    jref_t receiver, jbyte_t ins) {
  instanceOf(receiver)->setField_Byte(kNextInvokeInstructionByte, ins);
}

// Answers a JC RMI invoke command, or the SELECT of the applet with the FCI
// that carries the initial object reference.
jbool_t javacard_framework_service_RMIService_processCommand(jref_t receiver,
                                                             jref_t apdu) {
  auto service = instanceOf(receiver);
  const auto buffer = apduBuffer(apdu);
  const auto byte_at = [&buffer](const uint16_t index) {
    return static_cast<jbyte_t>(buffer->getByteEntry(index));
  };
  const auto require_incoming = [&apdu]() {
    const jbyte_t state = apduState(apdu);
    if (state != kStateInitial && state != kStateFullIncoming) {
      throwService(kCannotAccessInCommand);
    }
  };
  const auto buffer_length = static_cast<jshort_t>(buffer->size());

  if ((byte_at(0) & 0x80) != 0 &&
      byte_at(1) == static_cast<jbyte_t>(service->getField_Byte(kInvokeInstructionByte)) &&
      byte_at(2) == 0x02 && byte_at(3) == 0x02) {
    require_incoming();
    const jshort_t incoming = receiveInData(receiver, apdu);
    jshort_t response = runtime_RuntimeBridge_processRemoteInvoke(
        buffer, incoming,
        service->getField_Byte(kReferenceWithInterfaces) != 0 ? TRUE : FALSE);
    if (response < 1 || response > static_cast<jshort_t>(buffer_length - 5)) {
      buffer->setByteEntry(5, static_cast<jbyte_t>(0x99));
      buffer->setByteEntry(6, 0x00);
      buffer->setByteEntry(7, 0x04);
      response = 3;
    }
    setOutputLength(receiver, apdu, response);
    succeed(receiver, apdu);
    return TRUE;
  }

  if (byte_at(1) != static_cast<jbyte_t>(0xA4) || byte_at(2) != 0x04 ||
      (byte_at(3) & 0xEF) != 0 || !runtime_RuntimeBridge_isAppletSelecting()) {
    return FALSE;
  }
  require_incoming();
  if (receiveInData(receiver, apdu) == 0) return FALSE;
  const bool with_interfaces = (byte_at(3) & 0x10) != 0;
  service->setField_Byte(kReferenceWithInterfaces, with_interfaces ? 1 : 0);
  (void)javacard_framework_service_RMIService_beginSelectionSession(receiver);

  const jref_t initial = service->getField_Reference(kInitialObject);
  const jref_t reference_buffer_ref = service->getField_Reference(kReferenceBuffer);
  if (reference_buffer_ref.isNullPointer()) throw Exceptions::NullPointerException;
  const auto reference_buffer =
      Context::getActiveContext().getHeap().getArray(reference_buffer_ref);
  const jshort_t object_id = runtime_RuntimeBridge_getRemoteObjectId(initial);
  jshort_t descriptor_length = 0;
  jbyte_t reference_tag = static_cast<jbyte_t>(0x81);
  jshort_t reference_length = 3;
  if (object_id >= 0) {
    descriptor_length = runtime_RuntimeBridge_encodeRemoteReference(
        initial, with_interfaces ? TRUE : FALSE, reference_buffer);
    if (descriptor_length > 0) {
      reference_length = static_cast<jshort_t>(descriptor_length + 1);
    } else {
      reference_tag = static_cast<jbyte_t>(0x99);
      reference_buffer->setByteEntry(0, static_cast<jbyte_t>(0xFF));
      reference_buffer->setByteEntry(1, static_cast<jbyte_t>(0xFF));
    }
  } else {
    reference_buffer->setByteEntry(0, static_cast<jbyte_t>(0xFF));
    reference_buffer->setByteEntry(1, static_cast<jbyte_t>(0xFF));
  }
  const auto jc_rmi_length = static_cast<jshort_t>(3 + reference_length);
  const auto application_length = static_cast<jshort_t>(jc_rmi_length + 2);
  const auto fci_length = static_cast<jshort_t>(application_length + 2);
  const auto response_length = static_cast<jshort_t>(fci_length + 2);
  if (response_length > static_cast<jshort_t>(buffer_length - 5)) {
    throwService(kIllegalParam);
  }
  buffer->setByteEntry(5, static_cast<jbyte_t>(0x6F));
  buffer->setByteEntry(6, static_cast<jbyte_t>(fci_length));
  buffer->setByteEntry(7, static_cast<jbyte_t>(0x6E));
  buffer->setByteEntry(8, static_cast<jbyte_t>(application_length));
  buffer->setByteEntry(9, static_cast<jbyte_t>(0x5E));
  buffer->setByteEntry(10, static_cast<jbyte_t>(jc_rmi_length));
  buffer->setByteEntry(11, 0x02);
  buffer->setByteEntry(12, 0x02);
  buffer->setByteEntry(13, static_cast<jbyte_t>(
                               service->getField_Byte(kInvokeInstructionByte)));
  buffer->setByteEntry(14, reference_tag);
  if (descriptor_length > 0 && object_id >= 0) {
    (void)javacard_framework_Util_arrayCopyNonAtomic(reference_buffer, 0, buffer,
                                                     15, descriptor_length);
  } else {
    buffer->setByteEntry(15, reference_buffer->getByteEntry(0));
    buffer->setByteEntry(16, reference_buffer->getByteEntry(1));
  }
  setOutputLength(receiver, apdu, response_length);
  succeed(receiver, apdu);
  return TRUE;
}

} // namespace jcvm

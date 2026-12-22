package pico.jcvm.rommask.jcaparser.mask;

/*-
 * #%L
 * Java Card RomMask Generator
 * %%
 * Copyright (C) 2020 National Cybersecurity Agency of France (ANSSI)
 * %%
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 * #L%
 */

import pico.jcvm.rommask.jcaparser.JCAClassMethodSignature;
import pico.jcvm.rommask.jcaparser.JCAType;
import pico.jcvm.rommask.jcaparser.Type;
import pico.jcvm.rommask.jcaparser.jcaconverter.JCANativeMethod;
import pico.jcvm.rommask.jcaparser.JCAClass;
import pico.jcvm.rommask.jcaparser.JCAClassField;
import pico.jcvm.rommask.jcaparser.JCAClassMethod;
import pico.jcvm.rommask.jcaparser.JCAAccessor;
import pico.jcvm.rommask.jcaparser.JCAFile;
import pico.jcvm.rommask.jcaparser.JCAInterface;
import pico.jcvm.rommask.jcaparser.JCAObject;

import java.io.PrintWriter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Class to write native function header. This file must be link to the JCVM to have callback to the native area.
 *
 * @author Guillaume Bouffard
 */
public class JCNativeFunctions {

    /**
     * Starting package value for the JCVM starter
     */
    private final short startingPackageIndex;

    /**
     * Starting class value for the JCVM starter
     */
    private final short startingClassIndex;

    /**
     * Starting method value for the JCVM starter
     */
    private final short startingMethodIndex;

    /**
     * List of native method to implement
     */
    private ArrayList<JCANativeMethod> nativeMethods;

    private boolean usesOwnedReferences(JCANativeMethod method) {
        return "java/lang".equals(method.getPackageName())
                && ("Object/equals(Ljava/lang/Object;)Z".equals(method.getSignature().getFullName())
                    || "Object/<init>()V".equals(method.getSignature().getFullName()));
    }

    private String nativeFunctionName(JCANativeMethod method) {
        String methodName = method.getSignature().getName().replace("/", "_");
        // JCA signatures may include the owning class in getName(), e.g.
        // "KeyPair/<init>". C++ identifiers and generated macro names cannot
        // contain angle brackets, so normalize the constructor token anywhere
        // in the fully-qualified method name.
        methodName = methodName.replace("<init>", "init");
        if ("pico/jcvm/runtime".equals(method.getPackageName())) {
            return "runtime_" + methodName;
        }
        return method.getPackageName().replace("/", "_") + "_" + methodName;
    }

    // Review finding #2: natives that return a JCRE global array (the APDU
    // buffer) must keep its global reference, so store guards still apply.
    private boolean returnsGlobalArray(JCANativeMethod method) {
        String signature = method.getSignature().getFullName();
        if ("javacard/framework".equals(method.getPackageName())) {
            return "APDU/getBuffer()[B".equals(signature)
                    || "APDU/getCurrentAPDUBuffer()[B".equals(signature);
        }
        return "pico/jcvm/runtime".equals(method.getPackageName())
                && "RuntimeBridge/getAPDUBuffer()[B".equals(signature);
    }

    private boolean returnsTransientArray(JCANativeMethod method) {
        if ("javacard/framework".equals(method.getPackageName())) {
            switch (method.getSignature().getFullName()) {
                case "JCSystem/makeTransientBooleanArray(SB)[Z":
                case "JCSystem/makeTransientByteArray(SB)[B":
                case "JCSystem/makeTransientShortArray(SB)[S":
                case "JCSystem/makeTransientObjectArray(SB)[Ljava/lang/Object;":
                    return true;
                default:
                    return false;
            }
        }
        if (!"pico/jcvm/runtime".equals(method.getPackageName())) {
            return false;
        }
        switch (method.getSignature().getFullName()) {
            case "RuntimeBridge/makeTransientBooleanArray(SB)[Z":
            case "RuntimeBridge/makeTransientByteArray(SB)[B":
            case "RuntimeBridge/makeTransientShortArray(SB)[S":
            case "RuntimeBridge/makeTransientIntArray(SB)[I":
            case "RuntimeBridge/makeTransientObjectArray(SB)[Ljava/lang/Object;":
                return true;
            default:
                return false;
        }
    }

    private boolean usesRawArrayArguments(JCANativeMethod method) {
        String name = nativeFunctionName(method);
        String signature = method.getSignature().getFullName();
        if ("javacard/framework".equals(method.getPackageName())
                && ("AID/equals([BSB)Z".equals(signature)
                || "AID/partialEquals([BSB)Z".equals(signature))) {
            return true;
        }
        // OwnerPIN (INV-03): check passes the reference on to an overriding
        // checkPIN, and the arrays are checked where the former Java bodies
        // first used them (after the durable decrement, after the length check).
        // OneShot members whose API body only throws ILLEGAL_USE (INV-03):
        // the refusal comes before, and regardless of, any array argument.
        if (("javacard/security".equals(method.getPackageName())
                && ("MessageDigest$OneShot/update([BSS)V".equals(signature)
                || "InitializedMessageDigest$OneShot/update([BSS)V".equals(signature)
                || "Signature$OneShot/update([BSS)V".equals(signature)
                || "Signature$OneShot/beginVerify([BSS)S".equals(signature)
                || "Signature$OneShot/sign([BSS[BS[SS)S".equals(signature)
                || "Signature$OneShot/verify([BSS)Z".equals(signature)))
                || ("javacardx/crypto".equals(method.getPackageName())
                && "Cipher$OneShot/update([BSS[BS)S".equals(signature))) {
            return true;
        }
        // GPSystem.setATRHistBytes (INV-03) refuses without reading the buffer.
        if ("org/globalplatform".equals(method.getPackageName())
                && "GPSystem/setATRHistBytes([BSB)Z".equals(signature)) {
            return true;
        }
        // Applet.install (INV-03) never reads its arguments: the default
        // install refuses with SW_FUNC_NOT_SUPPORTED even for a null array.
        return name.equals("javacard_framework_Applet_install")
                || name.equals("javacard_framework_OwnerPINxWithPredecrementImpl_check")
                || name.equals("javacard_framework_OwnerPINxWithPredecrementImpl_update")
                || name.equals("javacard_framework_OwnerPIN_check")
                || name.equals("javacard_framework_OwnerPIN_checkPIN")
                || name.equals("javacard_framework_OwnerPIN_update");
    }

    /** Parsed ROM packages in the exact order embedded in the mask. */
    private List<JCAFile> romPackages;

    /**
     * Class constructor
     *
     * @param nativeMethods        native methods to implement
     * @param startingPackageIndex Package index where the starting method is located
     * @param startingClassIndex   Class index where the starting method is located
     * @param startingMethodIndex  Starting method index
     * @param romPackages          Parsed ROM packages in mask order
     */
    public JCNativeFunctions(ArrayList<JCANativeMethod> nativeMethods,
                             short startingPackageIndex, short startingClassIndex,
                             short startingMethodIndex,
                             List<JCAFile> romPackages) {
        this.nativeMethods = nativeMethods;
        this.romPackages = romPackages;

        this.startingPackageIndex = startingPackageIndex;
        this.startingClassIndex = startingClassIndex;
        this.startingMethodIndex = startingMethodIndex;
    }

    /**
     * Writing C-Header file with:
     * - The list of native method to implemnet
     * - Constant for the JCVM
     * - native call method
     *
     * @param out stream to write the C-header
     */
    public void writeCHeader(PrintWriter out) {

        out.write("/*\n");
        out.write(" * This file was automatically generated.\n");
        out.write(" *\n");
        out.write(" * description: definition callJCNativeMethod to execute native method from JCVM.\n");
        out.write("*/\n");

        out.write("#ifndef JC_JNI\n");
        out.write("#define JC_JNI\n\n");
        // Includes
        out.write("#include \"types.hpp\"\n");
        out.write("#include \"context.hpp\"\n");
        out.write("#include \"jc_types/jc_array.hpp\"\n");
        out.write("#include \"jc_types/jc_array_type.hpp\"\n");
        out.write("#include \"deselect_transient_access.hpp\"\n");
        out.write("\n");

        out.write("/* STARTING METHOD PARAMETERS */\n");
        out.write("#define STARTING_JAVACARD_PACKAGE 0x" + String.format("%02X", this.startingPackageIndex) + "\n");
        out.write("#define STARTING_JAVACARD_CLASS   0x" + String.format("%02X", this.startingClassIndex) + "\n");
        // XXX: +1 because of class constructor
        out.write("#define STARTING_JAVACARD_METHOD  0x" + String.format("%02X", this.startingMethodIndex + 1) + "\n\n");

        writeRomClassMetadata(out);

        // Writing namespace
        out.write("namespace jcvm {\n");

        out.write("/* METHOD SIGNATURES TO IMPLEMENT */\n");

        for (int index = 0; index < this.nativeMethods.size(); index++) {
            JCANativeMethod method = this.nativeMethods.get(index);
            JCAClassMethodSignature signature = method.getSignature();

            out.write("extern ");

            // Printing the ret type
            JCAType ret = signature.getReturnType();
            if (ret.isArray()) {
                out.write("std::shared_ptr<JC_Array> ");
            } else {
                switch (ret.getType()) {
                    case BYTE:
                        out.write("jbyte_t ");
                        break;
                    case BOOLEAN:
                        out.write("jbool_t ");
                        break;
                    case SHORT:
                        out.write("jshort_t ");
                        break;
                    case INT:
                        out.write("jint_t ");
                        break;
                    case REFERENCE:
                        out.write("jref_t ");
                        break;
                    default:
                        out.write("void ");
                        break;
                }
            }

            // Printing the method name
            out.write(nativeFunctionName(method));

            // Printing the params type
            out.write("(");
            ArrayList<JCAType> params = signature.getParameters();
            if (!method.isStatic()) {
                out.write(usesOwnedReferences(method) ? "Stack::ReferenceValue" : "jref_t");
                if (!params.isEmpty()) {
                    out.write(", ");
                }
            }
            for (int pindex = 0; pindex < params.size(); pindex++) {
                JCAType param = params.get(pindex);

                if (param.isArray()) {
                    out.write(usesRawArrayArguments(method) ? "jref_t" : "std::shared_ptr<JC_Array>");
                } else {
                    switch (param.getType()) {
                        case BYTE:
                            out.write("jbyte_t");
                            break;
                        case BOOLEAN:
                            out.write("jbool_t");
                            break;
                        case SHORT:
                            out.write("jshort_t");
                            break;
                        case INT:
                            out.write("jint_t");
                            break;
                        case REFERENCE:
                            out.write(usesOwnedReferences(method) ? "Stack::ReferenceValue" : "jref_t");
                            break;
                    }
                }

                if ((pindex + 1) < params.size()) {
                    out.write(", ");
                }
            }
            out.write(");\n");
        }

        out.write("\n");

        out.write("/* CONSTANTS */\n");
        // find the longest word
        int length = 0;
        ArrayList<String> names = new ArrayList<>();
        for (int index = 0; index < this.nativeMethods.size(); index++) {
            JCANativeMethod method = this.nativeMethods.get(index);
            String name = nativeFunctionName(method);

            // Adding parameters in the function name
            ArrayList<JCAType> params = method.getSignature().getParameters();

            if (params.size() > 0) {
                name += "_";

                for (JCAType param : params) {

                    if (param.isArray()) {
                        name += "_Array_";
                    }

                    switch (param.getType()) {
                        case INT:
                            name += "I";
                            break;
                        case BYTE:
                            name += "B";
                            break;
                        case VOID:
                            name += "V";
                            break;
                        case SHORT:
                            name += "S";
                            break;
                        case BOOLEAN:
                            name += "Z";
                            break;
                        case REFERENCE:
                            name += "Object";
                            break;
                        default:
                    }
                }
            }

            names.add(name);

            if (name.length() > length) {
                length = name.length();
            }
        }

        // Writing defines
        for (int index = 0; index < names.size(); index++) {
            String name = names.get(index);
            out.write("#define " + String.format("%-" + length + "s", name.toUpperCase()) + "  " + String.format("0x%04X", index));
            out.write("\n");
        }
        out.write("\n\n");

        out.write("void callJCNativeMethod(Context& context, jshort_t index, Context* native_receiver_context) {\n");

        out.write("  Stack& stack = context.getStack();\n");
        out.write("  Heap& heap = context.getHeap();\n");
        out.write("  bool native_receiver_scope_entered = false;\n");
        out.write("  try {\n");

        // Writing switch case-statement
        out.write("  switch(index) {\n");
        for (int index = 0; index < this.nativeMethods.size(); index++) {
            JCANativeMethod method = this.nativeMethods.get(index);
            String name = nativeFunctionName(method);
            out.write("    case " + names.get(index).toUpperCase() + ": {\n");
            out.write("      // Calling the method " + method.getSignature().getReturnType() + " " + method.getPackageName() + "." + method.getSignature().getFullName().replace("/", ".") + "\n");

            // Pass nullable arrays to the natives that handle null themselves.
            boolean rawArrayArguments = usesRawArrayArguments(method);
            ArrayList<JCAType> params = method.getSignature().getParameters();
            for (int pindex = params.size() - 1; pindex >= 0; pindex--) {
                JCAType param = params.get(pindex);

                // Check the receiver before converting any array arguments.
                // All OneShot parameters occupy one stack word.
                if (pindex == params.size() - 1 && name.contains("$OneShot_")
                        && params.stream().anyMatch(JCAType::isArray)) {
                    out.write("      runtime_RuntimeBridge_oneShotDelegate(stack.get_Pushed_Reference("
                            + (params.size() + 1) + "));\n");
                }
                if (pindex == 0 && name.equals("javacard_framework_Applet_register")) {
                    out.write("      extern void checkAppletRegistrationLength(jbyte_t);\n");
                    out.write("      checkAppletRegistrationLength(param_02);\n");
                }
                out.write("      ");
                if (param.isArray()) {
                    out.write("jref_t ");
                } else {
                    switch (param.getType()) {
                        case BYTE:
                            out.write("jbyte_t ");
                            break;
                        case BOOLEAN:
                            out.write("jbool_t ");
                            break;
                        case SHORT:
                            out.write("jshort_t ");
                            break;
                        case INT:
                            out.write("jint_t ");
                            break;
                        case REFERENCE:
                            out.write(usesOwnedReferences(method) ? "Stack::ReferenceValue " : "jref_t ");
                            break;
                    }
                }
                out.write("param_" + String.format("%02x", pindex) + " = ");

                if (param.isArray()) {
                    out.write("stack.pop_Reference();\n");
                    if (rawArrayArguments) {
                        continue;
                    }
                    out.write("      auto array_" + String.format("%02x", pindex) +
                            "= heap.getArray(" + "param_" + String.format("%02x", pindex) + ");\n");
                    // FW-25 (review #9): natives must not touch a CLEAR_ON_DESELECT
                    // array outside its selected context.
                    out.write("      checkDeselectTransientAccess(Context::getActiveContext(), *array_" +
                            String.format("%02x", pindex) + ");\n");
                    out.write("      if(array_" + String.format("%02x", pindex) + "->getType() != ");
                    switch (param.getType()) {
                        case BYTE:
                            out.write("JAVA_ARRAY_T_BYTE) {\n");
                            break;
                        case BOOLEAN:
                            out.write("JAVA_ARRAY_T_BOOLEAN) {\n");
                            break;
                        case SHORT:
                            out.write("JAVA_ARRAY_T_SHORT) {\n");
                            break;
                        case INT:
                            out.write("JAVA_ARRAY_T_INT) {\n");
                            break;
                        case REFERENCE:
                            out.write("JAVA_ARRAY_T_REFERENCE) {\n");
                            break;
                    }
                    out.write("        throw Exceptions::SecurityException;\n");
                    out.write("      }\n");
                } else {
                    switch (param.getType()) {
                        case BYTE:
                            out.write("stack.pop_Byte();\n");
                            break;
                        case BOOLEAN:
                            out.write("byte2bool(stack.pop_Byte());\n");
                            break;
                        case SHORT:
                            out.write("stack.pop_Short();\n");
                            break;
                        case INT:
                            out.write("stack.pop_Int();\n");
                            break;
                        case REFERENCE:
                            if (usesOwnedReferences(method)) {
                                out.write("stack.pop_ReferenceValue();\n");
                            } else {
                                out.write("stack.pop_Reference();\n");
                                // Raw object handles have no owner provenance in native C++.
                                // Fail closed until object arguments carry their owner heap.
                                out.write("      if (native_receiver_context != nullptr && !param_" +
                                        String.format("%02x", pindex) +
                                        ".isNullPointer()) throw Exceptions::SecurityException;\n");
                            }
                            break;
                    }
                }
            }

            if (!method.isStatic()) {
                out.write(usesOwnedReferences(method)
                        ? "      auto native_receiver = stack.pop_ReferenceValue();\n"
                        : "      jref_t native_receiver = stack.pop_NativeReceiverReference();\n");
            }

            out.write("\n");
            if (!method.isStatic()) {
                if (usesOwnedReferences(method)) {
                    // Identity natives normalize current-owner tags in the caller package.
                    out.write("      Context::ActiveScope native_receiver_scope(context);\n");
                } else {
                    out.write("      native_receiver_scope_entered = native_receiver_context != nullptr;\n");
                    out.write("      Context::ActiveScope native_receiver_scope(native_receiver_context != nullptr ? *native_receiver_context : context);\n");
                }
            }

            JCAType returnType = method.getSignature().getReturnType();
            if (returnType.getType() != Type.VOID) {
                out.write("      auto ret = " + name + "(");
            } else {
                out.write("      " + name + "(");
            }

            if (!method.isStatic()) {
                out.write("native_receiver");
                if (!params.isEmpty()) {
                    out.write(", ");
                }
            }

            for (int pindex = 0; pindex < params.size(); pindex++) {
                if (params.get(pindex).isArray() && !rawArrayArguments) {
                    out.write("array_" + String.format("%02x", pindex));
                } else {
                    out.write("param_" + String.format("%02x", pindex));
                }

                if (pindex + 1 < params.size()) {
                    out.write(", ");
                }
            }
            out.write(");\n");
            if (!method.isStatic() && !usesOwnedReferences(method)) {
                out.write("      native_receiver_scope_entered = false;\n");
            }

            if (returnType.isArray()) {
                if (returnsGlobalArray(method)) {
                    out.write("    auto retRef = Heap::globalArrayResult(ret);\n");
                } else if (returnsTransientArray(method)) {
                    out.write("    auto retRef = heap.addTransientArrayResult(*ret);\n");
                } else {
                    out.write("    auto retRef = heap.addArray(*ret);\n");
                }
                out.write("    stack.push_Reference(retRef);\n");
            } else {
                switch (returnType.getType()) {
                    case BYTE:
                        out.write("    stack.push_Byte(ret);\n");
                        break;
                    case BOOLEAN:
                        out.write("    stack.push_Byte(ret);\n");
                        break;
                    case SHORT:
                        out.write("    stack.push_Short(ret);\n");
                        break;
                    case INT:
                        out.write("    stack.push_Int(ret);\n");
                        break;
                    case REFERENCE:
                        out.write("    stack.push_Reference(ret);\n");
                        break;
                }
            }

            out.write("      break;\n");
            out.write("    }\n");
        }
        out.write("  }\n");
        out.write("  } catch (...) {\n");
        out.write("    if (native_receiver_scope_entered) {\n");
        out.write("      context.adoptPendingExceptionReasonsFrom(*native_receiver_context);\n");
        out.write("    }\n");
        out.write("    throw;\n");
        out.write("  }\n");

        out.write("}\n");

        out.write("} /* jcvm */\n");

        out.write("\n#endif /* JC_JNI */\n");
    }

    /** Emit stable package, class, and instance-field indexes for native APIs. */
    private void writeRomClassMetadata(PrintWriter out) {
        out.write("/* ROM class metadata for native C++ Java Card API implementations */\n");
        for (int packageIndex = 0; packageIndex < romPackages.size(); packageIndex++) {
            JCAFile packageFile = romPackages.get(packageIndex);
            String packageName = macroName(packageFile.getName());
            out.write("#define ROM_PACKAGE_INDEX_" + packageName + " 0x" +
                    String.format("%02X", packageIndex) + "\n");

            int classIndex = 0;
            for (JCAObject object : packageFile.getClaz().getClasses()) {
                if (object instanceof JCAInterface) {
                    // INV-03 interface re-entry (Dispatcher -> Service): the
                    // interface export token and its method tokens.
                    String interfaceMacro = packageName + "_" + macroName(object.getName());
                    out.write("#define ROM_INTERFACE_EXPORT_TOKEN_" + interfaceMacro + " 0x" +
                            String.format("%02X", object.getToken()) + "\n");
                    for (JCAClassMethod method : object.getMethods()) {
                        if (!method.isHasToken()) {
                            continue;
                        }
                        out.write("#define ROM_INTERFACE_METHOD_TOKEN_" + interfaceMacro + "_" +
                                macroName(method.getMethodSignature().getFullName()) + " 0x" +
                                String.format("%02X", method.getMethodToken()) + "\n");
                    }
                    continue;
                }
                if (!(object instanceof JCAClass)) {
                    continue;
                }

                JCAClass classInfo = (JCAClass) object;
                String classMacro = packageName + "_" + macroName(classInfo.getName());
                out.write("#define ROM_CLASS_INDEX_" + classMacro + " 0x" +
                        String.format("%02X", classIndex) + "\n");
                out.write("#define ROM_CLASS_EXPORT_TOKEN_" + classMacro + " 0x" +
                        String.format("%02X", classInfo.getToken()) + "\n");
                for (JCAClassField field : classInfo.getFields()) {
                    if (field.isStatic()) {
                        continue;
                    }
                    out.write("#define ROM_FIELD_INDEX_" + classMacro + "_" +
                            macroName(field.getName()) + " 0x" +
                            String.format("%02X", field.getFieldToken()) + "\n");
                }
                // INV-03 re-entry: public and protected virtual method tokens,
                // keyed by name and descriptor (native_reentry.cpp).
                for (JCAClassMethod method : classInfo.getMethods()) {
                    if (method.isStatic() || !method.isHasToken()) {
                        continue;
                    }
                    JCAAccessor accessor = method.getAccessor();
                    if (accessor != JCAAccessor.PUBLIC && accessor != JCAAccessor.PROTECTED) {
                        continue;
                    }
                    String name = method.getMethodSignature().getName();
                    if (name.contains("<")) {
                        continue;
                    }
                    out.write("#define ROM_VIRTUAL_TOKEN_" + classMacro + "_" +
                            macroName(method.getMethodSignature().getFullName()) + " 0x" +
                            String.format("%02X", method.getMethodToken()) + "\n");
                }
                classIndex++;
            }
        }
        out.write("\n");
    }

    private static String macroName(String value) {
        return value.replace('/', '_').replace('.', '_').replace('$', '_')
                .replaceAll("[^A-Za-z0-9_]", "_").toUpperCase(Locale.ROOT);
    }
}

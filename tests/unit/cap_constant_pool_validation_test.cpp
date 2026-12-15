#include "../../src/cap_constant_pool_validation.hpp"

#include <cstdio>

int main() {
  unsigned int passed = 0;
  unsigned int failed = 0;
  const auto check = [&passed, &failed](const bool condition,
                                        const char *name) {
    std::printf("TEST:%s %s\n", condition ? "PASS" : "FAIL", name);
    condition ? ++passed : ++failed;
  };

  const uint8_t empty[] = {0, 0};
  check(jcvm::cap_constant_pool_validation::valid_payload(empty,
                                                          sizeof(empty)),
        "empty constant pool is valid");

  const uint8_t all_known_tags[] = {
      0, 6, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0,
      0, 4, 0, 0, 0, 5, 0, 0, 0, 6, 0, 0, 0};
  check(jcvm::cap_constant_pool_validation::valid_payload(
            all_known_tags, sizeof(all_known_tags)),
        "all six defined reference tags are accepted");

  const uint8_t unknown_tag[] = {0, 1, 7, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_payload(unknown_tag,
                                                           sizeof(unknown_tag)),
        "unknown tag rejected");

  const uint8_t zero_tag[] = {0, 1, 0, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_payload(zero_tag,
                                                           sizeof(zero_tag)),
        "zero tag rejected");

  const uint8_t truncated_entry[] = {0, 1, 1, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_payload(
            truncated_entry, sizeof(truncated_entry)),
        "truncated entry rejected");

  const uint8_t extra_entry[] = {0, 0, 1, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_payload(extra_entry,
                                                           sizeof(extra_entry)),
        "unaccounted entry bytes rejected");

  check(!jcvm::cap_constant_pool_validation::valid_payload(nullptr, 2),
        "null payload rejected");

  const uint8_t external_records[] = {
      1, 0x81, 0, 0, 2, 0x81, 0, 0, 3, 0x81, 0, 0,
      4, 0x81, 0, 0, 5, 0x81, 0, 0, 6, 0x81, 0, 0};
  check(jcvm::cap_constant_pool_validation::valid_import_tokens(
            external_records, 6, 2),
        "all six external reference kinds accept declared import token");
  check(!jcvm::cap_constant_pool_validation::valid_import_tokens(
            external_records, 6, 1),
        "out-of-range external import token rejected");

  // G10: package-visible virtual method token (bit 7) in an external ref.
  const uint8_t external_package_method[] = {3, 0x81, 0, 0x85};
  check(!jcvm::cap_constant_pool_validation::valid_import_tokens(
            external_package_method, 1, 2),
        "external package-private virtual method token rejected");
  const uint8_t internal_package_method[] = {3, 0x00, 0x10, 0x85};
  check(jcvm::cap_constant_pool_validation::valid_import_tokens(
            internal_package_method, 1, 0),
        "internal package-private virtual method token accepted");
  const uint8_t external_static_high_token[] = {6, 0x81, 0, 0x85};
  check(jcvm::cap_constant_pool_validation::valid_import_tokens(
            external_static_high_token, 1, 2),
        "external static method token range is checked at INSTALL, not here");
  const uint8_t internal_record[] = {1, 0x7f, 0, 0};
  check(jcvm::cap_constant_pool_validation::valid_import_tokens(
            internal_record, 1, 0),
        "internal reference does not require an import entry");
  check(!jcvm::cap_constant_pool_validation::valid_import_tokens(nullptr, 1,
                                                                 0),
        "missing entry storage rejected");
  check(jcvm::cap_constant_pool_validation::valid_export_class_token(0, 1),
        "first exported class token accepted");
  check(!jcvm::cap_constant_pool_validation::valid_export_class_token(1, 1),
        "export token at class count rejected");
  check(!jcvm::cap_constant_pool_validation::valid_export_class_token(255,
                                                                      255),
        "maximum byte token rejected for 255 exports");
  check(jcvm::cap_constant_pool_validation::valid_export_member_token(0, 1),
        "first exported member token accepted");
  check(!jcvm::cap_constant_pool_validation::valid_export_member_token(2, 2),
        "member token at member count rejected");
  uint8_t class_record_starts[1u << 13] = {};
  class_record_starts[2 / 8] |= static_cast<uint8_t>(1u << (2 & 7));
  class_record_starts[7 / 8] |= static_cast<uint8_t>(1u << (7 & 7));
  const uint8_t class_component_payload[] = {0, 0, 0, 0, 0, 0, 0, 0xc0};
  const uint8_t export_class_at_record_start[] = {1, 0, 2, 0, 0};
  check(jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            export_class_at_record_start,
            sizeof(export_class_at_record_start), class_record_starts,
            class_component_payload, sizeof(class_component_payload), false),
        "Export class offset at a Class record start accepted");
  const uint8_t library_export_with_all_public_classes[] = {
      2, 0, 2, 0, 0, 0, 7, 0, 0};
  const uint8_t descriptor_with_two_public_classes[] = {
      2, 0, 1, 0, 2, 0, 0, 0, 0, 0,
      1, 0x41, 0, 7, 0, 0, 0, 0, 0};
  check(jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            library_export_with_all_public_classes,
            sizeof(library_export_with_all_public_classes),
            class_record_starts, class_component_payload,
            sizeof(class_component_payload), false,
            descriptor_with_two_public_classes,
            sizeof(descriptor_with_two_public_classes)),
        "library Export includes each public Descriptor class");
  check(!jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            export_class_at_record_start, sizeof(export_class_at_record_start),
            class_record_starts, class_component_payload,
            sizeof(class_component_payload), false,
            descriptor_with_two_public_classes,
            sizeof(descriptor_with_two_public_classes)),
        "library Export cannot omit a public Descriptor class");
  const uint8_t descriptor_with_package_private_class[] = {
      2, 0, 1, 0, 2, 0, 0, 0, 0, 0,
      0xff, 0, 0, 7, 0, 0, 0, 0, 0};
  check(jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            export_class_at_record_start, sizeof(export_class_at_record_start),
            class_record_starts, class_component_payload,
            sizeof(class_component_payload), false,
            descriptor_with_package_private_class,
            sizeof(descriptor_with_package_private_class)),
        "library Export does not require package-private Descriptor classes");
  const uint8_t export_class_inside_record[] = {1, 0, 3, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            export_class_inside_record, sizeof(export_class_inside_record),
            class_record_starts, class_component_payload,
            sizeof(class_component_payload), false),
        "Export class offset inside a Class record rejected");
  const uint8_t export_class_outside_component[] = {1, 0, 8, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            export_class_outside_component,
            sizeof(export_class_outside_component), class_record_starts,
            class_component_payload, sizeof(class_component_payload), false),
        "Export class offset beyond the Class component rejected");
  const uint8_t export_class_without_classes[] = {0};
  check(!jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            export_class_without_classes, sizeof(export_class_without_classes),
            class_record_starts, class_component_payload,
            sizeof(class_component_payload), false),
        "empty Export component rejected");
  const uint8_t export_interface_at_record_start[] = {1, 0, 7, 0, 0};
  check(jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            export_interface_at_record_start,
            sizeof(export_interface_at_record_start), class_record_starts,
            class_component_payload, sizeof(class_component_payload), true),
        "applet Export accepts shareable interface with no static members");
  check(!jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            export_class_at_record_start, sizeof(export_class_at_record_start),
            class_record_starts, class_component_payload,
            sizeof(class_component_payload), true),
        "applet Export rejects a class");
  const uint8_t duplicate_export_class_target[] = {
      2, 0, 2, 0, 0, 0, 2, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            duplicate_export_class_target,
            sizeof(duplicate_export_class_target), class_record_starts,
            class_component_payload, sizeof(class_component_payload), false),
        "Export class tokens cannot target the same Class record");
  const uint8_t export_interface_with_field[] = {1, 0, 7, 1, 0};
  check(!jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            export_interface_with_field, sizeof(export_interface_with_field),
            class_record_starts, class_component_payload,
            sizeof(class_component_payload), false),
        "interface Export rejects static fields");
  const uint8_t nonshareable_class_payload[] = {0, 0, 0, 0, 0, 0, 0, 0x80};
  check(!jcvm::cap_constant_pool_validation::valid_export_class_offsets(
            export_interface_at_record_start,
            sizeof(export_interface_at_record_start), class_record_starts,
            nonshareable_class_payload, sizeof(nonshareable_class_payload),
            true),
        "applet Export rejects non-shareable interface");
  check(jcvm::cap_constant_pool_validation::valid_instance_field_token(
            2, 5, 3, 2),
        "instance field token within declared layout accepted");
  check(!jcvm::cap_constant_pool_validation::valid_instance_field_token(
            5, 5, 3, 2),
        "instance field token at declared size rejected");
  check(!jcvm::cap_constant_pool_validation::valid_instance_field_token(
            0, 5, 6, 0),
        "invalid reference-token layout rejected");
  check(jcvm::cap_constant_pool_validation::valid_instance_field_token(
            0, 1, 0xff, 0),
        "primitive-only instance layout accepts no-reference sentinel");
  check(!jcvm::cap_constant_pool_validation::valid_instance_field_token(
            0, 1, 0xfe, 0),
        "invalid empty reference-token layout rejected");
  check(!jcvm::cap_constant_pool_validation::valid_instance_field_token(
            0, 1, 0xff, 1),
        "no-reference sentinel rejected when reference fields are declared");
  const uint8_t internal_member_records[] = {
      5, 0, 0, 3, 6, 0, 0, 7, 5, 0x80, 0, 0};
  check(jcvm::cap_constant_pool_validation::valid_internal_member_offsets(
            internal_member_records, 3, 4, 2, 8),
        "internal static member offsets within component accepted");
  const uint8_t out_of_range_internal_field[] = {5, 0, 0, 4};
  check(!jcvm::cap_constant_pool_validation::valid_internal_member_offsets(
            out_of_range_internal_field, 1, 4, 0, 0),
        "internal static field offset at image size rejected");
  const uint8_t last_valid_internal_method[] = {6, 0, 0, 10};
  check(jcvm::cap_constant_pool_validation::valid_internal_member_offsets(
            last_valid_internal_method, 1, 0, 2, 8),
        "last one-based method offset within method area accepted");
  const uint8_t out_of_range_internal_method[] = {6, 0, 0, 11};
  check(!jcvm::cap_constant_pool_validation::valid_internal_member_offsets(
            out_of_range_internal_method, 1, 0, 2, 8),
        "internal static method offset beyond component rejected");
  const uint8_t handler_table_internal_method[] = {6, 0, 0, 2};
  check(!jcvm::cap_constant_pool_validation::valid_internal_member_offsets(
            handler_table_internal_method, 1, 0, 2, 8),
        "internal static method offset in handler table rejected");
  check(!jcvm::cap_constant_pool_validation::valid_internal_member_offsets(
            nullptr, 1, 0, 0, 0),
        "missing internal member records rejected");
  check(jcvm::cap_constant_pool_validation::valid_internal_class_token(
            4, 8, true, false, true),
        "internal class reference to class record accepted");
  check(jcvm::cap_constant_pool_validation::valid_internal_class_token(
            2, 8, true, true, false),
        "generic internal class reference to interface accepted");
  check(!jcvm::cap_constant_pool_validation::valid_internal_class_token(
            2, 8, true, true, true),
        "class-only internal reference to interface rejected");
  check(!jcvm::cap_constant_pool_validation::valid_internal_class_token(
            3, 8, false, false, false),
        "internal reference into record body rejected");
  check(!jcvm::cap_constant_pool_validation::valid_internal_class_token(
            8, 8, true, false, false),
        "internal class reference at component size rejected");
  const uint8_t internal_static_method[] = {6, 0, 0, 0x17};
  const uint8_t descriptor_for_method_0x17[] = {
      1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x17,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(jcvm::cap_constant_pool_validation::
            valid_descriptor_static_method_offsets(
                internal_static_method, 1, descriptor_for_method_0x17,
                sizeof(descriptor_for_method_0x17)),
        "Descriptor method offset accepts internal StaticMethodref");
  const uint8_t descriptor_method_in_abstract_class[] = {
      1, 0, 0x81, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x17,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(jcvm::cap_constant_pool_validation::
            valid_descriptor_static_method_offsets(
                internal_static_method, 1, descriptor_method_in_abstract_class,
                sizeof(descriptor_method_in_abstract_class)),
        "StaticMethodref target listed under an abstract class accepted");
  const uint8_t descriptor_with_different_method[] = {
      1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x18,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::
            valid_descriptor_static_method_offsets(
                internal_static_method, 1, descriptor_with_different_method,
                sizeof(descriptor_with_different_method)),
        "Descriptor rejects StaticMethodref without matching method offset");
  check(!jcvm::cap_constant_pool_validation::
            valid_descriptor_static_method_offsets(
                internal_static_method, 1, descriptor_for_method_0x17, 10),
        "truncated Descriptor method record rejected");
  // Inventory G8: invokespecial resolves the declaring class from the record
  // that lists the target, so that record must be an internal class record.
  const uint8_t descriptor_method_in_interface[] = {
      1, 0, 0x40, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x17,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::
            valid_descriptor_static_method_offsets(
                internal_static_method, 1, descriptor_method_in_interface,
                sizeof(descriptor_method_in_interface)),
        "StaticMethodref target listed under an interface record rejected");
  const uint8_t descriptor_method_in_external_class[] = {
      1, 0, 0, 0x81, 0x02, 0, 0, 0, 0, 1, 0, 0, 0, 0x17,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::
            valid_descriptor_static_method_offsets(
                internal_static_method, 1, descriptor_method_in_external_class,
                sizeof(descriptor_method_in_external_class)),
        "StaticMethodref target listed under an external class record rejected");
  const uint8_t descriptor_with_duplicate_method[] = {
      1, 0, 0, 0, 0, 0, 0, 0, 0, 2,
      0, 0, 0, 0x17, 0, 0, 0, 0, 0, 0, 0, 0,
      0, 0, 0, 0x17, 0, 0, 0, 0, 0, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::
            valid_descriptor_static_method_offsets(
                internal_static_method, 1, descriptor_with_duplicate_method,
                sizeof(descriptor_with_duplicate_method)),
        "StaticMethodref target listed twice is rejected");
  check(jcvm::cap_constant_pool_validation::
            valid_descriptor_static_method_offsets(
                nullptr, 0, descriptor_for_method_0x17, 10),
        "Descriptor is not walked without internal StaticMethodrefs");

  const uint8_t one_exported_method[] = {1, 0, 0, 0, 1, 0, 3};
  const uint8_t method_stream[] = {0, 0, 0, 0};
  const uint8_t descriptor_for_exported_method[] = {
      1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 9, 0, 3,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(jcvm::cap_constant_pool_validation::valid_export_offsets(
            one_exported_method, sizeof(one_exported_method), 4, 2,
            method_stream, sizeof(method_stream),
            descriptor_for_exported_method,
            sizeof(descriptor_for_exported_method)),
        "all Export offsets resolve within component bounds and Descriptor");
  const uint8_t descriptor_for_virtual_exported_method[] = {
      1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 3,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            one_exported_method, sizeof(one_exported_method), 4, 2,
            method_stream, sizeof(method_stream),
            descriptor_for_virtual_exported_method,
            sizeof(descriptor_for_virtual_exported_method)),
        "Export static method cannot target a virtual Descriptor method");
  const uint8_t descriptor_for_different_exported_token[] = {
      1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 1, 9, 0, 3,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            one_exported_method, sizeof(one_exported_method), 4, 2,
            method_stream, sizeof(method_stream),
            descriptor_for_different_exported_token,
            sizeof(descriptor_for_different_exported_token)),
        "Export static method token must match its Descriptor token");
  const uint8_t descriptor_for_different_exported_class[] = {
      1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 0, 9, 0, 3,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            one_exported_method, sizeof(one_exported_method), 4, 2,
            method_stream, sizeof(method_stream),
            descriptor_for_different_exported_class,
            sizeof(descriptor_for_different_exported_class)),
        "Export class token must map to its Descriptor class");
  const uint8_t descriptor_with_wrong_export_class_offset[] = {
      1, 0, 1, 0, 1, 0, 0, 0, 0, 1, 0, 9, 0, 3,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            one_exported_method, sizeof(one_exported_method), 4, 2,
            method_stream, sizeof(method_stream),
            descriptor_with_wrong_export_class_offset,
            sizeof(descriptor_with_wrong_export_class_offset)),
        "Export class target must match its Descriptor class reference");
  // CAPIN-01: an exported static-field offset must be a visible, static,
  // internal Descriptor field of the same class with the same token.
  const uint8_t export_with_static_field[] = {1, 0, 0, 1, 1, 0, 2, 0, 3};
  const auto with_field = [&](const uint8_t flags, const uint8_t ref_tag,
                              const uint8_t offset_low, const uint8_t token) {
    return std::array<uint8_t, 29>{
        1, 0, 1, 0, 0, 0, 0, 1, 0, 1,
        token, flags, ref_tag, 0, offset_low, 0, 0,
        0, 9, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0};
  };
  const auto accepts_field = [&](const std::array<uint8_t, 29> &descriptor) {
    return jcvm::cap_constant_pool_validation::valid_export_offsets(
        export_with_static_field, sizeof(export_with_static_field), 4, 2,
        method_stream, sizeof(method_stream), descriptor.data(),
        descriptor.size());
  };
  check(accepts_field(with_field(0x09, 0, 2, 0)),
        "Export static field matches a public static Descriptor field");
  check(accepts_field(with_field(0x0C, 0, 2, 0)),
        "Export static field may be a protected static Descriptor field");
  check(!accepts_field(with_field(0x09, 0, 3, 0)),
        "Export static field offset must equal the Descriptor field offset");
  check(!accepts_field(with_field(0x01, 0, 2, 0)),
        "Export static field cannot be a non-static Descriptor field");
  check(!accepts_field(with_field(0x0A, 0, 2, 0)),
        "Export static field cannot be a private Descriptor field");
  check(!accepts_field(with_field(0x09, 0x80, 2, 0)),
        "Export static field cannot be an external Descriptor field");
  check(!accepts_field(with_field(0x09, 0, 2, 1)),
        "Export static field token must match its Descriptor field token");
  // CAPIN-12 C12-06: every visible static Descriptor field must be exported.
  const uint8_t export_without_static_field[] = {1, 0, 0, 0, 1, 0, 3};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            export_without_static_field, sizeof(export_without_static_field),
            4, 2, method_stream, sizeof(method_stream),
            with_field(0x09, 0, 2, 0).data(), 29),
        "Export must list a visible static Descriptor field");
  check(jcvm::cap_constant_pool_validation::valid_export_offsets(
            export_without_static_field, sizeof(export_without_static_field),
            4, 2, method_stream, sizeof(method_stream),
            with_field(0x0A, 0, 2, 0).data(), 29),
        "Export may omit a private static Descriptor field");
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            export_without_static_field, sizeof(export_without_static_field),
            4, 2, method_stream, sizeof(method_stream),
            with_field(0x09, 0x80, 2, 0).data(), 29),
        "C12R2-04: an omitted visible static field cannot hide behind an external kind");
  check(jcvm::cap_constant_pool_validation::valid_export_offsets(
            export_without_static_field, sizeof(export_without_static_field),
            4, 2, method_stream, sizeof(method_stream),
            with_field(0x0A, 0x80, 2, 0).data(), 29),
        "an omitted private static field is not covered whatever its kind");
  const uint8_t descriptor_for_nonpublic_export_class[] = {
      1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 9, 0, 3,
      0, 0, 0, 0, 0, 0, 0, 0};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            one_exported_method, sizeof(one_exported_method), 4, 2,
            method_stream, sizeof(method_stream),
            descriptor_for_nonpublic_export_class,
            sizeof(descriptor_for_nonpublic_export_class)),
        "Exported class must be public in its Descriptor");
  const uint8_t exported_field_out_of_range[] = {1, 0, 0, 1, 0, 4};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            exported_field_out_of_range, sizeof(exported_field_out_of_range),
            4, 2, method_stream, sizeof(method_stream)),
        "unreferenced exported static field outside image rejected");
  const uint8_t duplicate_exported_field_offsets[] = {
      1, 0, 2, 2, 0, 0, 1, 0, 1};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            duplicate_exported_field_offsets,
            sizeof(duplicate_exported_field_offsets), 4, 2, method_stream,
            sizeof(method_stream)),
        "static field tokens cannot target the same image offset");
  // CAPIN-12 C12-02: the static array initializer must match the Descriptor
  // field type. One class, one static internal field at image offset 0 whose
  // type is the type_desc at offset 0, then a type table with one nibble.
  const auto array_init_case = [&](const uint8_t tag, const uint8_t nibble,
                                   const uint8_t type_high,
                                   const uint8_t type_low = 2,
                                   const uint8_t base = 0xff) {
    const uint8_t static_payload[] = {0, 2, 0, 1, 0, 1,
                                      tag, 0, 1, 0x11, 0, 0, 0, 0, 0, 0};
    const uint8_t descriptor[] = {
        1, 0, 1, 0, 0, 0, 0, 1, 0, 0,
        0, 0x09, 0, 0, 0, type_high, type_low,
        0, 0,  // no constant-pool type entries
        1, static_cast<uint8_t>(nibble << 4)};
    return jcvm::cap_constant_pool_validation::
        valid_static_array_initializer_types(
            static_payload, sizeof(static_payload), descriptor,
            sizeof(descriptor), base);
  };
  check(array_init_case(3, 0xB, 0), "byte[] initializer matches byte[] field");
  check(!array_init_case(3, 0xC, 0),
        "byte[] initializer rejected for a short[] field");
  check(!array_init_case(3, 0xA, 0),
        "byte[] initializer rejected for a boolean[] field");
  check(!array_init_case(2, 0xB, 0),
        "boolean[] initializer rejected for a byte[] field");
  check(!array_init_case(3, 0xE, 0),
        "primitive initializer rejected for a reference-array field");
  check(array_init_case(3, 0xB, 0, 0),
        "type offsets counted from the constant-pool entries are accepted too");
  check(!array_init_case(3, 0xC, 0, 0),
        "byte[] initializer rejected for a short[] field in either base");
  check(array_init_case(3, 0xB, 0x80),
        "primitive-typed Descriptor fields are skipped by the check");
  // CAPIN-12 C12R2-03: with a parser-selected base only that base counts. The
  // type table is [count 0][byte[] entry at 2]: type 2 matches counted from the
  // table start (base 0), type 0 matches counted from 2 bytes later (base 2).
  check(array_init_case(3, 0xB, 0, 2, 0), "selected base 0 accepts a base-0 match");
  check(!array_init_case(3, 0xB, 0, 0, 0),
        "selected base 0 rejects a field that only matches counted from base 2");
  check(array_init_case(3, 0xB, 0, 0, 2), "selected base 2 accepts a base-2 match");
  check(!array_init_case(3, 0xB, 0, 2, 2),
        "selected base 2 rejects a field that only matches counted from base 0");
  check(array_init_case(3, 0xB, 0, 2, 0xff) && array_init_case(3, 0xB, 0, 0, 0xff),
        "an ambiguous base (0xFF) keeps accepting either reading");
  const uint8_t duplicate_exported_method_offsets[] = {
      1, 0, 2, 0, 2, 0, 3, 0, 3};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            duplicate_exported_method_offsets,
            sizeof(duplicate_exported_method_offsets), 4, 2, method_stream,
            sizeof(method_stream)),
        "static method tokens cannot target the same method offset");
  const uint8_t exported_method_out_of_range[] = {
      1, 0, 0, 0, 1, 0xff, 0xff};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            exported_method_out_of_range,
            sizeof(exported_method_out_of_range), 4, 2, method_stream,
            sizeof(method_stream)),
        "unreferenced exported static method beyond component rejected");
  const uint8_t exported_method_not_in_descriptor[] = {
      1, 0, 0, 0, 1, 0, 4};
  check(!jcvm::cap_constant_pool_validation::valid_export_offsets(
            exported_method_not_in_descriptor,
            sizeof(exported_method_not_in_descriptor), 4, 2, method_stream,
            sizeof(method_stream), descriptor_for_exported_method,
            sizeof(descriptor_for_exported_method)),
        "Export method offset must identify a Descriptor method record");

  unsigned int resolved_external_tokens = 0;
  check(jcvm::cap_constant_pool_validation::validate_external_class_tokens(
            external_records, 6,
            [&resolved_external_tokens](uint8_t kind, uint8_t package_token,
                                        uint8_t class_token,
                                        uint8_t member_token) {
              ++resolved_external_tokens;
              return kind >= 1 && kind <= 6 && package_token == 1 &&
                     class_token == 0 && member_token == 0;
            }) &&
            resolved_external_tokens == 6,
        "all external reference kinds invoke export validation");
  check(!jcvm::cap_constant_pool_validation::validate_external_class_tokens(
            external_records, 6,
            [](uint8_t, uint8_t, uint8_t, uint8_t) { return false; }),
        "unresolved external export token rejected");

  {
    using jcvm::cap_constant_pool_validation::valid_static_method_ref_uses;
    check(valid_static_method_ref_uses(1, true, false),
          "invokestatic use resolves through the static remap");
    check(!valid_static_method_ref_uses(1, false, true),
          "invokestatic use is not admitted by the constructor remap alone");
    check(valid_static_method_ref_uses(2, false, true),
          "invokespecial use resolves through the constructor remap");
    check(!valid_static_method_ref_uses(2, true, false),
          "invokespecial use is not admitted by the static remap alone");
    check(!valid_static_method_ref_uses(3, true, false) &&
              !valid_static_method_ref_uses(3, false, true) &&
              valid_static_method_ref_uses(3, true, true),
          "an entry used by both opcodes needs both remaps");
    check(valid_static_method_ref_uses(0, false, true) &&
              !valid_static_method_ref_uses(0, false, false),
          "an uninvoked entry needs either remap");
  }

  std::printf("TEST:SUMMARY pass=%u fail=%u\n", passed, failed);
  return failed == 0 ? 0 : 1;
}

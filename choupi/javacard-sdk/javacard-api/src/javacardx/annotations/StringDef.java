/*
 * Copyright (c) 2020, National Cybersecurity Agency of France (ANSSI)
 * Copyright (c) 2026 Petr Svenda
 * SPDX-License-Identifier: MIT
 *
 * Java Card API stub for the pico-jcvm ROM: declarations, constants and
 * this project's method bodies. See LICENSE.txt.
 */

package javacardx.annotations;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;

@Retention(RetentionPolicy.SOURCE)
public @interface StringDef {
  String name();

  String value() default "";

  String reference() default "";
}

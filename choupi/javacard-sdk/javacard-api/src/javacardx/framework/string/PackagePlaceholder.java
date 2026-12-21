/*
 * INV-03 (user decision 2026-12-21, EXT_REQUESTS
 * INV03-EXTENSION-PACKAGES-20261220): javacardx.framework.string is not offered.
 * The package keeps its ROM index, so the indices of later ROM packages and of
 * objects that installed applets store stay valid. This interface carries no
 * code (public only so the package keeps an Export component); the ROM keeps
 * no implementation of the package.
 */
package javacardx.framework.string;

public interface PackagePlaceholder {}

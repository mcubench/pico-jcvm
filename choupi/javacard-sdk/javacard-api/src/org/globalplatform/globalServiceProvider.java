/*
 * INV-03 compatibility shell (INV03-GP-API-20261220, review
 * INV03-REVIEW-20261221 D2). The legacy GlobalPlatform registry was removed,
 * but this public class keeps its export class token so that GPSystem keeps
 * token 12 and CAPs built against earlier ROM exports still link GPSystem.
 * It has no members; the private constructor is native and does nothing.
 */
package org.globalplatform;

public final class globalServiceProvider {
  private globalServiceProvider() {}
}

// SPDX-License-Identifier: MIT
// Shared Zero-Dependency XML AST, W3C XSD QName/IDREF & Safe Traversal Helpers (CWE-436 SSOT)

export const BPMN_NS = 'http://www.omg.org/spec/BPMN/20100524/MODEL';
export const DMN15_NS = 'https://www.omg.org/spec/DMN/20230324/MODEL/';
export const XML_NCNAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]*$/;
export const XSD_DOUBLE_RE = /^[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?$/;

/**
 * Validates an xsd:IDREF attribute value (local NCName, never a prefixed QName).
 */
export function validateIdRef(rawRef) {
  const s = String(rawRef ?? '').trim();
  if (!s) return { ok: false, reason: 'empty', local: '' };
  if (!XML_NCNAME_RE.test(s)) return { ok: false, reason: 'invalid_ncname', local: '' };
  return { ok: true, reason: null, local: s };
}

/**
 * Unified W3C XSD QName resolver shared across validate-models, render-di-svg, dmn-evaluator, and event-log-miner.
 * Enforces strict XML NCName syntax on both prefix and localName (CWE-436 SSOT).
 */
export function resolveXmlQName(node, rawRef, { expectedTargetNs = '', allowModelNsForUnprefixed = null } = {}) {
  const s = String(rawRef ?? '').trim();
  if (!s) return { ok: false, reason: 'empty', local: '', uri: '' };
  const idx = s.indexOf(':');
  if (idx === -1) {
    if (!XML_NCNAME_RE.test(s)) {
      return { ok: false, reason: 'invalid_ncname', local: '', uri: '' };
    }
    const defNs = node?.inScopeNs?.[''] ?? '';
    if (expectedTargetNs && defNs && defNs !== expectedTargetNs && (!allowModelNsForUnprefixed || defNs !== allowModelNsForUnprefixed)) {
      return { ok: false, reason: 'wrong_default_namespace', local: s, uri: defNs };
    }
    return { ok: true, reason: null, local: s, uri: defNs || expectedTargetNs };
  }
  const prefix = s.slice(0, idx);
  const local = s.slice(idx + 1);
  if (!prefix || !local || local.includes(':') || !XML_NCNAME_RE.test(prefix) || !XML_NCNAME_RE.test(local)) {
    return { ok: false, reason: 'malformed_qname', local: '', uri: '' };
  }
  const uri = node?.inScopeNs?.[prefix];
  if (!uri) {
    return { ok: false, reason: 'undeclared_prefix', local, uri: '', prefix };
  }
  if (expectedTargetNs && uri !== expectedTargetNs) {
    return { ok: false, reason: 'wrong_namespace', local, uri, prefix };
  }
  return { ok: true, reason: null, local, uri, prefix };
}

/**
 * Safe canonical AST walker that prunes <extensionElements> and <documentation>/<description>
 * in BPMN/DMN namespaces by default to prevent CWE-436 interpretation conflicts.
 */
export function walkAst(node, visitor, { skipExtensionElements = true, skipDocumentation = true } = {}) {
  if (!node || typeof node !== 'object') return;
  if (
    skipExtensionElements &&
    node.localName === 'extensionElements' &&
    (node.namespaceUri === BPMN_NS || node.namespaceUri === DMN15_NS)
  ) {
    return;
  }
  if (
    skipDocumentation &&
    ((node.namespaceUri === BPMN_NS && node.localName === 'documentation') ||
      (node.namespaceUri === DMN15_NS && (node.localName === 'description' || node.localName === 'documentation')))
  ) {
    return;
  }
  visitor(node);
  for (const ch of node.children ?? []) {
    walkAst(ch, visitor, { skipExtensionElements, skipDocumentation });
  }
}

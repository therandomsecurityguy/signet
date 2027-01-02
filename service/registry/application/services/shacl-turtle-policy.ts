/**
 * Authored-Turtle policy shapes: registration-time parsing and validation.
 *
 * Policies can be registered as W3C SHACL Turtle instead of the legacy JSON
 * shape document. Registration enforces the registry's authoring
 * conventions (v1) so execution-time translation is deterministic and
 * safe:
 *
 * - shapes target publications with `sh:targetClass` over the registry's
 *   entity-type IRIs (`urn:sg:entity-type:<TYPE>`); explicit node targeting
 *   (`sh:targetNode`, `sh:targetObjectsOf`, `sh:targetSubjectsOf`) is
 *   rejected — the validator injects `sh:targetNode` for the focus
 *   publication so edge targets are never validated incidentally;
 * - `sh:path` must be a simple property (`urn:sg:property:*`) or predicate
 *   (`urn:sg:predicate:*`) IRI;
 * - `sh:pattern` is accepted but executed by the registry's RE2 layer
 *   (backtracking JS RegExp engines are ReDoS-unsafe): the pattern is
 *   compiled with RE2 at registration so invalid or Perl-only syntax is
 *   rejected before the policy is stored, and stripped from the shapes
 *   before engine execution.
 */

import { Parser, Store, type Term } from 'n3';
import { RE2JS } from 're2js';

import { SG_PREDICATE_PREFIX, SG_PROPERTY_PREFIX } from './sg-vocabulary.js';

const SHACL_NS = 'http://www.w3.org/ns/shacl#';
const SHNEX_NS = 'http://www.w3.org/ns/shacl-node-expr#';
const SHNEX_EXISTS = `${SHNEX_NS}exists`;
const SHNEX_IF = `${SHNEX_NS}if`;
const SHNEX_THEN = `${SHNEX_NS}then`;
const SHNEX_ELSE = `${SHNEX_NS}else`;
const SHNEX_DISTINCT = `${SHNEX_NS}distinct`;
const SHNEX_REMOVE = `${SHNEX_NS}remove`;
const SHNEX_NODES = `${SHNEX_NS}nodes`;
const SHNEX_COUNT = `${SHNEX_NS}count`;
const SHNEX_PATH_VALUES = `${SHNEX_NS}pathValues`;
const SHNEX_FOCUS_NODE = `${SHNEX_NS}focusNode`;
const SHNEX_VAR = `${SHNEX_NS}var`;
const SHNEX_CONCAT = `${SHNEX_NS}concat`;
const SHNEX_FILTER_SHAPE = `${SHNEX_NS}filterShape`;
const SHNEX_INSTANCES_OF = `${SHNEX_NS}instancesOf`;
const SHNEX_MIN = `${SHNEX_NS}min`;
const SHNEX_MAX = `${SHNEX_NS}max`;
const SHNEX_SUM = `${SHNEX_NS}sum`;
const SHNEX_LIMIT = `${SHNEX_NS}limit`;
const SHNEX_OFFSET = `${SHNEX_NS}offset`;
const SHNEX_ORDER_BY = `${SHNEX_NS}orderBy`;
const SHNEX_DESC = `${SHNEX_NS}desc`;
const SHNEX_FLAT_MAP = `${SHNEX_NS}flatMap`;
const SHNEX_FIND_FIRST = `${SHNEX_NS}findFirst`;
const SHNEX_MATCH_ALL = `${SHNEX_NS}matchAll`;
const SHNEX_NODES_MATCHING = `${SHNEX_NS}nodesMatching`;
const SHNEX_CONFORMS_TO_SHAPE = `${SHNEX_NS}conformsToShape`;
const SHNEX_ARG = `${SHNEX_NS}arg`;

const SH_THIS = `${SHACL_NS}this`;
const DEACTIVATED = `${SHACL_NS}deactivated`;
const TARGET_CLASS = `${SHACL_NS}targetClass`;
const TARGET_NODE = `${SHACL_NS}targetNode`;
const TARGET_OBJECTS_OF = `${SHACL_NS}targetObjectsOf`;
const TARGET_SUBJECTS_OF = `${SHACL_NS}targetSubjectsOf`;
const PATH = `${SHACL_NS}path`;
const INVERSE_PATH = `${SHACL_NS}inversePath`;
const ALTERNATIVE_PATH = `${SHACL_NS}alternativePath`;
const ZERO_OR_MORE_PATH = `${SHACL_NS}zeroOrMorePath`;
const ONE_OR_MORE_PATH = `${SHACL_NS}oneOrMorePath`;
const ZERO_OR_ONE_PATH = `${SHACL_NS}zeroOrOnePath`;
const NODE_EXPRESSION_PATH_OPERATORS = new Set([
  INVERSE_PATH,
  ALTERNATIVE_PATH,
  ZERO_OR_MORE_PATH,
  ONE_OR_MORE_PATH,
  ZERO_OR_ONE_PATH,
]);
const EXPRESSION = `${SHACL_NS}expression`;
const NODE_BY_EXPRESSION = `${SHACL_NS}nodeByExpression`;
const BODY_EXPRESSION = `${SHACL_NS}bodyExpression`;
const KEY_PARAMETER = `${SHACL_NS}keyParameter`;
const NAMED_PARAMETER_EXPRESSION_FUNCTION = `${SHACL_NS}NamedParameterExpressionFunction`;
const LIST_PARAMETER_EXPRESSION_FUNCTION = `${SHACL_NS}ListParameterExpressionFunction`;
const RDFS_NS = 'http://www.w3.org/2000/01/rdf-schema#';
const UNION = `${SHACL_NS}union`;
const INTERSECTION = `${SHACL_NS}intersection`;
const FILTER_SHAPE = `${SHACL_NS}filterShape`;
const NODES = `${SHACL_NS}nodes`;
const MESSAGE = `${SHACL_NS}message`;
const RDF_NS = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#';
const RDF_FIRST = `${RDF_NS}first`;
const RDF_REST = `${RDF_NS}rest`;
const RDF_NIL = `${RDF_NS}nil`;
const SPARQL_NODE_EXPR_NS = 'http://www.w3.org/ns/sparql#';
const SPARQL_NODE_EXPRESSION_FUNCTIONS: Record<string, { min: number; max: number }> = {
  abs: { min: 1, max: 1 },
  bound: { min: 1, max: 1 },
  ceil: { min: 1, max: 1 },
  coalesce: { min: 1, max: 64 },
  concat: { min: 2, max: 64 },
  contains: { min: 2, max: 2 },
  datatype: { min: 1, max: 1 },
  day: { min: 1, max: 1 },
  divide: { min: 2, max: 2 },
  'encode-for-uri': { min: 1, max: 1 },
  equals: { min: 2, max: 2 },
  floor: { min: 1, max: 1 },
  'greater-than': { min: 2, max: 2 },
  'greater-than-or-equal': { min: 2, max: 2 },
  hasLang: { min: 1, max: 1 },
  hours: { min: 1, max: 1 },
  if: { min: 3, max: 3 },
  iri: { min: 1, max: 1 },
  isBlank: { min: 1, max: 1 },
  isIRI: { min: 1, max: 1 },
  isLiteral: { min: 1, max: 1 },
  isNumeric: { min: 1, max: 1 },
  isURI: { min: 1, max: 1 },
  lang: { min: 1, max: 1 },
  langMatches: { min: 2, max: 2 },
  lcase: { min: 1, max: 1 },
  'less-than': { min: 2, max: 2 },
  'less-than-or-equal': { min: 2, max: 2 },
  'logical-and': { min: 2, max: 2 },
  'logical-not': { min: 1, max: 1 },
  'logical-or': { min: 2, max: 2 },
  md5: { min: 1, max: 1 },
  minutes: { min: 1, max: 1 },
  month: { min: 1, max: 1 },
  multiply: { min: 2, max: 2 },
  'not-equals': { min: 2, max: 2 },
  plus: { min: 2, max: 2 },
  round: { min: 1, max: 1 },
  sameTerm: { min: 2, max: 2 },
  sameValue: { min: 2, max: 2 },
  seconds: { min: 1, max: 1 },
  sha1: { min: 1, max: 1 },
  sha256: { min: 1, max: 1 },
  sha384: { min: 1, max: 1 },
  sha512: { min: 1, max: 1 },
  str: { min: 1, max: 1 },
  strafter: { min: 2, max: 2 },
  strbefore: { min: 2, max: 2 },
  strdt: { min: 2, max: 2 },
  strends: { min: 2, max: 2 },
  strlang: { min: 2, max: 2 },
  strlen: { min: 1, max: 1 },
  strstarts: { min: 2, max: 2 },
  substr: { min: 2, max: 3 },
  subtract: { min: 2, max: 2 },
  timezone: { min: 1, max: 1 },
  tz: { min: 1, max: 1 },
  ucase: { min: 1, max: 1 },
  'unary-minus': { min: 1, max: 1 },
  'unary-plus': { min: 1, max: 1 },
  uri: { min: 1, max: 1 },
  year: { min: 1, max: 1 },
};
const REFUSED_SPARQL_NODE_EXPRESSION_FUNCTIONS: Record<string, string> = {
  regex: 'regex evaluation is owned by the RE2-backed sh:pattern constraint (backtracking SPARQL regex is ReDoS-unsafe)',
  replace: 'regex evaluation is owned by the RE2-backed sh:pattern constraint (backtracking SPARQL regex is ReDoS-unsafe)',
  bnode: 'non-deterministic SPARQL functions are refused in deterministic governance node expressions',
  now: 'non-deterministic SPARQL functions are refused in deterministic governance node expressions',
  rand: 'non-deterministic SPARQL functions are refused in deterministic governance node expressions',
  uuid: 'non-deterministic SPARQL functions are refused in deterministic governance node expressions',
  struuid: 'non-deterministic SPARQL functions are refused in deterministic governance node expressions',
  hasLangdir: 'the runtime RDF term model does not support RDF 1.2 base-direction literals',
  langdir: 'the runtime RDF term model does not support RDF 1.2 base-direction literals',
  strlangdir: 'the runtime RDF term model does not support RDF 1.2 base-direction literals',
  isTriple: 'the runtime RDF term model does not support RDF 1.2 triple terms',
  subject: 'the runtime RDF term model does not support RDF 1.2 triple terms',
  predicate: 'the runtime RDF term model does not support RDF 1.2 triple terms',
  object: 'the runtime RDF term model does not support RDF 1.2 triple terms',
  triple: 'the runtime RDF term model does not support RDF 1.2 triple terms',
};
const CUSTOM_FUNCTION_RESERVED_NAMESPACES = [
  SHACL_NS,
  SHNEX_NS,
  RDF_NS,
  RDFS_NS,
  SPARQL_NODE_EXPR_NS,
];

const XSD_STRING = 'http://www.w3.org/2001/XMLSchema#string';
const XSD_INTEGER = 'http://www.w3.org/2001/XMLSchema#integer';
const XSD_BOOLEAN = 'http://www.w3.org/2001/XMLSchema#boolean';
const RDF_LANG_STRING = `${RDF_NS}langString`;
const PATTERN = `${SHACL_NS}pattern`;
const SPARQL = `${SHACL_NS}sparql`;
const SELECT = `${SHACL_NS}select`;
const PREFIXES = `${SHACL_NS}prefixes`;
const DECLARE = `${SHACL_NS}declare`;
const DECLARE_PREFIX = `${SHACL_NS}prefix`;
const DECLARE_NAMESPACE = `${SHACL_NS}namespace`;
const PROPERTY = `${SHACL_NS}property`;
const NODE_SHAPE = `${SHACL_NS}NodeShape`;
const PROPERTY_SHAPE = `${SHACL_NS}PropertyShape`;
const NODE_CONSTRAINT = `${SHACL_NS}node`;
const AND = `${SHACL_NS}and`;
const OR = `${SHACL_NS}or`;
const XONE = `${SHACL_NS}xone`;
const NOT = `${SHACL_NS}not`;
const QUALIFIED_VALUE_SHAPE = `${SHACL_NS}qualifiedValueShape`;
const CONDITION = `${SHACL_NS}condition`;
const TARGET = `${SHACL_NS}target`;
const SUBJECT = `${SHACL_NS}subject`;
const PREDICATE = `${SHACL_NS}predicate`;
const OBJECT = `${SHACL_NS}object`;
const CONSTRUCT = `${SHACL_NS}construct`;
const ASK = `${SHACL_NS}ask`;
const RULE = `${SHACL_NS}rule`;
const FUNCTION = `${SHACL_NS}function`;
const PARAMETER = `${SHACL_NS}parameter`;
const CONSTRAINT_COMPONENT = `${SHACL_NS}ConstraintComponent`;
const NODE_VALIDATOR = `${SHACL_NS}nodeValidator`;
const PROPERTY_VALIDATOR = `${SHACL_NS}propertyValidator`;
const VALIDATOR = `${SHACL_NS}validator`;
const TRIPLE_RULE = `${SHACL_NS}TripleRule`;
const SPARQL_RULE = `${SHACL_NS}SPARQLRule`;
const SPARQL_FUNCTION = `${SHACL_NS}SPARQLFunction`;
const SPARQL_SELECT_VALIDATOR = `${SHACL_NS}SPARQLSelectValidator`;
const SPARQL_ASK_VALIDATOR = `${SHACL_NS}SPARQLAskValidator`;
const RDF_TYPE_PREDICATE = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#type';
const ANY_URI = 'http://www.w3.org/2001/XMLSchema#anyURI';

/**
 * Features that nothing executes. `sh:rule`, `sh:function`, custom
 * constraint components, and the bounded `sh:expression` node-expression
 * subset are executed by the SHACL-AF runtime sidecar (registration accepts
 * them; validation fails closed when no runtime is configured). JS-based
 * features stay permanently refused for governance policy packages: silent
 * non-execution would read as "conforms", never acceptable for a governance
 * gate, and arbitrary JavaScript is not a safe deterministic management-plane
 * evaluator. The structured refusal code is `SHACL_JS_UNSUPPORTED` (see
 * docs/shacl-node-expression-compatibility.md).
 */
const UNEXECUTED_FEATURES: Array<{ predicate: string; label: string; code?: string }> = [
  { predicate: `${SHACL_NS}js`, label: 'sh:js (JavaScript-based constraints)', code: 'SHACL_JS_UNSUPPORTED' },
  { predicate: `${SHACL_NS}jsFunctionName`, label: 'sh:jsFunctionName (JavaScript-based constraints)', code: 'SHACL_JS_UNSUPPORTED' },
  { predicate: `${SHACL_NS}jsLibrary`, label: 'sh:jsLibrary (JavaScript-based constraints)', code: 'SHACL_JS_UNSUPPORTED' },
  { predicate: `${SHACL_NS}jsLibraryURL`, label: 'sh:jsLibraryURL (JavaScript-based constraints)', code: 'SHACL_JS_UNSUPPORTED' },
];
const SHACL_JS_TYPE_IRIS = new Set([
  `${SHACL_NS}JSConstraint`,
  `${SHACL_NS}JSRule`,
  `${SHACL_NS}JSFunction`,
  `${SHACL_NS}JSExecutable`,
  `${SHACL_NS}JSValidator`,
]);
const SUPPORTED_SHNEX_PREDICATES = new Set([
  SHNEX_EXISTS,
  SHNEX_IF,
  SHNEX_THEN,
  SHNEX_ELSE,
  SHNEX_DISTINCT,
  SHNEX_REMOVE,
  SHNEX_NODES,
  SHNEX_COUNT,
  SHNEX_PATH_VALUES,
  SHNEX_FOCUS_NODE,
  SHNEX_VAR,
  SHNEX_CONCAT,
  SHNEX_FILTER_SHAPE,
  SHNEX_INSTANCES_OF,
  SHNEX_MIN,
  SHNEX_MAX,
  SHNEX_SUM,
  SHNEX_LIMIT,
  SHNEX_OFFSET,
  SHNEX_ORDER_BY,
  SHNEX_DESC,
  SHNEX_FLAT_MAP,
  SHNEX_FIND_FIRST,
  SHNEX_MATCH_ALL,
  SHNEX_NODES_MATCHING,
  SHNEX_CONFORMS_TO_SHAPE,
  SHNEX_ARG,
]);

const MAX_NODE_EXPRESSION_DEPTH = 16;
const MAX_NODE_EXPRESSION_UNION_DEPTH = 8;
const MAX_NODE_EXPRESSION_PATH_DEPTH = 8;
const MAX_NODE_EXPRESSION_LIST_ITEMS = 64;
const MAX_NODE_EXPRESSION_FUNCTION_ARGS = 32;
const MAX_NODE_EXPRESSION_VISITS = 1024;
const MAX_NODE_BY_EXPRESSION_VALUES = 64;
const FILTER_SHAPE_TARGET_PREDICATES = [
  TARGET_CLASS,
  TARGET_NODE,
  TARGET_OBJECTS_OF,
  TARGET_SUBJECTS_OF,
  TARGET,
];
const FILTER_SHAPE_DIRECT_LINK_PREDICATES = [
  PROPERTY,
  NODE_CONSTRAINT,
  NOT,
  QUALIFIED_VALUE_SHAPE,
  CONDITION,
];
const FILTER_SHAPE_LIST_LINK_PREDICATES = [AND, OR, XONE];

function assertSparqlTextSafe(selectText: string, context: string): void {
  if (selectText.trim().length === 0) {
    throw new TurtlePolicyError(`${context} SPARQL must be a non-empty string.`);
  }
  // The SPARQL engines (in-process and the pyshacl runtime) execute
  // REGEX()/REPLACE() with a backtracking regex — the same ReDoS class
  // deliberately banned from sh:pattern (which stays RE2-owned). Regex work
  // belongs in sh:pattern.
  const regexFunction = /\b(REGEX|REPLACE)\s*\(/i.exec(selectText);
  if (regexFunction) {
    const name = regexFunction[1]!.toUpperCase();
    throw new TurtlePolicyError(
      `${context} uses ${name}() in SPARQL: the engines execute it with a backtracking regex (ReDoS-unsafe). Use the RE2-backed sh:pattern constraint for regex checks.`,
    );
  }
  // pyshacl refuses SERVICE in sh:sparql constraints but EXECUTES it from
  // sh:SPARQLRule constructs (probe-proven outbound request = SSRF); the
  // runtime rejects it before execution, and registration refuses it so a
  // registered policy can never rely on federation.
  const withoutComments = selectText.replace(/#[^\n]*/g, '');
  if (/\bservice\b/i.test(selectText) || /\bservice\b/i.test(withoutComments)) {
    throw new TurtlePolicyError(
      `${context} uses SPARQL SERVICE (federated queries): not supported — validation must never perform outbound requests.`,
    );
  }
}

function validateSparqlBlock(store: Store, block: Term, context: string): void {
  const queryPredicates = [SELECT, CONSTRUCT, ASK];
  const queryQuads = queryPredicates.flatMap((predicate) =>
    store.getQuads(block, predicate, null, null).filter((quad) => quad.object.termType === 'Literal'),
  );
  if (queryQuads.length === 0) {
    throw new TurtlePolicyError(`${context} requires a sh:select, sh:construct, or sh:ask string.`);
  }
  for (const queryQuad of queryQuads) {
    assertSparqlTextSafe(queryQuad.object.value, context);
  }
  for (const prefixesQuad of store.getQuads(block, PREFIXES, null, null)) {
    const declarations = store.getQuads(prefixesQuad.object, DECLARE, null, null);
    if (declarations.length === 0) {
      throw new TurtlePolicyError(
        `${context} sh:prefixes must reference a node with sh:declare [ sh:prefix ... ; sh:namespace ... ] declarations.`,
      );
    }
    for (const declaration of declarations) {
      const prefixQuad = store.getQuads(declaration.object, DECLARE_PREFIX, null, null)[0];
      const namespaceQuad = store.getQuads(declaration.object, DECLARE_NAMESPACE, null, null)[0];
      const namespaceValid =
        namespaceQuad &&
        ((namespaceQuad.object.termType === 'Literal' && namespaceQuad.object.datatype?.value === ANY_URI) ||
          namespaceQuad.object.termType === 'NamedNode');
      if (!prefixQuad || prefixQuad.object.termType !== 'Literal' || !namespaceValid) {
        throw new TurtlePolicyError(
          `${context} sh:declare entries need a sh:prefix string and an xsd:anyURI sh:namespace.`,
        );
      }
    }
  }
}

function typeOf(store: Store, node: Term): string[] {
  return store.getQuads(node, RDF_TYPE_PREDICATE, null, null).map((quad) => quad.object.value);
}

/** pyshacl derives parameter/function variable names from the sh:path local
 * name; fragment- or path-derived IRIs are required. */
function validateParameterPaths(store: Store): void {
  for (const parameterQuad of store.getQuads(null, PARAMETER, null, null)) {
    const paths = store.getQuads(parameterQuad.object, PATH, null, null);
    if (paths.length !== 1 || paths[0]?.object.termType !== 'NamedNode') {
      throw new TurtlePolicyError(
        'SHACL-AF sh:parameter nodes must declare exactly one IRI sh:path.',
      );
    }
    const pathIri = paths[0].object.value;
    if (!pathIri.includes('#') && !pathIri.includes('/')) {
      throw new TurtlePolicyError(
        `SHACL-AF sh:parameter path ${pathIri} must be localname-derivable (contain a '#' fragment or a '/' segment); the runtime derives variable names from it.`,
      );
    }
  }
}

function validateRules(store: Store): void {
  for (const ruleQuad of store.getQuads(null, RULE, null, null)) {
    const ruleTypes = typeOf(store, ruleQuad.object);
    const isTripleRule = ruleTypes.includes(TRIPLE_RULE);
    const isSparqlRule = ruleTypes.includes(SPARQL_RULE);
    if (!isTripleRule && !isSparqlRule) {
      throw new TurtlePolicyError(
        `Rule on shape ${ruleQuad.subject.value} must be a sh:TripleRule or sh:SPARQLRule (JS rules are not executed).`,
      );
    }
    if (isSparqlRule) {
      validateSparqlBlock(store, ruleQuad.object, `Rule on shape ${ruleQuad.subject.value}`);
    }
  }
}

function validateFunctions(store: Store): void {
  const functionNodes = new Map<string, Term>();
  for (const functionQuad of store.getQuads(null, FUNCTION, null, null)) {
    if (!typeOf(store, functionQuad.object).includes(SPARQL_FUNCTION)) {
      throw new TurtlePolicyError(
        `Function ${functionQuad.object.value} must be typed sh:SPARQLFunction.`,
      );
    }
    functionNodes.set(`${functionQuad.object.termType}:${functionQuad.object.value}`, functionQuad.object);
  }
  for (const typedFunction of store.getQuads(null, RDF_TYPE_PREDICATE, SPARQL_FUNCTION, null)) {
    functionNodes.set(`${typedFunction.subject.termType}:${typedFunction.subject.value}`, typedFunction.subject);
  }
  for (const fn of functionNodes.values()) {
    validateSparqlBlock(store, fn, `Function ${fn.value}`);
    const selects = store.getQuads(fn, SELECT, null, null);
    const asks = store.getQuads(fn, ASK, null, null);
    const constructs = store.getQuads(fn, CONSTRUCT, null, null);
    if (
      constructs.length > 0 ||
      selects.length > 1 ||
      asks.length > 1 ||
      (selects.length === 1) === (asks.length === 1)
    ) {
      throw new TurtlePolicyError(
        `Function ${fn.value} must declare exactly one sh:select or sh:ask (no sh:construct or duplicates); pyshacl SPARQLFunction does not support other shapes.`,
      );
    }
  }
}

function readNodeExpressionList(
  store: Store,
  head: Term,
  context: string,
  label: string,
  maxItems: number,
): Term[] {
  if (head.termType === 'Literal') {
    throw new TurtlePolicyError(`${context} ${label} must be an RDF list, not a literal.`);
  }
  if (head.termType === 'NamedNode' && head.value === RDF_NIL) return [];
  if (head.termType !== 'BlankNode' && head.termType !== 'NamedNode') {
    throw new TurtlePolicyError(`${context} ${label} must be an RDF list.`);
  }
  const seen = new Set<string>();
  const items: Term[] = [];
  let current: Term = head;
  while (!(current.termType === 'NamedNode' && current.value === RDF_NIL)) {
    if (current.termType !== 'BlankNode' && current.termType !== 'NamedNode') {
      throw new TurtlePolicyError(`${context} ${label} RDF list is malformed.`);
    }
    const key = `${current.termType}:${current.value}`;
    if (seen.has(key)) {
      throw new TurtlePolicyError(`${context} ${label} RDF list contains a cycle.`);
    }
    seen.add(key);
    if (items.length >= maxItems) {
      throw new TurtlePolicyError(
        `${context} ${label} exceeds the ${maxItems}-item node-expression limit.`,
      );
    }
    const cellQuads = store.getQuads(current, null, null, null);
    if (
      cellQuads.some(
        (quad) => quad.predicate.value !== RDF_FIRST && quad.predicate.value !== RDF_REST,
      )
    ) {
      throw new TurtlePolicyError(
        `${context} ${label} RDF list cells must declare only rdf:first and rdf:rest.`,
      );
    }
    const first = store.getQuads(current, RDF_FIRST, null, null);
    const rest = store.getQuads(current, RDF_REST, null, null);
    if (first.length !== 1 || rest.length !== 1) {
      throw new TurtlePolicyError(`${context} ${label} RDF list is malformed.`);
    }
    items.push(first[0]!.object);
    current = rest[0]!.object;
  }
  return items;
}

function validateFilterShape(
  store: Store,
  shapeNode: Term,
  context: string,
  budget: { visits: number },
  label = 'sh:filterShape',
): void {
  if (shapeNode.termType === 'Literal') {
    throw new TurtlePolicyError(`${context} ${label} must reference a shape node, not a literal.`);
  }
  const rootTypes = typeOf(store, shapeNode);
  if (!rootTypes.includes(NODE_SHAPE) || rootTypes.includes(PROPERTY_SHAPE)) {
    throw new TurtlePolicyError(
      `${context} ${label} must be an explicitly typed sh:NodeShape (not a property shape).`,
    );
  }
  if (store.getQuads(shapeNode, PATH, null, null).length > 0) {
    throw new TurtlePolicyError(`${context} filter shape NodeShape must not declare sh:path.`);
  }
  const visited = new Set<string>();
  const stack: Array<{ node: Term; depth: number }> = [{ node: shapeNode, depth: 0 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop()!;
    if (node.termType === 'Literal') {
      throw new TurtlePolicyError(`${context} filter shape graph must not contain literal shape nodes.`);
    }
    const key = `${node.termType}:${node.value}`;
    if (visited.has(key)) continue;
    visited.add(key);
    budget.visits += 1;
    if (budget.visits > MAX_NODE_EXPRESSION_VISITS) {
      throw new TurtlePolicyError(
        `${context} filter-shape graph exceeds the ${MAX_NODE_EXPRESSION_VISITS}-node validation budget.`,
      );
    }
    if (depth > MAX_NODE_EXPRESSION_DEPTH) {
      throw new TurtlePolicyError(
        `${context} filter-shape nesting exceeds the ${MAX_NODE_EXPRESSION_DEPTH}-level limit.`,
      );
    }
    if (store.getQuads(node, DEACTIVATED, null, null).length > 0) {
      throw new TurtlePolicyError(
        `${context} ${label} filter shape must not declare sh:deactivated: deactivated shapes are not evaluated as filters.`,
      );
    }
    if (
      FILTER_SHAPE_TARGET_PREDICATES.some(
        (predicate) => store.getQuads(node, predicate, null, null).length > 0,
      )
    ) {
      throw new TurtlePolicyError(
        `${context} ${label} filter shape must not declare SHACL targets; it is evaluated only as a node filter.`,
      );
    }
    if (store.getQuads(node, PATTERN, null, null).length > 0) {
      throw new TurtlePolicyError(
        `${context} ${label} filter shape must not use sh:pattern: the SHACL-AF runtime does not execute patterns inside filter shapes (RE2 patterns apply only to the validated publication), so a pattern would be silently ignored.`,
      );
    }
    if (store.getQuads(node, RULE, null, null).length > 0) {
      throw new TurtlePolicyError(`${context} ${label} filter shape must not declare sh:rule.`);
    }
    for (const predicate of FILTER_SHAPE_DIRECT_LINK_PREDICATES) {
      for (const quad of store.getQuads(node, predicate, null, null)) {
        stack.push({ node: quad.object, depth: depth + 1 });
      }
    }
    for (const predicate of FILTER_SHAPE_LIST_LINK_PREDICATES) {
      for (const quad of store.getQuads(node, predicate, null, null)) {
        const items = readNodeExpressionList(
          store,
          quad.object,
          context,
          `${predicate.replace(SHACL_NS, 'sh:')} list`,
          MAX_NODE_EXPRESSION_LIST_ITEMS,
        );
        if (items.length === 0) {
          throw new TurtlePolicyError(
            `${context} filter shape ${predicate.replace(SHACL_NS, 'sh:')} list must contain at least one shape.`,
          );
        }
        for (const item of items) stack.push({ node: item, depth: depth + 1 });
      }
    }
  }
}

function readStrictNodeExpressionList(
  store: Store,
  head: Term,
  context: string,
  label: string,
  maxItems: number,
  minItems: number,
): Term[] {
  if (head.termType === 'Literal') {
    throw new TurtlePolicyError(`${context} ${label} must be an RDF list, not a literal.`);
  }
  if (head.termType === 'NamedNode' && head.value === RDF_NIL) {
    if (minItems > 0) {
      throw new TurtlePolicyError(`${context} ${label} must contain at least ${minItems} item(s).`);
    }
    return [];
  }
  if (head.termType !== 'BlankNode' && head.termType !== 'NamedNode') {
    throw new TurtlePolicyError(`${context} ${label} must be an RDF list.`);
  }
  const seen = new Set<string>();
  const items: Term[] = [];
  let current: Term = head;
  while (!(current.termType === 'NamedNode' && current.value === RDF_NIL)) {
    if (current.termType !== 'BlankNode' && current.termType !== 'NamedNode') {
      throw new TurtlePolicyError(`${context} ${label} RDF list is malformed.`);
    }
    const key = `${current.termType}:${current.value}`;
    if (seen.has(key)) {
      throw new TurtlePolicyError(`${context} ${label} RDF list contains a cycle.`);
    }
    seen.add(key);
    if (items.length >= maxItems) {
      throw new TurtlePolicyError(
        `${context} ${label} exceeds the ${maxItems}-item node-expression limit.`,
      );
    }
    const cellQuads = store.getQuads(current, null, null, null);
    if (
      cellQuads.some(
        (quad) => quad.predicate.value !== RDF_FIRST && quad.predicate.value !== RDF_REST,
      )
    ) {
      throw new TurtlePolicyError(
        `${context} ${label} RDF list cells must declare only rdf:first and rdf:rest.`,
      );
    }
    const first = store.getQuads(current, RDF_FIRST, null, null);
    const rest = store.getQuads(current, RDF_REST, null, null);
    if (first.length !== 1 || rest.length !== 1) {
      throw new TurtlePolicyError(`${context} ${label} RDF list is malformed.`);
    }
    items.push(first[0]!.object);
    current = rest[0]!.object;
  }
  if (items.length < minItems) {
    throw new TurtlePolicyError(
      `${context} ${label} must contain at least ${minItems} item(s).`,
    );
  }
  return items;
}

function validateNodeExpressionPath(
  store: Store,
  path: Term,
  context: string,
  budget: { visits: number },
  depth: number,
  label = 'sh:path',
): void {
  budget.visits += 1;
  if (budget.visits > MAX_NODE_EXPRESSION_VISITS) {
    throw new TurtlePolicyError(
      `${context} node-expression graph exceeds the ${MAX_NODE_EXPRESSION_VISITS}-node validation budget.`,
    );
  }
  if (depth > MAX_NODE_EXPRESSION_PATH_DEPTH) {
    throw new TurtlePolicyError(
      `${context} ${label} node-expression path nesting exceeds the depth-${MAX_NODE_EXPRESSION_PATH_DEPTH} evaluation limit.`,
    );
  }
  if (path.termType === 'NamedNode') {
    if (
      !path.value.startsWith(SG_PROPERTY_PREFIX) &&
      !path.value.startsWith(SG_PREDICATE_PREFIX)
    ) {
      throw new TurtlePolicyError(
        `${context} ${label} node-expression path IRIs must use ${SG_PROPERTY_PREFIX} or ${SG_PREDICATE_PREFIX} (got ${path.value}).`,
      );
    }
    return;
  }
  if (path.termType === 'Literal') {
    throw new TurtlePolicyError(`${context} ${label} node-expression paths must not be literals.`);
  }
  if (path.termType !== 'BlankNode') {
    throw new TurtlePolicyError(`${context} ${label} node-expression path is not a supported RDF term.`);
  }
  const pathQuads = store.getQuads(path, null, null, null);
  const hasListHead = pathQuads.some(
    (quad) => quad.predicate.value === RDF_FIRST || quad.predicate.value === RDF_REST,
  );
  if (hasListHead) {
    if (
      pathQuads.some(
        (quad) => quad.predicate.value !== RDF_FIRST && quad.predicate.value !== RDF_REST,
      )
    ) {
      throw new TurtlePolicyError(
        `${context} ${label} sequence list node must declare only rdf:first/rdf:rest.`,
      );
    }
    const items = readNodeExpressionList(
      store,
      path,
      context,
      `${label} sequence list`,
      MAX_NODE_EXPRESSION_LIST_ITEMS,
    );
    if (items.length < 2) {
      throw new TurtlePolicyError(
        `${context} ${label} sequence list must contain between 2 and ${MAX_NODE_EXPRESSION_LIST_ITEMS} paths.`,
      );
    }
    for (const item of items) {
      validateNodeExpressionPath(store, item, context, budget, depth + 1, label);
    }
    return;
  }
  if (pathQuads.length !== 1) {
    throw new TurtlePolicyError(
      `${context} ${label} node-expression path must declare one supported property path: an sg IRI, sequence list, sh:inversePath, sh:alternativePath, sh:zeroOrMorePath, sh:oneOrMorePath, or sh:zeroOrOnePath.`,
    );
  }
  const operatorQuad = pathQuads[0]!;
  if (!NODE_EXPRESSION_PATH_OPERATORS.has(operatorQuad.predicate.value)) {
    throw new TurtlePolicyError(
      `${context} ${label} node-expression path uses unsupported predicate ${operatorQuad.predicate.value}.`,
    );
  }
  if (operatorQuad.predicate.value === ALTERNATIVE_PATH) {
    const items = readNodeExpressionList(
      store,
      operatorQuad.object,
      context,
      'sh:alternativePath list',
      MAX_NODE_EXPRESSION_LIST_ITEMS,
    );
    if (items.length < 2) {
      throw new TurtlePolicyError(
        `${context} sh:alternativePath list must contain between 2 and ${MAX_NODE_EXPRESSION_LIST_ITEMS} paths.`,
      );
    }
    for (const item of items) {
      validateNodeExpressionPath(store, item, context, budget, depth + 1, label);
    }
    return;
  }
  validateNodeExpressionPath(store, operatorQuad.object, context, budget, depth + 1, label);
}

type NamedExpressionFunctionInfo = {
  iri: string;
  body: Term;
  parameters: Set<string>;
  keyParameters: Set<string>;
};

type ListExpressionFunctionInfo = {
  iri: string;
  body: Term;
};

type NodeExpressionFunctionRegistry = {
  sparqlIris: Set<string>;
  namedByKey: Map<string, NamedExpressionFunctionInfo>;
  listByIri: Map<string, ListExpressionFunctionInfo>;
  callCollector: Set<string> | null;
};

function buildNodeExpressionFunctionRegistry(store: Store): NodeExpressionFunctionRegistry {
  const sparqlIris = new Set(
    store
      .getQuads(null, RDF_TYPE_PREDICATE, SPARQL_FUNCTION, null)
      .map((quad) => quad.subject.value),
  );
  const namedSubjects = store.getQuads(null, RDF_TYPE_PREDICATE, NAMED_PARAMETER_EXPRESSION_FUNCTION, null);
  const listSubjects = store.getQuads(null, RDF_TYPE_PREDICATE, LIST_PARAMETER_EXPRESSION_FUNCTION, null);
  const namedIris = new Set(namedSubjects.map((quad) => `${quad.subject.termType}:${quad.subject.value}`));
  const listIris = new Set(listSubjects.map((quad) => `${quad.subject.termType}:${quad.subject.value}`));
  for (const bodyQuad of store.getQuads(null, BODY_EXPRESSION, null, null)) {
    const key = `${bodyQuad.subject.termType}:${bodyQuad.subject.value}`;
    if (!namedIris.has(key) && !listIris.has(key)) {
      throw new TurtlePolicyError(
        'sh:bodyExpression is only supported on custom named/list parameter expression function IRIs.',
      );
    }
  }
  const allFunctionKeys = new Set<string>([...namedIris, ...listIris]);
  for (const key of allFunctionKeys) {
    const colon = key.indexOf(':');
    const termType = key.slice(0, colon);
    const value = key.slice(colon + 1);
    if (termType !== 'NamedNode') {
      throw new TurtlePolicyError('Custom node expression functions must be named IRIs.');
    }
    if (CUSTOM_FUNCTION_RESERVED_NAMESPACES.some((namespace) => value.startsWith(namespace))) {
      throw new TurtlePolicyError(
        `Custom node expression function ${value} must not use a reserved namespace.`,
      );
    }
    if (namedIris.has(key) && listIris.has(key)) {
      throw new TurtlePolicyError(
        `Custom node expression function ${value} cannot be both named-parameter and list-parameter.`,
      );
    }
    if (sparqlIris.has(value)) {
      throw new TurtlePolicyError(
        `Custom node expression function ${value} cannot also be a sh:SPARQLFunction.`,
      );
    }
  }
  const namedByKey = new Map<string, NamedExpressionFunctionInfo>();
  const listByIri = new Map<string, ListExpressionFunctionInfo>();
  for (const typeQuad of namedSubjects) {
    const fn = typeQuad.subject;
    if (fn.termType !== 'NamedNode') continue;
    const bodies = store.getQuads(fn, BODY_EXPRESSION, null, null);
    if (bodies.length !== 1) {
      throw new TurtlePolicyError(
        `Custom named parameter function ${fn.value} must declare exactly one sh:bodyExpression.`,
      );
    }
    const parameterQuads = store.getQuads(fn, PARAMETER, null, null);
    if (parameterQuads.length < 1 || parameterQuads.length > MAX_NODE_EXPRESSION_LIST_ITEMS) {
      throw new TurtlePolicyError(
        `Custom named parameter function ${fn.value} must declare between 1 and ${MAX_NODE_EXPRESSION_LIST_ITEMS} sh:parameter values.`,
      );
    }
    const parameters = new Set<string>();
    const keyParameters = new Set<string>();
    for (const parameterQuad of parameterQuads) {
      const parameter = parameterQuad.object;
      if (parameter.termType === 'Literal') {
        throw new TurtlePolicyError(
          `Custom named parameter function ${fn.value} sh:parameter must be a node, not a literal.`,
        );
      }
      const paths = store.getQuads(parameter, PATH, null, null);
      if (paths.length !== 1 || paths[0]?.object.termType !== 'NamedNode') {
        throw new TurtlePolicyError(
          `Custom named parameter function ${fn.value} parameters must declare exactly one IRI sh:path.`,
        );
      }
      const path = paths[0].object.value;
      if (CUSTOM_FUNCTION_RESERVED_NAMESPACES.some((namespace) => path.startsWith(namespace))) {
        throw new TurtlePolicyError(
          `Custom named parameter function ${fn.value} parameter path ${path} must not use a reserved namespace.`,
        );
      }
      if (parameters.has(path)) {
        throw new TurtlePolicyError(
          `Custom named parameter function ${fn.value} declares duplicate parameter path ${path}.`,
        );
      }
      const keyValues = store.getQuads(parameter, KEY_PARAMETER, null, null);
      if (keyValues.length > 1) {
        throw new TurtlePolicyError(
          `Custom named parameter function ${fn.value} parameter ${path} must declare at most one sh:keyParameter boolean.`,
        );
      }
      if (keyValues.length === 1) {
        const keyValue = keyValues[0]!.object;
        if (
          keyValue.termType !== 'Literal' ||
          keyValue.datatype.value !== XSD_BOOLEAN ||
          !['true', 'false', '1', '0'].includes(keyValue.value)
        ) {
          throw new TurtlePolicyError(
            `Custom named parameter function ${fn.value} sh:keyParameter must be an xsd:boolean literal.`,
          );
        }
        if (keyValue.value === 'true' || keyValue.value === '1') {
          keyParameters.add(path);
        }
      }
      parameters.add(path);
    }
    if (keyParameters.size < 1) {
      throw new TurtlePolicyError(
        `Custom named parameter function ${fn.value} must declare at least one key parameter (sh:keyParameter true).`,
      );
    }
    for (const keyParameter of keyParameters) {
      if (namedByKey.has(keyParameter)) {
        throw new TurtlePolicyError(
          `Custom named parameter key parameter ${keyParameter} is declared by more than one function.`,
        );
      }
      namedByKey.set(keyParameter, {
        iri: fn.value,
        body: bodies[0]!.object,
        parameters,
        keyParameters,
      });
    }
  }
  for (const typeQuad of listSubjects) {
    const fn = typeQuad.subject;
    if (fn.termType !== 'NamedNode') continue;
    const bodies = store.getQuads(fn, BODY_EXPRESSION, null, null);
    if (bodies.length !== 1) {
      throw new TurtlePolicyError(
        `Custom list parameter function ${fn.value} must declare exactly one sh:bodyExpression.`,
      );
    }
    const parameterQuads = store.getQuads(fn, PARAMETER, null, null);
    if (parameterQuads.length > MAX_NODE_EXPRESSION_LIST_ITEMS) {
      throw new TurtlePolicyError(
        `Custom list parameter function ${fn.value} declares too many sh:parameter values.`,
      );
    }
    const seenPaths = new Set<string>();
    for (const parameterQuad of parameterQuads) {
      const parameter = parameterQuad.object;
      if (parameter.termType === 'Literal') {
        throw new TurtlePolicyError(
          `Custom list parameter function ${fn.value} sh:parameter must be a node, not a literal.`,
        );
      }
      const paths = store.getQuads(parameter, PATH, null, null);
      if (paths.length !== 1 || paths[0]?.object.termType !== 'NamedNode') {
        throw new TurtlePolicyError(
          `Custom list parameter function ${fn.value} parameters must declare exactly one IRI sh:path.`,
        );
      }
      const path = paths[0].object.value;
      const match = /^http:\/\/www\.w3\.org\/ns\/shacl-node-expr#arg(0|[1-9][0-9]*)$/.exec(path);
      if (!match) {
        throw new TurtlePolicyError(
          `Custom list parameter function ${fn.value} parameter path must be shnex:argN with a nonnegative integer N.`,
        );
      }
      const index = Number(match[1]);
      if (!Number.isSafeInteger(index) || index >= MAX_NODE_EXPRESSION_LIST_ITEMS) {
        throw new TurtlePolicyError(
          `Custom list parameter function ${fn.value} parameter index must be less than ${MAX_NODE_EXPRESSION_LIST_ITEMS}.`,
        );
      }
      if (seenPaths.has(path)) {
        throw new TurtlePolicyError(
          `Custom list parameter function ${fn.value} declares duplicate parameter path ${path}.`,
        );
      }
      seenPaths.add(path);
    }
    listByIri.set(fn.value, { iri: fn.value, body: bodies[0]!.object });
  }
  for (const iri of sparqlIris) {
    if (iri.startsWith(SPARQL_NODE_EXPR_NS)) {
      throw new TurtlePolicyError(
        `Declared sh:SPARQLFunction ${iri} must not use the reserved sparql: node-expression namespace.`,
      );
    }
  }
  for (const key of namedByKey.keys()) {
    if (sparqlIris.has(key) || listByIri.has(key)) {
      throw new TurtlePolicyError(
        `Custom named parameter key parameter ${key} collides with a declared function IRI.`,
      );
    }
  }
  return {
    sparqlIris,
    namedByKey,
    listByIri,
    callCollector: null,
  };
}

function readCustomListFunctionArguments(
  store: Store,
  objectTerm: Term,
  context: string,
  label: string,
): Term[] {
  if (objectTerm.termType === 'NamedNode' && objectTerm.value === RDF_NIL) return [];
  if (objectTerm.termType === 'BlankNode') {
    const headQuads = store.getQuads(objectTerm, null, null, null);
    const hasListPredicate = headQuads.some(
      (quad) => quad.predicate.value === RDF_FIRST || quad.predicate.value === RDF_REST,
    );
    if (hasListPredicate) {
      if (
        headQuads.some(
          (quad) => quad.predicate.value !== RDF_FIRST && quad.predicate.value !== RDF_REST,
        )
      ) {
        throw new TurtlePolicyError(
          `${context} ${label} node may declare only rdf:first and rdf:rest.`,
        );
      }
      return readNodeExpressionList(
        store,
        objectTerm,
        context,
        label,
        MAX_NODE_EXPRESSION_LIST_ITEMS,
      );
    }
  }
  return [objectTerm];
}

function validateShnexNodeExpression(
  store: Store,
  quads: Array<{ predicate: Term; object: Term }>,
  functions: NodeExpressionFunctionRegistry,
  context: string,
  budget: { visits: number },
  depth: number,
  expressionPathSubjects: Set<string>,
  expressionNodes: Set<string>,
): void {
  const predicateValues = (predicate: string) =>
    quads.filter((quad) => quad.predicate.value === predicate).map((quad) => quad.object);
  for (const quad of quads) {
    if (!quad.predicate.value.startsWith(SHNEX_NS)) {
      throw new TurtlePolicyError(
        `${context} shnex node expression cannot combine shnex:* with other expression predicates (got ${quad.predicate.value}).`,
      );
    }
    if (!SUPPORTED_SHNEX_PREDICATES.has(quad.predicate.value)) {
      throw new TurtlePolicyError(
        `${context} shnex node expression uses unsupported operator ${quad.predicate.value.replace(SHNEX_NS, 'shnex:')}; supported shnex operators are exists, if/then/else, distinct, remove/nodes, count, pathValues/focusNode, var, arg, concat, filterShape/nodes, instancesOf, min, max, sum, limit, offset, orderBy/desc, flatMap, findFirst, matchAll, nodesMatching, and conformsToShape.`,
      );
    }
  }
  const keys = new Set(quads.map((quad) => quad.predicate.value));
  const requireExactKeys = (expected: string[], label: string) => {
    if (
      keys.size !== expected.length ||
      quads.length !== expected.length ||
      expected.some((key) => !keys.has(key))
    ) {
      throw new TurtlePolicyError(
        `${context} ${label} node expression must declare exactly ${expected.map((key) => key.replace(SHNEX_NS, 'shnex:')).join(', ')} and no other expression predicates.`,
      );
    }
  };
  const validateOperand = (node: Term, nextDepth: number) =>
    validateNodeExpression(
      store,
      node,
      functions,
      context,
      budget,
      nextDepth,
      expressionPathSubjects,
      expressionNodes,
    );

  if (keys.has(SHNEX_ARG)) {
    requireExactKeys([SHNEX_ARG], 'shnex:arg');
    const value = predicateValues(SHNEX_ARG)[0]!;
    const validIri = value.termType === 'NamedNode';
    const validInteger =
      value.termType === 'Literal' &&
      value.datatype.value === XSD_INTEGER &&
      /^[0-9]+$/.test(value.value) &&
      Number.isSafeInteger(Number(value.value));
    if (!validIri && !validInteger) {
      throw new TurtlePolicyError(
        `${context} shnex:arg node expression requires one parameter IRI or nonnegative safe xsd:integer literal.`,
      );
    }
    return;
  }
  if (keys.has(SHNEX_VAR)) {
    requireExactKeys([SHNEX_VAR], 'shnex:var');
    const value = predicateValues(SHNEX_VAR)[0]!;
    if (
      value.termType !== 'Literal' ||
      value.datatype.value !== XSD_STRING ||
      value.value.length < 1
    ) {
      throw new TurtlePolicyError(
        `${context} shnex:var node expression requires one non-empty xsd:string variable name.`,
      );
    }
    return;
  }
  if (keys.has(SHNEX_LIMIT) || keys.has(SHNEX_OFFSET)) {
    const predicate = keys.has(SHNEX_LIMIT) ? SHNEX_LIMIT : SHNEX_OFFSET;
    const label = predicate.replace(SHNEX_NS, 'shnex:');
    requireExactKeys([predicate, SHNEX_NODES], label);
    const count = predicateValues(predicate)[0]!;
    if (
      count.termType !== 'Literal' ||
      count.datatype.value !== XSD_INTEGER ||
      !/^[0-9]+$/.test(count.value) ||
      !Number.isSafeInteger(Number(count.value))
    ) {
      throw new TurtlePolicyError(
        `${context} ${label} node expression requires one nonnegative xsd:integer literal.`,
      );
    }
    validateOperand(predicateValues(SHNEX_NODES)[0]!, depth + 1);
    return;
  }
  if (keys.has(SHNEX_ORDER_BY)) {
    const descValues = predicateValues(SHNEX_DESC);
    if (descValues.length > 1) {
      throw new TurtlePolicyError(
        `${context} shnex:orderBy node expression must declare at most one shnex:desc.`,
      );
    }
    if (
      predicateValues(SHNEX_ORDER_BY).length !== 1 ||
      predicateValues(SHNEX_NODES).length !== 1 ||
      quads.length !== 2 + descValues.length
    ) {
      throw new TurtlePolicyError(
        `${context} shnex:orderBy node expression must declare exactly shnex:orderBy, shnex:nodes, optional shnex:desc, and no other expression predicates.`,
      );
    }
    if (descValues.length === 1) {
      const desc = descValues[0]!;
      if (
        desc.termType !== 'Literal' ||
        desc.datatype.value !== XSD_BOOLEAN ||
        !['true', 'false', '1', '0'].includes(desc.value)
      ) {
        throw new TurtlePolicyError(
          `${context} shnex:desc must be an xsd:boolean literal.`,
        );
      }
    }
    validateOperand(predicateValues(SHNEX_ORDER_BY)[0]!, depth + 1);
    validateOperand(predicateValues(SHNEX_NODES)[0]!, depth + 1);
    return;
  }
  if (keys.has(SHNEX_FLAT_MAP)) {
    const nodesValues = predicateValues(SHNEX_NODES);
    if (nodesValues.length > 1) {
      throw new TurtlePolicyError(
        `${context} shnex:flatMap node expression must declare at most one shnex:nodes.`,
      );
    }
    if (
      predicateValues(SHNEX_FLAT_MAP).length !== 1 ||
      quads.length !== 1 + nodesValues.length
    ) {
      throw new TurtlePolicyError(
        `${context} shnex:flatMap node expression must declare exactly shnex:flatMap, optional shnex:nodes, and no other expression predicates.`,
      );
    }
    validateOperand(predicateValues(SHNEX_FLAT_MAP)[0]!, depth + 1);
    if (nodesValues.length === 1) validateOperand(nodesValues[0]!, depth + 1);
    return;
  }
  if (keys.has(SHNEX_FIND_FIRST) || keys.has(SHNEX_MATCH_ALL)) {
    const predicate = keys.has(SHNEX_FIND_FIRST) ? SHNEX_FIND_FIRST : SHNEX_MATCH_ALL;
    const label = predicate.replace(SHNEX_NS, 'shnex:');
    const nodesValues = predicateValues(SHNEX_NODES);
    if (nodesValues.length > 1) {
      throw new TurtlePolicyError(
        `${context} ${label} node expression must declare at most one shnex:nodes.`,
      );
    }
    if (
      predicateValues(predicate).length !== 1 ||
      quads.length !== 1 + nodesValues.length
    ) {
      throw new TurtlePolicyError(
        `${context} ${label} node expression must declare exactly ${label}, optional shnex:nodes, and no other expression predicates.`,
      );
    }
    validateFilterShape(
      store,
      predicateValues(predicate)[0]!,
      context,
      budget,
      label,
    );
    if (nodesValues.length === 1) validateOperand(nodesValues[0]!, depth + 1);
    return;
  }
  if (keys.has(SHNEX_CONCAT)) {
    requireExactKeys([SHNEX_CONCAT], 'shnex:concat');
    const items = readStrictNodeExpressionList(
      store,
      predicateValues(SHNEX_CONCAT)[0]!,
      context,
      'shnex:concat list',
      MAX_NODE_EXPRESSION_LIST_ITEMS,
      0,
    );
    for (const item of items) validateOperand(item, depth + 1);
    return;
  }
  if (keys.has(SHNEX_NODES_MATCHING)) {
    requireExactKeys([SHNEX_NODES_MATCHING], 'shnex:nodesMatching');
    validateFilterShape(
      store,
      predicateValues(SHNEX_NODES_MATCHING)[0]!,
      context,
      budget,
      'shnex:nodesMatching',
    );
    return;
  }
  if (keys.has(SHNEX_CONFORMS_TO_SHAPE)) {
    requireExactKeys([SHNEX_CONFORMS_TO_SHAPE], 'shnex:conformsToShape');
    const items = readStrictNodeExpressionList(
      store,
      predicateValues(SHNEX_CONFORMS_TO_SHAPE)[0]!,
      context,
      'shnex:conformsToShape argument list',
      2,
      2,
    );
    for (const item of items) validateOperand(item, depth + 1);
    const shapeExpression = items[1]!;
    if (shapeExpression.termType === 'Literal') {
      throw new TurtlePolicyError(
        `${context} shnex:conformsToShape shape argument must produce an IRI.`,
      );
    }
    if (shapeExpression.termType === 'NamedNode' && shapeExpression.value !== SH_THIS) {
      validateFilterShape(
        store,
        shapeExpression,
        context,
        budget,
        'shnex:conformsToShape',
      );
    }
    return;
  }
  if (keys.has(SHNEX_FILTER_SHAPE)) {
    requireExactKeys([SHNEX_FILTER_SHAPE, SHNEX_NODES], 'shnex:filterShape');
    if (depth > MAX_NODE_EXPRESSION_UNION_DEPTH) {
      throw new TurtlePolicyError(
        `${context} shnex:filterShape at node-expression depth ${depth} exceeds the depth-${MAX_NODE_EXPRESSION_UNION_DEPTH} node-expression evaluation limit.`,
      );
    }
    validateFilterShape(
      store,
      predicateValues(SHNEX_FILTER_SHAPE)[0]!,
      context,
      budget,
      'shnex:filterShape',
    );
    validateOperand(predicateValues(SHNEX_NODES)[0]!, depth + 1);
    return;
  }
  for (const unary of [
    SHNEX_EXISTS,
    SHNEX_DISTINCT,
    SHNEX_COUNT,
    SHNEX_INSTANCES_OF,
    SHNEX_MIN,
    SHNEX_MAX,
    SHNEX_SUM,
  ]) {
    if (!keys.has(unary)) continue;
    const label = unary.replace(SHNEX_NS, 'shnex:');
    requireExactKeys([unary], label);
    validateOperand(predicateValues(unary)[0]!, depth + 1);
    return;
  }
  if (keys.has(SHNEX_REMOVE)) {
    requireExactKeys([SHNEX_REMOVE, SHNEX_NODES], 'shnex:remove');
    validateOperand(predicateValues(SHNEX_REMOVE)[0]!, depth + 1);
    validateOperand(predicateValues(SHNEX_NODES)[0]!, depth + 1);
    return;
  }
  if (keys.has(SHNEX_IF)) {
    const thenValues = predicateValues(SHNEX_THEN);
    const elseValues = predicateValues(SHNEX_ELSE);
    if (thenValues.length > 1 || elseValues.length > 1) {
      throw new TurtlePolicyError(
        `${context} shnex:if node expression must declare at most one shnex:then and at most one shnex:else.`,
      );
    }
    if (thenValues.length === 0 && elseValues.length === 0) {
      throw new TurtlePolicyError(
        `${context} shnex:if node expression requires at least one of shnex:then or shnex:else.`,
      );
    }
    const allowed = new Set([SHNEX_IF, SHNEX_THEN, SHNEX_ELSE]);
    for (const key of keys) {
      if (!allowed.has(key)) {
        throw new TurtlePolicyError(
          `${context} shnex:if node expression may declare only shnex:if, shnex:then, and shnex:else (got ${key.replace(SHNEX_NS, 'shnex:')}).`,
        );
      }
    }
    if (
      predicateValues(SHNEX_IF).length !== 1 ||
      quads.length !== 1 + thenValues.length + elseValues.length
    ) {
      throw new TurtlePolicyError(
        `${context} shnex:if node expression must declare exactly one shnex:if, at most one shnex:then and shnex:else, and no other expression predicates.`,
      );
    }
    validateOperand(predicateValues(SHNEX_IF)[0]!, depth + 1);
    if (thenValues.length === 1) validateOperand(thenValues[0]!, depth + 1);
    if (elseValues.length === 1) validateOperand(elseValues[0]!, depth + 1);
    return;
  }
  if (keys.has(SHNEX_PATH_VALUES)) {
    const focusValues = predicateValues(SHNEX_FOCUS_NODE);
    if (focusValues.length > 1) {
      throw new TurtlePolicyError(
        `${context} shnex:pathValues node expression must declare at most one shnex:focusNode.`,
      );
    }
    const allowed = new Set([SHNEX_PATH_VALUES, SHNEX_FOCUS_NODE]);
    for (const key of keys) {
      if (!allowed.has(key)) {
        throw new TurtlePolicyError(
          `${context} shnex:pathValues node expression may declare only shnex:pathValues and shnex:focusNode (got ${key.replace(SHNEX_NS, 'shnex:')}).`,
        );
      }
    }
    if (
      predicateValues(SHNEX_PATH_VALUES).length !== 1 ||
      quads.length !== 1 + focusValues.length
    ) {
      throw new TurtlePolicyError(
        `${context} shnex:pathValues node expression must declare exactly one shnex:pathValues, at most one shnex:focusNode, and no other expression predicates.`,
      );
    }
    validateNodeExpressionPath(
      store,
      predicateValues(SHNEX_PATH_VALUES)[0]!,
      context,
      budget,
      0,
      'shnex:pathValues',
    );
    if (focusValues.length === 1) validateOperand(focusValues[0]!, depth + 1);
    return;
  }
  throw new TurtlePolicyError(
    `${context} shnex node expression must use one supported form: shnex:exists, shnex:if/then/else, shnex:distinct, shnex:remove/nodes, shnex:count, shnex:pathValues/focusNode, shnex:var, shnex:arg, shnex:concat, shnex:filterShape/nodes, shnex:instancesOf, shnex:min/max/sum, shnex:limit, shnex:offset, shnex:orderBy/desc, shnex:flatMap, shnex:findFirst, shnex:matchAll, shnex:nodesMatching, or shnex:conformsToShape.`,
  );
}

function validateNodeExpression(
  store: Store,
  expression: Term,
  functions: NodeExpressionFunctionRegistry,
  context: string,
  budget: { visits: number },
  depth: number,
  expressionPathSubjects: Set<string>,
  expressionNodes: Set<string>,
): void {
  budget.visits += 1;
  if (budget.visits > MAX_NODE_EXPRESSION_VISITS) {
    throw new TurtlePolicyError(
      `${context} node-expression graph exceeds the ${MAX_NODE_EXPRESSION_VISITS}-node validation budget.`,
    );
  }
  if (depth > MAX_NODE_EXPRESSION_DEPTH) {
    throw new TurtlePolicyError(
      `${context} node-expression nesting exceeds the ${MAX_NODE_EXPRESSION_DEPTH}-level limit.`,
    );
  }
  if (expression.termType === 'NamedNode' || expression.termType === 'Literal') return;
  if (expression.termType !== 'BlankNode') {
    throw new TurtlePolicyError(`${context} node expression is not a supported RDF term.`);
  }
  expressionNodes.add(expression.value);

  const allQuads = store.getQuads(expression, null, null, null);
  const messages = allQuads.filter((quad) => quad.predicate.value === MESSAGE);
  if (
    messages.length > 1 ||
    messages.some(
      (quad) =>
        quad.object.termType !== 'Literal' ||
        (quad.object.datatype.value !== XSD_STRING &&
          quad.object.datatype.value !== RDF_LANG_STRING),
    )
  ) {
    throw new TurtlePolicyError(
      `${context} node expression sh:message must be at most one string literal.`,
    );
  }
  const quads = allQuads.filter((quad) => quad.predicate.value !== MESSAGE);
  if (allQuads.length === 0) return;
  if (quads.length === 0) {
    throw new TurtlePolicyError(`${context} node expression is empty.`);
  }
  const byPredicate = (predicate: string) =>
    quads.filter((quad) => quad.predicate.value === predicate);

  if (
    quads.some(
      (quad) =>
        quad.predicate.value === RDF_FIRST || quad.predicate.value === RDF_REST,
    )
  ) {
    if (
      quads.length !== allQuads.length ||
      quads.some(
        (quad) =>
          quad.predicate.value !== RDF_FIRST && quad.predicate.value !== RDF_REST,
      )
    ) {
      throw new TurtlePolicyError(
        `${context} list expression must declare only rdf:first and rdf:rest.`,
      );
    }
    const items = readStrictNodeExpressionList(
      store,
      expression,
      context,
      'list expression',
      MAX_NODE_EXPRESSION_LIST_ITEMS,
      1,
    );
    for (const item of items) {
      if (item.termType !== 'NamedNode' && item.termType !== 'Literal') {
        throw new TurtlePolicyError(
          `${context} list expression members must be constant IRIs or literals.`,
        );
      }
    }
    return;
  }

  if (quads.some((quad) => quad.predicate.value.startsWith(SHNEX_NS))) {
    validateShnexNodeExpression(
      store,
      quads,
      functions,
      context,
      budget,
      depth,
      expressionPathSubjects,
      expressionNodes,
    );
    return;
  }

  const filterShapes = byPredicate(FILTER_SHAPE);
  const nodesExpressions = byPredicate(NODES);
  if (filterShapes.length > 0 || nodesExpressions.length > 0) {
    if (filterShapes.length !== 1 || nodesExpressions.length !== 1 || quads.length !== 2) {
      throw new TurtlePolicyError(
        `${context} sh:filterShape node expression must declare exactly one sh:filterShape, one sh:nodes, and no other expression predicates.`,
      );
    }
    if (depth > MAX_NODE_EXPRESSION_UNION_DEPTH) {
      throw new TurtlePolicyError(
        `${context} sh:filterShape at node-expression depth ${depth} exceeds the depth-${MAX_NODE_EXPRESSION_UNION_DEPTH} node-expression evaluation limit.`,
      );
    }
    validateFilterShape(store, filterShapes[0]!.object, context, budget);
    validateNodeExpression(
      store,
      nodesExpressions[0]!.object,
      functions,
      context,
      budget,
      depth + 1,
      expressionPathSubjects,
      expressionNodes,
    );
    return;
  }

  const unions = byPredicate(UNION);
  const intersections = byPredicate(INTERSECTION);
  const paths = byPredicate(PATH);
  if (unions.length > 0 && intersections.length > 0) {
    throw new TurtlePolicyError(`${context} node expression cannot combine sh:union and sh:intersection.`);
  }
  if (unions.length > 0 || intersections.length > 0) {
    if (unions.length > 1 || intersections.length > 1 || quads.length !== 1) {
      throw new TurtlePolicyError(
        `${context} sh:union/sh:intersection node expression must declare exactly one list and no other expression predicates.`,
      );
    }
    const listQuad = (unions[0] ?? intersections[0])!;
    const label = unions.length > 0 ? 'sh:union' : 'sh:intersection';
    if (depth > MAX_NODE_EXPRESSION_UNION_DEPTH) {
      throw new TurtlePolicyError(
        `${context} ${label} at node-expression depth ${depth} exceeds pyshacl's depth-${MAX_NODE_EXPRESSION_UNION_DEPTH} union/intersection evaluation limit.`,
      );
    }
    const items = readNodeExpressionList(
      store,
      listQuad.object,
      context,
      label,
      MAX_NODE_EXPRESSION_LIST_ITEMS,
    );
    if (items.length === 0) {
      throw new TurtlePolicyError(`${context} ${label} must contain at least one node expression.`);
    }
    for (const item of items) {
      validateNodeExpression(
        store,
        item,
        functions,
        context,
        budget,
        depth + 1,
        expressionPathSubjects,
        expressionNodes,
      );
    }
    return;
  }

  if (paths.length > 0) {
    if (paths.length !== 1 || quads.length !== 1) {
      throw new TurtlePolicyError(
        `${context} sh:path node expression must declare exactly one sh:path and no other expression predicates.`,
      );
    }
    expressionPathSubjects.add(expression.value);
    validateNodeExpressionPath(store, paths[0]!.object, context, budget, 0);
    return;
  }

  const namedKeyMatches = quads.filter(
    (quad) =>
      quad.predicate.termType === 'NamedNode' &&
      functions.namedByKey.has(quad.predicate.value),
  );
  if (namedKeyMatches.length > 0) {
    const matched = namedKeyMatches[0]!;
    if (matched.predicate.termType !== 'NamedNode') {
      throw new TurtlePolicyError(`${context} invalid custom named parameter predicate.`);
    }
    const fn = functions.namedByKey.get(matched.predicate.value)!;
    functions.callCollector?.add(fn.iri);
    if (
      namedKeyMatches.some(
        (quad) =>
          quad.predicate.termType !== 'NamedNode' ||
          functions.namedByKey.get(quad.predicate.value) !== fn,
      )
    ) {
      throw new TurtlePolicyError(
        `${context} custom named parameter expression cannot combine key parameters from multiple functions.`,
      );
    }
    const counts = new Map<string, number>();
    for (const quad of quads) {
      if (quad.predicate.termType !== 'NamedNode' || !fn.parameters.has(quad.predicate.value)) {
        throw new TurtlePolicyError(
          `${context} custom named parameter expression for ${fn.iri} uses undeclared parameter predicate ${quad.predicate.value}.`,
        );
      }
      const count = (counts.get(quad.predicate.value) ?? 0) + 1;
      counts.set(quad.predicate.value, count);
      if (count > 1) {
        throw new TurtlePolicyError(
          `${context} custom named parameter expression for ${fn.iri} must provide exactly one value per parameter (${quad.predicate.value}).`,
        );
      }
    }
    if (
      !quads.some(
        (quad) =>
          quad.predicate.termType === 'NamedNode' && fn.keyParameters.has(quad.predicate.value),
      )
    ) {
      throw new TurtlePolicyError(
        `${context} custom named parameter expression for ${fn.iri} requires a key parameter.`,
      );
    }
    for (const quad of quads) {
      validateNodeExpression(
        store,
        quad.object,
        functions,
        context,
        budget,
        depth + 1,
        expressionPathSubjects,
        expressionNodes,
      );
    }
    return;
  }

  if (quads.length !== 1) {
    throw new TurtlePolicyError(
      `${context} node expression must use one supported form: a constant, empty expression, list expression, sh:path property path expression, sh:union/intersection, sh:filterShape/sh:nodes, a declared sh:SPARQLFunction or custom node-expression function call, or a supported shnex operator (exists, if/then/else, distinct, remove/nodes, count, pathValues/focusNode, var, arg, concat, filterShape/nodes, instancesOf, min/max/sum, limit, offset, orderBy/desc, flatMap, findFirst, matchAll, nodesMatching, conformsToShape).`,
    );
  }
  const fnQuad = quads[0]!;
  if (
    fnQuad.predicate.termType === 'NamedNode' &&
    fnQuad.predicate.value.startsWith(SPARQL_NODE_EXPR_NS)
  ) {
    const localName = fnQuad.predicate.value.slice(SPARQL_NODE_EXPR_NS.length);
    const label = `sparql:${localName}`;
    const refusedReason = Object.prototype.hasOwnProperty.call(
      REFUSED_SPARQL_NODE_EXPRESSION_FUNCTIONS,
      localName,
    )
      ? REFUSED_SPARQL_NODE_EXPRESSION_FUNCTIONS[localName]
      : undefined;
    if (refusedReason) {
      throw new TurtlePolicyError(`${context} ${label} is not supported: ${refusedReason}.`);
    }
    const arity = Object.prototype.hasOwnProperty.call(
      SPARQL_NODE_EXPRESSION_FUNCTIONS,
      localName,
    )
      ? SPARQL_NODE_EXPRESSION_FUNCTIONS[localName]
      : undefined;
    if (!arity) {
      throw new TurtlePolicyError(
        `${context} ${fnQuad.predicate.value} is not a supported built-in SPARQL node-expression function.`,
      );
    }
    const args = readCustomListFunctionArguments(
      store,
      fnQuad.object,
      context,
      `${label} argument list`,
    );
    if (args.length < arity.min || args.length > arity.max) {
      const expected =
        arity.min === arity.max
          ? `exactly ${arity.min}`
          : arity.max >= MAX_NODE_EXPRESSION_LIST_ITEMS
            ? `at least ${arity.min}`
            : `between ${arity.min} and ${arity.max}`;
      throw new TurtlePolicyError(
        `${context} ${label} node expression requires ${expected} argument(s) (got ${args.length}).`,
      );
    }
    for (const arg of args) {
      validateNodeExpression(
        store,
        arg,
        functions,
        context,
        budget,
        depth + 1,
        expressionPathSubjects,
        expressionNodes,
      );
    }
    return;
  }
  const isSparqlFunction =
    fnQuad.predicate.termType === 'NamedNode' && functions.sparqlIris.has(fnQuad.predicate.value);
  const listFunction =
    fnQuad.predicate.termType === 'NamedNode'
      ? functions.listByIri.get(fnQuad.predicate.value)
      : undefined;
  if (!isSparqlFunction && !listFunction) {
    throw new TurtlePolicyError(
      `${context} function expression must call a declared sh:SPARQLFunction or custom node-expression function (got ${fnQuad.predicate.value}).`,
    );
  }
  if (listFunction) {
    functions.callCollector?.add(listFunction.iri);
  }
  if (listFunction && allQuads.length !== 1) {
    throw new TurtlePolicyError(
      `${context} custom list parameter expression must be a blank node with exactly one function call triple and no sh:message or other predicates.`,
    );
  }
  const args = listFunction
    ? readCustomListFunctionArguments(
        store,
        fnQuad.object,
        context,
        `custom list function argument list for ${fnQuad.predicate.value}`,
      )
    : readNodeExpressionList(
        store,
        fnQuad.object,
        context,
        `function-call argument list for ${fnQuad.predicate.value}`,
        MAX_NODE_EXPRESSION_FUNCTION_ARGS,
      );
  if (!listFunction && args.length === 0) {
    throw new TurtlePolicyError(
      `${context} function expression ${fnQuad.predicate.value} must pass at least one argument (zero-argument calls are not supported).`,
    );
  }
  for (const arg of args) {
    validateNodeExpression(
      store,
      arg,
      functions,
      context,
      budget,
      depth + 1,
      expressionPathSubjects,
      expressionNodes,
    );
  }
}

function validateNodeExpressions(store: Store): Set<string> {
  const functions = buildNodeExpressionFunctionRegistry(store);
  const budget = { visits: 0 };
  const expressionPathSubjects = new Set<string>();
  const expressionNodes = new Set<string>();
  for (const expressionQuad of store.getQuads(null, EXPRESSION, null, null)) {
    validateNodeExpression(
      store,
      expressionQuad.object,
      functions,
      `Shape ${expressionQuad.subject.value} sh:expression`,
      budget,
      0,
      expressionPathSubjects,
      expressionNodes,
    );
  }
  const nodeByExpressionCounts = new Map<string, number>();
  for (const nodeByExpressionQuad of store.getQuads(null, NODE_BY_EXPRESSION, null, null)) {
    const subjectKey = `${nodeByExpressionQuad.subject.termType}:${nodeByExpressionQuad.subject.value}`;
    const count = (nodeByExpressionCounts.get(subjectKey) ?? 0) + 1;
    nodeByExpressionCounts.set(subjectKey, count);
    if (count > MAX_NODE_BY_EXPRESSION_VALUES) {
      throw new TurtlePolicyError(
        `Shape ${nodeByExpressionQuad.subject.value} sh:nodeByExpression may declare at most ${MAX_NODE_BY_EXPRESSION_VALUES} node expressions.`,
      );
    }
    validateNodeExpression(
      store,
      nodeByExpressionQuad.object,
      functions,
      `Shape ${nodeByExpressionQuad.subject.value} sh:nodeByExpression`,
      budget,
      0,
      expressionPathSubjects,
      expressionNodes,
    );
  }
  const functionDependencies = new Map<string, Set<string>>();
  for (const bodyQuad of store.getQuads(null, BODY_EXPRESSION, null, null)) {
    const collector = new Set<string>();
    functions.callCollector = collector;
    try {
      validateNodeExpression(
        store,
        bodyQuad.object,
        functions,
        `Function ${bodyQuad.subject.value} sh:bodyExpression`,
        budget,
        0,
        expressionPathSubjects,
        expressionNodes,
      );
    } finally {
      functions.callCollector = null;
    }
    functionDependencies.set(bodyQuad.subject.value, collector);
  }
  const visiting = new Set<string>();
  const depthMemo = new Map<string, number>();
  const checkFunctionDepth = (fn: string, stack: string[]): number => {
    if (visiting.has(fn)) {
      throw new TurtlePolicyError(
        `Custom node expression function call cycle detected: ${[...stack, fn].join(' -> ')}.`,
      );
    }
    const memo = depthMemo.get(fn);
    if (memo !== undefined) return memo;
    visiting.add(fn);
    let maxChild = 0;
    for (const dep of functionDependencies.get(fn) ?? []) {
      if (!functionDependencies.has(dep)) continue;
      maxChild = Math.max(maxChild, checkFunctionDepth(dep, [...stack, fn]));
    }
    visiting.delete(fn);
    const depth = 1 + maxChild;
    if (depth > MAX_NODE_EXPRESSION_DEPTH) {
      throw new TurtlePolicyError(
        `Custom node expression function call depth exceeds the ${MAX_NODE_EXPRESSION_DEPTH}-level limit at ${fn}.`,
      );
    }
    depthMemo.set(fn, depth);
    return depth;
  };
  for (const fn of functionDependencies.keys()) {
    checkFunctionDepth(fn, []);
  }
  for (const ruleQuad of store.getQuads(null, RULE, null, null)) {
    if (!typeOf(store, ruleQuad.object).includes(TRIPLE_RULE)) continue;
    for (const predicate of [SUBJECT, PREDICATE, OBJECT]) {
      const values = store.getQuads(ruleQuad.object, predicate, null, null);
      if (values.length !== 1) {
        throw new TurtlePolicyError(
          `Rule on shape ${ruleQuad.subject.value} sh:TripleRule must declare exactly one ${predicate.replace(SHACL_NS, 'sh:')} node expression.`,
        );
      }
      validateNodeExpression(
        store,
        values[0]!.object,
        functions,
        `Rule on shape ${ruleQuad.subject.value} ${predicate.replace(SHACL_NS, 'sh:')}`,
        budget,
        0,
        expressionPathSubjects,
        expressionNodes,
      );
    }
  }
  for (const quad of store.getQuads(null, null, null, null)) {
    if (quad.predicate.value.startsWith(SHNEX_NS)) {
      if (!expressionNodes.has(quad.subject.value)) {
        throw new TurtlePolicyError(
          `SHACL 1.2 node expression predicate ${quad.predicate.value.replace(SHNEX_NS, 'shnex:')} must appear inside a supported sh:expression, sh:nodeByExpression, sh:bodyExpression, or sh:TripleRule node expression.`,
        );
      }
    }
    if (
      quad.predicate.value.startsWith(SPARQL_NODE_EXPR_NS) &&
      !expressionNodes.has(quad.subject.value)
    ) {
      throw new TurtlePolicyError(
        `SPARQL node expression predicate ${quad.predicate.value.replace(SPARQL_NODE_EXPR_NS, 'sparql:')} must appear inside a supported sh:expression, sh:nodeByExpression, sh:bodyExpression, or sh:TripleRule node expression.`,
      );
    }
  }
  return expressionPathSubjects;
}

function validateConstraintComponents(store: Store): void {
  for (const componentQuad of store.getQuads(null, RDF_TYPE_PREDICATE, CONSTRAINT_COMPONENT, null)) {
    const component = componentQuad.subject;
    if (store.getQuads(component, PARAMETER, null, null).length === 0) {
      throw new TurtlePolicyError(
        `Constraint component ${component.value} must declare at least one sh:parameter.`,
      );
    }
    for (const validatorPredicate of [NODE_VALIDATOR, PROPERTY_VALIDATOR]) {
      for (const validatorQuad of store.getQuads(component, validatorPredicate, null, null)) {
        const validatorTypes = typeOf(store, validatorQuad.object);
        if (!validatorTypes.includes(SPARQL_SELECT_VALIDATOR) && !validatorTypes.includes(SPARQL_ASK_VALIDATOR)) {
          throw new TurtlePolicyError(
            `Validator on component ${component.value} must be a sh:SPARQLSelectValidator or sh:SPARQLAskValidator.`,
          );
        }
        validateSparqlBlock(
          store,
          validatorQuad.object,
          `Validator on component ${component.value}`,
        );
      }
    }
    for (const validatorQuad of store.getQuads(component, VALIDATOR, null, null)) {
      const validatorTypes = typeOf(store, validatorQuad.object);
      const hasAsk = store.getQuads(validatorQuad.object, ASK, null, null).length > 0;
      if (!validatorTypes.includes(SPARQL_ASK_VALIDATOR) || !hasAsk) {
        throw new TurtlePolicyError(
          `Generic sh:validator on component ${component.value} must be a sh:SPARQLAskValidator with sh:ask (the runtime refuses generic SELECT validators).`,
        );
      }
      validateSparqlBlock(store, validatorQuad.object, `Validator on component ${component.value}`);
    }
  }
}

export class TurtlePolicyError extends Error {
  readonly code: string | undefined;

  constructor(message: string, code?: string) {
    super(message);
    this.name = 'TurtlePolicyError';
    this.code = code;
  }
}

export type ParsedTurtlePolicy = {
  /** Number of shapes declaring `sh:targetClass`. */
  shape_count: number;
};

export function parseTurtlePolicyShapes(turtle: string): ParsedTurtlePolicy {
  let store: Store;
  try {
    store = new Store(new Parser({ format: 'text/turtle' }).parse(turtle));
  } catch (err) {
    throw new TurtlePolicyError(
      `Policy shapes Turtle failed to parse: ${err instanceof Error ? err.message : 'unknown error'}`,
    );
  }

  // Features that nothing executes: rejected explicitly rather than letting
  // a policy read as "conforms" unexecuted. JavaScript features are a
  // permanent governance-policy non-feature with a structured refusal code.
  for (const typeQuad of store.getQuads(null, RDF_TYPE_PREDICATE, null, null)) {
    if (SHACL_JS_TYPE_IRIS.has(typeQuad.object.value)) {
      throw new TurtlePolicyError(
        `Policy shapes must not use SHACL JavaScript type ${typeQuad.object.value.replace(SHACL_NS, 'sh:')}: no configured engine executes JavaScript in governance policies and it would be silently ignored (a governance gate must never pass unexecuted) [SHACL_JS_UNSUPPORTED].`,
        'SHACL_JS_UNSUPPORTED',
      );
    }
  }
  for (const feature of UNEXECUTED_FEATURES) {
    if (store.getQuads(null, feature.predicate, null, null).length > 0) {
      throw new TurtlePolicyError(
        `Policy shapes must not use ${feature.label}: no configured engine executes it and it would be silently ignored (a governance gate must never pass unexecuted)${feature.code ? ` [${feature.code}]` : ''}.`,
        feature.code,
      );
    }
  }

  // SHACL-AF constructs (rules, SPARQL functions, custom constraint
  // components, bounded node expressions) are executed by the SHACL-AF
  // runtime sidecar; registration validates their structure and SPARQL
  // safety so a registered policy can never rely on silently-ignored
  // semantics.
  validateParameterPaths(store);
  validateRules(store);
  validateFunctions(store);
  validateConstraintComponents(store);
  const expressionPathSubjects = validateNodeExpressions(store);

  // Property shapes are the objects of sh:property: their SPARQL semantics
  // in the registry's SPARQL-capable engine differ from the W3C prebinding
  // model, so sh:sparql is only supported on node shapes (constraints on
  // values are expressible with a traversal in the query).
  const propertyShapeSubjects = new Set(
    store.getQuads(null, PROPERTY, null, null).map((quad) => quad.object.value),
  );

  // Every sh:target must reference a SPARQL-based target (a node with
  // sh:select); other sh:target forms are silently inert in the engine.
  for (const quad of store.getQuads(null, TARGET, null, null)) {
    const selects = store.getQuads(quad.object, SELECT, null, null).filter((q) => q.object.termType === 'Literal');
    if (selects.length === 0) {
      throw new TurtlePolicyError(
        `Shape ${quad.subject.value} uses sh:target without a SPARQL-based target: sh:target must reference a node declaring sh:select (the registry does not support other sh:target forms).`,
      );
    }
    for (const selectQuad of selects) {
      assertSparqlTextSafe(selectQuad.object.value, `Shape ${quad.subject.value} sh:target`);
    }
  }

  const shapeSubjects = new Set<string>();
  for (const quad of store.getQuads(null, TARGET_CLASS, null, null)) {
    shapeSubjects.add(quad.subject.value);
  }
  // SPARQL-based targets also count as shape targeting (validated above).
  for (const quad of store.getQuads(null, TARGET, null, null)) {
    shapeSubjects.add(quad.subject.value);
  }
  if (shapeSubjects.size === 0) {
    throw new TurtlePolicyError(
      'Policy shapes must declare at least one shape with sh:targetClass over a urn:sg:entity-type: IRI (or a SPARQL-based sh:target with sh:select).',
    );
  }

  for (const predicate of [TARGET_NODE, TARGET_OBJECTS_OF, TARGET_SUBJECTS_OF]) {
    const offending = store.getQuads(null, predicate, null, null);
    if (offending.length > 0) {
      throw new TurtlePolicyError(
        `Policy shapes must not use ${predicate.replace(SHACL_NS, 'sh:')}; target publications with sh:targetClass over urn:sg:entity-type: IRIs.`,
      );
    }
  }

  for (const quad of store.getQuads(null, SPARQL, null, null)) {
    if (propertyShapeSubjects.has(quad.subject.value)) {
      throw new TurtlePolicyError(
        'sh:sparql on property shapes is not supported: the registry\'s SPARQL engine evaluates property-shape constraints outside the W3C prebinding model. Put the constraint on the node shape and traverse with a property path (for example: $this <urn:sg:property:name> ?value).',
      );
    }
    validateSparqlBlock(store, quad.object, `Shape ${quad.subject.value} sh:sparql`);
  }

  // Simple sg-vocabulary paths for shape constraints; SHACL-AF parameter
  // nodes carry their own predicate IRIs and are validated separately
  // (localname-derivable rule), so they are exempt here.
  const parameterNodes = new Set(
    store.getQuads(null, PARAMETER, null, null).map((quad) => quad.object.value),
  );
  for (const quad of store.getQuads(null, PATH, null, null)) {
    if (parameterNodes.has(quad.subject.value)) continue;
    if (expressionPathSubjects.has(quad.subject.value)) continue;
    const target = quad.object;
    const valid =
      target.termType === 'NamedNode' &&
      (target.value.startsWith(SG_PROPERTY_PREFIX) || target.value.startsWith(SG_PREDICATE_PREFIX));
    if (!valid) {
      throw new TurtlePolicyError(
        `Policy shapes sh:path must be a simple IRI under ${SG_PROPERTY_PREFIX} or ${SG_PREDICATE_PREFIX} (got ${target.value}).`,
      );
    }
  }

  for (const quad of store.getQuads(null, PATTERN, null, null)) {
    if (quad.object.termType !== 'Literal') {
      throw new TurtlePolicyError('Policy shapes sh:pattern must be a string literal.');
    }
    try {
      RE2JS.compile(quad.object.value);
    } catch {
      throw new TurtlePolicyError(
        `Policy shapes sh:pattern is not a valid RE2 regular expression (backreferences and lookarounds are unsupported): ${quad.object.value}`,
      );
    }
    const paths = store.getQuads(quad.subject, PATH, null, null);
    if (paths.length !== 1) {
      throw new TurtlePolicyError(
        'Policy shapes with sh:pattern must declare exactly one simple sh:path on the same property shape.',
      );
    }
  }

  return { shape_count: shapeSubjects.size };
}

/**
 * Bounded datatypes and literal values for OWL profile v11 data properties.
 *
 * The supported datatype subset is intentionally tiny and totally projected:
 * `xsd:string`, `xsd:boolean`, `xsd:integer`, and `xsd:decimal` (with
 * `xsd:integer` a subtype of `xsd:decimal`). Literals are canonicalized
 * deterministically so authored Turtle and legacy JSON documents with
 * equivalent lexical forms digest identically. Language-tagged literals and
 * every other datatype are refused fail-closed.
 */

export function isWellFormedUnicode(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (index + 1 >= value.length) return false;
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      index += 1;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return false;
    }
  }
  return true;
}

export const XSD_STRING_DATATYPE = 'http://www.w3.org/2001/XMLSchema#string';
export const XSD_BOOLEAN_DATATYPE = 'http://www.w3.org/2001/XMLSchema#boolean';
export const XSD_INTEGER_DATATYPE = 'http://www.w3.org/2001/XMLSchema#integer';
export const XSD_DECIMAL_DATATYPE = 'http://www.w3.org/2001/XMLSchema#decimal';

export const ONTOLOGY_DATA_DATATYPES = [
  XSD_STRING_DATATYPE,
  XSD_BOOLEAN_DATATYPE,
  XSD_INTEGER_DATATYPE,
  XSD_DECIMAL_DATATYPE,
] as const;

export type OntologyDataDatatype = (typeof ONTOLOGY_DATA_DATATYPES)[number];

export const ONTOLOGY_MAX_DATA_LITERAL_LENGTH = 1000;

export type OntologyDataLiteral = {
  value: string;
  datatype: OntologyDataDatatype;
};

export class OntologyDataError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'OntologyDataError';
  }
}

export function isOntologyDataDatatype(value: unknown): value is OntologyDataDatatype {
  return (
    typeof value === 'string' &&
    (ONTOLOGY_DATA_DATATYPES as readonly string[]).includes(value)
  );
}

export function requireOntologyDataDatatype(value: unknown, context: string): OntologyDataDatatype {
  if (typeof value !== 'string' || value.length === 0) {
    throw new OntologyDataError(
      'OWL_DATA_RANGE_UNSUPPORTED',
      `${context} must be a supported XSD datatype IRI.`,
    );
  }
  if (!isOntologyDataDatatype(value)) {
    throw new OntologyDataError(
      'OWL_DATA_RANGE_UNSUPPORTED',
      `${context} uses unsupported datatype ${value}; supported datatypes are xsd:string, xsd:boolean, xsd:integer, and xsd:decimal.`,
    );
  }
  return value;
}

function canonicalizeIntegerLexical(raw: string, context: string): string {
  if (!/^[+-]?\d+$/.test(raw)) {
    throw new OntologyDataError(
      'OWL_DATA_VALUE_INVALID',
      `${context} value ${JSON.stringify(raw)} is not a valid xsd:integer literal.`,
    );
  }
  if (raw.length > ONTOLOGY_MAX_DATA_LITERAL_LENGTH) {
    throw new OntologyDataError(
      'OWL_LIMIT_EXCEEDED',
      `${context} literal exceeds the length limit of ${ONTOLOGY_MAX_DATA_LITERAL_LENGTH}.`,
    );
  }
  const negative = raw.startsWith('-');
  const digits = raw.replace(/^[+-]?/, '').replace(/^0+(?=\d)/, '');
  const normalizedDigits = digits.length === 0 ? '0' : digits;
  if (normalizedDigits === '0') return '0';
  return `${negative ? '-' : ''}${normalizedDigits}`;
}

function canonicalizeDecimalLexical(raw: string, context: string): string {
  if (!/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/.test(raw)) {
    throw new OntologyDataError(
      'OWL_DATA_VALUE_INVALID',
      `${context} value ${JSON.stringify(raw)} is not a valid xsd:decimal literal.`,
    );
  }
  if (raw.length > ONTOLOGY_MAX_DATA_LITERAL_LENGTH) {
    throw new OntologyDataError(
      'OWL_LIMIT_EXCEEDED',
      `${context} literal exceeds the length limit of ${ONTOLOGY_MAX_DATA_LITERAL_LENGTH}.`,
    );
  }
  const negative = raw.startsWith('-');
  const unsigned = raw.replace(/^[+-]?/, '');
  const [rawIntegerPart = '', rawFractionPart = ''] = unsigned.split('.');
  const integerPart = rawIntegerPart.replace(/^0+(?=\d)/, '') || '0';
  const fractionPart = rawFractionPart.replace(/0+$/, '');
  let normalized = fractionPart.length > 0 ? `${integerPart}.${fractionPart}` : integerPart;
  if (/^0(?:\.0*)?$/.test(normalized)) normalized = '0';
  return negative && normalized !== '0' ? `-${normalized}` : normalized;
}

export function normalizeOntologyDataLiteral(
  rawValue: unknown,
  rawDatatype: unknown,
  context = 'Data literal',
): OntologyDataLiteral {
  if (typeof rawValue !== 'string') {
    throw new OntologyDataError(
      'OWL_DATA_VALUE_INVALID',
      `${context} value must be a string.`,
    );
  }
  if (!isWellFormedUnicode(rawValue)) {
    throw new OntologyDataError(
      'OWL_DATA_VALUE_INVALID',
      `${context} value must be well-formed Unicode (no unpaired surrogates).`,
    );
  }
  const datatype = requireOntologyDataDatatype(
    rawDatatype === undefined || rawDatatype === null ? XSD_STRING_DATATYPE : rawDatatype,
    context,
  );
  if (rawValue.length > ONTOLOGY_MAX_DATA_LITERAL_LENGTH) {
    throw new OntologyDataError(
      'OWL_LIMIT_EXCEEDED',
      `${context} literal exceeds the length limit of ${ONTOLOGY_MAX_DATA_LITERAL_LENGTH}.`,
    );
  }
  if (datatype === XSD_STRING_DATATYPE) {
    return { value: rawValue, datatype };
  }
  if (datatype === XSD_BOOLEAN_DATATYPE) {
    if (rawValue === 'true' || rawValue === '1') {
      return { value: 'true', datatype };
    }
    if (rawValue === 'false' || rawValue === '0') {
      return { value: 'false', datatype };
    }
    throw new OntologyDataError(
      'OWL_DATA_VALUE_INVALID',
      `${context} value ${JSON.stringify(rawValue)} is not a valid xsd:boolean literal.`,
    );
  }
  if (datatype === XSD_INTEGER_DATATYPE) {
    return { value: canonicalizeIntegerLexical(rawValue, context), datatype };
  }
  return { value: canonicalizeDecimalLexical(rawValue, context), datatype };
}

function numericValueKey(value: string): string {
  return value.includes('.') ? `number:${value}` : `number:${value}.0`;
}

/** Equality key under the bounded value-space model (integer/decimal share numbers). */
export function ontologyDataLiteralValueKey(literal: OntologyDataLiteral): string {
  if (literal.datatype === XSD_STRING_DATATYPE) return `string:${literal.value}`;
  if (literal.datatype === XSD_BOOLEAN_DATATYPE) return `boolean:${literal.value}`;
  if (literal.datatype === XSD_INTEGER_DATATYPE) return numericValueKey(literal.value);
  return numericValueKey(literal.value);
}

export function ontologyDatatypeSubtype(
  child: OntologyDataDatatype,
  parent: OntologyDataDatatype,
): boolean {
  return child === parent || (child === XSD_INTEGER_DATATYPE && parent === XSD_DECIMAL_DATATYPE);
}

export function ontologyDatatypesCompatible(
  left: OntologyDataDatatype,
  right: OntologyDataDatatype,
): boolean {
  return ontologyDatatypeSubtype(left, right) || ontologyDatatypeSubtype(right, left);
}

/**
 * Intersection of a non-empty datatype constraint list, or null when the
 * constraints are mutually disjoint. With the bounded four-type lattice a
 * non-empty intersection exists iff the most specific datatype is a subtype
 * of every constraint.
 */
export function ontologyDatatypeIntersection(
  datatypes: readonly OntologyDataDatatype[],
): OntologyDataDatatype | null {
  if (datatypes.length === 0) return null;
  let best = datatypes[0]!;
  for (const datatype of datatypes) {
    if (ontologyDatatypeSubtype(datatype, best)) {
      best = datatype;
    } else if (!ontologyDatatypeSubtype(best, datatype)) {
      return null;
    }
  }
  for (const datatype of datatypes) {
    if (!ontologyDatatypeSubtype(best, datatype)) return null;
  }
  return best;
}

/**
 * Value-space membership under the bounded model: xsd:integer values are
 * xsd:decimal values, and a decimal literal with an integral value belongs to
 * xsd:integer (XSD integer is the integral subset of decimal). String and
 * boolean literals belong only to their own datatypes.
 */
export function ontologyLiteralSatisfiesDatatype(
  literal: OntologyDataLiteral,
  datatype: OntologyDataDatatype,
): boolean {
  if (datatype === XSD_STRING_DATATYPE) return literal.datatype === XSD_STRING_DATATYPE;
  if (datatype === XSD_BOOLEAN_DATATYPE) return literal.datatype === XSD_BOOLEAN_DATATYPE;
  if (
    literal.datatype !== XSD_INTEGER_DATATYPE &&
    literal.datatype !== XSD_DECIMAL_DATATYPE
  ) {
    return false;
  }
  if (datatype === XSD_DECIMAL_DATATYPE) return true;
  if (literal.datatype === XSD_INTEGER_DATATYPE) return true;
  return !literal.value.includes('.');
}

export function ontologyLiteralFamily(
  literal: OntologyDataLiteral,
): 'numeric' | 'string' | 'boolean' {
  if (literal.datatype === XSD_STRING_DATATYPE) return 'string';
  if (literal.datatype === XSD_BOOLEAN_DATATYPE) return 'boolean';
  return 'numeric';
}

export function ontologyDatatypeFamily(
  datatype: OntologyDataDatatype,
): 'numeric' | 'string' | 'boolean' {
  if (datatype === XSD_STRING_DATATYPE) return 'string';
  if (datatype === XSD_BOOLEAN_DATATYPE) return 'boolean';
  return 'numeric';
}

"""Compatibility support for bounded SHACL-AF and SHACL 1.2 node expressions.

pyshacl 0.40.2 parses ``sh:filterShape`` / ``sh:nodes`` node expressions but
its evaluation branch calls ``filter_shape.validate(data_graph, n)`` with the
wrong arguments, so any filter shape expression raises ``AttributeError``
(``RdfLibDataGraph`` has no ``sparql_mode``). The branch is explicitly marked
as untested upstream.

pyshacl also predates the SHACL 1.2 Node Expressions library (``shnex:``
namespace). The runtime sidecar implements a bounded, deterministic subset of
those operators here while keeping the registry's prepared-shapes-only
boundary:

- ``shnex:exists`` -> ``(true)`` / ``(false)``;
- ``shnex:if`` + optional ``shnex:then`` / ``shnex:else`` (lazy branch
  evaluation; only the literal ``true`` selects ``shnex:then``);
- ``shnex:distinct`` (duplicates removed using RDF term equality);
- ``shnex:remove`` + ``shnex:nodes`` (set remove preserving input order);
- ``shnex:count`` (bounded integer count);
- ``shnex:pathValues`` + optional ``shnex:focusNode`` (same bounded property
  path grammar as legacy ``sh:path``);
- ``shnex:EmptyExpression`` (empty blank node -> empty output sequence);
- bounded list transforms ``shnex:limit``, ``shnex:offset``, and
  ``shnex:orderBy`` + optional ``shnex:desc``;
- bounded advanced sequence operations ``shnex:flatMap``, ``shnex:findFirst``,
  and ``shnex:matchAll``.

Legacy SHACL-AF node expressions stay supported. Malformed, mixed, or
unsupported ``shnex:`` graphs fail closed with ``ReportableRuntimeError``.

The patch also wires the active ``SHACLExecutor`` through context variables
while ``ExpressionConstraint`` and ``TripleRule`` evaluate node expressions so
``sh:filterShape`` + ``sh:nodes`` validates each candidate using the real
``Shape.validate(executor, data_graph, candidate)`` path; nested filter shapes
are bounded to 8 levels.

Shapes are still prepared and bounded by the registry before reaching this
sidecar; the patch only supplies execution semantics for the supported forms.
"""

from __future__ import annotations

import contextvars
from contextlib import contextmanager
from typing import Any, Callable, Iterator

from rdflib import BNode, Literal, URIRef
from rdflib.namespace import RDF, XSD
from rdflib.plugins.sparql.aggregates import numeric, type_promotion
from pyshacl.consts import SH_detail, SH_filterShape, SH_message, SH_nodes
from pyshacl.constraints.constraint_component import ConstraintComponent
from pyshacl.errors import ConstraintLoadError, ReportableRuntimeError
import pyshacl.constraints as constraints_module
import pyshacl.constraints.advanced as advanced_constraints
import pyshacl.helper.expression_helper as expression_helper
import pyshacl.rules.triple as triple_rules
import pyshacl.shape as shape_module

SHNEX_NS = "http://www.w3.org/ns/shacl-node-expr#"
SHNEX_EXISTS = SHNEX_NS + "exists"
SHNEX_IF = SHNEX_NS + "if"
SHNEX_THEN = SHNEX_NS + "then"
SHNEX_ELSE = SHNEX_NS + "else"
SHNEX_DISTINCT = SHNEX_NS + "distinct"
SHNEX_REMOVE = SHNEX_NS + "remove"
SHNEX_NODES = SHNEX_NS + "nodes"
SHNEX_COUNT = SHNEX_NS + "count"
SHNEX_PATH_VALUES = SHNEX_NS + "pathValues"
SHNEX_FOCUS_NODE = SHNEX_NS + "focusNode"
SHNEX_VAR = SHNEX_NS + "var"
SHNEX_CONCAT = SHNEX_NS + "concat"
SHNEX_FILTER_SHAPE = SHNEX_NS + "filterShape"
SHNEX_INSTANCES_OF = SHNEX_NS + "instancesOf"
SHNEX_MIN = SHNEX_NS + "min"
SHNEX_MAX = SHNEX_NS + "max"
SHNEX_SUM = SHNEX_NS + "sum"
SHNEX_LIMIT = SHNEX_NS + "limit"
SHNEX_OFFSET = SHNEX_NS + "offset"
SHNEX_ORDER_BY = SHNEX_NS + "orderBy"
SHNEX_DESC = SHNEX_NS + "desc"
SHNEX_FLAT_MAP = SHNEX_NS + "flatMap"
SHNEX_FIND_FIRST = SHNEX_NS + "findFirst"
SHNEX_MATCH_ALL = SHNEX_NS + "matchAll"
SHNEX_NODES_MATCHING = SHNEX_NS + "nodesMatching"
SHNEX_CONFORMS_TO_SHAPE = SHNEX_NS + "conformsToShape"
SHNEX_ARG = SHNEX_NS + "arg"

SUPPORTED_SHNEX_PREDICATES = frozenset(
    {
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
    }
)

MAX_FILTER_SHAPE_DEPTH = 8
MAX_SHNEX_EXPRESSION_DEPTH = 16
MAX_SHNEX_LIST_ITEMS = 64
MAX_SHNEX_RESULT_NODES = 1024
MAX_SHNEX_INSTANCE_NODES = 1024
MAX_SHNEX_EVALUATION_STEPS = 16384
MAX_SHNEX_VALIDATION_STEPS = 65536
MAX_SHNEX_SAFE_INTEGER = 9007199254740991
SHACL_NS = "http://www.w3.org/ns/shacl#"
SH_NODE_SHAPE = URIRef(SHACL_NS + "NodeShape")
SH_PROPERTY_SHAPE = URIRef(SHACL_NS + "PropertyShape")
SH_PATH = URIRef(SHACL_NS + "path")
SH_PATTERN = URIRef(SHACL_NS + "pattern")
SH_RULE = URIRef(SHACL_NS + "rule")
SH_DEACTIVATED = URIRef(SHACL_NS + "deactivated")
SH_NODE_BY_EXPRESSION = URIRef(SHACL_NS + "nodeByExpression")
SH_NODE_BY_EXPRESSION_COMPONENT = URIRef(
    SHACL_NS + "NodeByExpressionConstraintComponent"
)
SH_BODY_EXPRESSION = URIRef(SHACL_NS + "bodyExpression")
SH_PARAMETER = URIRef(SHACL_NS + "parameter")
SH_KEY_PARAMETER = URIRef(SHACL_NS + "keyParameter")
SH_NAMED_PARAMETER_EXPRESSION_FUNCTION = URIRef(
    SHACL_NS + "NamedParameterExpressionFunction"
)
SH_LIST_PARAMETER_EXPRESSION_FUNCTION = URIRef(
    SHACL_NS + "ListParameterExpressionFunction"
)
SH_SPARQL_FUNCTION = URIRef(SHACL_NS + "SPARQLFunction")
CUSTOM_FUNCTION_RESERVED_NAMESPACES = (
    SHACL_NS,
    SHNEX_NS,
    "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
    "http://www.w3.org/2000/01/rdf-schema#",
    "http://www.w3.org/ns/sparql#",
)
SH_FILTER_DIRECT_LINK_PREDICATES = {
    URIRef(SHACL_NS + name)
    for name in ("property", "node", "not", "qualifiedValueShape", "condition")
}
SH_FILTER_LIST_LINK_PREDICATES = {
    URIRef(SHACL_NS + name) for name in ("and", "or", "xone")
}
SH_TARGET_PREDICATES = {
    URIRef(SHACL_NS + name)
    for name in (
        "targetClass",
        "targetNode",
        "targetObjectsOf",
        "targetSubjectsOf",
        "target",
    )
}
RDF_FIRST = str(RDF.first)
RDF_REST = str(RDF.rest)
RDF_NIL = RDF.nil
RDFS_SUBCLASS = URIRef("http://www.w3.org/2000/01/rdf-schema#subClassOf")

_CURRENT_EXECUTOR: contextvars.ContextVar[Any] = contextvars.ContextVar(
    "signet_shacl_executor", default=None
)
_FILTER_SHAPE_DEPTH: contextvars.ContextVar[int] = contextvars.ContextVar(
    "signet_shacl_filter_shape_depth", default=0
)
_SHNEX_EVALUATION_BUDGET: contextvars.ContextVar[list[int] | None] = (
    contextvars.ContextVar("signet_shnex_evaluation_budget", default=None)
)
_SHNEX_VALIDATION_BUDGET: contextvars.ContextVar[list[int] | None] = (
    contextvars.ContextVar("signet_shnex_validation_budget", default=None)
)
_VALIDATED_FILTER_SHAPES: contextvars.ContextVar[set[tuple[Any, ...]] | None] = (
    contextvars.ContextVar("signet_shacl_validated_filter_shapes", default=None)
)
_SHNEX_ARG_SCOPE: contextvars.ContextVar[dict[tuple[str, Any], Any] | None] = (
    contextvars.ContextVar("signet_shnex_arg_scope", default=None)
)
_SHNEX_CUSTOM_FUNCTIONS: contextvars.ContextVar[dict[int, dict[str, Any]] | None] = (
    contextvars.ContextVar("signet_shnex_custom_functions", default=None)
)


@contextmanager
def shnex_validation_budget() -> Iterator[None]:
    """Bound cumulative shnex work across all expressions in one validation."""
    budget_token = None
    cache_token = None
    function_cache_token = None
    if _SHNEX_VALIDATION_BUDGET.get() is None:
        budget_token = _SHNEX_VALIDATION_BUDGET.set([MAX_SHNEX_VALIDATION_STEPS])
    if _VALIDATED_FILTER_SHAPES.get() is None:
        cache_token = _VALIDATED_FILTER_SHAPES.set(set())
    if _SHNEX_CUSTOM_FUNCTIONS.get() is None:
        function_cache_token = _SHNEX_CUSTOM_FUNCTIONS.set({})
    try:
        yield
    finally:
        if function_cache_token is not None:
            _SHNEX_CUSTOM_FUNCTIONS.reset(function_cache_token)
        if cache_token is not None:
            _VALIDATED_FILTER_SHAPES.reset(cache_token)
        if budget_token is not None:
            _SHNEX_VALIDATION_BUDGET.reset(budget_token)


def _consume_shnex_budget(steps: int = 1) -> None:
    evaluation = _SHNEX_EVALUATION_BUDGET.get()
    validation = _SHNEX_VALIDATION_BUDGET.get()
    if evaluation is not None and evaluation[0] < steps:
        raise ReportableRuntimeError(
            f"shnex node expression evaluation exceeds the {MAX_SHNEX_EVALUATION_STEPS}-step budget."
        )
    if validation is not None and validation[0] < steps:
        raise ReportableRuntimeError(
            f"shnex node expression evaluation exceeds the {MAX_SHNEX_VALIDATION_STEPS}-step validation budget."
        )
    if evaluation is not None:
        evaluation[0] -= steps
    if validation is not None:
        validation[0] -= steps

_installed = False


def _term_key(node: Any) -> tuple[str, str, str, str]:
    """Exact RDF term identity with a total, deterministic tuple order."""
    if isinstance(node, Literal):
        return (
            "Literal",
            str(node),
            str(node.datatype) if node.datatype is not None else "",
            node.language or "",
        )
    if isinstance(node, BNode):
        return ("BNode", str(node), "", "")
    return (type(node).__name__, str(node), "", "")


def _is_true_only(nodes: Any) -> bool:
    if not isinstance(nodes, (list, tuple, set)):
        return False
    if len(nodes) != 1:
        return False
    node = next(iter(nodes))
    return _term_key(node) == _term_key(Literal(True))


def _single_shnex_value(pairs: list[tuple[Any, Any]], predicate: str) -> Any:
    values = [obj for pred, obj in pairs if str(pred) == predicate]
    if len(values) != 1:
        raise ReportableRuntimeError(
            f"A {predicate.replace(SHNEX_NS, 'shnex:')} node expression requires exactly one value."
        )
    return values[0]


def _shnex_sequence(value: Any) -> list[Any]:
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, set):
        return sorted(value, key=_term_key)
    return list(value)


def _shnex_nonnegative_integer(
    pairs: list[tuple[Any, Any]], predicate: str
) -> int:
    value = _single_shnex_value(pairs, predicate)
    label = predicate.replace(SHNEX_NS, "shnex:")
    lexical = str(value) if isinstance(value, Literal) else ""
    if (
        not isinstance(value, Literal)
        or value.datatype != XSD.integer
        or value.language is not None
        or not lexical.isascii()
        or not lexical.isdigit()
    ):
        raise ReportableRuntimeError(
            f"A {label} node expression requires one nonnegative xsd:integer literal."
        )
    number = int(lexical)
    if number < 0 or number > MAX_SHNEX_SAFE_INTEGER:
        raise ReportableRuntimeError(
            f"A {label} node expression requires one nonnegative xsd:integer literal."
        )
    return number


def _shnex_desc(pairs: list[tuple[Any, Any]]) -> bool:
    values = [obj for pred, obj in pairs if str(pred) == SHNEX_DESC]
    if not values:
        return False
    if len(values) != 1:
        raise ReportableRuntimeError(
            "A shnex:orderBy node expression must declare at most one shnex:desc."
        )
    value = values[0]
    if (
        not isinstance(value, Literal)
        or value.datatype != XSD.boolean
        or value.language is not None
        or str(value) not in ("true", "false", "1", "0")
    ):
        raise ReportableRuntimeError(
            "A shnex:desc value must be an xsd:boolean literal."
        )
    return str(value) in ("true", "1")


def _iter_shacl_list(
    graph: Any,
    head: Any,
    *,
    max_items: int,
    label: str,
) -> list[Any]:
    if head == RDF_NIL:
        return []
    if not isinstance(head, (BNode, URIRef)):
        raise ReportableRuntimeError(f"A {label} must be an RDF list.")
    items: list[Any] = []
    seen: set[str] = set()
    current = head
    while current != RDF_NIL:
        if not isinstance(current, (BNode, URIRef)):
            raise ReportableRuntimeError(f"A {label} is malformed.")
        key = str(current)
        if key in seen:
            raise ReportableRuntimeError(f"A {label} contains a cycle.")
        seen.add(key)
        if len(items) >= max_items:
            raise ReportableRuntimeError(
                f"A {label} exceeds the {max_items}-item limit."
            )
        cell_pairs = list(graph.predicate_objects(current))
        if any(
            str(predicate) not in (RDF_FIRST, RDF_REST)
            for predicate, _value in cell_pairs
        ):
            raise ReportableRuntimeError(
                f"A {label} RDF list cells may declare only rdf:first and rdf:rest."
            )
        firsts = list(graph.objects(current, RDF.first))
        rests = list(graph.objects(current, RDF.rest))
        if len(firsts) != 1 or len(rests) != 1:
            raise ReportableRuntimeError(f"A {label} is malformed.")
        items.append(firsts[0])
        current = rests[0]
    return items


def _evaluate_list_expression(expr: Any, sg: Any) -> list[Any]:
    pairs = list(sg.predicate_objects(expr))
    if not pairs:
        raise ReportableRuntimeError("A list expression is empty.")
    for predicate, _obj in pairs:
        if str(predicate) not in (RDF_FIRST, RDF_REST):
            raise ReportableRuntimeError(
                "A list expression may declare only rdf:first and rdf:rest."
            )
    items = _iter_shacl_list(
        sg.graph, expr, max_items=MAX_SHNEX_LIST_ITEMS, label="list expression"
    )
    if len(items) == 0:
        raise ReportableRuntimeError(
            "A list expression must contain at least one item."
        )
    for item in items:
        if not isinstance(item, (URIRef, Literal)):
            raise ReportableRuntimeError(
                "List expression members must be constant IRIs or literals."
            )
    return items


def _validate_runtime_filter_shape(shape_node: Any, sg: Any) -> None:
    if not isinstance(shape_node, (BNode, URIRef)):
        raise ReportableRuntimeError(
            "A filter shape expression must reference a shape node."
        )
    cache = _VALIDATED_FILTER_SHAPES.get()
    cache_key = _term_key(shape_node)
    if cache is not None and cache_key in cache:
        return
    root_types = set(sg.objects(shape_node, RDF.type))
    if SH_NODE_SHAPE not in root_types or SH_PROPERTY_SHAPE in root_types:
        raise ReportableRuntimeError(
            "A filter shape expression must reference an explicitly typed sh:NodeShape."
        )
    if list(sg.objects(shape_node, SH_PATH)):
        raise ReportableRuntimeError(
            "A filter shape NodeShape must not declare sh:path."
        )
    visited: set[str] = set()
    stack: list[tuple[Any, int]] = [(shape_node, 0)]
    while stack:
        node, depth = stack.pop()
        if not isinstance(node, (BNode, URIRef)):
            raise ReportableRuntimeError(
                "A filter shape graph must not contain literal shape nodes."
            )
        key = f"{type(node).__name__}:{node}"
        if key in visited:
            continue
        _consume_shnex_budget()
        visited.add(key)
        if len(visited) > MAX_SHNEX_RESULT_NODES:
            raise ReportableRuntimeError(
                f"A filter shape graph exceeds the {MAX_SHNEX_RESULT_NODES}-node limit."
            )
        if depth > MAX_SHNEX_EXPRESSION_DEPTH:
            raise ReportableRuntimeError(
                f"A filter shape graph exceeds the {MAX_SHNEX_EXPRESSION_DEPTH}-level depth limit."
            )
        if list(sg.objects(node, SH_DEACTIVATED)):
            raise ReportableRuntimeError(
                "A filter shape must not declare sh:deactivated."
            )
        if any(list(sg.objects(node, pred)) for pred in SH_TARGET_PREDICATES):
            raise ReportableRuntimeError(
                "A filter shape must not declare SHACL targets; it is evaluated only as a node filter."
            )
        if list(sg.objects(node, SH_PATTERN)):
            raise ReportableRuntimeError(
                "A filter shape must not use sh:pattern."
            )
        if list(sg.objects(node, SH_RULE)):
            raise ReportableRuntimeError("A filter shape must not declare sh:rule.")
        for predicate in SH_FILTER_DIRECT_LINK_PREDICATES:
            for obj in sg.objects(node, predicate):
                stack.append((obj, depth + 1))
        for predicate in SH_FILTER_LIST_LINK_PREDICATES:
            for head in sg.objects(node, predicate):
                items = _iter_shacl_list(
                    sg.graph,
                    head,
                    max_items=MAX_SHNEX_LIST_ITEMS,
                    label=f"sh:{str(predicate).rsplit('#', 1)[-1]} list",
                )
                _consume_shnex_budget(len(items) + 1)
                if len(items) == 0:
                    raise ReportableRuntimeError(
                        f"A filter shape {str(predicate).replace(SHACL_NS, 'sh:')} list must contain at least one shape."
                    )
                for item in items:
                    stack.append((item, depth + 1))
    if cache is not None:
        cache.add(cache_key)


def _filter_nodes_by_shape(
    shape_node: Any,
    candidates: Any,
    data_graph: Any,
    sg: Any,
    *,
    validate_shape: bool = True,
) -> list[Any]:
    if validate_shape:
        _validate_runtime_filter_shape(shape_node, sg)
    executor = _CURRENT_EXECUTOR.get()
    if executor is None:
        raise ReportableRuntimeError(
            "A filter shape node expression requires a SHACL validation executor."
        )
    depth = _FILTER_SHAPE_DEPTH.get()
    if depth >= MAX_FILTER_SHAPE_DEPTH:
        raise ReportableRuntimeError(
            f"filter shape nesting exceeds the {MAX_FILTER_SHAPE_DEPTH}-level limit."
        )
    try:
        filter_shape = sg.lookup_shape_from_node(shape_node)
    except KeyError as err:
        raise ReportableRuntimeError(
            f"The filter shape {shape_node} is not a well-formed shape in this shapes graph."
        ) from err
    token = _FILTER_SHAPE_DEPTH.set(depth + 1)
    try:
        passing: list[Any] = []
        for candidate in candidates:
            if candidate is None:
                continue
            _consume_shnex_budget()
            conforms, _reports = filter_shape.validate(
                executor, data_graph, candidate
            )
            if conforms:
                passing.append(candidate)
        return passing
    finally:
        _FILTER_SHAPE_DEPTH.reset(token)


def _shnex_instances_of(types: list[Any], data_graph: Any) -> list[Any]:
    if not types:
        return []
    for type_node in types:
        if not isinstance(type_node, URIRef):
            raise ReportableRuntimeError(
                "A shnex:instancesOf expression must produce only class IRIs."
            )
    stack = list(types)
    seen_classes: set[Any] = set()
    instances: list[Any] = []
    seen_instances: set[tuple[Any, ...]] = set()
    while stack:
        class_node = stack.pop()
        if class_node in seen_classes:
            continue
        if len(seen_classes) >= MAX_SHNEX_INSTANCE_NODES:
            raise ReportableRuntimeError(
                f"A shnex:instancesOf class traversal exceeds the {MAX_SHNEX_INSTANCE_NODES}-node limit."
            )
        seen_classes.add(class_node)
        for node in data_graph.subjects(RDF.type, class_node):
            key = _term_key(node)
            if key in seen_instances:
                continue
            if len(seen_instances) >= MAX_SHNEX_INSTANCE_NODES:
                raise ReportableRuntimeError(
                    f"A shnex:instancesOf expression exceeds the {MAX_SHNEX_INSTANCE_NODES}-node result limit."
                )
            seen_instances.add(key)
            instances.append(node)
        for subclass in data_graph.subjects(RDFS_SUBCLASS, class_node):
            if isinstance(subclass, (URIRef, BNode)):
                stack.append(subclass)
    instances.sort(key=_term_key)
    return instances


def _sparql_order_key(node: Any) -> tuple[int, Any]:
    if isinstance(node, BNode):
        return (1, str(node))
    if isinstance(node, URIRef):
        return (2, str(node))
    if isinstance(node, Literal):
        return (3, node)
    raise ReportableRuntimeError(
        "A SPARQL aggregate input must be an RDF term."
    )


def _sum_shnex_nodes(nodes: list[Any]) -> Literal:
    total: Any = 0
    datatype: Any = None
    try:
        for node in nodes:
            value = numeric(node)
            if datatype is None:
                datatype = node.datatype
            else:
                datatype = type_promotion(datatype, node.datatype)
            total = total + value
        if datatype is None:
            return Literal(0, datatype=XSD.integer)
        return Literal(total, datatype=datatype)
    except ReportableRuntimeError:
        raise
    except Exception as err:  # noqa: BLE001 - fail closed as runtime error
        raise ReportableRuntimeError(
            f"A shnex:sum expression could not aggregate its input nodes: {err}"
        ) from err


def _custom_node_expression_functions(sg: Any) -> dict[str, Any]:
    graph = sg.graph
    cache = _SHNEX_CUSTOM_FUNCTIONS.get()
    cache_key = id(graph)
    if cache is not None and cache_key in cache:
        return cache[cache_key]
    named_subjects = set(graph.subjects(RDF.type, SH_NAMED_PARAMETER_EXPRESSION_FUNCTION))
    list_subjects = set(graph.subjects(RDF.type, SH_LIST_PARAMETER_EXPRESSION_FUNCTION))
    body_subjects = set(graph.subjects(SH_BODY_EXPRESSION, None))
    for subject in body_subjects - named_subjects - list_subjects:
        raise ReportableRuntimeError(
            "sh:bodyExpression is only supported on custom named/list parameter expression function IRIs."
        )
    for subject in named_subjects | list_subjects:
        if not isinstance(subject, URIRef):
            raise ReportableRuntimeError("A custom node expression function must be an IRI.")
        if str(subject).startswith(CUSTOM_FUNCTION_RESERVED_NAMESPACES):
            raise ReportableRuntimeError(
                f"Custom node expression function {subject} must not use a reserved namespace."
            )
        if subject in named_subjects and subject in list_subjects:
            raise ReportableRuntimeError(
                "A custom node expression function cannot be both named-parameter and list-parameter."
            )
        types = set(graph.objects(subject, RDF.type))
        if SH_SPARQL_FUNCTION in types:
            raise ReportableRuntimeError(
                "A custom node expression function cannot also be a sh:SPARQLFunction."
            )
    named: dict[Any, dict[str, Any]] = {}
    named_by_key: dict[Any, Any] = {}
    for fn in named_subjects:
        bodies = list(graph.objects(fn, SH_BODY_EXPRESSION))
        if len(bodies) != 1:
            raise ReportableRuntimeError(
                f"Custom named parameter function {fn} must declare exactly one sh:bodyExpression."
            )
        params = list(graph.objects(fn, SH_PARAMETER))
        if len(params) < 1 or len(params) > MAX_SHNEX_LIST_ITEMS:
            raise ReportableRuntimeError(
                f"Custom named parameter function {fn} must declare between 1 and {MAX_SHNEX_LIST_ITEMS} sh:parameter values."
            )
        parameters: set[Any] = set()
        key_parameters: set[Any] = set()
        for param in params:
            if not isinstance(param, (BNode, URIRef)):
                raise ReportableRuntimeError(
                    f"Custom named parameter function {fn} sh:parameter must be a node."
                )
            paths = list(graph.objects(param, SH_PATH))
            if len(paths) != 1 or not isinstance(paths[0], URIRef):
                raise ReportableRuntimeError(
                    f"Custom named parameter function {fn} parameters must declare exactly one IRI sh:path."
                )
            path = paths[0]
            if str(path).startswith(CUSTOM_FUNCTION_RESERVED_NAMESPACES):
                raise ReportableRuntimeError(
                    f"Custom named parameter function {fn} parameter path {path} uses a reserved namespace."
                )
            if path in parameters:
                raise ReportableRuntimeError(
                    f"Custom named parameter function {fn} declares duplicate parameter path {path}."
                )
            key_vals = list(graph.objects(param, SH_KEY_PARAMETER))
            if len(key_vals) > 1:
                raise ReportableRuntimeError(
                    f"Custom named parameter function {fn} parameter {path} must declare at most one sh:keyParameter boolean."
                )
            if key_vals:
                key_val = key_vals[0]
                if (
                    not isinstance(key_val, Literal)
                    or key_val.datatype != XSD.boolean
                    or key_val.language is not None
                    or str(key_val) not in ("true", "false", "1", "0")
                ):
                    raise ReportableRuntimeError(
                        f"Custom named parameter function {fn} sh:keyParameter must be an xsd:boolean literal."
                    )
                if str(key_val) in ("true", "1"):
                    key_parameters.add(path)
            parameters.add(path)
        if not key_parameters:
            raise ReportableRuntimeError(
                f"Custom named parameter function {fn} must declare at least one key parameter (sh:keyParameter true)."
            )
        for key_param in key_parameters:
            if key_param in named_by_key:
                raise ReportableRuntimeError(
                    f"Custom named parameter key parameter {key_param} is declared by more than one function."
                )
            named_by_key[key_param] = fn
        named[fn] = {
            "body": bodies[0],
            "parameters": parameters,
            "key_parameters": key_parameters,
        }
    list_fns: dict[Any, dict[str, Any]] = {}
    for fn in list_subjects:
        bodies = list(graph.objects(fn, SH_BODY_EXPRESSION))
        if len(bodies) != 1:
            raise ReportableRuntimeError(
                f"Custom list parameter function {fn} must declare exactly one sh:bodyExpression."
            )
        seen_params: set[Any] = set()
        params = list(graph.objects(fn, SH_PARAMETER))
        if len(params) > MAX_SHNEX_LIST_ITEMS:
            raise ReportableRuntimeError(
                f"Custom list parameter function {fn} declares too many sh:parameter values."
            )
        for param in params:
            if not isinstance(param, (BNode, URIRef)):
                raise ReportableRuntimeError(
                    f"Custom list parameter function {fn} sh:parameter must be a node."
                )
            paths = list(graph.objects(param, SH_PATH))
            if len(paths) != 1 or not isinstance(paths[0], URIRef):
                raise ReportableRuntimeError(
                    f"Custom list parameter function {fn} parameters must declare exactly one IRI sh:path."
                )
            path = paths[0]
            prefix = SHNEX_NS + "arg"
            suffix = str(path)[len(prefix):] if str(path).startswith(prefix) else ""
            if (
                not suffix
                or not suffix.isascii()
                or not suffix.isdigit()
                or len(suffix) > 16
                or (len(suffix) > 1 and suffix.startswith("0"))
            ):
                raise ReportableRuntimeError(
                    f"Custom list parameter function {fn} parameter path must be shnex:argN with a nonnegative integer N."
                )
            index = int(suffix)
            if index >= MAX_SHNEX_LIST_ITEMS:
                raise ReportableRuntimeError(
                    f"Custom list parameter function {fn} parameter index must be less than {MAX_SHNEX_LIST_ITEMS}."
                )
            if path in seen_params:
                raise ReportableRuntimeError(
                    f"Custom list parameter function {fn} declares duplicate parameter path {path}."
                )
            seen_params.add(path)
        list_fns[fn] = {"body": bodies[0]}
    sparql_functions = {
        subject
        for subject in graph.subjects(RDF.type, SH_SPARQL_FUNCTION)
        if isinstance(subject, URIRef)
    }
    for key_param in named_by_key:
        if key_param in list_fns or key_param in sparql_functions:
            raise ReportableRuntimeError(
                f"Custom named parameter key parameter {key_param} collides with a declared function IRI."
            )
    functions = {
        "named": named,
        "named_by_key": named_by_key,
        "list": list_fns,
    }
    if cache is not None:
        cache[cache_key] = functions
    return functions


def _custom_list_function_arguments(sg: Any, obj: Any) -> list[Any]:
    if obj == RDF_NIL:
        return []
    if isinstance(obj, BNode):
        head_pairs = list(sg.predicate_objects(obj))
        if any(str(pred) in (RDF_FIRST, RDF_REST) for pred, _value in head_pairs):
            if any(str(pred) not in (RDF_FIRST, RDF_REST) for pred, _value in head_pairs):
                raise ReportableRuntimeError(
                    "A custom list function argument list node may declare only rdf:first and rdf:rest."
                )
            return _iter_shacl_list(
                sg.graph,
                obj,
                max_items=MAX_SHNEX_LIST_ITEMS,
                label="custom list function argument list",
            )
    return [obj]


def _evaluate_shnex_expression(
    expr: Any,
    focus_node: Any,
    data_graph: Any,
    sg: Any,
    recurse_depth: int,
    evaluate_child: Callable[..., Any],
) -> Any:
    if recurse_depth > MAX_SHNEX_EXPRESSION_DEPTH:
        raise ReportableRuntimeError(
            f"shnex node expression nesting exceeds the {MAX_SHNEX_EXPRESSION_DEPTH}-level limit."
        )
    _consume_shnex_budget()
    pairs = [
        (pred, obj)
        for pred, obj in sg.predicate_objects(expr)
        if pred != SH_message
    ]
    if not pairs:
        raise ReportableRuntimeError("A shnex node expression is empty.")
    for pred, _obj in pairs:
        predicate = str(pred)
        if predicate not in SUPPORTED_SHNEX_PREDICATES:
            label = (
                predicate.replace(SHNEX_NS, "shnex:")
                if predicate.startswith(SHNEX_NS)
                else predicate
            )
            raise ReportableRuntimeError(
                f"Unsupported or mixed predicate in shnex node expression: {label}."
            )
    keys = {str(pred) for pred, _obj in pairs}

    def child(node: Any) -> Any:
        return evaluate_child(
            node, focus_node, data_graph, sg, recurse_depth=recurse_depth + 1
        )

    if keys == {SHNEX_ARG}:
        value = _single_shnex_value(pairs, SHNEX_ARG)
        scope = _SHNEX_ARG_SCOPE.get()
        if isinstance(value, URIRef):
            if scope is None:
                return []
            key = ("iri", str(value))
            if key not in scope:
                return []
            argument_expression = scope[key]
            empty_token = _SHNEX_ARG_SCOPE.set({})
            try:
                return _shnex_sequence(child(argument_expression))
            finally:
                _SHNEX_ARG_SCOPE.reset(empty_token)
        if (
            isinstance(value, Literal)
            and value.datatype == XSD.integer
            and value.language is None
        ):
            lexical = str(value)
            if not (lexical and lexical.isascii() and lexical.isdigit()):
                raise ReportableRuntimeError(
                    "A shnex:arg node expression requires one parameter IRI or nonnegative safe xsd:integer literal."
                )
            significant = lexical.lstrip("0") or "0"
            if len(significant) > 16:
                raise ReportableRuntimeError(
                    "A shnex:arg integer literal is outside the supported safe range."
                )
            index = int(significant)
            if index > MAX_SHNEX_SAFE_INTEGER:
                raise ReportableRuntimeError(
                    "A shnex:arg integer literal is outside the supported safe range."
                )
            if scope is None:
                return []
            key = ("int", index)
            if key not in scope:
                return []
            return [scope[key]]
        raise ReportableRuntimeError(
            "A shnex:arg node expression requires one parameter IRI or nonnegative safe xsd:integer literal."
        )

    if keys == {SHNEX_VAR}:
        value = _single_shnex_value(pairs, SHNEX_VAR)
        if (
            not isinstance(value, Literal)
            or value.datatype not in (None, XSD.string)
            or value.language is not None
            or len(str(value)) < 1
        ):
            raise ReportableRuntimeError(
                "A shnex:var node expression requires one non-empty xsd:string variable name."
            )
        if str(value) == "focusNode":
            if focus_node is None:
                raise ReportableRuntimeError(
                    "A shnex:var focusNode expression requires a focus node."
                )
            return [focus_node]
        return []

    if keys == {SHNEX_CONCAT}:
        head = _single_shnex_value(pairs, SHNEX_CONCAT)
        members = _iter_shacl_list(
            sg.graph,
            head,
            max_items=MAX_SHNEX_LIST_ITEMS,
            label="shnex:concat list",
        )
        concatenated: list[Any] = []
        for member in members:
            produced = child(member)
            if not isinstance(produced, (list, tuple, set)):
                produced = list(produced)
            concatenated.extend(produced)
            if len(concatenated) > MAX_SHNEX_RESULT_NODES:
                raise ReportableRuntimeError(
                    f"A shnex:concat expression exceeds the {MAX_SHNEX_RESULT_NODES}-node result limit."
                )
        return concatenated

    if keys == {SHNEX_FILTER_SHAPE, SHNEX_NODES}:
        filter_shape = _single_shnex_value(pairs, SHNEX_FILTER_SHAPE)
        nodes_expr = _single_shnex_value(pairs, SHNEX_NODES)
        candidates = child(nodes_expr)
        return _filter_nodes_by_shape(
            filter_shape, candidates, data_graph, sg
        )

    if keys == {SHNEX_INSTANCES_OF}:
        types = child(_single_shnex_value(pairs, SHNEX_INSTANCES_OF))
        if not isinstance(types, (list, tuple, set)):
            types = list(types)
        return _shnex_instances_of(list(types), data_graph)

    if keys == {SHNEX_SUM}:
        produced = child(_single_shnex_value(pairs, SHNEX_SUM))
        if not isinstance(produced, (list, tuple, set)):
            produced = list(produced)
        produced = list(produced)
        if len(produced) > MAX_SHNEX_RESULT_NODES:
            raise ReportableRuntimeError(
                f"A shnex:sum expression exceeds the {MAX_SHNEX_RESULT_NODES}-node input limit."
            )
        return [_sum_shnex_nodes(produced)]

    if keys == {SHNEX_MIN} or keys == {SHNEX_MAX}:
        predicate = SHNEX_MIN if SHNEX_MIN in keys else SHNEX_MAX
        label = "shnex:min" if predicate == SHNEX_MIN else "shnex:max"
        produced = child(_single_shnex_value(pairs, predicate))
        if not isinstance(produced, (list, tuple, set)):
            produced = list(produced)
        produced = list(produced)
        if len(produced) > MAX_SHNEX_RESULT_NODES:
            raise ReportableRuntimeError(
                f"A {label} expression exceeds the {MAX_SHNEX_RESULT_NODES}-node input limit."
            )
        if not produced:
            return []
        try:
            chosen = (
                min(produced, key=_sparql_order_key)
                if predicate == SHNEX_MIN
                else max(produced, key=_sparql_order_key)
            )
        except ReportableRuntimeError:
            raise
        except Exception as err:  # noqa: BLE001 - fail closed as runtime error
            raise ReportableRuntimeError(
                f"A {label} expression could not aggregate its input nodes: {err}"
            ) from err
        return [chosen]

    if keys == {SHNEX_LIMIT, SHNEX_NODES}:
        limit_count = _shnex_nonnegative_integer(pairs, SHNEX_LIMIT)
        produced = _shnex_sequence(child(_single_shnex_value(pairs, SHNEX_NODES)))
        if len(produced) > MAX_SHNEX_RESULT_NODES:
            raise ReportableRuntimeError(
                f"A shnex:limit expression exceeds the {MAX_SHNEX_RESULT_NODES}-node input limit."
            )
        return produced[: min(limit_count, MAX_SHNEX_RESULT_NODES)]

    if keys == {SHNEX_OFFSET, SHNEX_NODES}:
        offset_count = _shnex_nonnegative_integer(pairs, SHNEX_OFFSET)
        produced = _shnex_sequence(child(_single_shnex_value(pairs, SHNEX_NODES)))
        if len(produced) > MAX_SHNEX_RESULT_NODES:
            raise ReportableRuntimeError(
                f"A shnex:offset expression exceeds the {MAX_SHNEX_RESULT_NODES}-node input limit."
            )
        return (
            []
            if offset_count >= len(produced)
            else produced[offset_count:]
        )

    if keys in (
        {SHNEX_ORDER_BY, SHNEX_NODES},
        {SHNEX_ORDER_BY, SHNEX_NODES, SHNEX_DESC},
    ):
        order_expression = _single_shnex_value(pairs, SHNEX_ORDER_BY)
        produced = _shnex_sequence(child(_single_shnex_value(pairs, SHNEX_NODES)))
        if len(produced) > MAX_SHNEX_RESULT_NODES:
            raise ReportableRuntimeError(
                f"A shnex:orderBy expression exceeds the {MAX_SHNEX_RESULT_NODES}-node input limit."
            )
        descending = _shnex_desc(pairs)

        def order_key(node: Any) -> tuple[int, Any]:
            _consume_shnex_budget()
            values = _shnex_sequence(
                evaluate_child(
                    order_expression,
                    node,
                    data_graph,
                    sg,
                    recurse_depth=recurse_depth + 1,
                )
            )
            if not values:
                return (0, "")
            return (1, _sparql_order_key(values[0]))

        try:
            return sorted(produced, key=order_key, reverse=descending)
        except ReportableRuntimeError:
            raise
        except Exception as err:  # noqa: BLE001 - fail closed as runtime error
            raise ReportableRuntimeError(
                f"A shnex:orderBy expression could not order its input nodes: {err}"
            ) from err

    if keys == {SHNEX_FLAT_MAP} or keys == {SHNEX_FLAT_MAP, SHNEX_NODES}:
        flat_expression = _single_shnex_value(pairs, SHNEX_FLAT_MAP)
        if SHNEX_NODES in keys:
            input_nodes = _shnex_sequence(
                child(_single_shnex_value(pairs, SHNEX_NODES))
            )
        else:
            if focus_node is None:
                raise ReportableRuntimeError(
                    "A shnex:flatMap expression without shnex:nodes requires a focus node."
                )
            input_nodes = [focus_node]
        if len(input_nodes) > MAX_SHNEX_RESULT_NODES:
            raise ReportableRuntimeError(
                f"A shnex:flatMap expression exceeds the {MAX_SHNEX_RESULT_NODES}-node input limit."
            )
        flat_result: list[Any] = []
        for input_node in input_nodes:
            _consume_shnex_budget()
            produced = _shnex_sequence(
                evaluate_child(
                    flat_expression,
                    input_node,
                    data_graph,
                    sg,
                    recurse_depth=recurse_depth + 1,
                )
            )
            flat_result.extend(produced)
            if len(flat_result) > MAX_SHNEX_RESULT_NODES:
                raise ReportableRuntimeError(
                    f"A shnex:flatMap expression exceeds the {MAX_SHNEX_RESULT_NODES}-node result limit."
                )
        return flat_result

    if keys == {SHNEX_FIND_FIRST} or keys == {SHNEX_FIND_FIRST, SHNEX_NODES}:
        shape_node = _single_shnex_value(pairs, SHNEX_FIND_FIRST)
        if SHNEX_NODES in keys:
            input_nodes = _shnex_sequence(
                child(_single_shnex_value(pairs, SHNEX_NODES))
            )
        else:
            if focus_node is None:
                raise ReportableRuntimeError(
                    "A shnex:findFirst expression without shnex:nodes requires a focus node."
                )
            input_nodes = [focus_node]
        if len(input_nodes) > MAX_SHNEX_RESULT_NODES:
            raise ReportableRuntimeError(
                f"A shnex:findFirst expression exceeds the {MAX_SHNEX_RESULT_NODES}-node input limit."
            )
        _filter_nodes_by_shape(shape_node, [], data_graph, sg)
        for input_node in input_nodes:
            if input_node is None:
                continue
            passing = _filter_nodes_by_shape(
                shape_node, [input_node], data_graph, sg
            )
            if passing:
                return [input_node]
        return []

    if keys == {SHNEX_MATCH_ALL} or keys == {SHNEX_MATCH_ALL, SHNEX_NODES}:
        shape_node = _single_shnex_value(pairs, SHNEX_MATCH_ALL)
        if SHNEX_NODES in keys:
            input_nodes = _shnex_sequence(
                child(_single_shnex_value(pairs, SHNEX_NODES))
            )
        else:
            if focus_node is None:
                raise ReportableRuntimeError(
                    "A shnex:matchAll expression without shnex:nodes requires a focus node."
                )
            input_nodes = [focus_node]
        if len(input_nodes) > MAX_SHNEX_RESULT_NODES:
            raise ReportableRuntimeError(
                f"A shnex:matchAll expression exceeds the {MAX_SHNEX_RESULT_NODES}-node input limit."
            )
        if any(node is None for node in input_nodes):
            return [Literal(False)]
        passing = _filter_nodes_by_shape(
            shape_node, input_nodes, data_graph, sg
        )
        return [
            Literal(True)
            if len(passing) == len(input_nodes)
            else Literal(False)
        ]

    if keys == {SHNEX_NODES_MATCHING}:
        shape_node = _single_shnex_value(pairs, SHNEX_NODES_MATCHING)
        _validate_runtime_filter_shape(shape_node, sg)
        graph_nodes: set[Any] = set()
        for subject, predicate, obj in data_graph.triples((None, None, None)):
            _consume_shnex_budget()
            if subject is not None:
                graph_nodes.add(subject)
            if predicate is not None:
                graph_nodes.add(predicate)
            if obj is not None:
                graph_nodes.add(obj)
            if len(graph_nodes) > MAX_SHNEX_RESULT_NODES:
                raise ReportableRuntimeError(
                    f"A shnex:nodesMatching expression exceeds the {MAX_SHNEX_RESULT_NODES}-node graph scan limit."
                )
        candidates = sorted(graph_nodes, key=_term_key)
        return _filter_nodes_by_shape(
            shape_node, candidates, data_graph, sg, validate_shape=False
        )

    if keys == {SHNEX_CONFORMS_TO_SHAPE}:
        args = _iter_shacl_list(
            sg.graph,
            _single_shnex_value(pairs, SHNEX_CONFORMS_TO_SHAPE),
            max_items=2,
            label="shnex:conformsToShape argument list",
        )
        if len(args) != 2:
            raise ReportableRuntimeError(
                "A shnex:conformsToShape expression requires exactly two arguments."
            )
        node_values = _shnex_sequence(child(args[0]))
        shape_values = _shnex_sequence(child(args[1]))
        if len(node_values) > 1 or len(shape_values) > 1:
            raise ReportableRuntimeError(
                "A shnex:conformsToShape argument expression must produce at most one output node."
            )
        if len(node_values) == 0 or len(shape_values) == 0:
            return []
        node = node_values[0]
        shape_node = shape_values[0]
        if not isinstance(shape_node, URIRef):
            raise ReportableRuntimeError(
                "A shnex:conformsToShape shape argument must produce a shape IRI."
            )
        if node is None:
            return []
        passing = _filter_nodes_by_shape(shape_node, [node], data_graph, sg)
        return [Literal(True)] if passing else [Literal(False)]

    if keys == {SHNEX_EXISTS}:
        operand = _single_shnex_value(pairs, SHNEX_EXISTS)
        produced = child(operand)
        return [Literal(True)] if len(produced) > 0 else [Literal(False)]

    if keys == {SHNEX_DISTINCT}:
        operand = _single_shnex_value(pairs, SHNEX_DISTINCT)
        produced = child(operand)
        seen: set[tuple[Any, ...]] = set()
        distinct: list[Any] = []
        for node in produced:
            key = _term_key(node)
            if key in seen:
                continue
            seen.add(key)
            distinct.append(node)
        return distinct

    if keys == {SHNEX_COUNT}:
        operand = _single_shnex_value(pairs, SHNEX_COUNT)
        produced = child(operand)
        return [Literal(len(produced), datatype=XSD.integer)]

    if keys == {SHNEX_REMOVE, SHNEX_NODES}:
        removed = child(_single_shnex_value(pairs, SHNEX_REMOVE))
        input_nodes = child(_single_shnex_value(pairs, SHNEX_NODES))
        removed_keys = {_term_key(node) for node in removed}
        return [node for node in input_nodes if _term_key(node) not in removed_keys]

    if SHNEX_IF in keys:
        if not keys.issubset({SHNEX_IF, SHNEX_THEN, SHNEX_ELSE}):
            raise ReportableRuntimeError(
                "A shnex:if node expression may declare only shnex:if, shnex:then, and shnex:else."
            )
        if SHNEX_THEN not in keys and SHNEX_ELSE not in keys:
            raise ReportableRuntimeError(
                "A shnex:if node expression requires at least one of shnex:then or shnex:else."
            )
        condition = child(_single_shnex_value(pairs, SHNEX_IF))
        if _is_true_only(condition):
            if SHNEX_THEN not in keys:
                return []
            return child(_single_shnex_value(pairs, SHNEX_THEN))
        if SHNEX_ELSE not in keys:
            return []
        return child(_single_shnex_value(pairs, SHNEX_ELSE))

    if SHNEX_PATH_VALUES in keys:
        if not keys.issubset({SHNEX_PATH_VALUES, SHNEX_FOCUS_NODE}):
            raise ReportableRuntimeError(
                "A shnex:pathValues node expression may declare only shnex:pathValues and shnex:focusNode."
            )
        path = _single_shnex_value(pairs, SHNEX_PATH_VALUES)
        if SHNEX_FOCUS_NODE in keys:
            focus_result = child(_single_shnex_value(pairs, SHNEX_FOCUS_NODE))
            if not isinstance(focus_result, (list, tuple, set)):
                focus_result = list(focus_result)
            if len(focus_result) == 0:
                return []
            if len(focus_result) > 1:
                raise ReportableRuntimeError(
                    "A shnex:pathValues shnex:focusNode expression produced more than one focus node."
                )
            effective_focus = next(iter(focus_result))
        else:
            if focus_node is None:
                raise ReportableRuntimeError(
                    "A shnex:pathValues node expression requires a focus node."
                )
            effective_focus = focus_node
        try:
            values = expression_helper.value_nodes_from_path(
                sg, effective_focus, path, data_graph
            )
            return sorted(values, key=_term_key)
        except ReportableRuntimeError:
            raise
        except Exception as err:  # noqa: BLE001 - fail closed as runtime error
            raise ReportableRuntimeError(
                f"A shnex:pathValues node expression could not evaluate its path: {err}"
            ) from err

    raise ReportableRuntimeError(
        "Malformed shnex node expression: must use exists, if/then/else, distinct, remove/nodes, count, pathValues/focusNode, var, arg, concat, filterShape/nodes, instancesOf, min, max, sum, limit, offset, orderBy/desc, flatMap, findFirst, matchAll, nodesMatching, or conformsToShape."
    )


def _make_nodes_from_node_expression(
    original: Callable[..., Any],
) -> Callable[..., Any]:
    def nodes_from_node_expression(expr, focus_node, data_graph, sg, recurse_depth=0):
        token = None
        if recurse_depth == 0 and _SHNEX_EVALUATION_BUDGET.get() is None:
            token = _SHNEX_EVALUATION_BUDGET.set([MAX_SHNEX_EVALUATION_STEPS])
        try:
            return _nodes_from_node_expression_inner(
                original,
                nodes_from_node_expression,
                expr,
                focus_node,
                data_graph,
                sg,
                recurse_depth,
            )
        finally:
            if token is not None:
                _SHNEX_EVALUATION_BUDGET.reset(token)

    return nodes_from_node_expression


def _nodes_from_node_expression_inner(
    original: Callable[..., Any],
    evaluate_child: Callable[..., Any],
    expr: Any,
    focus_node: Any,
    data_graph: Any,
    sg: Any,
    recurse_depth: int,
) -> Any:
    if isinstance(expr, BNode):
        expression_pairs = list(sg.predicate_objects(expr))
        if not expression_pairs:
            return []
        if all(str(pred) == str(SH_message) for pred, _obj in expression_pairs):
            raise ReportableRuntimeError(
                "A sh:message-only blank node is not an empty node expression."
            )
        has_list_predicate = any(
            str(pred) in (RDF_FIRST, RDF_REST)
            for pred, _obj in expression_pairs
        )
        if has_list_predicate:
            if any(
                str(pred) not in (RDF_FIRST, RDF_REST)
                for pred, _obj in expression_pairs
            ):
                raise ReportableRuntimeError(
                    "A list expression may declare only rdf:first and rdf:rest."
                )
            return _evaluate_list_expression(expr, sg)
        if any(str(pred).startswith(SHNEX_NS) for pred, _obj in expression_pairs):
            return _evaluate_shnex_expression(
                expr,
                focus_node,
                data_graph,
                sg,
                recurse_depth,
                evaluate_child,
            )
        filter_shapes = set(sg.objects(expr, SH_filterShape))
        nodes_exprs = set(sg.objects(expr, SH_nodes))
        if filter_shapes or nodes_exprs:
            if len(filter_shapes) != 1 or len(nodes_exprs) != 1:
                raise ReportableRuntimeError(
                    "A sh:filterShape node expression requires exactly one sh:filterShape and one sh:nodes."
                )
            other_predicates = {
                predicate
                for predicate, _obj in sg.predicate_objects(expr)
                if predicate not in (SH_message, SH_filterShape, SH_nodes)
            }
            if other_predicates:
                raise ReportableRuntimeError(
                    "A sh:filterShape node expression must not combine sh:filterShape/sh:nodes with other expression predicates."
                )
            filter_node = next(iter(filter_shapes))
            candidates = evaluate_child(
                next(iter(nodes_exprs)),
                focus_node,
                data_graph,
                sg,
                recurse_depth=recurse_depth + 1,
            )
            return _filter_nodes_by_shape(filter_node, candidates, data_graph, sg)
        functions = _custom_node_expression_functions(sg)
        non_message_pairs = [
            (pred, obj) for pred, obj in expression_pairs if pred != SH_message
        ]
        list_matches = [
            (pred, obj)
            for pred, obj in non_message_pairs
            if isinstance(pred, URIRef) and pred in functions["list"]
        ]
        key_matches = [
            (pred, obj)
            for pred, obj in non_message_pairs
            if isinstance(pred, URIRef) and pred in functions["named_by_key"]
        ]
        if list_matches or key_matches:
            if recurse_depth >= MAX_SHNEX_EXPRESSION_DEPTH:
                raise ReportableRuntimeError(
                    f"shnex node expression nesting exceeds the {MAX_SHNEX_EXPRESSION_DEPTH}-level limit."
                )
            _consume_shnex_budget()
            if list_matches and key_matches:
                raise ReportableRuntimeError(
                    "A custom node expression cannot combine list-parameter and named-parameter function predicates."
                )
            if list_matches:
                if len(list_matches) != 1 or len(expression_pairs) != 1:
                    raise ReportableRuntimeError(
                        "A custom list parameter expression must be a blank node with exactly one function call triple."
                    )
                predicate, arguments_object = list_matches[0]
                function = functions["list"][predicate]
                arguments = _custom_list_function_arguments(sg, arguments_object)
                evaluated_arguments: list[Any] = []
                any_empty = False
                for argument in arguments:
                    _consume_shnex_budget()
                    produced = _shnex_sequence(
                        evaluate_child(
                            argument,
                            focus_node,
                            data_graph,
                            sg,
                            recurse_depth=recurse_depth + 1,
                        )
                    )
                    if len(produced) > 1:
                        raise ReportableRuntimeError(
                            "A custom list parameter function argument must produce at most one output node."
                        )
                    if len(produced) == 0:
                        any_empty = True
                    else:
                        evaluated_arguments.append(produced[0])
                if any_empty:
                    return []
                scope = {
                    ("int", index): value
                    for index, value in enumerate(evaluated_arguments)
                }
                scope_token = _SHNEX_ARG_SCOPE.set(scope)
                try:
                    _consume_shnex_budget()
                    body_result = evaluate_child(
                        function["body"],
                        focus_node,
                        data_graph,
                        sg,
                        recurse_depth=recurse_depth + 1,
                    )
                finally:
                    _SHNEX_ARG_SCOPE.reset(scope_token)
                outputs = _shnex_sequence(body_result)
                if len(outputs) > 1:
                    raise ReportableRuntimeError(
                        "A custom list parameter function body must produce at most one output node."
                    )
                return outputs
            matched_functions = {
                functions["named_by_key"][predicate]
                for predicate, _obj in key_matches
            }
            if len(matched_functions) != 1:
                raise ReportableRuntimeError(
                    "A custom named parameter expression cannot combine key parameters from multiple functions."
                )
            function_iri = next(iter(matched_functions))
            function = functions["named"][function_iri]
            parameter_counts: dict[Any, int] = {}
            scope: dict[tuple[str, Any], Any] = {}
            for predicate, obj in non_message_pairs:
                if (
                    not isinstance(predicate, URIRef)
                    or predicate not in function["parameters"]
                ):
                    raise ReportableRuntimeError(
                        f"Custom named parameter expression for {function_iri} uses undeclared parameter predicate {predicate}."
                    )
                parameter_counts[predicate] = parameter_counts.get(predicate, 0) + 1
                if parameter_counts[predicate] != 1:
                    raise ReportableRuntimeError(
                        f"Custom named parameter expression for {function_iri} must provide exactly one value per parameter ({predicate})."
                    )
                scope[("iri", str(predicate))] = obj
            if not any(
                predicate in function["key_parameters"]
                for predicate, _obj in key_matches
            ):
                raise ReportableRuntimeError(
                    f"Custom named parameter expression for {function_iri} requires a key parameter."
                )
            scope_token = _SHNEX_ARG_SCOPE.set(scope)
            try:
                _consume_shnex_budget()
                body_result = evaluate_child(
                    function["body"],
                    focus_node,
                    data_graph,
                    sg,
                    recurse_depth=recurse_depth + 1,
                )
            finally:
                _SHNEX_ARG_SCOPE.reset(scope_token)
            outputs = _shnex_sequence(body_result)
            if len(outputs) > MAX_SHNEX_RESULT_NODES:
                raise ReportableRuntimeError(
                    f"A custom named parameter function expression exceeds the {MAX_SHNEX_RESULT_NODES}-node result limit."
                )
            return outputs
    result = original(expr, focus_node, data_graph, sg, recurse_depth=recurse_depth)
    if isinstance(result, set):
        return sorted(result, key=_term_key)
    return result

class NodeByExpressionConstraint(ConstraintComponent):
    """SHACL 1.2 sh:nodeByExpression constraint component."""

    shacl_constraint_component = SH_NODE_BY_EXPRESSION_COMPONENT

    def __init__(self, shape: Any) -> None:
        super().__init__(shape)
        self.expr_nodes = list(shape.objects(SH_NODE_BY_EXPRESSION))
        if len(self.expr_nodes) < 1:
            raise ConstraintLoadError(
                "NodeByExpressionConstraintComponent must have at least one sh:nodeByExpression predicate.",
                "https://www.w3.org/TR/shacl12-node-expr/#NodeByExpressionConstraintComponent",
            )
        if len(self.expr_nodes) > MAX_SHNEX_LIST_ITEMS:
            raise ConstraintLoadError(
                f"NodeByExpressionConstraintComponent supports at most {MAX_SHNEX_LIST_ITEMS} sh:nodeByExpression values per shape.",
                "https://www.w3.org/TR/shacl12-node-expr/#NodeByExpressionConstraintComponent",
            )

    @classmethod
    def constraint_parameters(cls) -> list[URIRef]:
        return [SH_NODE_BY_EXPRESSION]

    @classmethod
    def constraint_name(cls) -> str:
        return "NodeByExpressionConstraintComponent"

    def make_generic_messages(self, datagraph: Any, focus_node: Any, value_node: Any) -> list[Literal]:
        return [
            Literal(
                "Value does not conform to a shape produced by sh:nodeByExpression."
            )
        ]

    def evaluate(
        self,
        executor: Any,
        data_graph: Any,
        focus_value_nodes: dict[Any, Any],
        _evaluation_path: list[Any],
    ) -> tuple[bool, list[Any]]:
        reports: list[Any] = []
        non_conformant = False
        token = _CURRENT_EXECUTOR.set(executor)
        try:
            for expr in self.expr_nodes:
                for focus, value_nodes in focus_value_nodes.items():
                    for value_node in value_nodes:
                        try:
                            produced = expression_helper.nodes_from_node_expression(
                                expr, value_node, data_graph, self.shape.sg
                            )
                        except ReportableRuntimeError:
                            raise
                        except Exception as err:  # noqa: BLE001 - fail closed
                            raise ReportableRuntimeError(
                                f"sh:nodeByExpression node expression evaluation failed: {err}"
                            ) from err
                        outputs = _shnex_sequence(produced)
                        if len(outputs) > MAX_SHNEX_RESULT_NODES:
                            raise ReportableRuntimeError(
                                f"A sh:nodeByExpression expression exceeds the {MAX_SHNEX_RESULT_NODES}-node output limit."
                            )
                        for shape_iri in outputs:
                            _consume_shnex_budget()
                            if not isinstance(shape_iri, URIRef):
                                raise ReportableRuntimeError(
                                    "A sh:nodeByExpression output node must be a shape IRI."
                                )
                            found = self.shape.get_other_shape(shape_iri)
                            if found is None:
                                raise ReportableRuntimeError(
                                    f"The shape {shape_iri} produced by sh:nodeByExpression is not a well-formed shape in this shapes graph."
                                )
                            if found.deactivated:
                                raise ReportableRuntimeError(
                                    f"The shape {shape_iri} produced by sh:nodeByExpression must not be deactivated."
                                )
                            _consume_shnex_budget()
                            conforms, nested = found.validate(
                                executor,
                                data_graph,
                                focus=value_node,
                                _evaluation_path=_evaluation_path[:],
                            )
                            if not conforms or len(nested) > 0:
                                non_conformant = True
                                expression_messages = list(
                                    self.shape.sg.objects(expr, SH_message)
                                )
                                if len(expression_messages) > 1 or any(
                                    not isinstance(message, Literal)
                                    or (
                                        message.language is None
                                        and message.datatype not in (None, XSD.string)
                                    )
                                    or (
                                        message.language is not None
                                        and message.datatype not in (None, RDF.langString)
                                    )
                                    for message in expression_messages
                                ):
                                    raise ReportableRuntimeError(
                                        "A sh:nodeByExpression expression sh:message must be at most one string or language-tagged string literal."
                                    )
                                messages = (
                                    expression_messages
                                    if expression_messages
                                    else [
                                        Literal(
                                            f"Value does not conform to shape {shape_iri}."
                                        )
                                    ]
                                )
                                text, node, triples = self.make_v_result(
                                    data_graph,
                                    focus,
                                    value_node=value_node,
                                    source_constraint=shape_iri,
                                    extra_messages=messages,
                                )
                                for sub_text, sub_node, sub_triples in nested:
                                    triples.append((node, SH_detail, sub_node))
                                    triples.extend(sub_triples)
                                reports.append((text, node, triples))
        finally:
            _CURRENT_EXECUTOR.reset(token)
        return (not non_conformant), reports


def install_pyshacl_node_expression_compat() -> None:
    """Install the filter-shape execution fix once per worker process."""
    global _installed
    if _installed:
        return
    wrapped = _make_nodes_from_node_expression(expression_helper.nodes_from_node_expression)
    expression_helper.nodes_from_node_expression = wrapped
    advanced_constraints.nodes_from_node_expression = wrapped
    triple_rules.nodes_from_node_expression = wrapped

    if NodeByExpressionConstraint not in constraints_module.ALL_CONSTRAINT_COMPONENTS:
        constraints_module.ALL_CONSTRAINT_COMPONENTS.append(NodeByExpressionConstraint)
    constraints_module.CONSTRAINT_PARAMETERS_MAP.setdefault(
        SH_NODE_BY_EXPRESSION, NodeByExpressionConstraint
    )
    if SH_NODE_BY_EXPRESSION not in constraints_module.ALL_CONSTRAINT_PARAMETERS:
        constraints_module.ALL_CONSTRAINT_PARAMETERS.append(SH_NODE_BY_EXPRESSION)
    cached = getattr(shape_module, "CONSTRAINT_PARAMS", None)
    if cached is not None:
        cached_params, cached_map = cached
        if SH_NODE_BY_EXPRESSION not in cached_params:
            cached_params.append(SH_NODE_BY_EXPRESSION)
        cached_map.setdefault(SH_NODE_BY_EXPRESSION, NodeByExpressionConstraint)

    original_expression_evaluate = advanced_constraints.ExpressionConstraint.evaluate

    def evaluate_with_executor(
        self, executor, data_graph, focus_value_nodes, _evaluation_path
    ):
        token = _CURRENT_EXECUTOR.set(executor)
        try:
            return original_expression_evaluate(
                self, executor, data_graph, focus_value_nodes, _evaluation_path
            )
        finally:
            _CURRENT_EXECUTOR.reset(token)

    advanced_constraints.ExpressionConstraint.evaluate = evaluate_with_executor

    original_triple_apply = triple_rules.TripleRule.apply

    def apply_with_executor(
        self, data_graph, focus_nodes=None, target_graph_identifier=None
    ):
        token = _CURRENT_EXECUTOR.set(self.executor)
        try:
            return original_triple_apply(
                self, data_graph, focus_nodes, target_graph_identifier
            )
        finally:
            _CURRENT_EXECUTOR.reset(token)

    triple_rules.TripleRule.apply = apply_with_executor
    _installed = True

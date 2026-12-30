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
  path grammar as legacy ``sh:path``).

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
from typing import Any, Callable

from rdflib import BNode, Literal
from rdflib.namespace import XSD
from pyshacl.consts import SH_filterShape, SH_message, SH_nodes
from pyshacl.errors import ReportableRuntimeError
import pyshacl.constraints.advanced as advanced_constraints
import pyshacl.helper.expression_helper as expression_helper
import pyshacl.rules.triple as triple_rules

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
    }
)

MAX_FILTER_SHAPE_DEPTH = 8
MAX_SHNEX_EXPRESSION_DEPTH = 16

_CURRENT_EXECUTOR: contextvars.ContextVar[Any] = contextvars.ContextVar(
    "signet_shacl_executor", default=None
)
_FILTER_SHAPE_DEPTH: contextvars.ContextVar[int] = contextvars.ContextVar(
    "signet_shacl_filter_shape_depth", default=0
)

_installed = False


def _term_key(node: Any) -> tuple[Any, ...]:
    """Exact RDF term identity (rdflib Literal equality is value-based)."""
    if isinstance(node, Literal):
        return (
            "Literal",
            str(node),
            str(node.datatype) if node.datatype is not None else None,
            node.language,
        )
    if isinstance(node, BNode):
        return ("BNode", str(node))
    return (type(node).__name__, str(node))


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
            return expression_helper.value_nodes_from_path(
                sg, effective_focus, path, data_graph
            )
        except ReportableRuntimeError:
            raise
        except Exception as err:  # noqa: BLE001 - fail closed as runtime error
            raise ReportableRuntimeError(
                f"A shnex:pathValues node expression could not evaluate its path: {err}"
            ) from err

    raise ReportableRuntimeError(
        "Malformed shnex node expression: must use exists, if/then/else, distinct, remove/nodes, count, or pathValues/focusNode."
    )


def _make_nodes_from_node_expression(
    original: Callable[..., Any],
) -> Callable[..., Any]:
    def nodes_from_node_expression(expr, focus_node, data_graph, sg, recurse_depth=0):
        if isinstance(expr, BNode):
            expression_pairs = list(sg.predicate_objects(expr))
            if any(str(pred).startswith(SHNEX_NS) for pred, _obj in expression_pairs):
                return _evaluate_shnex_expression(
                    expr,
                    focus_node,
                    data_graph,
                    sg,
                    recurse_depth,
                    nodes_from_node_expression,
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
                executor = _CURRENT_EXECUTOR.get()
                if executor is None:
                    raise ReportableRuntimeError(
                        "A sh:filterShape node expression requires a SHACL validation executor."
                    )
                depth = _FILTER_SHAPE_DEPTH.get()
                if depth >= MAX_FILTER_SHAPE_DEPTH:
                    raise ReportableRuntimeError(
                        f"sh:filterShape nesting exceeds the {MAX_FILTER_SHAPE_DEPTH}-level limit."
                    )
                filter_node = next(iter(filter_shapes))
                try:
                    filter_shape = sg.lookup_shape_from_node(filter_node)
                except KeyError as err:
                    raise ReportableRuntimeError(
                        f"The sh:filterShape shape {filter_node} is not a well-formed shape in this shapes graph."
                    ) from err
                candidates = nodes_from_node_expression(
                    next(iter(nodes_exprs)),
                    focus_node,
                    data_graph,
                    sg,
                    recurse_depth=recurse_depth + 1,
                )
                token = _FILTER_SHAPE_DEPTH.set(depth + 1)
                try:
                    passing = set()
                    for candidate in candidates:
                        if candidate is None:
                            continue
                        conforms, _reports = filter_shape.validate(
                            executor, data_graph, candidate
                        )
                        if conforms:
                            passing.add(candidate)
                    return passing
                finally:
                    _FILTER_SHAPE_DEPTH.reset(token)
        return original(expr, focus_node, data_graph, sg, recurse_depth=recurse_depth)

    return nodes_from_node_expression


def install_pyshacl_node_expression_compat() -> None:
    """Install the filter-shape execution fix once per worker process."""
    global _installed
    if _installed:
        return
    wrapped = _make_nodes_from_node_expression(expression_helper.nodes_from_node_expression)
    expression_helper.nodes_from_node_expression = wrapped
    advanced_constraints.nodes_from_node_expression = wrapped
    triple_rules.nodes_from_node_expression = wrapped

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

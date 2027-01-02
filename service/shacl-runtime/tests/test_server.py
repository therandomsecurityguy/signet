"""SHACL-AF runtime sidecar tests.

Runs the real pyshacl engine against the spike-derived fixture: rules feeding
constraints (both TripleRule and SPARQLRule), a custom SPARQL-based constraint
component with parameter interpolation, and a SPARQL function — plus the
service contract (auth, limits, structured errors, determinism, timeout).
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request

import pytest

import server as server_module
from server import Config, create_server

AF_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:> .

ex:onto a <http://www.w3.org/2002/07/owl#Ontology> ;
    sh:declare [ sh:prefix "ex" ; sh:namespace "urn:example:"^^xsd:anyURI ] .

<urn:sg:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_constant> ;
        sh:object ex:constant ;
    ] ;
    sh:rule [
        a sh:SPARQLRule ;
        sh:construct \"\"\"
            CONSTRUCT { $this <urn:sg:property:review_flag> "needs-review" } WHERE {
                $this <urn:sg:property:description> ?value .
                FILTER(CONTAINS(STR(?value), "TODO"))
            }
        \"\"\" ;
        sh:prefixes ex:onto ;
    ] ;
    sh:property [
        sh:path <urn:sg:property:derived_constant> ;
        sh:minCount 1 ;
        sh:message "rule-derived constant must be present" ;
    ] ;
    sh:property [
        sh:path <urn:sg:property:description> ;
        <urn:example:af#startsWith> ex:ok ;
    ] ;
    # NOTE: no shape-level sh:message here on purpose — pyshacl lets a shape
    # message override the validator's, and this fixture proves the
    # validator's own {$param}-interpolated message surfaces.
    sh:property [
        sh:path <urn:sg:property:review_flag> ;
        sh:maxCount 0 ;
        sh:message "review_flag must NOT exist" ;
    ] ;
    sh:sparql [
        sh:message "function smoke" ;
        sh:select \"\"\"
            SELECT $this WHERE {
                $this <urn:sg:property:description> ?value .
                FILTER(ex:double(2) != 4)
            }
        \"\"\" ;
        sh:prefixes ex:onto ;
    ] .

ex:StartsWithComponent a sh:ConstraintComponent ;
    sh:parameter [ sh:path <urn:example:af#startsWith> ] ;
    sh:propertyValidator ex:startsWithValidator .
ex:startsWithValidator a sh:SPARQLSelectValidator ;
    sh:message "value must start with {$startsWith}" ;
    sh:select \"\"\"
        SELECT $this ?value WHERE {
            $this $PATH ?value .
            FILTER(!STRSTARTS(STR(?value), STR($startsWith)))
        }
    \"\"\" .

ex:double a sh:SPARQLFunction ;
    sh:parameter [ sh:path <urn:example:fn#arg> ] ;
    sh:returnType xsd:integer ;
    sh:select \"\"\"
        SELECT (2 * $arg AS ?result) WHERE {}
    \"\"\" .
"""

TODO_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:description> "has TODO inside" .
"""

EXPRESSION_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:> .

ex:isLong a sh:SPARQLFunction ;
    sh:parameter [ sh:path <urn:example:fn#arg> ] ;
    sh:returnType xsd:boolean ;
    sh:select '''
        SELECT ?result WHERE { BIND(STRLEN(STR(?arg)) > 3 AS ?result) }
    ''' .

<urn:shape:expression> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ sh:path <urn:sg:property:approved> ; sh:message "must be approved" ] ;
    sh:expression [ ex:isLong ( [ sh:path <urn:sg:property:description> ] ) ; sh:message "description too short" ] .
"""

PROPERTY_PATH_EXPRESSION_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:shape:path-expressions> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ sh:path [ sh:alternativePath ( <urn:sg:property:approved> <urn:sg:property:approvedAlt> ) ] ; sh:message "approved via alternative" ] ;
    sh:expression [ sh:path ( [ sh:inversePath <urn:sg:predicate:pointsToFocus> ] <urn:sg:property:approved> ) ; sh:message "approved via inverse sequence" ] ;
    sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:reachable> ; sh:object [ sh:path [ sh:zeroOrMorePath <urn:sg:property:step> ] ] ] ;
    sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:strictly_reachable> ; sh:object [ sh:path [ sh:oneOrMorePath <urn:sg:property:step> ] ] ] ;
    sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:optionally_reachable> ; sh:object [ sh:path [ sh:zeroOrOnePath <urn:sg:property:step> ] ] ] ;
    sh:property [ sh:path <urn:sg:property:reachable> ; sh:minCount 3 ; sh:message "reachable count" ] ;
    sh:property [ sh:path <urn:sg:property:strictly_reachable> ; sh:minCount 2 ; sh:message "strict count" ] ;
    sh:property [ sh:path <urn:sg:property:optionally_reachable> ; sh:minCount 2 ; sh:message "optional count" ] .
"""

PROPERTY_PATH_EXPRESSION_OK_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:approvedAlt> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:step> <urn:item:x> .
<urn:item:x> <urn:sg:property:step> <urn:item:y> .
<urn:sg:skill-version:demo@v1> <urn:sg:predicate:pointsToFocus> <urn:item:child> .
<urn:item:child> <urn:sg:predicate:pointsToFocus> <urn:sg:skill-version:demo@v1> .
<urn:item:child> <urn:sg:property:approved> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
"""

SHNEX_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:> .

ex:isTwo a sh:SPARQLFunction ;
    sh:parameter [ sh:path <urn:example:fn#arg> ] ;
    sh:returnType xsd:boolean ;
    sh:select "SELECT ?result WHERE { BIND($arg = 2 AS ?result) }" .

<urn:shape:shnex> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [
        shnex:if [ shnex:exists [ shnex:pathValues <urn:sg:property:description> ] ] ;
        shnex:then [ shnex:pathValues <urn:sg:property:approved> ] ;
        shnex:else "false"^^xsd:boolean ;
        sh:message "description and approval required"
    ] ;
    sh:expression [
        ex:isTwo ( [ shnex:count [ shnex:pathValues <urn:sg:property:tag> ] ] ) ;
        sh:message "two tags required"
    ] ;
    sh:expression [
        shnex:if [
            shnex:exists [
                shnex:remove [ shnex:pathValues <urn:sg:property:blocked> ] ;
                shnex:nodes [ shnex:pathValues <urn:sg:property:tag> ]
            ]
        ] ;
        shnex:then "true"^^xsd:boolean ;
        shnex:else "false"^^xsd:boolean ;
        sh:message "available tag required"
    ] ;
    sh:expression [
        ex:isTwo ( [ shnex:count [ shnex:distinct [ shnex:pathValues <urn:sg:property:tag> ] ] ] ) ;
        sh:message "distinct tags required"
    ] ;
    sh:expression [
        shnex:exists [
            shnex:pathValues <urn:sg:property:state> ;
            shnex:focusNode <urn:item:a>
        ] ;
        sh:message "item state required"
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_count> ;
        sh:object [ shnex:count [ shnex:pathValues <urn:sg:property:tag> ] ]
    ] ;
    sh:property [
        sh:path <urn:sg:property:derived_count> ;
        sh:hasValue "2"^^xsd:integer ;
        sh:message "derived count two"
    ] .
"""

SHNEX_OK_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:description> "has" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:approved> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "a" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "b" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:blocked> "b" .
<urn:item:a> <urn:sg:property:state> "ready" .
"""

SHNEX_FAIL_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:approved> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "b" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:blocked> "b" .
"""

SHNEX_SEQUENCE_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<urn:shape:shnex-sequence> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [
        shnex:if [
            shnex:matchAll [
                a sh:NodeShape ;
                sh:property [ sh:path <urn:sg:property:state> ; sh:minCount 1 ]
            ] ;
            shnex:nodes [ shnex:concat ( <urn:item:1> <urn:item:2> <urn:item:3> ) ]
        ] ;
        shnex:then "true"^^xsd:boolean ;
        shnex:else "false"^^xsd:boolean ;
        sh:message "matchAll state required"
    ] ;
    sh:expression [
        shnex:if [
            shnex:matchAll [
                a sh:NodeShape ;
                sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "approved" ]
            ] ;
            shnex:nodes [ shnex:concat ( <urn:item:1> <urn:item:2> <urn:item:3> ) ]
        ] ;
        shnex:then "false"^^xsd:boolean ;
        shnex:else "true"^^xsd:boolean ;
        sh:message "matchAll approved mismatch"
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_lowest> ;
        sh:object [
            shnex:limit 1 ;
            shnex:nodes [
                shnex:orderBy [ shnex:pathValues <urn:sg:property:score> ] ;
                shnex:nodes [ shnex:pathValues <urn:sg:property:item> ]
            ]
        ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_highest> ;
        sh:object [
            shnex:limit 1 ;
            shnex:nodes [
                shnex:offset 1 ;
                shnex:nodes [
                    shnex:orderBy [ shnex:pathValues <urn:sg:property:score> ] ;
                    shnex:nodes [ shnex:pathValues <urn:sg:property:item> ] ;
                    shnex:desc true
                ]
            ]
        ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_flat_count> ;
        sh:object [
            shnex:count [
                shnex:flatMap [
                    shnex:concat ( [ shnex:var "focusNode" ] "x" )
                ] ;
                shnex:nodes [ shnex:pathValues <urn:sg:property:tag> ]
            ]
        ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_first> ;
        sh:object [
            shnex:findFirst [
                a sh:NodeShape ;
                sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "approved" ]
            ] ;
            shnex:nodes [ shnex:concat ( <urn:item:1> <urn:item:2> <urn:item:3> ) ]
        ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_empty_count> ;
        sh:object [ shnex:count [] ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_first_tag> ;
        sh:object [
            shnex:limit 1 ;
            shnex:nodes [ shnex:concat ( [ shnex:pathValues <urn:sg:property:tag> ] ) ]
        ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_mixed> ;
        sh:object [ shnex:limit 1 ; shnex:nodes [ shnex:pathValues <urn:sg:property:mixed> ] ]
    ] ;
    sh:expression [
        shnex:if [
            shnex:matchAll [
                a sh:NodeShape ;
                sh:property [ sh:path <urn:sg:property:state> ; sh:minCount 1 ]
            ] ;
            shnex:nodes [ shnex:concat () ]
        ] ;
        shnex:then "true"^^xsd:boolean ;
        shnex:else "false"^^xsd:boolean ;
        sh:message "matchAll empty input must be true"
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_matching_count> ;
        sh:object [
            shnex:count [
                shnex:nodesMatching [
                    a sh:NodeShape ;
                    sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "approved" ]
                ]
            ]
        ]
    ] ;
    sh:expression [
        shnex:if [ shnex:conformsToShape ( <urn:item:2> <urn:shape:approved-item> ) ] ;
        shnex:then "true"^^xsd:boolean ;
        shnex:else "false"^^xsd:boolean ;
        sh:message "approved item conforms"
    ] ;
    sh:expression [
        shnex:if [ shnex:conformsToShape ( <urn:item:1> <urn:shape:approved-item> ) ] ;
        shnex:then "false"^^xsd:boolean ;
        shnex:else "true"^^xsd:boolean ;
        sh:message "rejected item nonconformance"
    ] ;
    sh:expression [
        shnex:if [ shnex:exists [ shnex:conformsToShape ( [ shnex:var "unbound" ] <urn:shape:approved-item> ) ] ] ;
        shnex:then "false"^^xsd:boolean ;
        shnex:else "true"^^xsd:boolean ;
        sh:message "conformsToShape unbound empty"
    ] ;
    sh:expression [
        shnex:if [ shnex:conformsToShape ( <urn:item:2> ( <urn:shape:approved-item> ) ) ] ;
        shnex:then "true"^^xsd:boolean ;
        shnex:else "false"^^xsd:boolean ;
        sh:message "conformsToShape dynamic shape IRI"
    ] ;
    sh:expression [
        shnex:if [ shnex:conformsToShape ( "ab" <urn:shape:string-min-two> ) ] ;
        shnex:then "true"^^xsd:boolean ;
        shnex:else "false"^^xsd:boolean ;
        sh:message "conformsToShape literal node true"
    ] ;
    sh:expression [
        shnex:if [ shnex:conformsToShape ( "a" <urn:shape:string-min-two> ) ] ;
        shnex:then "false"^^xsd:boolean ;
        shnex:else "true"^^xsd:boolean ;
        sh:message "conformsToShape literal node false"
    ] ;
    sh:property [ sh:path <urn:sg:property:derived_lowest> ; sh:hasValue <urn:item:2> ; sh:message "lowest item mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_highest> ; sh:hasValue <urn:item:1> ; sh:message "highest offset mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_flat_count> ; sh:hasValue 4 ; sh:message "flat map count mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_first> ; sh:hasValue <urn:item:2> ; sh:message "findFirst mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_empty_count> ; sh:hasValue 0 ; sh:message "empty expression count mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_first_tag> ; sh:hasValue "a" ; sh:message "deterministic first tag mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_mixed> ; sh:hasValue "a" ; sh:message "mixed literal ordering mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_matching_count> ; sh:hasValue 1 ; sh:message "nodesMatching count mismatch" ] .

<urn:shape:approved-item> a sh:NodeShape ;
    sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "approved" ] .

<urn:shape:string-min-two> a sh:NodeShape ;
    sh:datatype xsd:string ;
    sh:minLength 2 .
"""

SHNEX_SEQUENCE_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:item> <urn:item:1> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:item> <urn:item:2> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:item> <urn:item:3> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "a" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "b" .
<urn:item:1> <urn:sg:property:score> "2"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:item:1> <urn:sg:property:state> "rejected" .
<urn:item:2> <urn:sg:property:score> "1"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:item:2> <urn:sg:property:state> "approved" .
<urn:item:3> <urn:sg:property:score> "3"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:item:3> <urn:sg:property:state> "rejected" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:mixed> "a" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:mixed> "a"@en .
"""

SHNEX_IF_FALSE_BRANCH_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<urn:shape:shnex-if-false> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [
        shnex:if [ shnex:exists [ shnex:pathValues <urn:sg:property:missing> ] ] ;
        shnex:then "false"^^xsd:boolean ;
        shnex:else "true"^^xsd:boolean ;
        sh:message "false branch must win"
    ] .
"""

SHNEX_LAZY_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<urn:shape:shnex-lazy> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [
        shnex:if [ shnex:exists [ shnex:pathValues <urn:sg:property:absent> ] ] ;
        shnex:then [
            shnex:pathValues <urn:sg:property:state> ;
            shnex:focusNode [ sh:union ( <urn:item:a> <urn:item:b> ) ]
        ] ;
        shnex:else "true"^^xsd:boolean ;
        sh:message "lazy branch"
    ] .
"""

SHNEX_NEW_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<urn:shape:shnex-new> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [
        shnex:if [
            shnex:exists [
                shnex:filterShape [
                    a sh:NodeShape ;
                    sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "approved" ]
                ] ;
                shnex:nodes [ shnex:instancesOf <urn:example:Item> ]
            ]
        ] ;
        shnex:then "true"^^xsd:boolean ;
        shnex:else "false"^^xsd:boolean ;
        sh:message "approved instance required"
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_concat_count> ;
        sh:object [
            shnex:count [
                shnex:concat (
                    [ shnex:pathValues <urn:sg:property:tag> ]
                    ( "x" "y" )
                    [ shnex:var "focusNode" ]
                    [ shnex:var "unbound" ]
                )
            ]
        ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_approved_instances> ;
        sh:object [
            shnex:count [
                shnex:filterShape [
                    a sh:NodeShape ;
                    sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "approved" ]
                ] ;
                shnex:nodes [ shnex:instancesOf <urn:example:Item> ]
            ]
        ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_score_sum> ;
        sh:object [ shnex:sum [ shnex:pathValues <urn:sg:property:score> ] ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_score_min> ;
        sh:object [ shnex:min [ shnex:pathValues <urn:sg:property:score> ] ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_score_max> ;
        sh:object [ shnex:max [ shnex:pathValues <urn:sg:property:score> ] ]
    ] ;
    sh:property [ sh:path <urn:sg:property:derived_concat_count> ; sh:hasValue 6 ; sh:message "concat count mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_approved_instances> ; sh:hasValue 1 ; sh:message "approved instance count mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_score_sum> ; sh:hasValue 5 ; sh:message "score sum mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_score_min> ; sh:hasValue 2 ; sh:message "score min mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_score_max> ; sh:hasValue 3 ; sh:message "score max mismatch" ] .
"""

SHNEX_NEW_OK_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "a" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "b" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "c" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:score> "2"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:score> "3"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:example:SubItem> <http://www.w3.org/2000/01/rdf-schema#subClassOf> <urn:example:Item> .
<urn:item:approved> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:example:SubItem> .
<urn:item:approved> <urn:sg:property:state> "approved" .
<urn:item:pending> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:example:Item> .
<urn:item:pending> <urn:sg:property:state> "pending" .
"""

SHNEX_NEW_FAIL_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "a" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "b" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:tag> "c" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:score> "2"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:score> "3"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:item:approved> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:example:Item> .
<urn:item:approved> <urn:sg:property:state> "pending" .
"""


PROPERTY_PATH_EXPRESSION_FAIL_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:approved> "false"^^<http://www.w3.org/2001/XMLSchema#boolean> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:approvedAlt> "false"^^<http://www.w3.org/2001/XMLSchema#boolean> .
<urn:sg:skill-version:demo@v1> <urn:sg:predicate:pointsToFocus> <urn:item:child> .
<urn:item:child> <urn:sg:property:approved> "false"^^<http://www.w3.org/2001/XMLSchema#boolean> .
"""

FILTER_EXPRESSION_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix ex: <urn:example:> .

ex:isApprovedItem a sh:SPARQLFunction ;
    sh:parameter [ sh:path <urn:example:fn#arg> ] ;
    sh:returnType xsd:boolean ;
    sh:select '''
        SELECT ?result WHERE { BIND($arg = <urn:item:approved> AS ?result) }
    ''' .

<urn:shape:filter> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [
        ex:isApprovedItem (
            [
                sh:filterShape [
                    a sh:NodeShape ;
                    sh:property [
                        sh:path <urn:sg:property:state> ;
                        sh:hasValue "approved" ;
                    ]
                ] ;
                sh:nodes [ sh:path <urn:sg:predicate:hasItem> ]
            ]
        )
    ] ;
    sh:message "must have an approved item" .
"""

TRIPLE_FILTER_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:shape:rule-filter> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:approved_item> ;
        sh:object [
            sh:filterShape [
                a sh:NodeShape ;
                sh:property [
                    sh:path <urn:sg:property:state> ;
                    sh:hasValue "approved" ;
                ]
            ] ;
            sh:nodes [ sh:path <urn:sg:predicate:hasItem> ]
        ]
    ] ;
    sh:property [
        sh:path <urn:sg:property:approved_item> ;
        sh:minCount 1 ;
        sh:message "approved item required" ;
    ] .
"""

FILTER_EXPRESSION_OK_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:predicate:hasItem> <urn:item:approved> .
<urn:item:approved> <urn:sg:property:state> "approved" .
"""

FILTER_EXPRESSION_FAIL_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:predicate:hasItem> <urn:item:approved> .
<urn:item:approved> <urn:sg:property:state> "pending" .
"""

EXPRESSION_OK_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:approved> "true"^^<http://www.w3.org/2001/XMLSchema#boolean> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:description> "hello" .
"""

EXPRESSION_FAIL_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:approved> "false"^^<http://www.w3.org/2001/XMLSchema#boolean> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:description> "hi" .
"""

CLEAN_DATA = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:description> "urn:example:ok clean" .
"""

CORE_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:sg:shape:core> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:property [ sh:path <urn:sg:property:license> ; sh:minCount 1 ; sh:message "license missing" ] .
"""

CARTESIAN_RULE_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:sg:shape:heavy> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:rule [
        a sh:SPARQLRule ;
        sh:construct \"\"\"
            CONSTRUCT { ?a <urn:sg:property:pair> ?b } WHERE {
                ?this <urn:sg:property:tags> ?a .
                ?this <urn:sg:property:tags> ?b .
            }
        \"\"\" ;
    ] .
"""


def _tag_triples(count: int) -> str:
    return "".join(
        f'<urn:sg:skill-version:demo@v1> <urn:sg:property:tags> "tag-{index}" .\n' for index in range(count)
    )


@pytest.fixture()
def service(request):
    overrides = getattr(request, "param", {})
    config = Config.from_env(
        {
            "SHACL_RUNTIME_TOKEN": overrides.get("token", ""),
            "VALIDATE_TIMEOUT_SECONDS": str(overrides.get("timeout", 30)),
            "REQUEST_TIMEOUT_SECONDS": str(overrides.get("request_timeout", 15)),
            "MAX_BODY_BYTES": str(overrides.get("max_body", 2_000_000)),
            "MAX_CONCURRENCY": str(overrides.get("max_concurrency", 4)),
            "QUEUE_LIMIT": str(overrides.get("queue_limit", 32)),
            "MAX_MEMORY_MB": str(overrides.get("memory", 1024)),
            "MAX_CPU_SECONDS": str(overrides.get("cpu", 300)),
            "MAX_NOFILE": str(overrides.get("nofile", 64)),
        }
    )
    server = create_server(config, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_address[1]}"
    yield base_url, config
    server.shutdown()
    server.server_close()


def call(base_url: str, path: str, *, body: dict | None = None, token: str | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    request = urllib.request.Request(base_url + path, data=data, method="POST" if data else "GET")
    if data is not None:
        request.add_header("content-type", "application/json")
    if token is not None:
        request.add_header("authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def validate(base_url: str, data: str, shapes: str, token: str | None = None):
    return call(base_url, "/v1/validate", body={"data_nquads": data, "shapes_turtle": shapes}, token=token)


def test_healthz(service):
    status, body = call(service[0], "/healthz")
    assert status == 200
    assert body["ok"] is True
    assert body["engine"].startswith("pyshacl@")
    assert body["workers"]["size"] == service[1].max_concurrency
    assert body["workers"]["killed"] == 0
    assert body["workers"]["aborted"] == 0


def test_core_validation(service):
    status, body = validate(service[0], TODO_DATA, CORE_SHAPES)
    assert status == 200
    assert body["conforms"] is False
    assert body["results"] == [
        {
            "focusNode": "urn:sg:skill-version:demo@v1",
            "path": "urn:sg:property:license",
            "sourceConstraintComponent": "http://www.w3.org/ns/shacl#MinCountConstraintComponent",
            "severity": "http://www.w3.org/ns/shacl#Violation",
            "message": "license missing",
            "value": None,
        }
    ]


def test_advanced_rules_and_components_and_functions(service):
    status, body = validate(service[0], TODO_DATA, AF_SHAPES)
    assert status == 200
    assert body["conforms"] is False
    components = [row["sourceConstraintComponent"] for row in body["results"]]
    # The TripleRule-derived constant satisfied its minCount (no violation),
    # the SPARQLRule-derived review_flag tripped maxCount 0 (proving
    # inference feeds validation), the custom component fired with its
    # authored IRI, and the function smoke constraint produced nothing
    # (ex:double applied).
    assert components.count("http://www.w3.org/ns/shacl#MaxCountConstraintComponent") == 1
    assert components.count("urn:example:StartsWithComponent") == 1
    assert "function smoke" not in [row["message"] for row in body["results"]]

    flag_row = next(row for row in body["results"] if row["path"] == "urn:sg:property:review_flag")
    assert flag_row["message"] == "review_flag must NOT exist"

    custom_row = next(row for row in body["results"] if row["sourceConstraintComponent"] == "urn:example:StartsWithComponent")
    assert custom_row["value"] == "has TODO inside"
    assert custom_row["message"] == "value must start with urn:example:ok"

    clean_status, clean_body = validate(service[0], CLEAN_DATA, AF_SHAPES)
    assert clean_status == 200
    assert clean_body["conforms"] is True
    assert clean_body["results"] == []


def test_expression_constraints_with_path_and_function_expressions(service):
    status, ok = validate(service[0], EXPRESSION_OK_DATA, EXPRESSION_SHAPES)
    assert status == 200
    assert ok["conforms"] is True
    assert ok["results"] == []

    status, failed = validate(service[0], EXPRESSION_FAIL_DATA, EXPRESSION_SHAPES)
    assert status == 200
    assert failed["conforms"] is False
    assert sorted(row["message"] for row in failed["results"]) == [
        "description too short",
        "must be approved",
    ]
    assert {
        row["sourceConstraintComponent"] for row in failed["results"]
    } == {"http://www.w3.org/ns/shacl#ExpressionConstraintComponent"}


def test_expression_property_path_operators(service):
    status, ok = validate(
        service[0], PROPERTY_PATH_EXPRESSION_OK_DATA, PROPERTY_PATH_EXPRESSION_SHAPES
    )
    assert status == 200
    assert ok["conforms"] is True
    assert ok["results"] == []

    status, failed = validate(
        service[0], PROPERTY_PATH_EXPRESSION_FAIL_DATA, PROPERTY_PATH_EXPRESSION_SHAPES
    )
    assert status == 200
    assert failed["conforms"] is False
    messages = sorted(row["message"] for row in failed["results"])
    assert "approved via alternative" in messages
    assert "approved via inverse sequence" in messages
    assert "reachable count" in messages
    assert "strict count" in messages
    assert "optional count" in messages


def test_expression_filter_shape_and_nodes(service):
    status, ok = validate(service[0], FILTER_EXPRESSION_OK_DATA, FILTER_EXPRESSION_SHAPES)
    assert status == 200
    assert ok["conforms"] is True
    assert ok["results"] == []

    status, failed = validate(service[0], FILTER_EXPRESSION_FAIL_DATA, FILTER_EXPRESSION_SHAPES)
    assert status == 200
    assert failed["conforms"] is False
    assert [row["message"] for row in failed["results"]] == [
        "must have an approved item"
    ]
    assert {
        row["sourceConstraintComponent"] for row in failed["results"]
    } == {"http://www.w3.org/ns/shacl#ExpressionConstraintComponent"}


def test_triple_rule_filter_shape_and_nodes(service):
    status, ok = validate(service[0], FILTER_EXPRESSION_OK_DATA, TRIPLE_FILTER_SHAPES)
    assert status == 200
    assert ok["conforms"] is True
    assert ok["results"] == []

    status, failed = validate(service[0], FILTER_EXPRESSION_FAIL_DATA, TRIPLE_FILTER_SHAPES)
    assert status == 200
    assert failed["conforms"] is False
    assert [row["message"] for row in failed["results"]] == [
        "approved item required"
    ]


def _nested_union(expression: str, depth: int) -> str:
    for _ in range(depth):
        expression = f"[ sh:union ( {expression} ) ]"
    return expression


def test_expression_union_depth_boundary(service):
    shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:shape:depth> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression {_nested_union('[ sh:path <urn:sg:property:approved> ]', 9)} .
"""
    status, ok = validate(service[0], EXPRESSION_OK_DATA, shapes)
    assert status == 200
    assert ok["conforms"] is True
    assert ok["results"] == []

    status, failed = validate(service[0], EXPRESSION_FAIL_DATA, shapes)
    assert status == 200
    assert failed["conforms"] is False
    assert [row["message"] for row in failed["results"]] == [
        "Expression evaluation generated constraint did not return true."
    ]



def test_shnex_node_expression_operators_and_triple_rule(service):
    status, ok = validate(service[0], SHNEX_OK_DATA, SHNEX_SHAPES)
    assert status == 200
    assert ok["conforms"] is True
    assert ok["results"] == []

    status, failed = validate(service[0], SHNEX_FAIL_DATA, SHNEX_SHAPES)
    assert status == 200
    assert failed["conforms"] is False
    messages = sorted(row["message"] for row in failed["results"])
    assert messages == sorted(
        [
            "available tag required",
            "description and approval required",
            "distinct tags required",
            "item state required",
            "two tags required",
            "derived count two",
        ]
    )
    expression_rows = [
        row
        for row in failed["results"]
        if row["sourceConstraintComponent"]
        == "http://www.w3.org/ns/shacl#ExpressionConstraintComponent"
    ]
    assert len(expression_rows) == 5


def test_shnex_if_false_branch_and_lazy_evaluation(service):
    status, ok = validate(service[0], SHNEX_FAIL_DATA, SHNEX_IF_FALSE_BRANCH_SHAPES)
    assert status == 200
    assert ok["conforms"] is True
    assert ok["results"] == []

    status, lazy = validate(service[0], SHNEX_FAIL_DATA, SHNEX_LAZY_SHAPES)
    assert status == 200
    assert lazy["conforms"] is True
    assert lazy["results"] == []


def test_shnex_selected_new_operators_and_list_expressions(service):
    status, ok = validate(service[0], SHNEX_NEW_OK_DATA, SHNEX_NEW_SHAPES)
    assert status == 200, ok
    assert ok["conforms"] is True
    assert ok["results"] == []

    status, failed = validate(service[0], SHNEX_NEW_FAIL_DATA, SHNEX_NEW_SHAPES)
    assert status == 200
    assert failed["conforms"] is False
    messages = sorted(row["message"] for row in failed["results"])
    assert "approved instance required" in messages
    assert "approved instance count mismatch" in messages


def test_shnex_sequence_and_match_operators(service):
    status, ok = validate(service[0], SHNEX_SEQUENCE_DATA, SHNEX_SEQUENCE_SHAPES)
    assert status == 200, ok
    assert ok["conforms"] is True, ok
    assert ok["results"] == []


def test_shnex_nodes_matching_determinism_and_literal_candidates(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:label> "beta" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:label> "alpha" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:label> "x" .
"""
    shapes = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .

<urn:shape:matching> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_first_matching> ;
        sh:object [
            shnex:limit 1 ;
            shnex:nodes [
                shnex:nodesMatching [
                    a sh:NodeShape ;
                    sh:datatype xsd:string ;
                    sh:minLength 2
                ]
            ]
        ]
    ] ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_matching_count> ;
        sh:object [
            shnex:count [
                shnex:nodesMatching [
                    a sh:NodeShape ;
                    sh:datatype xsd:string ;
                    sh:minLength 2
                ]
            ]
        ]
    ] ;
    sh:property [ sh:path <urn:sg:property:derived_first_matching> ; sh:hasValue "alpha" ; sh:message "deterministic matching order mismatch" ] ;
    sh:property [ sh:path <urn:sg:property:derived_matching_count> ; sh:hasValue 2 ; sh:message "literal matching count mismatch" ] .
"""
    status, ok = validate(service[0], data, shapes)
    assert status == 200, ok
    assert ok["conforms"] is True, ok
    assert ok["results"] == []


def test_shnex_nodes_matching_scan_limit_and_budget(service):
    items = [f"<urn:item:{index}>" for index in range(1025)]
    data = "\n".join(
        f"<urn:sg:skill-version:demo@v1> <urn:sg:property:item> {item} ."
        for item in items
    )
    data += "\n<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .\n"
    shapes = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:too-many> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ shnex:exists [ shnex:nodesMatching [ a sh:NodeShape ] ] ] .
"""
    status, result = validate(service[0], data, shapes)
    assert status == 422
    assert result["error"]["code"] == "VALIDATION_FAILURE"


def test_shnex_validation_budget_shared_across_top_level_expressions(service):
    items = [f"<urn:item:{index}>" for index in range(600)]
    data = "\n".join(
        f"<urn:sg:skill-version:demo@v1> <urn:sg:property:item> {item} ."
        for item in items
    )
    data += "\n<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .\n"
    expressions = "\n".join(
        "    sh:expression [ shnex:exists [ shnex:nodesMatching [ a sh:NodeShape ] ] ] ;"
        for _ in range(80)
    )
    shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:budget> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
{expressions}
    sh:property [ sh:path <urn:sg:property:item> ; sh:minCount 1 ] .
"""
    status, result = validate(service[0], data, shapes)
    assert status == 422
    assert result["error"]["code"] == "VALIDATION_FAILURE"
    # The validation-wide budget must reset for the next validation in the
    # same reused worker process.
    reset_shapes = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:budget-reset> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ shnex:exists [ shnex:pathValues <urn:sg:property:description> ] ] .
"""
    status, ok = validate(service[0], EXPRESSION_OK_DATA, reset_shapes)
    assert status == 200, ok
    assert ok["conforms"] is True, ok


def test_shnex_filter_shape_validation_budget_reused(service):
    items = [f"<urn:item:{index}>" for index in range(1024)]
    data = "\n".join(
        f"<urn:sg:skill-version:demo@v1> <urn:sg:property:item> {item} ."
        for item in items
    )
    data += "\n<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .\n"
    properties = "\n".join(
        "    sh:property [ sh:path <urn:sg:property:state> ; sh:minCount 1 ] ;"
        for _ in range(20)
    )
    shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:find-first-cached> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [
        shnex:if [
            shnex:exists [
                shnex:findFirst [
                    a sh:NodeShape ;
{properties}
                    sh:property [ sh:path <urn:sg:property:state> ; sh:minCount 1 ]
                ] ;
                shnex:nodes [ shnex:pathValues <urn:sg:property:item> ]
            ]
        ] ;
        shnex:then "false"^^<http://www.w3.org/2001/XMLSchema#boolean> ;
        shnex:else "true"^^<http://www.w3.org/2001/XMLSchema#boolean> ;
        sh:message "filter shape validation must be cached per validation"
    ] .
"""
    status, ok = validate(service[0], data, shapes)
    assert status == 200, ok
    assert ok["conforms"] is True, ok
    assert ok["results"] == []


def test_node_by_expression_constraint_runtime(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:description> "hello" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:required_shape> <urn:shape:demo-approved> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:item> <urn:item:1> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:item> <urn:item:2> .
<urn:item:1> <urn:sg:property:shape> <urn:shape:state-approved> .
<urn:item:1> <urn:sg:property:state> "approved" .
<urn:item:2> <urn:sg:property:shape> <urn:shape:state-approved> .
<urn:item:2> <urn:sg:property:shape> <urn:shape:state-pending> .
<urn:item:2> <urn:sg:property:state> "approved" .
"""
    shapes = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:nodeByExpression [ shnex:pathValues <urn:sg:property:required_shape> ] ;
    sh:property [
        sh:path <urn:sg:property:item> ;
        sh:nodeByExpression [ shnex:pathValues <urn:sg:property:shape> ]
    ] .
<urn:shape:demo-approved> a sh:NodeShape ;
    sh:property [ sh:path <urn:sg:property:description> ; sh:hasValue "hello" ] .
<urn:shape:state-approved> a sh:NodeShape ;
    sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "approved" ] .
<urn:shape:state-pending> a sh:NodeShape ;
    sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "pending" ] .
"""
    status, body = validate(service[0], data, shapes)
    assert status == 200, body
    assert body["conforms"] is False
    assert len(body["results"]) == 1
    result = body["results"][0]
    assert result["focusNode"] == "urn:sg:skill-version:demo@v1"
    assert result["path"] == "urn:sg:property:item"
    assert result["value"] == "urn:item:2"
    assert result["sourceConstraintComponent"].endswith("NodeByExpressionConstraintComponent")
    assert result["sourceConstraint"] == "urn:shape:state-pending"
    assert result["message"] == "Value does not conform to shape urn:shape:state-pending."


def test_node_by_expression_node_shape_message_and_multiple_results(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:description> "wrong" .
<urn:sg:skill-version:demo@v1> <urn:sg:property:required_shape> <urn:shape:requires-hello> .
"""
    shapes = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:nodeByExpression [
        shnex:pathValues <urn:sg:property:required_shape> ;
        sh:message "custom node-shape message"
    ] ;
    sh:nodeByExpression ( <urn:shape:requires-hello> ) .
<urn:shape:requires-hello> a sh:NodeShape ;
    sh:property [ sh:path <urn:sg:property:description> ; sh:hasValue "hello" ] .
"""
    status, body = validate(service[0], data, shapes)
    assert status == 200, body
    assert body["conforms"] is False
    assert len(body["results"]) == 2
    assert all(
        result["sourceConstraintComponent"].endswith("NodeByExpressionConstraintComponent")
        for result in body["results"]
    )
    assert all(result["focusNode"] == "urn:sg:skill-version:demo@v1" for result in body["results"])
    assert all(result["value"] == "urn:sg:skill-version:demo@v1" for result in body["results"])
    assert all(result.get("path") is None for result in body["results"])
    assert all(result["sourceConstraint"] == "urn:shape:requires-hello" for result in body["results"])
    assert sorted(result["message"] for result in body["results"]) == [
        "Value does not conform to shape urn:shape:requires-hello.",
        "custom node-shape message",
    ]


def test_node_by_expression_runtime_fail_closed(service):
    base_data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:item> <urn:item:1> .
<urn:item:1> <urn:sg:property:state> "approved" .
"""
    cases = [
        (
            base_data + '<urn:item:1> <urn:sg:property:shape> "not-a-shape" .',
            "[ shnex:pathValues <urn:sg:property:shape> ]",
            "",
        ),
        (
            base_data + "<urn:item:1> <urn:sg:property:shape> <urn:shape:missing> .",
            "[ shnex:pathValues <urn:sg:property:shape> ]",
            "",
        ),
        (
            base_data + "<urn:item:1> <urn:sg:property:shape> <urn:item:1> .",
            "[ shnex:pathValues <urn:sg:property:shape> ]",
            "",
        ),
        (
            base_data
            + "<urn:item:1> <urn:sg:property:shape> _:shapeB .\n"
            + '_:shapeB <urn:sg:property:state> "approved" .',
            "[ shnex:pathValues <urn:sg:property:shape> ]",
            "",
        ),
        (
            base_data + "<urn:item:1> <urn:sg:property:shape> <urn:shape:deactivated> .",
            "[ shnex:pathValues <urn:sg:property:shape> ]",
            "<urn:shape:deactivated> a sh:NodeShape ; sh:deactivated true .",
        ),
        (
            base_data + "<urn:item:1> <urn:sg:property:shape> <urn:shape:state-approved> .",
            "[ shnex:conformsToShape ( <urn:item:1> ) ]",
            '<urn:shape:state-approved> a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "approved" ] .',
        ),
        (
            base_data,
            "[ shnex:unknownOperator <urn:item:1> ]",
            "",
        ),
    ]
    for data, expression, extra_shape in cases:
        shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:property [
        sh:path <urn:sg:property:item> ;
        sh:nodeByExpression {expression}
    ] .
{extra_shape}
"""
        status, body = validate(service[0], data, shapes)
        assert status == 422, (expression, extra_shape, body)
        assert body["error"]["code"] == "VALIDATION_FAILURE"

    too_many = "\n".join(
        "    sh:nodeByExpression [ shnex:exists [ shnex:pathValues <urn:sg:property:state> ] ] ;"
        for _ in range(65)
    )
    shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
{too_many}
    sh:property [ sh:path <urn:sg:property:item> ] .
"""
    status, body = validate(service[0], base_data, shapes)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"

    recursive_shapes = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:shape:loop> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:nodeByExpression <urn:shape:loop> .
"""
    status, body = validate(service[0], base_data, recursive_shapes)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"


def test_custom_node_expression_functions_runtime(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:score> "2"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:score> "3"^^<http://www.w3.org/2001/XMLSchema#integer> .
"""
    shapes = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:countArg a sh:NamedParameterExpressionFunction ;
    sh:parameter [ sh:path ex:input ; sh:keyParameter true ] ;
    sh:bodyExpression [ shnex:count [ shnex:arg ex:input ] ] .
ex:firstArg a sh:ListParameterExpressionFunction ;
    sh:parameter [ sh:path shnex:arg0 ] ;
    sh:bodyExpression [ shnex:arg 0 ] .
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:derived_count> ;
        sh:object [ ex:input [ shnex:pathValues <urn:sg:property:score> ] ] ] ;
    sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:derived_first> ;
        sh:object [ ex:firstArg ( "first" "second" ) ] ] ;
    sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:derived_single> ;
        sh:object [ ex:firstArg "solo" ] ] ;
    sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:derived_empty_count> ;
        sh:object [ shnex:count [ ex:firstArg () ] ] ] ;
    sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:derived_unbound_count> ;
        sh:object [ shnex:count [ ex:firstArg ( [ shnex:var "unbound" ] "x" ) ] ] ] ;
    sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:derived_outside_count> ;
        sh:object [ shnex:count [ shnex:arg ex:input ] ] ] ;
    sh:property [ sh:path <urn:sg:property:derived_count> ; sh:hasValue 2 ] ;
    sh:property [ sh:path <urn:sg:property:derived_first> ; sh:hasValue "first" ] ;
    sh:property [ sh:path <urn:sg:property:derived_single> ; sh:hasValue "solo" ] ;
    sh:property [ sh:path <urn:sg:property:derived_empty_count> ; sh:hasValue 0 ] ;
    sh:property [ sh:path <urn:sg:property:derived_unbound_count> ; sh:hasValue 0 ] ;
    sh:property [ sh:path <urn:sg:property:derived_outside_count> ; sh:hasValue 0 ] .
"""
    status, body = validate(service[0], data, shapes)
    assert status == 200, body
    assert body["conforms"] is True, body
    assert body["results"] == []


def test_custom_node_expression_functions_fail_closed(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:score> "2"^^<http://www.w3.org/2001/XMLSchema#integer> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:score> "3"^^<http://www.w3.org/2001/XMLSchema#integer> .
"""
    common = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix ex: <urn:example:fn#> .
ex:countArg a sh:NamedParameterExpressionFunction ;
    sh:parameter [ sh:path ex:input ; sh:keyParameter true ] ;
    sh:bodyExpression [ shnex:count [ shnex:arg ex:input ] ] .
ex:firstArg a sh:ListParameterExpressionFunction ;
    sh:parameter [ sh:path shnex:arg0 ] ;
    sh:bodyExpression [ shnex:arg 0 ] .
ex:passThrough a sh:ListParameterExpressionFunction ;
    sh:bodyExpression [ shnex:pathValues <urn:sg:property:score> ] .
ex:keyA a sh:NamedParameterExpressionFunction ;
    sh:parameter [ sh:path ex:keyA ; sh:keyParameter true ] ;
    sh:bodyExpression sh:this .
ex:keyB a sh:NamedParameterExpressionFunction ;
    sh:parameter [ sh:path ex:keyB ; sh:keyParameter true ] ;
    sh:bodyExpression sh:this .
"""
    expressions = [
        "[ ex:input [ shnex:pathValues <urn:sg:property:score> ] ; ex:extra \"x\" ]",
        "[ ex:input \"a\" ; ex:input \"b\" ]",
        "[ ex:keyA \"a\" ; ex:keyB \"b\" ]",
        "[ ex:firstArg ( [ shnex:pathValues <urn:sg:property:score> ] ) ]",
        "[ ex:firstArg ( [ shnex:var \"unbound\" ] [ shnex:pathValues <urn:sg:property:score> ] ) ]",
        "[ ex:passThrough () ]",
        "[ shnex:arg \"not-a-key\" ]",
        "[ shnex:arg -1 ]",
        "[ shnex:arg \"999999999999999999999999999999\"^^<http://www.w3.org/2001/XMLSchema#integer> ]",
    ]
    for expression in expressions:
        shapes = common + f"""
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ shnex:exists {expression} ] .
"""
        status, body = validate(service[0], data, shapes)
        assert status == 422, (expression, body)
        assert body["error"]["code"] == "VALIDATION_FAILURE"

    huge_integer = "9" * 5000
    shapes = common + f"""
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ shnex:arg "{huge_integer}"^^<http://www.w3.org/2001/XMLSchema#integer> ] .
"""
    status, body = validate(service[0], data, shapes)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"

    tail_extra = common + """
_:list1 rdf:first "a" ; rdf:rest _:list2 .
_:list2 rdf:first "b" ; rdf:rest rdf:nil ; ex:extra "x" .
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ shnex:exists [ ex:firstArg _:list1 ] ] .
"""
    status, body = validate(service[0], data, tail_extra)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"

    reserved_function = common + """
<http://www.w3.org/ns/shacl#path> a sh:ListParameterExpressionFunction ;
    sh:bodyExpression "custom" .
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ shnex:exists [ ex:firstArg "x" ] ] .
"""
    status, body = validate(service[0], data, reserved_function)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"

    malformed_declarations = [
        """
ex:noKey a sh:NamedParameterExpressionFunction ;
    sh:parameter [ sh:path ex:input ] ;
    sh:bodyExpression [ shnex:count [ shnex:arg ex:input ] ] .
""",
        """
ex:badList a sh:ListParameterExpressionFunction ;
    sh:parameter [ sh:path ex:bad ] ;
    sh:bodyExpression [ shnex:arg 0 ] .
""",
        """
ex:conflictA a sh:NamedParameterExpressionFunction ;
    sh:parameter [ sh:path ex:shared ; sh:keyParameter true ] ;
    sh:bodyExpression sh:this .
ex:conflictB a sh:NamedParameterExpressionFunction ;
    sh:parameter [ sh:path ex:shared ; sh:keyParameter true ] ;
    sh:bodyExpression sh:this .
""",
        """
ex:reserved a sh:NamedParameterExpressionFunction ;
    sh:parameter [ sh:path sh:message ; sh:keyParameter true ] ;
    sh:bodyExpression sh:this .
""",
    ]
    for declaration in malformed_declarations:
        shapes = common + declaration + """
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ shnex:exists [ ex:firstArg "x" ] ] .
"""
        status, body = validate(service[0], data, shapes)
        assert status == 422, (declaration, body)
        assert body["error"]["code"] == "VALIDATION_FAILURE"




def test_custom_node_expression_functions_recursion_and_call_depth(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
"""
    recursive = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
ex:recursive a sh:NamedParameterExpressionFunction ;
    sh:parameter [ sh:path ex:recurse ; sh:keyParameter true ] ;
    sh:bodyExpression [ ex:recurse "x" ] .
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ ex:recurse "x" ] .
"""
    status, body = validate(service[0], data, recursive)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"

    chain_defs = []
    for index in range(17):
        body_expr = "sh:this" if index == 16 else f'[ ex:chain{index + 1} "x" ]'
        chain_defs.append(
            f"""ex:chain{index} a sh:ListParameterExpressionFunction ;
    sh:bodyExpression {body_expr} ."""
        )
    chain = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix ex: <urn:example:fn#> .
""" + "\n".join(chain_defs) + """
<urn:shape:demo> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ ex:chain0 "x" ] .
"""
    status, body = validate(service[0], data, chain)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"


def test_shnex_conforms_to_shape_runtime_fail_closed(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:shape_bnode> _:shapeB .
<urn:item:2> <urn:sg:property:state> "approved" .
_:shapeB <urn:sg:property:state> "approved" .
"""
    expressions = [
        # Both arguments are evaluated before the empty-argument short circuit:
        # a multi-valued shape argument must fail even when the node is empty.
        "[ shnex:conformsToShape ( [ shnex:var \"unbound\" ] ( <urn:shape:approved-item> <urn:shape:approved-item> ) ) ]",
        "[ shnex:conformsToShape ( [ shnex:concat ( <urn:item:1> <urn:item:2> ) ] <urn:shape:approved-item> ) ]",
        "[ shnex:conformsToShape ( <urn:item:2> <urn:shape:approved-item> <urn:shape:approved-item> ) ]",
        '[ shnex:conformsToShape ( <urn:item:2> ( "not-a-shape" ) ) ]',
        "[ shnex:conformsToShape ( <urn:item:2> [ shnex:pathValues <urn:sg:property:shape_bnode> ] ) ]",
        "[ shnex:conformsToShape ( <urn:item:2> ( <urn:missing:shape> ) ) ]",
        "[ shnex:nodesMatching [ a sh:NodeShape ; sh:deactivated true ] ]",
    ]
    for expression in expressions:
        shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:bad-conformance> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression {expression} .
<urn:shape:approved-item> a sh:NodeShape ;
    sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "approved" ] .
"""
        status, body = validate(service[0], data, shapes)
        assert status == 422, (expression, body)
        assert body["error"]["code"] == "VALIDATION_FAILURE"


def test_shnex_filter_shape_restrictions_runtime(service):
    bad_definitions = [
        ("untyped", "<urn:shape:bad> sh:property [ sh:path <urn:sg:property:state> ] ."),
        (
            "property-typed",
            "<urn:shape:bad> a sh:NodeShape, sh:PropertyShape ; sh:property [ sh:path <urn:sg:property:state> ] .",
        ),
        (
            "target",
            "<urn:shape:bad> a sh:NodeShape ; sh:targetClass <urn:example:Thing> .",
        ),
        (
            "pattern",
            '<urn:shape:bad> a sh:NodeShape ; sh:pattern "^approved$" .',
        ),
        (
            "rule",
            "<urn:shape:bad> a sh:NodeShape ; sh:rule [ a sh:TripleRule ; sh:subject sh:this ; sh:predicate <urn:sg:property:state> ; sh:object \"approved\" ] .",
        ),
        (
            "deactivated",
            "<urn:shape:bad> a sh:NodeShape ; sh:deactivated true .",
        ),
        (
            "nested-deactivated",
            "<urn:shape:bad> a sh:NodeShape ; sh:property [ sh:path <urn:sg:property:state> ; sh:deactivated true ; sh:minCount 1 ] .",
        ),
        (
            "literal-link",
            '<urn:shape:bad> a sh:NodeShape ; sh:property "not-a-shape" .',
        ),
    ]
    for label, definition in bad_definitions:
        shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:test> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ shnex:conformsToShape ( <urn:item:2> <urn:shape:bad> ) ] .
{definition}
"""
        status, body = validate(service[0], EXPRESSION_OK_DATA, shapes)
        assert status == 422, (label, body)
        assert body["error"]["code"] == "VALIDATION_FAILURE"


def test_shnex_filter_shape_allows_class_target_shape(service):
    shapes = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:test> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [
        shnex:if [ shnex:conformsToShape ( <urn:item:2> <urn:shape:filter> ) ] ;
        shnex:then "true"^^<http://www.w3.org/2001/XMLSchema#boolean> ;
        shnex:else "false"^^<http://www.w3.org/2001/XMLSchema#boolean> ;
        sh:message "filter shape classification failed"
    ] .
<urn:shape:filter> a sh:NodeShape ;
    sh:class <urn:shape:class-target> ;
    sh:property [ sh:path <urn:sg:property:state> ; sh:hasValue "approved" ] .
<urn:shape:class-target> a sh:NodeShape ;
    sh:targetClass <urn:example:Thing> .
"""
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:item:2> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:shape:class-target> .
<urn:item:2> <urn:sg:property:state> "approved" .
"""
    status, body = validate(service[0], data, shapes)
    assert status == 200, body
    assert body["conforms"] is True, body
    assert body["results"] == []


def test_nested_flatmap_evaluation_budget_fails_closed(service):
    items = [f"<urn:item:{index}>" for index in range(64)]
    body = "rdf:nil"
    for item in reversed(items):
        body = f"[ rdf:first {item} ; rdf:rest {body} ]"
    shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
<urn:shape:flatmap-bomb> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [
        shnex:exists [
            shnex:flatMap [
                shnex:flatMap [
                    shnex:flatMap [] ;
                    shnex:nodes {body}
                ] ;
                shnex:nodes {body}
            ] ;
            shnex:nodes {body}
        ]
    ] .
"""
    status, result = validate(service[0], EXPRESSION_OK_DATA, shapes)
    assert status == 422
    assert result["error"]["code"] == "VALIDATION_FAILURE"


def test_malformed_shnex_expressions_fail_closed(service):
    for expression in [
        "[ shnex:exists [ shnex:pathValues <urn:sg:property:a> ] ; shnex:count <urn:sg:property:b> ]",
        "[ shnex:if [ shnex:exists [ shnex:pathValues <urn:sg:property:a> ] ] ]",
        "[ shnex:remove [ shnex:pathValues <urn:sg:property:a> ] ]",
        '[ shnex:var "focusNode" ; shnex:count <urn:sg:property:a> ]',
        '[ shnex:var "focusNode"@en ]',
        '[ shnex:concat "not-a-list" ]',
        "[ shnex:filterShape [ a sh:NodeShape ] ]",
        "[ rdf:first [ shnex:exists [ shnex:pathValues <urn:sg:property:a> ] ] ; rdf:rest rdf:nil ]",
        "[ shnex:sum [ shnex:pathValues <urn:sg:property:approved> ] ]",
        "[ shnex:limit -1 ; shnex:nodes sh:this ]",
        '[ shnex:offset "2" ; shnex:nodes sh:this ]',
        '[ shnex:orderBy sh:this ; shnex:nodes sh:this ; shnex:desc "yes" ]',
        "[ shnex:flatMap sh:this ; shnex:desc true ]",
        "[ shnex:findFirst [ sh:property [ sh:path <urn:sg:property:state> ] ] ]",
        '[ shnex:findFirst "not-a-shape" ; shnex:nodes [ shnex:concat () ] ]',
        "[ shnex:matchAll [ a sh:NodeShape ] ; shnex:nodes sh:this ; shnex:desc true ]",
        '[ sh:message "only a message" ]',
        "[ shnex:nodesMatching [ sh:property [ sh:path <urn:sg:property:state> ] ] ]",
        "[ shnex:conformsToShape ( <urn:item:2> ) ]",
        '[ shnex:conformsToShape ( <urn:item:2> "not-a-shape" ) ]',
        "[ shnex:conformsToShape ( <urn:item:2> <urn:missing:shape> ) ]",
    ]:
        shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
<urn:shape:bad-shnex> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression {expression} .
"""
        status, body = validate(service[0], EXPRESSION_OK_DATA, shapes)
        assert status == 422
        assert body["error"]["code"] == "VALIDATION_FAILURE"

def test_deterministic_results(service):
    _, first = validate(service[0], TODO_DATA, AF_SHAPES)
    _, second = validate(service[0], TODO_DATA, AF_SHAPES)
    assert first["results"] == second["results"]


@pytest.mark.parametrize("service", [{"token": "s3cret"}], indirect=True)
def test_auth_required_when_token_set(service):
    status, body = validate(service[0], TODO_DATA, CORE_SHAPES)
    assert status == 401
    assert body["error"]["code"] == "AUTH_UNAUTHORIZED"

    status, body = validate(service[0], TODO_DATA, CORE_SHAPES, token="s3cret")
    assert status == 200


def test_parse_errors_are_structured(service):
    status, body = validate(service[0], TODO_DATA, "not turtle")
    assert status == 400
    assert body["error"]["code"] == "SHAPES_PARSE_ERROR"

    status, body = validate(service[0], "not nquads", CORE_SHAPES)
    assert status == 400
    assert body["error"]["code"] == "DATA_PARSE_ERROR"

    status, body = call(service[0], "/v1/validate", body={"data_nquads": 1, "shapes_turtle": "x"})
    assert status == 400
    assert body["error"]["code"] == "VALIDATION_ERROR"


@pytest.mark.parametrize("service", [{"max_body": 64}], indirect=True)
def test_payload_limits(service):
    status, body = validate(service[0], TODO_DATA, CORE_SHAPES)
    assert status == 413
    assert body["error"]["code"] == "PAYLOAD_TOO_LARGE"


@pytest.mark.parametrize("service", [{"timeout": 0.25}], indirect=True)
def test_validation_timeout_hard_kills_worker(service):
    status, body = validate(service[0], TODO_DATA + _tag_triples(300), CARTESIAN_RULE_SHAPES)
    assert status == 504
    assert body["error"]["code"] == "VALIDATION_TIMEOUT"

    # Hard cancellation, not abandonment: the worker was killed (accounted in
    # /healthz) and the pool recycles — capacity is usable immediately, with a
    # fresh worker that completes a normal validation.
    workers = call(service[0], "/healthz")[1]["workers"]
    assert workers["killed"] >= 1
    status, body = validate(service[0], TODO_DATA, CORE_SHAPES)
    assert status == 200
    assert body["conforms"] is False


RULE_SERVICE_SHAPES = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:sg:shape:ssrf> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:rule [
        a sh:SPARQLRule ;
        sh:construct \"\"\"
            CONSTRUCT { ?this <urn:sg:property:x> ?o } WHERE {
                SERVICE <http://169.254.169.254/latest/meta-data/> { ?s ?p ?o }
            }
        \"\"\" ;
    ] .
"""


def test_federated_queries_are_rejected(service):
    # pyshacl blocks SERVICE in sh:sparql constraints but EXECUTES it from
    # sh:SPARQLRule constructs; the runtime rejects it everywhere.
    status, body = validate(service[0], TODO_DATA, RULE_SERVICE_SHAPES)
    assert status == 400
    assert body["error"]["code"] == "FEDERATED_QUERY_REJECTED"

    constraint_service = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:sg:shape:svc> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:sparql [
        sh:select "SELECT $this WHERE { SERVICE <http://127.0.0.1:9/> { ?s ?p ?o } }" ;
    ] .
"""
    status, body = validate(service[0], TODO_DATA, constraint_service)
    assert status == 400
    assert body["error"]["code"] == "FEDERATED_QUERY_REJECTED"

    # Evasion attempt: a '#' inside a string literal would defeat a
    # comment-stripping-only scan; the dual scan still catches it.
    evasion = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:sg:shape:evade> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:sparql [
        sh:select "SELECT $this WHERE { FILTER(STRSTARTS(\\"x#y\\", \\"x\\")) SERVICE <http://127.0.0.1:9/> { ?s ?p ?o } }" ;
    ] .
"""
    status, body = validate(service[0], TODO_DATA, evasion)
    assert status == 400
    assert body["error"]["code"] == "FEDERATED_QUERY_REJECTED"

    # Benign mentions outside SPARQL-bearing literals are not scanned.
    benign = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
<urn:sg:shape:benign> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:property [ sh:path <urn:sg:property:license> ; sh:minCount 1 ; sh:message "run a service check" ] .
"""
    status, body = validate(service[0], TODO_DATA, benign)
    assert status == 200
    assert body["results"][0]["message"] == "run a service check"


@pytest.mark.parametrize("service", [{"max_concurrency": 1, "queue_limit": 0}], indirect=True)
def test_busy_when_at_capacity(service, monkeypatch):
    started = threading.Event()
    release = threading.Event()

    def fake_run_validation(self, data: str, shapes: str):  # noqa: ARG001 - contract stub
        started.set()
        release.wait(10)
        return True, []

    monkeypatch.setattr(server_module.WorkerPool, "run_validation", fake_run_validation)
    base_url = service[0]
    outcome: dict[str, tuple[int, dict]] = {}

    worker = threading.Thread(target=lambda: outcome.setdefault("first", validate(base_url, TODO_DATA, CORE_SHAPES)))
    worker.start()
    assert started.wait(5), "the first validation should occupy the only slot"

    status, body = validate(base_url, TODO_DATA, CORE_SHAPES)
    assert status == 503
    assert body["error"]["code"] == "SHACL_RUNTIME_BUSY"

    release.set()
    worker.join(10)
    assert outcome["first"][0] == 200


@pytest.mark.skipif(sys.platform != "linux", reason="RLIMIT_AS is only enforced on Linux")
@pytest.mark.parametrize("service", [{"memory": 128}], indirect=True)
def test_memory_limit_fails_closed_and_recycles_worker(service):
    # Baseline python:3.15 + pyshacl is ~54MB VmSize; 600 tags with the
    # cartesian rule need hundreds of MB, so the 128MB cap trips well before
    # the (default) timeout while the follow-up tiny validation still fits.
    status, body = validate(service[0], TODO_DATA + _tag_triples(600), CARTESIAN_RULE_SHAPES)
    assert status in {500, 507}
    assert body["error"]["code"] in {"RESOURCE_LIMIT", "VALIDATION_ABORTED"}

    # The service stays healthy and the pool recycles to a fresh worker.
    workers = call(service[0], "/healthz")[1]["workers"]
    assert workers["size"] == service[1].max_concurrency
    status, body = validate(service[0], TODO_DATA, CORE_SHAPES)
    assert status == 200
    assert body["conforms"] is False


def test_sparql_node_expression_functions_runtime(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
"""
    cases = [
        ("abs", "[ sparql:abs ( -42 ) ]", '"42"^^xsd:integer'),
        ("bound", '[ sparql:bound ( [ shnex:var "unbound" ] ) ]', "false"),
        ("ceil", '[ sparql:ceil ( "3.2"^^xsd:decimal ) ]', '"4"^^xsd:decimal'),
        (
            "coalesce",
            '[ sparql:coalesce ( [ shnex:var "unbound" ] [ sparql:plus ( "x" 1 ) ] "ok" ) ]',
            '"ok"',
        ),
        (
            "coalesce-multi",
            '[ sparql:coalesce ( [ shnex:concat ( 1 2 ) ] "fallback" ) ]',
            '"fallback"',
        ),
        (
            "coalesce-marker",
            '[ sparql:coalesce ( [ sparql:plus ( "x exceeds the limit." 1 ) ] "ok" ) ]',
            '"ok"',
        ),
        ("concat", '[ sparql:concat ( "hello" " " "world" ) ]', '"hello world"'),
        ("contains", '[ sparql:contains ( "hello world" "lo wo" ) ]', "true"),
        (
            "datatype",
            '[ sparql:datatype ( "42"^^xsd:integer ) ]',
            "<http://www.w3.org/2001/XMLSchema#integer>",
        ),
        ("day", '[ sparql:day ( "2023-12-25T10:30:00"^^xsd:dateTime ) ]', "25"),
        ("divide", "[ sparql:divide ( 84 2 ) ]", '"42"^^xsd:decimal'),
        ("encode-for-uri", '[ sparql:encode-for-uri ( "hello world" ) ]', '"hello%20world"'),
        ("equals", '[ sparql:equals ( "hello" "hello" ) ]', "true"),
        ("floor", '[ sparql:floor ( "3.8"^^xsd:decimal ) ]', '"3"^^xsd:decimal'),
        ("greater-than", "[ sparql:greater-than ( 10 5 ) ]", "true"),
        ("greater-than-or-equal", "[ sparql:greater-than-or-equal ( 10 10 ) ]", "true"),
        ("hasLang", '[ sparql:hasLang ( "hello"@en ) ]', "true"),
        ("hours", '[ sparql:hours ( "2023-12-25T10:30:00"^^xsd:dateTime ) ]', "10"),
        ("if", '[ sparql:if ( true "big" [ shnex:instancesOf 42 ] ) ]', '"big"'),
        ("iri", '[ sparql:iri ( "http://example.com/ns#resource" ) ]', "<http://example.com/ns#resource>"),
        ("isBlank", '[ sparql:isBlank ( "x" ) ]', "false"),
        ("isIRI", "[ sparql:isIRI ( <urn:example:resource> ) ]", "true"),
        ("isLiteral", '[ sparql:isLiteral ( "x" ) ]', "true"),
        ("isNumeric", "[ sparql:isNumeric ( 42 ) ]", "true"),
        ("isURI", "[ sparql:isURI ( <urn:example:resource> ) ]", "true"),
        ("lang", '[ sparql:lang ( "hello"@en ) ]', '"en"'),
        ("lang-nonliteral", "[ sparql:lang ( <urn:example:resource> ) ]", '""'),
        ("langMatches", '[ sparql:langMatches ( "en-US" "en" ) ]', "true"),
        ("lcase", '[ sparql:lcase ( "HELLO" ) ]', '"hello"'),
        ("less-than", "[ sparql:less-than ( 5 10 ) ]", "true"),
        ("less-than-or-equal", "[ sparql:less-than-or-equal ( 5 5 ) ]", "true"),
        ("logical-and", '[ sparql:logical-and ( false [ sparql:plus ( "x" 1 ) ] ) ]', "false"),
        ("logical-not", "[ sparql:logical-not ( true ) ]", "false"),
        ("logical-or", '[ sparql:logical-or ( true [ sparql:plus ( "x" 1 ) ] ) ]', "true"),
        ("md5", '[ sparql:md5 ( "hello" ) ]', '"5d41402abc4b2a76b9719d911017c592"'),
        ("minutes", '[ sparql:minutes ( "2023-12-25T10:30:00"^^xsd:dateTime ) ]', "30"),
        ("month", '[ sparql:month ( "2023-12-25T10:30:00"^^xsd:dateTime ) ]', "12"),
        ("multiply", "[ sparql:multiply ( 6 7 ) ]", "42"),
        ("not-equals", '[ sparql:not-equals ( "hello" "world" ) ]', "true"),
        ("plus", "[ sparql:plus ( 38 4 ) ]", "42"),
        ("round", '[ sparql:round ( "3.7"^^xsd:decimal ) ]', '"4"^^xsd:decimal'),
        ("sameTerm", '[ sparql:sameTerm ( "hello" "hello" ) ]', "true"),
        ("sameValue", '[ sparql:sameValue ( 42 "42"^^xsd:integer ) ]', "true"),
        ("sameValue-nan", '[ sparql:sameValue ( "NaN"^^xsd:double "NaN"^^xsd:double ) ]', "true"),
        ("seconds", '[ sparql:seconds ( "2023-12-25T10:30:05.5"^^xsd:dateTime ) ]', '"5.5"^^xsd:decimal'),
        ("seconds-stamp", '[ sparql:seconds ( "2023-12-25T10:30:05.5Z"^^xsd:dateTimeStamp ) ]', '"5.5"^^xsd:decimal'),
        ("sha1", '[ sparql:sha1 ( "hello" ) ]', '"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"'),
        ("sha256", '[ sparql:sha256 ( "hello" ) ]', '"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"'),
        ("sha384", '[ sparql:sha384 ( "hello" ) ]', '"59e1748777448c69de6b800d7a33bbfb9ff1b463e44354c3553bcdb9c666fa90125a3c79f90397bdf5f6a13de828684f"'),
        ("sha512", '[ sparql:sha512 ( "hello" ) ]', '"9b71d224bd62f3785d96d46ad3ea3d73319bfbc2890caadae2dff72519673ca72323c3d99ba5c11d7c7acc6e14b8c5da0c4663475c2e5c3adef46f73bcdec043"'),
        ("str", '[ sparql:str ( "42"^^xsd:integer ) ]', '"42"'),
        ("strafter", '[ sparql:strafter ( "hello world" " " ) ]', '"world"'),
        ("strbefore", '[ sparql:strbefore ( "hello world" " " ) ]', '"hello"'),
        ("strdt", '[ sparql:strdt ( "42" xsd:integer ) ]', '"42"^^xsd:integer'),
        ("strends", '[ sparql:strends ( "hello world" "world" ) ]', "true"),
        ("strlang", '[ sparql:strlang ( "hello" "en" ) ]', '"hello"@en'),
        ("strlen", '[ sparql:strlen ( "hello" ) ]', "5"),
        ("strstarts", '[ sparql:strstarts ( "hello world" "hello" ) ]', "true"),
        ("substr", '[ sparql:substr ( "hello world" 2 5 ) ]', '"ello "'),
        ("subtract", "[ sparql:subtract ( 42 7 ) ]", "35"),
        (
            "timezone",
            '[ sparql:timezone ( "2023-12-25T10:30:00+02:00"^^xsd:dateTime ) ]',
            '"PT2H"^^xsd:dayTimeDuration',
        ),
        ("tz", '[ sparql:tz ( "2023-12-25T10:30:00+02:00"^^xsd:dateTime ) ]', '"+02:00"'),
        (
            "timezone-empty",
            '[ sparql:if ( [ shnex:exists [ sparql:timezone ( "2023-12-25T10:30:00"^^xsd:dateTime ) ] ] "bad" "ok" ) ]',
            '"ok"',
        ),
        ("ucase", '[ sparql:ucase ( "hello" ) ]', '"HELLO"'),
        ("unary-minus", "[ sparql:unary-minus ( 42 ) ]", "-42"),
        ("unary-plus", "[ sparql:unary-plus ( 42 ) ]", "42"),
        ("uri", '[ sparql:uri ( "http://example.com/ns#resource" ) ]', "<http://example.com/ns#resource>"),
        ("year", '[ sparql:year ( "2023-12-25T10:30:00"^^xsd:dateTime ) ]', "2023"),
    ]
    rules = []
    checks = []
    for name, expression, expected in cases:
        predicate = f"<urn:sg:property:sp_{name.replace('-', '_')}>"
        rules.append(
            f"""    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate {predicate} ;
        sh:object {expression}
    ] ;"""
        )
        checks.append(
            f"""    sh:property [
        sh:path {predicate} ;
        sh:hasValue {expected} ;
        sh:message "sparql:{name} result mismatch"
    ] ;"""
        )
    shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
<urn:shape:sparql-node-expressions> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
{"".join(rules)}
{"".join(checks)[:-2]} .
"""
    status, body = validate(service[0], data, shapes)
    assert status == 200, body
    assert body["conforms"] is True, body
    assert body["results"] == []


def test_sparql_node_expression_functions_fail_closed(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
"""
    fail_expressions = [
        '[ sparql:abs ( "not numeric" ) ]',
        '[ sparql:if ( true [ shnex:var "unbound" ] "no" ) ]',
        '[ sparql:if ( [ shnex:var "unbound" ] "yes" "no" ) ]',
        '[ sparql:plus ( [ shnex:var "unbound" ] 1 ) ]',
        '[ sparql:logical-and ( true [ shnex:var "unbound" ] ) ]',
        '[ sparql:logical-or ( false [ shnex:var "unbound" ] ) ]',
        '[ sparql:concat ( "one" ) ]',
        "[ sparql:plus ( 1 ) ]",
        "[ sparql:plus ( 1 2 3 ) ]",
        "[ sparql:abs () ]",
        "[ sparql:regex ( \"hello\" \"e\" ) ]",
        "[ sparql:replace ( \"hello\" \"e\" \"a\" ) ]",
        "[ sparql:now () ]",
        "[ sparql:rand () ]",
        "[ sparql:uuid () ]",
        "[ sparql:struuid () ]",
        "[ sparql:bnode () ]",
        '[ sparql:langdir ( "hello"@en ) ]',
        '[ sparql:hasLangdir ( "hello"@en ) ]',
        '[ sparql:strlangdir ( "hello" "en" "ltr" ) ]',
        "[ sparql:isTriple ( <urn:x> ) ]",
        "[ sparql:subject ( <urn:x> ) ]",
        "[ sparql:predicate ( <urn:x> ) ]",
        "[ sparql:object ( <urn:x> ) ]",
        "[ sparql:triple ( <urn:x> <urn:p> <urn:o> ) ]",
        "[ sparql:notARealFunction ( 1 ) ]",
        '[ sparql:abs ( 1 ) ; shnex:exists sh:this ]',
        '[ sparql:coalesce ( [ shnex:nodes sh:this ] "ok" ) ]',
        '[ sparql:coalesce ( [ shnex:desc true ] "ok" ) ]',
        '[ sparql:logical-or ( true [ shnex:limit 1 ] ) ]',
        '[ sparql:coalesce ( [ shnex:filterShape "not-a-shape" ; shnex:nodes sh:this ] "ok" ) ]',
        '[ sparql:coalesce ( [ shnex:arg -1 ] "ok" ) ]',
        '[ sparql:logical-and ( false [ shnex:instancesOf 42 ] ) ]',
        '[ sparql:strdt ( "hello" <http://www.w3.org/1999/02/22-rdf-syntax-ns#langString> ) ]',
        '[ sparql:coalesce ( [ sh:union () ; sh:intersection () ] "ok" ) ]',
        '[ sparql:seconds ( [ sparql:strdt ( "2023-12-25 10:30:05+00:00" xsd:dateTimeStamp ) ] ) ]',
        '[ sparql:seconds ( [ sparql:strdt ( "2023-12-25T10:30:05,5+00:00" xsd:dateTimeStamp ) ] ) ]',
        '[ sparql:seconds ( [ sparql:strdt ( "2023-12-25T10:30:05+0000" xsd:dateTimeStamp ) ] ) ]',
    ]
    for expression in fail_expressions:
        shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
<urn:shape:bad-sparql> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression {expression} .
"""
        status, body = validate(service[0], data, shapes)
        assert status == 422, (expression, body)
        assert body["error"]["code"] == "VALIDATION_FAILURE"


def test_sparql_node_expression_runtime_parity_and_scalar_limits(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
"""
    # Duplicate or non-string messages are malformed runtime shapes.
    for message in [
        'sh:message "a" ; sh:message "b"',
        "sh:message <urn:not-a-literal>",
    ]:
        shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:shape:message> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ sparql:abs ( -42 ) ; {message} ] .
"""
        status, body = validate(service[0], data, shapes)
        assert status == 422, (message, body)
        assert body["error"]["code"] == "VALIDATION_FAILURE"

    # A sh:SPARQLFunction declaration in the reserved sparql namespace is
    # rejected by the runtime as well as registration.
    reserved = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
sparql:abs a sh:SPARQLFunction ; sh:select "SELECT 1 WHERE {}" .
<urn:shape:reserved> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ sparql:abs ( -42 ) ] .
"""
    status, body = validate(service[0], data, reserved)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"

    # Scalar amplification limits are fatal and are not swallowed by
    # error-tolerant SPARQL functions such as coalesce.
    huge = "a" * 600_000
    concat_shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:shape:huge> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ sparql:coalesce ( [ sparql:concat ( "{huge}" "{huge}" ) ] "ok" ) ] .
"""
    status, body = validate(service[0], data, concat_shapes)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"

    huge_integer = "9" * 5000
    numeric_shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:shape:huge-num> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression [ sparql:abs ( "{huge_integer}"^^xsd:integer ) ] .
"""
    status, body = validate(service[0], data, numeric_shapes)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"


def test_sparql_node_expression_special_handlers_and_runtime_parity(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
"""
    huge = "a" * 1_000_001
    huge_integer = "9" * 4097
    for expression in [
        f'[ sparql:if ( true "{huge}" "ok" ) ]',
        f'[ sparql:coalesce ( "{huge}" "ok" ) ]',
        f'[ sparql:if ( "{huge_integer}"^^xsd:integer "ok" "no" ) ]',
    ]:
        shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:shape:huge-special> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression {expression} .
"""
        status, body = validate(service[0], data, shapes)
        assert status == 422, (expression[:80], body)
        assert body["error"]["code"] == "VALIDATION_FAILURE"

    # Duplicate/non-string sh:message is rejected on non-SPARQL node
    # expressions too.
    for expression in [
        '[ shnex:exists [ shnex:pathValues <urn:sg:property:description> ] ; sh:message "a" ; sh:message "b" ]',
        '[ shnex:exists [ shnex:pathValues <urn:sg:property:description> ] ; sh:message <urn:not-a-literal> ]',
    ]:
        shapes = f"""
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
<urn:shape:bad-message> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression {expression} .
"""
        status, body = validate(service[0], data, shapes)
        assert status == 422, (expression, body)
        assert body["error"]["code"] == "VALIDATION_FAILURE"

    # Reserved declaration validation runs even when the top-level node
    # expression is a literal constant (no BNode evaluation).
    reserved_literal = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
sparql:abs a sh:SPARQLFunction ; sh:select "SELECT 1 WHERE {}" .
<urn:shape:reserved-literal> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:expression "true"^^xsd:boolean .
"""
    status, body = validate(service[0], data, reserved_literal)
    assert status == 422, body
    assert body["error"]["code"] == "VALIDATION_FAILURE"


def test_sparql_coalesce_skips_data_dependent_shnex_evaluation_errors(service):
    data = """
<urn:sg:skill-version:demo@v1> <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <urn:sg:entity-type:SKILL_VERSION> .
<urn:sg:skill-version:demo@v1> <urn:sg:property:name> "not-a-number" .
"""
    shapes = """
@prefix sh: <http://www.w3.org/ns/shacl#> .
@prefix shnex: <http://www.w3.org/ns/shacl-node-expr#> .
@prefix sparql: <http://www.w3.org/ns/sparql#> .
<urn:shape:sum-fallback> a sh:NodeShape ;
    sh:targetClass <urn:sg:entity-type:SKILL_VERSION> ;
    sh:rule [
        a sh:TripleRule ;
        sh:subject sh:this ;
        sh:predicate <urn:sg:property:derived_sum_fallback> ;
        sh:object [ sparql:coalesce ( [ shnex:sum [ shnex:pathValues <urn:sg:property:name> ] ] "fallback" ) ]
    ] ;
    sh:property [
        sh:path <urn:sg:property:derived_sum_fallback> ;
        sh:hasValue "fallback" ;
        sh:message "sum failure should be a recoverable SPARQL argument error"
    ] .
"""
    status, body = validate(service[0], data, shapes)
    assert status == 200, body
    assert body["conforms"] is True, body
    assert body["results"] == []

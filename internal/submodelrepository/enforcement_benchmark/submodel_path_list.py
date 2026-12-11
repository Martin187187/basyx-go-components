################################################################################
# Copyright (C) 2026 the Eclipse BaSyx Authors and Fraunhofer IESE
#
# Permission is hereby granted, free of charge, to any person obtaining
# a copy of this software and associated documentation files (the
# "Software"), to deal in the Software without restriction, including
# without limitation the rights to use, copy, modify, merge, publish,
# distribute, sublicense, and/or sell copies of the Software, and to
# permit persons to whom the Software is furnished to do so, subject to
# the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
# LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
# OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
# WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
#
# SPDX-License-Identifier: MIT
################################################################################

import json
from functools import partial
from types import SimpleNamespace
from urllib.parse import urlencode

from identity import b64
from identifier_benchmark import equals, measure_pages
from run import Read
from shell_benchmark import arguments, read_rule, run
from submodel_full_list import PREFIX, root_id, seed as seed_roots

ROUTE = "/submodels/$path"
CHILD_PAYLOADS = ("property_element", "submodel_element_payload")
SEMANTIC="urn:benchmark:path:selector"
RELATIONS = ("submodel", "submodel_payload", "submodel_element","submodel_semantic_id_reference","submodel_semantic_id_reference_key",
             "submodel_supplemental_semantic_id_reference","submodel_supplemental_semantic_id_reference_key", *CHILD_PAYLOADS)


def seed(args, cluster, axis, size):
    if args.sparse:
        if axis != "roots" or not 2 <= args.populated <= size:
            raise ValueError("BENCH-PATH-SPARSE use the roots axis and 2 <= populated <= size")
        with cluster.connect(axis) as conn:
            conn.run("""WITH roots AS (
                           INSERT INTO submodel(submodel_identifier,id_short)
                           SELECT :prefix||lpad(n::text,8,'0'),'Model'||n FROM generate_series(1,CAST(:size AS integer)) n
                           RETURNING id)
                         INSERT INTO submodel_payload(submodel_id) SELECT id FROM roots""",prefix=PREFIX,size=size)
            conn.run("""INSERT INTO submodel_element(submodel_id,id_short,idshort_path,model_type,depth,position)
                         SELECT s.id,'Tail','Tail',11,0,0 FROM submodel s WHERE s.submodel_identifier>=:first""", first=root_id(size-args.populated+1))
            conn.run("""INSERT INTO property_element(id,value_type,value_text) SELECT id,24,'fixture' FROM submodel_element""")
            conn.run("ANALYZE")
            count=conn.run("SELECT (SELECT count(*) FROM submodel), (SELECT count(*) FROM property_element)")[0]
            if list(count)!=[size,args.populated]:
                raise RuntimeError(f"BENCH-PATH-COUNTS unexpected sparse data {count}")
        return size,1
    dims=seed_roots(SimpleNamespace(layout="collection",profile=[],value="fixture",mixed_leaves=False,point=False),cluster,axis,size)
    with cluster.connect(axis) as conn:
        conn.run("""WITH ref AS (INSERT INTO submodel_semantic_id_reference(id,type)
                        SELECT id,0 FROM submodel WHERE submodel_identifier=:identifier RETURNING id)
                    INSERT INTO submodel_semantic_id_reference_key(reference_id,position,type,value) SELECT id,0,11,CAST(:semantic AS text) FROM ref""",
                 identifier=root_id(dims[0]-1),semantic=SEMANTIC)
        conn.run("""WITH ref AS (INSERT INTO submodel_supplemental_semantic_id_reference(submodel_id,position,type)
                        SELECT id,0,0 FROM submodel WHERE submodel_identifier=:identifier RETURNING id)
                    INSERT INTO submodel_supplemental_semantic_id_reference_key(reference_id,position,type,value) SELECT id,0,11,CAST(:semantic AS text) FROM ref""",
                 identifier=root_id(dims[0]),semantic=SEMANTIC)
        conn.run("ANALYZE")
    return dims


def composite(root, path=None):
    state={"submodelCursor":root}
    if path:
        state["pathCursor"]=path
    return b64(json.dumps(state,separators=(",",":")).encode())


def page(paths, next_cursor=None, **selectors):
    metadata={} if next_cursor is None else {"cursor":next_cursor}
    return Read("GET",ROUTE+"?"+urlencode({"limit":2,**selectors}),None,{"result":paths,"paging_metadata":metadata})


def operations(args, cluster, axis, roots, width):
    if args.sparse:
        more=composite(root_id(roots-args.populated+3)) if args.populated>2 else None
        return [
            ("empty-prefix","reader",page(["Tail","Tail"],more)),
            ("empty-core","reader",page(["Tail","Tail"],more,level="core")),
            ("empty-anchor","reader",page(["Tail","Tail"],more,cursor=composite(root_id(1)))),
            ("missing-anchor","reader",page([],cursor=composite(root_id(roots+1)))),
            ("named","named",page(["Tail"])),
        ]
    first,last=root_id(1),root_id(roots)
    leaf="P00000001"
    if axis=="width":
        with cluster.connect(axis) as conn:
            tie=conn.run("SELECT e.id FROM submodel_element e JOIN submodel s ON s.id=e.submodel_id WHERE s.submodel_identifier=:id AND e.idshort_path=:path",id=first,path="Group."+leaf)[0][0]
        suffix=composite(first,"Group."+leaf+"|"+str(tie))
        first_deep=page(["Group","Group."+leaf],suffix)
        continued=page(["Group.P"+f"{width:08d}",leaf],composite(root_id(3)),cursor=composite(first,"Group.P"+f"{width-1:08d}"))
    else:
        first_deep=page(["Group","Group."+leaf],composite(root_id(2)))
        continued=page([leaf,leaf],cursor=composite(root_id(roots-1)))
    masked=page(["Group",leaf],composite(root_id(3)))
    approved=masked if args.engine=="protected" else first_deep
    semantic=b64(json.dumps({"type":"ExternalReference","keys":[{"type":"GlobalReference","value":SEMANTIC}]}).encode())
    return [
        ("visible-first","reader",first_deep),("visible-core","reader",page(["Group",leaf],composite(root_id(3)),level="core")),
        ("visible-late","reader",continued),("hidden-collection","masked",approved),("global-value-mask","global",approved),
        ("named","named",page([leaf])),
        ("typed-semantic","reader",page([leaf,leaf],semanticId=semantic)),
        ("masked-primary","maskedPrimary",page([leaf],semanticId=semantic)),
        ("empty-composite-position","reader",page([leaf,leaf],composite(root_id(4)),cursor=composite(first,"Group.Missing"))),
        ("readable-external","reader",page([leaf],idShort=f"Model{roots}",cursor=composite(root_id(2)))),
        ("wrong-root","named",page([],cursor=composite(root_id(roots+1)))),
    ]


def evidence(args, cluster, axis, issuer, roots, width):
    reader=read_rule("reader",ROUTE)
    named=read_rule("named",ROUTE)
    named["FORMULA"]={"$and":[named["FORMULA"],equals("$sm#id",root_id(roots))]}
    rules=[reader,named]
    for actor,fragment in (("masked","$sme.Group#value"),("global","$sme#value"),("maskedPrimary","$sm#semanticId")):
        rule=read_rule(actor,ROUTE)
        rule["FILTER"]={"FRAGMENT":fragment,"CONDITION":{"$boolean":False}}
        rules.append(rule)
    plan_limits={}
    if roots+width<=128:
        # The planner can scan the entire small fixture once for each authorized lookahead root.
        plan_limits={name:5*(roots+width) for name in RELATIONS if name not in CHILD_PAYLOADS}
    if args.sparse and args.populated>2:
        # Without a cross-table sort index, the optimizer may order the populated owners to find the first page.
        plan_limits.update(submodel=args.populated+4,submodel_payload=args.populated+4,
                           submodel_element=4*args.populated+8)
    return measure_pages(args,cluster,axis,issuer,roots,width,operations(args,cluster,axis,roots,width),
                         {"AllAccessPermissionRules":{"rules":rules}},ROUTE,"read_submodel_paths",RELATIONS,CHILD_PAYLOADS,plan_limits=plan_limits)


def sparse_options(parser):
    parser.add_argument("--sparse",action="store_true",help="Place populated Submodels after an empty prefix on the roots axis.")
    parser.add_argument("--populated",type=int,default=2,help="Number of nonempty roots in the sparse fixture.")


if __name__=="__main__":
    opts=arguments("submodel-path-list",description="Check flattened paths, authorized composite cursors and indexed range reads.",
                   configure=sparse_options)
    run(opts,__file__,partial(seed,opts),evidence,dependencies=("identifier_benchmark.py","submodel_full_list.py"))

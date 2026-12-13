"""Interpret only the generated math fixture AST. Never load a target as code."""
import json,operator,random,sys,re
from pycparser import c_parser,c_ast as c

MASK=0xffffffff
OPS={"+":operator.add,"-":operator.sub,"*":operator.mul,"^":operator.xor,
     "&":operator.and_,"|":operator.or_,"<<":operator.lshift,">>":operator.rshift,
     "==":operator.eq,"!=":operator.ne,"<":operator.lt,">":operator.gt,
     "<=":operator.le,">=":operator.ge}

def interpret(tree,a,b):
    env={"arg1":a,"arg2":b}
    def run(node):
        if isinstance(node,c.ID):return env[node.name]
        if isinstance(node,c.Constant):return int(node.value.rstrip("uU"),0)
        if isinstance(node,c.Decl):return None
        if isinstance(node,c.Cast):return run(node.expr)&MASK
        if isinstance(node,c.ArrayRef):return run(node.name)[run(node.subscript)]
        if isinstance(node,c.BinaryOp) and node.op=="&&":return int(bool(run(node.left)) and bool(run(node.right)))
        if isinstance(node,c.BinaryOp) and node.op=="||":return int(bool(run(node.left)) or bool(run(node.right)))
        if isinstance(node,c.BinaryOp):return OPS[node.op](run(node.left),run(node.right))&MASK
        if isinstance(node,c.TernaryOp):return run(node.iftrue if run(node.cond) else node.iffalse)
        if isinstance(node,c.ExprList):
            # ARM register lift writes both a destination and condition flags.
            dst,flags=node.exprs
            assert isinstance(dst,c.ID) and isinstance(flags,c.Assignment) and flags.lvalue.name=="flags"
            call=flags.rvalue
            assert isinstance(call,c.FuncCall)
            op={"adds":"+","subs":"-","eors":"^","orrs":"|"}[call.name.name]
            left,right=call.args.exprs
            env[dst.name]=OPS[op](run(left),run(right))&MASK
            return None
        if isinstance(node,c.Assignment):
            v=run(node.rvalue)
            if node.op!="=":v=OPS[node.op[:-1]](run(node.lvalue),v)
            env[node.lvalue.name]=v&MASK
        elif isinstance(node,c.UnaryOp) and node.op=="p++":
            env[node.expr.name]=(run(node.expr)+1)&MASK
        elif isinstance(node,c.Return):return run(node.expr)
        elif isinstance(node,c.Compound):
            for item in node.block_items or ():
                val=run(item)
                if val is not None:return val
        elif isinstance(node,c.If):
            part=node.iftrue if run(node.cond) else node.iffalse
            if part:return run(part)
        elif isinstance(node,(c.While,c.DoWhile)):
            for idx in range(32):
                if (idx or isinstance(node,c.While)) and not run(node.cond):break
                val=run(node.stmt)
                if val is not None:return val
            else:raise AssertionError("Unexpected loop")
        else:raise AssertionError(type(node))

    return run(tree)

if __name__=="__main__":
    parser=c_parser.CParser()
    rng=random.Random(137)
    points=[(a,b) for a in (0,1,2,7,0x7fffffff,0x80000000,MASK) for b in (0,1,2,3,MASK)]
    points+=[(rng.getrandbits(32),rng.getrandbits(32)) for _ in range(65)]
    count=0
    for key,text in json.load(open(sys.argv[1],encoding="utf8")).items():
        if "calc_" not in key and "mix_" not in key:continue
        k=int(key.split("_")[-1])
        try:
            text=re.sub(r"/\*.*?\*/","",text,flags=re.S)
            tree=parser.parse("typedef unsigned int uint32_t;\n"+text).ext[-1].body
            for a,b in points:
                if "mix_" in key:
                    cst=k+7
                    expected=(a^(b+cst),a+cst-b,(a&cst)|b,(a-cst)^b)[k%4]&MASK
                else:
                    value=(a*(k+1)+b)&MASK
                    for i in range(k+2):value=((value^i)+b)&MASK
                    expected=value if value>k*3 else b
                actual=interpret(tree,a,b)
                assert actual==expected,(a,b,actual,expected)
            count+=1
        except Exception:
            print(key,text)
            raise
    assert count==624
    print(count,"functions,",count*len(points),"numeric checks passed")


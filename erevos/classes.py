"""MSVC x64 base descriptors in preorder. Offsets belong to the complete object."""
from dataclasses import dataclass
import re
import struct


@dataclass(frozen=True)
class Base:
    name:str
    parent:str
    offset:int
    vbptr:int
    vbslot:int
    descriptor:int
    depth:int

    @property
    def location(self):
        if self.vbptr!=-1:
            return f"virtual · vbptr {self.vbptr:+d}, vbtable {self.vbslot:+d}, member {self.offset:+d}"
        return f"object {self.offset:+d} bytes"


@dataclass(frozen=True)
class ClassInfo:
    name:str
    descriptor:int
    hierarchy:int
    bases:tuple
    tables:tuple


def hierarchy(image,locator,name):
    base=image.image_base
    def read(rva,n):
        if not rva or rva+n>image.image_size:raise ValueError
        data=image.bytes_at(base+rva,n)
        if len(data)!=n:raise ValueError
        return data
    sig,_,_,typ,tree,self_rva=struct.unpack("<6I",read(locator-base,24))
    if sig!=1 or base+self_rva!=locator:raise ValueError
    signature,flags,count,array=struct.unpack("<4I",read(tree,16))
    if signature or not 1<=count<=256:raise ValueError
    entries=struct.unpack(f"<{count}I",read(array,count*4))
    stack=[]
    bases=[]
    for i,rva in enumerate(entries):
        type_rva,children,off,pdisp,vdisp,attrs=struct.unpack("<IIiiiI",read(rva,24))
        read(type_rva,17)
        data=image.bytes_at(base+type_rva+16,256)
        match=re.match(rb"\.\?A[UV]([A-Za-z0-9_@$?]+?)@@\x00",data)
        if not match:raise ValueError
        current=match[1].decode("ascii")
        while stack and stack[-1][1]<i:stack.pop()
        end=i+children
        if not i:
            if current!=name or type_rva!=typ or end!=count-1:raise ValueError
        else:
            if not stack or end>stack[-1][1] or any(t[0]==current for t in stack):raise ValueError
            bases.append(Base(current,stack[-1][0],off,pdisp,vdisp,base+rva,len(stack)))
        stack.append((current,end))
    return base+typ,base+tree,tuple(bases)


def recover(image):
    groups={}
    for name,address,methods,delta in image.vtables:
        try:
            locator,=struct.unpack("<Q",image.bytes_at(address-8,8))
            descriptor,tree,bases=hierarchy(image,locator,name)
        except (ValueError,struct.error):
            continue
        key=(descriptor,tree)
        if key not in groups:groups[key]=(name,bases,[])
        groups[key][2].append((address,methods,delta))
    return tuple(ClassInfo(name,descriptor,tree,bases,tuple(tables))
                 for (descriptor,tree),(name,bases,tables) in groups.items())


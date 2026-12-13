"""Bounded reads with allocations based on the open file's actual size."""
import os
from pathlib import Path


def read_bounded(path,limit,message,error=ValueError):
    with Path(path).open("rb") as stream:
        length=os.fstat(stream.fileno()).st_size
        if length>limit:
            raise error(message)
        data=stream.read(length)
        if len(data)!=length or stream.read(1):
            raise error("File size changed during analysis. Reopen the file.")
    return data


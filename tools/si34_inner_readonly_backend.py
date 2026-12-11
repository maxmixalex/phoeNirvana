"""Immutable logical bytes for the explicitly scoped single-task ARM reader."""
import os
from si34_manage import Source

class LogicalBlock:
    def __init__(self,path,*,create=False):
        if create:raise ValueError('format/create forbidden')
        self.source=Source(path);self.original=self.source.pin()
        if self.original['bytes']!=8192*2048:
            self.source.close();raise ValueError('exact Standard logical geometry required')
        self.sectors=8192;self.generation=0;self.trace=[];self.mutation_attempts=0
    def state(self):
        self.source.verify(self.original)
        return dict(source=self.original,sectors=self.sectors,generation=0,readonly=True)
    def read(self,lba,count):
        if type(lba)is not int or type(count)is not int or not 0<=lba or not 1<=count<=4 or lba+count>8192:
            raise ValueError('logical read exceeds bounds')
        data=os.pread(self.source.fd,count*2048,lba*2048)
        if len(data)!=count*2048:raise ValueError('short logical read')
        self.trace.append(dict(op='read',lba=lba,count=count))
        if len(self.trace)>250000:raise ValueError('logical read event budget exhausted')
        return data
    def write(self,*unused):
        self.mutation_attempts+=1;raise ValueError('logical write forbidden')
    def discard(self,*unused):
        self.mutation_attempts+=1;raise ValueError('logical discard forbidden')
    def sync(self):
        self.source.stable();self.trace.append(dict(op='readonly-sync'))
    def close(self):
        try:self.source.verify(self.original)
        finally:self.source.close()

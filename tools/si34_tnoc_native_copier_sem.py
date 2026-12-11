"""Explicit file-I/O SEM coverage; the existing five-primitive default is unchanged.

Every observed row still passes the original complete stream/state/ABI verifier.
This entry point does not require or qualify the information primitive, and
never adds a guest query to make the coverage set larger.
"""
from si34_stdio_sem_ledger import NativeSem, SCHEMA, LIMITS, scan, need, registry_rows

FILE_IO_OPERATIONS=('create','obtain','release','delete')


def validate_file_io(record,directory):
    need(record['schema']==SCHEMA and record['error']is None and record['pending']is None and
         record['initialized']is True and record['events']==[] and record['limits']==LIMITS,
         'completed streamed file-I/O SEM lifecycle')
    need(type(record['success_return_stubs'])is int and record['success_return_stubs']==0 and
         record['objects_copied_from_snapshot']is False,'original native-only file-I/O SEM')
    actual=scan(directory,record['ledger'])
    need(actual['final_registry']==record['final_registry'],'final exact SEM registry')
    need(all(actual['operations'].get(op,0)>0 for op in FILE_IO_OPERATIONS),
         'required original file-I/O SEM operations')
    return {k:v for k,v in actual.items()if k!='final_registry'}|dict(
      native_SEM=True,scheduler=False,complete_stream=True,coverage='file_io',
      required_operations=list(FILE_IO_OPERATIONS),information_required=False,
      information_executed=actual['operations'].get('information',0)>0,
      complete_primitive_coverage=False)


class NativeFileIOSem(NativeSem):
    def final(self):
        need(self.frame is None and registry_rows(self.registry())==self.live,'final original SEM identity')
        self.close_ledger()
        self.record['validation']=validate_file_io(self.record,self.ledger.path.parent)
        return self.record['validation']

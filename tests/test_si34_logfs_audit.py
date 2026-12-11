"""NAND audit units remain distinct from filesystem transaction counters."""
import io
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
from observe_si34_logfs_endpoint import nand_counts


class Records:
    def __init__(self, rows): self.rows=rows
    def open(self): return io.StringIO(''.join(json.dumps(row)+'\n' for row in self.rows))


def records():
    rows=[]
    for index, (operation, column, size, row) in enumerate([
            ('program',0,2112,10),('program',2048,64,10),('erase',0,135168,64)]):
        rows.append(dict(kind='mutation-intent',seq=2*index+1,operation=operation,
                         write_enabled=True,pc_raw=0x10390000,row=row,column=column,
                         block=row//64,bytes=size,predicted_changed_bytes=size))
        rows.append(dict(kind='mutation-committed',seq=2*index+2,pc_raw=0x10390000,row=row,
                         column=column,value=0x10 if operation=='program'else 0xd0,
                         state=0x80 if operation=='program'else 0x60))
    return rows+[dict(kind='summary',program_attempts=2,erase_attempts=1,commands={'10':2,'d0':1}),
                 dict(kind='audit-coverage',complete=True,overflow=False)]


class AuditTests(unittest.TestCase):
    def test_full_page_oob_and_block_are_distinct(self):
        result=nand_counts(Records(records()))
        self.assertEqual(result['completed_page_programs'],2)
        self.assertEqual(result['completed_block_erases'],1)
        self.assertEqual(result['completed_mutation_events'],3)
        self.assertEqual(result['unique_program_rows'],1)
        self.assertEqual(result['page_program_extents'],[
            dict(column=0,bytes=2112,count=1),dict(column=2048,bytes=64,count=1)])

    def test_broken_pair_is_not_counted(self):
        rows=records();rows[1]['seq']=9
        with self.assertRaisesRegex(ValueError,'unmatched'):nand_counts(Records(rows))

    def test_wrong_completion_command_is_not_counted(self):
        rows=records();rows[1]['value']=0xd0
        with self.assertRaisesRegex(ValueError,'command'):nand_counts(Records(rows))

    def test_incomplete_audit_is_rejected(self):
        rows=records();rows[-1]['complete']=False
        with self.assertRaisesRegex(ValueError,'incomplete'):nand_counts(Records(rows))

    def test_summary_is_cross_checked(self):
        rows=records();rows[-2]['program_attempts']=3
        with self.assertRaisesRegex(ValueError,'totals'):nand_counts(Records(rows))


if __name__=='__main__':unittest.main()

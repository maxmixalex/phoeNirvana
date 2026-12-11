"""Real family aggregation with explicit upstream report fixtures.

runtime_layout/verify_binding are stubbed at their report boundary. These tests
exercise create/verify and real file pins; they do not replay storage, ARM,
runtime ELF, compressed payload, or whole-system qualification.
"""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import si34_capacity_family as family


class CapacityFamilyTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='capacity-family-policy-')
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.runtime=self.root/'runtime.json'
        self.runtime.write_text('{"upstream_boundary_fixture":true}\n')
        self.bindings=[]
        self.rows={}
        for i,sectors in enumerate(family.FIXED_SECTORS):
            p=self.root/f'binding-{sectors}.json'
            p.write_text(json.dumps(dict(upstream_boundary_fixture=True,sectors=sectors))+'\n')
            self.bindings.append(p)
            self.rows[p]=dict(manifest=family.pin(p),storage=dict(profile='Standard',
                sectors=sectors,uuid=f'{i+1:032x}',
                resource_contract_sha256=family.RETAINED_STANDARD_CONTRACT))
        self.base=dict(runtime=family.pin(self.runtime),image=dict(boundary_fixture=True),
            template_storage=dict(profile='Standard',
                resource_contract_sha256=family.RETAINED_STANDARD_CONTRACT),
            normalized_common_payload=dict(boundary_fixture=True),layout=dict(boundary_fixture=True))
        runtime_patch=mock.patch.object(family,'runtime_layout',side_effect=self.runtime_report)
        binding_patch=mock.patch.object(family,'verify_binding',side_effect=self.binding_report)
        runtime_patch.start();binding_patch.start()
        self.addCleanup(runtime_patch.stop);self.addCleanup(binding_patch.stop)

    def runtime_report(self,path):
        self.assertEqual(Path(path),self.runtime)
        self.assertEqual(family.pin(path),self.base['runtime'])
        return copy.deepcopy(self.base)

    def binding_report(self,path):
        row=self.rows[Path(path)]
        self.assertEqual(family.pin(path),row['manifest'])
        return copy.deepcopy(row)

    def contracts(self,template,member):
        self.base['template_storage']['resource_contract_sha256']=template
        for row in self.rows.values():
            row['storage']['resource_contract_sha256']=member

    def expected_record(self):
        # Construct even forbidden records independently of create(), to prove
        # verify() cannot admit them merely because their members agree.
        rows=sorted(self.rows.values(),key=lambda x:x['storage']['sectors'])
        return dict(schema='si34-common-runtime-capacity-family/1',**copy.deepcopy(self.base),
            capacities=[dict(binding=x['manifest'],storage=x['storage']) for x in rows],
            whole_system_accepted=False,hardware_admitted=False,
            mutation_scope='three sector-count data words and one24-byte resident identity after verified decode')

    def manifest(self):
        p=self.root/'family.json';p.write_text(json.dumps(self.expected_record(),indent=2)+'\n')
        return p

    def accepted(self):
        expected=self.expected_record()
        self.assertEqual(family.create(self.runtime,list(reversed(self.bindings))),expected)
        self.assertEqual(family.verify(self.manifest()),expected)

    def rejected(self,message):
        with self.assertRaisesRegex(ValueError,message):
            family.create(self.runtime,self.bindings)
        with self.assertRaisesRegex(ValueError,message):
            family.verify(self.manifest())

    def test_same_contract_preserves_schema_and_output(self):
        for contract in (family.RETAINED_STANDARD_CONTRACT,
                         family.EXPERIMENTAL_LF_STANDARD_CONTRACT,'f'*64):
            with self.subTest(contract=contract):
                self.contracts(contract,contract);self.accepted()

    def test_exact_ordered_experimental_relation(self):
        self.contracts(family.RETAINED_STANDARD_CONTRACT,family.EXPERIMENTAL_LF_STANDARD_CONTRACT)
        self.accepted()

    def test_reverse_relation_rejected(self):
        self.contracts(family.EXPERIMENTAL_LF_STANDARD_CONTRACT,family.RETAINED_STANDARD_CONTRACT)
        self.rejected('contract relation')

    def test_other_cross_contract_relations_rejected(self):
        for template,member in ((family.RETAINED_STANDARD_CONTRACT,'f'*64),
                                ('f'*64,family.EXPERIMENTAL_LF_STANDARD_CONTRACT),
                                (family.EXPERIMENTAL_LF_STANDARD_CONTRACT,'f'*64),
                                ('e'*64,'f'*64)):
            with self.subTest(template=template,member=member):
                self.contracts(template,member);self.rejected('contract relation')

    def test_mixed_member_contracts_rejected(self):
        self.contracts(family.RETAINED_STANDARD_CONTRACT,family.EXPERIMENTAL_LF_STANDARD_CONTRACT)
        self.rows[self.bindings[-1]]['storage']['resource_contract_sha256']=family.RETAINED_STANDARD_CONTRACT
        self.rejected('same Standard resource contract')

    def test_duplicate_uuid_rejected(self):
        self.rows[self.bindings[-1]]['storage']['uuid']=self.rows[self.bindings[0]]['storage']['uuid']
        self.rejected('identities must be distinct')

    def test_duplicate_capacity_rejected(self):
        self.rows[self.bindings[-1]]['storage']['sectors']=family.FIXED_SECTORS[0]
        self.rejected('distinct fixed capacities')

    def test_verify_rejects_changed_pinned_input(self):
        manifest=self.manifest()
        self.bindings[0].write_text('{"changed":true}\n')
        with self.assertRaises(ValueError):
            family.verify(manifest)


if __name__=='__main__':
    unittest.main()

"""Backend identity must not inherit a hard-coded answer or trust one flag."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from si34_reset_memory import storage_backend_identity


class BackendIdentity(unittest.TestCase):
    def physical(self):
        media=dict(passed=True,mutation_owners=7,mutation_intents=7,mutation_completions=7)
        result=dict(schema='si34-physical-resident-system-run/1',model_segment_accepted=True,
            backend=dict(cpu_instances=1,host_file_service=False,host_heap_service=False,host_lock_service=False,
                host_storage_RPC=False,original_ARM_FlashFX_NTM=True,lower_media='calculator NAND controller model'),
            physical_backend_verified=True,physical_media=media,
            resident_checks=dict(passed=True,physical_storage_backend=True,physical_media_proof=copy.deepcopy(media)))
        return result,dict(cpu_instances=1,physical_backend=True,no_physical_storage_backend=False)

    def test_verified_physical(self):
        identity=storage_backend_identity(*self.physical())
        self.assertTrue(identity['physical_storage_backend'])
        self.assertFalse(identity['physical_hardware_execution'])
        self.assertFalse(identity['complete_system_acceptance_asserted'])

    def test_original_logical_runtime_without_new_flag(self):
        result=dict(schema='si3-resident-os-model-run/1',model_segment_accepted=True,
            backend=dict(cpu_instances=1,host_file_service=False,host_heap_service=False,host_lock_service=False,
                physical_ffx_ntm=False,lower_media='host logical-sector model'),
            resident_checks=dict(passed=True,physical_storage_backend=False))
        runtime=dict(cpu_instances=1,no_physical_storage_backend=True)
        self.assertFalse(storage_backend_identity(result,runtime)['physical_storage_backend'])
        runtime['physical_backend']=True
        with self.assertRaisesRegex(ValueError,'runtime identity conflicts'):
            storage_backend_identity(result,runtime)

    def test_unknown_and_conflicting_run_identities(self):
        mutations=[lambda r,t:r.update(schema='unknown/1'),
            lambda r,t:r.update(physical_backend_verified=False),
            lambda r,t:r['resident_checks'].update(physical_storage_backend=False),
            lambda r,t:r['backend'].update(host_storage_RPC=True),
            lambda r,t:t.update(no_physical_storage_backend=True)]
        for mutate in mutations:
            with self.subTest(mutation=mutate):
                result,runtime=self.physical();mutate(result,runtime)
                with self.assertRaises(ValueError):storage_backend_identity(result,runtime)

    def test_incomplete_media_ownership_not_classified_physical(self):
        result,runtime=self.physical()
        result['physical_media']['mutation_completions']=6
        result['resident_checks']['physical_media_proof']=copy.deepcopy(result['physical_media'])
        with self.assertRaisesRegex(ValueError,'mutation proof differs'):
            storage_backend_identity(result,runtime)

    def test_missing_media_binding_rejected(self):
        result,runtime=self.physical()
        del result['resident_checks']['physical_media_proof']
        with self.assertRaisesRegex(ValueError,'media proof'):
            storage_backend_identity(result,runtime)


if __name__=='__main__':unittest.main()

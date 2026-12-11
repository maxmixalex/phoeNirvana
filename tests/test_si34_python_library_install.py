"""Host-only planning boundaries; fixtures do not qualify an ordinary endpoint."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'tools'))
import prepare_si34_python_library_install as p


class LibraryPlanning(unittest.TestCase):
    def test_absent_folder_installs_exact_five_and_reads_every_byte_back(self):
        pins = {n:dict(path='/test/'+n,bytes=size,sha256=sha) for n,(size,sha) in p.PYTHON_LIBRARIES.items()}
        actions = p.install_actions(pins,'/PyLib',list(pins),create=True)
        self.assertEqual(actions['usb_protocol'], 'nnse')
        self.assertEqual(actions['mkdir'], ['/PyLib'])
        self.assertEqual(len(actions['send']),5)
        self.assertEqual(len(actions['get']),5)
        self.assertEqual([x['expected'] for x in actions['get']],list(pins.values()))

    def test_present_files_are_never_sent(self):
        names = p.listing_names([dict(name='TI_SYSTEM.TNS',bytes=2416,directory=False)])
        existing, missing = p.split_libraries(names)
        self.assertEqual(existing,{'ti_system.tns':'TI_SYSTEM.TNS'})
        self.assertNotIn('ti_system.tns',missing)
        pins = {n:dict(path='/test/'+n,bytes=size,sha256=sha) for n,(size,sha) in p.PYTHON_LIBRARIES.items()}
        actions = p.install_actions(pins,'/PyLib',missing)
        self.assertNotIn('/PyLib/ti_system.tns',[x['remote'] for x in actions['send']])

    def test_unknown_user_files_are_ignored_and_preserved(self):
        names = p.listing_names([dict(name='mywork.tns',bytes=400,directory=False)])
        existing, missing = p.split_libraries(names)
        self.assertEqual(existing,{})
        self.assertEqual(set(missing),set(p.PYTHON_LIBRARIES))

    def test_case_ambiguity_and_directory_collisions_stop(self):
        with self.assertRaisesRegex(ValueError,'case-ambiguous'):
            p.listing_names([dict(name=n,bytes=0,directory=False) for n in ('ti_system.tns','TI_SYSTEM.TNS')])
        with self.assertRaisesRegex(ValueError,'directory'):
            p.split_libraries(p.listing_names([dict(name='ti_system.tns',bytes=0,directory=True)]))

    def test_unsafe_names_and_unknown_modules_stop(self):
        for name in ('../ti_system.tns','a/b','a\\b',''):
            with self.assertRaises(ValueError):p.listing_names([dict(name=name,bytes=0,directory=False)])
        with self.assertRaisesRegex(ValueError,'original five'):
            p.install_actions({},'/PyLib',['user.tns'])


if __name__ == '__main__':unittest.main()

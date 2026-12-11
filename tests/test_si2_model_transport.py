"""Small process/pipe and compiled-hook negatives, without a full OS boot."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from phoedisk import VirtualDisk

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT/"tools/si2_disk_server.py"
HEADER = struct.Struct("<8I")
MAGIC = 0x32534e50


class ModelDiskServerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="si2-server-test-", dir="/tmp")
        self.root = Path(self.temp.name)
        self.volume = self.root/"private.sqlite"
        with VirtualDisk(self.volume, create=True) as disk:
            self.uuid = disk.image_uuid

    def tearDown(self):
        self.temp.cleanup()

    def argv(self, report, *, identity=None):
        return [sys.executable, str(SERVER), "--volume", str(self.volume),
                "--uuid", identity or self.uuid, "--report", str(report)]

    def run_server(self, data, *, name="result", identity=None, fault=None):
        report = self.root/(name+".json")
        argv = self.argv(report, identity=identity)
        if fault:
            code = '''
import runpy,sys
sys.path.insert(0,sys.argv.pop(1))
import phoedisk
Original=phoedisk.VirtualDisk
event=sys.argv.pop(1)
class FailingDisk(Original):
    def __init__(self,*args,**kwargs):
        def fail(phase):
            if phase == event: raise OSError("injected boundary failure")
        kwargs["phase"]=fail
        super().__init__(*args,**kwargs)
phoedisk.VirtualDisk=FailingDisk
sys.argv=sys.argv[1:]
runpy.run_path(sys.argv[0],run_name="__main__")
'''
            argv = [sys.executable, "-c", code, str(ROOT/"host"), fault, *argv[1:]]
        result = subprocess.run(argv, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                timeout=5, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
        self.assertTrue(report.exists(), result.stderr.decode())
        return result, json.loads(report.read_text())

    def test_valid_write_read_and_flush_acknowledge_only_after_completion(self):
        payload = b"V"*2048
        messages = (HEADER.pack(MAGIC,1,1,2,9,1,2048,0)+payload+
                    HEADER.pack(MAGIC,1,2,1,9,1,2048,0)+HEADER.pack(MAGIC,1,3,3,0,0,0,0))
        result, report = self.run_server(messages)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        first = HEADER.unpack(result.stdout[:32])
        second = HEADER.unpack(result.stdout[32:64])
        third = HEADER.unpack(result.stdout[2112:2144])
        self.assertEqual(first, (MAGIC,1,1,0,0,1,0,0))
        self.assertEqual(second, (MAGIC,1,2,0,2048,1,0,0))
        self.assertEqual(result.stdout[64:2112], payload)
        self.assertEqual(third, (MAGIC,1,3,0,0,1,0,0))
        self.assertEqual(report["requests"], 3)
        self.assertEqual(report["acknowledgements_written"], 3)
        self.assertTrue(report["acknowledgement_delivery_not_proven"])

    def test_partial_header_and_payload_eof_are_errors_without_mutation(self):
        for label, data in [("header", b"short"),
                            ("payload", HEADER.pack(MAGIC,1,1,2,0,1,2048,0)+b"short")]:
            with self.subTest(label=label):
                result, report = self.run_server(data, name=label)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                self.assertEqual(report["after"]["generation"], 0)
                self.assertEqual(report["acknowledgements_written"], 0)

    def test_header_sequence_lengths_and_out_of_range_reject_before_ack(self):
        headers = {
            "magic": (0,1,1,1,0,1,2048,0),
            "version": (MAGIC,2,1,1,0,1,2048,0),
            "sequence": (MAGIC,1,2,1,0,1,2048,0),
            "opcode": (MAGIC,1,1,5,0,1,2048,0),
            "reserved": (MAGIC,1,1,1,0,1,2048,1),
            "count_zero": (MAGIC,1,1,1,0,0,0,0),
            "count_five": (MAGIC,1,1,1,0,5,10240,0),
            "length": (MAGIC,1,1,1,0,1,2049,0),
            "barrier_payload": (MAGIC,1,1,3,0,1,2048,0),
            "lba_wrap": (MAGIC,1,1,1,0xffffffff,1,2048,0),
            "range": (MAGIC,1,1,1,32767,2,4096,0),
        }
        for name, header in headers.items():
            with self.subTest(name=name):
                result, report = self.run_server(HEADER.pack(*header), name=name)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                self.assertIsNotNone(report["error"])
                self.assertEqual(report["after"]["generation"], 0)
                self.assertEqual(report["requests"], 0)

    def test_uuid_mismatch_emits_failure_report_without_opening_wrong_disk(self):
        original = self.volume.read_bytes()
        result, report = self.run_server(b"", identity="f"*32)
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(report["before"])
        self.assertIsNotNone(report["error"])
        self.assertEqual(self.volume.read_bytes(), original)

    def test_lost_ack_reports_committed_write_without_delivery_claim(self):
        report_path = self.root/"lost-ack.json"
        child = subprocess.Popen(self.argv(report_path), stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            child.stdout.close()
            child.stdin.write(HEADER.pack(MAGIC,1,1,2,19,1,2048,0)+b"L"*2048)
            child.stdin.close()
            result = child.wait(timeout=5)
            stderr = child.stderr.read()
        finally:
            if child.poll() is None:
                child.kill(); child.wait()
            child.stderr.close()
        self.assertNotEqual(result, 0, stderr.decode())
        report = json.loads(report_path.read_text())
        self.assertEqual(report["requests"], 1)
        self.assertEqual(report["acknowledgements_written"], 0)
        self.assertEqual(report["after"]["generation"], 1)
        self.assertTrue(report["acknowledgement_delivery_not_proven"])
        with VirtualDisk(self.volume, expected_uuid=self.uuid) as disk:
            self.assertEqual(disk.read(19), b"L"*2048)

    def test_poisoned_backend_always_reports_and_reopen_distinguishes_commit(self):
        for event, expected in [("before_commit", 0), ("after_commit", 1)]:
            with self.subTest(event=event):
                result, report = self.run_server(HEADER.pack(MAGIC,1,1,2,33,1,2048,0)+b"P"*2048,
                                                 name=event, fault=event)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
                self.assertIsNotNone(report["error"])
                self.assertIsNotNone(report["state_error"])
                self.assertIsNone(report["after"])
                self.assertTrue(report["failed_write_may_have_committed"])
                with VirtualDisk(self.volume) as disk:
                    self.assertEqual(disk.generation, expected)
                    self.assertEqual(disk.read(33), (b"P"*2048) if expected else bytes(2048))


STUB = r'''
#include <algorithm>
#include <chrono>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/wait.h>
static int close_after_poll=-1;
static int fast_poll(pollfd *p,nfds_t n,int timeout) {
    int r=::poll(p,n,std::min(timeout,50));
    if(r>0 && close_after_poll>=0){close(close_after_poll);close_after_poll=-1;}
    return r;
}
struct {uint32_t reg[16],cpsr_low28;} arm;
static unsigned char ram[0x20000];
static bool bad_map=false;
static bool outside_physical=false;
static uint32_t mmu_translate(uint32_t a,bool writing,void*,uint8_t *status) {
    if(bad_map && writing && a>=0x10001000 && a<0x10001800){*status=1;return 0;}
    if(a>=0x18000000 && a<0x18020000) {
        if(outside_physical && a>=0x18001000 && a<0x18001800)return 0x12000000;
        return a-0x08000000;
    }
    return a;
}
static void *phys_mem_ptr(uint32_t a,uint32_t n) {
    return a>=0x10000000 && a<0x10020000 && n<=0x10020000-a ? ram+a-0x10000000 : nullptr;
}
static std::string stop_reason;
static bool exiting;
static FILE *trace_file=nullptr;
static uint64_t steps;
#define poll fast_poll
#include "@INCLUDE@"
#undef poll
static void envfd(const char *name,int n){char b[32];snprintf(b,sizeof(b),"%d",n);setenv(name,b,1);}
static void setup(int rd,int wr) {
    setenv("PN_SI2_RPC_PC","0x11538010",1);
    envfd("PN_SI2_RPC_READ_FD",rd);envfd("PN_SI2_RPC_WRITE_FD",wr);
}
static bool full(int fd,void *p,size_t n,bool writing) {
    auto b=static_cast<unsigned char*>(p);
    while(n){ssize_t r=writing?write(fd,b,n):read(fd,b,n);if(r<=0)return false;b+=r;n-=r;}
    return true;
}
static void emit(bool handled) {
    printf("{\"handled\":%s,\"stop\":\"%s\",\"ack\":%s,\"steps\":%llu}\n",
           handled?"true":"false",stop_reason.c_str(),arm.reg[0]==0?"true":"false",
           static_cast<unsigned long long>(steps));
}
static void request_registers(uint32_t op) {
    arm.reg[0]=0xfeedface;arm.reg[1]=op;arm.reg[2]=0;
    arm.reg[3]=op<=2?0x10001000:0;
    uint32_t count=op<=2?1:0;memcpy(ram+0x18000,&count,4);
}
static int pending_bytes(int fd) {
    int flags=fcntl(fd,F_GETFL);fcntl(fd,F_SETFL,flags|O_NONBLOCK);
    unsigned char buffer[8192];ssize_t n=read(fd,buffer,sizeof(buffer));
    return n>0?int(n):0;
}
int main(int argc,char **argv) {
    if(argc!=2 && argc!=3)return 2;
    std::string test=argv[1];
    unsetenv("PN_SI2_RPC_PC");unsetenv("PN_SI2_RPC_READ_FD");unsetenv("PN_SI2_RPC_WRITE_FD");
    unsetenv("PN_SI2_EXPECT_GENERATION");
    if(argc==3)setenv("PN_SI2_EXPECT_GENERATION",argv[2],1);
    arm.reg[0]=0xfeedface;arm.reg[1]=1;arm.reg[2]=0;arm.reg[3]=0x10001000;
    arm.reg[13]=0x10018000;arm.reg[14]=0x11001000;
    uint32_t one=1;memcpy(ram+0x18000,&one,4);
    if(test=="stack_and_buffer_virtual_alias" || test=="alias_outside_physical") {
        arm.reg[13]=0x1800fc48;arm.reg[3]=0x18001000;
        memcpy(ram+0xfc48,&one,4);outside_physical=test=="alias_outside_physical";
    }
    if(test=="missing_config") {
        setenv("PN_SI2_RPC_PC","0x11538010",1);emit(pnsi_storage_instruction(0x11538010));return 0;
    }
    if(test=="pinned_missing_rpc") {
        emit(pnsi_storage_instruction(0x11538010));return 0;
    }
    if(test=="invalid_fd") {
        setup(1001,1002);emit(pnsi_storage_instruction(0x11538010));return 0;
    }
    int request[2],response[2];if(pipe(request)||pipe(response))return 3;
    setup(response[0],request[1]);
    if(test=="pinned_invalid_config") {
        emit(pnsi_storage_instruction(0x11538010));return 0;
    }
    if(test=="outside_module" || test=="misaligned_pc") {
        setenv("PN_SI2_RPC_PC",test=="outside_module"?"0x11537ffc":"0x11538011",1);
        emit(pnsi_storage_instruction(0x11538010));return 0;
    }
    if(test=="write_disconnect_race") {
        if(!pnsi_configure())return 4;
        close_after_poll=request[0];unsigned char b[32]={};
        bool ok=pnsi_transfer_all(b,sizeof(b),true);printf("{\"transfer_ok\":%s}\n",ok?"true":"false");return 0;
    }
    if(test=="stalled_partial_pipe") {
        int flags=fcntl(request[1],F_GETFL);fcntl(request[1],F_SETFL,flags|O_NONBLOCK);
        unsigned char b[8192]={};while(write(request[1],b,4096)>0){}
        if(read(request[0],b,4096)!=4096)return 5;
        fcntl(request[1],F_SETFL,flags);
        if(!pnsi_configure())return 6;
        bool ok=pnsi_transfer_all(b,sizeof(b),true);printf("{\"transfer_ok\":%s}\n",ok?"true":"false");return 0;
    }
    if(test=="wrong_fd_direction") {
        setup(response[1],request[0]);emit(pnsi_storage_instruction(0x11538010));return 0;
    }
    if(test=="invalid_write_buffer") {
        arm.reg[1]=2;arm.reg[3]=0x12000000;emit(pnsi_storage_instruction(0x11538010));return 0;
    }
    if(test=="generation_first_write" || test=="generation_first_sync") {
        request_registers(test=="generation_first_write"?2:3);
        pnsi_storage_instruction(0x11538010);
        printf("{\"ack\":%s,\"have_generation\":%s,\"sequence\":%u,\"pending_request_bytes\":%d}\n",
               arm.reg[0]==0?"true":"false",pnsi_have_generation?"true":"false",pnsi_sequence,pending_bytes(request[0]));
        return 0;
    }
    if(test.rfind("pinned_",0)==0) {
        uint32_t baseline=uint32_t(strtoull(argv[2],nullptr,10));
        const bool write_case=test=="pinned_first_write" || test=="pinned_write_wrong" || test=="pinned_max_write";
        const uint32_t op=write_case?2:3;
        if(test=="pinned_max_write") {
            request_registers(op);pnsi_storage_instruction(0x11538010);
            printf("{\"ack\":%s,\"generation\":%u,\"sequence\":%u,\"pending_request_bytes\":%d}\n",
                   arm.reg[0]==0?"true":"false",pnsi_generation,pnsi_sequence,pending_bytes(request[0]));
            return 0;
        }
        pid_t peer=fork();if(peer<0)return 12;
        if(!peer) {
            close(request[1]);close(response[0]);uint32_t q[8];unsigned char b[2048];
            if(!full(request[0],q,sizeof(q),false))_exit(13);
            if(q[3]==2 && !full(request[0],b,sizeof(b),false))_exit(14);
            uint32_t returned=write_case?baseline+1u:baseline;
            if(test=="pinned_write_wrong")returned=baseline;
            if(test=="pinned_sync_wrong")returned=baseline+1u;
            uint32_t reply[8]={0x32534e50,1,q[2],0,0,returned,0,0};
            full(response[1],reply,sizeof(reply),true);_exit(0);
        }
        close(response[1]);request_registers(op);pnsi_storage_instruction(0x11538010);
        bool acknowledged=arm.reg[0]==0,sticky=false;
        if(!acknowledged){request_registers(4);pnsi_storage_instruction(0x11538010);sticky=arm.reg[0]!=0 && steps==0;}
        int status;waitpid(peer,&status,0);
        printf("{\"ack\":%s,\"generation\":%u,\"sequence\":%u,\"sticky_failure\":%s,\"pending_request_bytes\":%d}\n",
               acknowledged?"true":"false",pnsi_generation,pnsi_sequence,sticky?"true":"false",pending_bytes(request[0]));
        return 0;
    }
    if(test.rfind("generation_",0)==0) {
        const bool write_case=test.rfind("generation_write_",0)==0;
        const bool sync_case=test.rfind("generation_sync_",0)==0;
        const bool status_case=test.rfind("generation_status_",0)==0;
        uint32_t baseline=test=="generation_write_wrap"?0xffffffffu:5;
        uint32_t returned=baseline,operation=write_case?2:sync_case?3:status_case?4:1;
        if(test=="generation_sequence_wrap")operation=4;
        if(test.find("increase")!=std::string::npos || test.find("jump")!=std::string::npos ||
           test=="generation_payload_failure" || test=="generation_mapping_failure")returned=7;
        if(test.find("regress")!=std::string::npos)returned=4;
        if(test=="generation_write_increment")returned=6;
        pid_t peer=fork();if(peer<0)return 8;
        if(!peer) {
            close(request[1]);close(response[0]);uint32_t q[8];
            if(!full(request[0],q,sizeof(q),false))_exit(9);
            uint32_t r[8]={0x32534e50,1,q[2],0,0,baseline,0,0};
            full(response[1],r,sizeof(r),true);
            if(test=="generation_write_wrap" || test=="generation_sequence_wrap")_exit(0);
            if(!full(request[0],q,sizeof(q),false))_exit(10);
            unsigned char b[2048]={};
            if(q[3]==2 && !full(request[0],b,sizeof(b),false))_exit(11);
            r[2]=q[2];r[4]=q[3]==1?2048:0;r[5]=returned;
            full(response[1],r,sizeof(r),true);
            if(q[3]==1)full(response[1],b,test=="generation_payload_failure"?100:sizeof(b),true);
            _exit(0);
        }
        close(response[1]);
        request_registers(4);pnsi_storage_instruction(0x11538010);
        bool first_ok=arm.reg[0]==0;
        if(test=="generation_sequence_wrap")pnsi_sequence=0xffffffffu;
        bad_map=test=="generation_mapping_failure";
        request_registers(operation);pnsi_storage_instruction(0x11538010);
        const bool second_ok=arm.reg[0]==0;const uint64_t before=steps;
        bool sticky=false;
        if(!second_ok) {
            request_registers(4);pnsi_storage_instruction(0x11538010);
            sticky=arm.reg[0]!=0 && steps==before;
        }
        int status;waitpid(peer,&status,0);
        printf("{\"first_ack\":%s,\"second_ack\":%s,\"generation\":%u,\"sequence\":%u,\"sticky_failure\":%s,\"pending_request_bytes\":%d}\n",
               first_ok?"true":"false",second_ok?"true":"false",pnsi_generation,pnsi_sequence,
               sticky?"true":"false",pending_bytes(request[0]));
        return 0;
    }
    pid_t child=fork();if(child<0)return 7;
    if(!child) {
        close(request[1]);close(response[0]);uint32_t q[8];
        if(!full(request[0],q,sizeof(q),false))_exit(8);
        uint32_t reply[8]={0x32534e50,1,q[2],0,2048,0,0,0};
        unsigned char b[2048]={};
        if(test=="reply_eof")_exit(0);
        if(test=="reply_short"){full(response[1],reply,12,true);_exit(0);}
        if(test=="reply_magic")reply[0]=0;
        if(test=="reply_version")reply[1]=2;
        if(test=="reply_sequence")reply[2]++;
        if(test=="reply_status")reply[3]=1;
        if(test=="reply_length")reply[4]=8193;
        if(test=="reply_reserved")reply[6]=1;
        full(response[1],reply,sizeof(reply),true);
        if(test=="payload_short"){full(response[1],b,100,true);_exit(0);}
        full(response[1],b,sizeof(b),true);_exit(0);
    }
    close(request[0]);close(response[1]);
    bad_map=test=="read_mapping_failure";
    bool handled=pnsi_storage_instruction(0x11538010);emit(handled);
    close(request[1]);close(response[0]);int status;waitpid(child,&status,0);
    return 0;
}
'''


class ModelDiskHookTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not shutil.which("g++"):
            raise unittest.SkipTest("g++ unavailable for actual hook compilation")
        cls.temp = tempfile.TemporaryDirectory(prefix="si2-rpc-hook-test-", dir="/tmp")
        cls.root = Path(cls.temp.name)
        source = cls.root/"hook.cpp"
        source.write_text(STUB.replace("@INCLUDE@", str(ROOT/"models/profiles/si2-native-disk/disk_rpc.inc")))
        cls.binary = cls.root/"hook"
        subprocess.run(["g++", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror", str(source),
                        "-o", str(cls.binary)], check=True, capture_output=True, timeout=30)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def invoke(self, case, expected_generation=None):
        arguments = [str(self.binary), case]
        if expected_generation is not None:
            arguments.append(expected_generation)
        result = subprocess.run(arguments, capture_output=True, timeout=2)
        self.assertEqual(result.returncode, 0, f"{case}: {result.stderr.decode()}")
        return json.loads(result.stdout)

    def test_valid_reply_updates_guest_only_after_all_checks(self):
        result = self.invoke("valid")
        self.assertEqual(result, {"handled": True, "stop": "", "ack": True, "steps": 1})

    def test_real_rtos_virtual_stack_alias_requires_valid_physical_mapping(self):
        result = self.invoke("stack_and_buffer_virtual_alias")
        self.assertEqual(result, {"handled": True, "stop": "", "ack": True, "steps": 1})
        result = self.invoke("alias_outside_physical")
        self.assertEqual(result["stop"], "si2-storage-transport-failed")
        self.assertFalse(result["ack"])
        self.assertEqual(result["steps"], 0)

    def test_module_pc_and_inherited_descriptors_fail_closed(self):
        for case in ["missing_config", "invalid_fd", "outside_module", "misaligned_pc"]:
            with self.subTest(case=case):
                result = self.invoke(case)
                self.assertEqual(result["stop"], "si2-storage-config-failed")
                self.assertFalse(result["ack"])
                self.assertEqual(result["steps"], 0)

    def test_reply_header_eof_length_and_guest_mapping_negatives(self):
        for case in ["reply_eof", "reply_short", "reply_magic", "reply_version", "reply_sequence",
                     "reply_status", "reply_length", "reply_reserved", "payload_short",
                     "read_mapping_failure", "invalid_write_buffer", "wrong_fd_direction"]:
            with self.subTest(case=case):
                result = self.invoke(case)
                self.assertEqual(result["stop"], "si2-storage-transport-failed")
                self.assertFalse(result["ack"])
                self.assertEqual(result["steps"], 0)

    def test_pipe_disconnect_between_poll_and_write_does_not_sigpipe_exit(self):
        self.assertFalse(self.invoke("write_disconnect_race")["transfer_ok"])

    def test_partial_pipe_write_is_nonblocking_and_bounded(self):
        self.assertFalse(self.invoke("stalled_partial_pipe")["transfer_ok"])

    def test_write_and_sync_need_a_pinned_generation_baseline(self):
        for case in ["generation_first_write", "generation_first_sync"]:
            with self.subTest(case=case):
                self.assertEqual(self.invoke(case), {"ack": False, "have_generation": False,
                                                    "sequence": 0, "pending_request_bytes": 0})

    def test_generation_transitions_and_failed_sessions_never_restart(self):
        accepted = {"generation_read_equal": 5, "generation_read_increase": 7,
                    "generation_status_equal": 5, "generation_status_increase": 7,
                    "generation_write_increment": 6, "generation_sync_equal": 5}
        for case, generation in accepted.items():
            with self.subTest(case=case):
                result = self.invoke(case)
                self.assertTrue(result["first_ack"])
                self.assertTrue(result["second_ack"])
                self.assertEqual(result["generation"], generation)
                self.assertEqual(result["sequence"], 2)
                self.assertEqual(result["pending_request_bytes"], 0)
        rejected = ["generation_read_regress", "generation_status_regress", "generation_write_equal",
                    "generation_write_jump", "generation_sync_increase", "generation_sync_regress",
                    "generation_payload_failure", "generation_mapping_failure"]
        for case in rejected:
            with self.subTest(case=case):
                result = self.invoke(case)
                self.assertTrue(result["first_ack"])
                self.assertFalse(result["second_ack"])
                self.assertEqual(result["generation"], 5)
                self.assertEqual(result["sequence"], 1)
                self.assertTrue(result["sticky_failure"])
                self.assertEqual(result["pending_request_bytes"], 0)

    def test_generation_and_sequence_exhaustion_reject_before_transport(self):
        for case, generation, sequence in [("generation_write_wrap", 0xffffffff, 1),
                                           ("generation_sequence_wrap", 5, 0xffffffff)]:
            with self.subTest(case=case):
                result = self.invoke(case)
                self.assertTrue(result["first_ack"])
                self.assertFalse(result["second_ack"])
                self.assertEqual(result["generation"], generation)
                self.assertEqual(result["sequence"], sequence)
                self.assertTrue(result["sticky_failure"])
                self.assertEqual(result["pending_request_bytes"], 0)

    def test_resume_generation_pin_strict_parsing_and_requires_rpc_config(self):
        for value in ["", "-1", "+1", " 1", "1 ", "1x", "1.0", "00", "0x10",
                      "4294967296", "999999999999999999999"]:
            with self.subTest(value=value):
                result = self.invoke("pinned_invalid_config", value)
                self.assertEqual(result["stop"], "si2-storage-config-failed")
                self.assertFalse(result["ack"])
                self.assertEqual(result["steps"], 0)
        result = self.invoke("pinned_missing_rpc", "5")
        self.assertEqual(result["stop"], "si2-storage-config-failed")
        self.assertFalse(result["ack"])

    def test_resume_pin_allows_first_write_or_sync_with_exact_generation(self):
        for case, expected, generation in [("pinned_first_write", "0", 1),
                                           ("pinned_first_write", "5", 6),
                                           ("pinned_first_sync", "0", 0),
                                           ("pinned_first_sync", "4294967295", 0xffffffff)]:
            with self.subTest(case=case, expected=expected):
                result = self.invoke(case, expected)
                self.assertTrue(result["ack"])
                self.assertEqual(result["generation"], generation)
                self.assertEqual(result["sequence"], 1)
                self.assertEqual(result["pending_request_bytes"], 0)
        self.assertEqual(self.invoke("pinned_max_write", "4294967295"),
                         {"ack": False, "generation": 0xffffffff, "sequence": 0, "pending_request_bytes": 0})

    def test_resume_wrong_returned_generation_is_sticky_failure(self):
        for case in ["pinned_write_wrong", "pinned_sync_wrong"]:
            with self.subTest(case=case):
                result = self.invoke(case, "5")
                self.assertFalse(result["ack"])
                self.assertEqual(result["generation"], 5)
                self.assertEqual(result["sequence"], 0)
                self.assertTrue(result["sticky_failure"])
                self.assertEqual(result["pending_request_bytes"], 0)


if __name__ == "__main__":
    unittest.main()

/* SPDX-License-Identifier: MIT
 * Offline ordinary-file provisioning and management using the actual format 3
 * transaction engine. POSIX fsync is the host durability boundary. This tool
 * is not a replacement for original REL filesystem qualification. */
#define _POSIX_C_SOURCE 200809L
#include "pnsc_transaction.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

struct host_file { int fd; };
struct stage { struct host_file file; int directory; char temporary[PATH_MAX]; };
static unsigned char buffer[PNST_MAX_PAYLOAD_BYTES];
static int container_growth;
static int32_t read_at(void *opaque,uint32_t off,void *data,uint32_t bytes) {
    struct host_file *f=opaque; unsigned char *p=data;
    while (bytes) {
        ssize_t n=pread(f->fd,p,bytes,off);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) { if (!n) errno=EIO; return -1; }
        p+=n; off+=(uint32_t)n; bytes-=(uint32_t)n;
    }
    return 0;
}
static int32_t write_at(void *opaque,uint32_t off,const void *data,uint32_t bytes) {
    struct host_file *f=opaque; const unsigned char *p=data;
    while (bytes) {
        ssize_t n=pwrite(f->fd,p,bytes,off);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) { if (!n) errno=EIO; return -1; }
        p+=n; off+=(uint32_t)n; bytes-=(uint32_t)n;
    }
    return 0;
}
static int32_t sync_file(void *opaque) {
    struct host_file *f=opaque; int r;
    do { r=fsync(f->fd); } while (r && errno==EINTR);
    return r;
}
static int32_t file_size(void *opaque,uint32_t *bytes) {
    struct host_file *f=opaque; off_t size=lseek(f->fd,0,SEEK_END);
    if (size<0 || size>INT32_MAX) { if (size>INT32_MAX) errno=EFBIG; return -1; }
    *bytes=(uint32_t)size; return 0;
}
static int32_t resize_file(void *opaque,uint32_t bytes) {
    struct host_file *f=opaque; uint32_t before;
    if (file_size(f,&before) || before || !bytes || bytes>INT32_MAX) { errno=EINVAL; return -1; }
    /* Require actual host preallocation; no sparse-success fallback. The core
     * also writes every byte before publishing its immutable header. */
    int r=posix_fallocate(f->fd,0,bytes);
    if (r) { errno=r; return -1; }
    return 0;
}
static const struct pnst_io api={read_at,write_at,sync_file,file_size,resize_file};
static int open_regular(struct host_file *f,const char *path,int writing) {
    struct stat st;
    f->fd=open(path,(writing?O_RDWR:O_RDONLY)|O_CLOEXEC|O_NOFOLLOW);
    if (f->fd<0) return -1;
    if (fstat(f->fd,&st) || !S_ISREG(st.st_mode)) {
        int saved=errno; close(f->fd); f->fd=-1; errno=saved?saved:EINVAL; return -1;
    }
    if (flock(f->fd,(writing?LOCK_EX:LOCK_SH)|LOCK_NB)) {
        int saved=errno; close(f->fd); f->fd=-1; errno=saved; return -1;
    }
    return 0;
}
static int stage_begin(struct stage *s,const char *destination) {
    char parent[PATH_MAX]; size_t n=strlen(destination);
    s->file.fd=-1; s->directory=-1; s->temporary[0]=0;
    if (!n || n+12>=sizeof(s->temporary)) { errno=ENAMETOOLONG; return -1; }
    memcpy(parent,destination,n+1);
    char *slash=strrchr(parent,'/');
    if (slash) { if (!slash[1]) { errno=EINVAL; return -1; } if (slash==parent) slash[1]=0; else *slash=0; }
    else strcpy(parent,".");
    s->directory=open(parent,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (s->directory<0) return -1;
    snprintf(s->temporary,sizeof(s->temporary),"%s.tmp-XXXXXX",destination);
    s->file.fd=mkstemp(s->temporary);
    if (s->file.fd<0) return -1;
    if (fcntl(s->file.fd,F_SETFD,FD_CLOEXEC) || flock(s->file.fd,LOCK_EX|LOCK_NB)) return -1;
    return 0;
}
static void stage_end(struct stage *s) {
    int saved=errno;
    if (s->file.fd>=0) close(s->file.fd);
    if (s->temporary[0]) unlink(s->temporary);
    if (s->directory>=0) close(s->directory);
    errno=saved;
}
static int stage_publish(struct stage *s,const char *destination) {
    if (sync_file(&s->file)) return -1;
    /* link refuses an existing destination and keeps incomplete new containers
     * out of the published name. Both names reside in the same directory. */
    if (link(s->temporary,destination)) return -1;
    if (unlink(s->temporary)) return -1;
    s->temporary[0]=0;
    if (fsync(s->directory)) return -1;
    return 0;
}
static int number(const char *s,uint64_t max,uint64_t *out) {
    if (!s || !*s || *s=='-' || *s=='+' || *s<'0' || *s>'9') return -1;
    errno=0; char *end; unsigned long long value=strtoull(s,&end,10);
    if (errno || *end || value>max) return -1;
    *out=(uint64_t)value; return 0;
}
static int hex_uuid(const char *s,unsigned char uuid[16]) {
    unsigned any=0;
    if (strlen(s)!=32) return -1;
    for (unsigned i=0;i<16;++i) {
        unsigned value=0;
        for (unsigned j=0;j<2;++j) {
            unsigned char c=(unsigned char)s[i*2+j]; unsigned nibble;
            if (c>='0' && c<='9') nibble=c-'0';
            else if (c>='a' && c<='f') nibble=c-'a'+10;
            else if (c>='A' && c<='F') nibble=c-'A'+10;
            else return -1;
            value=value*16+nibble;
        }
        uuid[i]=(unsigned char)value; any|=value;
    }
    return any?0:-1;
}
static void status(const struct pnst_context *c,int32_t result) {
    printf("{\"format\":3,\"uuid\":\"");
    for (unsigned i=0;i<16;++i) printf("%02x",c->uuid[i]);
    printf("\",\"sectors\":%" PRIu32 ",\"file_bytes\":%" PRIu32
           ",\"generation\":%" PRIu32 ",\"last_txid\":%" PRIu64
           ",\"result\":%" PRId32 ",\"host_fsync_only\":true",
           c->sectors,c->file_bytes,c->generation,c->last_txid,result);
    if(container_growth) fputs(",\"capacity_scope\":\"container_only\",\"inner_reliance_resize_verified\":false",stdout);
    puts("}");
}
static int report_error(const char *operation,int32_t result) {
    fprintf(stderr,"%s failed: transaction_result=%" PRId32 ", errno=%d (%s)\n",
            operation,result,errno,strerror(errno)); return 1;
}
static uint32_t get32(const unsigned char *p) {
    return (uint32_t)p[0]|(uint32_t)p[1]<<8|(uint32_t)p[2]<<16|(uint32_t)p[3]<<24;
}
static int legacy_identity(struct host_file *source,unsigned char uuid[16],uint32_t *sectors) {
    unsigned char h[64]; uint32_t size,crc=0xffffffffu,any=0;
    if (file_size(source,&size) || read_at(source,0,h,sizeof(h))) return -1;
    for (unsigned i=0;i<sizeof(h);++i) {
        crc^=i>=56 && i<60 ? 0:h[i];
        for (unsigned bit=0;bit<8;++bit) crc=(crc>>1)^(0xedb88320u&(0u-(crc&1u)));
    }
    uint32_t count=get32(h+24);
    if (memcmp(h,"PNSCDSK2",8) || get32(h+8)!=2 || get32(h+12)!=64 ||
        get32(h+16)!=2048 || get32(h+20)!=2048 || !get32(h+28) ||
        get32(h+48) || get32(h+52) || get32(h+60) || get32(h+56)!=~crc ||
        !pnst_required_bytes(count) || size!=2048+count*2048) { errno=EINVAL; return -1; }
    for (unsigned i=0;i<16;++i) any|=h[32+i];
    if (!any) { errno=EINVAL; return -1; }
    memcpy(uuid,h+32,16); *sectors=count; return 0;
}
/* Source is either raw/format2 bytes or a separately opened format3 context.
 * Only an 8192-byte payload is retained. New padding remains formatted zero. */
static int32_t provision(const char *destination,uint32_t sectors,const unsigned char uuid[16],
                         struct host_file *source,uint32_t source_offset,uint32_t source_sectors,
                         struct pnst_context *source_context) {
    struct stage s; struct pnst_context c; int32_t result=PNST_IO;
    if (source_sectors>sectors) return PNST_CAPACITY;
    if (stage_begin(&s,destination)) { stage_end(&s); return PNST_IO; }
    result=pnst_format_strict(&c,&api,&s.file,uuid,sectors);
    for (uint32_t lba=0; !result && lba<source_sectors;) {
        uint32_t count=source_sectors-lba; if (count>4) count=4;
        result=source_context ? pnst_read(source_context,lba,buffer,count) :
            (read_at(source,source_offset+lba*2048,buffer,count*2048) ? PNST_IO:PNST_OK);
        if (!result) result=pnst_write(&c,c.last_txid+1,lba,buffer,count);
        lba+=count;
    }
    if (!result) result=pnst_close(&c);
    if (!result && stage_publish(&s,destination)) result=PNST_IO;
    if (!result) status(&c,result);
    stage_end(&s); return result;
}
static int usage(void) {
    fputs("usage:\n"
          "  pnst-file capacity SECTORS\n"
          "  pnst-file create DEST SECTORS UUID32 [RAW]\n"
          "  pnst-file migrate2 SOURCE DEST\n"
          "  pnst-file grow SOURCE DEST SECTORS NEW_UUID32\n"
          "  pnst-file recover FILE [EXPECTED_UUID32]\n"
          "  pnst-file export FILE RAW_DEST\n"
          "  pnst-file write FILE TXID LBA PAYLOAD\n",stderr);
    return 2;
}
int main(int argc,char **argv) {
    struct host_file source={-1}; struct pnst_context c;
    unsigned char uuid[16]; uint64_t n=0,txid=0,lba=0; uint32_t sectors=0,size=0;
    int32_t result=PNST_OK; int answer=1;
    if (argc<2) return usage();
    errno=0;
    if (!strcmp(argv[1],"capacity")) {
        if (argc!=3 || number(argv[2],PNST_MAX_SECTORS,&n) || !n) return usage();
        printf("{\"sectors\":%" PRIu64 ",\"sector_bytes\":2048,\"logical_bytes\":%" PRIu64
               ",\"metadata_bytes\":22528,\"file_bytes\":%" PRIu32 ",\"max_sectors\":%u}\n",
               n,n*2048,pnst_required_bytes((uint32_t)n),PNST_MAX_SECTORS); return 0;
    }
    if (!strcmp(argv[1],"create")) {
        if ((argc!=5 && argc!=6) || number(argv[3],PNST_MAX_SECTORS,&n) || !n || hex_uuid(argv[4],uuid)) return usage();
        sectors=(uint32_t)n;
        if (argc==6 && (open_regular(&source,argv[5],0) || file_size(&source,&size) || size!=sectors*2048)) {
            result=PNST_CAPACITY; goto done;
        }
        result=provision(argv[2],sectors,uuid,argc==6?&source:NULL,0,argc==6?sectors:0,NULL); goto done;
    }
    if (!strcmp(argv[1],"migrate2")) {
        if (argc!=4) return usage();
        if (open_regular(&source,argv[2],0) || legacy_identity(&source,uuid,&sectors)) { result=PNST_IDENTITY; goto done; }
        result=provision(argv[3],sectors,uuid,&source,2048,sectors,NULL); goto done;
    }
    if (!strcmp(argv[1],"grow")) {
        container_growth=1;
        if (argc!=6 || number(argv[4],PNST_MAX_SECTORS,&n) || !n || hex_uuid(argv[5],uuid)) return usage();
    } else if (!strcmp(argv[1],"recover")) {
        if ((argc!=3 && argc!=4) || (argc==4 && hex_uuid(argv[3],uuid))) return usage();
    } else if (!strcmp(argv[1],"export")) {
        if (argc!=4) return usage();
    } else if (!strcmp(argv[1],"write")) {
        if (argc!=6 || number(argv[3],UINT64_MAX,&txid) || !txid || number(argv[4],UINT32_MAX,&lba)) return usage();
    } else return usage();
    if (open_regular(&source,argv[2],1)) { result=PNST_IO; goto done; }
    result=pnst_open_strict(&c,&api,&source,!strcmp(argv[1],"recover") && argc==4 ? uuid:NULL,0);
    if (result) goto done;
    if (!strcmp(argv[1],"grow")) {
        if ((uint32_t)n<=c.sectors || !memcmp(uuid,c.uuid,16)) { result=PNST_INVALID; goto done; }
        result=provision(argv[3],(uint32_t)n,uuid,NULL,0,c.sectors,&c);
    } else if (!strcmp(argv[1],"recover")) { status(&c,PNST_OK); }
    else if (!strcmp(argv[1],"export")) {
        struct stage s;
        if (stage_begin(&s,argv[3])) { stage_end(&s); result=PNST_IO; goto done; }
        for (uint32_t at=0; !result && at<c.sectors;) {
            uint32_t count=c.sectors-at; if (count>4) count=4;
            result=pnst_read(&c,at,buffer,count);
            if (!result && write_at(&s.file,at*2048,buffer,count*2048)) result=PNST_IO;
            at+=count;
        }
        if (!result && stage_publish(&s,argv[3])) result=PNST_IO;
        stage_end(&s); if (!result) status(&c,result);
    } else {
        struct host_file payload={-1};
        if (open_regular(&payload,argv[5],0) || file_size(&payload,&size) || !size || size>8192 || size%2048 ||
            read_at(&payload,0,buffer,size)) result=PNST_INVALID;
        else result=pnst_write(&c,txid,(uint32_t)lba,buffer,size/2048);
        if (payload.fd>=0) close(payload.fd);
        if (result>=0) status(&c,result);
    }
done:
    if (result>=0) answer=0;
    else answer=report_error(argv[1],result);
    if (source.fd>=0) close(source.fd);
    return answer;
}

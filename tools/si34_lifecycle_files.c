/* Bounded two-file observer, linked only into a diagnostic ARM probe. */
#define pnr_physical_inventory unused_full_inventory
#include "../src/resident/physical_inventory.c"
#undef pnr_physical_inventory
int32_t pnr_physical_inventory(void)
{
    static const char *const names[2]={"A:\\phoenix\\syst\\settings\\current.zip","A:\\tmp\\TI-Nspire.tno"};
    struct report *r=REPORT;zero(r,32+2*sizeof(struct record));r->magic=0x33564e49;r->status=1;r->entries=2;
    for(uint32_t at=0;at<2;at++) {
        struct record *row=&r->rows[at];uint32_t len=length(names[at],PATH_MAX);
        for(uint32_t i=0;i<=len;i++)row->path[i]=names[at][i];
        int32_t fd=((int32_t(*)(uint32_t,const char*,uint32_t,uint32_t))0x10395630u)(0,row->path,0,0x100);
        if(fd<0) {row->state=3;row->attr=(uint32_t)fd;continue;}
        int32_t size=((int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u)(fd,0,2);
        if(size<0 || size>32768)return failure(10,size);
        row->bytes=(uint32_t)size;
        int32_t rc=((int32_t(*)(int32_t,int32_t,uint32_t))0x10395c58u)(fd,0,0);
        if(rc)return failure(11,rc);
        struct sha sha;start(&sha);uint8_t *copy=(uint8_t *)(0x11110000u+at*32768u);
        while(row->read_bytes<row->bytes) {
            uint32_t n=row->bytes-row->read_bytes;if(n>8192)n=8192;
            rc=((int32_t(*)(int32_t,void*,uint32_t))0x1039577cu)(fd,BUFFER,n);
            if(rc!=(int32_t)n)return failure(12,rc);
            update(&sha,BUFFER,n);
            for(uint32_t i=0;i<n;i++)copy[row->read_bytes+i]=BUFFER[i];
            row->read_bytes+=n;
        }
        rc=((int32_t(*)(int32_t,void*,uint32_t))0x1039577cu)(fd,BUFFER,1);
        if(rc)return failure(13,rc);
        rc=((int32_t(*)(int32_t))0x10396164u)(fd);
        if(rc)return failure(14,rc);
        finish(&sha,row->sha256);row->state=2;r->files++;r->total_bytes+=row->bytes;
    }
    r->status=2;return 0;
}

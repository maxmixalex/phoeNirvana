#include "pn_container_promote.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
struct state { int f[3],intent,renames,fail_rename,fail_after,reads,fail_read,collide; };
static int index_of(const char *s) {
    if(!strcmp(s,PNI_STAGE))return 0;
    if(!strcmp(s,PNI_TARGET))return 1;
    assert(!strcmp(s,PNI_BACKUP));return 2;
}
static int32_t intent(void *p) { return ((struct state *)p)->intent; }
static int32_t inspect(void *p,const char *s) {
    struct state *m=p;if(++m->reads==m->fail_read)return -1;return m->f[index_of(s)];
}
static int32_t rename_file(void *p,const char *a,const char *b) {
    struct state *m=p;int from=index_of(a),to=index_of(b);m->renames++;
    if(m->collide==m->renames)m->f[to]=3;
    if(!m->f[from]||m->f[to])return -1;
    if(m->fail_rename==m->renames&&!m->fail_after)return -1;
    m->f[to]=m->f[from];m->f[from]=0;
    return m->fail_rename==m->renames?-1:0;
}
static const struct pni_io io={intent,inspect,rename_file};
int main(void) {
    struct pni_report r;unsigned cases=0;
    for(int old=0;old<2;old++)for(int stage=-1;stage<=3;stage++)
    for(int target=-1;target<=3;target++)for(int backup=-1;backup<=3;backup++) {
        struct state m={{stage,target,backup},1,0,0,0,0,0,0};
        int acceptable=(stage==0||stage==1)&&target==1&&(old?backup==2:1);
        acceptable|=stage==1&&(old?((target==2&&backup==0)||(target==0&&backup==2)):target==0);
        int result=pni_promote(&io,&m,old,&r);
        assert((result==0)==!!acceptable);
        if(acceptable)assert(m.f[1]==1&&m.f[2]==(old?2:backup)&&r.new_target_verified);
        else assert(m.renames==0);
        cases++;
    }
    for(int step=1;step<=2;step++)for(int after=0;after<2;after++) {
        struct state m={{1,2,0},1,0,step,after,0,0,0};
        assert(pni_promote(&io,&m,1,&r)==PNI_RENAME);
        assert(m.f[1]==2||m.f[2]==2); /* Exact old file never disappears. */
        m.fail_rename=0;m.renames=0;
        assert(pni_promote(&io,&m,1,&r)==0&&m.f[1]==1&&m.f[2]==2);cases++;
    }
    for(int n=1;n<=11;n++) {
        struct state m={{1,2,0},1,0,0,0,0,n,0};
        int result=pni_promote(&io,&m,1,&r);
        assert(result!=0);assert(m.f[1]==2||m.f[2]==2);cases++;
    }
    for(int step=1;step<=2;step++) {
        struct state m={{1,2,0},1,0,0,0,0,0,step};
        assert(pni_promote(&io,&m,1,&r)==PNI_RENAME);
        assert(m.f[step==1?2:1]==3); /* Race target retained, never replaced. */
        assert(m.f[0]==1&&(m.f[1]==2||m.f[2]==2));cases++;
    }
    struct state bad={{1,2,0},0,0,0,0,0,0,0};
    assert(pni_promote(&io,&bad,1,&r)==PNI_INTENT&&bad.renames==0);cases++;
    assert(pni_promote(&io,&bad,2,&r)==PNI_ARGUMENT);cases++;
    printf("%u promotion states/failures PASS; fake ordinary API, no guest execution\n",cases);
    return 0;
}

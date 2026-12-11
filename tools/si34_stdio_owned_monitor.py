#!/usr/bin/env python3
"""Bounded new-file ARM component replay; no whole-system admission."""
import argparse, hashlib, json, os, pathlib, signal, sqlite3, stat, subprocess, sys, time
MIB=1024**2
def need(condition,message):
 if not condition:raise ValueError(message)

def group_members(pgid):
 out=[]
 for p in pathlib.Path('/proc').iterdir():
  if not p.name.isdigit():continue
  try:
   s=(p/'stat').read_text();v=s[s.rfind(')')+2:].split()
   if int(v[2])==pgid and int(v[3])==pgid:
    out.append(dict(pid=int(p.name),state=v[0],start=int(v[19]),rss=max(0,int(v[21]))*os.sysconf('SC_PAGE_SIZE')))
  except (FileNotFoundError,ProcessLookupError):pass
 return out

def peek_exit(proc):
 # WNOWAIT deliberately retains the direct child's PID, including after exit.
 # No poll()/wait() occurs until group signals are finished.
 need(proc.returncode is None,'leader was already reaped')
 return os.waitid(os.P_PID,proc.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT)

def owned_signal(proc,pgid,sig):
 need(pgid==proc.pid,'owned session identity')
 peek_exit(proc)  # ECHILD fails closed; an unreaped child PID cannot be reused.
 os.killpg(pgid,sig)

def cleanup(proc,pgid):
 errors=[]
 try:
  try:owned_signal(proc,pgid,signal.SIGTERM)
  except ProcessLookupError:pass
  except BaseException as e:errors.append(type(e).__name__+': '+str(e))
  until=time.monotonic()+2
  while time.monotonic()<until:
   if not [p for p in group_members(pgid) if p['state']!='Z']:break
   time.sleep(.05)
 except BaseException as e:errors.append(type(e).__name__+': '+str(e))
 finally:
  try:
   try:owned_signal(proc,pgid,signal.SIGKILL)
   except ProcessLookupError:pass
   except BaseException as e:errors.append(type(e).__name__+': '+str(e))
  finally:
   wait_deadline=time.monotonic()+3
   try:proc.wait(timeout=3)  # First reap attempt, after the last group signal.
   except BaseException as e:
    errors.append(type(e).__name__+': '+str(e))
    # A one-shot alarm/interrupt must not bypass a final reap attempt.
    try:proc.wait(timeout=max(.01,wait_deadline-time.monotonic()))
    except BaseException as final:errors.append(type(final).__name__+': '+str(final))
 try:remains=[p for p in group_members(pgid) if p['state']!='Z']
 except BaseException as e:remains=['unreadable'];errors.append(str(e))
 return dict(errors=errors,remaining=remains,leader_reaped=proc.returncode is not None,
             signal_ownership='direct child retained by waitid WNOWAIT until final wait')

def ownrss():
 v=pathlib.Path('/proc/self/statm').read_text().split();return int(v[1])*os.sysconf('SC_PAGE_SIZE')

def pin(path):
 p=pathlib.Path(path).absolute()
 for q in (p,*p.parents):need(not q.is_symlink(),'symlink input '+str(q))
 before=p.stat();need(stat.S_ISREG(before.st_mode),'nonregular input')
 with p.open('rb')as f:digest=hashlib.file_digest(f,'sha256').hexdigest()
 after=p.stat();fields=('st_dev','st_ino','st_size','st_mode','st_nlink','st_mtime_ns','st_ctime_ns')
 need(all(getattr(before,k)==getattr(after,k)for k in fields),'input changed while hashing')
 return dict(path=str(p),bytes=before.st_size,sha256=digest,stat={k:getattr(before,k)for k in fields})

def matches(actual,expected):
 need(all(actual[k]==expected[k]for k in ('path','bytes','sha256')),'pin differs: '+expected['path'])

def publish(path,obj):
 p=pathlib.Path(path);data=(json.dumps(obj,indent=2,ensure_ascii=False)+'\n').encode()
 with p.open('xb')as f:f.write(data);f.flush();os.fsync(f.fileno())
 fd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY)
 try:os.fsync(fd)
 finally:os.close(fd)

def output_bytes(directory):
 total=0
 for p in pathlib.Path(directory).rglob('*'):
  try:s=p.lstat()
  except FileNotFoundError:continue # A sampled live SQLite journal may have just disappeared.
  need(not stat.S_ISLNK(s.st_mode),'symlink output rejected')
  if stat.S_ISREG(s.st_mode):total+=s.st_size
  else:need(stat.S_ISDIR(s.st_mode),'nonregular output rejected')
 return total

def free_bytes(directory):
 s=os.statvfs(directory);return s.f_bavail*s.f_frsize

class CreationSignals:
 """Delay owned Python signal exceptions only until the child is registered.

 No signal mask or preexec_fn is used: the exec'ed worker inherits the original
 mask. A signal in Popen's return/assignment window becomes a pending request;
 the caller first records its Popen object/owned session, then raises and reaps.
 """
 SIGNALS=(signal.SIGINT,signal.SIGTERM,signal.SIGALRM,signal.SIGUSR1)
 def __init__(self):self.defer=False;self.pending=[];self.old={};self.delivered=[]
 def handle(self,signum,frame):
  self.delivered.append(signum)
  if self.defer:self.pending.append(signum);return
  raise InterruptedError('owned monitor signal '+str(signum))
 def install(self):
  try:
   for sig in self.SIGNALS:
    self.old[sig]=signal.getsignal(sig);signal.signal(sig,self.handle)
  except BaseException:self.restore();raise
 def registered(self):
  self.defer=False
  if self.pending:raise InterruptedError('deferred creation signal '+str(self.pending))
 def restore(self):
  for sig,handler in self.old.items():signal.signal(sig,handler)
  self.old={}

def run_owned(command,cwd,monitor_dir,env,*,wall=900,overall_deadline=None,
              rss_limit=768*MIB,output_limit=128*MIB,free_floor=1050*MIB,
              cleanup_deadline=None):
 """Own one new session, retain its leader until every group signal finishes."""
 attempt=pathlib.Path(monitor_dir);attempt.mkdir(mode=0o700,exist_ok=False)
 need(signal.getsignal(signal.SIGCHLD)==signal.SIG_DFL,'SIGCHLD handler must retain child')
 process=None;start=time.monotonic();peak=ownrss();minimum=free_bytes(cwd)
 maximum_output=0;error=None;observed_exit=None;clean=None
 signals=CreationSignals()
 try:
  signals.install()
  with (attempt/'stdout').open('xb')as out,(attempt/'stderr').open('xb')as err:
   signals.defer=True
   process=subprocess.Popen(command,cwd=cwd,env=env,stdin=subprocess.DEVNULL,
       stdout=out,stderr=err,start_new_session=True,close_fds=True)
   signals.registered()
   publish(attempt/'PROCESS.json',dict(pid=process.pid,pgid=process.pid,argv=command,
       cwd=str(cwd),environment=env,source_session_owned=True))
   while True:
    observed=peek_exit(process)
    elapsed=time.monotonic()-start
    minimum=min(minimum,free_bytes(cwd));need(minimum>=free_floor,'free space floor')
    rss=ownrss()+sum(x['rss']for x in group_members(process.pid));peak=max(peak,rss)
    need(rss<=rss_limit,'RSS limit')
    n=output_bytes(cwd);maximum_output=max(maximum_output,n);need(n<=output_limit,'output limit')
    need(elapsed<wall,'child wall limit')
    if overall_deadline is not None:need(time.monotonic()<overall_deadline,'overall wall limit')
    if observed is not None:
     observed_exit=observed.si_status if observed.si_code==os.CLD_EXITED else -observed.si_status
     need(observed_exit==0,'child nonzero exit '+str(observed_exit));break
    time.sleep(.1)
 except BaseException as e:error=type(e).__name__+': '+str(e)
 finally:
  signals.defer=False
  try:
   if cleanup_deadline is not None:
    try:cleanup_deadline.cleanup_window()
    except BaseException as e:
     if error is None:error=type(e).__name__+': '+str(e)
   if process is not None:clean=cleanup(process,process.pid)
  finally:signals.restore()
  if cleanup_deadline is not None:cleanup_deadline.check(post=True)
  result=dict(schema='phoe-owned-component-process/1',returncode=process.returncode if process else None,
   observed_exit=observed_exit,error=error,elapsed_seconds=time.monotonic()-start,
   sampled_peak_RSS_bytes=peak,minimum_free_bytes=minimum,maximum_observed_output_bytes=maximum_output,
   cleanup=clean,passed=error is None and clean is not None and not clean['errors'] and
    not clean['remaining'] and clean['leader_reaped'] and process.returncode==0)
  result['creation_signals']=dict(delivered=signals.delivered,pending=signals.pending,
      child_registered=process is not None,mask_changed=False,preexec_fn=False)
  publish(attempt/'PROCESS-RESULT.json',result)
  if cleanup_deadline is not None:cleanup_deadline.check(post=True)
 return result

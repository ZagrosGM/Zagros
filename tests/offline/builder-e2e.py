"""Isolated frozen-panel/official-worker protocol fixture, not an Android build.
Run through builder-e2e.sh; it requires an already extracted official worker
source tree, a Redis server, and Python with the worker dependencies installed.
"""
import os,subprocess,time,urllib.request,json,sqlite3,sys,socket
from pathlib import Path
D=Path(sys.argv[1]); panel=sys.argv[2]; worker=Path(sys.argv[3]); redis=Path(sys.argv[4]); py=sys.executable
ROOT=Path(__file__).resolve().parents[2]; data=Path('/var/lib/zagros')
# Bind ephemeral ports concurrently so two test services never share a port.
a,b=socket.socket(),socket.socket()
a.bind(('127.0.0.1',0));b.bind(('127.0.0.1',0));port=a.getsockname()[1];rp=b.getsockname()[1];a.close();b.close()
repo=D/'repos/app'; sdk=D/'repos/sdk'
(repo/'tool').mkdir(parents=True);sdk.mkdir(parents=True)
(repo/'tool/white_label_build.py').write_text("""import argparse
from pathlib import Path
p=argparse.ArgumentParser()
for name in ('config','platform','arch','artifact','out','signing-seed-file'): p.add_argument('--'+name)
a=p.parse_args()
Path(a.out).mkdir(parents=True,exist_ok=True)
(Path(a.out)/'fixture.apk').write_bytes(b'ZAGROS_TEST_FIXTURE_NOT_A_REAL_APK\\n')
""")
(sdk/'README').write_text('isolated test SDK')
for fixture in (repo,sdk):
 subprocess.run(['git','-C',str(fixture),'init','-q'],check=True)
 subprocess.run(['git','-C',str(fixture),'add','.'],check=True)
 subprocess.run(['git','-C',str(fixture),'-c','user.name=Test','-c','user.email=test@example.invalid','commit','-qm','fixture'],check=True)
(D/'run').mkdir()
conf=D/'run/.env';conf.write_text(f'''ZAGROS_DATABASE_URL=sqlite:////var/lib/zagros/platform.db
SQLALCHEMY_DATABASE_URL=sqlite:////var/lib/zagros/legacy.db
ZAGROS_SECRET_KEY=builder-e2e-secret-only-abcdefghijklmnopqrstuvwxyz
UVICORN_HOST=127.0.0.1
UVICORN_PORT={port}
TLS_MODE=off
ZAGROS_REDIS_URL=redis://127.0.0.1:{rp}/0
ZAGROS_BUILD_SOURCE_ALLOWLIST={repo.as_uri()}
ZAGROS_BUILD_SDK_ALLOWLIST={sdk.as_uri()}
''');conf.chmod(0o600)
env={**os.environ,'ZAGROS_ENV_FILE':str(conf),'ZAGROS_MIGRATION_LOCK':'/var/lib/zagros/.migration.lock','LC_ALL':'C.UTF-8','NO_PROXY':'127.0.0.1,localhost','HOME':str(D/'run')}
rlog=(D/'run/redis.log').open('w');plog=(D/'run/panel.log').open('w');redis_p=panel_p=None
try:
 redis_p=subprocess.Popen([str(redis),'--save','','--appendonly','no','--bind','127.0.0.1','--protected-mode','yes','--port',str(rp)],stdout=rlog,stderr=subprocess.STDOUT,cwd=data)
 if redis_p.poll() is not None: raise RuntimeError('Test Redis exited during startup')
 mig=subprocess.run([panel,'--native-migrate'],cwd=data,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=90)
 if mig.returncode:print('MIGRATION FAILED:',mig.stdout[-5000:]);raise SystemExit(1)
 print('Frozen binary migration passed',flush=True)
 panel_p=subprocess.Popen([panel],cwd=data,env=env,stdout=plog,stderr=subprocess.STDOUT)
 url=f'http://127.0.0.1:{port}'
 token=data/'build-worker/register-token'
 for i in range(180):
  if panel_p.poll() is not None: raise RuntimeError('Panel exited during startup')
  try:
   with urllib.request.urlopen(url+'/dashboard/',timeout=1) as r:ready=r.status==200
  except Exception:ready=False
  if ready and token.exists() and token.stat().st_size:break
  time.sleep(.5)
 else:raise RuntimeError('Panel/worker bootstrap did not become ready')
 print('Frozen panel HTTP and worker register-token ready',flush=True)
 worker_env={**env,'PYTHONPATH':str(worker),'ZAGROS_GUARD_DISABLE':'1','ZAGROS_BUILD_WORKSPACE':str(D/'run/workspace')}; worker_token=data/'build-worker/worker.token'
 reg=token.read_text().strip()
 enroll=subprocess.run([py,'-m','zagros_builder.cli','enroll','--panel-url',url,'--worker-id','local-pool-01','--register-token',reg,'--token-file',str(worker_token)],cwd=worker,env=worker_env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=45)
 print('Official worker enrollment exit:',enroll.returncode,flush=True)
 if enroll.returncode: print(enroll.stdout[-3000:]);raise SystemExit(1)
 assert worker_token.stat().st_size and worker_token.stat().st_mode&0o777==0o600
 print('Official worker enrolled; token mode 0600',flush=True)
 import sys
 sys.path.insert(0,str(ROOT))
 from app.builder.queue import BuildQueue
 from rq.job import Job
 queue=BuildQueue(f'redis://127.0.0.1:{rp}/0')
 jobid=queue.enqueue(queue_name='builder:linux',payload={'build_public_id':'no-such-build','platform':'android','arch':'arm64-v8a','job_token':'fake-test-token'})
 listen=subprocess.run([py,'-m','zagros_builder.cli','listen','--panel-url',url,'--worker-id','local-pool-01','--token-file',str(worker_token),'--redis-url',f'redis://127.0.0.1:{rp}/0','--labels','linux','--burst'],cwd=worker,env=worker_env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=45)
 print('Official worker Redis burst exit:',listen.returncode,flush=True)
 if listen.returncode:print(listen.stdout[-3000:]);raise SystemExit(1)
 result=Job.fetch(jobid,connection=queue._connection()).return_value()
 print('Queued job result:',result,flush=True)
 assert result and result.get('failure_code')=='worker_error' and 'claim rejected' in result.get('error','')
 print('Official worker consumed queued job and panel rejected nonexistent build',flush=True)
 import sys
 sys.path.insert(0,str(worker))
 from zagros_builder.panel import PanelClient
 pc=PanelClient(url,worker_id='local-pool-01',worker_token=worker_token.read_text().strip());pc.heartbeat();pc.close()
 print('Official worker authenticated heartbeat accepted',flush=True)
 # Exercise the genuine authenticated panel build path, with local Git fixture
 # repos and a tiny dummy artifact rather than the Android toolchain.
 admin=subprocess.run([panel,'hostctl','admin-create','--username','e2e_admin','--password','e2e-password-not-production','--sudo'],cwd=data,env=env,capture_output=True,text=True,timeout=45)
 if admin.returncode:raise RuntimeError('Could not create test admin: '+admin.stdout[-1500:])
 import httpx
 client=httpx.Client(base_url=url,timeout=30,trust_env=False)
 r=client.post('/api/admin/token',data={'username':'e2e_admin','password':'e2e-password-not-production'})
 if r.status_code!=200:raise RuntimeError('Admin login failed: '+str(r.status_code)+' '+r.text[:1000])
 client.headers['Authorization']='Bearer '+r.json()['access_token']
 r=client.post('/api/zagros/applications',json={'name':'fixture-app','api_base_url':url})
 if r.status_code not in (200,201):raise RuntimeError('Application creation failed: '+str(r.status_code)+' '+r.text[:1000])
 application=r.json()['application_id']; print('Authenticated panel application created',flush=True)
 revision=subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip()
 sdkrev=subprocess.check_output(['git','-C',str(sdk),'rev-parse','HEAD'],text=True).strip()
 body={'version':'1.0.0','source_repo':repo.as_uri(),'source_revision':revision,'sdk_source_repo':sdk.as_uri(),'sdk_source_revision':sdkrev,'build_config':{'display_name':'Fixture'},'targets':[{'platform':'android','arch':'arm64-v8a','artifact':'apk'}]}
 r=client.post('/api/zagros/applications/'+application+'/builds',json=body)
 if r.status_code!=201:raise RuntimeError('Build creation failed: '+str(r.status_code)+' '+r.text[:1500])
 buildid=r.json()['public_id'];print('Panel created and dispatched fixture build',flush=True)
 buildrun=subprocess.run([py,'-m','zagros_builder.cli','listen','--panel-url',url,'--worker-id','local-pool-01','--token-file',str(worker_token),'--redis-url',f'redis://127.0.0.1:{rp}/0','--labels','linux','--burst'],cwd=worker,env=worker_env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=90)
 if buildrun.returncode:print(buildrun.stdout[-3000:]);raise RuntimeError('Worker fixture run failed')
 r=client.get('/api/zagros/builds/'+buildid)
 if r.status_code!=200:raise RuntimeError('Cannot retrieve fixture build: '+str(r.status_code)+' '+r.text[:1000])
 build=r.json();print('Fixture build status:',build['status'],'target status:',build['targets'][0]['status'],flush=True)
 if build['status']!='success': print('Fixture failure details:',build['targets'][0].get('failure_message'),flush=True);print('Worker tail:',buildrun.stdout[-2000:]);raise RuntimeError('Fixture build not successful')
 artifact=build['artifacts'][0]; print('Fixture artifact:',artifact['filename'],'bytes:',artifact['size_bytes'],flush=True)
 download=client.get('/api/zagros/builds/'+buildid+'/artifacts/android/arm64-v8a/'+artifact['filename']);assert download.status_code==200 and download.content==b'ZAGROS_TEST_FIXTURE_NOT_A_REAL_APK\n'
 print('Authenticated artifact download matched placeholder bytes (not a real APK)',flush=True);client.close()
 with sqlite3.connect(data/'platform.db') as db:
  row=db.execute("select worker_id, status from build_workers where worker_id='local-pool-01'").fetchone();print('Panel worker DB record:',row,flush=True);assert row
finally:
 for proc in [panel_p,redis_p]:
  if proc and proc.poll() is None:
   proc.terminate()
   try:proc.wait(timeout=12)
   except subprocess.TimeoutExpired:proc.kill();proc.wait()
 rlog.close();plog.close()
 if panel_p and panel_p.returncode not in (0,-15):print('Panel log tail:', '\n'.join((D/'run/panel.log').read_text(errors='replace').splitlines()[-20:]))

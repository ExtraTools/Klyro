#!/usr/bin/python3 -I
"""Fixed operations for a standard Klyro Full systemd installation."""
import http.client
import sqlite3
import sys
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

CHANNEL = "https://raw.githubusercontent.com/ExtraTools/Klyro/beta/ops/"
APP = Path('/opt/klyro/klyro-server')
SAVE = Path('/var/backups')
MAIN = 'klyro.service'
TIMER = 'klyro-backup.timer'
BACKUP = 'klyro-backup.service'
LIMIT = 48 * 1024**2
DB = Path('/var/lib/private/klyro/klyro-server.db')
CAP = 8192
FLAGS = ('live','push','fcm','mail','turn')

def check(ok, text):
    if not ok:
        raise RuntimeError(text)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def version(name):
    check(type(name) is str and re.fullmatch(r'[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(-beta)?',name),
          'Некорректный номер версии')
    return (*map(int,name.split('-')[0].split('.')), int('-' not in name))

class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args):
        return None

def fetch(url, limit):
    opener = urllib.request.build_opener(Direct(),urllib.request.ProxyHandler({}))
    with opener.open(url,timeout=22) as r:
        check(r.status==200 and r.geturl()==url, 'Неожиданный ответ')
        data = r.read(limit+1)
        check(0 < len(data) <= limit, 'Неверный размер ответа')
        return data

def system(*args):
    subprocess.run(['/usr/bin/systemctl',*args],check=True)

def active(unit):
    return subprocess.run(['/usr/bin/systemctl','is-active','--quiet',unit]).returncode==0

def health():
    conn=http.client.HTTPConnection('127.0.0.1',8787,timeout=3)
    try:
        conn.request('GET','/health')
        resp=conn.getresponse()
        check(resp.status==200,'HTTP')
        value=json.loads(resp.read(CAP))
    finally:
        conn.close()
    check(value.get('ok') is True and value.get('protocol')==1,'health')
    version(value['release'])
    return value

def wait_ready(expected, old):
    for _ in range(25):
        try:
            now=health()
            if now['release']==expected and all(old.get(f) is not True or now.get(f) is True for f in FLAGS):
                return
        except (OSError,ValueError,RuntimeError,KeyError,http.client.HTTPException):
            pass
        time.sleep(1)
    raise RuntimeError('Проверка запуска не прошла')

def snapshot(keep):
    system('start',BACKUP)
    # Copy only the local service's regular snapshot, without following app symlinks.
    with contextlib.ExitStack() as stack:
        parent=None
        for path in ('/var/lib/private/klyro','snapshots'):
            parent=os.open(path,os.O_NOFOLLOW|os.O_DIRECTORY|os.O_RDONLY,dir_fd=parent)
            stack.callback(os.close,parent)
        with os.fdopen(os.open('latest.sqlite',os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK,dir_fd=parent),'rb') as src:
            st=os.fstat(src.fileno())
            check(stat.S_ISREG(st.st_mode) and st.st_size>0 and st.st_nlink==1,'Нет копии')
            check(shutil.disk_usage(keep).free>st.st_size+268435456,'Недостаточно места')
            with (keep/'latest.sqlite').open('xb') as dst:
                shutil.copyfileobj(src,dst)
                dst.flush()
                os.fsync(dst.fileno())
                check(dst.tell()==st.st_size,'Неполная копия')

def apply(data, info, old):
    for unit in (MAIN,TIMER):
        check(active(unit),'Служба остановлена')
    check(not active(BACKUP),'Выполняется резервное копирование')
    check(APP.is_file() and not APP.is_symlink() and APP.stat().st_uid==0,'Проверьте установку')
    check(digest(APP.read_bytes())==info['from_sha256'],'Исходный файл изменился')
    check(SAVE.is_dir() and not SAVE.is_symlink(),'Нет каталога резервных копий')
    db=Path('/var/lib/private/klyro/klyro-server.db')
    check(not db.is_symlink() and db.is_file(),'База не найдена')
    reserve=db.stat().st_size*2+len(data)+APP.stat().st_size+268435456
    check(all(shutil.disk_usage(d).free > reserve for d in (SAVE,db.parent,APP.parent)),'Недостаточно места')
    with tempfile.TemporaryDirectory(dir=APP.parent,prefix='.link-') as tmp:
        stage=Path(tmp)/'next'
        before=Path(tmp)/'previous'
        with stage.open('xb') as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        stage.chmod(0o755)
        os.link(APP,before)
        keep=Path(tempfile.mkdtemp(dir=SAVE,prefix='klyro-link-'+old['release']+'-'))
        shutil.copy2(APP,keep/'klyro-server')
        try:
            system('stop',TIMER)
            check(not active(BACKUP),'Снимок уже выполняется')
            try:
                system('stop',MAIN)
                snapshot(keep)
                print('backup=ok',flush=True)
                os.replace(stage,APP)
                system('start',MAIN)
                wait_ready(info['to'],old)
            except BaseException:
                try:
                    if not stage.exists():
                        system('stop',MAIN)
                        os.replace(before,APP)
                finally:
                    system('start',MAIN)
                wait_ready(old['release'],old)
                raise
        finally:
            system('start',TIMER)
    print('update=ok')

def unit_value(name):
    return subprocess.check_output(['/usr/bin/systemctl','show',MAIN,'-p',name,'--value'],text=True).strip()

def update():
    old=health()
    info=json.loads(fetch(CHANNEL+'channel.json',CAP))
    target=version(info['to'])
    current=version(old['release'])
    check(re.fullmatch('[a-f0-9]{64}',info['sha256']),'digest')
    if target==current:
        check(digest(APP.read_bytes())==info['sha256'],'different build')
        print('update=current')
        return
    check(target>current and info['to'].endswith('-beta'),'version')
    check(info.get('from_sha256')==digest(APP.read_bytes()),'source')
    check(unit_value('DynamicUser')=='yes' and unit_value('User')=='klyro'
          and unit_value('NoNewPrivileges')=='yes','service isolation')
    data=fetch(CHANNEL+info['sha256']+'.bin',LIMIT)
    check(digest(data)==info['sha256'] and data[:6]==b'\x7fELF\x02\x01'
          and data[18:20]==b'\x3e\x00','binary')
    apply(data,info,old)

def summary():
    # Keep raw events, user names and free text off GitHub.
    check(DB.is_file() and not DB.is_symlink(),'db')
    since=int(time.time()*1000)-86400000
    with contextlib.closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True,timeout=2)) as db:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('PRAGMA query_only=ON')
        counts=dict(db.execute("""SELECT source, SUM(repeats) FROM app_events
            WHERE code BETWEEN 400 AND 605 AND at>=? AND source IN ('server','client')
            GROUP BY source""",(since,)))
        for key in ('server','client'):
            print(key+'_errors='+str(int(counts.get(key,0))))

def status():
    for key,unit in [('edge','klyro-edge.service'),('relay','klyro-relay.service'),('timer',TIMER)]:
        print(key+'='+('ok' if active(unit) else 'inactive'))
    try:
        summary()
    except Exception:
        print('reports=unavailable')
    print('release='+health()['release'])
    print('health=ok')

def perform(task):
    if task=='status':
        status()
        return
    if task not in ('backup','restart','update'):
        raise ValueError('action')
    with contextlib.ExitStack() as stack:
        for name in ('klyro-edge-install.lock','klyro-install.lock'):
            lock=stack.enter_context((Path('/run')/name).open('ab'))
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if task=='backup':
            system('start',BACKUP)
            print('backup=ok')
        elif task=='restart':
            system('restart',MAIN)
            for _ in range(25):
                try:
                    health()
                    print('restart=ok')
                    return
                except Exception:
                    time.sleep(1)
            raise RuntimeError('restart')
        else:
            update()

if __name__=='__main__':
    os.umask(0o077)
    if os.geteuid()!=0 or len(sys.argv)!=2 or sys.argv[1] not in ('status','backup','restart','update'):
        sys.exit(2)
    os.chdir('/')
    os.environ.clear()
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LANG='C')
    try:
        perform(sys.argv[1])
    except Exception as exc:
        task=sys.argv[1]
        subprocess.run(['/usr/bin/logger','-t','klyro-ops',task+' '+type(exc).__name__])
        print(('health' if task=='status' else task)+'=failed')
        sys.exit(1)

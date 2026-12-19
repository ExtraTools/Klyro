#!/usr/bin/python3 -I
"""Metadata-only disk audit. No caller-supplied paths or filenames in reports."""
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import time

BASE = Path('/opt/klyro-ops')
GATE = BASE / 'gate'
APP = BASE / 'audit.py'
RULE = Path('/etc/sudoers.d/klyro-ops-audit')
ORIGINAL = b'''#!/bin/sh
case "${SSH_ORIGINAL_COMMAND-}" in
    status|backup|restart|update) exec /usr/bin/sudo -n -- /opt/klyro-ops/control.py "$SSH_ORIGINAL_COMMAND" ;;
    *) exit 2 ;;
esac
'''
EXTENDED = ORIGINAL.replace(b'    *)', b'    audit) exec /usr/bin/sudo -n -- /opt/klyro-ops/audit.py ;;\n    *)')
POLICY = b'klyro-ops ALL=(root) NOPASSWD: /opt/klyro-ops/audit.py ""\n'
MIB = 1024**2

def bucket(name):
    if re.fullmatch(r'Klyro-Update(?:-[0-9.]+)?\.tar\.gz',name,re.I):
        return 'updates'
    if re.fullmatch(r'klyro-(?:[0-9]{2,5}|update)\.[a-zA-Z0-9]{6,12}',name) or name=='Klyro-Update':
        return 'unpacked'
    if name=='.cache':
        return 'cache'
    if name.lower().endswith('.apk'):
        return 'apk'
    if name.lower().endswith(('.zip','.tgz','.tar','.tar.gz','.gz','.xz','.7z','.bz2','.zst')):
        return 'other_archives'
    return 'other'

def scan():
    os.nice(15)
    disk = shutil.disk_usage('/')
    usage = os.statvfs('/')
    report = dict(total_mib=disk.total//MIB, used_mib=disk.used//MIB,
                  available_mib=disk.free//MIB, inodes_available=usage.f_favail,
                  inodes=usage.f_files, partial=False, areas_mib={}, root={})
    # One GNU du pass. Never follow symlinks, never cross onto another device.
    proc = sp.run(['/usr/bin/du','-x','-B1','--max-depth=4','--null',
                   '--exclude=/proc','--exclude=/dev','--exclude=/sys',
                   '--exclude=/run','--exclude=/root','/'],capture_output=True,timeout=100)
    areas = {'/var':'var','/var/log':'logs','/var/log/journal':'journal','/var/cache':'cache',
             '/var/cache/apt':'apt','/var/lib':'var_lib','/var/lib/docker':'docker',
             '/var/backups':'backups','/var/lib/private/klyro':'klyro_data',
             '/home':'home','/usr':'usr','/opt':'opt','/opt/klyro':'klyro_app',
             '/tmp':'tmp','/var/tmp':'var_tmp','/srv':'srv','/boot':'boot'}
    report['partial'] = proc.returncode != 0
    for row in proc.stdout.split(b'\0'):
        size,_,path=row.partition(b'\t')
        key=areas.get(os.fsdecode(path))
        if key:
            report['areas_mib'][key]=int(size)//MIB
    proc=sp.run(['/usr/bin/du','-x','-B1','--all','--max-depth=1','--null','/root'],
                capture_output=True,timeout=60)
    report['partial'] |= proc.returncode != 0
    cutoff=time.time()-7*86400
    for row in proc.stdout.split(b'\0'):
        size,_,path=row.partition(b'\t')
        if not path:
            continue
        if path==b'/root':
            report['areas_mib']['root']=int(size)//MIB
            continue
        if os.path.dirname(path)!=b'/root':
            continue
        key=bucket(os.fsdecode(os.path.basename(path)))
        group=report['root'].setdefault(key,dict(count=0,bytes=0,older_7d_bytes=0,largest_bytes=0))
        group['count']+=1
        group['bytes']+=int(size)
        group['largest_bytes']=max(group['largest_bytes'],int(size))
        try:
            st=os.lstat(path)
            if st.st_mtime<cutoff and stat.S_ISREG(st.st_mode) and st.st_nlink==1:
                group['older_7d_bytes']+=int(size)
        except OSError:
            report['partial']=True
    return report

def trust(path, directory=False):
    st=path.lstat()
    kind=stat.S_ISDIR if directory else stat.S_ISREG
    if not kind(st.st_mode) or st.st_uid!=0 or st.st_mode & 0o022:
        raise SystemExit('Проверьте владельца и права конфигурации Klyro.')

def write(path,data,mode):
    with tempfile.NamedTemporaryFile(dir=path.parent,prefix='.audit.',delete=False) as tmp:
        tmp.write(data)
    try:
        os.chmod(tmp.name,mode)
        if path==RULE:
            sp.run(['/usr/sbin/visudo','-cqf',tmp.name],check=True)
        os.replace(tmp.name,path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)

def setup(enable):
    for p in (BASE.parent,BASE,RULE.parent):
        trust(p,True)
    trust(GATE)
    os.chdir("/")
    gate=GATE.read_bytes()
    src=Path(__file__).read_bytes()
    if gate not in (ORIGINAL,EXTENDED):
        raise SystemExit('Неизвестная версия gate. Установка отменена.')
    prev={}
    for path,data in ((APP,src),(RULE,POLICY)):
        if os.path.lexists(path):
            trust(path)
            if path.read_bytes()!=data:
                raise SystemExit('Файлы отличаются. Изменения отменены.')
            prev[path]=True
    if not enable:
        if gate==EXTENDED:
            write(GATE,ORIGINAL,0o755)
        for path in (RULE,APP):
            path.unlink(missing_ok=True)
        print('Аудит отключён.')
        return
    try:
        write(APP,src,0o755)
        write(RULE,POLICY,0o440)
        sp.run(['/usr/sbin/visudo','-cq'],check=True)
        write(GATE,EXTENDED,0o755)
        res=sp.run(['/usr/bin/sudo','-u','klyro-ops','/usr/bin/env','SSH_ORIGINAL_COMMAND=audit',str(GATE)],
                   stdout=sp.PIPE,timeout=190,check=True)
        stats=json.loads(res.stdout)
        print('Аудит подключён. Свободно',stats['available_mib'],'МиБ. /root занимает',
              stats['areas_mib'].get('root','?'),'МиБ.')
    except BaseException:
        write(GATE,gate,0o755)
        for path in (RULE,APP):
            if path not in prev:
                path.unlink(missing_ok=True)
        raise

if __name__=='__main__':
    os.umask(0o077)
    if os.geteuid()!=0:
        sys.exit('Запустите от root.')
    os.environ.clear()
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin',LANG='C')
    if sys.argv[1:] in (['--enable'],['--disable']):
        with open('/run/klyro-ops-setup.lock','ab') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            setup(sys.argv[1]=='--enable')
    elif len(sys.argv)==1:
        with open('/run/klyro-audit.lock','ab') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            print(json.dumps(scan(),separators=(',',':')))
    else:
        sys.exit(2)

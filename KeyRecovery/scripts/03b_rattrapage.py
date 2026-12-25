"""Etape 3b - ajoute les chaines du PID 5316 (oublie en premiere passe) a la liste des candidates."""
import gzip,sys,importlib.util as u,datetime
s=u.spec_from_file_location('c','D:/BlackLedger/Analysis/Memory/KeyRecovery/scripts/03_chaines.py');c=u.module_from_spec(s);s.loader.exec_module(c)
al=set(gzip.open(c.B+'candidates.txt.gz').read().split(b'\n'));n=len(al);p,t,x=c.one('5316');al|=x
gzip.open(c.B+'candidates.txt.gz','wb',compresslevel=3).write(b'\n'.join(sorted(al)))
print(datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),f'PID 5316 {t/1e6:.0f} Mo lus {len(x)} chaines ; TOTAL {n} -> {len(al)}')

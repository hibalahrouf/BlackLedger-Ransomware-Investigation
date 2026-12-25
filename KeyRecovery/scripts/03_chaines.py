"""Etape 3 - releve toutes les chaines imprimables (ASCII et UTF-16LE, 8 a 64 caracteres) des segments extraits.
Aucune valeur attendue n'est fournie au script."""
import re,glob,os,sys,gzip,datetime
from multiprocessing import Pool
B='D:/BlackLedger/Analysis/Memory/KeyRecovery/'
A=re.compile(rb'(?<![\x20-\x7e])[\x20-\x7e]{8,64}(?![\x20-\x7e])')
U=re.compile(rb'(?<![\x20-\x7e]\x00)(?:[\x20-\x7e]\x00){8,64}(?![\x20-\x7e]\x00)')
def one(pid):
    s=set();tot=0
    for f in glob.glob(B+f'dumps/{pid}/*.dmp'):
        b=open(f,'rb').read();tot+=len(b)
        s.update(A.findall(b));s.update(x[::2] for x in U.findall(b))
    return pid,tot,s
if __name__=='__main__':
    print('DEBUT_UTC',datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'))
    pids=open(B+'logs/pids.txt').read().split();al=set()
    with Pool(10) as p:
        for pid,t,s in p.imap(one,pids):
            al|=s;print(f'PID {pid:5} {t/1e6:7.0f} Mo lus {len(s):8} chaines distinctes')
    with gzip.open(B+'candidates.txt.gz','wb',compresslevel=3) as g:g.write(b'\n'.join(sorted(al)))
    print('TOTAL chaines distinctes',len(al));print('FIN_UTC',datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'))

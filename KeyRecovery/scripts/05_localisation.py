"""Etape 6a - localise dans chaque processus la chaine validee a l'etape 4 (lue dans resultat_cle.json)."""
import json,glob,re,datetime,csv
from concurrent.futures import ThreadPoolExecutor
B='D:/BlackLedger/Analysis/Memory/KeyRecovery/'
s=json.load(open(B+'resultat_cle.json',encoding='utf-8'))[0]['chaine'].encode()
now=lambda:datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
print('DEBUT_UTC',now());pids=open(B+'logs/pids.txt').read().split()
def prot(pid):
    d={}
    for l in open(B+f'logs/vad_{pid}.txt',encoding='utf-8',errors='replace'):
        c=l.rstrip('\n').split('\t')
        if len(c)>10:d[c[3]]=(c[5].strip(),c[6],c[10])
    return d
def one(pid):
    o=[];P=prot(pid)
    for f in glob.glob(B+f'dumps/{pid}/*.dmp'):
        st=re.search(r'vad\.(0x[0-9a-f]+)-',f)[1];b=open(f,'rb').read()
        for m in re.finditer(re.escape(s),b):o.append((pid,hex(int(st,16)+m.start()),st,*P.get(st,('?','?','?'))))
    return o
R=[x for r in ThreadPoolExecutor(8).map(one,pids) for x in r]
print('PID    Adresse virtuelle   Segment (debut)     Type  Protection       Fichier')
for r in R:print(f'{r[0]:6} {r[1]:19} {r[2]:19} {r[3]:5} {r[4]:16} {r[5]}')
print(len(R),'occurrences dans',len({r[0] for r in R}),'processus sur',len(pids))
csv.writer(open(B+'localisation.csv','w',newline='')).writerows([('PID','AdresseVirtuelle','DebutSegment','Type','Protection','Fichier'),*R]);print('FIN_UTC',now())

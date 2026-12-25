"""Controle - nombre d'occurrences de la chaine validee dans les images memoire completes, avant et apres incident."""
import json,mmap,datetime,os
from concurrent.futures import ProcessPoolExecutor
R='D:/BlackLedger/';F=['Validation/Memory/clean-splunkcomfig-victime-2510c2ba.vmem','Evidence/Memory/clean-splunkcomfig-victime-2510c2ba.vmem','Analysis/Memory/WS07_RAM_01.mem']
def one(a):
    f,s,x,y=a
    with open(R+f,'rb') as h:
        h.seek(x);b=h.read(y-x+len(s)-1)
    n=0;i=b.find(s)
    while i>=0:n+=1;i=b.find(s,i+1)
    return f,n
if __name__=='__main__':
    now=lambda:datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
    print('DEBUT_UTC',now());s=json.load(open(R+'Analysis/Memory/KeyRecovery/resultat_cle.json',encoding='utf-8'))[0]['chaine'].encode();S=1<<27
    J=[(f,s,x,x+S) for f in F for x in range(0,os.path.getsize(R+f),S)];T=dict.fromkeys(F,0)
    with ProcessPoolExecutor(6) as p:
        for f,n in p.map(one,J):T[f]+=n
    for f in F:print(f'{T[f]:3} occurrences  {f}')
    print('FIN_UTC',now())

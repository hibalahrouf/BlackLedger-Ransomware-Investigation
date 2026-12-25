"""Etape 5 - dechiffre en memoire vive les 30 fichiers lus dans la $MFT collectee et compare leurs SHA-256 au manifeste T0.
La cle provient de resultat_cle.json. Aucun fichier dechiffre n'est ecrit."""
import json,struct,mmap,hashlib,re,csv,datetime
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
R='D:/BlackLedger/';B=R+'Analysis/Memory/KeyRecovery/'
now=lambda:datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')
print('DEBUT_UTC',now());K=AESGCM(bytes.fromhex(json.load(open(B+'resultat_cle.json',encoding='utf-8'))[0]['cle']))
T={}
for l in open(R+'Baseline/AtlasData/AtlasData-T0-SHA256.csv',encoding='utf-8-sig'):
    h=re.search(r'[A-Fa-f0-9]{64}',l);n=re.search(r'doc_\d+\.txt',l)
    if h and n:T[n[0]]=h[0].upper()
f=open(R+'Analysis/KAPE/KAPE_POST_01/E/$MFT','rb');m=mmap.mmap(f.fileno(),0,access=mmap.ACCESS_READ)
pat='.blackledger'.encode('utf-16-le');pos=0;seen=set();rows=[]
while (i:=m.find(pat,pos))>=0:
    pos=i+2;rn=i//1024
    if rn in seen:continue
    seen.add(rn);r=bytearray(m[rn*1024:rn*1024+1024])
    if r[:4]!=b'FILE':continue
    uo,uc=struct.unpack_from('<HH',r,4)
    for j in range(1,uc):r[j*512-2:j*512]=r[uo+2*j:uo+2*j+2]
    o=struct.unpack_from('<H',r,20)[0];name=data=None
    while o<1000:
        t,l=struct.unpack_from('<II',r,o)
        if t==0xffffffff or not l:break
        if r[o+8]==0:
            cl,co=struct.unpack_from('<IH',r,o+16);c=bytes(r[o+co:o+co+cl])
            if t==0x30 and c[65]!=2:name=c[66:66+2*c[64]].decode('utf-16-le')
            if t==0x80 and r[o+9]==0:data=c
        o+=l
    if name and name.endswith('.blackledger') and data:
        try:h=hashlib.sha256(K.decrypt(data[:12],data[12:],None)).hexdigest().upper();tag='VALIDE'
        except Exception:h='';tag='ECHEC'
        rows.append((name,rn,tag,h,'CONFORME' if h and h==T.get(name[:-12]) else 'ECART'))
rows.sort(key=lambda r:int(re.search(r'\d+',r[0])[0]))
for r in rows:print(f'{r[0]:24} MFT {r[1]} tag {r[2]} {r[3][:16]}... {r[4]}')
print(len(rows),'fichiers,',sum(r[2]=='VALIDE' for r in rows),'tags valides,',sum(r[4]=='CONFORME' for r in rows),'SHA-256 conformes a T0')
csv.writer(open(B+'validation_30.csv','w',newline='')).writerows([('Fichier','EntreeMFT','TagGCM','SHA256_dechiffre','Comparaison_T0'),*rows]);print('FIN_UTC',now())

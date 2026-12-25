"""Etape 1 - relie chaque a.exe vu en memoire (pslist) a sa creation Sysmon (EventID 1) : PID, parent, heure, SHA-256."""
import csv,re,sys,json
csv.field_size_limit(10**9)
R='D:/BlackLedger/'
ps=[l.split('\t') for l in open(sys.argv[1],encoding='utf-8-sig',errors='replace').read().splitlines()]
ps=[p for p in ps if len(p)>9 and p[2]=='a.exe']
ev={};mal=None
for r in csv.DictReader(open(R+'Analysis/Timeline/extract_sysmon_1_7_13.csv',encoding='utf-8-sig')):
    if r.get('EventId')!='1':continue
    t=r['Payload'] if 'Payload' in r else ' '.join(map(str,r.values()))
    try:
        d={x['@Name']:x.get('#text','') for x in json.loads(t)['EventData']['Data']}
    except Exception:continue
    h=re.search(r'SHA256=([0-9A-F]{64})',d.get('Hashes',''));h=h[1] if h else ''
    if d['Image'].lower().endswith('\\a.exe'):ev[(d['ProcessId'],d['ParentProcessId'])]=(d['UtcTime'],h,d['ParentImage'].split('\\')[-1])
    if d['ProcessId']=='4948' and 'AtlasFinance' in d['Image']:mal=(d['UtcTime'],h,d['Image'])
print('Malware ayant chiffre AtlasData : PID 4948',mal)
n=0
print('PID    PPID   Creation (memoire)       Creation (Sysmon)         Parent           Meme SHA-256 que 4948')
for p in ps:
    e=ev.get((p[0],p[1]));ok=bool(e and mal and e[1]==mal[1]);n+=ok
    print(f"{p[0]:6} {p[1]:6} {p[8][:19]:24} {(e or ['absent'])[0]:25} {(e or ['','',''])[2]:16} {'OUI' if ok else 'NON/ABSENT'}")
print(len(ps),'processus a.exe, dont',n,'de meme SHA-256 que le PID 4948')

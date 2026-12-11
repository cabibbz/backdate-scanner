"""Git-backed N6 checks (adapted from Codex round 18's runner, 2026-12-11). Runs the REST-stubbed probes in open_probe/
with their histories and file bytes served as real Git objects through scan._rewrite_pack, so the git-transport
content path (the normal path when git is available) is what gets tested. The same scripts run directly exercise the
bounded REST fallback and stay open there. Expected: every planted twin has a content note and withholds corroboration; a twin with one original file
deleted or genuinely edited gets no proof (the zero-missing-files rule; see PROOF_RULES.md); an honest restore of an
older snapshot (claude_probe/stale_tip_restore_check.py) must not be CONTRADICTED over git either.
Run from the project root: python -B claude_probe/n6_git_content_check.py"""
import contextlib,sys,urllib.parse,base64,json
from pathlib import Path
from unittest.mock import patch
D=Path(__file__).resolve().parent; ROOT=D.parent;sys.path.insert(0,str(ROOT));sys.dont_write_bytecode=True
import scan
from test_scan import _content_note_only, _RewriteFixture
def replay_script(file,args,variant=None):
    target=ROOT/'open_probe'/file
    if not target.exists():target=ROOT/'claude_probe'/file
    original=scan.scan
    result=[]
    def dispatch(name,**opts):
        rest=scan.api
        event=rest(f'/repos/{name}/activity?activity_type=force_push')[0]
        records={}
        for pin in [event['before'],event['after']]:
            for page in range(1,20):
                rows=rest(f'/repos/{name}/commits?sha={pin}&per_page=100&page={page}')
                for r in rows:records[r['sha']]=r
                if len(rows)<100:break
        objects=_RewriteFixture();oids={};rev={}
        def remember(before,after):
            oids[before]=after;rev[after]=before
            return after
        def tree(t):
            if t in oids:return oids[t]
            files={}
            for row in rest(f'/repos/{name}/git/trees/{t}?recursive=1')['tree']:
                data=base64.b64decode(rest(f"/repos/{name}/git/blobs/{row['sha']}")['content'])
                if variant=='shared' and t.startswith('t_dec') and row['path']=='app.py':
                    data=b'print("real app")\n'
                if variant=='delete' and t=='t_new' and row['path']=='src/m0.py':continue
                if variant=='edit' and t=='t_new' and row['path']=='src/m0.py':data+=b'\nprint("a genuine edit")\n'
                files[row['path'].encode()]=data
                remember(row['sha'],objects.put(b'blob',data))
            return remember(t,objects.tree(files))
        def commit(oid):
            if oid in oids:return oids[oid]
            r=records[oid]; c=r['commit']
            return remember(oid,objects.commit(tree(c['tree']['sha']),c['message'],[commit(p['sha']) for p in r.get('parents',[])],tuple(int(scan.ts(c[k]['date'])) for k in ('author','committer'))))
        for oid in records:commit(oid)
        def translate(v):
            if isinstance(v,list):return [translate(x) for x in v]
            if isinstance(v,dict):return {k:translate(x) for k,x in v.items()}
            if isinstance(v,str):return oids.get(v,v)
            return v
        def proxy(path,headers=False,token=None):
            import re
            route=re.sub('[0-9a-f]{40}',lambda m:rev.get(m[0],m[0]),path)
            body=rest(route,headers=headers,token=token)
            if headers and isinstance(body,tuple):return translate(body[0]),body[1]
            return translate(body)
        with patch.object(scan,'api',proxy),patch.object(scan,'_rewrite_pack',objects.pack):
            r=original(name,**opts)
        result.append(dict(verdict=r['verdict'],proofs=r['contradictions'],notes=r['notes'],packs=objects.calls,missing=r['no_data']))
        return r
    oldargv=sys.argv;sys.argv=[str(target),*map(str,args)]
    try:
        with patch.object(scan,'scan',dispatch):
            try:exec(compile(target.read_bytes(),str(target),'exec'),{'__file__':str(target),'__name__':'__main__'})
            except SystemExit as e:code=e.code
    finally:sys.argv=oldargv
    return code,result
if __name__=='__main__':
    cases=[('n6_shape_variant.py',[],None),('n6_shape_variant.py',[5,60,0],None),('n6_shape_variant.py',[120,30,2],None),
           ('n6_decoy_variant.py',[250,40],None),('n6_decoy_variant.py',[250,100],None),('n6_decoy_variant.py',[250,43],'shared'),
           ('n6_shape_variant.py',[120,30,2],'delete'),('n6_shape_variant.py',[120,30,2],'edit')]
    bad=0
    for file,args,variant in cases:
        with contextlib.redirect_stdout(open(__import__('os').devnull,'w')):
            code,r=replay_script(file,args,variant)
        planted=r[0::2]; honest=r[1::2]  # each case runs forger, honest pairs
        if variant in ('edit','delete'):
            ok=not any(s['proofs'] for s in r)
        else:
            ok=code==0 and all(_content_note_only(s) for s in planted) and all(s['verdict']!='CONTRADICTED' for s in honest)
        bad+=not ok
        print(file,args,variant or '',[s['verdict'] for s in r],'ok' if ok else 'FAIL')
    # Must-not-fire over git: an honest restore of an older snapshot (pairs: honest, control).
    with contextlib.redirect_stdout(open(__import__('os').devnull,'w')):
        code,r=replay_script('stale_tip_restore_check.py',[])
    ok=code==0 and all(s['verdict']!='CONTRADICTED' for s in r[0::2]) and all(_content_note_only(s) for s in r[1::2])
    bad+=not ok
    print('stale_tip_restore_check.py',[s['verdict'] for s in r],'ok' if ok else 'FAIL')
    sys.exit(1 if bad else 0)
